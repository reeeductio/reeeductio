"""
High-level Space client for reeeductio.

Provides convenient methods for interacting with spaces, handling
authentication, messages, state, blobs, and data.
"""

from __future__ import annotations

import asyncio
import base64
import json
import math
import random
import threading
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from typing import Any, Final, TypeVar

import httpx
import websockets
from websockets.asyncio.client import ClientConnection
from websockets.sync.client import ClientConnection as SyncClientConnection
from websockets.sync.client import connect as connect_sync

from . import blobs, kvdata, messages, state, topic_cache
from .auth import AsyncAuthSession, AuthSession
from .crypto import (
    Ed25519KeyPair,
    data_aad,
    decrypt_aes_gcm,
    derive_key,
    encrypt_aes_gcm,
    generate_keypair,
    message_aad,
)
from .exceptions import (
    AuthenticationError,
    ChainConflictError,
    ChainError,
    NotFoundError,
    StateHeadConflictError,
    StreamError,
    ValidationError,
)
from .messages import verify_message
from .local_store import ChainHead, LocalMessageStore
from .replay import StateReplay, authorize_data_entry, authorize_message
from .streaming import AsyncStreamState, SyncStreamState
from .models import BlobCreated, EncryptedBlobCreated, DataEntry, Message, MessageCreated


class _AppendType:
    """Type of APPEND, the default prev_hash meaning "append after whatever is newest"."""

    def __repr__(self) -> str:
        return "APPEND"


APPEND: Final = _AppendType()
"""
Default for ``prev_hash`` on writes: append after the topic's current head.

The head is fetched from the server (never the local cache, which can lag
behind) and the write is retried with a fresh head if another writer gets in
first. Pass an explicit hash instead for compare-and-swap, or ``None`` to
require that the topic is still empty.
"""

PrevHash = str | None | _AppendType

# Query bound for the chain head. Must not come from the client's clock: a
# client that is behind the server would miss the message just written.
_CHAIN_HEAD_FROM = 9999999999999

# How many times an append is attempted before a conflict is raised.
MAX_APPEND_ATTEMPTS: Final = 4

_DEFAULT_INVITATION_TTL_MS: Final = 24 * 60 * 60 * 1000
_MAX_SAFE_INTEGER: Final = 2**53 - 1


def _valid_tool_limit(value: object) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 <= value <= _MAX_SAFE_INTEGER
    )


def _valid_tool_expiry(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and abs(value) <= _MAX_SAFE_INTEGER
        and math.isfinite(value)
    )


def _invitation_limits(max_users: int, expires_at: int | float | None) -> tuple[int, int | float]:
    """Validate invitation options and return its total-write limit and expiry."""
    if not _valid_tool_limit(max_users) or max_users > _MAX_SAFE_INTEGER // 2:
        raise ValidationError("max_users must be non-negative and small enough for 2 * max_users to be safe")
    if expires_at is None:
        expires_at = int(time.time() * 1000) + _DEFAULT_INVITATION_TTL_MS
    if not _valid_tool_expiry(expires_at):
        raise ValidationError("expires_at must be a finite timestamp in milliseconds")
    return 2 * max_users, expires_at

_T = TypeVar("_T")


def _append_backoff_seconds(attempt: int) -> float:
    """Short randomised pause between append attempts, so racing writers spread out."""
    return (10 * 2**attempt + random.random() * 20) / 1000


def _advance_validated_space_head(
    heads: dict[str, ChainHead], topic_id: str, candidate: ChainHead | None
) -> None:
    """Install a planner-proven candidate without moving the Space anchor back.

    Ancestry is established by the planner under the Space lock; timestamps here
    only distinguish a newer candidate, an older ancestor/replay, and an invalid
    equal-timestamp fork. ONE ACTIVE WRITER per mutable store is required:
    per-Space locks do not serialize independent Space instances.
    """
    if candidate is None:
        return
    current = heads.get(topic_id)
    if current is None:
        heads[topic_id] = candidate
        return
    if current.message_hash == candidate.message_hash:
        if current.server_timestamp != candidate.server_timestamp:
            raise ChainError(f"The server changed the timestamp of message {current.message_hash}")
        return
    if current.server_timestamp == candidate.server_timestamp:
        raise ChainError(f"Topic {topic_id!r} has different heads with the same timestamp")
    if candidate.server_timestamp > current.server_timestamp:
        heads[topic_id] = candidate


def _commit_topic_read_locked(
    store: LocalMessageStore,
    space_id: str,
    heads: dict[str, ChainHead],
    topic_id: str,
    read: topic_cache.TopicRead,
) -> None:
    """Commit authorized cache rows and independently advance the Space anchor.

    The caller holds the Space-lifetime lock throughout planning, authorization,
    and this commit. Validated noncacheable durable/Space divergence is retained
    for a later reconciliation. Rejection/no-mutation guarantees require ONE
    ACTIVE WRITER per mutable store; independent Space locks do not compose.
    """
    if read.to_cache:
        store.put_messages(space_id, read.to_cache)
    _advance_validated_space_head(heads, topic_id, read.head)


def _commit_stream_step_locked(
    store: LocalMessageStore | None,
    space_id: str,
    heads: dict[str, ChainHead],
    topic_id: str,
    step: topic_cache.StreamStep,
) -> None:
    """Commit authorized stream rows and advance only the validated Space head.

    Durable cacheability and durable-head equality do not control Space-head
    advancement. ONE ACTIVE WRITER per mutable store is required; per-Space
    locks do not serialize independent Space instances or provide a distributed
    transaction protocol.
    """
    if step.cacheable and store is not None:
        store.put_messages(space_id, step.cache_messages)
    _advance_validated_space_head(heads, topic_id, step.head)


def _authorize_stream_step(replay: StateReplay, step: topic_cache.StreamStep) -> None:
    """Authorize each outgoing/cache message once, rejecting timestamp rewrites."""
    seen: dict[str, int] = {}
    for msg in step.authorization_messages:
        timestamp = seen.get(msg.message_hash)
        if timestamp is not None:
            if timestamp != msg.server_timestamp:
                raise ChainError(f"The server changed the timestamp of message {msg.message_hash}")
            continue
        authorize_message(replay, msg)
        seen[msg.message_hash] = msg.server_timestamp


class _BearerAuth(httpx.Auth):
    """
    Attaches the session's current bearer token to each outgoing request.

    Resolving the token per request, rather than writing it into the shared
    client's default headers, keeps a stale value from being published: the
    read of the token and the write of the header used to be separate steps,
    so a thread preempted between them could overwrite a newer token with the
    older one it had read, and every later request on that client would carry
    it until the next refresh.
    """

    def __init__(self, get_token: Callable[[], str | None]):
        self._get_token = get_token

    def auth_flow(self, request: httpx.Request):
        token = self._get_token()
        if token is None:
            raise AuthenticationError("Not authenticated. Call authenticate() first.")
        request.headers["Authorization"] = f"Bearer {token}"
        yield request



class Space:
    """
    High-level client for interacting with a reeeductio space.

    Handles authentication, state management, messaging, blob storage, and key-value data.
    Uses httpx for HTTP operations with support for both sync usage.

    Attributes:
        space_id: Typed space identifier
        member_id: Typed member identifier (U_... for users, T_... for tools)
        private_key: Raw 32-byte Ed25519 private key
        symmetric_root: 256-bit root key for HKDF derivation
        user_symmetric_key: Optional 256-bit user-private key (not shared with space)
        message_key: Derived key for message encryption (32 bytes)
        state_key: Derived key for state encryption (32 bytes)
        data_key: Derived key for data encryption (32 bytes)
        user_message_key: User-private message key (None if no user_symmetric_key)
        user_data_key: User-private data key (None if no user_symmetric_key)
        base_url: Base URL of the reeeductio server
        auth: Authentication session manager
    """

    def __init__(
        self,
        space_id: str,
        member_id: str,
        private_key: bytes,
        symmetric_root: bytes,
        base_url: str = "http://localhost:8000",
        auto_authenticate: bool = True,
        local_store: LocalMessageStore | None = None,
        user_symmetric_key: bytes | None = None,
    ):
        """
        Initialize Space client.

        Args:
            space_id: Typed space identifier (44-char base64)
            member_id: Typed member identifier (U_... for users, T_... for tools)
            private_key: Raw 32-byte Ed25519 private key for authentication and signing
            symmetric_root: 256-bit (32-byte) root key for HKDF key derivation
            base_url: Base URL of the reeeductio server
            auto_authenticate: Whether to authenticate automatically on first request
            local_store: Optional local message store for caching. When provided,
                messages are cached locally and retrieved from cache when available.
            user_symmetric_key: Optional 256-bit (32-byte) user-private key for
                encrypting data that is confidential against other space members.
                When provided, used to derive user_message_key and user_data_key
                for user-private encryption.

        Raises:
            ValueError: If symmetric_root is not exactly 32 bytes
            ValueError: If user_symmetric_key is provided but not exactly 32 bytes
        """
        if len(symmetric_root) != 32:
            raise ValueError(f"symmetric_root must be exactly 32 bytes, got {len(symmetric_root)}")
        if user_symmetric_key is not None and len(user_symmetric_key) != 32:
            raise ValueError(f"user_symmetric_key must be exactly 32 bytes, got {len(user_symmetric_key)}")

        self.space_id = space_id
        self.member_id = member_id
        self.private_key = private_key
        self.symmetric_root = symmetric_root
        self.user_symmetric_key = user_symmetric_key
        self.base_url = base_url
        self._auto_authenticate = auto_authenticate
        self._local_store = local_store

        # Derive encryption keys from symmetric_root using HKDF
        # Include space_id in info for domain separation (prevents key reuse across spaces)
        self.message_key = derive_key(symmetric_root, f"message key | {space_id}")
        self.data_key = derive_key(symmetric_root, f"data key | {space_id}")
        # State key is actually just a topic key for the "state" topic
        self.state_key = derive_key(self.message_key, "topic key | state")
        # Keys for other topics can be derived as `topic_key = derive_key(self.message_key, f"topic key | {topic_id}")`

        # Derive user-private encryption keys if a user_symmetric_key was provided.
        # These are confidential against other space members (including admins) because
        # user_symmetric_key is not shared with the space.
        if user_symmetric_key is not None:
            self.user_message_key: bytes | None = derive_key(user_symmetric_key, f"user message key | {space_id}")
            self.user_data_key: bytes | None = derive_key(user_symmetric_key, f"user data key | {space_id}")
        else:
            self.user_message_key = None
            self.user_data_key = None

        # Create authentication session
        self.auth = AuthSession(
            space_id=space_id,
            public_key_typed=member_id,
            private_key=private_key,
            base_url=base_url,
        )

        self._client: httpx.Client | None = None
        # Verified state, replayed from the start of the state chain (see sync_state)
        self._state_replay: StateReplay | None = None
        # Verified state and client-lifetime topic anchors share one Space-lifetime lock.
        self._stream_state = SyncStreamState()

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - close client."""
        self.close()

    def close(self):
        """Close the HTTP client."""
        if self._client:
            self._client.close()
            self._client = None

    @property
    def client(self) -> httpx.Client:
        """
        Get authenticated HTTP client, ensuring valid authentication.

        Returns:
            Authenticated httpx.Client

        Raises:
            AuthenticationError: If authentication fails
        """
        if self._auto_authenticate:
            self.auth.ensure_authenticated()
        elif not self.auth.token:
            raise ValueError("Not authenticated. Call authenticate() or set auto_authenticate=True")

        if not self._client:
            self._client = httpx.Client(
                base_url=self.base_url,
                auth=_BearerAuth(lambda: self.auth.token),
            )

        return self._client

    def authenticate(self) -> str:
        """
        Perform authentication.

        Returns:
            JWT bearer token
        """
        return self.auth.authenticate()

    # ============================================================
    # WebSocket Streaming
    # ============================================================

    def _get_websocket_url(self) -> str:
        ws_url = self.base_url.replace("http://", "ws://").replace("https://", "wss://")
        return f"{ws_url}/spaces/{self.space_id}/stream"

    @contextmanager
    def connect(self) -> Iterator[SyncClientConnection]:
        """Connect one sync WebSocket stream."""
        token = self.auth.ensure_authenticated()
        ws_url = f"{self._get_websocket_url()}?token={token}"
        try:
            with connect_sync(ws_url) as ws:
                yield ws
        except websockets.ConnectionClosedError as e:
            raise StreamError(f"WebSocket connection closed: {e}") from e
        except Exception as e:
            raise StreamError(f"WebSocket error: {e}") from e

    def stream(self, include_pings: bool = False) -> Iterator[dict[str, Any]]:
        """Yield unverified dictionaries from one sync WebSocket connection.

        Message dictionaries include the signed ``prev_hash`` and ``state_head``
        anchors, but this raw transport method does not verify them, authorize
        senders, or cache anything; use :meth:`stream_messages` for those checks.
        Ping control frames are filtered unless ``include_pings`` is true, and
        non-JSON control frames are ignored. A JSON frame that is not an object
        is malformed and raises StreamError. Normal closure ends iteration;
        abnormal closure and transport failures raise StreamError.
        """
        with self.connect() as ws:
            for raw_message in ws:
                try:
                    data = json.loads(raw_message)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if not isinstance(data, dict):
                    raise StreamError("WebSocket frame must contain a JSON object")
                if data.get("type") == "ping" and not include_pings:
                    continue
                yield data

    def stream_messages(self) -> Iterator[Message]:
        """Verify, authorize, chain-check and cache one sync live stream.

        Every message's hash, signature, ``prev_hash`` topic anchor and signed
        ``state_head`` are checked. ``prev_hash`` must extend the client-lifetime
        topic head (with verified gap filling); ``state_head`` selects the
        verified state view used for authorization, including historical heads.
        State messages additionally require ``state_head == prev_hash``.

        Each arrival synchronizes an isolated candidate through the same verified
        ``sync_state`` path. Only after all checks pass is that candidate committed
        to verified memory and the local state cache; state messages never use
        ordinary topic-cache writes. Rejection advances no state, cache or mark.
        A connection-epoch high-water mark rejects old outer live arrivals, never
        REST history or gap fills. Topic fork anchors and their lock are
        client-lifetime state.
        """
        stream_state = self._new_stream_state()
        for data in self.stream(include_pings=False):
            if "message_hash" not in data:
                continue
            with stream_state.lock:
                msg = messages.message_from_dict(data)
                verify_message(self.space_id, msg)
                replay, anchor = self._state_candidate()
                self._sync_state_candidate(replay)

                if msg.topic_id == "state":
                    # authorize_message requires the verified chain entry and
                    # rejects any change to its unsigned transport timestamp.
                    authorize_message(replay, msg)
                    stream_state.watermark.check(msg)
                    self._commit_state(replay, anchor)
                    stream_state.watermark.advance(msg)
                    outgoing = [msg]
                else:
                    step = self._run_plan(
                        msg.topic_id,
                        topic_cache.stream_step(self._local_store, self.space_id, stream_state.heads, msg),
                    )
                    _authorize_stream_step(replay, step)
                    stream_state.watermark.check(msg)
                    self._commit_state(replay, anchor)
                    _commit_stream_step_locked(
                        self._local_store, self.space_id, stream_state.heads, msg.topic_id, step
                    )
                    stream_state.watermark.advance(msg)
                    outgoing = step.messages

            for accepted in outgoing:
                yield accepted

    def _new_stream_state(self) -> SyncStreamState:
        """Reuse client-lifetime heads; reset only the mark after verified sync."""
        state = self._stream_state
        with state.lock:
            self._sync_state_locked()
            state.watermark.reset()
        return state

    # ============================================================
    # State Management
    # ============================================================
    
    # Messages fetched per request while replaying the state chain
    _STATE_PAGE = 1000

    def sync_state(self) -> StateReplay:
        """
        Bring the verified state up to date with the server.

        The first call replays the state chain from its start (or from the
        local store, if there is one), checking every state change against
        the state just before it. Later calls fetch and check only new
        messages. A server whose chain no longer extends what this client has
        already seen is caught here (fork or rollback).

        Fork anchor: the local store's head row for the state topic, the
        newest state message this client has verified. The cached chain is
        rebuilt from it by following prev_hash, never by timestamp. Each fetch
        starts at the verified head's timestamp, and the server must send the
        head back first, so a chain that dropped or replaced it is caught even
        when nothing new has been added. Only this method writes the state
        topic to the local store, after the whole sync has been checked.

        Returns:
            The verified state replay

        Raises:
            ChainError: If the chain forks, rolls back or fails hash checks
            SignatureError: If a state message's signature is invalid
            UnauthorizedWriteError: If a state change wasn't allowed
        """
        with self._stream_state.lock:
            return self._sync_state_locked()

    def _sync_state_locked(self) -> StateReplay:
        """Synchronize and commit while the caller holds the Space-lifetime lock."""
        replay, anchor = self._state_candidate()
        self._sync_state_candidate(replay)
        return self._commit_state(replay, anchor)

    def _state_candidate(self) -> tuple[StateReplay, ChainHead | None]:
        """Build an isolated replay without advancing memory or the local store."""
        store = self._local_store
        anchor = store.get_head(self.space_id, "state") if store is not None else None
        if self._state_replay is not None:
            return self._state_replay.copy(), anchor
        replay = StateReplay(self.space_id)
        if store is not None:
            # Empty if the cache doesn't reach back to the start; then the server replays it all.
            for msg in topic_cache.cached_chain(store, self.space_id, "state"):
                replay.apply(msg)
        return replay, anchor

    def _sync_state_candidate(self, replay: StateReplay) -> None:
        """Fetch and verify new state into an isolated candidate replay."""
        while True:
            head_ts = replay.head_timestamp
            batch = self._fetch_messages_from_server(
                "state", head_ts if head_ts is not None else 0, None, self._STATE_PAGE
            )
            for msg in self._new_state_messages(replay, batch):
                replay.apply(msg)
            if len(batch) < self._STATE_PAGE:
                break

    def _commit_state(self, replay: StateReplay, anchor: ChainHead | None) -> StateReplay:
        """Atomically publish a fully verified candidate to memory and the cache."""
        self._check_cached_state_head(replay, anchor)
        if self._local_store is not None:
            self._store_state(replay, anchor)
        self._state_replay = replay
        return replay

    def _new_state_messages(self, replay: StateReplay, batch: list[Message]) -> list[Message]:
        """
        A page fetched from the verified head's timestamp, minus the head itself.

        The server must send the head back first: if it doesn't, the head
        isn't in its chain any more.
        """
        batch = sorted(batch, key=lambda m: m.server_timestamp)
        if replay.head is None:
            return batch
        if not batch or batch[0].message_hash != replay.head:
            raise ChainError(
                f"State message {replay.head}, already verified, isn't in the server's state chain: "
                "the chain has forked or been rolled back"
            )
        if batch[0].server_timestamp != replay.head_timestamp:
            raise ChainError(f"The server changed the timestamp of state message {replay.head}")
        return batch[1:]

    def _store_state(self, replay: StateReplay, anchor: ChainHead | None) -> None:
        """Cache the verified state messages after the anchor; the store's head follows them."""
        assert self._local_store is not None
        start = 0
        if anchor is not None:
            anchored = replay.view_at_head(anchor.message_hash)
            assert anchored is not None  # checked by _check_cached_state_head
            start = anchored.position + 1
        self._local_store.put_messages(self.space_id, replay.messages[start:])

    def _check_cached_state_head(self, replay: StateReplay, cached: ChainHead | None) -> None:
        """
        The newest state message this client had verified must be in the verified chain.

        Catches a server that dropped or rewrote the end of the chain, even when
        the local store has gaps and the replay had to start from the server.
        """
        if cached is not None and not replay.contains(cached.message_hash):
            raise ChainError(
                f"State message {cached.message_hash}, seen earlier, isn't in the server's state chain: "
                "the chain has forked or been rolled back"
            )

    def _verified_state(self, path: str) -> Message:
        msg = self.sync_state().get(path)
        if msg is None:
            raise NotFoundError(f"No state found at path: {path}")
        return msg

    def get_plaintext_state(self, path: str) -> str:
        """
        Get current state value at path, from verified state (see sync_state).

        Args:
            path: State path (e.g., "auth/users/U_abc123", "profiles/alice")

        Returns:
            The value as a string

        Raises:
            NotFoundError: If there's no value at this path (never set, or deleted)
            ChainError, SignatureError, UnauthorizedWriteError: If the state chain fails verification
        """
        message = self._verified_state(path)
        return base64.b64decode(message.data).decode("utf-8")
    
    def get_encrypted_state(self, path: str, key: bytes | None = None) -> str:
        """
        Get encrypted state value at path and decrypt it.

        The state data is stored as base64-encoded AES-GCM-256 encrypted data.
        Format: IV (12 bytes) + ciphertext + tag (16 bytes)

        Args:
            path: State path (e.g., "auth/users/U_abc123", "profiles/alice")
            key: Decryption key. Defaults to self.state_key if not provided.

        Returns:
            Decrypted plaintext string

        Raises:
            NotFoundError: If there's no value at this path (never set, or deleted)
            ChainError, SignatureError, UnauthorizedWriteError: If the state chain fails verification
            ValueError: If decryption fails (invalid format)
        """
        message = self._verified_state(path)

        # Base64 decode
        encrypted_bytes = base64.b64decode(message.data)

        # Decrypt using provided key or fall back to state key
        plaintext_bytes = decrypt_aes_gcm(
            encrypted_bytes,
            key if key is not None else self.state_key,
            message_aad(self.space_id, "state", path, message.sender),
        )

        # Convert to string
        return plaintext_bytes.decode("utf-8")

    def set_plaintext_state(self, path: str, data: str, prev_hash: PrevHash = APPEND) -> MessageCreated:
        """
        Set plaintext state value at path.

        The data is stored as-is without encryption.

        Args:
            path: State path (e.g., "profiles/alice", "config/settings")
            data: Plaintext string data to store
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.

        Returns:
            MessageCreated with message_hash and server_timestamp

        """
        # Convert string to bytes and store directly
        data_bytes = data.encode("utf-8")
        return self._set_state(path, data_bytes, prev_hash)

    def set_encrypted_state(self, path: str, data: str, prev_hash: PrevHash = APPEND, key: bytes | None = None) -> MessageCreated:
        """
        Set encrypted state value at path.

        The data is encrypted using AES-GCM-256 with the state key, then base64-encoded.
        Format: IV (12 bytes) + ciphertext + tag (16 bytes)

        Args:
            path: State path (e.g., "auth/users/U_abc123", "profiles/alice")
            data: Plaintext string data to encrypt and store
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.
            key: Encryption key. Defaults to self.state_key if not provided.

        Returns:
            MessageCreated with message_hash and server_timestamp

        """
        # Convert string to bytes
        plaintext_bytes = data.encode("utf-8")

        # Encrypt using provided key or fall back to state key
        encrypted_bytes = encrypt_aes_gcm(
            plaintext_bytes,
            key if key is not None else self.state_key,
            message_aad(self.space_id, "state", path, self.member_id),
        )

        # Pass encrypted bytes directly; post_message will base64-encode them
        return self._set_state(path, encrypted_bytes, prev_hash)

    def _set_state(self, path: str, data: bytes, prev_hash: PrevHash = APPEND) -> MessageCreated:
        """
        Set state value at path.

        State is stored as messages in the "state" topic with the path in the 'type' field.

        Args:
            path: State path (e.g., "profiles/alice")
            data: Encrypted state data
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.

        Returns:
            MessageCreated with message_hash and server_timestamp

        """
        messages.require_valid_message_type(path)
        return self._write_to_chain(
            "state",
            prev_hash,
            lambda prev, _state_head: state.set_state(
                client=self.client,
                space_id=self.space_id,
                path=path,
                data=data,
                prev_hash=prev,
                sender_public_key_typed=self.member_id,
                sender_private_key=self.private_key,
            ),
        )

    def _chain_head(self, topic_id: str) -> str | None:
        """Fetch a topic's current head hash from the server, bypassing the local cache."""
        msgs = self._fetch_messages_from_server(topic_id, _CHAIN_HEAD_FROM, 0, 1)
        return msgs[0].message_hash if msgs else None

    def _write_to_chain(
        self,
        topic_id: str,
        prev_hash: PrevHash,
        write: Callable[[str | None, str | None], _T],
    ) -> _T:
        """Sign against fresh verified heads; only APPEND retries a conflict.

        Every retry re-synchronizes state and recomputes/re-signs with fresh
        topic and state heads. Explicit prev_hash CAS is always one attempt.
        """
        messages.require_valid_topic_id(topic_id)
        if not isinstance(prev_hash, _AppendType):
            replay = self.sync_state()
            state_head = prev_hash if topic_id == "state" else replay.head
            return write(prev_hash, state_head)

        attempt = 1
        while True:
            try:
                replay = self.sync_state()
                topic_head = self._chain_head(topic_id)
                if topic_id == "state":
                    if topic_head != replay.head:
                        raise StateHeadConflictError("The state head changed while preparing an append")
                    # The equality check detects a race; the signed anchors come
                    # only from verified replay, never from the server response.
                    return write(replay.head, replay.head)
                return write(topic_head, replay.head)
            except ChainConflictError:
                if attempt >= MAX_APPEND_ATTEMPTS:
                    raise
                time.sleep(_append_backoff_seconds(attempt))
                attempt += 1

    def get_state_history(
        self,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
    ) -> list[Message]:
        """
        Get all state change messages (event log).

        Args:
            from_timestamp: Optional start timestamp (milliseconds)
            to_timestamp: Optional end timestamp (milliseconds)
            limit: Maximum number of messages to return

        Returns:
            List of state change messages
        """
        msgs = state.get_state_history(
            self.client,
            self.space_id,
            from_timestamp,
            to_timestamp,
            limit,
        )
        if msgs:
            replay = self.sync_state()
            for msg in msgs:
                authorize_message(replay, msg)
        return msgs

    # ============================================================
    # Message Management
    # ============================================================

    def get_messages(
        self,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
        use_cache: bool = True,
        validate_chain: bool = True,
    ) -> list[Message]:
        """
        Get messages from a topic, verified and authorized.

        Each message's hash and signature are checked, and its sender must
        have been allowed to post at its signed state_head in the verified
        state replay (see sync_state). Messages must form one chain,
        with strictly increasing timestamps, inside the requested range.

        With a local store, new messages must extend the reconciled durable /
        Space-lifetime head (see topic_cache.read_cached): a server that forks
        or rolls back a topic this client has verified raises ChainError. Messages are cached only
        after they've been authorized, and only if they extend the cached
        chain. Reverse ranges (from_timestamp > to_timestamp) and
        validate_chain=False bypass the cache.

        The state topic is served from the verified state replay, never from
        the server's answer or the cache.

        Args:
            topic_id: Topic identifier
            from_timestamp: Optional start timestamp (milliseconds)
            to_timestamp: Optional end timestamp (milliseconds)
            limit: Maximum number of messages to return
            use_cache: Whether to use local cache (default True)
            validate_chain: Whether to check that messages link into a chain (default True)

        Raises:
            ChainError: If chain validation fails, or a message's hash or topic is wrong
            SignatureError: If a message's signature is invalid
            UnauthorizedWriteError: If a message's sender wasn't allowed to post it
        """
        messages.require_valid_topic_id(topic_id)
        if topic_id == "state":
            return self.sync_state().messages_in_range(from_timestamp, to_timestamp, limit)
        store = self._local_store
        if not use_cache or store is None or not validate_chain or topic_cache.is_reverse(from_timestamp, to_timestamp):
            msgs = self._fetch_messages_from_server(topic_id, from_timestamp, to_timestamp, limit)
            if validate_chain:
                msgs = topic_cache.check_chain(msgs, topic_id, from_timestamp, to_timestamp)
            self._authorize_messages(msgs)
            return msgs

        with self._stream_state.lock:
            read = self._run_plan(
                topic_id,
                topic_cache.read_cached(
                    store, self.space_id, topic_id, from_timestamp, to_timestamp, limit, self._stream_state.heads
                ),
            )
            # Authorize before caching, so nothing unauthorized is ever stored.
            self._authorize_messages_locked(read.authorization_messages)
            _commit_topic_read_locked(store, self.space_id, self._stream_state.heads, topic_id, read)
            return read.messages

    def _authorize_messages(self, msgs: list[Message]) -> None:
        """Check each message's sender against the verified state."""
        if msgs:
            replay = self.sync_state()
            for msg in msgs:
                authorize_message(replay, msg)

    def _authorize_messages_locked(self, msgs: list[Message]) -> None:
        """Authorize while the caller holds the Space lock, without reacquiring it."""
        if msgs:
            replay = self._sync_state_locked()
            for msg in msgs:
                authorize_message(replay, msg)

    def _run_plan(self, topic_id: str, plan: topic_cache.Plan[_T]) -> _T:
        """Run a topic_cache plan, answering its requests from the server."""
        try:
            request = next(plan)
            while True:
                request = plan.send(self._answer_request(topic_id, request))
        except StopIteration as done:
            return done.value

    def _answer_request(self, topic_id: str, request: topic_cache.Request) -> topic_cache.Reply:
        if isinstance(request, topic_cache.ListRequest):
            return self._fetch_messages_from_server(
                topic_id, request.from_timestamp, request.to_timestamp, request.limit
            )
        return self._fetch_message_by_hash(topic_id, request.message_hash)

    def _fetch_message_by_hash(self, topic_id: str, message_hash: str) -> Message | None:
        """Fetch and verify a single message by hash. Returns None if the server has no such message."""
        return messages.get_message(
            self.client, self.space_id, topic_id, message_hash, none_on_http_error=True
        )

    def _fetch_messages_from_server(
        self,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
    ) -> list[Message]:
        """Fetch messages directly from server without caching, verifying each one."""
        return messages.get_messages(
            client=self.client,
            space_id=self.space_id,
            topic_id=topic_id,
            from_timestamp=from_timestamp,
            to_timestamp=to_timestamp,
            limit=limit,
        )

    def get_message(self, topic_id: str, message_hash: str, use_cache: bool = True) -> Message:
        """
        Get a specific message by hash.

        A state message comes from the verified state replay. Any other
        message is checked against the verified state, and cached only if it
        extends the reconciled durable/Space chain (see topic_cache.message_step).

        Args:
            topic_id: Topic identifier
            message_hash: Typed message identifier (44-char base64)
            use_cache: Whether to use local cache (default True)

        Returns:
            Message

        Raises:
            NotFoundError: If message not found
            ChainError: If the server's message isn't the one asked for, or its hash is wrong,
                or a state message isn't in the verified state chain
            SignatureError: If the message's signature is invalid
            UnauthorizedWriteError: If the message's sender wasn't allowed to post it
            ValidationError: If the request fails
        """
        messages.require_valid_topic_id(topic_id)
        if topic_id == "state":
            replay = self.sync_state()
            verified = replay.get_message(message_hash)
            if verified is not None:
                return verified

        store = self._local_store if use_cache and topic_id != "state" else None
        if store is None:
            # Fetch from server; hash, signature and topic are verified.
            message = messages.get_message(self.client, self.space_id, topic_id, message_hash)
            assert message is not None
            authorize_message(self.sync_state(), message)
            return message

        with self._stream_state.lock:
            message = store.get_message(self.space_id, topic_id, message_hash)
            if message is None:
                message = messages.get_message(self.client, self.space_id, topic_id, message_hash)
                assert message is not None
            read = self._run_plan(
                topic_id, topic_cache.message_step(store, self.space_id, self._stream_state.heads, message)
            )
            self._authorize_messages_locked(read.authorization_messages)
            _commit_topic_read_locked(store, self.space_id, self._stream_state.heads, topic_id, read)
            return message

    def post_message(
        self,
        topic_id: str,
        msg_type: str,
        data: bytes,
        prev_hash: PrevHash = APPEND,
    ) -> MessageCreated:
        """
        Post a message to a topic.

        Args:
            topic_id: Topic identifier
            msg_type: Message type/category
            data: Encrypted message data
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.

        Returns:
            MessageCreated with message_hash and server_timestamp

        """
        messages.require_valid_message_type(msg_type)
        return self._write_to_chain(
            topic_id,
            prev_hash,
            lambda prev, state_head: messages.post_message(
                client=self.client,
                space_id=self.space_id,
                topic_id=topic_id,
                msg_type=msg_type,
                data=data,
                prev_hash=prev,
                sender_public_key_typed=self.member_id,
                sender_private_key=self.private_key,
                state_head=state_head,
            ),
        )

    def derive_topic_key(self, topic_id: str) -> bytes:
        """
        Derive the encryption key for a topic.

        Args:
            topic_id: Topic identifier

        Returns:
            32-byte AES-256 topic key
        """
        return derive_key(self.message_key, f"topic key | {topic_id}")

    def post_encrypted_message(
        self,
        topic_id: str,
        msg_type: str,
        data: bytes,
        prev_hash: PrevHash = APPEND,
    ) -> MessageCreated:
        """
        Encrypt and post a message to a topic.

        Encrypts the plaintext with the derived key for the given topic,
        then posts the ciphertext.

        Args:
            topic_id: Topic identifier
            msg_type: Message type/category
            data: Plaintext message data to encrypt
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.

        Returns:
            MessageCreated with message_hash and server_timestamp
        """
        topic_key = self.derive_topic_key(topic_id)
        encrypted = encrypt_aes_gcm(data, topic_key, message_aad(self.space_id, topic_id, msg_type, self.member_id))
        return self.post_message(topic_id, msg_type, encrypted, prev_hash)

    def decrypt_message_data(self, msg: Message, topic_id: str) -> bytes:
        """
        Decrypt the data payload of an encrypted message.

        Derives the topic key and decrypts the message's base64-encoded data.

        Args:
            msg: Message with encrypted data payload
            topic_id: Topic identifier used to derive the decryption key

        Returns:
            Decrypted plaintext bytes
        """
        topic_key = self.derive_topic_key(topic_id)
        return messages.decrypt_message_data(
            msg, topic_key, message_aad(self.space_id, topic_id, msg.type, msg.sender)
        )

    # ============================================================
    # Blob Management
    # ============================================================

    def upload_plaintext_blob(self, data: bytes) -> BlobCreated:
        """
        Upload plaintext blob.

        The blob_id is computed from the content hash.

        Args:
            data: Plaintext blob data

        Returns:
            BlobCreated with blob_id and size
        """
        return blobs.upload_blob(self.client, self.space_id, data)

    def encrypt_and_upload_blob(self, data: bytes) -> EncryptedBlobCreated:
        """
        Encrypt and upload a blob.

        Generates a random AES-256 data encryption key (DEK), encrypts the data
        using AES-GCM-256, and uploads the encrypted blob.
        The blob_id is computed from the encrypted content hash.

        Args:
            data: Plaintext blob data to encrypt and upload

        Returns:
            EncryptedBlobCreated with blob_id, size, and the generated DEK
        """
        return blobs.encrypt_and_upload_blob(self.client, self.space_id, data)

    def download_plaintext_blob(self, blob_id: str) -> bytes:
        """
        Download plaintext blob.

        Args:
            blob_id: Typed blob identifier

        Returns:
            Plaintext blob data
        """
        return blobs.download_blob(self.client, self.space_id, blob_id)

    def download_and_decrypt_blob(self, blob_id: str, key: bytes) -> bytes:
        """
        Download and decrypt encrypted blob.

        The blob is decrypted using AES-GCM-256 with the provided DEK,
        which was returned by encrypt_and_upload_blob().

        Args:
            blob_id: Typed blob identifier
            key: 32-byte AES-256 data encryption key (DEK)

        Returns:
            Decrypted plaintext blob data

        Raises:
            cryptography.exceptions.InvalidTag: If decryption fails (wrong key or corrupted data)
        """
        encrypted_data = blobs.download_blob(self.client, self.space_id, blob_id)
        return decrypt_aes_gcm(encrypted_data, key)

    def delete_blob(self, blob_id: str) -> None:
        """
        Delete blob.

        Args:
            blob_id: Typed blob identifier
        """
        blobs.delete_blob(self.client, self.space_id, blob_id)

    # ============================================================
    # Key-Value Data Management
    # ============================================================

    def get_plaintext_data(self, path: str, expected_signer: str | None = None) -> bytes:
        """
        Get plaintext data value at path.

        The entry's signature is verified against this space and path.

        Args:
            path: Data path (e.g., "profiles/alice", "settings/theme")
            expected_signer: If given, require the entry to be signed by this typed ID

        Returns:
            Plaintext data bytes

        Raises:
            NotFoundError: If no data exists at this path
            SignatureError: If the signature does not verify, or the signer is not expected_signer
            UnauthorizedWriteError: If the writer couldn't write this path as of the entry's state head
        """
        entry = kvdata.get_data(self.client, self.space_id, path, expected_signer)
        authorize_data_entry(self.sync_state(), path, entry.signed_by, entry.signed_at, entry.state_head)

        # Data is stored as base64-encoded
        return base64.b64decode(entry.data)

    def get_encrypted_data(
        self, path: str, key: bytes | None = None, expected_signer: str | None = None
    ) -> bytes:
        """
        Get encrypted data value at path and decrypt it.

        The data is stored as base64-encoded AES-GCM-256 encrypted data.
        Format: IV (12 bytes) + ciphertext + tag (16 bytes)

        The entry's signature is verified against this space and path before
        decrypting, so the server cannot substitute another path's ciphertext.

        Args:
            path: Data path (e.g., "profiles/alice", "settings/theme")
            key: Decryption key. Defaults to self.data_key if not provided.
            expected_signer: If given, require the entry to be signed by this typed ID

        Returns:
            Decrypted plaintext data bytes

        Raises:
            NotFoundError: If no data exists at this path
            SignatureError: If the signature does not verify, or the signer is not expected_signer
            cryptography.exceptions.InvalidTag: If decryption fails (wrong key or corrupted data)
        """
        entry = kvdata.get_data(self.client, self.space_id, path, expected_signer)
        authorize_data_entry(self.sync_state(), path, entry.signed_by, entry.signed_at, entry.state_head)

        # Base64 decode
        encrypted_bytes = base64.b64decode(entry.data)

        # Decrypt using provided key or fall back to data key
        return decrypt_aes_gcm(
            encrypted_bytes,
            key if key is not None else self.data_key,
            data_aad(self.space_id, path, entry.signed_by),
        )

    def set_plaintext_data(self, path: str, data: bytes) -> int:
        """
        Set plaintext data value at path.

        The data is base64-encoded but not encrypted.

        Args:
            path: Data path (e.g., "profiles/alice", "settings/theme")
            data: Plaintext data bytes to store

        Returns:
            Timestamp when the data was signed (milliseconds)
        """
        return self._set_data(path, data)

    def set_encrypted_data(self, path: str, data: bytes, key: bytes | None = None) -> int:
        """
        Set encrypted data value at path.

        The data is encrypted using AES-GCM-256 with the data key, then base64-encoded.
        Format: IV (12 bytes) + ciphertext + tag (16 bytes)

        Args:
            path: Data path (e.g., "profiles/alice", "settings/theme")
            data: Plaintext data bytes to encrypt and store
            key: Encryption key. Defaults to self.data_key if not provided.

        Returns:
            Timestamp when the data was signed (milliseconds)
        """
        # Encrypt using provided key or fall back to data key
        encrypted_bytes = encrypt_aes_gcm(data, key if key is not None else self.data_key, data_aad(self.space_id, path, self.member_id))

        return self._set_data(path, encrypted_bytes)

    def get_encrypted_user_data(self, path: str) -> bytes:
        """
        Get user-private encrypted data at a path relative to this user's namespace.

        Reads from ``user/{member_id}/{path}`` and decrypts with self.user_data_key,
        which is confidential against other space members and the server.

        Args:
            path: Relative data path (e.g., "notes", "settings/theme")

        Returns:
            Decrypted plaintext data bytes

        Raises:
            ValueError: If user_symmetric_key was not provided to the Space constructor
            NotFoundError: If no data exists at this path
            SignatureError: If the entry was not signed by this user for this path
            cryptography.exceptions.InvalidTag: If decryption fails
        """
        if self.user_data_key is None:
            raise ValueError("user_symmetric_key is required for user-private encryption")
        return self.get_encrypted_data(
            f"user/{self.member_id}/{path}", key=self.user_data_key, expected_signer=self.member_id
        )

    def set_encrypted_user_data(self, path: str, data: bytes) -> int:
        """
        Store user-private encrypted data at a path relative to this user's namespace.

        Encrypts with self.user_data_key (confidential against other space members and
        the server) and stores at ``user/{member_id}/{path}``.

        Args:
            path: Relative data path (e.g., "notes", "settings/theme")
            data: Plaintext data bytes to encrypt and store

        Returns:
            Timestamp when the data was signed (milliseconds)

        Raises:
            ValueError: If user_symmetric_key was not provided to the Space constructor
        """
        if self.user_data_key is None:
            raise ValueError("user_symmetric_key is required for user-private encryption")
        return self.set_encrypted_data(f"user/{self.member_id}/{path}", data, key=self.user_data_key)

    def _set_data(self, path: str, data: bytes) -> int:
        """
        Set data value at path.

        Args:
            path: Data path
            data: Data bytes to store (will be base64-encoded)

        Returns:
            Timestamp when the data was signed (milliseconds)
        """
        # kvdata anchors the entry to the current state head, retrying if it moves
        return kvdata.set_data(
            client=self.client,
            space_id=self.space_id,
            path=path,
            data=data,
            signed_by=self.member_id,
            private_key=self.private_key,
            head_provider=lambda: self.sync_state().head,
        )

    # ============================================================
    # Authorization Utilities
    # ============================================================

    def create_role(self, role_name: str, description: str | None = None) -> MessageCreated:
        """
        Create a role in the space.

        Roles are stored at auth/roles/{role_name} and can have capabilities
        granted to them via grant_capability_to_role().

        Args:
            role_name: Name of the role to create
            description: Optional description of the role

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If role creation fails
        """
        role_data = {
            "role_id": role_name,
        }
        if description:
            role_data["description"] = description

        return self.set_plaintext_state(
            f"auth/roles/{role_name}",
            json.dumps(role_data),
        )

    def add_user(self, user_id: str, description: str | None = None) -> MessageCreated:
        """
        Add a user entry in the space, enabled.

        Users are stored at auth/users/{user_id} with "enabled": true, and can
        have capabilities granted to them via grant_capability_to_user().
        Calling this for a user who was disabled (see remove_user) re-enables
        them; that is a modify, so it needs modify rights on the entry.

        Args:
            user_id: Typed user identifier (U_...)
            description: Optional description of the user

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If user creation fails
        """
        user_data = {
            "user_id": user_id,
            "enabled": True,
        }
        if description:
            user_data["description"] = description

        return self.set_plaintext_state(
            f"auth/users/{user_id}",
            json.dumps(user_data),
        )

    def create_tool(
        self,
        tool_id: str,
        description: str | None = None,
        *,
        use_limit: int | None = None,
        expires_at: int | float | None = None,
    ) -> MessageCreated:
        """
        Create a tool entry in the space, enabled.

        Tools are stored at auth/tools/{tool_id} with "enabled": true, and can
        have capabilities granted to them via grant_capability_to_tool().
        Optional ``use_limit`` and ``expires_at`` are enforced by the backend
        across every tool write type. Client replay independently checks only
        STATE writes made while a limit is in force: its usage count is a
        STATE-visible lower bound, and expiry is an honest-server defense, not
        protection from a compromised server.

        Args:
            tool_id: Typed tool identifier (T_...)
            description: Optional description of the tool
            use_limit: Optional backend maximum number of successful writes across
                all write types
            expires_at: Optional absolute expiry timestamp in milliseconds

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If tool creation fails
        """
        if use_limit is not None and not _valid_tool_limit(use_limit):
            raise ValidationError("use_limit must be a non-negative safe integer")
        if expires_at is not None and not _valid_tool_expiry(expires_at):
            raise ValidationError("expires_at must be a finite timestamp in milliseconds")
        tool_data = {
            "tool_id": tool_id,
            "enabled": True,
        }
        if description:
            tool_data["description"] = description
        if use_limit is not None:
            tool_data["use_limit"] = use_limit
        if expires_at is not None:
            tool_data["expires_at"] = expires_at

        return self.set_plaintext_state(
            f"auth/tools/{tool_id}",
            json.dumps(tool_data),
        )

    def remove_user(self, user_id: str, purge: bool = False) -> MessageCreated:
        """
        Remove a user from the space by disabling them.

        Writes {"user_id": ..., "enabled": false} at auth/users/{user_id}
        instead of deleting the entry (AUDIT_2026_11 M9). A disabled user can't
        log in, write, or use their rights, and because the entry still
        exists, bringing them back is a modify: an invitation tool (which can
        only create users) can't re-admit them. To re-enable a user, call
        add_user() again, which needs modify rights on auth/users/{user_id}.

        Without purge, the user's rights and role grants stay in place (inert
        while they're disabled) and come back if they're re-enabled.

        Args:
            user_id: Typed user identifier (U_...)
            purge: Also delete the user's auth/users/{user_id}/rights/... and
                .../roles/... entries. The user is disabled first, so they are
                never active with their rights in place.

        Returns:
            MessageCreated for the write that disabled the user
        """
        return self._remove_member("users", user_id, purge)

    def remove_tool(self, tool_id: str, purge: bool = False) -> MessageCreated:
        """
        Remove a tool from the space by disabling it.

        Like remove_user(): writes {"tool_id": ..., "enabled": false} at
        auth/tools/{tool_id} instead of deleting it (AUDIT_2026_11 M9), so the
        tool can't act and can't be re-created with create rights alone.

        Args:
            tool_id: Typed tool identifier (T_...)
            purge: Also delete the tool's auth/tools/{tool_id}/rights/...
                entries, after disabling it.

        Returns:
            MessageCreated for the write that disabled the tool
        """
        return self._remove_member("tools", tool_id, purge)

    def _remove_member(self, kind: str, member_id: str, purge: bool) -> MessageCreated:
        """Disable auth/{kind}/{member_id}, then (if purge) delete its rights and role grants."""
        key = "user_id" if kind == "users" else "tool_id"
        disabled = self.set_plaintext_state(
            f"auth/{kind}/{member_id}",
            json.dumps({key: member_id, "enabled": False}),
        )
        if purge:
            view = (self.sync_state()).view()
            for prefix in (f"auth/{kind}/{member_id}/rights/", f"auth/{kind}/{member_id}/roles/"):
                for entry in view.list(prefix):
                    self.set_plaintext_state(entry.type, "")
        return disabled

    def grant_capability_to_role(
        self,
        role_name: str,
        cap_id: str,
        capability: dict,
    ) -> MessageCreated:
        """
        Grant a capability to a role.

        Capabilities are stored at auth/roles/{role_name}/rights/{cap_id}.

        Args:
            role_name: Name of the role to grant the capability to
            cap_id: Capability ID
            capability: Capability dict with 'op' and 'path' keys

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If capability creation fails
        """
        return self.set_plaintext_state(
            f"auth/roles/{role_name}/rights/{cap_id}",
            json.dumps(capability),
        )

    def assign_role_to_user(self, user_id: str, role_name: str) -> MessageCreated:
        """
        Assign a role to a user.

        Role assignments are stored at auth/users/{user_id}/roles/{role_name}.

        Args:
            user_id: Typed user identifier (U_...)
            role_name: Name of the role to assign

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If role assignment fails
        """
        assignment_data = {
            "user_id": user_id,
            "role_id": role_name,
        }

        return self.set_plaintext_state(
            f"auth/users/{user_id}/roles/{role_name}",
            json.dumps(assignment_data),
        )

    def grant_capability_to_user(
        self,
        user_id: str,
        cap_id: str,
        capability: dict,
    ) -> MessageCreated:
        """
        Grant a capability to a user.

        Capabilities are stored at auth/users/{user_id}/rights/{cap_id}.

        Args:
            user_id: Typed user identifier (U_...)
            cap_id: Capability ID
            capability: Capability dict with 'op' and 'path' keys

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If capability creation fails
        """
        return self.set_plaintext_state(
            f"auth/users/{user_id}/rights/{cap_id}",
            json.dumps(capability),
        )

    def grant_capability_to_tool(
        self,
        tool_id: str,
        cap_id: str,
        capability: dict,
    ) -> MessageCreated:
        """
        Grant a capability to a tool.

        Capabilities are stored at auth/tools/{tool_id}/rights/{cap_id}.

        Args:
            tool_id: Typed tool identifier (T_...)
            cap_id: Capability ID
            capability: Capability dict with 'op' and 'path' keys

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If capability creation fails
        """
        return self.set_plaintext_state(
            f"auth/tools/{tool_id}/rights/{cap_id}",
            json.dumps(capability),
        )

    def create_invitation(
        self,
        description: str | None = None,
        *,
        max_users: int = 1,
        expires_at: int | float | None = None,
    ) -> Ed25519KeyPair:
        """
        Create an expiring invitation tool for adding users to the space.

        Generates a new keypair, creates a tool entry for it, and grants
        the tool capabilities to create users and assign the "user" role.
        ``use_limit`` is ``2 * max_users``: one write for each user entry and
        one for each role grant. It is a total-write budget, not an exact user
        count or a person-level ban mechanism. The default expiry is 24 hours
        from creation; ``expires_at`` is an absolute milliseconds timestamp.

        Args:
            description: Optional description of the invitation
            max_users: Number of complete user/role pairs the budget allows
            expires_at: Optional absolute expiry timestamp in milliseconds

        Returns:
            Ed25519KeyPair for the invitation tool. The recipient will use this
            keypair to authenticate and add themselves to the space.

        Raises:
            ValidationError: If tool or capability creation fails
        """
        use_limit, expires_at = _invitation_limits(max_users, expires_at)
        keypair = generate_keypair()
        tool_id = keypair.to_tool_id()

        self.create_tool(
            tool_id,
            description=description,
            use_limit=use_limit,
            expires_at=expires_at,
        )
        self.grant_capability_to_tool(
            tool_id,
            "can_create_user",
            {"op": "create", "path": "state/auth/users/{any}"},
        )
        self.grant_capability_to_tool(
            tool_id,
            "can_grant_user_role",
            {"op": "create", "path": "state/auth/users/{any}/roles/user"},
        )

        return keypair

    # ============================================================
    # OPAQUE Password-Based Key Recovery
    # ============================================================

    def opaque_register(
        self,
        username: str,
        password: str,
        user_id: str | None = None,
        private_key: bytes | None = None,
    ) -> str:
        """
        Register OPAQUE credentials for password-based login.

        After registration, the user can recover their keypair and symmetric_root
        by logging in with their username and password using opaque_login().

        This method requires authentication (auto-authenticates if enabled).

        Uses the opaque_snake library for the OPAQUE protocol.

        Args:
            username: OPAQUE username (must be unique within the space)
            password: Password for future logins
            user_id: Typed identifier string (USER or TOOL) for the public key.
                If None, uses self.member_id.
            private_key: 32-byte Ed25519 private key matching user_id.
                If None, uses self.private_key.

        Returns:
            The username that was registered

        Raises:
            OpaqueNotEnabledError: If OPAQUE is not enabled for this space
            OpaqueError: If registration fails
            ValidationError: If username is registered by another user or user_id
                doesn't match private_key

        Example:
            # Register after being added to a space
            space = Space(space_id, member_id, private_key, symmetric_root, base_url)
            space.opaque_register("alice", "my-secure-password")

            # Register with a tool key
            space.opaque_register("tool-alice", "tool-password",
                                  user_id=tool_keypair.to_tool_id(),
                                  private_key=tool_keypair.private_key)

            # Later, recover credentials with password
            from reeeductio import opaque_login
            credentials = opaque_login(base_url, space_id, "alice", "my-secure-password")
        """
        # Import from our local opaque module which wraps opaque_snake
        import os
        from .opaque import opaque_register as _opaque_register

        # Use provided values or derive from self
        if user_id is None:
            user_id = self.member_id
        if private_key is None:
            private_key = self.private_key

        # Use the existing user_symmetric_key if present; otherwise generate a fresh
        # random key so that one is always stored in the credential blob and recovered
        # at the next opaque_login.
        user_symmetric_key = self.user_symmetric_key or os.urandom(32)

        return _opaque_register(
            client=self.client,
            space_id=self.space_id,
            username=username,
            password=password,
            user_id=user_id,
            private_key=private_key,
            symmetric_root=self.symmetric_root,
            user_symmetric_key=user_symmetric_key,
            head_provider=lambda: self.sync_state().head,
        )

    def change_opaque_password(
        self,
        username: str,
        new_password: str,
        user_id: str | None = None,
        private_key: bytes | None = None,
    ) -> str:
        """
        Change the password for an OPAQUE username this user registered.

        Re-registers ``username`` with ``new_password`` using this Space's keys
        (private key, symmetric_root and user_symmetric_key), replacing the
        stored record. Afterwards, opaque_login() with the new password
        recovers the same keys, and the old password no longer works.

        The server only allows this if the existing record was signed by
        ``user_id``; a username registered by someone else is rejected.
        Requires the ``cap_modify_opaque_user`` capability, which
        enable_opaque() grants to the ``opaque-user`` role.

        This method requires authentication (auto-authenticates if enabled).

        Args:
            username: Existing OPAQUE username
            new_password: The new password
            user_id: Typed identifier (USER or TOOL) that registered the username.
                If None, uses self.member_id.
            private_key: 32-byte Ed25519 private key matching user_id.
                If None, uses self.private_key.

        Returns:
            The username whose password was changed

        Raises:
            ValueError: If this Space has no user_symmetric_key (it is needed so
                the new record holds the same key as the old one)
            OpaqueNotEnabledError: If OPAQUE is not enabled for this space
            OpaqueError: If the protocol exchange fails
            ValidationError: If the username is registered by another user,
                user_id doesn't match private_key, or the update is rejected

        Example:
            credentials = opaque_login(base_url, space_id, "alice", "old-password")
            space = Space(space_id, credentials.keypair.to_user_id(),
                          credentials.keypair.private_key, credentials.symmetric_root,
                          base_url, user_symmetric_key=credentials.user_symmetric_key)
            space.change_opaque_password("alice", "new-password")
        """
        from .opaque import opaque_change_password as _opaque_change_password

        if user_id is None:
            user_id = self.member_id
        if private_key is None:
            private_key = self.private_key
        if self.user_symmetric_key is None:
            raise ValueError(
                "user_symmetric_key is required to change an OPAQUE password; "
                "without it the user's private key material would be replaced"
            )

        return _opaque_change_password(
            client=self.client,
            space_id=self.space_id,
            username=username,
            new_password=new_password,
            user_id=user_id,
            private_key=private_key,
            symmetric_root=self.symmetric_root,
            user_symmetric_key=self.user_symmetric_key,
            head_provider=lambda: self.sync_state().head,
        )

    def enable_opaque(self) -> dict[str, bool]:
        """
        Enable OPAQUE for this space.

        Sets up the OPAQUE server configuration and creates the opaque-user role
        with the necessary permissions. This must be called by an admin before
        users can register OPAQUE credentials.

        This method:
        1. Creates OPAQUE server setup if it doesn't exist (stored in data)
        2. Creates opaque-user role if it doesn't exist (stored in state)
        3. Adds CREATE capability for opaque/users/{any} if missing
        4. Adds MODIFY capability (must_be_owner) for opaque/users/{any} if
           missing, so users can change their own password

        Every step is idempotent, so re-running this on a space that was set up
        by an older version adds any missing capability.

        Returns:
            Dict with keys indicating what was created:
            - server_setup_created: True if new server setup was uploaded
            - role_created: True if opaque-user role was created
            - capability_created: True if CREATE capability was added
            - modify_capability_created: True if MODIFY capability was added

        Raises:
            ValidationError: If operation fails (usually due to insufficient permissions)

        Example:
            # As space admin, enable OPAQUE
            space = Space(space_id, member_id, private_key, symmetric_root, base_url)
            result = space.enable_opaque()
            if result["server_setup_created"]:
                print("OPAQUE server setup created")
        """
        from .opaque import (
            OPAQUE_SERVER_SETUP_PATH,
            OPAQUE_USER_ROLE_ID,
            OPAQUE_USER_CAP_ID,
            OPAQUE_USER_CAPABILITY,
            OPAQUE_USER_MODIFY_CAP_ID,
            OPAQUE_USER_MODIFY_CAPABILITY,
        )

        # Import OpaqueServer only after checking availability
        from opaque_snake import OpaqueServer

        result = {
            "server_setup_created": False,
            "role_created": False,
            "capability_created": False,
            "modify_capability_created": False,
        }

        # Step 1: Check/create OPAQUE server setup (stored in data store)
        try:
            self.get_plaintext_data(OPAQUE_SERVER_SETUP_PATH)
            # Server setup exists
        except NotFoundError:
            # Create new server setup
            server = OpaqueServer()
            setup_bytes = server.export_setup()
            self.set_plaintext_data(OPAQUE_SERVER_SETUP_PATH, setup_bytes)
            result["server_setup_created"] = True

        # Step 2: Check/create opaque-user role (stored in state)
        try:
            self.get_plaintext_state(f"auth/roles/{OPAQUE_USER_ROLE_ID}")
            # Role exists
        except NotFoundError:
            self.create_role(
                OPAQUE_USER_ROLE_ID,
                description="Role for users who can register OPAQUE credentials",
            )
            result["role_created"] = True

        # Step 3: Check/create CREATE capability for opaque/users/{any}
        cap_path = f"auth/roles/{OPAQUE_USER_ROLE_ID}/rights/{OPAQUE_USER_CAP_ID}"
        try:
            self.get_plaintext_state(cap_path)
            # Capability exists
        except NotFoundError:
            self.grant_capability_to_role(
                OPAQUE_USER_ROLE_ID,
                OPAQUE_USER_CAP_ID,
                dict(OPAQUE_USER_CAPABILITY),
            )
            result["capability_created"] = True

        # Step 4: Check/create MODIFY capability for opaque/users/{any}
        # (needed to overwrite one's own record when changing password)
        modify_cap_path = f"auth/roles/{OPAQUE_USER_ROLE_ID}/rights/{OPAQUE_USER_MODIFY_CAP_ID}"
        try:
            self.get_plaintext_state(modify_cap_path)
            # Capability exists
        except NotFoundError:
            self.grant_capability_to_role(
                OPAQUE_USER_ROLE_ID,
                OPAQUE_USER_MODIFY_CAP_ID,
                dict(OPAQUE_USER_MODIFY_CAPABILITY),
            )
            result["modify_capability_created"] = True

        return result


class AdminSpace(Space):
    """
    Client for interacting with the admin space to create new spaces.

    Extends Space with the ability to register new spaces in the admin space.
    The admin space is a special space that stores the registry of all spaces
    and their creators.

    Example:
        admin_space = AdminSpace(
            space_id=admin_space_id,
            member_id=user_keypair.to_user_id(),
            private_key=user_keypair.private_key,
            symmetric_root=admin_symmetric_root,
            base_url=base_url,
        )

        # Generate keypair for new space
        new_space_keypair = generate_keypair()

        # Register the space in the admin space
        admin_space.create_space(new_space_keypair)
    """

    def create_space(self, space_keypair: Ed25519KeyPair) -> str:
        """
        Create and register a new space in the admin space.

        This method:
        1. Derives the space_id from the space keypair's public key
        2. Creates a registration data structure with space_signature proving ownership
        3. Writes the registration to spaces/{space_id} in the admin space
        4. Indexes the space at users/{user_id}/spaces/{space_id}

        Args:
            space_keypair: Ed25519 keypair for the new space. The caller must
                          retain this keypair to access the space later.

        Returns:
            The space_id of the newly created space

        Raises:
            ValidationError: If space registration fails
        """
        from datetime import datetime, timezone

        from . import signatures
        from .crypto import encode_base64

        # Derive space_id from the space keypair
        space_id = space_keypair.to_space_id()

        # Get the member_id of the caller (who is creating the space)
        created_by = self.member_id

        # Get current timestamp in milliseconds
        created_at = int(datetime.now(timezone.utc).timestamp() * 1000)

        # Sign "reeeductio space-registration v1|{space_id}|{created_by}|{created_at}"
        # with the space's private key to prove ownership
        signature = signatures.sign(
            signatures.space_registration_signing_input(space_id, created_by, created_at),
            space_keypair.private_key,
        )
        space_signature = encode_base64(signature)

        # Create the registration data
        registration_data = {
            "space_id": space_id,
            "created_by": created_by,
            "created_at": created_at,
            "space_signature": space_signature,
        }

        # Write to spaces/{space_id} in the admin space
        self.set_plaintext_state(f"spaces/{space_id}", json.dumps(registration_data))

        # Index the space at users/{user_id}/spaces/{space_id}
        index_data = {"space_id": space_id}
        self.set_plaintext_state(f"users/{created_by}/spaces/{space_id}", json.dumps(index_data))

        return space_id


class AdminClient:
    """
    Admin client for authenticating to the admin space and getting its ID.

    This client provides a simple way to authenticate against the admin space
    without knowing its ID in advance. Once authenticated, use get_space_id()
    to obtain the admin space ID, then use a regular Space client to perform
    admin operations.

    Example:
        # Authenticate and get admin space ID
        admin = AdminClient(keypair, base_url)
        admin_space_id = admin.get_space_id()

        # Use regular Space client for admin operations
        space = Space(
            space_id=admin_space_id,
            member_id=keypair.to_user_id(),
            private_key=keypair.private_key,
            symmetric_root=admin_symmetric_root,
            base_url=base_url,
        )

        # Perform admin operations using standard state API
        space.add_user(new_user_id)

    Attributes:
        keypair: Ed25519 key pair for authentication and signing
        base_url: Base URL of the reeeductio server
    """

    def __init__(
        self,
        keypair: Ed25519KeyPair,
        base_url: str = "http://localhost:8000",
        auto_authenticate: bool = True,
    ):
        """
        Initialize AdminClient.

        Args:
            keypair: Ed25519 key pair for authentication and signing
            base_url: Base URL of the reeeductio server
            auto_authenticate: Whether to authenticate automatically on first request
        """
        self.keypair = keypair
        self.base_url = base_url
        self._auto_authenticate = auto_authenticate

        self._token: str | None = None
        self._token_expires_at: int | None = None
        self._client: httpx.Client | None = None

        # The server keeps one outstanding challenge per member, so concurrent
        # handshakes would invalidate each other. See AuthSession.
        self._auth_lock = threading.Lock()

    def __enter__(self):
        """Context manager entry."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """Context manager exit - close client."""
        self.close()

    def close(self):
        """Close the HTTP client."""
        if self._client:
            self._client.close()
            self._client = None

    @property
    def is_authenticated(self) -> bool:
        """Check if session has a valid token."""
        from datetime import datetime, timezone

        if not self._token:
            return False

        if self._token_expires_at:
            # Check if token is expired (with 60s buffer)
            now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
            return now_ms < (self._token_expires_at - 60_000)

        return True

    @property
    def token(self) -> str | None:
        """Get the current JWT token, if authenticated."""
        return self._token

    def authenticate(self) -> str:
        """
        Perform challenge-response authentication against the admin space.

        Concurrent callers are serialized so they cannot invalidate each
        other's challenge.

        Returns:
            JWT bearer token

        Raises:
            AuthenticationError: If authentication fails
        """
        with self._auth_lock:
            return self._authenticate_locked()

    def _authenticate_locked(self) -> str:
        """Run the admin handshake. Caller must hold ``_auth_lock``."""
        from .auth import sign_admin_challenge
        from .crypto import encode_base64
        from .exceptions import AuthenticationError

        with httpx.Client(base_url=self.base_url) as client:
            # Step 1: Request challenge from admin endpoint
            try:
                response = client.post(
                    "/admin/auth/challenge",
                    json={"public_key": self.keypair.to_user_id()},
                )
                response.raise_for_status()
                challenge_data = response.json()
            except httpx.HTTPStatusError as e:
                raise AuthenticationError(f"Failed to get admin challenge: {e.response.text}") from e
            except Exception as e:
                raise AuthenticationError(f"Failed to get admin challenge: {e}") from e

            # Step 2: Check the challenge's format and sign the labelled auth input
            signature = sign_admin_challenge(challenge_data, self.keypair.to_user_id(), self.keypair.private_key)

            # Step 3: Verify signature and get token
            try:
                response = client.post(
                    "/admin/auth/verify",
                    json={
                        "public_key": self.keypair.to_user_id(),
                        "signature": encode_base64(signature),
                        "challenge": challenge_data["challenge"],
                    },
                )
                response.raise_for_status()
                token_data = response.json()
            except httpx.HTTPStatusError as e:
                raise AuthenticationError(f"Admin authentication failed: {e.response.text}") from e
            except Exception as e:
                raise AuthenticationError(f"Admin authentication failed: {e}") from e

            # Store token and expiration
            self._token = token_data["token"]
            self._token_expires_at = token_data["expires_at"]

            return self._token

    def _ensure_authenticated(self) -> str:
        """
        Ensure we have a valid token.

        Returns:
            Valid JWT bearer token

        Raises:
            AuthenticationError: If authentication fails
        """
        if self.is_authenticated and self._token is not None:
            return self._token

        with self._auth_lock:
            # A concurrent caller may have authenticated while we waited.
            if self.is_authenticated and self._token is not None:
                return self._token

            return self._authenticate_locked()

    @property
    def client(self) -> httpx.Client:
        """
        Get authenticated HTTP client.

        Returns:
            Authenticated httpx.Client

        Raises:
            AuthenticationError: If authentication fails
        """
        if self._auto_authenticate:
            self._ensure_authenticated()
        elif not self._token:
            raise ValueError("Not authenticated. Call authenticate() or set auto_authenticate=True")

        if not self._client:
            self._client = httpx.Client(
                base_url=self.base_url,
                auth=_BearerAuth(lambda: self._token),
            )

        return self._client

    def get_space_id(self) -> str:
        """
        Get the admin space ID.

        This allows you to use a regular Space client with the admin space ID
        to perform admin operations through the standard state and message endpoints.

        Returns:
            The admin space ID (44-char base64)

        Raises:
            AuthenticationError: If not authenticated or token is invalid
        """
        from .exceptions import AuthenticationError

        try:
            response = self.client.get("/admin/space")
            response.raise_for_status()
            return response.json()["space_id"]
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 401:
                raise AuthenticationError(f"Authentication required: {e.response.text}") from e
            raise AuthenticationError(f"Failed to get admin space ID: {e.response.text}") from e

    def delete_blob(self, blob_id: str) -> None:
        """
        Delete a blob directly from the server's blob storage.

        This is an admin operation that bypasses normal space-scoped blob deletion,
        allowing removal of orphaned or problematic blobs. Blobs are stored separately
        from space state and cannot be deleted through the regular state API.

        Args:
            blob_id: Typed blob identifier (44-char base64)

        Raises:
            NotFoundError: If blob not found
            AuthorizationError: If caller lacks admin permissions
        """
        from .exceptions import AuthorizationError, NotFoundError, ValidationError

        try:
            response = self.client.delete(f"/admin/blobs/{blob_id}")
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                raise NotFoundError(f"Blob not found: {blob_id}") from e
            elif e.response.status_code == 403:
                raise AuthorizationError(f"Permission denied: {e.response.text}") from e
            elif e.response.status_code == 401:
                raise AuthorizationError(f"Authentication required: {e.response.text}") from e
            raise ValidationError(f"Failed to delete blob: {e.response.text}") from e


class AsyncAdminClient:
    """
    Async admin client for authenticating to the admin space and getting its ID.

    This client provides an async way to authenticate against the admin space
    without knowing its ID in advance. Once authenticated, use get_space_id()
    to obtain the admin space ID, then use a regular AsyncSpace client to perform
    admin operations.

    Attributes:
        keypair: Ed25519 key pair for authentication and signing
        base_url: Base URL of the reeeductio server
    """

    def __init__(
        self,
        keypair: Ed25519KeyPair,
        base_url: str = "http://localhost:8000",
        auto_authenticate: bool = True,
    ):
        """
        Initialize AsyncAdminClient.

        Args:
            keypair: Ed25519 key pair for authentication and signing
            base_url: Base URL of the reeeductio server
            auto_authenticate: Whether to authenticate automatically on first request
        """
        self.keypair = keypair
        self.base_url = base_url
        self._auto_authenticate = auto_authenticate

        self._token: str | None = None
        self._token_expires_at: int | None = None
        self._client: httpx.AsyncClient | None = None

        # Created lazily so the client is not bound to an event loop at
        # construction time. See `_get_auth_lock`.
        self._auth_lock: asyncio.Lock | None = None

    def _get_auth_lock(self) -> asyncio.Lock:
        """Get the auth lock, creating it on first use."""
        if self._auth_lock is None:
            self._auth_lock = asyncio.Lock()
        return self._auth_lock

    async def __aenter__(self):
        """Async context manager entry."""
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit - close client."""
        await self.close()

    async def close(self):
        """Close the async HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    @property
    def is_authenticated(self) -> bool:
        """Check if session has a valid token."""
        from datetime import datetime, timezone

        if not self._token:
            return False

        if self._token_expires_at:
            now_ms = int(datetime.now(timezone.utc).timestamp() * 1000)
            return now_ms < (self._token_expires_at - 60_000)

        return True

    @property
    def token(self) -> str | None:
        """Get the current JWT token, if authenticated."""
        return self._token

    async def authenticate(self) -> str:
        """
        Perform challenge-response authentication against the admin space.

        Concurrent callers are serialized so they cannot invalidate each
        other's challenge.

        Returns:
            JWT bearer token

        Raises:
            AuthenticationError: If authentication fails
        """
        async with self._get_auth_lock():
            return await self._authenticate_locked()

    async def _authenticate_locked(self) -> str:
        """Run the admin handshake. Caller must hold the auth lock."""
        from .auth import sign_admin_challenge
        from .crypto import encode_base64
        from .exceptions import AuthenticationError

        async with httpx.AsyncClient(base_url=self.base_url) as client:
            # Step 1: Request challenge
            try:
                response = await client.post(
                    "/admin/auth/challenge",
                    json={"public_key": self.keypair.to_user_id()},
                )
                response.raise_for_status()
                challenge_data = response.json()
            except httpx.HTTPStatusError as e:
                raise AuthenticationError(f"Failed to get admin challenge: {e.response.text}") from e
            except Exception as e:
                raise AuthenticationError(f"Failed to get admin challenge: {e}") from e

            # Step 2: Check the challenge's format and sign the labelled auth input
            signature = sign_admin_challenge(challenge_data, self.keypair.to_user_id(), self.keypair.private_key)

            # Step 3: Verify signature and get token
            try:
                response = await client.post(
                    "/admin/auth/verify",
                    json={
                        "public_key": self.keypair.to_user_id(),
                        "signature": encode_base64(signature),
                        "challenge": challenge_data["challenge"],
                    },
                )
                response.raise_for_status()
                token_data = response.json()
            except httpx.HTTPStatusError as e:
                raise AuthenticationError(f"Admin authentication failed: {e.response.text}") from e
            except Exception as e:
                raise AuthenticationError(f"Admin authentication failed: {e}") from e

            self._token = token_data["token"]
            self._token_expires_at = token_data["expires_at"]

            return self._token

    async def _ensure_authenticated(self) -> str:
        """Ensure we have a valid token."""
        if self.is_authenticated and self._token is not None:
            return self._token

        async with self._get_auth_lock():
            # A concurrent caller may have authenticated while we waited.
            if self.is_authenticated and self._token is not None:
                return self._token

            return await self._authenticate_locked()

    async def get_client(self) -> httpx.AsyncClient:
        """
        Get authenticated async HTTP client.

        Returns:
            Authenticated httpx.AsyncClient

        Raises:
            AuthenticationError: If authentication fails
        """
        if self._auto_authenticate:
            await self._ensure_authenticated()
        elif not self._token:
            raise ValueError("Not authenticated. Call authenticate() or set auto_authenticate=True")

        if not self._client:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                auth=_BearerAuth(lambda: self._token),
            )

        return self._client

    async def get_space_id(self) -> str:
        """
        Get the admin space ID.

        This allows you to use a regular AsyncSpace client with the admin space ID
        to perform admin operations through the standard state and message endpoints.

        Returns:
            The admin space ID (44-char base64)

        Raises:
            AuthenticationError: If not authenticated or token is invalid
        """
        from .exceptions import AuthenticationError

        client = await self.get_client()
        try:
            response = await client.get("/admin/space")
            response.raise_for_status()
            return response.json()["space_id"]
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 401:
                raise AuthenticationError(f"Authentication required: {e.response.text}") from e
            raise AuthenticationError(f"Failed to get admin space ID: {e.response.text}") from e

    async def delete_blob(self, blob_id: str) -> None:
        """
        Delete a blob directly from the server's blob storage.

        This is an admin operation that bypasses normal space-scoped blob deletion,
        allowing removal of orphaned or problematic blobs.

        Args:
            blob_id: Typed blob identifier (44-char base64)

        Raises:
            NotFoundError: If blob not found
            AuthorizationError: If caller lacks admin permissions
        """
        from .exceptions import AuthorizationError, NotFoundError, ValidationError

        client = await self.get_client()
        try:
            response = await client.delete(f"/admin/blobs/{blob_id}")
            response.raise_for_status()
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                raise NotFoundError(f"Blob not found: {blob_id}") from e
            elif e.response.status_code == 403:
                raise AuthorizationError(f"Permission denied: {e.response.text}") from e
            elif e.response.status_code == 401:
                raise AuthorizationError(f"Authentication required: {e.response.text}") from e
            raise ValidationError(f"Failed to delete blob: {e.response.text}") from e


class AsyncSpace:
    """
    Async client for interacting with a reeeductio space.

    Provides WebSocket streaming and async HTTP operations.

    Attributes:
        space_id: Typed space identifier
        member_id: Typed member identifier (U_... for users, T_... for tools)
        private_key: Raw 32-byte Ed25519 private key
        symmetric_root: 256-bit root key for HKDF derivation
        user_symmetric_key: Optional 256-bit user-private key (not shared with space)
        message_key: Derived key for message encryption (32 bytes)
        state_key: Derived key for state encryption (32 bytes)
        data_key: Derived key for data encryption (32 bytes)
        user_message_key: User-private message key (None if no user_symmetric_key)
        user_data_key: User-private data key (None if no user_symmetric_key)
        base_url: Base URL of the reeeductio server
        auth: Async authentication session manager
    """

    def __init__(
        self,
        space_id: str,
        member_id: str,
        private_key: bytes,
        symmetric_root: bytes,
        base_url: str = "http://localhost:8000",
        auto_authenticate: bool = True,
        local_store: LocalMessageStore | None = None,
        user_symmetric_key: bytes | None = None,
    ):
        """
        Initialize AsyncSpace client.

        Args:
            space_id: Typed space identifier (44-char base64)
            member_id: Typed member identifier (U_... for users, T_... for tools)
            private_key: Raw 32-byte Ed25519 private key for authentication and signing
            symmetric_root: 256-bit (32-byte) root key for HKDF key derivation
            base_url: Base URL of the reeeductio server
            auto_authenticate: Whether to authenticate automatically on first request
            local_store: Optional local message store for caching. When provided,
                messages are cached locally and retrieved from cache when available.
            user_symmetric_key: Optional 256-bit (32-byte) user-private key for
                encrypting data that is confidential against other space members.
                When provided, used to derive user_message_key and user_data_key
                for user-private encryption.

        Raises:
            ValueError: If symmetric_root is not exactly 32 bytes
            ValueError: If user_symmetric_key is provided but not exactly 32 bytes
        """
        if len(symmetric_root) != 32:
            raise ValueError(f"symmetric_root must be exactly 32 bytes, got {len(symmetric_root)}")
        if user_symmetric_key is not None and len(user_symmetric_key) != 32:
            raise ValueError(f"user_symmetric_key must be exactly 32 bytes, got {len(user_symmetric_key)}")

        self.space_id = space_id
        self.member_id = member_id
        self.private_key = private_key
        self.symmetric_root = symmetric_root
        self.user_symmetric_key = user_symmetric_key
        self.base_url = base_url
        self._auto_authenticate = auto_authenticate
        self._local_store = local_store

        # Derive encryption keys from symmetric_root using HKDF
        self.message_key = derive_key(symmetric_root, f"message key | {space_id}")
        self.data_key = derive_key(symmetric_root, f"data key | {space_id}")
        self.state_key = derive_key(self.message_key, "topic key | state")

        # Derive user-private encryption keys if a user_symmetric_key was provided.
        # These are confidential against other space members (including admins) because
        # user_symmetric_key is not shared with the space.
        if user_symmetric_key is not None:
            self.user_message_key: bytes | None = derive_key(user_symmetric_key, f"user message key | {space_id}")
            self.user_data_key: bytes | None = derive_key(user_symmetric_key, f"user data key | {space_id}")
        else:
            self.user_message_key = None
            self.user_data_key = None

        # Create async authentication session
        self.auth = AsyncAuthSession(
            space_id=space_id,
            public_key_typed=member_id,
            private_key=private_key,
            base_url=base_url,
        )

        self._client: httpx.AsyncClient | None = None
        # Verified state, replayed from the start of the state chain (see sync_state)
        self._state_replay: StateReplay | None = None
        # Verified state and client-lifetime topic anchors share one Space-lifetime lock.
        self._stream_state = AsyncStreamState()

    async def __aenter__(self):
        """Async context manager entry."""
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        """Async context manager exit - close client."""
        await self.close()

    async def close(self):
        """Close the async HTTP client."""
        if self._client:
            await self._client.aclose()
            self._client = None

    async def get_client(self) -> httpx.AsyncClient:
        """
        Get authenticated async HTTP client, ensuring valid authentication.

        Returns:
            Authenticated httpx.AsyncClient

        Raises:
            AuthenticationError: If authentication fails
        """
        if self._auto_authenticate:
            await self.auth.ensure_authenticated()
        elif not self.auth.token:
            raise ValueError("Not authenticated. Call authenticate() or set auto_authenticate=True")

        if not self._client:
            self._client = httpx.AsyncClient(
                base_url=self.base_url,
                auth=_BearerAuth(lambda: self.auth.token),
            )

        return self._client

    async def authenticate(self) -> str:
        """
        Perform authentication.

        Returns:
            JWT bearer token
        """
        return await self.auth.authenticate()

    # ============================================================
    # WebSocket Streaming
    # ============================================================

    def _get_websocket_url(self) -> str:
        """Convert HTTP base URL to WebSocket URL."""
        ws_url = self.base_url.replace("http://", "ws://").replace("https://", "wss://")
        return f"{ws_url}/spaces/{self.space_id}/stream"

    @asynccontextmanager
    async def connect(self) -> AsyncIterator[ClientConnection]:
        """
        Connect to the space's WebSocket stream.

        Yields a WebSocket connection that receives real-time messages.

        Usage:
            async with space.connect() as ws:
                async for message in ws:
                    data = json.loads(message)
                    print(data)

        Yields:
            WebSocket connection

        Raises:
            StreamError: If connection fails
            AuthenticationError: If authentication fails
        """
        token = await self.auth.ensure_authenticated()
        ws_url = f"{self._get_websocket_url()}?token={token}"

        try:
            async with websockets.connect(ws_url) as ws:
                yield ws
        except websockets.ConnectionClosedError as e:
            raise StreamError(f"WebSocket connection closed: {e}") from e
        except Exception as e:
            raise StreamError(f"WebSocket error: {e}") from e

    async def stream(self, include_pings: bool = False) -> AsyncIterator[dict[str, Any]]:
        """Yield unverified dictionaries from one async WebSocket connection.

        Message dictionaries include ``message_hash``, ``topic_id``, ``type``,
        ``data``, ``sender``, ``signature``, ``server_timestamp`` and the signed
        ``prev_hash`` and ``state_head`` anchors. This raw transport method does
        not verify those anchors, authorize senders, or cache anything; use
        :meth:`stream_messages` for those checks. Ping control frames are filtered
        unless ``include_pings`` is true, and non-JSON control frames are ignored.
        A JSON frame that is not an object is malformed and raises StreamError.
        Normal closure ends iteration; abnormal closure and transport failures
        raise StreamError.

        Example:
            async for msg in space.stream():
                print(f"New message in {msg['topic_id']}: {msg['message_hash']}")
        """
        async with self.connect() as ws:
            async for raw_message in ws:
                try:
                    data = json.loads(raw_message)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    # Handle non-JSON messages (like "pong").
                    continue
                if not isinstance(data, dict):
                    raise StreamError("WebSocket frame must contain a JSON object")
                if data.get("type") == "ping" and not include_pings:
                    continue
                yield data

    async def stream_messages(self) -> AsyncIterator[Message]:
        """Verify, authorize, chain-check and cache one async live stream.

        Every message's hash, signature, ``prev_hash`` topic anchor and signed
        ``state_head`` are checked before it is yielded. ``prev_hash`` must extend
        the client-lifetime topic head, reconciling the durable cache and filling
        gaps by hash; missed messages are yielded first. ``state_head`` selects
        the verified state view used for authorization, including historical
        heads. State messages additionally require ``state_head == prev_hash``.

        Each arrival synchronizes an isolated candidate through the same verified
        ``sync_state`` path. Only after all checks pass is that candidate committed
        to verified memory and the local state cache; state messages never use
        ordinary topic-cache writes. Authorized non-state messages may then be
        cached. Rejection advances no state, cache or mark, and ends the stream.
        A connection-epoch high-water mark rejects old outer live arrivals, never
        REST history or gap fills.

        Yields:
            Verified Message objects, not pings or other control messages.

        Raises:
            StreamError: If connection fails or is lost
            AuthenticationError: If authentication fails
            ChainError: If a hash/anchor is wrong or the topic chain does not extend
            SignatureError: If a message's signature is invalid
            UnauthorizedWriteError: If a message's sender wasn't allowed at state_head

        Example:
            async for msg in space.stream_messages():
                print(f"Message {msg.message_hash} from {msg.sender}")
        """
        stream_state = await self._new_stream_state()
        async for data in self.stream(include_pings=False):
            if "message_hash" not in data:
                continue
            # Serialize verification, gap fetches, authorization and every commit
            # with the client-lifetime lock. Yield only after releasing it.
            async with stream_state.lock:
                msg = messages.message_from_dict(data)
                verify_message(self.space_id, msg)
                replay, anchor = self._state_candidate()
                await self._sync_state_candidate(replay)

                if msg.topic_id == "state":
                    # authorize_message requires the verified chain entry and
                    # rejects any change to its unsigned transport timestamp.
                    authorize_message(replay, msg)
                    stream_state.watermark.check(msg)
                    self._commit_state(replay, anchor)
                    stream_state.watermark.advance(msg)
                    outgoing = [msg]
                else:
                    step = await self._run_plan(
                        msg.topic_id,
                        topic_cache.stream_step(self._local_store, self.space_id, stream_state.heads, msg),
                    )
                    _authorize_stream_step(replay, step)
                    # The outer live message alone is watermark-checked. REST gap
                    # fills are exempt. Within the single-active-writer store
                    # boundary, nothing is committed if this raises.
                    stream_state.watermark.check(msg)
                    self._commit_state(replay, anchor)
                    _commit_stream_step_locked(
                        self._local_store, self.space_id, stream_state.heads, msg.topic_id, step
                    )
                    stream_state.watermark.advance(msg)
                    outgoing = step.messages

            for accepted in outgoing:
                yield accepted

    async def _new_stream_state(self) -> AsyncStreamState:
        """Reuse client-lifetime heads; reset only the mark after verified sync."""
        state = self._stream_state
        async with state.lock:
            await self._sync_state_locked()
            state.watermark.reset()
        return state

    # ============================================================
    # Async Message Operations
    # ============================================================

    async def get_messages(
        self,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
        use_cache: bool = True,
        validate_chain: bool = True,
    ) -> list[Message]:
        """Async version of Space.get_messages: messages verified, chain-checked and authorized."""
        messages.require_valid_topic_id(topic_id)
        if topic_id == "state":
            return (await self.sync_state()).messages_in_range(from_timestamp, to_timestamp, limit)
        store = self._local_store
        if not use_cache or store is None or not validate_chain or topic_cache.is_reverse(from_timestamp, to_timestamp):
            msgs = await self._fetch_messages_from_server(topic_id, from_timestamp, to_timestamp, limit)
            if validate_chain:
                msgs = topic_cache.check_chain(msgs, topic_id, from_timestamp, to_timestamp)
            await self._authorize_messages(msgs)
            return msgs

        async with self._stream_state.lock:
            read = await self._run_plan(
                topic_id,
                topic_cache.read_cached(
                    store, self.space_id, topic_id, from_timestamp, to_timestamp, limit, self._stream_state.heads
                ),
            )
            # Authorize before caching, so nothing unauthorized is ever stored.
            await self._authorize_messages_locked(read.authorization_messages)
            _commit_topic_read_locked(store, self.space_id, self._stream_state.heads, topic_id, read)
            return read.messages

    async def _authorize_messages(self, msgs: list[Message]) -> None:
        """Check each message's sender against the verified state."""
        if msgs:
            replay = await self.sync_state()
            for msg in msgs:
                authorize_message(replay, msg)

    async def _authorize_messages_locked(self, msgs: list[Message]) -> None:
        """Authorize while the caller holds the Space lock, without reacquiring it."""
        if msgs:
            replay = await self._sync_state_locked()
            for msg in msgs:
                authorize_message(replay, msg)

    async def _run_plan(self, topic_id: str, plan: topic_cache.Plan[_T]) -> _T:
        """Run a topic_cache plan, answering its requests from the server."""
        try:
            request = next(plan)
            while True:
                request = plan.send(await self._answer_request(topic_id, request))
        except StopIteration as done:
            return done.value

    async def _answer_request(self, topic_id: str, request: topic_cache.Request) -> topic_cache.Reply:
        if isinstance(request, topic_cache.ListRequest):
            return await self._fetch_messages_from_server(
                topic_id, request.from_timestamp, request.to_timestamp, request.limit
            )
        return await self._fetch_message_by_hash(topic_id, request.message_hash)

    async def _fetch_message_by_hash(self, topic_id: str, message_hash: str) -> Message | None:
        """Fetch and verify a single message by hash. Returns None if the server has no such message."""
        client = await self.get_client()
        return await messages.get_message_async(
            client, self.space_id, topic_id, message_hash, none_on_http_error=True
        )

    async def _fetch_messages_from_server(
        self,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
    ) -> list[Message]:
        """Fetch messages directly from server without caching, verifying each one."""
        client = await self.get_client()
        return await messages.get_messages_async(
            client=client,
            space_id=self.space_id,
            topic_id=topic_id,
            from_timestamp=from_timestamp,
            to_timestamp=to_timestamp,
            limit=limit,
        )

    async def get_message(self, topic_id: str, message_hash: str, use_cache: bool = True) -> Message:
        """Async version of Space.get_message: one message, verified and authorized against verified state."""
        messages.require_valid_topic_id(topic_id)
        if topic_id == "state":
            replay = await self.sync_state()
            verified = replay.get_message(message_hash)
            if verified is not None:
                return verified

        store = self._local_store if use_cache and topic_id != "state" else None
        if store is None:
            # Fetch from server; hash, signature and topic are verified.
            client = await self.get_client()
            message = await messages.get_message_async(client, self.space_id, topic_id, message_hash)
            assert message is not None
            authorize_message(await self.sync_state(), message)
            return message

        async with self._stream_state.lock:
            message = store.get_message(self.space_id, topic_id, message_hash)
            if message is None:
                client = await self.get_client()
                message = await messages.get_message_async(client, self.space_id, topic_id, message_hash)
                assert message is not None
            read = await self._run_plan(
                topic_id, topic_cache.message_step(store, self.space_id, self._stream_state.heads, message)
            )
            await self._authorize_messages_locked(read.authorization_messages)
            _commit_topic_read_locked(store, self.space_id, self._stream_state.heads, topic_id, read)
            return message

    async def post_message(
        self,
        topic_id: str,
        msg_type: str,
        data: bytes,
        prev_hash: PrevHash = APPEND,
    ) -> MessageCreated:
        """
        Post a message to a topic.

        Args:
            topic_id: Topic identifier
            msg_type: Message type/category
            data: Message data (will be base64-encoded)
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.

        Returns:
            MessageCreated with message_hash and server_timestamp
        """
        async def write(prev: str | None, state_head: str | None) -> MessageCreated:
            client = await self.get_client()
            return await messages.post_message_async(
                client=client,
                space_id=self.space_id,
                topic_id=topic_id,
                msg_type=msg_type,
                data=data,
                prev_hash=prev,
                sender_public_key_typed=self.member_id,
                sender_private_key=self.private_key,
                state_head=state_head,
            )

        messages.require_valid_message_type(msg_type)
        return await self._write_to_chain(topic_id, prev_hash, write)

    def derive_topic_key(self, topic_id: str) -> bytes:
        """
        Derive the encryption key for a topic.

        Args:
            topic_id: Topic identifier

        Returns:
            32-byte AES-256 topic key
        """
        return derive_key(self.message_key, f"topic key | {topic_id}")

    async def post_encrypted_message(
        self,
        topic_id: str,
        msg_type: str,
        data: bytes,
        prev_hash: PrevHash = APPEND,
    ) -> MessageCreated:
        """
        Encrypt and post a message to a topic.

        Encrypts the plaintext with the derived key for the given topic,
        then posts the ciphertext.

        Args:
            topic_id: Topic identifier
            msg_type: Message type/category
            data: Plaintext message data to encrypt
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.

        Returns:
            MessageCreated with message_hash and server_timestamp
        """
        topic_key = self.derive_topic_key(topic_id)
        encrypted = encrypt_aes_gcm(data, topic_key, message_aad(self.space_id, topic_id, msg_type, self.member_id))
        return await self.post_message(topic_id, msg_type, encrypted, prev_hash)

    def decrypt_message_data(self, msg: Message, topic_id: str) -> bytes:
        """
        Decrypt the data payload of an encrypted message.

        Derives the topic key and decrypts the message's base64-encoded data.

        Args:
            msg: Message with encrypted data payload
            topic_id: Topic identifier used to derive the decryption key

        Returns:
            Decrypted plaintext bytes
        """
        topic_key = self.derive_topic_key(topic_id)
        return messages.decrypt_message_data(
            msg, topic_key, message_aad(self.space_id, topic_id, msg.type, msg.sender)
        )

    # ============================================================
    # Async State Operations
    # ============================================================

    # Messages fetched per request while replaying the state chain
    _STATE_PAGE = 1000

    async def sync_state(self) -> StateReplay:
        """
        Async version of Space.sync_state. Bring the verified state up to date with the server.

        The first call replays the state chain from its start (or from the
        local store, if there is one), checking every state change against
        the state just before it. Later calls fetch and check only new
        messages. A server whose chain no longer extends what this client has
        already seen is caught here (fork or rollback).

        Fork anchor: the local store's head row for the state topic, the
        newest state message this client has verified. The cached chain is
        rebuilt from it by following prev_hash, never by timestamp. Each fetch
        starts at the verified head's timestamp, and the server must send the
        head back first, so a chain that dropped or replaced it is caught even
        when nothing new has been added. Only this method writes the state
        topic to the local store, after the whole sync has been checked.

        Returns:
            The verified state replay

        Raises:
            ChainError: If the chain forks, rolls back or fails hash checks
            SignatureError: If a state message's signature is invalid
            UnauthorizedWriteError: If a state change wasn't allowed
        """
        async with self._stream_state.lock:
            return await self._sync_state_locked()

    async def _sync_state_locked(self) -> StateReplay:
        """Synchronize and commit while the caller holds the Space-lifetime lock."""
        replay, anchor = self._state_candidate()
        await self._sync_state_candidate(replay)
        return self._commit_state(replay, anchor)

    def _state_candidate(self) -> tuple[StateReplay, ChainHead | None]:
        """Build an isolated replay without advancing memory or the local store."""
        store = self._local_store
        anchor = store.get_head(self.space_id, "state") if store is not None else None
        if self._state_replay is not None:
            return self._state_replay.copy(), anchor
        replay = StateReplay(self.space_id)
        if store is not None:
            # Empty if the cache doesn't reach back to the start; then the server replays it all.
            for msg in topic_cache.cached_chain(store, self.space_id, "state"):
                replay.apply(msg)
        return replay, anchor

    async def _sync_state_candidate(self, replay: StateReplay) -> None:
        """Fetch and verify new state into an isolated candidate replay."""
        while True:
            head_ts = replay.head_timestamp
            batch = await self._fetch_messages_from_server(
                "state", head_ts if head_ts is not None else 0, None, self._STATE_PAGE
            )
            for msg in self._new_state_messages(replay, batch):
                replay.apply(msg)
            if len(batch) < self._STATE_PAGE:
                break

    def _commit_state(self, replay: StateReplay, anchor: ChainHead | None) -> StateReplay:
        """Atomically publish a fully verified candidate to memory and the cache."""
        self._check_cached_state_head(replay, anchor)
        if self._local_store is not None:
            self._store_state(replay, anchor)
        self._state_replay = replay
        return replay

    def _new_state_messages(self, replay: StateReplay, batch: list[Message]) -> list[Message]:
        """
        A page fetched from the verified head's timestamp, minus the head itself.

        The server must send the head back first: if it doesn't, the head
        isn't in its chain any more.
        """
        batch = sorted(batch, key=lambda m: m.server_timestamp)
        if replay.head is None:
            return batch
        if not batch or batch[0].message_hash != replay.head:
            raise ChainError(
                f"State message {replay.head}, already verified, isn't in the server's state chain: "
                "the chain has forked or been rolled back"
            )
        if batch[0].server_timestamp != replay.head_timestamp:
            raise ChainError(f"The server changed the timestamp of state message {replay.head}")
        return batch[1:]

    def _store_state(self, replay: StateReplay, anchor: ChainHead | None) -> None:
        """Cache the verified state messages after the anchor; the store's head follows them."""
        assert self._local_store is not None
        start = 0
        if anchor is not None:
            anchored = replay.view_at_head(anchor.message_hash)
            assert anchored is not None  # checked by _check_cached_state_head
            start = anchored.position + 1
        self._local_store.put_messages(self.space_id, replay.messages[start:])

    def _check_cached_state_head(self, replay: StateReplay, cached: ChainHead | None) -> None:
        """
        The newest state message this client had verified must be in the verified chain.

        Catches a server that dropped or rewrote the end of the chain, even when
        the local store has gaps and the replay had to start from the server.
        """
        if cached is not None and not replay.contains(cached.message_hash):
            raise ChainError(
                f"State message {cached.message_hash}, seen earlier, isn't in the server's state chain: "
                "the chain has forked or been rolled back"
            )

    async def _verified_state(self, path: str) -> Message:
        msg = (await self.sync_state()).get(path)
        if msg is None:
            raise NotFoundError(f"No state found at path: {path}")
        return msg

    async def get_plaintext_state(self, path: str) -> str:
        """
        Get current state value at path, from verified state (see sync_state).

        Raises:
            NotFoundError: If there's no value at this path (never set, or deleted)
        """
        message = await self._verified_state(path)
        return base64.b64decode(message.data).decode("utf-8")

    async def get_encrypted_state(self, path: str, key: bytes | None = None) -> str:
        """
        Get encrypted state value at path and decrypt it.

        Args:
            path: State path
            key: Decryption key. Defaults to self.state_key if not provided.

        Returns:
            Decrypted plaintext string
        """
        message = await self._verified_state(path)
        encrypted_bytes = base64.b64decode(message.data)
        plaintext_bytes = decrypt_aes_gcm(
            encrypted_bytes,
            key if key is not None else self.state_key,
            message_aad(self.space_id, "state", path, message.sender),
        )
        return plaintext_bytes.decode("utf-8")

    async def set_plaintext_state(self, path: str, data: str, prev_hash: PrevHash = APPEND) -> MessageCreated:
        """
        Set plaintext state value at path.

        Args:
            path: State path
            data: Plaintext string data to store
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.

        Returns:
            MessageCreated with message_hash and server_timestamp
        """
        data_bytes = data.encode("utf-8")
        return await self._set_state(path, data_bytes, prev_hash)

    async def set_encrypted_state(self, path: str, data: str, prev_hash: PrevHash = APPEND, key: bytes | None = None) -> MessageCreated:
        """
        Set encrypted state value at path.

        Args:
            path: State path
            data: Plaintext string data to encrypt and store
            prev_hash: Omit to append after the current head (retried on conflict).
                Pass a hash for compare-and-swap, or None to require an empty topic.
                Either explicit form raises ChainConflictError if the topic has moved on.
            key: Encryption key. Defaults to self.state_key if not provided.

        Returns:
            MessageCreated with message_hash and server_timestamp
        """
        plaintext_bytes = data.encode("utf-8")
        encrypted_bytes = encrypt_aes_gcm(
            plaintext_bytes,
            key if key is not None else self.state_key,
            message_aad(self.space_id, "state", path, self.member_id),
        )
        return await self._set_state(path, encrypted_bytes, prev_hash)

    async def _set_state(self, path: str, data: bytes, prev_hash: PrevHash = APPEND) -> MessageCreated:
        """Internal: set state value at path."""

        async def write(prev: str | None, _state_head: str | None) -> MessageCreated:
            client = await self.get_client()
            return await state.set_state_async(
                client=client,
                space_id=self.space_id,
                path=path,
                data=data,
                prev_hash=prev,
                sender_public_key_typed=self.member_id,
                sender_private_key=self.private_key,
            )

        messages.require_valid_message_type(path)
        return await self._write_to_chain("state", prev_hash, write)

    async def _chain_head(self, topic_id: str) -> str | None:
        """Fetch a topic's current head hash from the server, bypassing the local cache."""
        msgs = await self._fetch_messages_from_server(topic_id, _CHAIN_HEAD_FROM, 0, 1)
        return msgs[0].message_hash if msgs else None

    async def _write_to_chain(
        self,
        topic_id: str,
        prev_hash: PrevHash,
        write: Callable[[str | None, str | None], Awaitable[_T]],
    ) -> _T:
        """Async APPEND retries re-synchronize and re-sign; explicit CAS is one attempt."""
        messages.require_valid_topic_id(topic_id)
        if not isinstance(prev_hash, _AppendType):
            replay = await self.sync_state()
            state_head = prev_hash if topic_id == "state" else replay.head
            return await write(prev_hash, state_head)

        attempt = 1
        while True:
            try:
                replay = await self.sync_state()
                topic_head = await self._chain_head(topic_id)
                if topic_id == "state":
                    if topic_head != replay.head:
                        raise StateHeadConflictError("The state head changed while preparing an append")
                    # The equality check detects a race; the signed anchors come
                    # only from verified replay, never from the server response.
                    return await write(replay.head, replay.head)
                return await write(topic_head, replay.head)
            except ChainConflictError:
                if attempt >= MAX_APPEND_ATTEMPTS:
                    raise
                await asyncio.sleep(_append_backoff_seconds(attempt))
                attempt += 1

    async def get_state_history(
        self,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
    ) -> list[Message]:
        """
        Get all state change messages (event log).

        Args:
            from_timestamp: Optional start timestamp (milliseconds)
            to_timestamp: Optional end timestamp (milliseconds)
            limit: Maximum number of messages to return

        Returns:
            List of state change messages
        """
        client = await self.get_client()
        msgs = await state.get_state_history_async(
            client, self.space_id, from_timestamp, to_timestamp, limit
        )
        if msgs:
            replay = await self.sync_state()
            for msg in msgs:
                authorize_message(replay, msg)
        return msgs

    # ============================================================
    # Async Blob Operations
    # ============================================================

    async def upload_plaintext_blob(self, data: bytes) -> BlobCreated:
        """Upload plaintext blob."""
        client = await self.get_client()
        return await blobs.upload_blob_async(client, self.space_id, data)

    async def encrypt_and_upload_blob(self, data: bytes) -> EncryptedBlobCreated:
        """
        Encrypt and upload a blob.

        Generates a random AES-256 data encryption key (DEK), encrypts the data
        using AES-GCM-256, and uploads the encrypted blob.

        Returns:
            EncryptedBlobCreated with blob_id, size, and the generated DEK
        """
        client = await self.get_client()
        return await blobs.encrypt_and_upload_blob_async(client, self.space_id, data)

    async def download_plaintext_blob(self, blob_id: str) -> bytes:
        """Download plaintext blob."""
        client = await self.get_client()
        return await blobs.download_blob_async(client, self.space_id, blob_id)

    async def download_and_decrypt_blob(self, blob_id: str, key: bytes) -> bytes:
        """
        Download and decrypt encrypted blob.

        Args:
            blob_id: Typed blob identifier
            key: 32-byte AES-256 data encryption key (DEK) returned by encrypt_and_upload_blob()

        Returns:
            Decrypted plaintext blob data
        """
        client = await self.get_client()
        encrypted_data = await blobs.download_blob_async(client, self.space_id, blob_id)
        return decrypt_aes_gcm(encrypted_data, key)

    async def delete_blob(self, blob_id: str) -> None:
        """Delete blob."""
        client = await self.get_client()
        await blobs.delete_blob_async(client, self.space_id, blob_id)

    # ============================================================
    # Async Key-Value Data Operations
    # ============================================================

    async def get_plaintext_data(self, path: str, expected_signer: str | None = None) -> bytes:
        """
        Get plaintext data value at path, verifying its signature.

        Args:
            path: Data path
            expected_signer: If given, require the entry to be signed by this typed ID

        Raises:
            NotFoundError: If no data exists at this path
            SignatureError: If the signature does not verify, or the signer is not expected_signer
        """
        client = await self.get_client()
        entry = await kvdata.get_data_async(client, self.space_id, path, expected_signer)
        authorize_data_entry(await self.sync_state(), path, entry.signed_by, entry.signed_at, entry.state_head)
        return base64.b64decode(entry.data)

    async def get_encrypted_data(
        self, path: str, key: bytes | None = None, expected_signer: str | None = None
    ) -> bytes:
        """
        Get encrypted data value at path and decrypt it.

        The entry's signature is verified against this space and path before
        decrypting, so the server cannot substitute another path's ciphertext.

        Args:
            path: Data path
            key: Decryption key. Defaults to self.data_key if not provided.
            expected_signer: If given, require the entry to be signed by this typed ID

        Raises:
            NotFoundError: If no data exists at this path
            SignatureError: If the signature does not verify, or the signer is not expected_signer
        """
        client = await self.get_client()
        entry = await kvdata.get_data_async(client, self.space_id, path, expected_signer)
        authorize_data_entry(await self.sync_state(), path, entry.signed_by, entry.signed_at, entry.state_head)
        encrypted_bytes = base64.b64decode(entry.data)
        return decrypt_aes_gcm(
            encrypted_bytes,
            key if key is not None else self.data_key,
            data_aad(self.space_id, path, entry.signed_by),
        )

    async def set_plaintext_data(self, path: str, data: bytes) -> int:
        """Set plaintext data value at path."""
        return await self._set_data(path, data)

    async def set_encrypted_data(self, path: str, data: bytes, key: bytes | None = None) -> int:
        """
        Set encrypted data value at path.

        Args:
            path: Data path
            data: Plaintext data bytes to encrypt and store
            key: Encryption key. Defaults to self.data_key if not provided.
        """
        encrypted_bytes = encrypt_aes_gcm(data, key if key is not None else self.data_key, data_aad(self.space_id, path, self.member_id))
        return await self._set_data(path, encrypted_bytes)

    async def get_encrypted_user_data(self, path: str) -> bytes:
        """
        Get user-private encrypted data at a path relative to this user's namespace.

        Reads from ``user/{member_id}/{path}`` and decrypts with self.user_data_key,
        which is confidential against other space members and the server.

        Args:
            path: Relative data path (e.g., "notes", "settings/theme")

        Returns:
            Decrypted plaintext data bytes

        Raises:
            ValueError: If user_symmetric_key was not provided to the Space constructor
            NotFoundError: If no data exists at this path
            SignatureError: If the entry was not signed by this user for this path
            cryptography.exceptions.InvalidTag: If decryption fails
        """
        if self.user_data_key is None:
            raise ValueError("user_symmetric_key is required for user-private encryption")
        return await self.get_encrypted_data(
            f"user/{self.member_id}/{path}", key=self.user_data_key, expected_signer=self.member_id
        )

    async def set_encrypted_user_data(self, path: str, data: bytes) -> int:
        """
        Store user-private encrypted data at a path relative to this user's namespace.

        Encrypts with self.user_data_key (confidential against other space members and
        the server) and stores at ``user/{member_id}/{path}``.

        Args:
            path: Relative data path (e.g., "notes", "settings/theme")
            data: Plaintext data bytes to encrypt and store

        Returns:
            Timestamp when the data was signed (milliseconds)

        Raises:
            ValueError: If user_symmetric_key was not provided to the Space constructor
        """
        if self.user_data_key is None:
            raise ValueError("user_symmetric_key is required for user-private encryption")
        return await self.set_encrypted_data(f"user/{self.member_id}/{path}", data, key=self.user_data_key)

    async def _set_data(self, path: str, data: bytes) -> int:
        """Internal: set data value at path, anchored to a freshly verified head."""
        client = await self.get_client()

        async def head_provider() -> str | None:
            return (await self.sync_state()).head

        return await kvdata.set_data_async(
            client=client,
            space_id=self.space_id,
            path=path,
            data=data,
            signed_by=self.member_id,
            private_key=self.private_key,
            head_provider=head_provider,
        )

    # ============================================================
    # Authorization Utilities
    # ============================================================

    async def create_role(self, role_name: str, description: str | None = None) -> MessageCreated:
        """
        Create a role in the space.

        Roles are stored at auth/roles/{role_name} and can have capabilities
        granted to them via grant_capability_to_role().

        Args:
            role_name: Name of the role to create
            description: Optional description of the role

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If role creation fails
        """
        role_data = {
            "role_id": role_name,
        }
        if description:
            role_data["description"] = description

        return await self.set_plaintext_state(
            f"auth/roles/{role_name}",
            json.dumps(role_data),
        )

    async def add_user(self, user_id: str, description: str | None = None) -> MessageCreated:
        """
        Add a user entry in the space, enabled.

        Users are stored at auth/users/{user_id} with "enabled": true, and can
        have capabilities granted to them via grant_capability_to_user().
        Calling this for a user who was disabled (see remove_user) re-enables
        them; that is a modify, so it needs modify rights on the entry.

        Args:
            user_id: Typed user identifier (U_...)
            description: Optional description of the user

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If user creation fails
        """
        user_data = {
            "user_id": user_id,
            "enabled": True,
        }
        if description:
            user_data["description"] = description

        return await self.set_plaintext_state(
            f"auth/users/{user_id}",
            json.dumps(user_data),
        )

    async def create_tool(
        self,
        tool_id: str,
        description: str | None = None,
        *,
        use_limit: int | None = None,
        expires_at: int | float | None = None,
    ) -> MessageCreated:
        """
        Create a tool entry in the space, enabled.

        Tools are stored at auth/tools/{tool_id} with "enabled": true, and can
        have capabilities granted to them via grant_capability_to_tool().
        Optional ``use_limit`` and ``expires_at`` are enforced by the backend
        across every tool write type. Client replay independently checks only
        STATE writes made while a limit is in force: its usage count is a
        STATE-visible lower bound, and expiry is an honest-server defense, not
        protection from a compromised server.

        Args:
            tool_id: Typed tool identifier (T_...)
            description: Optional description of the tool
            use_limit: Optional backend maximum number of successful writes across
                all write types
            expires_at: Optional absolute expiry timestamp in milliseconds

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If tool creation fails
        """
        if use_limit is not None and not _valid_tool_limit(use_limit):
            raise ValidationError("use_limit must be a non-negative safe integer")
        if expires_at is not None and not _valid_tool_expiry(expires_at):
            raise ValidationError("expires_at must be a finite timestamp in milliseconds")
        tool_data = {
            "tool_id": tool_id,
            "enabled": True,
        }
        if description:
            tool_data["description"] = description
        if use_limit is not None:
            tool_data["use_limit"] = use_limit
        if expires_at is not None:
            tool_data["expires_at"] = expires_at

        return await self.set_plaintext_state(
            f"auth/tools/{tool_id}",
            json.dumps(tool_data),
        )

    async def remove_user(self, user_id: str, purge: bool = False) -> MessageCreated:
        """
        Remove a user from the space by disabling them.

        Writes {"user_id": ..., "enabled": false} at auth/users/{user_id}
        instead of deleting the entry (AUDIT_2026_11 M9). A disabled user can't
        log in, write, or use their rights, and because the entry still
        exists, bringing them back is a modify: an invitation tool (which can
        only create users) can't re-admit them. To re-enable a user, call
        add_user() again, which needs modify rights on auth/users/{user_id}.

        Without purge, the user's rights and role grants stay in place (inert
        while they're disabled) and come back if they're re-enabled.

        Args:
            user_id: Typed user identifier (U_...)
            purge: Also delete the user's auth/users/{user_id}/rights/... and
                .../roles/... entries. The user is disabled first, so they are
                never active with their rights in place.

        Returns:
            MessageCreated for the write that disabled the user
        """
        return await self._remove_member("users", user_id, purge)

    async def remove_tool(self, tool_id: str, purge: bool = False) -> MessageCreated:
        """
        Remove a tool from the space by disabling it.

        Like remove_user(): writes {"tool_id": ..., "enabled": false} at
        auth/tools/{tool_id} instead of deleting it (AUDIT_2026_11 M9), so the
        tool can't act and can't be re-created with create rights alone.

        Args:
            tool_id: Typed tool identifier (T_...)
            purge: Also delete the tool's auth/tools/{tool_id}/rights/...
                entries, after disabling it.

        Returns:
            MessageCreated for the write that disabled the tool
        """
        return await self._remove_member("tools", tool_id, purge)

    async def _remove_member(self, kind: str, member_id: str, purge: bool) -> MessageCreated:
        """Disable auth/{kind}/{member_id}, then (if purge) delete its rights and role grants."""
        key = "user_id" if kind == "users" else "tool_id"
        disabled = await self.set_plaintext_state(
            f"auth/{kind}/{member_id}",
            json.dumps({key: member_id, "enabled": False}),
        )
        if purge:
            view = (await self.sync_state()).view()
            for prefix in (f"auth/{kind}/{member_id}/rights/", f"auth/{kind}/{member_id}/roles/"):
                for entry in view.list(prefix):
                    await self.set_plaintext_state(entry.type, "")
        return disabled

    async def grant_capability_to_role(
        self,
        role_name: str,
        cap_id: str,
        capability: dict,
    ) -> MessageCreated:
        """
        Grant a capability to a role.

        Capabilities are stored at auth/roles/{role_name}/rights/{cap_id}.

        Args:
            role_name: Name of the role to grant the capability to
            cap_id: Capability ID
            capability: Capability dict with 'op' and 'path' keys

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If capability creation fails
        """
        return await self.set_plaintext_state(
            f"auth/roles/{role_name}/rights/{cap_id}",
            json.dumps(capability),
        )

    async def assign_role_to_user(self, user_id: str, role_name: str) -> MessageCreated:
        """
        Assign a role to a user.

        Role assignments are stored at auth/users/{user_id}/roles/{role_name}.

        Args:
            user_id: Typed user identifier (U_...)
            role_name: Name of the role to assign

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If role assignment fails
        """
        assignment_data = {
            "user_id": user_id,
            "role_id": role_name,
        }

        return await self.set_plaintext_state(
            f"auth/users/{user_id}/roles/{role_name}",
            json.dumps(assignment_data),
        )

    async def grant_capability_to_user(
        self,
        user_id: str,
        cap_id: str,
        capability: dict,
    ) -> MessageCreated:
        """
        Grant a capability to a user.

        Capabilities are stored at auth/users/{user_id}/rights/{cap_id}.

        Args:
            user_id: Typed user identifier (U_...)
            cap_id: Capability ID
            capability: Capability dict with 'op' and 'path' keys

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If capability creation fails
        """
        return await self.set_plaintext_state(
            f"auth/users/{user_id}/rights/{cap_id}",
            json.dumps(capability),
        )

    async def grant_capability_to_tool(
        self,
        tool_id: str,
        cap_id: str,
        capability: dict,
    ) -> MessageCreated:
        """
        Grant a capability to a tool.

        Capabilities are stored at auth/tools/{tool_id}/rights/{cap_id}.

        Args:
            tool_id: Typed tool identifier (T_...)
            cap_id: Capability ID
            capability: Capability dict with 'op' and 'path' keys

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If capability creation fails
        """
        return await self.set_plaintext_state(
            f"auth/tools/{tool_id}/rights/{cap_id}",
            json.dumps(capability),
        )

    async def create_invitation(
        self,
        description: str | None = None,
        *,
        max_users: int = 1,
        expires_at: int | float | None = None,
    ) -> Ed25519KeyPair:
        """
        Create an expiring invitation tool for adding users to the space.

        Generates a new keypair, creates a tool entry for it, and grants
        the tool capabilities to create users and assign the "user" role.
        ``use_limit`` is ``2 * max_users``: one write for each user entry and
        one for each role grant. It is a total-write budget, not an exact user
        count or a person-level ban mechanism. The default expiry is 24 hours
        from creation; ``expires_at`` is an absolute milliseconds timestamp.

        Args:
            description: Optional description of the invitation
            max_users: Number of complete user/role pairs the budget allows
            expires_at: Optional absolute expiry timestamp in milliseconds

        Returns:
            Ed25519KeyPair for the invitation tool. The recipient will use this
            keypair to authenticate and add themselves to the space.

        Raises:
            ValidationError: If tool or capability creation fails
        """
        use_limit, expires_at = _invitation_limits(max_users, expires_at)
        keypair = generate_keypair()
        tool_id = keypair.to_tool_id()

        await self.create_tool(
            tool_id,
            description=description,
            use_limit=use_limit,
            expires_at=expires_at,
        )
        await self.grant_capability_to_tool(
            tool_id,
            "can_create_user",
            {"op": "create", "path": "state/auth/users/{any}"},
        )
        await self.grant_capability_to_tool(
            tool_id,
            "can_grant_user_role",
            {"op": "create", "path": "state/auth/users/{any}/roles/user"},
        )

        return keypair

    # ============================================================
    # OPAQUE Password-Based Key Recovery
    # ============================================================

    async def opaque_register(
        self,
        username: str,
        password: str,
        user_id: str | None = None,
        private_key: bytes | None = None,
    ) -> str:
        """
        Register OPAQUE credentials for password-based login.

        After registration, the user can recover their keypair and symmetric_root
        by logging in with their username and password using opaque_login_async().

        This method requires authentication (auto-authenticates if enabled).

        Uses the opaque_snake library for the OPAQUE protocol.

        Args:
            username: OPAQUE username (must be unique within the space)
            password: Password for future logins
            user_id: Typed identifier string (USER or TOOL) for the public key.
                If None, uses self.member_id.
            private_key: 32-byte Ed25519 private key matching user_id.
                If None, uses self.private_key.

        Returns:
            The username that was registered

        Raises:
            OpaqueNotEnabledError: If OPAQUE is not enabled for this space
            OpaqueError: If registration fails
            ValidationError: If username is registered by another user or user_id
                doesn't match private_key

        Example:
            async with AsyncSpace(space_id, member_id, private_key, symmetric_root, base_url) as space:
                await space.opaque_register("alice", "my-secure-password")

                # Register with a tool key
                await space.opaque_register("tool-alice", "tool-password",
                                            user_id=tool_keypair.to_tool_id(),
                                            private_key=tool_keypair.private_key)

            # Later, recover credentials with password
            from reeeductio import opaque_login_async
            credentials = await opaque_login_async(base_url, space_id, "alice", "my-secure-password")
        """
        import os
        from .opaque import opaque_register_async as _opaque_register_async

        # Use provided values or derive from self
        if user_id is None:
            user_id = self.member_id
        if private_key is None:
            private_key = self.private_key

        # Same as the sync client: always store a user_symmetric_key in the blob.
        user_symmetric_key = self.user_symmetric_key or os.urandom(32)

        client = await self.get_client()

        async def head_provider() -> str | None:
            return (await self.sync_state()).head

        return await _opaque_register_async(
            client=client,
            space_id=self.space_id,
            username=username,
            password=password,
            user_id=user_id,
            private_key=private_key,
            symmetric_root=self.symmetric_root,
            user_symmetric_key=user_symmetric_key,
            head_provider=head_provider,
        )

    async def change_opaque_password(
        self,
        username: str,
        new_password: str,
        user_id: str | None = None,
        private_key: bytes | None = None,
    ) -> str:
        """
        Change the password for an OPAQUE username this user registered.

        Async version of Space.change_opaque_password(); see it for details.

        Raises:
            ValueError: If this space has no user_symmetric_key
            OpaqueNotEnabledError: If OPAQUE is not enabled for this space
            OpaqueError: If the protocol exchange fails
            ValidationError: If the username is registered by another user,
                user_id doesn't match private_key, or the update is rejected
        """
        from .opaque import opaque_change_password_async as _opaque_change_password_async

        if user_id is None:
            user_id = self.member_id
        if private_key is None:
            private_key = self.private_key
        if self.user_symmetric_key is None:
            raise ValueError(
                "user_symmetric_key is required to change an OPAQUE password; "
                "without it the user's private key material would be replaced"
            )

        client = await self.get_client()

        async def head_provider() -> str | None:
            return (await self.sync_state()).head

        return await _opaque_change_password_async(
            client=client,
            space_id=self.space_id,
            username=username,
            new_password=new_password,
            user_id=user_id,
            private_key=private_key,
            symmetric_root=self.symmetric_root,
            user_symmetric_key=self.user_symmetric_key,
            head_provider=head_provider,
        )

    async def enable_opaque(self) -> dict[str, bool]:
        """
        Enable OPAQUE for this space.

        Sets up the OPAQUE server configuration and creates the opaque-user role
        with the necessary permissions. This must be called by an admin before
        users can register OPAQUE credentials.

        This method:
        1. Creates OPAQUE server setup if it doesn't exist (stored in data)
        2. Creates opaque-user role if it doesn't exist (stored in state)
        3. Adds CREATE capability for opaque/users/{any} if missing
        4. Adds MODIFY capability (must_be_owner) for opaque/users/{any} if
           missing, so users can change their own password

        Every step is idempotent, so re-running this on a space that was set up
        by an older version adds any missing capability.

        Returns:
            Dict with keys indicating what was created:
            - server_setup_created: True if new server setup was uploaded
            - role_created: True if opaque-user role was created
            - capability_created: True if CREATE capability was added
            - modify_capability_created: True if MODIFY capability was added

        Raises:
            ValidationError: If operation fails (usually due to insufficient permissions)

        Example:
            async with AsyncSpace(space_id, member_id, private_key, symmetric_root, base_url) as space:
                result = await space.enable_opaque()
                if result["server_setup_created"]:
                    print("OPAQUE server setup created")
        """
        from .opaque import (
            OPAQUE_SERVER_SETUP_PATH,
            OPAQUE_USER_ROLE_ID,
            OPAQUE_USER_CAP_ID,
            OPAQUE_USER_CAPABILITY,
            OPAQUE_USER_MODIFY_CAP_ID,
            OPAQUE_USER_MODIFY_CAPABILITY,
        )

        # Import OpaqueServer only after checking availability
        from opaque_snake import OpaqueServer

        result = {
            "server_setup_created": False,
            "role_created": False,
            "capability_created": False,
            "modify_capability_created": False,
        }

        # Step 1: Check/create OPAQUE server setup (stored in data store)
        try:
            await self.get_plaintext_data(OPAQUE_SERVER_SETUP_PATH)
            # Server setup exists
        except NotFoundError:
            # Create new server setup
            server = OpaqueServer()
            setup_bytes = server.export_setup()
            await self.set_plaintext_data(OPAQUE_SERVER_SETUP_PATH, setup_bytes)
            result["server_setup_created"] = True

        # Step 2: Check/create opaque-user role (stored in state)
        try:
            await self.get_plaintext_state(f"auth/roles/{OPAQUE_USER_ROLE_ID}")
            # Role exists
        except NotFoundError:
            await self.create_role(
                OPAQUE_USER_ROLE_ID,
                description="Role for users who can register OPAQUE credentials",
            )
            result["role_created"] = True

        # Step 3: Check/create CREATE capability for opaque/users/{any}
        cap_path = f"auth/roles/{OPAQUE_USER_ROLE_ID}/rights/{OPAQUE_USER_CAP_ID}"
        try:
            await self.get_plaintext_state(cap_path)
            # Capability exists
        except NotFoundError:
            await self.grant_capability_to_role(
                OPAQUE_USER_ROLE_ID,
                OPAQUE_USER_CAP_ID,
                dict(OPAQUE_USER_CAPABILITY),
            )
            result["capability_created"] = True

        # Step 4: Check/create MODIFY capability for opaque/users/{any}
        # (needed to overwrite one's own record when changing password)
        modify_cap_path = f"auth/roles/{OPAQUE_USER_ROLE_ID}/rights/{OPAQUE_USER_MODIFY_CAP_ID}"
        try:
            await self.get_plaintext_state(modify_cap_path)
            # Capability exists
        except NotFoundError:
            await self.grant_capability_to_role(
                OPAQUE_USER_ROLE_ID,
                OPAQUE_USER_MODIFY_CAP_ID,
                dict(OPAQUE_USER_MODIFY_CAPABILITY),
            )
            result["modify_capability_created"] = True

        return result


class AsyncAdminSpace(AsyncSpace):
    """
    Async client for interacting with the admin space to create new spaces.

    Extends AsyncSpace with the ability to register new spaces in the admin space.
    The admin space is a special space that stores the registry of all spaces
    and their creators.

    Example:
        async with AsyncAdminSpace(
            space_id=admin_space_id,
            member_id=user_keypair.to_user_id(),
            private_key=user_keypair.private_key,
            symmetric_root=admin_symmetric_root,
            base_url=base_url,
        ) as admin_space:
            # Generate keypair for new space
            new_space_keypair = generate_keypair()

            # Register the space in the admin space
            space_id = await admin_space.create_space(new_space_keypair)
    """

    async def create_space(self, space_keypair: Ed25519KeyPair) -> str:
        """
        Create and register a new space in the admin space.

        This method:
        1. Derives the space_id from the space keypair's public key
        2. Creates a registration data structure with space_signature proving ownership
        3. Writes the registration to spaces/{space_id} in the admin space
        4. Indexes the space at users/{user_id}/spaces/{space_id}

        Args:
            space_keypair: Ed25519 keypair for the new space. The caller must
                          retain this keypair to access the space later.

        Returns:
            The space_id of the newly created space

        Raises:
            ValidationError: If space registration fails
        """
        from datetime import datetime, timezone

        from . import signatures
        from .crypto import encode_base64

        # Derive space_id from the space keypair
        space_id = space_keypair.to_space_id()

        # Get the member_id of the caller (who is creating the space)
        created_by = self.member_id

        # Get current timestamp in milliseconds
        created_at = int(datetime.now(timezone.utc).timestamp() * 1000)

        # Sign "reeeductio space-registration v1|{space_id}|{created_by}|{created_at}"
        # with the space's private key to prove ownership
        signature = signatures.sign(
            signatures.space_registration_signing_input(space_id, created_by, created_at),
            space_keypair.private_key,
        )
        space_signature = encode_base64(signature)

        # Create the registration data
        registration_data = {
            "space_id": space_id,
            "created_by": created_by,
            "created_at": created_at,
            "space_signature": space_signature,
        }

        # Write to spaces/{space_id} in the admin space
        await self.set_plaintext_state(f"spaces/{space_id}", json.dumps(registration_data))

        # Index the space at users/{user_id}/spaces/{space_id}
        index_data = {"space_id": space_id}
        await self.set_plaintext_state(f"users/{created_by}/spaces/{space_id}", json.dumps(index_data))

        return space_id
