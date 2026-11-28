"""
High-level Space client for reeeductio.

Provides convenient methods for interacting with spaces, handling
authentication, messages, state, blobs, and data.
"""

from __future__ import annotations

import asyncio
import base64
import json
import random
import threading
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any, Final, TypeVar

import httpx
import websockets
from websockets.asyncio.client import ClientConnection

from . import blobs, kvdata, messages, state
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
from .exceptions import AuthenticationError, ChainConflictError, ChainError, NotFoundError, StreamError, ValidationError
from .messages import validate_message_chain_with_anchor, verify_message
from .local_store import LocalMessageStore
from .replay import StateReplay, authorize_data_entry, authorize_message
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

_T = TypeVar("_T")


def _append_backoff_seconds(attempt: int) -> float:
    """Short randomised pause between append attempts, so racing writers spread out."""
    return (10 * 2**attempt + random.random() * 20) / 1000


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

        Returns:
            The verified state replay

        Raises:
            ChainError: If the chain forks, rolls back or fails hash checks
            SignatureError: If a state message's signature is invalid
            UnauthorizedWriteError: If a state change wasn't allowed
        """
        # The newest state message this client has stored, before anything new is added
        cached_head = (
            self._local_store.get_latest_message(self.space_id, "state") if self._local_store is not None else None
        )
        replay = self._state_replay
        if replay is None:
            replay = StateReplay(self.space_id)
            if self._local_store is not None:
                for msg in self._local_store.get_messages(self.space_id, "state", 0, None, limit=2**31 - 1):
                    if msg.prev_hash != replay.head:
                        break  # A gap in the cache; fetch the rest from the server
                    replay.apply(msg)
            self._state_replay = replay
        while True:
            start = replay.head_timestamp + 1 if replay.head_timestamp is not None else 0
            batch = self._fetch_messages_from_server("state", start, None, self._STATE_PAGE)
            batch.sort(key=lambda m: m.server_timestamp)
            for msg in batch:
                replay.apply(msg)
            if batch and self._local_store is not None:
                self._local_store.put_messages(self.space_id, batch)
            if len(batch) < self._STATE_PAGE:
                self._check_cached_state_head(replay, cached_head)
                return replay

    def _check_cached_state_head(self, replay: StateReplay, cached: Message | None) -> None:
        """
        The newest state message this client had stored must be in the verified chain.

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
        return self._write_to_chain(
            "state",
            prev_hash,
            lambda prev: state.set_state(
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

    def _write_to_chain(self, topic_id: str, prev_hash: PrevHash, write: Callable[[str | None], _T]) -> _T:
        """
        Run a write against a topic's hash chain.

        - ``prev_hash`` given (a hash, or ``None`` for "the topic must be empty"):
          compare-and-swap. Tried once; if the topic has moved on, the server's
          409 is raised as ChainConflictError.
        - ``prev_hash`` is APPEND: fetch the head from the server and write,
          retrying with a fresh head if another writer gets in first.
        """
        if not isinstance(prev_hash, _AppendType):
            return write(prev_hash)

        attempt = 1
        while True:
            try:
                return write(self._chain_head(topic_id))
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
        have been allowed to post to the topic as of its timestamp, according
        to the verified state (see sync_state). State messages must be part of
        the verified state chain.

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
        msgs = self._get_messages_unauthorized(
            topic_id, from_timestamp, to_timestamp, limit, use_cache, validate_chain
        )
        if msgs:
            replay = self.sync_state()
            for msg in msgs:
                authorize_message(replay, msg)
        return msgs

    def _get_messages_unauthorized(
        self,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
        use_cache: bool = True,
        validate_chain: bool = True,
    ) -> list[Message]:
        """
        Get messages from a topic.

        When a local_store is configured and use_cache is True, this method:
        1. Checks if cached data might be stale (to_timestamp > latest cached)
        2. Fetches newer messages from server if needed
        3. Validates message hashes and chain integrity
        4. Fetches gap-filling messages if there's a gap between cached and new
        5. Merges server results with cached data
        6. Caches any new messages

        Args:
            topic_id: Topic identifier
            from_timestamp: Optional start timestamp (milliseconds)
            to_timestamp: Optional end timestamp (milliseconds)
            limit: Maximum number of messages to return
            use_cache: Whether to use local cache (default True)
            validate_chain: Whether to check that messages link into a chain (default True).
                Each message's hash and signature are verified either way

        Returns:
            List of messages

        Raises:
            ChainError: If chain validation fails, or a message's hash or topic is wrong
            SignatureError: If a message's signature is invalid
        """
        if not use_cache or self._local_store is None:
            server_messages = self._fetch_messages_from_server(
                topic_id, from_timestamp, to_timestamp, limit
            )
            if validate_chain and server_messages:
                self._validate_and_verify_messages(topic_id, server_messages)
            return server_messages

        # Get cached messages and latest cached timestamp
        cached = self._local_store.get_messages(
            self.space_id, topic_id, from_timestamp, to_timestamp, limit
        )
        latest_cached_ts = self._local_store.get_latest_timestamp(self.space_id, topic_id)

        # Determine if we need to fetch from server
        need_server_fetch = (
            to_timestamp is None
            or latest_cached_ts is None
            or to_timestamp > latest_cached_ts
        )

        if not need_server_fetch and cached:
            return cached

        # Fetch from server - either everything or just newer messages
        server_from = from_timestamp
        if latest_cached_ts is not None and cached:
            server_from = latest_cached_ts + 1

        server_messages = self._fetch_messages_from_server(
            topic_id, server_from, to_timestamp, limit
        )

        if not server_messages:
            return cached

        # Each message's hash and signature were verified when fetched
        # Check for gap between cached and new messages
        # The oldest new message's prev_hash should either:
        # 1. Be None (start of topic)
        # 2. Match the latest cached message's hash
        # 3. Otherwise, we have a gap that needs filling
        if validate_chain and cached:
            server_messages.sort(key=lambda m: m.server_timestamp)
            oldest_new = server_messages[0]
            latest_cached = max(cached, key=lambda m: m.server_timestamp)

            if oldest_new.prev_hash is not None and oldest_new.prev_hash != latest_cached.message_hash:
                # Gap detected - fetch missing messages
                gap_messages = self._fetch_gap_messages(
                    topic_id, latest_cached.message_hash, oldest_new.prev_hash
                )
                if gap_messages:
                    server_messages = gap_messages + server_messages

        # Validate chain integrity if we have both cached and new messages
        if validate_chain and cached and server_messages:
            latest_cached = max(cached, key=lambda m: m.server_timestamp)
            if not validate_message_chain_with_anchor(
                self.space_id, server_messages, latest_cached.message_hash
            ):
                # Check if chain starts from beginning (prev_hash is None)
                server_messages.sort(key=lambda m: m.server_timestamp)
                if server_messages[0].prev_hash is not None:
                    raise ChainError(
                        f"Chain validation failed: new messages don't link to cached chain"
                    )

        # Cache new messages (they've been validated)
        self._local_store.put_messages(self.space_id, server_messages)

        # Merge cached and server messages, deduplicate by hash
        seen_hashes = set()
        merged = []
        for msg in cached + server_messages:
            if msg.message_hash not in seen_hashes:
                seen_hashes.add(msg.message_hash)
                merged.append(msg)
        merged.sort(key=lambda m: m.server_timestamp)
        return merged[:limit]

    def _validate_and_verify_messages(
        self, topic_id: str, messages_list: list[Message]
    ) -> None:
        """Validate the chain for messages fetched without the cache.

        Each message's hash and signature were already verified when fetched.
        """

        # Validate chain links back to start or is internally consistent
        messages_list.sort(key=lambda m: m.server_timestamp)
        if messages_list:
            # First message should link to something we trust or be the start
            anchor = messages_list[0].prev_hash
            if not validate_message_chain_with_anchor(self.space_id, messages_list, anchor):
                raise ChainError("Chain validation failed: messages don't form valid chain")

    def _fetch_gap_messages(
        self,
        topic_id: str,
        cached_head_hash: str,
        target_prev_hash: str,
        max_iterations: int = 10,
    ) -> list[Message]:
        """
        Fetch messages to fill gap between cached head and new messages.

        Walks backwards from target_prev_hash until we reach cached_head_hash
        or the start of the topic.

        Args:
            topic_id: Topic identifier
            cached_head_hash: Hash of our latest cached message
            target_prev_hash: prev_hash of the oldest new message
            max_iterations: Maximum fetch iterations to prevent infinite loops

        Returns:
            List of gap-filling messages in chronological order
        """
        gap_messages = []
        current_hash = target_prev_hash

        for _ in range(max_iterations):
            if current_hash is None or current_hash == cached_head_hash:
                break

            # Fetch the message by hash. Verification errors propagate.
            msg = self._fetch_message_by_hash(topic_id, current_hash)
            if msg is None:
                break
            gap_messages.insert(0, msg)  # Prepend to maintain order
            current_hash = msg.prev_hash

        return gap_messages

    def _fetch_message_by_hash(self, topic_id: str, message_hash: str) -> Message | None:
        """Fetch and verify a single message by hash. Returns None if the server has no such message."""
        try:
            response = self.client.get(
                f"/spaces/{self.space_id}/topics/{topic_id}/messages/{message_hash}"
            )
            response.raise_for_status()
            msg = Message(**response.json())
        except httpx.HTTPStatusError:
            return None
        except Exception as e:
            raise ValidationError(f"Failed to get message: {e}") from e
        verify_message(self.space_id, msg, topic_id=topic_id, message_hash=message_hash)
        return msg

    def _fetch_messages_from_server(
        self,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
    ) -> list[Message]:
        """Fetch messages directly from server without caching, verifying each one."""
        try:
            params = {"limit": limit}
            if from_timestamp is not None:
                params["from"] = from_timestamp
            if to_timestamp is not None:
                params["to"] = to_timestamp

            response = self.client.get(f"/spaces/{self.space_id}/topics/{topic_id}/messages", params=params)
            response.raise_for_status()
            data = response.json()
            messages_list = [Message(**msg) for msg in data.get("messages", [])]
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                return []
            raise ValidationError(f"Failed to get messages: {e.response.text}") from e
        except Exception as e:
            raise ValidationError(f"Failed to get messages: {e}") from e
        for msg in messages_list:
            verify_message(self.space_id, msg, topic_id=topic_id)
        return messages_list

    def get_message(self, topic_id: str, message_hash: str, use_cache: bool = True) -> Message:
        """
        Get a specific message by hash.

        Args:
            topic_id: Topic identifier
            message_hash: Typed message identifier (44-char base64)
            use_cache: Whether to use local cache (default True)

        Returns:
            Message

        Raises:
            NotFoundError: If message not found
            ChainError: If the server's message isn't the one asked for, or its hash is wrong
            SignatureError: If the message's signature is invalid
        """
        # Check local cache first
        if use_cache and self._local_store is not None:
            cached = self._local_store.get_message(self.space_id, topic_id, message_hash)
            if cached is not None:
                authorize_message(self.sync_state(), cached)
                return cached

        # Fetch from server
        try:
            response = self.client.get(f"/spaces/{self.space_id}/topics/{topic_id}/messages/{message_hash}")
            response.raise_for_status()
            message = Message(**response.json())
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                raise NotFoundError(f"Message not found: {message_hash}") from e
            raise ValidationError(f"Failed to get message: {e.response.text}") from e
        except Exception as e:
            raise ValidationError(f"Failed to get message: {e}") from e

        verify_message(self.space_id, message, topic_id=topic_id, message_hash=message_hash)
        authorize_message(self.sync_state(), message)

        # Cache the message, now that it's verified
        if use_cache and self._local_store is not None:
            self._local_store.put_message(self.space_id, message)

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
        return self._write_to_chain(
            topic_id,
            prev_hash,
            lambda prev: messages.post_message(
                client=self.client,
                space_id=self.space_id,
                topic_id=topic_id,
                msg_type=msg_type,
                data=data,
                prev_hash=prev,
                sender_public_key_typed=self.member_id,
                sender_private_key=self.private_key,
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
        Add a user entry in the space.

        Users are stored at auth/users/{user_id} and can have capabilities
        granted to them via grant_capability_to_user().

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
        }
        if description:
            user_data["description"] = description

        return self.set_plaintext_state(
            f"auth/users/{user_id}",
            json.dumps(user_data),
        )

    def create_tool(self, tool_id: str, description: str | None = None) -> MessageCreated:
        """
        Create a tool entry in the space.

        Tools are stored at auth/tools/{tool_id} and can have capabilities
        granted to them via grant_capability_to_tool().

        Args:
            tool_id: Typed tool identifier (T_...)
            description: Optional description of the tool

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If tool creation fails
        """
        tool_data = {
            "tool_id": tool_id,
        }
        if description:
            tool_data["description"] = description

        return self.set_plaintext_state(
            f"auth/tools/{tool_id}",
            json.dumps(tool_data),
        )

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

    def create_invitation(self, description: str | None = None) -> Ed25519KeyPair:
        """
        Create an invitation tool that can add a new user to the space.

        Generates a new keypair, creates a tool entry for it, and grants
        the tool capabilities to create a user and assign them the "user" role.

        Args:
            description: Optional description of the invitation

        Returns:
            Ed25519KeyPair for the invitation tool. The recipient will use this
            keypair to authenticate and add themselves to the space.

        Raises:
            ValidationError: If tool or capability creation fails
        """
        keypair = generate_keypair()
        tool_id = keypair.to_tool_id()

        self.create_tool(tool_id, description=description)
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

        from .crypto import encode_base64, sign_data

        # Derive space_id from the space keypair
        space_id = space_keypair.to_space_id()

        # Get the member_id of the caller (who is creating the space)
        created_by = self.member_id

        # Get current timestamp in milliseconds
        created_at = int(datetime.now(timezone.utc).timestamp() * 1000)

        # Create the canonical message to sign: {space_id}|{created_by}|{created_at}
        canonical_message = f"{space_id}|{created_by}|{created_at}"

        # Sign with the space's private key to prove ownership
        signature = sign_data(canonical_message.encode("utf-8"), space_keypair.private_key)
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
        space.set_plaintext_state(f"auth/users/{new_user_id}", user_data)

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
        from .crypto import encode_base64, sign_data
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

            # Step 2: Sign the challenge string (UTF-8 encoded, not base64-decoded)
            challenge_bytes = challenge_data["challenge"].encode("utf-8")
            signature = sign_data(challenge_bytes, self.keypair.private_key)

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
        from .crypto import encode_base64, sign_data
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

            # Step 2: Sign the challenge string (UTF-8 encoded, not base64-decoded)
            challenge_bytes = challenge_data["challenge"].encode("utf-8")
            signature = sign_data(challenge_bytes, self.keypair.private_key)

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
        """
        Stream messages from the space in real-time.

        This is a convenience method that connects to the WebSocket and
        yields parsed message dictionaries.

        Args:
            include_pings: If True, yield server ping messages. Default False.

        Yields:
            Message dictionaries with keys like:
            - message_hash: Typed message identifier
            - topic_id: Topic the message was posted to
            - type: Message type
            - data: Base64-encoded message data
            - sender: Typed user identifier
            - signature: Base64-encoded signature
            - server_timestamp: Server timestamp in milliseconds

        Raises:
            StreamError: If connection fails or is lost
            AuthenticationError: If authentication fails

        Example:
            async for msg in space.stream():
                print(f"New message in {msg['topic_id']}: {msg['message_hash']}")
        """
        async with self.connect() as ws:
            async for raw_message in ws:
                try:
                    data = json.loads(raw_message)

                    # Filter out ping messages unless requested
                    if data.get("type") == "ping" and not include_pings:
                        continue

                    yield data
                except json.JSONDecodeError:
                    # Handle non-JSON messages (like "pong")
                    continue

    async def stream_messages(self) -> AsyncIterator[Message]:
        """
        Stream messages from the space as Message objects.

        Like stream(), but returns parsed Message model instances.
        Only yields actual messages (not pings or other control messages).

        Each message's hash and signature are verified before it is yielded.
        A message that fails verification ends the stream with an error.

        Yields:
            Message objects

        Raises:
            StreamError: If connection fails or is lost
            AuthenticationError: If authentication fails
            ChainError: If a message's hash is wrong
            SignatureError: If a message's signature is invalid

        Example:
            async for msg in space.stream_messages():
                print(f"Message {msg.message_hash} from {msg.sender}")
        """
        async for data in self.stream(include_pings=False):
            # Only yield if it looks like a message (has message_hash)
            if "message_hash" in data:
                msg = Message(**data)
                verify_message(self.space_id, msg)
                authorize_message(await self.sync_state(), msg)
                yield msg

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
        """Async version of Space.get_messages: messages verified and authorized against verified state."""
        msgs = await self._get_messages_unauthorized(
            topic_id, from_timestamp, to_timestamp, limit, use_cache, validate_chain
        )
        if msgs:
            replay = await self.sync_state()
            for msg in msgs:
                authorize_message(replay, msg)
        return msgs

    async def _get_messages_unauthorized(
        self,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
        use_cache: bool = True,
        validate_chain: bool = True,
    ) -> list[Message]:
        """
        Get messages from a topic.

        When a local_store is configured and use_cache is True, this method:
        1. Checks if cached data might be stale (to_timestamp > latest cached)
        2. Fetches newer messages from server if needed
        3. Validates message hashes and chain integrity
        4. Fetches gap-filling messages if there's a gap between cached and new
        5. Merges server results with cached data
        6. Caches any new messages

        Args:
            topic_id: Topic identifier
            from_timestamp: Optional start timestamp (milliseconds)
            to_timestamp: Optional end timestamp (milliseconds)
            limit: Maximum number of messages to return
            use_cache: Whether to use local cache (default True)
            validate_chain: Whether to check that messages link into a chain (default True).
                Each message's hash and signature are verified either way

        Returns:
            List of messages

        Raises:
            ChainError: If chain validation fails, or a message's hash or topic is wrong
            SignatureError: If a message's signature is invalid
        """
        if not use_cache or self._local_store is None:
            server_messages = await self._fetch_messages_from_server(
                topic_id, from_timestamp, to_timestamp, limit
            )
            if validate_chain and server_messages:
                self._validate_and_verify_messages(topic_id, server_messages)
            return server_messages

        # Get cached messages and latest cached timestamp
        cached = self._local_store.get_messages(
            self.space_id, topic_id, from_timestamp, to_timestamp, limit
        )
        latest_cached_ts = self._local_store.get_latest_timestamp(self.space_id, topic_id)

        # Determine if we need to fetch from server
        need_server_fetch = (
            to_timestamp is None
            or latest_cached_ts is None
            or to_timestamp > latest_cached_ts
        )

        if not need_server_fetch and cached:
            return cached

        # Fetch from server - either everything or just newer messages
        server_from = from_timestamp
        if latest_cached_ts is not None and cached:
            server_from = latest_cached_ts + 1

        server_messages = await self._fetch_messages_from_server(
            topic_id, server_from, to_timestamp, limit
        )

        if not server_messages:
            return cached

        # Each message's hash and signature were verified when fetched
        # Check for gap between cached and new messages
        if validate_chain and cached:
            server_messages.sort(key=lambda m: m.server_timestamp)
            oldest_new = server_messages[0]
            latest_cached = max(cached, key=lambda m: m.server_timestamp)

            if oldest_new.prev_hash is not None and oldest_new.prev_hash != latest_cached.message_hash:
                # Gap detected - fetch missing messages
                gap_messages = await self._fetch_gap_messages(
                    topic_id, latest_cached.message_hash, oldest_new.prev_hash
                )
                if gap_messages:
                    server_messages = gap_messages + server_messages

        # Validate chain integrity if we have both cached and new messages
        if validate_chain and cached and server_messages:
            latest_cached = max(cached, key=lambda m: m.server_timestamp)
            if not validate_message_chain_with_anchor(
                self.space_id, server_messages, latest_cached.message_hash
            ):
                server_messages.sort(key=lambda m: m.server_timestamp)
                if server_messages[0].prev_hash is not None:
                    raise ChainError(
                        f"Chain validation failed: new messages don't link to cached chain"
                    )

        # Cache new messages (they've been validated)
        self._local_store.put_messages(self.space_id, server_messages)

        # Merge cached and server messages, deduplicate by hash
        seen_hashes = set()
        merged = []
        for msg in cached + server_messages:
            if msg.message_hash not in seen_hashes:
                seen_hashes.add(msg.message_hash)
                merged.append(msg)
        merged.sort(key=lambda m: m.server_timestamp)
        return merged[:limit]

    def _validate_and_verify_messages(
        self, topic_id: str, messages_list: list[Message]
    ) -> None:
        """Validate the chain for messages fetched without the cache.

        Each message's hash and signature were already verified when fetched.
        """

        messages_list.sort(key=lambda m: m.server_timestamp)
        if messages_list:
            anchor = messages_list[0].prev_hash
            if not validate_message_chain_with_anchor(self.space_id, messages_list, anchor):
                raise ChainError("Chain validation failed: messages don't form valid chain")

    async def _fetch_gap_messages(
        self,
        topic_id: str,
        cached_head_hash: str,
        target_prev_hash: str,
        max_iterations: int = 10,
    ) -> list[Message]:
        """
        Fetch messages to fill gap between cached head and new messages.

        Walks backwards from target_prev_hash until we reach cached_head_hash
        or the start of the topic.
        """
        gap_messages = []
        current_hash = target_prev_hash

        for _ in range(max_iterations):
            if current_hash is None or current_hash == cached_head_hash:
                break

            # Verification errors propagate
            msg = await self._fetch_message_by_hash(topic_id, current_hash)
            if msg is None:
                break
            gap_messages.insert(0, msg)
            current_hash = msg.prev_hash

        return gap_messages

    async def _fetch_message_by_hash(self, topic_id: str, message_hash: str) -> Message | None:
        """Fetch and verify a single message by hash. Returns None if the server has no such message."""
        try:
            client = await self.get_client()
            response = await client.get(
                f"/spaces/{self.space_id}/topics/{topic_id}/messages/{message_hash}"
            )
            response.raise_for_status()
            msg = Message(**response.json())
        except httpx.HTTPStatusError:
            return None
        except Exception as e:
            raise ValidationError(f"Failed to get message: {e}") from e
        verify_message(self.space_id, msg, topic_id=topic_id, message_hash=message_hash)
        return msg

    async def _fetch_messages_from_server(
        self,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
    ) -> list[Message]:
        """Fetch messages directly from server without caching."""
        client = await self.get_client()
        return await messages.get_messages_async(
            client=client,
            space_id=self.space_id,
            topic_id=topic_id,
            from_timestamp=from_timestamp,
            to_timestamp=to_timestamp,
            limit=limit,
        )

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
        async def write(prev: str | None) -> MessageCreated:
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
            )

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
        """Async version of Space.sync_state: bring the verified state up to date."""
        # The newest state message this client has stored, before anything new is added
        cached_head = (
            self._local_store.get_latest_message(self.space_id, "state") if self._local_store is not None else None
        )
        replay = self._state_replay
        if replay is None:
            replay = StateReplay(self.space_id)
            if self._local_store is not None:
                for msg in self._local_store.get_messages(self.space_id, "state", 0, None, limit=2**31 - 1):
                    if msg.prev_hash != replay.head:
                        break  # A gap in the cache; fetch the rest from the server
                    replay.apply(msg)
            self._state_replay = replay
        while True:
            start = replay.head_timestamp + 1 if replay.head_timestamp is not None else 0
            batch = await self._fetch_messages_from_server("state", start, None, self._STATE_PAGE)
            batch.sort(key=lambda m: m.server_timestamp)
            for msg in batch:
                replay.apply(msg)
            if batch and self._local_store is not None:
                self._local_store.put_messages(self.space_id, batch)
            if len(batch) < self._STATE_PAGE:
                self._check_cached_state_head(replay, cached_head)
                return replay

    def _check_cached_state_head(self, replay: StateReplay, cached: Message | None) -> None:
        """
        The newest state message this client had stored must be in the verified chain.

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

        async def write(prev: str | None) -> MessageCreated:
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

        return await self._write_to_chain("state", prev_hash, write)

    async def _chain_head(self, topic_id: str) -> str | None:
        """Fetch a topic's current head hash from the server, bypassing the local cache."""
        msgs = await self._fetch_messages_from_server(topic_id, _CHAIN_HEAD_FROM, 0, 1)
        return msgs[0].message_hash if msgs else None

    async def _write_to_chain(
        self, topic_id: str, prev_hash: PrevHash, write: Callable[[str | None], Awaitable[_T]]
    ) -> _T:
        """Async version of Space._write_to_chain: compare-and-swap if prev_hash is given, else append with retry."""
        if not isinstance(prev_hash, _AppendType):
            return await write(prev_hash)

        attempt = 1
        while True:
            try:
                return await write(await self._chain_head(topic_id))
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
        """Internal: set data value at path, anchored to the current state head."""
        client = await self.get_client()
        return await kvdata.set_data_async(
            client=client,
            space_id=self.space_id,
            path=path,
            data=data,
            signed_by=self.member_id,
            private_key=self.private_key,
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
        Add a user entry in the space.

        Users are stored at auth/users/{user_id} and can have capabilities
        granted to them via grant_capability_to_user().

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
        }
        if description:
            user_data["description"] = description

        return await self.set_plaintext_state(
            f"auth/users/{user_id}",
            json.dumps(user_data),
        )

    async def create_tool(self, tool_id: str, description: str | None = None) -> MessageCreated:
        """
        Create a tool entry in the space.

        Tools are stored at auth/tools/{tool_id} and can have capabilities
        granted to them via grant_capability_to_tool().

        Args:
            tool_id: Typed tool identifier (T_...)
            description: Optional description of the tool

        Returns:
            MessageCreated with message_hash and server_timestamp

        Raises:
            ValidationError: If tool creation fails
        """
        tool_data = {
            "tool_id": tool_id,
        }
        if description:
            tool_data["description"] = description

        return await self.set_plaintext_state(
            f"auth/tools/{tool_id}",
            json.dumps(tool_data),
        )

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

    async def create_invitation(self, description: str | None = None) -> Ed25519KeyPair:
        """
        Create an invitation tool that can add a new user to the space.

        Generates a new keypair, creates a tool entry for it, and grants
        the tool capabilities to create a user and assign them the "user" role.

        Args:
            description: Optional description of the invitation

        Returns:
            Ed25519KeyPair for the invitation tool. The recipient will use this
            keypair to authenticate and add themselves to the space.

        Raises:
            ValidationError: If tool or capability creation fails
        """
        keypair = generate_keypair()
        tool_id = keypair.to_tool_id()

        await self.create_tool(tool_id, description=description)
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
        return await _opaque_register_async(
            client=client,
            space_id=self.space_id,
            username=username,
            password=password,
            user_id=user_id,
            private_key=private_key,
            symmetric_root=self.symmetric_root,
            user_symmetric_key=user_symmetric_key,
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
        return await _opaque_change_password_async(
            client=client,
            space_id=self.space_id,
            username=username,
            new_password=new_password,
            user_id=user_id,
            private_key=private_key,
            symmetric_root=self.symmetric_root,
            user_symmetric_key=self.user_symmetric_key,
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

        from .crypto import encode_base64, sign_data

        # Derive space_id from the space keypair
        space_id = space_keypair.to_space_id()

        # Get the member_id of the caller (who is creating the space)
        created_by = self.member_id

        # Get current timestamp in milliseconds
        created_at = int(datetime.now(timezone.utc).timestamp() * 1000)

        # Create the canonical message to sign: {space_id}|{created_by}|{created_at}
        canonical_message = f"{space_id}|{created_by}|{created_at}"

        # Sign with the space's private key to prove ownership
        signature = sign_data(canonical_message.encode("utf-8"), space_keypair.private_key)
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
