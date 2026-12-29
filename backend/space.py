"""
Space - Core business logic for a single space

This class encapsulates all space operations including state management,
message handling, and WebSocket connections. It's designed to be:
- Framework-agnostic (works with FastAPI, Durable Objects, etc.)
- Self-contained (manages its own storage)
- Thread-safe for multi-worker deployments
"""

import asyncio
import time
import base64
import math
from typing import Optional, List, Dict, Any, Set, Tuple
from fastapi import WebSocket
import json

from data_store import DataStore
from message_store import MessageStore
from event_sourced_state_store import EventSourcedStateStore
from crypto import CryptoUtils
import signatures
from blob_store import BlobStore
from authorization import AuthorizationEngine
from identifiers import extract_public_key
from message_frame import validate_topic_id, validate_message_hash
from path_validation import validate_data_path, validate_user_path, PathValidationError
from exceptions import ChainConflictError, StateHeadConflictError
import secrets
import jwt

# OPAQUE support
from opaque_snake import (
    OpaqueServer,
    OpaqueClient,
    RegistrationRequest,
    RegistrationResponse,
    RegistrationUpload,
    CredentialRequest,
    CredentialResponse,
    CredentialFinalization,
    PasswordFile,
    AuthenticationError,
    SerializationError,
)


# JavaScript's Number.MAX_SAFE_INTEGER: the common cross-SDK timestamp domain.
_SAFE_INTEGER_MAX = 9_007_199_254_740_991
# Bound frame-triggered current-access store reads per socket. Keep-alives and
# broadcasts still force a check, so this never postpones expiry indefinitely.
_WEBSOCKET_CURRENT_CHECK_INTERVAL_MS = 5_000


class Space:
    """
    Represents a single space with its state, messages, and connections.

    Each space instance manages:
    - State storage (members, capabilities, metadata)
    - Message storage (per-topic message chains)
    - Active WebSocket connections
    - Authorization logic

    Can be used in:
    - FastAPI with per-space instances
    - Durable Objects (TypeScript port)
    - Other frameworks
    """

    #region init
    def __init__(
        self,
        space_id: str,
        message_store: MessageStore,
        data_store: DataStore,
        blob_store: Optional[BlobStore] = None,
        jwt_secret: Optional[str] = None,
        jwt_algorithm: str = "HS256",
        jwt_expiry_hours: int = 24
    ):
        """
        Initialize a Space instance.

        Args:
            space_id: Unique space identifier
            state_store: State store instance for this space
            message_store: Message store instance for this space
            blob_store: Optional blob store (shared across spaces for deduplication)
            jwt_secret: JWT signing secret (shared across all spaces for consistency)
            jwt_algorithm: JWT signing algorithm
            jwt_expiry_hours: JWT token expiry in hours
        """
        self.space_id = space_id
        self.message_store = message_store
        self.data_store = data_store
        self.blob_store = blob_store
        self.state_store = EventSourcedStateStore(message_store)

        # JWT configuration
        self.jwt_secret = jwt_secret
        self.jwt_algorithm = jwt_algorithm
        self.jwt_expiry_hours = jwt_expiry_hours

        # Initialize crypto and authorization
        self.crypto = CryptoUtils()
        self.authz = AuthorizationEngine(
            self.state_store,
            self.crypto,
            blob_store=self.blob_store,
            data_store=self.data_store
        )

        # WebSocket connections for this space: socket -> member it's for
        self.websockets: Dict[WebSocket, str] = {}
        # Last current-access check per socket, used only to rate-limit frames.
        self._websocket_current_checked_at: Dict[WebSocket, int] = {}
        # Cached stream decisions, valid only for one state chain head (any
        # state write, on any instance, moves the head and clears them):
        # (member_id, topic_id) -> (allowed, valid_until_ms or None). See
        # _stream_allowed.
        self._stream_decisions: Dict[Tuple[str, str], Tuple[bool, Optional[int]]] = {}
        self._stream_decisions_head: Optional[str] = None

        # In-memory challenge storage (for authentication)
        # In production, store in Redis with TTL
        self.challenges: Dict[str, Dict[str, Any]] = {}

        # OPAQUE protocol state storage (in-memory, ephemeral)
        # Keys are usernames, values contain state and expiration
        self._opaque_registration_state: Dict[str, Dict[str, Any]] = {}
        self._opaque_login_state: Dict[str, Dict[str, Any]] = {}
        self._opaque_state_expiry_seconds = 300  # 5 minutes

        # Cached OPAQUE server instance, with the setup entry it was built
        # from. The setup is re-read every time and the server rebuilt if it
        # changed (another instance may have replaced it).
        self._opaque_server: Optional[Any] = None
        self._opaque_server_setup: Optional[str] = None

    #region Authentication
    # ========================================================================
    # Authentication Operations
    # ========================================================================

    def create_challenge(self, member_id: str, expiry_seconds: int = 300) -> Dict[str, Any]:
        """
        Create an authentication challenge for a user or tool.

        Args:
            member_id: User or tool public key identifier (U_* or T_*)
            expiry_seconds: Challenge validity in seconds

        Returns:
            Dictionary with challenge and expires_at
        """
        # Standard base64 (with padding) of 32 random bytes: the only format
        # clients will sign (see signatures.is_canonical_challenge).
        challenge_bytes = secrets.token_bytes(signatures.CHALLENGE_BYTES)
        challenge = base64.b64encode(challenge_bytes).decode("ascii")
        expires_at = int(time.time() * 1000) + (expiry_seconds * 1000)

        challenge_key = member_id
        self.challenges[challenge_key] = {
            "challenge": challenge,
            "expires_at": expires_at
        }

        return {
            "challenge": challenge,
            "expires_at": expires_at
        }

    def verify_challenge(
        self,
        member_id: str,
        challenge: str,
        signature: str
    ) -> bool:
        """
        Verify a signed challenge for authentication.

        Works for both users (U_*) and tools (T_*). Tools can authenticate
        to make API requests, but their permissions are still limited by
        their capabilities (no ambient authority).

        Args:
            member_id: User or tool public key identifier (U_* or T_*)
            challenge: The challenge string to verify
            signature: Base64-encoded signature over
                "reeeductio auth v1|{space_id}|{member_id}|{challenge}"

        Returns:
            True if verification succeeds

        Raises:
            ValueError: If challenge not found, expired, signature invalid,
                membership is inactive, or tool expiry is invalid/currently past
        """
        challenge_key = member_id

        # Only canonical challenges (standard base64 of 32 bytes) are ever issued
        if not signatures.is_canonical_challenge(challenge):
            raise ValueError("Challenge mismatch: malformed challenge")

        # Check if challenge exists
        if challenge_key not in self.challenges:
            raise ValueError("Challenge not found")

        stored = self.challenges[challenge_key]

        # Check if expired
        if stored["expires_at"] < int(time.time() * 1000):
            del self.challenges[challenge_key]
            raise ValueError("Challenge expired")

        # Check if challenge matches
        if stored["challenge"] != challenge:
            raise ValueError("Challenge mismatch")

        # Extract public key bytes and verify signature
        try:
            user_pubkey_bytes = extract_public_key(member_id)
        except Exception as e:
            raise ValueError(f"Invalid user identifier: {e}")

        signing_input = signatures.auth_signing_input(self.space_id, member_id, challenge)
        try:
            signature_bytes = base64.b64decode(signature, validate=True)
        except Exception:
            raise ValueError("Invalid signature")

        if not signatures.verify(signing_input, signature_bytes, user_pubkey_bytes):
            raise ValueError("Invalid signature")

        # Only a current member may log in. Membership itself remains
        # enabled-only (M9); tool expiry is a separate current-access check.
        if not self.is_active_member(member_id):
            raise ValueError("Not a member of this space")
        self.check_current_access(member_id)

        # Clean up challenge
        del self.challenges[challenge_key]

        return True

    def create_jwt(self, member_id: str) -> dict:
        """
        Create a JWT token for an authenticated user or tool.

        Tools can authenticate to make API requests (e.g., uploading photos),
        but their permissions are still limited by their capabilities.

        Args:
            member_id: User or tool public key identifier (U_* or T_*)

        Returns:
            Dictionary with token and expires_at (in milliseconds)

        Raises:
            ValueError: If JWT secret is not configured
        """
        if not self.jwt_secret:
            raise ValueError("JWT secret not configured")

        now_seconds = int(time.time())
        expiry_seconds = now_seconds + (self.jwt_expiry_hours * 3600)

        payload = {
            "space_id": self.space_id,
            "id": member_id,
            "iat": now_seconds,
            "exp": expiry_seconds
        }

        token = jwt.encode(payload, self.jwt_secret, algorithm=self.jwt_algorithm)
        return {
            "token": token,
            "expires_at": expiry_seconds * 1000  # Return milliseconds
        }

    def verify_jwt(self, token: str) -> dict:
        """
        Verify and decode a JWT token.

        Args:
            token: JWT token string

        Returns:
            Decoded payload dictionary

        Raises:
            ValueError: If token is invalid, expired, or for wrong space
        """
        if not self.jwt_secret:
            raise ValueError("JWT secret not configured")

        try:
            payload = jwt.decode(token, self.jwt_secret, algorithms=[self.jwt_algorithm])

            # Verify token is for this space
            if payload.get("space_id") != self.space_id:
                raise ValueError("Token space mismatch")

            return payload

        except jwt.ExpiredSignatureError:
            raise ValueError("Token expired")
        except jwt.InvalidTokenError:
            raise ValueError("Invalid token")

    def refresh_jwt(self, token: str) -> dict:
        """
        Refresh a JWT token (verify old token and issue new one).

        Args:
            token: Current JWT token string

        Returns:
            Dictionary with new token and expires_at (in milliseconds)

        Raises:
            ValueError: If token is invalid, expired, for wrong space, the
                member is no longer active, or the tool is expired/malformed
        """
        # Verify the current token and re-check membership: disabling or
        # removing a member must invalidate their otherwise unexpired JWT for
        # refresh as well as for new logins.
        payload = self.verify_jwt(token)
        member_id = payload.get("id")
        if not isinstance(member_id, str) or not self.is_active_member(member_id):
            raise ValueError("Not a member of this space")
        self.check_current_access(member_id)

        return self.create_jwt(member_id)

    def authenticate_request(self, token: str) -> dict:
        """
        Authenticate a request using JWT token (convenience method for endpoints).

        This is a simple wrapper around verify_jwt with the same behavior.
        Endpoints can use this to authenticate and get user info.

        Args:
            token: JWT token string

        Returns:
            Dictionary with space_id and public_key

        Raises:
            ValueError: If token is invalid, expired, or for wrong space
        """
        return self.verify_jwt(token)

    def authenticate_current(self, token: str, *, membership_first: bool = False) -> dict:
        """Authenticate a read/current-access endpoint and check tool expiry.

        Users are unchanged; tools must be active and unexpired. State reads use
        ``membership_first=True`` to preserve their established error ordering.
        M2 write paths must keep using :meth:`authenticate_request` so their
        initial state-head read and subsequent write gate retain the required
        ordering.
        """
        member = self.authenticate_request(token)
        member_id = member.get("id")
        if membership_first and (
            not isinstance(member_id, str) or not self.is_active_member(member_id)
        ):
            raise ValueError("Not a member of this space")
        self.check_current_access(member_id)
        return member

    #region State
    # ========================================================================
    # State Operations
    # ========================================================================

    def get_state(self, path: str, token: str) -> Dict[str, Any]:
        """
        Get state value by path with authentication and authorization.

        Args:
            path: State path to retrieve
            token: JWT authentication token

        Returns:
            State data dictionary

        Raises:
            ValueError: If auth fails, permission denied, or state not found
            PathValidationError: If path contains invalid characters or wildcards
        """
        # Validate path
        try:
            validate_user_path(path)
        except PathValidationError as e:
            raise ValueError(f"Invalid path: {e}")

        # Authenticate the member and current tool access (user or tool).
        member = self.authenticate_current(token, membership_first=True)

        # Any active member may read state (see _check_state_read)
        self._check_state_read(member)

        # Get state - In the event-sourced state model,
        # the current state for `path` is the most recent
        # message in topic "state" with type `path`
        state = self.message_store.get_most_recent_message(
            space_id=self.space_id,
            topic_id="state",
            type=path
        )
        if state is None:
            raise ValueError("State not found")

        return state

    def _check_state_operation(
        self,
        path: str,
        data: str,
        signed_by: str,
        at_time: Optional[int] = None
    ) -> None:
        """
        Validate state-specific constraints before allowing a state message to be posted.

        This includes chain-of-trust verification, capability grant validation,
        role grant validation, and tool creation verification.

        Args:
            path: State path being modified
            data: Base64-encoded state data
            signed_by: Typed identifier of the signer (user or tool)
            at_time: Server timestamp the message will get (ms), for role expiry

        Raises:
            ValueError: If validation fails
        """
        print("Checking state operation")

        # Validate path
        try:
            validate_user_path(path)
        except PathValidationError as e:
            raise ValueError(f"Invalid path: {e}")

        # A tool registration is valid only if a user sends it (H6)
        if self.authz.invalid_tool_registration(signed_by, path, data):
            raise ValueError("Tool registrations must be sent by a user")

        # CRITICAL SECURITY: the signer must be an active member (registered,
        # enabled, with a chain of trust back to the admin), for member
        # creation and every other write alike. This also stops database
        # tampering where an adversary inserts a key directly into the database.
        if not self.is_active_member(signed_by):
            raise ValueError(f"Signer {signed_by} isn't an active member")

        # For capability paths, validate capability structure. A delete (empty
        # data) revokes a grant rather than making one, so it needs only
        # delete permission on the path, checked by the caller.
        if data and self.is_capability_path(path):
            print("State operation is capability path")
            # Decode and validate capability
            import base64
            import json
            try:
                decoded = base64.b64decode(data)
                capability_dict = json.loads(decoded)
            except Exception as e:
                raise ValueError(f"Capability grants must be base64-encoded JSON objects: {e}")

            # Verify the capability grant (privilege escalation check for users)
            print("Verifying capability grant")
            if not self.verify_capability_grant(path, capability_dict, signed_by, at_time):
                print("Capability grant verification failed")
                raise ValueError("Invalid capability grant or privilege escalation")
        else:
            print("State operation is not capability grant")

        # For role grant paths, validate role grant structure (deletes revoke; see above)
        if data and self.authz.is_role_grant_path(path):
            # Decode and validate role grant
            import base64
            import json
            try:
                decoded = base64.b64decode(data)
                role_grant_dict = json.loads(decoded)
            except Exception as e:
                raise ValueError(f"Role grants must be base64-encoded JSON objects: {e}")

            # Path-content consistency validation
            parts = path.strip('/').split('/')
            if len(parts) >= 5:
                path_user_id = parts[2]
                path_role_id = parts[4]

                if role_grant_dict.get("user_id") != path_user_id:
                    raise ValueError(f"Role grant user_id mismatch: path has '{path_user_id}' but data has '{role_grant_dict.get('user_id')}'")

                if role_grant_dict.get("role_id") != path_role_id:
                    raise ValueError(f"Role grant role_id mismatch: path has '{path_role_id}' but data has '{role_grant_dict.get('role_id')}'")

            # Verify the role grant (subset checking)
            if not self.authz.verify_role_grant(self.space_id, path, role_grant_dict, signed_by, at_time):
                raise ValueError("Invalid role grant or privilege escalation")
        else:
            print("State operation is not role grant")


    async def set_state(
        self,
        path: str,
        prev_hash: Optional[str],
        data: str,
        message_hash: str,
        signature: str,
        token: str,
        state_head: Optional[str]
    ) -> int:
        """
        Set state value by posting a message to the "state" topic.

        State is stored as messages with the state path in the "type" field.
        This creates an immutable audit log of all state changes.

        Args:
            path: State path to set (becomes the message "type")
            prev_hash: Hash of previous message in state topic chain (None for first)
            state_head: Signed state anchor; must equal prev_hash for state messages
            data: Base64-encoded state data
            message_hash: SHA256 hash of the message (client-computed)
            signature: Ed25519 signature over message_hash by sender
            token: JWT authentication token

        Returns:
            server_timestamp: Timestamp when state message was stored (milliseconds)

        Raises:
            ValueError: If auth fails, permission denied, validation fails, or chain conflict
            PathValidationError: If path contains invalid characters or wildcards
        """
        # Simply delegate everything to post_message() with path as the message type
        # The "state" topic handler in post_message will call _check_state_operation
        # to do state-specific validation (capabilities, roles, chain of trust, etc.)
        return await self.post_message(
            topic_id="state",
            message_hash=message_hash,
            msg_type=path,  # State path IS the message type!
            prev_hash=prev_hash,
            data=data,
            signature=signature,
            token=token,
            state_head=state_head
        )

    def list_state(self, prefix: str) -> List[Dict[str, Any]]:
        """List state entries matching prefix"""
        return self.state_store.list_state(self.space_id, prefix)


    #region Messages
    # ========================================================================
    # Message Operations
    # ========================================================================

    async def post_message(
        self,
        topic_id: str,
        message_hash: str,
        msg_type: str,
        prev_hash: Optional[str],
        data: str,
        signature: str,
        token: str,
        state_head: Optional[str]
    ) -> int:
        """
        Post a message to a topic with authentication and validation.

        Stores the message and broadcasts it to all connected WebSocket clients.

        Args:
            topic_id: Topic identifier
            message_hash: SHA256 hash of the message
            msg_type: Message type (e.g., "chat.text", "chat.image")
            prev_hash: Hash of previous message in chain (None for first)
            state_head: Required-nullable signed anchor, current at write time
            data: Base64-encoded encrypted message content
            signature: Base64-encoded Ed25519 signature
            token: JWT authentication token

        Returns:
            server_timestamp: Timestamp when message was stored (milliseconds)

        Raises:
            ValueError: If auth fails, permission denied, or validation fails
            ChainConflictError: If the destination or state anchor is stale
        """
        # Authenticate and complete all stateless validation before reading
        # authorization state. The signed anchor must be explicit and canonical.
        validate_topic_id(topic_id)
        validate_message_hash(message_hash)
        user = self.authenticate_request(token)
        sender = user["id"]

        # Validate the binary-v2 hash and signature before any stateful authorization.
        expected_hash = self.compute_message_hash(
            topic_id, msg_type, prev_hash, data, sender, state_head
        )
        if expected_hash != message_hash:
            raise ValueError("Message hash mismatch")

        signature_bytes = self.crypto.base64_decode(signature)
        sender_bytes = extract_public_key(sender)
        if not self.verify_message_signature(message_hash, signature_bytes, sender_bytes):
            raise ValueError("Invalid message signature")

        # Bracket the authorization sequence with an optimistic anchor check.
        # add_message repeats this check in its append transaction, so a state
        # append on another instance after this read still causes a conflict.
        head = self.message_store.get_chain_head(self.space_id, "state")
        current_state_head = head["message_hash"] if head else None
        if state_head != current_state_head:
            raise StateHeadConflictError(
                f"State head conflict: message is anchored to {state_head}, "
                f"current state head is {current_state_head}"
            )

        # The message's timestamp, fixed up front: every authorization check
        # below is made as of this time, so a client replaying the chain can
        # reproduce it from the stored message. It's strictly later than the
        # message this one links to, so timestamps strictly increase along a
        # topic's chain (the chain write below only succeeds if prev_hash is
        # still the head) and "as of time T" is never ambiguous.
        server_timestamp = int(time.time() * 1000)
        if prev_hash is not None:
            prev_msg = self.message_store.get_message_by_hash(self.space_id, topic_id, prev_hash)
            if prev_msg is not None and prev_msg["server_timestamp"] >= server_timestamp:
                server_timestamp = prev_msg["server_timestamp"] + 1

        # A tool must be an active member, unexpired and under its use limit. The
        # use itself is counted atomically just before the write (below).
        use_limit = self._tool_write_gate(sender, server_timestamp)

        # Check create permission
        # state topic is special - Doesn't require topic permission to send
        if topic_id != "state" and not self.check_permission(
            sender, "create", f"topics/{topic_id}/messages/", at_time=server_timestamp
        ):
            raise ValueError("No post permission")

        # For state-events topic, also check state-specific authorization
        if topic_id == "state":
            path = msg_type  # Path is stored in the type field for state events

            # Validate path first - before authentication or authorization
            # This prevents wildcard injection attacks
            try:
                validate_user_path(path)
            except PathValidationError as e:
                raise ValueError(f"Invalid path: {e}")

            # Perform state-specific validation (chain of trust, capabilities, roles, tool creation)
            self._check_state_operation(path, data, sender, server_timestamp)

            # Determine operation type based on data and existing state
            if data:
                # Set/create operation - check if state exists
                existing = self.state_store.get_state(self.space_id, path)
                operation = "modify" if existing else "create"
            else:
                # Delete operation (empty data)
                operation = "delete"

            # Check permission for this specific state path
            # Use unified namespace: prefix with "state/"
            if not self.check_permission(sender, operation, f"state/{path}", at_time=server_timestamp):
                raise ValueError(f"No {operation} permission for state path: {path}")

        # Count the tool's use (atomically, against its limit) only now that
        # the write is authorized, and give it back if the write fails
        reserved = self._reserve_tool_use(sender, use_limit)

        # Store message with atomic chain validation
        try:
            self.message_store.add_message(
                space_id=self.space_id,
                topic_id=topic_id,
                message_hash=message_hash,
                msg_type=msg_type,
                prev_hash=prev_hash,
                data=data,
                sender=sender,
                signature=signature,
                server_timestamp=server_timestamp,
                state_head=state_head
            )
        except ChainConflictError:
            self._release_tool_use(sender, reserved)
            # Preserve the typed conflict for direct callers and HTTP 409 mapping.
            raise
        except Exception:
            self._release_tool_use(sender, reserved)
            raise

        if topic_id == "state":
            # A use-limited tool's counter starts once its authorized create
            # is committed, and only if it has none (never reset). (H9)
            if operation == "create" and self.authz.is_tool_definition_path(msg_type):
                self._initialize_tool_usage(msg_type, data)
            # A disabled or removed member's or tool's open sockets are
            # closed (H7, M9)
            if self._is_registration_path(msg_type):
                member_id = msg_type.split("/")[2]
                if not self._stream_member_present(member_id):
                    await self.close_member_websockets(member_id)

        # Broadcast to WebSocket subscribers
        message_dict = {
            "message_hash": message_hash,
            "topic_id": topic_id,
            "type": msg_type,
            "prev_hash": prev_hash,
            "data": data,
            "sender": sender,
            "signature": signature,
            "server_timestamp": server_timestamp,
            "state_head": state_head
        }
        await self.broadcast_message(message_dict)

        return server_timestamp

    def get_messages(
        self,
        topic_id: str,
        token: str,
        from_ts: Optional[int] = None,
        to_ts: Optional[int] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Query messages with authentication and permission check.

        Args:
            topic_id: Topic identifier
            token: JWT authentication token
            from_ts: Optional start timestamp (inclusive)
            to_ts: Optional end timestamp (inclusive)
            limit: Maximum number of messages to return

        Returns:
            List of message dictionaries

        Raises:
            ValueError: If auth fails or permission denied
        """
        # Validate even when the topic has no messages.
        validate_topic_id(topic_id)

        # Authenticate
        user = self.authenticate_current(token, membership_first=topic_id == "state")

        self._check_topic_read(user, topic_id)

        # Get messages
        return self.message_store.get_messages(
            self.space_id,
            topic_id,
            from_ts,
            to_ts,
            limit
        )

    def _check_state_read(self, member: Dict[str, Any]) -> None:
        """
        Reading state is the one ambient right: every current member, user or
        unexpired tool, may read the whole state topic, a state message by
        hash, and any state path, with no capability.

        It's ambient because nothing works without it: writing state needs
        the chain head, and checking any message needs the members, roles
        and rights in state. Callers use :meth:`authenticate_current`, which
        refuses expired/malformed-expiry tools; this check refuses disabled
        or removed members. Membership itself remains enabled-only (M9).
        """
        member_id = member.get("id")
        if not isinstance(member_id, str) or not self.is_active_member(member_id):
            raise ValueError("Not a member of this space")

    def _check_topic_read(self, member: Dict[str, Any], topic_id: str) -> None:
        """Reading a topic: state is ambient (above); every other topic needs a read capability."""
        if topic_id == "state":
            self._check_state_read(member)
        else:
            if not self.check_permission(member["id"], "read", f"topics/{topic_id}/messages/"):
                raise ValueError("No read permission for topic")

    def get_message_by_hash(self, topic_id: str, message_hash: str, token: str) -> Dict[str, Any]:
        """
        Get a specific message by hash with authentication and permission check.

        Args:
            topic_id: Topic identifier
            message_hash: Message hash
            token: JWT authentication token

        Returns:
            Message dictionary

        Raises:
            ValueError: If auth fails, permission denied, or message not found
        """
        validate_topic_id(topic_id)
        validate_message_hash(message_hash)

        # Authenticate and check current tool access.
        user = self.authenticate_current(token, membership_first=topic_id == "state")

        # Check read permission for the topic (before DB query for better security)
        self._check_topic_read(user, topic_id)

        # Get message
        message = self.message_store.get_message_by_hash(self.space_id, topic_id, message_hash)
        if not message:
            raise ValueError("Message not found")

        return message

    #region KV Data
    # ========================================================================
    # KV Data Operations
    # ========================================================================

    def _validate_data_path(self, path: str) -> str:
        """Validate a canonical path before auth, permission, or store access."""
        try:
            validate_data_path(path)
            return path
        except PathValidationError as e:
            raise ValueError(f"Invalid path: {e}")

    def _get_data_at_path(self, path: str) -> Optional[Dict[str, Any]]:
        """Read a data entry and reject a record stored for a different path."""
        requested_path = self._validate_data_path(path)
        data = self.data_store.get_data(self.space_id, requested_path)
        if data is not None and data.get("path") != requested_path:
            raise ValueError(
                f"Data path mismatch: requested '{requested_path}', stored '{data.get('path')}'"
            )
        return data

    def get_data(self, path: str, token: str) -> Dict[str, Any]:
        """
        Get state value by path with authentication and authorization.

        Args:
            path: State path to retrieve
            token: JWT authentication token

        Returns:
            KV data dictionary

        Raises:
            ValueError: If auth fails, permission denied, or state not found
            PathValidationError: If path contains invalid characters or wildcards
        """
        path = self._validate_data_path(path)

        # Authenticate the JWT and current tool access.
        member = self.authenticate_current(token)

        # Check read permission for the exact requested data path (before DB query)
        if not self.check_permission(member["id"], "read", f"data/{path}"):
            raise ValueError("No read permission")

        # Fetch the data and verify that the record is for this exact path.
        data = self._get_data_at_path(path)
        if not data:
            raise ValueError("Data not found")
        # Return result
        return data
    
    def set_data(
            self,
            path: str,
            data: str,
            signature: str,
            signed_by: str,
            signed_at: int,
            state_head: Optional[str],
            token: str
    ):
        """
        Set data value by path with authentication and authorization.

        Args:
            path: Data store path (KV key) to write
            data: KV value to store (base64)
            signature: Sender's signature
            signed_by: ID of sender
            signed_at: Signature timestamp
            state_head: State chain head the writer saw. Must be the current
                head, so the write is authorized against exactly the state
                readers will check it against. A stale head is a conflict:
                the client gets the new head and signs again.
            token: JWT authentication token

        Returns:
            Server timestamp

        Raises:
            ValueError: If auth fails or permission denied
            ChainConflictError: If the state head or KV row changed
            PathValidationError: If path contains invalid characters or wildcards
        """
        # Validate before authentication, permission checks, signature
        # verification, or any store access. The exact path is signed/stored.
        path = self._validate_data_path(path)

        # Authenticate
        member = self.authenticate_request(token)
        if signed_by != member["id"]:
            raise ValueError("Signer does not match")

        # Get current timestamp (before db operations)
        server_timestamp = int(time.time() * 1000)

        # Bracket every stateful authorization read with this initial anchor.
        # The conditional store revalidates it again in the write transaction.
        head = self.message_store.get_chain_head(self.space_id, "state")
        current_head = head["message_hash"] if head else None
        if state_head != current_head:
            raise StateHeadConflictError(
                f"State head conflict: entry is anchored to {state_head}, current state head is {current_head}"
            )

        # Tools: active, unexpired, under their use limit (counted below)
        use_limit = self._tool_write_gate(member["id"], server_timestamp)

        CLOCK_SKEW_THRESHOLD = 60_000 # 60 seconds
        if server_timestamp - signed_at > CLOCK_SKEW_THRESHOLD:
            raise ValueError("Signature is too far in the past")
        if signed_at - server_timestamp > CLOCK_SKEW_THRESHOLD:
            raise ValueError("Signature is too far in the future")

        # Fetch the current data (if any), rejecting a swapped record rather
        # than treating it as absent, and verify that we're not replacing a
        # newer version with an older one.
        current_data = self._get_data_at_path(path)
        if current_data:
            current_timestamp = current_data.get("signed_at", None)
            if current_timestamp and current_timestamp > signed_at:
                raise ValueError("Signature is older than current data - Possible replay attack")

        # Determine operation type based on data and existing contents
        if data:
            # Set/create operation - check if data exists
            existing = self._get_data_at_path(path)
            operation = "modify" if existing else "create"
        else:
            # Delete operation (empty data)
            operation = "delete"

        # Check permission for this specific data path
        if not self.check_permission(member["id"], operation, f"data/{path}", at_time=signed_at):
            raise ValueError(f"No {operation} permission for data path: {path}")
        
        # Save the data in the store, counting a tool's use first (H9)
        reserved = self._reserve_tool_use(member["id"], use_limit)
        try:
            self.data_store.set_data_if_state_head(
                self.space_id, path, data, signature, signed_by, signed_at,
                state_head, operation, self.message_store
            )
        except Exception:
            self._release_tool_use(member["id"], reserved)
            raise

        return server_timestamp
    
    def delete_data(
        self,
        path: str,
        token: str
    ):
        """
        Delete data value by path with authentication and authorization.

        Args:
            path: Data store path (KV key) to write
            token: JWT authentication token

        Raises:
            ValueError: If auth fails or permission denied
            ChainConflictError: If the state head or KV row changed
            PathValidationError: If path contains invalid characters or wildcards
        """
        path = self._validate_data_path(path)

        # Authenticate
        member = self.authenticate_request(token)

        # Capture the authorization anchor before every stateful check. The
        # conditional transaction revalidates it and the stored KV path.
        head = self.message_store.get_chain_head(self.space_id, "state")
        expected_head = head["message_hash"] if head else None

        use_limit = self._tool_write_gate(member["id"], int(time.time() * 1000))

        # Check permission for this specific data path
        if not self.check_permission(member["id"], "delete", f"data/{path}"):
            raise ValueError(f"No delete permission for data path: {path}")

        # Remove the data from the store, counting a tool's use first
        reserved = self._reserve_tool_use(member["id"], use_limit)
        try:
            self.data_store.delete_data_if_state_head(
                self.space_id, path, expected_head, self.message_store
            )
        except Exception:
            self._release_tool_use(member["id"], reserved)
            raise

    #region Authorization
    # ========================================================================
    # Authorization
    # ========================================================================

    def check_permission(
        self,
        user_id: str,
        operation: str,
        path: str,
        at_time: Optional[int] = None
    ) -> bool:
        """Check if user has permission for operation on path, as of at_time (default now)"""
        return self.authz.check_permission(
            self.space_id,
            user_id,
            operation,
            path,
            at_time
        )

    def verify_capability_grant(
        self,
        path: str,
        capability_dict: dict,
        signed_by: str,
        at_time: Optional[int] = None
    ) -> bool:
        """Verify a capability grant is valid"""
        return self.authz.verify_capability_grant(
            self.space_id,
            path,
            capability_dict,
            signed_by,
            at_time
        )

    def is_capability_path(self, path: str) -> bool:
        """Check if path is a capability path"""
        return self.authz.is_capability_path(path)

    def is_active_member(self, member_id: str) -> bool:
        """
        Whether a user or tool is an active member of this space: the space
        owner, or registered with "enabled": true by a signer who was active
        at the time (AuthorizationEngine.is_active_member, AUDIT_2026_11 M9).

        This is deliberately enabled-only and has no wall-clock expiry (M9).
        Current-access boundaries layer tool expires_at on top of it; the
        historical authorization checks retain their existing semantics.
        """
        return self.authz.is_active_member(self.space_id, member_id)

    def is_space_admin(self, user_id: str) -> bool:
        """
        Check if user is a space admin (currently just the space owner).

        Args:
            user_id: The user's public key identifier (U_...)

        Returns:
            True if user is the space owner (public keys match)
        """
        # Compare raw public key bytes (user_id has U_ prefix, space_id has C_ prefix)
        user_pubkey = extract_public_key(user_id)
        space_pubkey = extract_public_key(self.space_id)
        return user_pubkey == space_pubkey

    def _is_registration_path(self, path: str) -> bool:
        """auth/users/{id} or auth/tools/{id}"""
        parts = path.strip('/').split('/')
        return len(parts) == 3 and parts[0] == 'auth' and parts[1] in ('users', 'tools')

    def _load_tool_definition(self, tool_id: str) -> Dict[str, Any]:
        """Load a current tool definition and strictly validate its expiry.

        Missing/null expiry means no expiry. Expiry is a finite number in the
        cross-SDK safe-integer domain. use_limit is intentionally validated
        only by the write gate, preserving prior login/read/stream behavior.
        """
        tool_data = self.state_store.get_state(self.space_id, f"auth/tools/{tool_id}")
        try:
            tool_def = json.loads(base64.b64decode(tool_data['data']))
        except Exception as e:
            raise ValueError(f"Invalid tool definition for {tool_id}: {e}")
        if not isinstance(tool_def, dict):
            raise ValueError(f"Invalid tool definition for {tool_id}")

        expires_at = tool_def.get('expires_at')
        if expires_at is not None:
            valid_number = (
                not isinstance(expires_at, bool)
                and isinstance(expires_at, (int, float))
                and (not isinstance(expires_at, float) or math.isfinite(expires_at))
                and -_SAFE_INTEGER_MAX <= expires_at <= _SAFE_INTEGER_MAX
            )
            if not valid_number:
                raise ValueError(f"Invalid tool definition for {tool_id}: bad expires_at")

        return tool_def

    def check_current_access(
        self, member_id: str, now: Optional[int] = None
    ) -> Optional[Dict[str, Any]]:
        """Return a tool's current definition if that tool may access now.

        Users return None and are unaffected. Tools must still be enabled
        members, but current access deliberately neither validates use_limit
        nor inspects use_count: limit errors/exhaustion never block login or
        reads. Expiry is past only when now > expires_at; equality is valid.
        """
        if not isinstance(member_id, str) or not member_id.startswith('T'):
            return None
        if now is None:
            now = int(time.time() * 1000)
        if not self.is_active_member(member_id):
            raise ValueError(f"Tool {member_id} isn't an active member of this space")
        tool_def = self._load_tool_definition(member_id)
        expires_at = tool_def.get('expires_at')
        if expires_at is not None and now > expires_at:
            raise ValueError(f"Tool {member_id} has expired")
        return tool_def

    def _tool_write_gate(self, member_id: str, now: int) -> Optional[int]:
        """
        Check that a tool may write at all, before a write is processed.

        Called for every write: message posts (any topic, state included),
        data writes and deletes, and blob uploads. Users aren't limited.

        A tool must be an active member, its expires_at (if set) must not have
        passed, and it must be below its use_limit (if set). The use limit is
        checked here only to fail early; the use is counted atomically by
        _reserve_tool_use just before the write, which is what enforces it.
        """
        tool_def = self.check_current_access(member_id, now)
        if tool_def is None:
            return None
        use_limit = tool_def.get('use_limit')
        if use_limit is None:
            return None
        if (
            isinstance(use_limit, bool)
            or not isinstance(use_limit, int)
            or not 0 <= use_limit <= _SAFE_INTEGER_MAX
        ):
            raise ValueError(f"Invalid tool definition for {member_id}: bad use_limit")

        usage = self.message_store.get_tool_usage(self.space_id, member_id)
        if usage and usage['use_count'] >= use_limit:
            raise ValueError(f"Tool {member_id} has exceeded use limit ({use_limit})")
        return use_limit

    def _reserve_tool_use(self, member_id: str, use_limit: Optional[int]) -> bool:
        """
        Count one use of a use-limited tool, atomically, right before its write.

        Returns True if a use was counted (to be released if the write fails).
        Raises ValueError if the limit has been reached, so parallel requests,
        on any instance, can never exceed it.
        """
        if use_limit is None:
            return False
        now = int(time.time() * 1000)
        if not self.message_store.try_consume_tool_use(self.space_id, member_id, use_limit, now):
            raise ValueError(f"Tool {member_id} has exceeded use limit ({use_limit})")
        return True

    def _release_tool_use(self, member_id: str, reserved: bool) -> None:
        """Give back a use reserved for a write that then failed"""
        if reserved:
            try:
                self.message_store.release_tool_use(self.space_id, member_id)
            except Exception as e:
                print(f"Failed to release tool use for {member_id}: {e}")

    def _initialize_tool_usage(self, path: str, data: str) -> None:
        """After an authorized tool create: start its counter if it has a use_limit"""
        try:
            tool_def = json.loads(base64.b64decode(data))
        except Exception:
            return
        if isinstance(tool_def, dict) and tool_def.get('use_limit') is not None:
            self.message_store.initialize_tool_usage(self.space_id, path.split('/')[2])

    #region Blobs
    # ========================================================================
    # Blob Management
    # ========================================================================

    def _authorize_blob(self, member_id: str, token: str, operation: str, blob_id: str, blob_metadata=None) -> bool:
        """
        The one blob rule, for users and tools alike: a JWT for a current
        member (including current tool expiry), and
        check_permission(member, operation, "blobs/{blob_id}").
        There is no ambient blob authority (backend TODO 20). For a tool,
        check_permission is E(T) = R(T) ∩ R(creator(T)) as for everything
        else, so its creator needs the same blob capability. must_be_owner on
        a blob capability means the member holds a reference to the blob in
        this space (it uploaded it).

        Download and delete also need the blob to be referenced in this space:
        that decides which blobs belong to the space, not who may act on them.
        """
        self.verify_jwt(token)

        if not self.is_active_member(member_id):
            raise ValueError("Not a member of this space")
        self.check_current_access(member_id)

        if operation != "create" and not blob_metadata.has_reference(self.space_id):
            raise ValueError("Blob belongs to a different space")

        if not self.check_permission(member_id, operation, f"blobs/{blob_id}"):
            raise ValueError(f"No {operation} permission for blobs/{blob_id}")
        return True

    def authorize_blob_upload(self, user_id: str, token: str, blob_id: str) -> bool:
        """
        Authorize a blob upload (direct, or a presigned upload URL): create
        on blobs/{blob_id}.

        Raises:
            ValueError: If authorization fails
        """
        return self._authorize_blob(user_id, token, "create", blob_id)

    def authorize_blob_download(self, user_id: str, token: str, blob_metadata, blob_id: str) -> bool:
        """
        Authorize a blob download (direct, or a presigned download URL): read
        on blobs/{blob_id}, for a blob referenced in this space.

        Raises:
            ValueError: If authorization fails
        """
        return self._authorize_blob(user_id, token, "read", blob_id, blob_metadata)

    def authorize_blob_delete(self, user_id: str, token: str, blob_metadata, blob_id: str) -> bool:
        """
        Authorize a blob deletion (removal of the caller's reference): delete
        on blobs/{blob_id}, for a blob referenced in this space. An owner-only
        delete is {"op": "delete", "path": "blobs/{any}", "must_be_owner": true}.

        Raises:
            ValueError: If authorization fails
        """
        return self._authorize_blob(user_id, token, "delete", blob_id, blob_metadata)

    def create_blob_upload_attempt(
        self, user_id: str, token: str, blob_id: str, max_size: int
    ) -> Optional[dict]:
        """Authorize and create a presigned attempt, or return None for direct stores."""
        if not self.blob_store:
            raise ValueError("Blob store not configured for this space")
        if not self.blob_store.supports_presigned_uploads:
            return None

        # Initiation is a write: access/expiry, use-limit validation, and one
        # atomic reservation all apply before any backend-side attempt exists.
        use_limit = self._tool_write_gate(user_id, int(time.time() * 1000))
        self.authorize_blob_upload(user_id, token, blob_id)
        reserved = self._reserve_tool_use(user_id, use_limit)
        try:
            attempt = self.blob_store.create_upload_attempt(
                blob_id, self.space_id, user_id, max_size
            )
        except Exception:
            self._release_tool_use(user_id, reserved)
            raise
        if attempt is None:
            # Direct-only store: the following direct upload performs its own
            # gate and reservation, so do not leave this speculative use counted.
            self._release_tool_use(user_id, reserved)
        return attempt

    def complete_blob_upload(
        self, user_id: str, token: str, blob_id: str, upload_id: str, max_size: int
    ) -> dict:
        """Complete a presigned attempt without charging or rechecking its use count."""
        if not self.blob_store:
            raise ValueError("Blob store not configured for this space")

        # _authorize_blob verifies the JWT, active membership, current access /
        # expiry, and create permission. Deliberately do not call the full
        # _tool_write_gate: a use_limit=1 tool paid when the attempt was issued.
        self.authorize_blob_upload(user_id, token, blob_id)
        return self.blob_store.complete_upload_attempt(
            blob_id, self.space_id, user_id, upload_id, max_size
        )

    def upload_blob(self, user_id: str, token: str, blob_id: str, blob_data: bytes) -> dict:
        """
        Upload a blob to the space with authorization and validation.

        Args:
            user_id: The user's public key
            token: JWT token to verify
            blob_id: Content-addressed identifier for the blob
            blob_data: Raw binary blob data

        Returns:
            Dictionary with blob_id and size

        Raises:
            ValueError: If authorization fails, blob_id mismatch, or blob_store not configured
        """
        if not self.blob_store:
            raise ValueError("Blob store not configured for this space")

        # Tools: active, unexpired, under their use limit (counted below)
        use_limit = self._tool_write_gate(user_id, int(time.time() * 1000))

        # Authorize upload
        self.authorize_blob_upload(user_id, token, blob_id)

        # Verify blob_id matches content hash
        expected_blob_id = CryptoUtils.compute_blob_id(blob_data)
        if blob_id != expected_blob_id:
            raise ValueError(f"blob_id mismatch: provided {blob_id}, expected {expected_blob_id}")

        # Store blob with ownership metadata, counting a tool's use first
        reserved = self._reserve_tool_use(user_id, use_limit)
        try:
            self.blob_store.add_blob(blob_id, blob_data, self.space_id, user_id)
        except Exception:
            self._release_tool_use(user_id, reserved)
            raise

        return {
            "blob_id": blob_id,
            "size": len(blob_data)
        }

    def download_blob(self, user_id: str, token: str, blob_id: str) -> Optional[bytes]:
        """
        Download a blob from the space with authorization.

        Args:
            user_id: The user's public key
            token: JWT token to verify
            blob_id: Content-addressed identifier for the blob

        Returns:
            Blob data if found and authorized, None if not found

        Raises:
            ValueError: If authorization fails or blob_store not configured
        """
        if not self.blob_store:
            raise ValueError("Blob store not configured for this space")

        # Refuse expired/malformed tools before even looking up blob metadata.
        self.check_current_access(user_id)

        # Get blob metadata for authorization
        metadata = self.blob_store.get_blob_metadata(blob_id)
        if not metadata:
            return None

        # Authorize download
        self.authorize_blob_download(user_id, token, metadata, blob_id)

        # Retrieve blob data
        return self.blob_store.get_blob(blob_id)

    def get_blob_download_url(self, user_id: str, token: str, blob_id: str) -> Optional[str]:
        """
        Get a pre-signed download URL for a blob (if supported by blob store).

        Args:
            user_id: The user's public key
            token: JWT token to verify
            blob_id: Content-addressed identifier for the blob

        Returns:
            Pre-signed URL if available, None otherwise

        Raises:
            ValueError: If authorization fails or blob_store not configured
        """
        if not self.blob_store:
            raise ValueError("Blob store not configured for this space")

        # Check current access before metadata lookup or new URL issuance.
        self.check_current_access(user_id)

        # Get blob metadata for authorization
        metadata = self.blob_store.get_blob_metadata(blob_id)
        if not metadata:
            return None

        # Authorize download
        self.authorize_blob_download(user_id, token, metadata, blob_id)

        # Get pre-signed URL if supported
        return self.blob_store.get_download_url(blob_id)

    def delete_blob(self, user_id: str, token: str, blob_id: str) -> bool:
        """
        Delete a blob reference from the space with authorization.

        Removes the space's reference to the blob. If no references remain,
        the blob content is also deleted.

        Args:
            user_id: The user's public key
            token: JWT token to verify
            blob_id: Content-addressed identifier for the blob

        Returns:
            True if blob content was deleted (no references remain), False otherwise

        Raises:
            ValueError: If authorization fails or blob_store not configured
        """
        if not self.blob_store:
            raise ValueError("Blob store not configured for this space")

        # Expiry applies to deletes too; this does not add use-limit accounting.
        self.check_current_access(user_id)

        # Get blob metadata for authorization. If a prior delete was
        # interrupted, retained deletion metadata allows an authorized retry.
        metadata = self.blob_store.get_blob_metadata(blob_id)
        if not metadata:
            metadata = self.blob_store.get_blob_deletion_metadata(blob_id)
        if not metadata:
            raise ValueError("Blob not found")

        # Authorize deletion
        self.authorize_blob_delete(user_id, token, metadata, blob_id)

        # Remove the reference (will delete blob content if no references remain)
        return self.blob_store.remove_blob_reference(blob_id, self.space_id, user_id)

    #region OPAQUE
    # ========================================================================
    # OPAQUE Password-Based Key Recovery
    # ========================================================================

    def _get_opaque_server(self) -> "OpaqueServer":
        """
        Get the OPAQUE server instance for this space.

        The server setup must be uploaded by an admin before OPAQUE can be used.
        The presence of the server setup at 'opaque/server/setup' determines
        whether OPAQUE is enabled for this space.

        Returns:
            OpaqueServer instance

        Raises:
            ValueError: If OPAQUE is not available or not enabled for this space
        """
        # Load server setup from data store (must be uploaded by admin)
        setup_data = self._get_data_at_path("opaque/server/setup")
        if not setup_data:
            raise ValueError("OPAQUE is not enabled for this space (no server setup found)")

        if self._opaque_server is not None and self._opaque_server_setup == setup_data["data"]:
            return self._opaque_server

        try:
            setup_bytes = base64.b64decode(setup_data["data"])
            self._opaque_server = OpaqueServer(setup_bytes)
            self._opaque_server_setup = setup_data["data"]
            return self._opaque_server
        except Exception as e:
            raise ValueError(f"Invalid OPAQUE server setup: {e}")

    def create_opaque_setup(self, token: str) -> Dict[str, str]:
        """
        Create OPAQUE server setup for this space.

        This generates a new OPAQUE server setup and returns it to the client.
        The client is responsible for signing and storing it via the data API.
        Only space admins can call this method.

        Args:
            token: JWT authentication token

        Returns:
            Dictionary with 'server_setup' (base64-encoded setup bytes)

        Raises:
            ValueError: If auth fails or user is not admin
        """
        # Authenticate and check current tool access and admin status
        user = self.authenticate_current(token)
        user_id = user["id"]

        # Check if user is admin (space owner)
        if not self.is_space_admin(user_id):
            raise ValueError("Only space admins can create OPAQUE setup")

        # Generate new OPAQUE server setup
        server = OpaqueServer()
        setup_bytes = server.export_setup()
        setup_b64 = base64.b64encode(setup_bytes).decode('ascii')

        return {"server_setup": setup_b64}

    def _cleanup_expired_opaque_state(self) -> None:
        """Remove expired OPAQUE registration and login state."""
        now = int(time.time() * 1000)

        # Clean up registration state
        expired_reg = [
            username for username, state in self._opaque_registration_state.items()
            if state.get("expires_at", 0) < now
        ]
        for username in expired_reg:
            del self._opaque_registration_state[username]

        # Clean up login state
        expired_login = [
            username for username, state in self._opaque_login_state.items()
            if state.get("expires_at", 0) < now
        ]
        for username in expired_login:
            del self._opaque_login_state[username]

    def _check_opaque_username_available(self, username: str, user_id: str) -> None:
        """
        Ensure `user_id` may register `username`.

        A username is available if no OPAQUE record exists for it, or if the
        existing record was signed by `user_id` (re-registration, i.e. a
        password change by the record's owner).

        Raises:
            ValueError: "Username '...' is already registered" if the record
                exists and was signed by someone else.
        """
        existing = self._get_data_at_path(f"opaque/users/{username}")
        if existing and existing.get("signed_by") != user_id:
            raise ValueError(f"Username '{username}' is already registered")

    def opaque_register_init(
        self,
        username: str,
        registration_request_b64: str,
        token: str
    ) -> Dict[str, str]:
        """
        Start OPAQUE registration (step 1 of 2).

        Requires authentication - only space members can register OPAQUE usernames.
        If the username is already registered, only the user who signed the
        existing record may re-register it (this is how passwords are changed).

        Args:
            username: Human-readable username for this registration
            registration_request_b64: Base64-encoded OPAQUE RegistrationRequest
            token: JWT authentication token

        Returns:
            Dictionary with registration_response (base64-encoded)

        Raises:
            ValueError: If auth fails, OPAQUE not available, username registered
                by another user, or invalid request
        """
        # Reject an invalid record path before loading the server setup or any
        # other data-store record.
        self._validate_data_path(f"opaque/users/{username}")

        # Authenticate - only space members can register OPAQUE usernames
        user = self.authenticate_current(token)

        self._cleanup_expired_opaque_state()

        server = self._get_opaque_server()

        # Reject if the username is registered to someone else. The user who
        # signed the existing record may re-register to change their password.
        self._check_opaque_username_available(username, user["id"])

        # Check if there's a pending registration for this username
        if username in self._opaque_registration_state:
            # Allow overwriting pending registration (user may have restarted)
            pass

        # Parse the registration request
        try:
            request_bytes = base64.b64decode(registration_request_b64)
            registration_request = RegistrationRequest.from_bytes(request_bytes)
        except Exception as e:
            raise ValueError(f"Invalid registration request: {e}")

        # Create server response
        try:
            registration_response = server.create_registration_response(registration_request, username)
        except Exception as e:
            raise ValueError(f"Failed to create registration response: {e}")

        # Store the pending state (track who initiated and that init was called)
        expires_at = int(time.time() * 1000) + (self._opaque_state_expiry_seconds * 1000)
        self._opaque_registration_state[username] = {
            "expires_at": expires_at,
            "initiated_by": user["id"],
        }

        # Return base64-encoded response
        return {
            "registration_response": base64.b64encode(registration_response.to_bytes()).decode('ascii')
        }

    def opaque_register_finish(
        self,
        username: str,
        registration_record_b64: str,
        token: str
    ) -> Dict[str, str]:
        """
        Complete OPAQUE registration (step 2 of 2).

        Requires authentication - must be called by the same user who called register/init.
        Returns the password_file for the client to store via the /data API.

        Args:
            username: Username from register/init
            registration_record_b64: Base64-encoded OPAQUE RegistrationUpload
            token: JWT authentication token

        Returns:
            Dictionary with password_file (base64-encoded)

        Raises:
            ValueError: If auth fails, registration not found, expired, or invalid data
        """
        self._validate_data_path(f"opaque/users/{username}")

        # Authenticate
        user = self.authenticate_current(token)

        self._cleanup_expired_opaque_state()

        server = self._get_opaque_server()

        # Check if we have pending registration for this username
        if username not in self._opaque_registration_state:
            raise ValueError(f"No pending registration found for '{username}' (init not called or expired)")

        # Verify same user who initiated is completing the registration
        pending = self._opaque_registration_state[username]
        if pending.get("initiated_by") != user["id"]:
            raise ValueError("Registration must be completed by the same user who initiated it")

        # Check if username was registered by someone else while we were waiting
        try:
            self._check_opaque_username_available(username, user["id"])
        except ValueError:
            del self._opaque_registration_state[username]
            raise

        # Parse the registration upload
        try:
            upload_bytes = base64.b64decode(registration_record_b64)
            registration_upload = RegistrationUpload.from_bytes(upload_bytes)
        except Exception as e:
            raise ValueError(f"Invalid registration record: {e}")

        # Finalize registration on server
        try:
            password_file = server.finish_registration(registration_upload)
        except Exception as e:
            raise ValueError(f"Failed to finalize registration: {e}")

        # Clean up pending state
        del self._opaque_registration_state[username]

        # Return password_file for client to store via /data API
        return {
            "password_file": base64.b64encode(password_file.to_bytes()).decode('ascii')
        }

    def opaque_login_init(self, username: str, credential_request_b64: str) -> Dict[str, str]:
        """
        Start OPAQUE login (step 1 of 2).

        Args:
            username: Username to log in as
            credential_request_b64: Base64-encoded OPAQUE CredentialRequest

        Returns:
            Dictionary with credential_response (base64-encoded)

        Raises:
            ValueError: If OPAQUE not available, user not found, or invalid request
        """
        self._validate_data_path(f"opaque/users/{username}")
        self._cleanup_expired_opaque_state()

        server = self._get_opaque_server()

        # Load user's OPAQUE record (single entry containing all data)
        user_data = self._get_data_at_path(f"opaque/users/{username}")
        if not user_data:
            raise ValueError(f"User '{username}' not found")

        try:
            record = json.loads(base64.b64decode(user_data["data"]).decode('utf-8'))
            pf_bytes = base64.b64decode(record["password_file"])
            password_file = PasswordFile.from_bytes(pf_bytes)
        except Exception as e:
            raise ValueError(f"Invalid OPAQUE record for user '{username}': {e}")

        # Parse credential request
        try:
            request_bytes = base64.b64decode(credential_request_b64)
            credential_request = CredentialRequest.from_bytes(request_bytes)
        except Exception as e:
            raise ValueError(f"Invalid credential request: {e}")

        # Create credential response
        try:
            credential_response, server_login_state = server.create_credential_response(
                credential_request, username, password_file
            )
        except Exception as e:
            raise ValueError(f"Failed to create credential response: {e}")

        # Store server login state (needed for finish)
        expires_at = int(time.time() * 1000) + (self._opaque_state_expiry_seconds * 1000)
        self._opaque_login_state[username] = {
            "server_state": server_login_state,
            "expires_at": expires_at
        }

        # Return base64-encoded response
        return {
            "credential_response": base64.b64encode(credential_response.to_bytes()).decode('ascii')
        }

    def opaque_login_finish(self, username: str, credential_finalization_b64: str) -> Dict[str, str]:
        """
        Complete OPAQUE login (step 2 of 2).

        Args:
            username: Username from login/init
            credential_finalization_b64: Base64-encoded OPAQUE CredentialFinalization

        Returns:
            Dictionary with encrypted_credentials and public_key

        Raises:
            ValueError: If login not found, expired, or authentication failed
        """
        self._validate_data_path(f"opaque/users/{username}")
        self._cleanup_expired_opaque_state()

        server = self._get_opaque_server()

        # Check if we have pending login for this username
        if username not in self._opaque_login_state:
            raise ValueError(f"No pending login found for '{username}' (init not called or expired)")

        login_state = self._opaque_login_state[username]
        server_login_state = login_state["server_state"]

        # Parse credential finalization
        try:
            finalization_bytes = base64.b64decode(credential_finalization_b64)
            credential_finalization = CredentialFinalization.from_bytes(finalization_bytes)
        except Exception as e:
            del self._opaque_login_state[username]
            raise ValueError(f"Invalid credential finalization: {e}")

        # Verify login on server side
        try:
            _session_keys = server.finish_login(credential_finalization, server_login_state)
        except AuthenticationError:
            del self._opaque_login_state[username]
            raise ValueError("Authentication failed: invalid password")
        except Exception as e:
            del self._opaque_login_state[username]
            raise ValueError(f"Login verification failed: {e}")

        # Load user's OPAQUE record
        user_data = self._get_data_at_path(f"opaque/users/{username}")
        if not user_data:
            del self._opaque_login_state[username]
            raise ValueError(f"User '{username}' not found")

        try:
            record = json.loads(base64.b64decode(user_data["data"]).decode('utf-8'))
        except Exception as e:
            del self._opaque_login_state[username]
            raise ValueError(f"Invalid OPAQUE record for user '{username}': {e}")

        # Clean up login state
        del self._opaque_login_state[username]

        return {
            "encrypted_credentials": record["encrypted_credentials"],
            "public_key": record["public_key"]
        }

    #region WebSockets
    # ========================================================================
    # WebSocket Management
    # ========================================================================

    async def handle_websocket(self, websocket: WebSocket, member_id: str) -> None:
        """
        Handle a WebSocket connection for this space.

        Manages the full lifecycle: membership check, accept, keep-alive,
        ping/pong, and cleanup. The caller has verified member_id's JWT.

        The socket only receives the messages member_id may read (see
        broadcast_message). Membership and current tool expiry are checked on
        connect, at most once every five seconds after incoming frames, at every
        keep-alive, and before cached decisions at every broadcast. Disabled
        or removed members and expired/malformed-expiry tools close with 1008.

        Args:
            websocket: The WebSocket connection to handle
            member_id: The authenticated user or tool
        """
        # A disabled/removed member or expired/malformed-expiry tool may still
        # have a valid JWT; current access is checked independently.
        if not self._stream_connection_current(member_id):
            await websocket.close(code=1008, reason="Not a member of this space")
            return

        # Accept and register the connection
        await websocket.accept()
        self.websockets[websocket] = member_id
        self._websocket_current_checked_at[websocket] = int(time.time() * 1000)

        try:
            # Keep connection alive and handle incoming messages
            while websocket in self.websockets:
                # Wait for any client messages (ping/pong, etc.)
                # In this implementation, we primarily send messages to clients
                # but we need to keep the connection open
                try:
                    data = await asyncio.wait_for(websocket.receive_text(), timeout=30.0)
                    # Rate-limit frame-triggered store reads. Frequent pings
                    # cannot postpone the next due check, keep-alive or broadcast.
                    if not self._websocket_current_if_due(websocket, member_id):
                        await self._close_websocket(websocket)
                        break
                    # Handle ping/pong or other control messages if needed
                    if data == "ping":
                        await websocket.send_text("pong")
                except asyncio.TimeoutError:
                    # Keep-alives force a current-access check: removal or expiry
                    # may have happened on another instance, which can't close this socket.
                    if not self._websocket_current_if_due(websocket, member_id, force=True):
                        await self._close_websocket(websocket)
                        break
                    # Send periodic ping to keep connection alive
                    try:
                        await websocket.send_text(json.dumps({"type": "ping"}))
                    except Exception:
                        break
                except Exception:  # Includes WebSocketDisconnect
                    break

        except Exception:
            # Log error if needed
            pass
        finally:
            # Clean up connection
            self.websockets.pop(websocket, None)
            self._websocket_current_checked_at.pop(websocket, None)

    def disconnect_websocket(self, websocket: WebSocket) -> None:
        """Remove a WebSocket connection from this space"""
        self.websockets.pop(websocket, None)
        self._websocket_current_checked_at.pop(websocket, None)

    async def _close_websocket(self, websocket: WebSocket) -> None:
        """Stop sending to a socket and close it (policy violation)"""
        self.websockets.pop(websocket, None)
        self._websocket_current_checked_at.pop(websocket, None)
        try:
            await websocket.close(code=1008, reason="No longer a member of this space")
        except Exception:
            pass

    async def close_member_websockets(self, member_id: str) -> None:
        """Close every open socket of a member or tool (called when it is disabled or removed)"""
        for websocket, owner in list(self.websockets.items()):
            if owner == member_id:
                await self._close_websocket(websocket)

    def _stream_member_present(self, member_id: str) -> bool:
        """Whether member_id is still an enabled member (fresh read: no stale cache).

        This deliberately remains the M9 membership check, without wall-clock
        tool expiry. Current stream access adds expiry separately below.
        """
        try:
            return self.is_active_member(member_id)
        except Exception:
            return False

    def _stream_tool_current(self, member_id: str, now: Optional[int] = None) -> bool:
        """Whether a tool's current definition permits access; users are unaffected."""
        if not isinstance(member_id, str) or not member_id.startswith('T'):
            return True
        try:
            self.check_current_access(member_id, now)
            return True
        except Exception:
            return False

    def _stream_connection_current(self, member_id: str) -> bool:
        """Fresh membership and tool-expiry check for connect/ping/keep-alive."""
        return (
            self._stream_member_present(member_id)
            and self._stream_tool_current(member_id)
        )

    def _websocket_current_if_due(
        self, websocket: WebSocket, member_id: str, force: bool = False
    ) -> bool:
        """Check current access at most once per interval unless forced.

        A backward clock move forces a check rather than extending the interval.
        The timestamp is recorded even after a failed check; callers close and
        remove that socket immediately.
        """
        now = int(time.time() * 1000)
        last = self._websocket_current_checked_at.get(websocket)
        if (
            not force
            and last is not None
            and 0 <= now - last < _WEBSOCKET_CURRENT_CHECK_INTERVAL_MS
        ):
            return True
        current = self._stream_connection_current(member_id)
        self._websocket_current_checked_at[websocket] = now
        return current

    def _refresh_stream_decisions(self) -> None:
        """
        Drop cached stream decisions if the state chain has moved.

        Decisions depend only on state (and the clock, see _stream_allowed),
        and every state write, on any instance, moves the chain head. The head
        is read before any state, so a decision is never filed under a head
        newer than the state it was made from.
        """
        head = self.message_store.get_chain_head(self.space_id, "state")
        head_hash = head["message_hash"] if head else None
        if head_hash != self._stream_decisions_head:
            self._stream_decisions = {}
            self._stream_decisions_head = head_hash

    def _stream_allowed(self, member_id: str, topic_id: str, now: int) -> Optional[bool]:
        """
        Whether a member's socket gets a message on topic_id: True or False,
        or None if the member is disabled/removed or the tool is expired or
        has a malformed expiry (close the socket).

        The same rules as the REST API:
        - every topic but state: check_permission(member, "read",
          "topics/{topic}/messages/"), as GET /topics/{topic}/messages does;
        - state: any active member, user or tool (the one ambient right), as
          GET /topics/state/messages allows. Disabled/removed members are refused.

        Cached per (member, topic) until the state head moves or, for a
        decision that depends on a role grant with an expiry, until the
        earliest such expiry passes. Tool expiry is always checked before
        any cached decision; an expired/malformed tool returns None (close).
        """
        if not self._stream_tool_current(member_id, now):
            return None

        key = (member_id, topic_id)
        cached = self._stream_decisions.get(key)
        if cached is not None:
            allowed, valid_until = cached
            if valid_until is None or now <= valid_until:
                return allowed

        member_key = (member_id, "")
        present = self._stream_decisions.get(member_key)
        if present is None:
            present = (self._stream_member_present(member_id), None)
            self._stream_decisions[member_key] = present
        if not present[0]:
            return None

        if topic_id == "state":
            allowed, valid_until = True, None
        else:
            allowed = self.check_permission(
                member_id, "read", f"topics/{topic_id}/messages/", at_time=now
            )
            valid_until = self.authz.next_role_expiry(self.space_id, member_id, now)
        self._stream_decisions[key] = (allowed, valid_until)
        return allowed

    async def broadcast_message(self, message: dict) -> None:
        """
        Send a new message to the connected sockets allowed to read it.

        Each socket is checked with the same read rule the REST API applies
        to that topic (see _stream_allowed), against current state, so a
        revoked right, expired role, or expired tool stops delivery from the
        next broadcast on. Sockets of disabled/removed members and
        expired/malformed-expiry tools are closed with policy code 1008.
        """
        if not self.websockets:
            return

        topic_id = message.get("topic_id")
        if not isinstance(topic_id, str):
            return

        self._refresh_stream_decisions()
        now = int(time.time() * 1000)
        message_json = json.dumps(message)
        dead_connections = set()

        for websocket, member_id in list(self.websockets.items()):
            try:
                allowed = self._stream_allowed(member_id, topic_id, now)
            except Exception as e:
                print(f"Stream permission check failed for {member_id}: {e}")
                allowed = False  # Fail closed
            if allowed is None:
                await self._close_websocket(websocket)
                continue
            if not allowed:
                continue
            try:
                await websocket.send_text(message_json)
            except Exception:
                dead_connections.add(websocket)

        # Clean up dead connections
        for websocket in dead_connections:
            self.disconnect_websocket(websocket)

    def get_connection_count(self) -> int:
        """Get number of active WebSocket connections"""
        return len(self.websockets)

    #region Utilities
    # ========================================================================
    # Validation & Crypto Utilities
    # ========================================================================

    def compute_message_hash(
        self,
        topic_id: str,
        msg_type: str,
        prev_hash: Optional[str],
        data: str,
        sender: str,
        state_head: Optional[str]
    ) -> str:
        """Compute the v2 hash for a message, including its signed state anchor"""
        return self.crypto.compute_message_hash(
            self.space_id,
            topic_id,
            msg_type,
            prev_hash,
            data,
            sender,
            state_head
        )

    def verify_message_signature(
        self,
        message_hash: str,
        signature_bytes: bytes,
        sender_pubkey_bytes: bytes
    ) -> bool:
        """Verify a message signature"""
        return self.crypto.verify_message_signature(
            message_hash,
            signature_bytes,
            sender_pubkey_bytes
        )

    #region Stats
    # ========================================================================
    # Maintenance & Stats
    # ========================================================================

    def get_stats(self) -> dict:
        """Get space statistics"""
        # Count messages across all topics (this is expensive, consider caching)
        # For now, return basic info
        return {
            "space_id": self.space_id,
            "websocket_connections": self.get_connection_count(),
            # Could add: message count, member count, storage size, etc.
        }

    def close(self) -> None:
        """
        Close the space and cleanup resources.
        Useful for testing or graceful shutdown.
        """
        # Close all WebSocket connections
        for websocket in list(self.websockets.keys()):
            try:
                asyncio.create_task(websocket.close())
            except Exception:
                pass
        self.websockets.clear()

        # SQLite connections will be closed by garbage collection
        # If we need explicit cleanup, we could add close() methods to stores
