"""
Authorization engine for capability-based access control

Implements:
- Capability loading and verification
- Path pattern matching with wildcards
- Permission checking (read/create/modify/delete/write)
- Capability subset validation (prevent privilege escalation)
- Ownership-restricted capabilities

Operations:
- read: Read-only access
- create: Write access, but only if object does NOT already exist
- modify: Write access, but only if object ALREADY exists
- delete: Delete access (remove existing objects)
- write: Full write access (dominates create, modify, and delete)

Ownership Restriction:
- Capabilities can include an optional "must_be_owner": true flag
- When must_be_owner=true, the capability only applies to objects created by the user
  (where signed_by matches the user's ID)
- For create operations, must_be_owner flag is ignored (you'll own what you create)
- For other operations, ownership is verified via lazy state entry lookup
- Ownership creates a second dimension in the capability lattice:
  * must_be_owner=false (unrestricted) dominates must_be_owner=true (ownership-restricted)
"""

from typing import Optional, List, Dict, Any
from state_store import StateStore
from crypto import CryptoUtils
from identifiers import extract_public_key, decode_identifier, IdType
from message_frame import validate_message_hash
from path_validation import (
    PathValidationError,
    parse_resource_path,
    validate_capability_path,
    validate_data_path,
)
from blob_store import BlobStore
from data_store import DataStore
from lru_cache import LRUCache
import fnmatch
import base64
import json
import math
import time


# Capability operations a stored grant may name
CAPABILITY_OPS = ("read", "create", "modify", "delete", "write")


def is_valid_capability(cap: Any) -> bool:
    """
    Whether a decoded capability has the structure the rules expect.

    A JSON object with "op" one of CAPABILITY_OPS, "path" a valid capability
    path pattern, and "must_be_owner" absent, null or a boolean. Checked on
    write and again when capabilities are loaded, so a malformed entry is
    never used. The SDKs' authz modules apply the same check.
    """
    if not isinstance(cap, dict):
        return False
    if cap.get("op") not in CAPABILITY_OPS:
        return False
    path = cap.get("path")
    if not isinstance(path, str):
        return False
    try:
        validate_capability_path(path)
    except PathValidationError:
        return False
    owner = cap.get("must_be_owner")
    return owner is None or isinstance(owner, bool)


def is_direct_child(prefix: str, path: str) -> bool:
    """
    Whether path is exactly prefix + one non-empty segment.

    prefix must end with "/". Listings like auth/users/{id}/rights/ use this
    so that auth/users/{id}/rights, auth/users/{id}/rightsX and deeper paths
    such as auth/users/{id}/rights/a/b are never read as grants.
    """
    if not prefix.endswith("/") or not isinstance(path, str) or not path.startswith(prefix):
        return False
    rest = path[len(prefix):]
    return rest != "" and "/" not in rest


def is_valid_role_grant(grant: Any, user_id: str, role_id: str) -> bool:
    """
    Whether a decoded role grant at auth/users/{user_id}/roles/{role_id} is well formed.

    Its user_id and role_id must match the path (also checked on write), and
    expires_at must be absent, null or a finite number (not a boolean).
    """
    if not isinstance(grant, dict):
        return False
    if grant.get("user_id") != user_id or grant.get("role_id") != role_id:
        return False
    expires_at = grant.get("expires_at")
    if expires_at is None:
        return True
    if isinstance(expires_at, bool) or not isinstance(expires_at, (int, float)):
        return False
    return math.isfinite(expires_at)


def registration_enabled(entry: Optional[Dict[str, Any]]) -> bool:
    """
    Whether a user or tool registration (the state entry at auth/users/{id}
    or auth/tools/{id}) is enabled (AUDIT_2026_11 M9).

    Only a JSON object whose "enabled" is the boolean true counts. A missing
    entry or field, false, any non-boolean value, or data that isn't a JSON
    object all read as disabled, so the check fails closed. The SDKs' authz
    modules apply the same rule.
    """
    if not entry:
        return False
    try:
        record = json.loads(base64.b64decode(entry["data"]))
    except Exception:
        return False
    return isinstance(record, dict) and record.get("enabled") is True


class AuthorizationEngine:
    """Capability-based authorization with signed permissions"""

    def __init__(
        self,
        state_store: StateStore,
        crypto: CryptoUtils,
        blob_store: Optional[BlobStore] = None,
        data_store: Optional[DataStore] = None
    ):
        self.state_store = state_store
        self.crypto = crypto
        self.blob_store = blob_store
        self.data_store = data_store
        # (space_id, auth-entry message_hash) -> was its signer active when
        # it was written. Used for registrations, capabilities and role grants
        # (M6). On an append-only honest store this depends only on prior
        # history, so entries never go stale on this instance or any other.
        # It is a best-effort guard, not protection against rewriting history:
        # server_timestamp is unsigned (see _state_entry_trusted).
        self._entry_trust_cache = LRUCache(max_size=100_000)
        # (space_id, message_hash, signature) of state messages whose hash and
        # signature have been checked. Only successes are kept. The hash is
        # still recomputed from the fields on every use (cheap), so a cached
        # entry vouches only for a message with exactly those contents; the
        # Ed25519 check is what's skipped.
        self._verified_signatures = LRUCache(max_size=100_000)

    def _is_tool(self, identifier: str) -> bool:
        """Check if an identifier is a tool (has 'T' type prefix)"""
        try:
            tid = decode_identifier(identifier)
            return tid.id_type == IdType.TOOL
        except Exception:
            return False

    def _is_user(self, identifier: str) -> bool:
        """Check if an identifier is a user (has 'U' type prefix)"""
        try:
            return decode_identifier(identifier).id_type == IdType.USER
        except Exception:
            return False

    def _verify_state_entry_signature(
        self,
        space_id: str,
        state_entry: Dict[str, Any]
    ) -> bool:
        """
        Verify the signature on a state entry (message).

        State entries are messages on the "state" topic. They have the message structure:
        - message_hash: The typed identifier for this message
        - type: The state path (e.g., "auth/users/U_xxx/rights/cap1")
        - sender: The user or tool who sent the message
        - signature: The v2 signature over the message_hash
        - state_head: Signed anchor, equal to prev_hash for state messages
        - data: Base64-encoded JSON data
        - server_timestamp: When the message was received

        Args:
            state_entry: Message dict from the state topic

        Returns:
            True if signature is valid
        """
        required_fields = ["message_hash", "prev_hash", "state_head", "type", "sender", "signature", "data", "server_timestamp"]
        if not all(field in state_entry for field in required_fields):
            return False

        # A state message authorizes against the state immediately before it.
        # This is a historical chain rule, not a current-head freshness check:
        # old, correctly anchored entries remain verifiable after state advances.
        # Verify the v2 message hash, including the signed state anchor.
        try:
            validate_message_hash(state_entry["message_hash"])
            expected_hash = self.crypto.compute_message_hash(
                space_id,
                "state",
                state_entry["type"],
                state_entry["prev_hash"],
                state_entry["data"],
                state_entry["sender"],
                state_entry["state_head"]
            )
        except (TypeError, ValueError):
            return False
        if expected_hash != state_entry["message_hash"]:
            print("Message hash does not match")
            return False

        cache_key = (space_id, state_entry["message_hash"], state_entry["signature"])
        if self._verified_signatures.get(cache_key):
            return True

        try:
            # Extract sender's public key
            sender_public_key = extract_public_key(state_entry["sender"])

            # Decode signature
            signature_bytes = base64.b64decode(state_entry["signature"])

            # Verify signature over message hash (typed identifier)
            valid = self.crypto.verify_message_signature(
                message_hash=state_entry["message_hash"],
                signature=signature_bytes,
                sender_public_key=sender_public_key
            )
            if valid:
                self._verified_signatures.set(cache_key, True)
            return valid
        except Exception as e:
            print(f"State entry signature verification failed: {e}")
            return False

    def check_permission(
        self,
        space_id: str,
        member_id: str,
        operation: str,
        resource_path: str,
        at_time: Optional[int] = None
    ) -> bool:
        """
        Check if user or tool has permission for an operation on a resource path.

        Unified namespace support:
        - state/{path}      - State paths (auth/users/..., profiles/..., etc.)
        - data/{path}       - Data storage paths (key-value store)
        - topics/{topic}    - Message topic access
        - blobs/{blob_id}   - Blob storage access

        Supports ownership-restricted capabilities with lazy resource loading.
        Resource is only loaded when a matching capability has must_be_owner=true.

        Args:
            space_id: Space identifier
            member_id: User or tool typed identifier
            operation: 'read', 'create', 'modify', 'delete', or 'write'
            resource_path: Prefixed resource path (e.g., "state/auth/users/U_xxx")
            at_time: Time of the event being authorized (ms), for role expiry.
                For a write, this is the timestamp the server gives the new
                message, or a data entry's signed_at, so clients replaying
                the chain reach the same answer. Defaults to now.

        Returns:
            True if user/tool has permission
        """

        print(f"Checking permission for {operation} on path {resource_path}")

        # Tools have NO ambient authority, and borrow their creator's (H6):
        # E(T) = R(T) ∩ R(creator(T)). See _tool_permission.
        if self._is_tool(member_id):
            return self._tool_permission(space_id, member_id, operation, resource_path, at_time)

        # For users: Space creator has god mode
        # Compare underlying public keys (space and user IDs have different type prefixes)
        try:
            space_pubkey = extract_public_key(space_id)
            user_pubkey = extract_public_key(member_id)
            if space_pubkey == user_pubkey:
                return True
        except ValueError:
            # If extraction fails, fall through to capability check
            pass

        # Load direct capabilities for this user
        capabilities = self._load_user_capabilities(space_id, member_id)
        print(f"Found {len(capabilities)} capabilities for user {member_id}")

        # Load capabilities inherited from roles
        role_capabilities = self._load_role_capabilities(space_id, member_id, at_time)
        print(f"Found {len(role_capabilities)} role capabilities for user {member_id}")

        # Combine all capabilities
        all_capabilities = capabilities + role_capabilities
        print(f"Found {len(all_capabilities)} total capabilities")

        # Check if any capability grants permission (with ownership check)
        for cap in all_capabilities:
            if self._check_capability_with_ownership(
                cap, operation, resource_path, member_id, space_id
            ):
                return True

        return False

    # ------------------------------------------------------------------
    # Tools borrow their creator's capabilities (AUDIT_2026_11 H6)
    #
    # The whole tool rule lives in these three methods:
    # - invalid_tool_registration: on write, a tool registration must be sent
    #   by a user;
    # - tool_creator: creator(T), valid only if it is a currently active
    #   user; otherwise None and the tool is dead (fail-closed on read, for
    #   registrations that got into storage anyway);
    # - _tool_permission: E(T) = R(T) ∩ R(creator(T)), used by check_permission
    #   for every action a tool takes (state, topics, data, blobs, and the
    #   WebSocket read filter).
    # Grants by a tool are additionally checked against the creator in
    # verify_capability_grant / verify_role_grant. Other writes by tools under
    # auth/tools/ (tool rights) are ordinary writes, within E(T).
    # ------------------------------------------------------------------

    def tool_creator(self, space_id: str, tool_id: str) -> Optional[str]:
        """
        creator(T): the sender of the tool's current registration at
        auth/tools/{tool_id}, if that sender is a user (U-prefixed) who is
        still active (see is_active_member: registered and enabled).
        Otherwise None, and the tool has no rights at all: a tool whose
        creator is disabled or removed is powerless.

        A registration is valid only if sent by an active user. Writes of one
        sent by a tool (or any non-user) are rejected (see
        invalid_tool_registration); one that is in storage anyway, e.g.
        inserted directly, makes the tool dead. This keeps the model flat: no
        chains of tools, no recursion, no cycles.
        """
        entry = self.state_store.get_state(space_id, f"auth/tools/{tool_id}")
        if not entry:
            return None
        sender = entry.get("sender")
        if not sender or not self._is_user(sender):
            return None
        if not self.is_active_member(space_id, sender):
            return None
        return sender

    def invalid_tool_registration(self, sender: str, state_path: str, data: str) -> bool:
        """
        True for a write that registers a tool (sets auth/tools/{id} itself,
        create or modify) when the sender isn't a user. Deletes, and other
        paths under auth/tools/, are left to the ordinary checks.
        """
        parts = state_path.strip('/').split('/')
        is_registration = len(parts) == 3 and parts[0] == 'auth' and parts[1] == 'tools'
        return is_registration and bool(data) and not self._is_user(sender)

    def _tool_permission(
        self,
        space_id: str,
        tool_id: str,
        operation: str,
        resource_path: str,
        at_time: Optional[int]
    ) -> bool:
        """
        Whether tool T may perform (operation, resource_path): both its own
        capabilities must allow it (wildcards such as {self} resolved against
        T, must_be_owner checked against T) AND its creator must be allowed
        to do the same thing themselves (wildcards resolved against the
        creator, on whose behalf the tool acts; must_be_owner checked against
        the creator; role expiry as of at_time).

        Evaluated against current state on every call, so when the creator is
        removed or loses a right or role, the tool loses it at once.
        """
        creator = self.tool_creator(space_id, tool_id)
        if creator is None:
            return False
        own = any(
            self._check_capability_with_ownership(cap, operation, resource_path, tool_id, space_id)
            for cap in self._load_tool_capabilities(space_id, tool_id)
        )
        if not own:
            return False
        return self.check_permission(space_id, creator, operation, resource_path, at_time)

    def _check_capability_with_ownership(
        self,
        capability: dict,
        operation: str,
        resource_path: str,
        member_id: str,
        space_id: str
    ) -> bool:
        """
        Check if a capability grants permission, with lazy ownership verification.

        This method:
        1. First checks path and operation (cheap)
        2. Only if those match AND must_be_owner=true, loads resource (expensive)
        3. Verifies ownership based on resource type

        Args:
            capability: Capability dict with 'op', 'path', and optional 'must_be_owner'
            operation: Operation being performed
            resource_path: Prefixed resource path being accessed
            member_id: User or tool identifier
            space_id: Space identifier (for lookups)

        Returns:
            True if capability grants permission
        """
        # First check path and operation (cheap)
        if not self._capability_grants_permission(capability, operation, resource_path, member_id):
            print(f"Capability {capability['op']}: {capability['path']} does not grant {operation} on {resource_path}")
            return False

        # Path and operation match! Now check ownership if needed
        must_be_owner = capability.get("must_be_owner", False)

        if not must_be_owner:
            # Non-ownership-restricted capability grants access immediately
            print(f"Non-restricted capability grants {operation} to {resource_path}")
            return True

        # Ownership-restricted capability - need to verify ownership
        # Special case: create operations are always allowed
        # (you'll become the owner when you create it)
        if operation == "create":
            print(f"create does not require ownership")
            return True

        # For other operations, verify ownership based on resource type
        # This is the lazy loading - only happens when needed
        try:
            resource_type, subpath = parse_resource_path(resource_path)
        except PathValidationError:
            print(f"Invalid resource path: {resource_path}")
            return False

        # Verify ownership based on resource type
        if resource_type == "state":
            return self._verify_state_ownership(space_id, subpath, member_id)
        elif resource_type == "data":
            return self._verify_data_ownership(space_id, subpath, member_id)
        elif resource_type == "topics":
            # Topics don't support ownership verification (they're immutable)
            # must_be_owner doesn't make sense for topics
            print(f"Topics don't support ownership verification")
            return False
        elif resource_type == "blobs":
            return self._verify_blob_ownership(space_id, subpath, member_id)
        else:
            print(f"Unknown resource type: {resource_type}")
            return False

    def _verify_state_ownership(self, space_id: str, state_path: str, member_id: str) -> bool:
        """
        Verify that member owns a state entry.

        Args:
            space_id: Space identifier
            state_path: State path (without "state/" prefix)
            member_id: User or tool identifier

        Returns:
            True if member owns the state entry
        """
        state_entry = self.state_store.get_state(space_id, state_path)

        if not state_entry:
            # No entry exists, so you can't own it
            print(f"State entry doesn't exist at {state_path}")
            return False

        # Check if member owns this entry (sender field)
        return state_entry.get("sender") == member_id

    def _verify_data_ownership(self, space_id: str, data_path: str, member_id: str) -> bool:
        """
        Verify that member owns a data entry.

        Args:
            space_id: Space identifier
            data_path: Data path (without "data/" prefix)
            member_id: User or tool identifier

        Returns:
            True if member owns the data entry
        """
        if not self.data_store:
            print(f"Data store not available")
            return False

        try:
            validate_data_path(data_path)
        except PathValidationError:
            print(f"Invalid data path: {data_path}")
            return False

        try:
            data_entry = self.data_store.get_data(space_id, data_path)
        except ValueError:
            # Includes a stored-path mismatch reported by the store.
            return False

        if not data_entry:
            # No entry exists, so you can't own it
            print(f"Data entry doesn't exist at {data_path}")
            return False
        if data_entry.get("path") != data_path:
            # Never derive ownership from a record swapped in from another path.
            return False

        # Check if member owns this entry (signed_by field)
        return data_entry.get("signed_by") == member_id

    def _verify_blob_ownership(self, space_id: str, blob_id: str, member_id: str) -> bool:
        """
        Verify that member owns (has a reference to) a blob.

        Blobs can have multiple owners. This checks if the member has uploaded
        a reference to this blob in this space.

        Args:
            space_id: Space identifier
            blob_id: Blob identifier (without "blobs/" prefix)
            member_id: User or tool identifier

        Returns:
            True if member has a reference to the blob in this space
        """
        if not self.blob_store:
            print(f"Blob store not available")
            return False

        blob_metadata = self.blob_store.get_blob_metadata(blob_id)

        if not blob_metadata:
            # Blob doesn't exist, so you can't own it
            print(f"Blob doesn't exist: {blob_id}")
            return False

        # Check if member has a reference to this blob in this space
        reference = blob_metadata.get_reference(space_id, member_id)
        return reference is not None

    def _load_capability_entries(self, space_id: str, prefix: str) -> List[Dict[str, Any]]:
        """
        Load the capabilities stored directly under prefix (which ends in "/rights/").

        Only entries at exactly prefix + one segment count. Each must have a
        valid signature, a signer who was active when it was written (M6), and
        decode to a well-formed capability; others are skipped.
        """
        capabilities = []
        for state in self.state_store.list_state(space_id, prefix):
            if not is_direct_child(prefix, state.get("type")):
                continue
            if not self._state_entry_trusted(space_id, state):
                print(f"Untrusted state entry for {state.get('type', 'unknown')}")
                continue
            try:
                cap = json.loads(base64.b64decode(state["data"]))
            except Exception as e:
                print(f"Failed to decode capability: {e}")
                continue
            if not is_valid_capability(cap):
                print(f"Skipping malformed capability at {state.get('type')}")
                continue
            capabilities.append(cap)
        return capabilities

    def _load_user_capabilities(
        self,
        space_id: str,
        user_id: str
    ) -> List[Dict[str, Any]]:
        """
        Load all capabilities for a user from state

        Capabilities are stored at state path:
        auth/users/{public_key}/rights/{capability_id}

        Data is base64-encoded JSON, so we need to decode it.

        SECURITY: Also verifies the chain of trust for the user to prevent
        database tampering attacks.
        """
        # CRITICAL: Only an active member has rights: registered, enabled
        # (M9), with a chain of trust back to the space admin. This also stops
        # an attacker inserting a user directly into the database.
        if not self.is_active_member(space_id, user_id):
            print(f"User {user_id} isn't an active member - rejecting all capabilities")
            return []

        return self._load_capability_entries(space_id, f"auth/users/{user_id}/rights/")

    def _load_role_capabilities(
        self,
        space_id: str,
        user_id: str,
        at_time: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """
        Load all capabilities inherited from user's roles.

        Process:
        1. Load user's role memberships from auth/users/{user_id}/roles/
        2. For each role, load role's capabilities from auth/roles/{role_id}/rights/
        3. Verify all capability signatures and chain of trust
        4. Return combined list of all role capabilities

        Args:
            space_id: Space identifier
            user_id: User's typed identifier
            at_time: Time of the event being authorized (ms); role grants that
                expired before then are skipped. Defaults to now.

        Returns:
            List of capability dictionaries from all roles

        SECURITY: Verifies chain of trust for user and all signers to prevent
        database tampering attacks.
        """
        # CRITICAL: Only an active member has rights (see _load_user_capabilities)
        if not self.is_active_member(space_id, user_id):
            print(f"User {user_id} isn't an active member - rejecting all role capabilities")
            return []

        # Load user's role grants
        role_prefix = f"auth/users/{user_id}/roles/"
        role_grants = self.state_store.list_state(space_id, role_prefix)
        now = at_time if at_time is not None else int(time.time() * 1000)

        all_role_capabilities = []

        for role_grant_state in role_grants:
            grant_path = role_grant_state.get("type")
            if not is_direct_child(role_prefix, grant_path):
                continue
            role_id = grant_path[len(role_prefix):]

            # A role grant needs both a valid signature and a signer who was
            # active when it was written (M6), just like a capability.
            if not self._state_entry_trusted(space_id, role_grant_state):
                print(f"Untrusted role grant {grant_path}")
                continue

            try:
                role_grant = json.loads(base64.b64decode(role_grant_state["data"]))
            except Exception as e:
                print(f"Failed to decode role grant: {e}")
                continue
            if not is_valid_role_grant(role_grant, user_id, role_id):
                print(f"Skipping malformed role grant at {grant_path}")
                continue

            # Check if role grant had expired at the time of the event
            expires_at = role_grant.get("expires_at")
            if expires_at and expires_at < now:
                continue  # Skip expired role

            all_role_capabilities.extend(
                self._load_capability_entries(space_id, f"auth/roles/{role_id}/rights/")
            )

        return all_role_capabilities

    def next_role_expiry(self, space_id: str, member_id: str, now: int) -> Optional[int]:
        """
        The earliest expires_at after now among the member's role grants, or None.

        A permission decision made at now holds, for unchanged state, until
        then. The WebSocket stream uses this to know when a cached decision
        must be re-made.
        """
        if self._is_tool(member_id):
            # A tool's decisions depend on its creator's roles (H6)
            creator = self.tool_creator(space_id, member_id)
            return None if creator is None else self.next_role_expiry(space_id, creator, now)
        prefix = f"auth/users/{member_id}/roles/"
        earliest: Optional[int] = None
        for state in self.state_store.list_state(space_id, prefix):
            path = state.get("type")
            if not is_direct_child(prefix, path):
                continue
            # Expiry metadata from an untrusted role grant must not influence
            # stream-decision caching either (M6).
            if not self._state_entry_trusted(space_id, state):
                continue
            try:
                grant = json.loads(base64.b64decode(state["data"]))
            except Exception:
                continue
            if not is_valid_role_grant(grant, member_id, path[len(prefix):]):
                continue
            expires_at = grant.get("expires_at")
            if expires_at and expires_at >= now and (earliest is None or expires_at < earliest):
                earliest = expires_at
        return earliest

    def _load_tool_capabilities(
        self,
        space_id: str,
        tool_public_key: str
    ) -> List[Dict[str, Any]]:
        """
        Load all capabilities for a tool from state.

        Tools have NO ambient authority - they can ONLY use capabilities
        explicitly granted in auth/tools/{tool_id}/rights/

        Args:
            space_id: Space identifier
            tool_public_key: Tool's typed identifier

        Returns:
            List of capability dictionaries

        SECURITY: Verifies chain of trust for tool and all signers to prevent
        database tampering attacks.
        """
        # CRITICAL: Only an active member has rights (see _load_user_capabilities)
        if not self.is_active_member(space_id, tool_public_key):
            print(f"Tool {tool_public_key} isn't an active member - rejecting all capabilities")
            return []

        return self._load_capability_entries(space_id, f"auth/tools/{tool_public_key}/rights/")

    def _capability_grants_permission(
        self,
        capability: dict,
        operation: str,
        resource_path: str,
        user_public_key: Optional[str] = None
    ) -> bool:
        """
        Check if a capability grants permission for an operation on a resource path

        Args:
            capability: Capability dict with 'op' and 'path'
            operation: 'read', 'create', 'modify', 'delete', or 'write'
            resource_path: Prefixed resource path being accessed
            user_public_key: User's public key for {self} wildcard resolution

        Returns:
            True if capability grants permission
        """
        cap_op = capability["op"]
        cap_path = capability["path"]

        # Check if path matches
        if not self._path_matches(cap_path, resource_path, user_public_key):
            print("Path doesn't match")
            return False

        # Check if operation is allowed
        # Operation hierarchy:
        # - write dominates all operations (create, modify, delete, read)
        # - create, modify, and delete are independent of each other
        # - read is independent
        if cap_op == "write":
            # write grants read, create, modify, delete, and write
            return operation in ["read", "create", "modify", "delete", "write"]
        elif cap_op == "create":
            # create only grants create (write to non-existing objects)
            return operation == "create"
        elif cap_op == "modify":
            # modify only grants modify (write to existing objects)
            return operation == "modify"
        elif cap_op == "delete":
            # delete only grants delete (remove existing objects)
            return operation == "delete"
        elif cap_op == "read":
            return operation == "read"

        return False
    
    def _path_matches(self, pattern: str, path: str, user_public_key: Optional[str] = None) -> bool:
        """
        Check if a path matches a pattern with wildcards

        Patterns:
        - {any} matches one path segment
        - {self} resolves to user_public_key
        - {other} matches any segment except user_public_key
        - {...} matches any remaining path segments (rest wildcard, any depth)
        - Trailing '/' indicates prefix match (deprecated - use {...} instead)

        Examples:
          pattern="members/{any}", path="members/alice", user="U_alice" → True
          pattern="profiles/{self}/", path="profiles/U_alice/settings", user="U_alice" → True
          pattern="auth/users/{any}", path="auth/users/U_alice" → True
          pattern="auth/users/{any}", path="auth/users/U_alice/roles/admin" → False
          pattern="auth/users/{...}", path="auth/users/U_alice/roles/admin" → True
          pattern="auth/users/{any}/{...}", path="auth/users/U_alice/roles/admin" → True

        Args:
            pattern: Pattern with optional wildcards
            path: Path to match
            user_public_key: User's public key for {self} wildcard resolution

        Returns:
            True if path matches pattern
        """
        # Normalize paths - remove leading/trailing slashes
        pattern = pattern.strip('/')
        path = path.strip('/')

        # Handle empty pattern (matches everything)
        if pattern == '':
            return True

        # Split into segments
        pattern_parts = pattern.split('/')
        path_parts = path.split('/')

        # Check for {...} rest wildcard - if present, it must be the last segment
        has_rest_wildcard = len(pattern_parts) > 0 and pattern_parts[-1] == '{...}'

        if has_rest_wildcard:
            # Remove {...} from pattern for segment matching
            pattern_parts = pattern_parts[:-1]
            # Pattern (without {...}) cannot have more segments than path
            if len(pattern_parts) > len(path_parts):
                return False
        else:
            # Without {...}, pattern cannot have more segments than path
            if len(pattern_parts) > len(path_parts):
                return False

        # Check each segment in the pattern
        for i, pattern_part in enumerate(pattern_parts):
            if pattern_part == '{any}':
                # {any} wildcard matches any single segment
                continue
            elif pattern_part == '{self}':
                # {self} resolves to user's public key
                if user_public_key is None:
                    # Cannot match {self} without user context
                    return False
                if path_parts[i] != user_public_key:
                    return False
            elif pattern_part == '{other}':
                # {other} matches any segment EXCEPT user's public key
                if user_public_key is not None and path_parts[i] == user_public_key:
                    return False
                # Otherwise matches
                continue
            elif pattern_part != path_parts[i]:
                # Literal segment must match exactly
                return False

        # All pattern segments matched
        # If we have {...}, we match regardless of remaining path segments
        if has_rest_wildcard:
            return True

        # Without {...}, we need exact depth match
        return len(pattern_parts) == len(path_parts)
    
    def is_capability_path(self, path: str) -> bool:
        """
        Check if a state path is for capability grants

        Capability paths:
        - auth/users/{public_key}/rights/{capability_id}
        - auth/roles/{role_id}/rights/{capability_id}
        - auth/tools/{tool_id}/rights/{capability_id}
        """
        parts = path.strip('/').split('/')
        return (
            len(parts) >= 5 and
            parts[0] == 'auth' and
            parts[1] in ('users', 'roles', 'tools') and
            parts[3] == 'rights'
        )

    def is_role_grant_path(self, path: str) -> bool:
        """
        Check if a state path is for role grants

        Role grant paths: auth/users/{public_key}/roles/{role_id}
        """
        parts = path.strip('/').split('/')
        return (
            len(parts) >= 5 and
            parts[0] == 'auth' and
            parts[1] == 'users' and
            parts[3] == 'roles'
        )

    def is_tool_definition_path(self, path: str) -> bool:
        """
        Check if a state path is for a tool definition

        Tool definition paths: auth/tools/{tool_id}
        """
        parts = path.strip('/').split('/')
        return (
            len(parts) == 3 and
            parts[0] == 'auth' and
            parts[1] == 'tools'
        )
    
    def verify_capability_grant(
        self,
        space_id: str,
        path: str,
        capability_data: dict,
        granted_by: str,
        at_time: Optional[int] = None
    ) -> bool:
        """
        Verify that a capability grant is valid

        Checks:
        1. Capability path pattern is valid (no unknown wildcards)
        2. The granter has the right to grant capabilities and holds a
           superset of the capability (no escalation), both judged on the
           granter's effective rights: direct capabilities plus unexpired
           roles as of at_time (L15)

        A tool grants on its creator's behalf (AUDIT_2026_11 H6): it needs
        permission on the grant's path from its effective rights
        E(T) = R(T) ∩ R(creator) (checked by the caller with check_permission,
        like any write), and what it grants must be within its creator's
        current rights, so check 2 is run against the creator. The tool itself
        needn't hold what it grants (an invitation tool grants the "user"
        role without having it). The creator is always a user (see
        tool_creator), so the call below recurses at most once.

        Note: The state entry signature is verified separately by the caller.
        This method only validates the capability grant logic.

        Args:
            space_id: Typed space identifier
            path: State path where capability is being stored
            capability_data: The capability being granted
            granted_by: Typed user identifier or tool identifier of the writer
            at_time: Time of the grant (ms), for the granter's role expiry.
                Defaults to now.

        Returns:
            True if grant is valid
        """
        print("Authz: Verifying capability grant")
        print(f"Space = {space_id}")

        # Validate the capability's structure, including its path pattern
        if not is_valid_capability(capability_data):
            print(f"Malformed capability: {capability_data!r}")
            return False
        print("Capability validates")

        # Extract recipient public key from path
        # Path format:
        # - auth/users/{subject_id}/rights/{cap_id}
        # - auth/tools/{subject_id}/rights/{cap_id}
        parts = path.strip('/').split('/')
        if len(parts) < 3:
            print(f"Not enough parts: {path}")
            return False

        subject_id = parts[2]
        print(f"Found subject: {subject_id}")

        # Space creator can grant anything
        try:
            if extract_public_key(granted_by) == extract_public_key(space_id):
                return True
        except Exception:
            return False

        # A tool may only make grants its creator could make (H6)
        if self._is_tool(granted_by):
            creator = self.tool_creator(space_id, granted_by)
            if creator is None:
                print(f"Tool {granted_by} has no active creator who could make this grant")
                return False
            return self.verify_capability_grant(space_id, path, capability_data, creator, at_time)

        # For users: verify they have superset of the capability they're granting.
        # The granter's effective rights count: direct capabilities plus those
        # of roles unexpired at the time of the grant (AUDIT_2026_11 L15), as
        # for every other permission check and for role grants.
        granter_caps = (
            self._load_user_capabilities(space_id, granted_by)
            + self._load_role_capabilities(space_id, granted_by, at_time)
        )

        # Check if granter has permission to grant capabilities
        can_grant = False
        for cap in granter_caps:
            if self._capability_grants_permission(
                cap,
                "create",
                "state/auth/users/{any}/rights/",
                granted_by
            ):
                can_grant = True
                break

        if not can_grant:
            print(f"Grantor {granted_by} can't grant capability")
            return False

        # Check if granter has the capability they're trying to grant (subset check)
        has_superset = self._has_capability_superset(
            granter_caps,
            [capability_data]
        )

        if not has_superset:
            print(f"Grantor {granted_by} lacks privileges of the requested capability")

        return has_superset

    def verify_role_grant(
        self,
        space_id: str,
        path: str,
        role_grant_data: dict,
        granted_by: str,
        at_time: Optional[int] = None
    ) -> bool:
        """
        Verify that a role grant is valid

        Checks:
        1. Granter exists (or is space_id)
        2. Role exists
        3. Granter has superset of all capabilities in the role

        A tool's role grant must be one its creator could make directly, as
        of now, as for capability grants (see verify_capability_grant).

        Note: The state entry signature is verified separately by the caller.
        This method only validates the role grant logic.

        Args:
            space_id: Typed space identifier
            path: State path where role grant is being stored
            role_grant_data: The role grant being created
            granted_by: Typed user identifier of granter

        Returns:
            True if grant is valid
        """
        # Extract recipient and role from path
        # Path format: auth/users/{recipient_key}/roles/{role_id}
        parts = path.strip('/').split('/')
        if len(parts) < 5:
            return False

        role_id = parts[4]

        # Space creator can grant anything
        # Compare the underlying public keys (granter might be U_xxx while space is C_xxx)
        try:
            if extract_public_key(granted_by) == extract_public_key(space_id):
                return True
        except Exception:
            return False

        # Tools are limited by path: a tool with create on
        # state/auth/users/{any}/roles/user can grant exactly that role (its
        # permission on the path, from E(T), is checked by the caller). The
        # grant must also be one its creator could make now (H6). The tool
        # itself needn't hold the role's rights.
        if self._is_tool(granted_by):
            creator = self.tool_creator(space_id, granted_by)
            if creator is None:
                return False
            return self.verify_role_grant(space_id, path, role_grant_data, creator, at_time)

        # Load all capabilities in this role
        role_capabilities = self._load_capability_entries(space_id, f"auth/roles/{role_id}/rights/")

        # If role has no capabilities, allow grant
        if not role_capabilities:
            return True

        # Load granter's capabilities (including their roles!)
        granter_direct_caps = self._load_user_capabilities(space_id, granted_by)
        granter_role_caps = self._load_role_capabilities(space_id, granted_by, at_time)
        granter_all_caps = granter_direct_caps + granter_role_caps

        # Check if granter has permission to grant roles
        can_grant_roles = False
        for cap in granter_all_caps:
            if self._capability_grants_permission(
                cap,
                "create",
                "state/auth/users/{any}/roles/",
                granted_by
            ):
                can_grant_roles = True
                break

        if not can_grant_roles:
            return False

        # Check if granter has superset of all role capabilities
        return self._has_capability_superset(
            granter_all_caps,
            role_capabilities
        )

    def _has_capability_superset(
        self,
        granter_caps: List[dict],
        requested_caps: List[dict]
    ) -> bool:
        """
        Check if granter has a superset of the requested capabilities

        This prevents privilege escalation - you can't grant what you don't have.

        Two-dimensional capability lattice:
        1. Operation hierarchy:
           - write dominates everything (create, modify, delete, read)
           - create, modify, and delete are independent (none dominates the others)
           - read is independent
        2. Ownership hierarchy:
           - must_be_owner=false (unrestricted) dominates must_be_owner=true (restricted)

        A granter capability covers a requested capability if it dominates in BOTH dimensions:
        - Operation must be equal or stronger
        - Ownership restriction must be equal or weaker (less restrictive)

        Args:
            granter_caps: Capabilities the granter has
            requested_caps: Capabilities being requested

        Returns:
            True if granter has all requested capabilities (or stronger)
        """
        for req_cap in requested_caps:
            req_op = req_cap["op"]
            req_path = req_cap["path"]
            req_must_be_owner = req_cap.get("must_be_owner", False)

            # Check if granter has matching or stronger capability
            has_capability = False

            for grant_cap in granter_caps:
                grant_op = grant_cap["op"]
                grant_path = grant_cap["path"]
                grant_must_be_owner = grant_cap.get("must_be_owner", False)

                # Path must match or be a superset
                # grant_path="/state/*" covers req_path="/state/members/"
                if not self._path_covers(grant_path, req_path):
                    continue

                # Operation must be equal or stronger
                op_dominates = False
                if grant_op == "write":
                    # write covers everything (create, modify, delete, read)
                    op_dominates = True
                elif grant_op == req_op:
                    # Same operation
                    op_dominates = True
                # else: different ops, neither dominates (create/modify/delete/read are independent)

                if not op_dominates:
                    continue

                # Ownership restriction must be equal or weaker (less restrictive)
                # must_be_owner=false (unrestricted) dominates must_be_owner=true (restricted)
                # In other words: grant_must_be_owner <= req_must_be_owner
                # (false=0 <= true=1, so false can grant both false and true)
                if grant_must_be_owner and not req_must_be_owner:
                    # Granter has must_be_owner=true, but requester wants must_be_owner=false
                    # Ownership-restricted capability can't grant unrestricted capability
                    continue

                # Both operation and ownership scope dominate!
                has_capability = True
                break

            if not has_capability:
                return False

        return True
    
    def _path_covers(self, grant_path: str, req_path: str) -> bool:
        """
        Check if grant_path pattern covers (is more general than) req_path pattern

        This is pattern-to-pattern comparison for capability subset validation,
        NOT runtime path matching. We're checking if the granter's capability
        pattern subsumes the requested capability pattern.

        Wildcard subsumption rules:
        - {...} subsumes everything (rest wildcard - matches any depth)
        - {any} subsumes {any}, {self}, {other}, and literals (one segment)
        - {self} only subsumes {self}
        - {other} only subsumes {other}
        - Literals only subsume identical literals

        Examples:
          grant="profiles/{any}" covers req="profiles/{self}/" → True
          grant="profiles/{self}" covers req="profiles/{any}/" → False
          grant="auth/users/{...}" covers req="auth/users/{any}/roles/admin" → True
          grant="auth/users/{any}" covers req="auth/users/{any}/roles/admin" → False
          grant="auth/users/{any}/{...}" covers req="auth/users/{any}/roles/{any}" → True
        """
        # Exact match
        if grant_path == req_path:
            return True

        # Normalize
        grant_norm = grant_path.strip('/')
        req_norm = req_path.strip('/')

        # Split into segments
        grant_parts = grant_norm.split('/')
        req_parts = req_norm.split('/')

        # Check if grant has {...} rest wildcard
        has_grant_rest = len(grant_parts) > 0 and grant_parts[-1] == '{...}'

        if has_grant_rest:
            # Grant has {...} - it covers anything with matching prefix
            grant_parts = grant_parts[:-1]  # Remove {...} for comparison
            # Grant prefix must not be longer than req
            if len(grant_parts) > len(req_parts):
                return False
            # Check prefix matches with wildcard subsumption
            for i, grant_seg in enumerate(grant_parts):
                req_seg = req_parts[i]
                if not self._wildcard_subsumes(grant_seg, req_seg):
                    return False
            # Prefix matched, {...} covers rest
            return True
        else:
            # Grant doesn't have {...} - must match exact depth (not prefix)
            # Both patterns must have same number of segments
            if len(grant_parts) != len(req_parts):
                return False

            # Check each segment with wildcard subsumption
            for i, grant_seg in enumerate(grant_parts):
                req_seg = req_parts[i]
                if not self._wildcard_subsumes(grant_seg, req_seg):
                    return False

            return True

    def _wildcard_subsumes(self, granter_seg: str, requested_seg: str) -> bool:
        """
        Check if granter's path segment subsumes requested segment.

        Subsumption rules:
        - {...} subsumes everything (rest wildcard)
        - {any} subsumes {any}, {self}, {other}, and literals
        - {self} only subsumes {self}
        - {other} only subsumes {other}
        - Literals only subsume identical literals
        """
        if granter_seg == '{...}':
            # Rest wildcard subsumes everything
            return True
        if granter_seg == '{any}':
            # {any} subsumes everything except {...}
            return requested_seg != '{...}'
        return granter_seg == requested_seg

    def is_active_member(
        self,
        space_id: str,
        member_id: str,
        at_time: Optional[int] = None
    ) -> bool:
        """
        Whether a member (user or tool) is active in the space: the one
        membership check, used for login, every write, capability loading,
        tool creators, grants, blobs and the WebSocket stream.

        A member is active if it is the space admin (its key is the space key),
        or if its registration at auth/users/{id} or auth/tools/{id} exists,
        is enabled (see registration_enabled: only "enabled": true counts,
        AUDIT_2026_11 M9), and was written by a signer who was active at the
        time. A registration whose most recent message is a delete (empty
        data), or that is disabled, isn't active from that message on.

        Removing someone means disabling them, not deleting the record: a
        disabled record still exists, so writing it again is a modify, which
        invitation tools (create only) can't do. Deleting it outright is
        allowed (an accepted risk): it can then be re-created with create.

        Incoming writes are always checked against current state (at_time is
        None). As a guard against tampering with the database, the
        registration's signer must also have been active when the
        registration was written, checked back through history to the space
        admin. A registration inserted straight into storage fails this,
        because its signer was never active. This isn't perfect (someone who
        can rewrite the database can rewrite history too), but it catches
        simple insertions.

        Removal doesn't cascade: the signer only has to have been active when
        they signed, so the members a removed member added stay active. For
        example, disabling a used invitation tool doesn't lock out the users
        who joined with it. Clients replaying the state chain apply the same
        rules.

        Args:
            space_id: Space identifier
            member_id: User or tool typed identifier to check
            at_time: Check as of this server timestamp (ms). Used only for the
                history walk; None means current state.

        Returns:
            True if member is active, False otherwise
        """
        # Space admin is the root of trust
        try:
            if extract_public_key(space_id) == extract_public_key(member_id):
                return True
        except Exception:
            # Invalid identifier format
            return False

        if self._is_tool(member_id):
            member_path = f"auth/tools/{member_id}"
        else:
            member_path = f"auth/users/{member_id}"

        # The registration in force (None if missing or deleted)
        if at_time is None:
            entry = self.state_store.get_state(space_id, member_path)
        else:
            entry = self.state_store.get_state_at(space_id, member_path, at_time)
        if not registration_enabled(entry):
            return False

        return self._state_entry_trusted(space_id, entry)

    def _state_entry_trusted(self, space_id: str, entry: Dict[str, Any]) -> bool:
        """
        Whether an auth entry has a valid signature from a previously active signer.

        This guards registrations, user/tool/role capabilities and role grants
        against simple direct-database insertion (M6). The signer must have
        been active at server_timestamp - 1; strictly increasing timestamps on
        an honest chain make that the state immediately before the entry.

        This is deliberately a best-effort tampering guard, not historical
        re-authorization. It does not check that the signer held permission to
        make this particular grant. server_timestamp is unsigned, so an
        attacker who can rewrite existing database history can also manipulate
        this check; old signed entries remain replayable. Current entries are
        read fresh. Their hash and signature are verified before the historical
        answer is read from or written to the message-hash cache, so a forged
        row cannot inherit or poison another row's cached trust decision.
        """
        message_hash = entry.get("message_hash")
        if not isinstance(message_hash, str):
            return False
        # Always recompute the hash and verify the signature before using the
        # historical cache. Otherwise a forged row could reuse a trusted
        # message_hash with different contents and inherit its cached answer.
        # Invalid entries return without poisoning the cache for the real row.
        if not self._verify_state_entry_signature(space_id, entry):
            print(f"Chain validation failed: Invalid signature on auth entry {entry.get('type')}")
            return False

        cache_key = (space_id, message_hash)
        cached = self._entry_trust_cache.get(cache_key)
        if cached is not None:
            return cached

        result = False
        signer = entry.get("sender")
        timestamp = entry.get("server_timestamp")
        # Was the signer active just before this message? A self-signed first
        # registration has nothing before it, so it's never trusted. Malformed
        # timestamps fail closed rather than reaching a store query or being
        # coerced into a different historical position.
        if (
            signer
            and isinstance(timestamp, int)
            and not isinstance(timestamp, bool)
        ):
            result = self.is_active_member(
                space_id, signer, at_time=timestamp - 1
            )
        if not result:
            print(f"Chain validation failed: {signer} wasn't active when it signed {entry.get('type')}")

        self._entry_trust_cache.set(cache_key, result)
        return result
