"""
Client-side authorization rules, matching what the backend enforces.

These functions answer "was this write allowed?" against a snapshot of a
space's state (a StateView). The state replay (replay.py) uses them to check
every state change against the state just before it, and to check message
senders and data writers against the state at the time they wrote.

They are ported from backend/authorization.py and backend/space.py, and must
stay in step with them: an honest server applies the same rules on write, so
anything these reject means the server misbehaved. Where the backend
documents a rule it doesn't actually enforce, these follow what it enforces.

Known gaps compared to the server:
- Tool limits are checked only for STATE writes made while a limit is in force
  during replay. The server also counts limited topic, data and blob writes, so
  client use-limit enforcement is a STATE-visible lower bound, not full
  generic-tool verification. Expiry uses server-supplied event timestamps and
  is only an honest-server defense.
- For data, the client can't see earlier versions of an entry, so it can't
  tell create from modify, or check must_be_owner on modify.
"""

from __future__ import annotations

import base64
import json
import math
import re
from collections.abc import Iterable
from typing import Any, Protocol

from .crypto import Ed25519KeyPair, get_identifier_type
from .models import Message

_SEGMENT = re.compile(r"^[a-zA-Z0-9._-]+$")
_WILDCARDS = {"{self}", "{any}", "{other}", "{...}"}
_RESOURCE_TYPES = {"state", "data", "topics", "blobs"}


class StateView(Protocol):
    """State as of one point in the chain. Deleted paths are absent."""

    def get(self, path: str) -> Message | None: ...

    def list(self, prefix: str) -> list[Message]: ...


# ------------------------------------------------------------------
# Path validation (backend/path_validation.py)
# ------------------------------------------------------------------


def _valid_segment(segment: str, allow_wildcards: bool) -> bool:
    if not segment:
        return False
    if segment in _WILDCARDS:
        return allow_wildcards
    if "{" in segment or "}" in segment:
        return False
    return _SEGMENT.match(segment) is not None


def valid_user_path(path: str) -> bool:
    normalized = path.strip("/")
    if not normalized:
        return False
    return all(_valid_segment(seg, allow_wildcards=False) for seg in normalized.split("/"))


def valid_capability_path(path: str) -> bool:
    normalized = path.strip("/")
    if not normalized:
        return False
    if normalized in ("{any}", "{...}"):
        return True
    parts = normalized.split("/", 1)
    if parts[0] not in _RESOURCE_TYPES:
        return False
    subpath = parts[1] if len(parts) > 1 else ""
    return all(seg == "" or _valid_segment(seg, allow_wildcards=True) for seg in subpath.split("/")) if subpath else True


# ------------------------------------------------------------------
# Identities
# ------------------------------------------------------------------


def _same_key(a: str, b: str) -> bool:
    try:
        return Ed25519KeyPair.from_typed_public_key(a) == Ed25519KeyPair.from_typed_public_key(b)
    except Exception:
        return False


def is_admin(space_id: str, member_id: str) -> bool:
    """The space admin's key is the space key."""
    return _same_key(space_id, member_id)


def _is_tool(member_id: str) -> bool:
    try:
        return get_identifier_type(member_id) == "TOOL"
    except Exception:
        return False


def _is_user(member_id: str) -> bool:
    try:
        return get_identifier_type(member_id) == "USER"
    except Exception:
        return False


def _registration_path(member_id: str) -> str:
    return f"auth/tools/{member_id}" if _is_tool(member_id) else f"auth/users/{member_id}"


def registration_enabled(msg: Message | None) -> bool:
    """
    Whether a user or tool registration (auth/users/{id} or auth/tools/{id})
    is enabled (AUDIT_2026_11 M9).

    Only a JSON object whose "enabled" is the boolean true counts. A missing
    registration or field, false, any non-boolean value, or data that isn't a
    JSON object all read as disabled, so the check fails closed. Mirrors
    registration_enabled in backend/authorization.py.
    """
    if msg is None:
        return False
    try:
        record = _decode_json(msg)
    except Exception:
        return False
    return isinstance(record, dict) and record.get("enabled") is True


def is_active_member(view: StateView, space_id: str, member_id: str) -> bool:
    """
    The admin, or a member whose current registration is enabled (M9).

    The one membership check, as on the server (is_active_member): writes,
    capability loading, tool creators and grants all go through it. Every
    registration in the view was checked when it was written, so its signer
    was active then. Removal doesn't cascade.
    """
    if is_admin(space_id, member_id):
        return True
    try:
        Ed25519KeyPair.from_typed_public_key(member_id)
    except Exception:
        return False
    return registration_enabled(view.get(_registration_path(member_id)))


# ------------------------------------------------------------------
# Capabilities
# ------------------------------------------------------------------


_CAPABILITY_OPS = ("read", "create", "modify", "delete", "write")


def is_valid_capability(cap: Any) -> bool:
    """
    Whether a decoded capability has the structure the rules expect.

    A JSON object with "op" one of read/create/modify/delete/write, "path" a
    valid capability path pattern, and "must_be_owner" absent, null or a
    boolean. Checked on write and again on load, as the backend does.
    """
    if not isinstance(cap, dict):
        return False
    if cap.get("op") not in _CAPABILITY_OPS:
        return False
    path = cap.get("path")
    if not isinstance(path, str) or not valid_capability_path(path):
        return False
    owner = cap.get("must_be_owner")
    return owner is None or isinstance(owner, bool)


def _is_direct_child(prefix: str, path: str) -> bool:
    """Whether path is exactly prefix (ending in "/") plus one non-empty segment."""
    if not prefix.endswith("/") or not path.startswith(prefix):
        return False
    rest = path[len(prefix) :]
    return rest != "" and "/" not in rest


def _valid_role_grant(grant: Any, user_id: str, role_id: str) -> bool:
    """A role grant whose ids match its path and whose expires_at is absent, null or a finite number."""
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


def _decode_json(msg: Message) -> Any:
    return json.loads(base64.b64decode(msg.data))


_MAX_SAFE_INTEGER = 2**53 - 1


def tool_state_write_policy(
    view: StateView, msg: Message, prior_writes: int
) -> tuple[str | None, int | None]:
    """Return ``(rejection, use_limit_to_count)`` for a tool STATE write.

    ``prior_writes`` counts accepted, limited STATE messages from this sender
    earlier in the verified chain. As on the backend, writes made while the
    registration has no ``use_limit`` are not counted; adding, removing, or
    re-adding a limit therefore cannot make an honest history fail replay.
    Rejected writes return a null count and must not be recorded. The backend
    also counts topic, data and blob writes, which a state replay cannot see.
    Expiry uses server-supplied event timestamps, so it is not protection
    against a compromised server.
    """
    if not _is_tool(msg.sender):
        return None, None
    try:
        tool = _decode_json(view.get(_registration_path(msg.sender)))
    except Exception:
        return f"invalid tool definition for {msg.sender}", None
    if not isinstance(tool, dict):
        return f"invalid tool definition for {msg.sender}", None

    expires_at = tool.get("expires_at")
    if expires_at is not None:
        if (
            isinstance(expires_at, bool)
            or not isinstance(expires_at, (int, float))
            or abs(expires_at) > _MAX_SAFE_INTEGER
            or not math.isfinite(expires_at)
        ):
            return f"invalid tool definition for {msg.sender}: bad expires_at", None
        if msg.server_timestamp > expires_at:
            return f"tool {msg.sender} has expired", None

    use_limit = tool.get("use_limit")
    if use_limit is None:
        return None, None
    if (
        isinstance(use_limit, bool)
        or not isinstance(use_limit, int)
        or not 0 <= use_limit <= _MAX_SAFE_INTEGER
    ):
        return f"invalid tool definition for {msg.sender}: bad use_limit", None
    if prior_writes >= use_limit:
        return f"tool {msg.sender} has exceeded use limit ({use_limit})", None
    return None, use_limit


def _load_caps(view: StateView, prefix: str) -> list[dict]:
    """Well-formed capabilities stored exactly one segment below prefix (".../rights/")."""
    caps = []
    for msg in view.list(prefix):
        if not _is_direct_child(prefix, msg.type):
            continue
        try:
            cap = _decode_json(msg)
        except Exception:
            continue  # The server skips entries it can't decode
        if is_valid_capability(cap):
            caps.append(cap)
    return caps


def _user_caps(view: StateView, space_id: str, user_id: str) -> list[dict]:
    if not is_active_member(view, space_id, user_id):
        return []
    return _load_caps(view, f"auth/users/{user_id}/rights/")


def _role_caps(view: StateView, space_id: str, user_id: str, at_time: int) -> list[dict]:
    if not is_active_member(view, space_id, user_id):
        return []
    caps: list[dict] = []
    prefix = f"auth/users/{user_id}/roles/"
    for grant_msg in view.list(prefix):
        if not _is_direct_child(prefix, grant_msg.type):
            continue
        role_id = grant_msg.type[len(prefix) :]
        try:
            grant = _decode_json(grant_msg)
        except Exception:
            continue
        if not _valid_role_grant(grant, user_id, role_id):
            continue
        expires_at = grant.get("expires_at")
        if expires_at and expires_at < at_time:
            continue  # Expired as of the event
        caps.extend(_load_caps(view, f"auth/roles/{role_id}/rights/"))
    return caps


def _tool_caps(view: StateView, space_id: str, tool_id: str) -> list[dict]:
    if not is_active_member(view, space_id, tool_id):
        return []
    return _load_caps(view, f"auth/tools/{tool_id}/rights/")


def path_matches(pattern: str, path: str, member_id: str | None = None) -> bool:
    pattern = pattern.strip("/")
    path = path.strip("/")
    if pattern == "":
        return True
    pattern_parts = pattern.split("/")
    path_parts = path.split("/")
    has_rest = len(pattern_parts) > 0 and pattern_parts[-1] == "{...}"
    if has_rest:
        pattern_parts = pattern_parts[:-1]
    if len(pattern_parts) > len(path_parts):
        return False
    for i, part in enumerate(pattern_parts):
        if part == "{any}":
            continue
        if part == "{self}":
            if member_id is None or path_parts[i] != member_id:
                return False
        elif part == "{other}":
            if member_id is not None and path_parts[i] == member_id:
                return False
        elif part != path_parts[i]:
            return False
    if has_rest:
        return True
    return len(pattern_parts) == len(path_parts)


def capability_grants(cap: dict, operation: str, resource_path: str, member_id: str | None) -> bool:
    if not path_matches(cap["path"], resource_path, member_id):
        return False
    op = cap["op"]
    if op == "write":
        return operation in ("read", "create", "modify", "delete", "write")
    return op == operation and op in ("create", "modify", "delete", "read")


def _cap_with_ownership(
    view: StateView, cap: dict, operation: str, resource_path: str, member_id: str, owner_unknown_ok: bool
) -> bool:
    if not capability_grants(cap, operation, resource_path, member_id):
        return False
    if not cap.get("must_be_owner", False) or operation == "create":
        return True
    normalized = resource_path.strip("/")
    resource_type, _, subpath = normalized.partition("/")
    if resource_type == "state":
        entry = view.get(subpath)
        return entry is not None and entry.sender == member_id
    if resource_type in ("data", "blobs"):
        # The client can't see who owned the earlier version
        return owner_unknown_ok
    return False


def check_permission(
    view: StateView,
    space_id: str,
    member_id: str,
    operation: str,
    resource_path: str,
    at_time: int,
    owner_unknown_ok: bool = False,
) -> bool:
    """Whether member_id may perform operation on resource_path, as of view and at_time."""
    if _is_tool(member_id):
        return _tool_permission(view, space_id, member_id, operation, resource_path, at_time, owner_unknown_ok)
    if is_admin(space_id, member_id):
        return True
    caps = _user_caps(view, space_id, member_id) + _role_caps(view, space_id, member_id, at_time)
    return any(
        _cap_with_ownership(view, cap, operation, resource_path, member_id, owner_unknown_ok) for cap in caps
    )


# ------------------------------------------------------------------
# Tools borrow their creator's capabilities (AUDIT_2026_11 H6)
#
# The whole tool rule is these three functions (backend: the methods of the
# same names in backend/authorization.py; TS: authz.ts):
# - invalid_tool_registration: on write, a tool registration must be sent by a user;
# - tool_creator: creator(T), valid only if a currently active user, else None
#   (the tool is dead);
# - _tool_permission: E(T) = R(T) ∩ R(creator(T)), for every action a tool takes.
# Grants by a tool are also checked against the creator (_capability_grant_ok,
# _role_grant_ok).
# ------------------------------------------------------------------


def tool_creator(view: StateView, space_id: str, tool_id: str) -> str | None:
    """
    The sender of the tool's registration in force (auth/tools/{tool_id}), if
    that sender is a user (U-prefixed) who is still active (registered and
    enabled); else None, and the tool has no rights. Writes of such a registration are rejected
    (invalid_tool_registration); this fails closed for any that got into the
    state anyway. So there are no chains of tools.
    """
    entry = view.get(f"auth/tools/{tool_id}")
    if entry is None or not entry.sender or not _is_user(entry.sender):
        return None
    if not is_active_member(view, space_id, entry.sender):
        return None
    return entry.sender


def invalid_tool_registration(sender: str, state_path: str, data: str) -> bool:
    """
    True for a write that registers a tool (sets auth/tools/{id} itself, create
    or modify) when the sender isn't a user. Deletes, and other paths under
    auth/tools/, are left to the ordinary checks.
    """
    parts = state_path.strip("/").split("/")
    is_registration = len(parts) == 3 and parts[0] == "auth" and parts[1] == "tools"
    return is_registration and data != "" and not _is_user(sender)


def _tool_permission(
    view: StateView,
    space_id: str,
    tool_id: str,
    operation: str,
    resource_path: str,
    at_time: int,
    owner_unknown_ok: bool,
) -> bool:
    """
    The tool's own capabilities must allow the action (wildcards resolved
    against the tool) AND its creator must be allowed to do it themselves
    (wildcards resolved against the creator, on whose behalf it acts).
    """
    creator = tool_creator(view, space_id, tool_id)
    if creator is None:
        return False
    if not any(
        _cap_with_ownership(view, cap, operation, resource_path, tool_id, owner_unknown_ok)
        for cap in _tool_caps(view, space_id, tool_id)
    ):
        return False
    return check_permission(view, space_id, creator, operation, resource_path, at_time, owner_unknown_ok)


# ------------------------------------------------------------------
# Grants (no privilege escalation)
# ------------------------------------------------------------------


def _wildcard_subsumes(granter_seg: str, requested_seg: str) -> bool:
    if granter_seg == "{...}":
        return True
    if granter_seg == "{any}":
        return requested_seg != "{...}"
    return granter_seg == requested_seg


def _path_covers(grant_path: str, req_path: str) -> bool:
    if grant_path == req_path:
        return True
    grant_parts = grant_path.strip("/").split("/")
    req_parts = req_path.strip("/").split("/")
    if grant_parts and grant_parts[-1] == "{...}":
        grant_parts = grant_parts[:-1]
        if len(grant_parts) > len(req_parts):
            return False
        return all(_wildcard_subsumes(g, req_parts[i]) for i, g in enumerate(grant_parts))
    if len(grant_parts) != len(req_parts):
        return False
    return all(_wildcard_subsumes(g, req_parts[i]) for i, g in enumerate(grant_parts))


def _has_superset(granter_caps: list[dict], requested_caps: list[dict]) -> bool:
    for req in requested_caps:
        req_owner = req.get("must_be_owner", False)
        found = False
        for grant in granter_caps:
            if not _path_covers(grant["path"], req["path"]):
                continue
            if not (grant["op"] == "write" or grant["op"] == req["op"]):
                continue
            if grant.get("must_be_owner", False) and not req_owner:
                continue
            found = True
            break
        if not found:
            return False
    return True


def _is_capability_path(path: str) -> bool:
    parts = path.strip("/").split("/")
    return len(parts) >= 5 and parts[0] == "auth" and parts[1] in ("users", "roles", "tools") and parts[3] == "rights"


def _is_role_grant_path(path: str) -> bool:
    parts = path.strip("/").split("/")
    return len(parts) >= 5 and parts[0] == "auth" and parts[1] == "users" and parts[3] == "roles"


def _capability_grant_ok(
    view: StateView, space_id: str, path: str, cap: dict, granted_by: str, at_time: int
) -> bool:
    if not is_valid_capability(cap):
        return False
    if len(path.strip("/").split("/")) < 3:
        return False
    if is_admin(space_id, granted_by):
        return True
    if _is_tool(granted_by):
        # A tool needs permission on the path from E(T) (checked separately)
        # and may only grant what its creator could grant now (H6)
        creator = tool_creator(view, space_id, granted_by)
        if creator is None:
            return False
        return _capability_grant_ok(view, space_id, path, cap, creator, at_time)
    # The granter's effective rights: direct plus roles unexpired at the time
    # of the grant (AUDIT_2026_11 L15), as for role grants
    granter_caps = _user_caps(view, space_id, granted_by) + _role_caps(view, space_id, granted_by, at_time)
    if not any(capability_grants(c, "create", "state/auth/users/{any}/rights/", granted_by) for c in granter_caps):
        return False
    return _has_superset(granter_caps, [cap])


def _role_grant_ok(view: StateView, space_id: str, path: str, granted_by: str, at_time: int) -> bool:
    parts = path.strip("/").split("/")
    if len(parts) < 5:
        return False
    role_id = parts[4]
    if is_admin(space_id, granted_by):
        return True
    if _is_tool(granted_by):
        # Limited by permission on the role path from E(T) (checked
        # separately) and by what its creator could grant now (H6); it
        # needn't hold the role itself
        creator = tool_creator(view, space_id, granted_by)
        if creator is None:
            return False
        return _role_grant_ok(view, space_id, path, creator, at_time)
    role_caps = _load_caps(view, f"auth/roles/{role_id}/rights/")
    if not role_caps:
        return True
    granter_caps = _user_caps(view, space_id, granted_by) + _role_caps(view, space_id, granted_by, at_time)
    if not any(capability_grants(c, "create", "state/auth/users/{any}/roles/", granted_by) for c in granter_caps):
        return False
    return _has_superset(granter_caps, role_caps)


# ------------------------------------------------------------------
# Whole writes
# ------------------------------------------------------------------


def state_write_rejection(view: StateView, space_id: str, msg: Message) -> str | None:
    """
    Why a state message wasn't allowed against the state just before it, or None if it was.

    Mirrors Space.post_message and Space._check_state_operation for the state topic.
    """
    try:
        return _state_write_rejection(view, space_id, msg)
    except Exception as e:
        # The server fails the write on any error too
        return f"invalid state write: {e}"


def _state_write_rejection(view: StateView, space_id: str, msg: Message) -> str | None:
    path, sender, data = msg.type, msg.sender, msg.data
    at_time = msg.server_timestamp
    if not valid_user_path(path):
        return f"invalid state path {path!r}"

    parts = path.strip("/").split("/")
    # A tool registration is valid only if a user sends it (H6)
    if invalid_tool_registration(sender, path, data):
        return f"tool registration {path} wasn't sent by a user"
    # Member creation and every other write alike: the signer must be active
    if not is_active_member(view, space_id, sender):
        return f"{sender} isn't an active member"

    # A delete (empty data) revokes a grant, so it needs only delete permission
    is_delete = data == ""
    if not is_delete and _is_capability_path(path):
        try:
            cap = json.loads(base64.b64decode(data))
        except Exception:
            return f"capability at {path} isn't JSON"
        if not _capability_grant_ok(view, space_id, path, cap, sender, at_time):
            return f"invalid capability grant at {path}"

    if not is_delete and _is_role_grant_path(path):
        try:
            grant = json.loads(base64.b64decode(data))
        except Exception:
            return f"role grant at {path} isn't JSON"
        if grant.get("user_id") != parts[2] or grant.get("role_id") != parts[4]:
            return f"role grant at {path} doesn't match its path"
        if not _role_grant_ok(view, space_id, path, sender, at_time):
            return f"invalid role grant at {path}"

    if is_delete:
        operation = "delete"
    else:
        operation = "modify" if view.get(path) is not None else "create"
    if not check_permission(view, space_id, sender, operation, f"state/{path}", at_time):
        return f"{sender} has no {operation} permission on state/{path}"
    return None


def message_allowed(view: StateView, space_id: str, msg: Message) -> bool:
    """Whether msg's sender could post to its topic, as of view."""
    try:
        return check_permission(
            view, space_id, msg.sender, "create", f"topics/{msg.topic_id}/messages/", msg.server_timestamp
        )
    except Exception:
        return False


def data_write_allowed(view: StateView, space_id: str, path: str, signed_by: str, signed_at: int) -> bool:
    """
    Whether signed_by could write a data entry at path, as of view (the entry's state_head).

    The client can't see earlier versions, so a write is accepted if it would
    be allowed as either a create or a modify, with must_be_owner on modify
    taken on trust.
    """
    try:
        resource = f"data/{path}"
        return check_permission(view, space_id, signed_by, "create", resource, signed_at) or check_permission(
            view, space_id, signed_by, "modify", resource, signed_at, owner_unknown_ok=True
        )
    except Exception:
        return False
