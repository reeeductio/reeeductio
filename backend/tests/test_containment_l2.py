"""Focused regressions for audit finding L2: membership and state reads."""

import asyncio
import base64
import json
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).parent))

import conftest
import signatures
from crypto import CryptoUtils
from identifiers import encode_tool_id, encode_user_id

set_space_state = conftest.set_space_state
delete_space_state = conftest.delete_space_state
authenticate_with_challenge = conftest.authenticate_with_challenge

STATE_PATH_READ = {"op": "read", "path": "state/profiles/{...}"}
STATE_TOPIC_READ = {"op": "read", "path": "topics/state/{...}"}
CHAT_READ = {"op": "read", "path": "topics/chat/{...}"}
DATA_READ = {"op": "read", "path": "data/notes/{...}"}
MAKE_TOOLS = {"op": "create", "path": "state/auth/tools/{...}"}


def make_keypair(tool=False):
    private = ed25519.Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes_raw()
    member_id = encode_tool_id(public_bytes) if tool else encode_user_id(public_bytes)
    return {"private": private, "id": member_id, "user_id": member_id}


@pytest.fixture
def admin(unique_space, unique_admin_keypair):
    token = authenticate_with_challenge(
        unique_space,
        unique_admin_keypair["user_id"],
        unique_admin_keypair["private"],
    )
    return unique_admin_keypair, token


def add_user(space, admin_kp, admin_token, user, rights=None):
    uid = user["id"]
    set_space_state(
        space, f"auth/users/{uid}", {"enabled": True, "user_id": uid},
        admin_token, admin_kp,
    )
    for cap_id, cap in (rights or {}).items():
        set_space_state(
            space, f"auth/users/{uid}/rights/{cap_id}", cap,
            admin_token, admin_kp,
        )


def add_tool(space, admin_kp, admin_token, tool, rights=None, creator_token=None, creator=None):
    tid = tool["id"]
    token = creator_token or admin_token
    signer = creator or admin_kp
    set_space_state(
        space, f"auth/tools/{tid}", {"enabled": True, "tool_id": tid},
        token, signer,
    )
    for cap_id, cap in (rights or {}).items():
        set_space_state(
            space, f"auth/tools/{tid}/rights/{cap_id}", cap,
            admin_token, admin_kp,
        )


def disable_or_remove(space, admin_kp, admin_token, user, mode):
    path = f"auth/users/{user['id']}"
    if mode == "disabled":
        set_space_state(
            space, path, {"user_id": user["id"], "enabled": False},
            admin_token, admin_kp,
        )
    else:
        delete_space_state(space, path, admin_token, admin_kp)


def post_topic_message(space, topic_id, text, token, keypair):
    crypto = CryptoUtils()
    head = space.message_store.get_chain_head(space.space_id, topic_id)
    prev_hash = head["message_hash"] if head else None
    state_head = conftest.current_state_head(space.message_store, space.space_id)
    data = base64.b64encode(text.encode()).decode()
    message_hash = crypto.compute_message_hash(
        space.space_id, topic_id, "chat.text", prev_hash, data, keypair["id"], state_head=state_head
    )
    signature = crypto.base64_encode(
        keypair["private"].sign(signatures.message_signing_input(message_hash))
    )
    return asyncio.run(space.post_message(
        topic_id, message_hash, "chat.text", prev_hash, data, signature, token, state_head=state_head
    ))


def write_data(space, path, contents, token, keypair):
    data = base64.b64encode(json.dumps(contents).encode()).decode()
    head = space.message_store.get_chain_head(space.space_id, "state")
    state_head = head["message_hash"] if head else None
    signed_at = int(time.time() * 1000)
    signature = conftest.sign_data_entry(
        space.space_id, path, data, keypair["private"], keypair["id"],
        signed_at, state_head,
    )
    return space.set_data(
        path, data, signature, keypair["id"], signed_at, state_head, token
    )


@pytest.mark.parametrize("tool", [False, True])
def test_active_member_refresh_uses_jwt_id(unique_space, admin, tool):
    admin_kp, admin_token = admin
    member = make_keypair(tool=tool)
    if tool:
        add_tool(unique_space, admin_kp, admin_token, member)
    else:
        add_user(unique_space, admin_kp, admin_token, member)
    old_token = authenticate_with_challenge(
        unique_space, member["id"], member["private"]
    )

    refreshed = unique_space.refresh_jwt(old_token)
    payload = unique_space.verify_jwt(refreshed["token"])

    assert payload["id"] == member["id"]
    assert payload["space_id"] == unique_space.space_id
    assert refreshed["expires_at"] > int(time.time() * 1000)


@pytest.mark.parametrize("mode", ["disabled", "removed"])
def test_disabled_or_removed_member_cannot_refresh(unique_space, admin, mode):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user)
    old_token = authenticate_with_challenge(
        unique_space, user["id"], user["private"]
    )
    disable_or_remove(unique_space, admin_kp, admin_token, user, mode)

    assert not unique_space.is_active_member(user["id"])
    with pytest.raises(ValueError, match="Not a member"):
        unique_space.refresh_jwt(old_token)


@pytest.mark.parametrize("mode", ["disabled", "removed"])
def test_old_jwt_cannot_read_state_after_disable_or_removal(unique_space, admin, mode):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {
        "state-path": STATE_PATH_READ,
        "state-topic": STATE_TOPIC_READ,
    })
    set_space_state(
        unique_space, "profiles/alice", {"name": "alice"},
        admin_token, admin_kp,
    )
    old_token = authenticate_with_challenge(
        unique_space, user["id"], user["private"]
    )
    state_head = unique_space.message_store.get_chain_head(
        unique_space.space_id, "state"
    )["message_hash"]

    # The same token and capabilities work while the member is active.
    assert unique_space.get_messages("state", old_token)
    assert unique_space.get_state("profiles/alice", old_token)["type"] == "profiles/alice"
    assert unique_space.get_message_by_hash("state", state_head, old_token)

    disable_or_remove(unique_space, admin_kp, admin_token, user, mode)

    with pytest.raises(ValueError):
        unique_space.get_messages("state", old_token)
    with pytest.raises(ValueError):
        unique_space.get_state("profiles/alice", old_token)
    with pytest.raises(ValueError):
        unique_space.get_message_by_hash("state", state_head, old_token)


def test_active_tool_reads_state_without_a_capability(unique_space, admin):
    """Reading the state topic is the one ambient right: tools get it too."""
    admin_kp, admin_token = admin
    creator = make_keypair()
    add_user(unique_space, admin_kp, admin_token, creator, {"make-tools": MAKE_TOOLS})
    creator_token = authenticate_with_challenge(
        unique_space, creator["id"], creator["private"]
    )
    owner_tool = make_keypair(tool=True)
    add_tool(unique_space, admin_kp, admin_token, owner_tool)
    user_tool = make_keypair(tool=True)
    add_tool(
        unique_space, admin_kp, admin_token, user_tool,
        creator_token=creator_token, creator=creator,
    )
    set_space_state(
        unique_space, "profiles/alice", {"name": "alice"},
        admin_token, admin_kp,
    )
    state_head = unique_space.message_store.get_chain_head(
        unique_space.space_id, "state"
    )["message_hash"]
    now = int(time.time() * 1000)

    # Neither tool holds any capability, and neither creator holds a state
    # read capability: users read state by membership, not by a right.
    for tool in (owner_tool, user_tool):
        tool_token = authenticate_with_challenge(
            unique_space, tool["id"], tool["private"]
        )
        assert unique_space.get_messages("state", tool_token)
        assert unique_space.get_message_by_hash("state", state_head, tool_token)
        assert unique_space.get_state("profiles/alice", tool_token)["type"] == "profiles/alice"
        assert unique_space._stream_allowed(tool["id"], "state", now) is True

        # Every other topic still needs a capability.
        with pytest.raises(ValueError, match="permission"):
            unique_space.get_messages("chat", tool_token)
        assert unique_space._stream_allowed(tool["id"], "chat", now) is False


@pytest.mark.parametrize("mode", ["disabled", "removed"])
def test_disabled_or_removed_tool_cannot_read_state(unique_space, admin, mode):
    admin_kp, admin_token = admin
    tool = make_keypair(tool=True)
    add_tool(unique_space, admin_kp, admin_token, tool)
    old_token = authenticate_with_challenge(
        unique_space, tool["id"], tool["private"]
    )
    state_head = unique_space.message_store.get_chain_head(
        unique_space.space_id, "state"
    )["message_hash"]
    path = f"auth/tools/{tool['id']}"
    if mode == "disabled":
        set_space_state(
            unique_space, path, {"tool_id": tool["id"], "enabled": False},
            admin_token, admin_kp,
        )
    else:
        delete_space_state(unique_space, path, admin_token, admin_kp)
    unique_space._refresh_stream_decisions()

    with pytest.raises(ValueError, match="Not a member"):
        unique_space.get_messages("state", old_token)
    with pytest.raises(ValueError, match="Not a member"):
        unique_space.get_message_by_hash("state", state_head, old_token)
    with pytest.raises(ValueError, match="Not a member"):
        unique_space.get_state(f"auth/tools/{tool['id']}", old_token)
    with pytest.raises(ValueError, match="Not a member"):
        unique_space.refresh_jwt(old_token)
    assert unique_space._stream_allowed(
        tool["id"], "state", int(time.time() * 1000)
    ) is None


def test_active_user_topic_state_and_data_reads_are_unchanged(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {
        "chat": CHAT_READ,
        "data": DATA_READ,
    })
    post_topic_message(unique_space, "chat", "hello", admin_token, admin_kp)
    write_data(unique_space, "notes/a", {"a": 1}, admin_token, admin_kp)
    user_token = authenticate_with_challenge(
        unique_space, user["id"], user["private"]
    )
    chat_head = unique_space.message_store.get_chain_head(
        unique_space.space_id, "chat"
    )["message_hash"]

    assert len(unique_space.get_messages("chat", user_token)) == 1
    assert unique_space.get_message_by_hash("chat", chat_head, user_token)
    assert unique_space.get_data("notes/a", user_token)["path"] == "notes/a"
    # Active users keep their pre-existing whole-state membership read.
    assert unique_space.get_messages("state", user_token)

    with pytest.raises(ValueError, match="permission"):
        unique_space.get_messages("secret", user_token)
    with pytest.raises(ValueError, match="permission"):
        unique_space.get_data("private/b", user_token)


def test_owner_refresh_and_root_state_reads_are_unchanged(unique_space, admin):
    admin_kp, admin_token = admin
    set_space_state(
        unique_space, "profiles/alice", {"name": "alice"},
        admin_token, admin_kp,
    )
    state_head = unique_space.message_store.get_chain_head(
        unique_space.space_id, "state"
    )["message_hash"]

    refreshed = unique_space.refresh_jwt(admin_token)["token"]
    assert unique_space.verify_jwt(refreshed)["id"] == admin_kp["user_id"]
    assert unique_space.get_messages("state", refreshed)
    assert unique_space.get_state("profiles/alice", refreshed)
    assert unique_space.get_message_by_hash("state", state_head, refreshed)


# ============================================================================
# M4c: current tool expiry is separate from membership and write use limits.
# ============================================================================

SAFE_INTEGER_MAX = 9_007_199_254_740_991
NOTES_WRITE = {"op": "write", "path": "state/notes/{...}"}


def set_tool_definition(space, admin_kp, admin_token, tool, **fields):
    set_space_state(
        space, f"auth/tools/{tool['id']}",
        {"enabled": True, "tool_id": tool["id"], **fields},
        admin_token, admin_kp,
    )


def test_m4c_expired_tool_cannot_log_in_refresh_or_read_but_user_can(unique_space, admin):
    admin_kp, admin_token = admin
    tool = make_keypair(tool=True)
    user = make_keypair()
    rights = {"chat": CHAT_READ, "data": DATA_READ}
    add_tool(unique_space, admin_kp, admin_token, tool, rights)
    add_user(unique_space, admin_kp, admin_token, user, rights)
    set_space_state(unique_space, "profiles/alice", {"name": "alice"}, admin_token, admin_kp)
    post_topic_message(unique_space, "chat", "hello", admin_token, admin_kp)
    write_data(unique_space, "notes/a", {"a": 1}, admin_token, admin_kp)
    tool_token = authenticate_with_challenge(unique_space, tool["id"], tool["private"])
    user_token = authenticate_with_challenge(unique_space, user["id"], user["private"])
    state_head = conftest.current_state_head(unique_space.message_store, unique_space.space_id)
    chat_head = unique_space.message_store.get_chain_head(unique_space.space_id, "chat")["message_hash"]

    # Both principals can read before expiry.
    assert unique_space.get_messages("chat", tool_token)
    assert unique_space.get_data("notes/a", tool_token)["path"] == "notes/a"

    set_tool_definition(
        unique_space, admin_kp, admin_token, tool,
        expires_at=int(time.time() * 1000) - 1,
    )

    # M9 membership and stateless JWT verification deliberately still succeed.
    assert unique_space.is_active_member(tool["id"])
    assert unique_space.verify_jwt(tool_token)["id"] == tool["id"]
    with pytest.raises(ValueError, match="expired"):
        authenticate_with_challenge(unique_space, tool["id"], tool["private"])
    with pytest.raises(ValueError, match="expired"):
        unique_space.refresh_jwt(tool_token)

    read_attempts = [
        lambda: unique_space.get_messages("state", tool_token),
        lambda: unique_space.get_messages("chat", tool_token),
        lambda: unique_space.get_message_by_hash("state", state_head, tool_token),
        lambda: unique_space.get_message_by_hash("chat", chat_head, tool_token),
        lambda: unique_space.get_state("profiles/alice", tool_token),
        lambda: unique_space.get_data("notes/a", tool_token),
    ]
    for attempt in read_attempts:
        with pytest.raises(ValueError, match="expired"):
            attempt()

    # Expiry is tool-specific; an active user's existing JWT is unaffected.
    assert unique_space.get_messages("state", user_token)
    assert unique_space.get_messages("chat", user_token)
    assert unique_space.get_message_by_hash("chat", chat_head, user_token)
    assert unique_space.get_state("profiles/alice", user_token)
    assert unique_space.get_data("notes/a", user_token)["path"] == "notes/a"
    assert unique_space.refresh_jwt(user_token)["token"]


def test_m4c_expiry_boundary_is_valid_until_now_is_greater(unique_space, admin):
    admin_kp, admin_token = admin
    tool = make_keypair(tool=True)
    add_tool(unique_space, admin_kp, admin_token, tool)
    tool_token = authenticate_with_challenge(unique_space, tool["id"], tool["private"])
    expires_at = int(time.time() * 1000) + 60_000
    set_tool_definition(unique_space, admin_kp, admin_token, tool, expires_at=expires_at)

    assert unique_space.check_current_access(tool["id"], now=expires_at)["expires_at"] == expires_at
    assert unique_space.verify_jwt(tool_token)["id"] == tool["id"]
    with pytest.raises(ValueError, match="expired"):
        unique_space.check_current_access(tool["id"], now=expires_at + 1)


@pytest.mark.parametrize("expires_at", [
    True,
    "never",
    float("nan"),
    float("inf"),
    float("-inf"),
    SAFE_INTEGER_MAX + 1,
    -SAFE_INTEGER_MAX - 1,
    [],
    {},
], ids=["bool", "string", "nan", "infinity", "negative-infinity", "too-large", "too-small", "list", "object"])
def test_m4c_malformed_expiry_fails_closed_for_login_refresh_and_reads(
    unique_space, admin, expires_at
):
    admin_kp, admin_token = admin
    tool = make_keypair(tool=True)
    add_tool(unique_space, admin_kp, admin_token, tool)
    set_space_state(unique_space, "profiles/alice", {"name": "alice"}, admin_token, admin_kp)
    tool_token = authenticate_with_challenge(unique_space, tool["id"], tool["private"])
    set_tool_definition(unique_space, admin_kp, admin_token, tool, expires_at=expires_at)

    assert unique_space.is_active_member(tool["id"])
    assert unique_space.verify_jwt(tool_token)["id"] == tool["id"]
    attempts = [
        lambda: authenticate_with_challenge(unique_space, tool["id"], tool["private"]),
        lambda: unique_space.refresh_jwt(tool_token),
        lambda: unique_space.get_messages("state", tool_token),
        lambda: unique_space.get_state("profiles/alice", tool_token),
    ]
    for attempt in attempts:
        with pytest.raises(ValueError, match="bad expires_at"):
            attempt()
    assert unique_space._stream_allowed(tool["id"], "state", int(time.time() * 1000)) is None


@pytest.mark.parametrize("bad_limit", [
    -1,
    SAFE_INTEGER_MAX + 1,
    1.0,
    True,
    "1",
    float("nan"),
    float("inf"),
], ids=["negative", "too-large", "float", "bool", "string", "nan", "infinity"])
def test_m4c_malformed_use_limit_is_write_only_not_a_read_or_login_expiry(
    unique_space, admin, bad_limit
):
    """Before M4c, malformed limits failed writes but did not block login/reads."""
    admin_kp, admin_token = admin
    tool = make_keypair(tool=True)
    set_tool_definition(unique_space, admin_kp, admin_token, tool, use_limit=bad_limit)
    for cap_id, cap in {"write": NOTES_WRITE, "chat": CHAT_READ}.items():
        set_space_state(
            unique_space, f"auth/tools/{tool['id']}/rights/{cap_id}", cap,
            admin_token, admin_kp,
        )
    set_space_state(unique_space, "profiles/alice", {"name": "alice"}, admin_token, admin_kp)
    post_topic_message(unique_space, "chat", "hello", admin_token, admin_kp)

    # No expires_at is set: current access retains its prior behavior.
    tool_token = authenticate_with_challenge(unique_space, tool["id"], tool["private"])
    assert unique_space.refresh_jwt(tool_token)["token"]
    assert unique_space.get_messages("state", tool_token)
    assert unique_space.get_messages("chat", tool_token)
    assert unique_space.get_state("profiles/alice", tool_token)
    assert unique_space._stream_allowed(tool["id"], "chat", int(time.time() * 1000)) is True

    with pytest.raises(ValueError, match="bad use_limit"):
        set_space_state(unique_space, "notes/x", {"x": 1}, tool_token, tool)


def test_m4c_valid_exhausted_use_limit_still_allows_login_reads_and_streams(unique_space, admin):
    admin_kp, admin_token = admin
    tool = make_keypair(tool=True)
    set_tool_definition(unique_space, admin_kp, admin_token, tool, use_limit=1)
    for cap_id, cap in {
        "write": NOTES_WRITE,
        "chat": CHAT_READ,
        "data": DATA_READ,
    }.items():
        set_space_state(
            unique_space, f"auth/tools/{tool['id']}/rights/{cap_id}", cap,
            admin_token, admin_kp,
        )
    post_topic_message(unique_space, "chat", "hello", admin_token, admin_kp)
    write_data(unique_space, "notes/a", {"a": 1}, admin_token, admin_kp)
    tool_token = authenticate_with_challenge(unique_space, tool["id"], tool["private"])

    set_space_state(unique_space, "notes/consumed", {"n": 1}, tool_token, tool)
    usage = unique_space.message_store.get_tool_usage(unique_space.space_id, tool["id"])
    assert usage["use_count"] == 1
    with pytest.raises(ValueError, match="exceeded use limit"):
        set_space_state(unique_space, "notes/blocked", {"n": 2}, tool_token, tool)

    # Exhaustion is not expiry and must not contaminate current-access checks.
    assert authenticate_with_challenge(unique_space, tool["id"], tool["private"])
    assert unique_space.refresh_jwt(tool_token)["token"]
    assert unique_space.get_messages("state", tool_token)
    assert unique_space.get_messages("chat", tool_token)
    assert unique_space.get_state("notes/consumed", tool_token)
    assert unique_space.get_data("notes/a", tool_token)["path"] == "notes/a"
    assert unique_space._stream_allowed(tool["id"], "chat", int(time.time() * 1000)) is True
