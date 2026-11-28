"""
Regression tests for the November 2026 security audit (docs-internal/AUDIT_2026_11.md).

Each test asserts the *secure* behaviour and is marked xfail(strict=True)
because the bug is still present. When a fix lands, its test starts passing,
strict xfail turns that into a failure, and the marker should be removed so
the test guards the fix from then on.
"""
import base64
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).parent))

import conftest
from crypto import CryptoUtils
from identifiers import encode_tool_id, encode_user_id

set_space_state = conftest.set_space_state
delete_space_state = conftest.delete_space_state
authenticate_with_challenge = conftest.authenticate_with_challenge


def make_keypair(tool: bool = False):
    private = ed25519.Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes_raw()
    member_id = encode_tool_id(public) if tool else encode_user_id(public)
    return {"private": private, "id": member_id, "user_id": member_id}


@pytest.fixture
def admin(unique_space, unique_admin_keypair):
    token = authenticate_with_challenge(
        unique_space, unique_admin_keypair["user_id"], unique_admin_keypair["private"]
    )
    return unique_admin_keypair, token


def add_user(space, admin_kp, admin_token, user, rights):
    set_space_state(space, f"auth/users/{user['id']}", {"user_id": user["id"]}, admin_token, admin_kp)
    for cap_id, cap in rights.items():
        set_space_state(space, f"auth/users/{user['id']}/rights/{cap_id}", cap, admin_token, admin_kp)


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 H1: rights prefix has no trailing slash")
def test_rights_prefix_cannot_be_used_to_self_escalate(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user,
             {"own": {"op": "write", "path": "state/auth/users/{self}/{...}"}})
    token = authenticate_with_challenge(unique_space, user["id"], user["private"])

    # The real capability path is guarded by the superset check...
    with pytest.raises(ValueError):
        set_space_state(unique_space, f"auth/users/{user['id']}/rights/god",
                        {"op": "write", "path": "{...}"}, token, user)

    # ...and paths that merely start with "rights" must not grant anything either.
    for path in (f"auth/users/{user['id']}/rightsX", f"auth/users/{user['id']}/rights"):
        try:
            set_space_state(unique_space, path, {"op": "write", "path": "{...}"}, token, user)
        except ValueError:
            pass

    assert not unique_space.check_permission(user["id"], "write", "state/auth/roles/admin")
    assert not unique_space.check_permission(user["id"], "read", "topics/secret/messages/")


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 H6: tool grants skip the superset check")
def test_tool_cannot_launder_rights_its_creator_lacks(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    tool = make_keypair(tool=True)
    add_user(unique_space, admin_kp, admin_token, user, {
        "tools": {"op": "create", "path": "state/auth/tools/{...}"},
        "grant": {"op": "create", "path": "state/auth/users/{any}/rights/{...}"},
    })
    token = authenticate_with_challenge(unique_space, user["id"], user["private"])

    with pytest.raises(ValueError):
        set_space_state(unique_space, f"auth/users/{user['id']}/rights/god",
                        {"op": "write", "path": "{...}"}, token, user)

    try:
        set_space_state(unique_space, f"auth/tools/{tool['id']}", {"tool_id": tool["id"]}, token, user)
        set_space_state(unique_space, f"auth/tools/{tool['id']}/rights/g",
                        {"op": "create", "path": "state/auth/users/{any}/rights/{...}"}, token, user)
        tool_token = authenticate_with_challenge(unique_space, tool["id"], tool["private"])
        set_space_state(unique_space, f"auth/users/{user['id']}/rights/god",
                        {"op": "write", "path": "{...}"}, tool_token, tool)
    except ValueError:
        pass

    assert not unique_space.check_permission(user["id"], "write", "state/auth/roles/admin")


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 H5: list_state only reads the oldest 10,000 messages")
def test_revocation_works_after_10000_state_messages(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user,
             {"chat": {"op": "write", "path": "topics/chat/{...}"}})
    store = unique_space.message_store
    space_id = unique_space.space_id
    crypto = CryptoUtils()

    # Filler state messages, standing in for a member rewriting their own profile.
    head = store.get_chain_head(space_id, "state")["message_hash"]
    last_ts = store.get_most_recent_message(
        space_id, "state", f"auth/users/{user['id']}/rights/chat")["server_timestamp"]
    for i in range(10000):
        data = base64.b64encode(b"x%d" % i).decode()
        msg_hash = crypto.compute_message_hash(space_id, "state", f"profiles/{user['id']}", head, data, user["id"])
        store.add_message(space_id, "state", msg_hash, f"profiles/{user['id']}", head, data,
                          user["id"], "sig", last_ts + 1 + i)
        head = msg_hash

    assert unique_space.check_permission(user["id"], "create", "topics/chat/messages/")
    delete_space_state(unique_space, f"auth/users/{user['id']}/rights/chat", admin_token, admin_kp)
    assert unique_space.state_store.get_state(space_id, f"auth/users/{user['id']}/rights/chat") is None
    assert not unique_space.check_permission(user["id"], "create", "topics/chat/messages/")


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 H9: tool usage initialized before the permission check")
def test_unauthorized_tool_write_does_not_touch_usage_counter(unique_space, admin, monkeypatch):
    admin_kp, admin_token = admin
    user = make_keypair()
    victim_tool = make_keypair(tool=True)
    add_user(unique_space, admin_kp, admin_token, user, {})
    token = authenticate_with_challenge(unique_space, user["id"], user["private"])

    calls = []
    monkeypatch.setattr(unique_space.message_store, "initialize_tool_usage",
                        lambda space_id, tool_id: calls.append(tool_id))
    with pytest.raises(ValueError, match="permission"):
        set_space_state(unique_space, f"auth/tools/{victim_tool['id']}",
                        {"tool_id": victim_tool["id"], "use_limit": 1}, token, user)
    assert calls == []
