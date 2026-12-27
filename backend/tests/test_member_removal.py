"""
Tests for removing members.

A state message with empty data deletes the value at its path, effective from
that message on. Deleting auth/users/{id} or auth/tools/{id} removes the
member. Incoming writes are checked against current state. As a guard against
database tampering, a registration's signer must also have been trusted when it
was written. Removal doesn't cascade: the members a removed member added stay
trusted.
"""
import asyncio
import base64
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).parent))

import conftest
import signatures
from crypto import CryptoUtils
from identifiers import decode_identifier, encode_tool_id, encode_user_id

set_space_state = conftest.set_space_state
delete_space_state = conftest.delete_space_state
authenticate_with_challenge = conftest.authenticate_with_challenge


def make_keypair(tool: bool = False):
    private = ed25519.Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes_raw()
    member_id = encode_tool_id(public_bytes) if tool else encode_user_id(public_bytes)
    return {"private": private, "id": member_id, "user_id": member_id}


def post_topic_message(space, topic_id, text, token, keypair):
    crypto = CryptoUtils()
    head = space.message_store.get_chain_head(space.space_id, topic_id)
    prev_hash = head["message_hash"] if head else None
    state_head = conftest.current_state_head(space.message_store, space.space_id)
    data = base64.b64encode(text.encode()).decode()
    message_hash = crypto.compute_message_hash(space.space_id, topic_id, "chat.text", prev_hash, data, keypair["id"], state_head=state_head)
    signature = crypto.base64_encode(keypair["private"].sign(signatures.message_signing_input(message_hash)))
    return asyncio.run(space.post_message(topic_id, message_hash, "chat.text", prev_hash, data, signature, token, state_head=state_head))


@pytest.fixture
def admin(unique_space, unique_admin_keypair):
    token = authenticate_with_challenge(unique_space, unique_admin_keypair["user_id"], unique_admin_keypair["private"])
    return unique_admin_keypair, token


def add_user(space, admin_kp, admin_token, user_kp, rights=None):
    uid = user_kp["id"]
    set_space_state(space, f"auth/users/{uid}", {"enabled": True, "user_id": uid}, admin_token, admin_kp)
    for cap_id, cap in (rights or {}).items():
        set_space_state(space, f"auth/users/{uid}/rights/{cap_id}", cap, admin_token, admin_kp)


CHAT_WRITE = {"op": "write", "path": "topics/chat/{...}"}


def test_removed_user_loses_trust_and_rights(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {"chat": CHAT_WRITE})
    sid = unique_space.space_id

    assert unique_space.authz.is_active_member(sid, user["id"])
    assert unique_space.is_active_member(user["id"])
    user_token = authenticate_with_challenge(unique_space, user["id"], user["private"])
    post_topic_message(unique_space, "chat", "before removal", user_token, user)

    delete_space_state(unique_space, f"auth/users/{user['id']}", admin_token, admin_kp)

    assert not unique_space.authz.is_active_member(sid, user["id"])
    assert not unique_space.is_active_member(user["id"])
    assert not unique_space.check_permission(user["id"], "create", "topics/chat/messages/")
    # Existing token can't post any more
    with pytest.raises(ValueError):
        post_topic_message(unique_space, "chat", "after removal", user_token, user)


def test_removed_user_cannot_log_in(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user)
    delete_space_state(unique_space, f"auth/users/{user['id']}", admin_token, admin_kp)

    with pytest.raises(ValueError):
        authenticate_with_challenge(unique_space, user["id"], user["private"])


def test_deleted_path_reads_as_absent(unique_space, admin):
    admin_kp, admin_token = admin
    sid = unique_space.space_id
    set_space_state(unique_space, "profiles/alice", {"name": "alice"}, admin_token, admin_kp)
    delete_space_state(unique_space, "profiles/alice", admin_token, admin_kp)

    assert unique_space.state_store.get_state(sid, "profiles/alice") is None
    assert unique_space.state_store.list_state(sid, "profiles/") == []


def test_user_can_be_re_added_after_removal(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user)
    delete_space_state(unique_space, f"auth/users/{user['id']}", admin_token, admin_kp)
    add_user(unique_space, admin_kp, admin_token, user)

    assert unique_space.authz.is_active_member(unique_space.space_id, user["id"])


def test_removal_does_not_cascade(unique_space, admin):
    """Deleting a used invitation tool doesn't lock out the users who joined with it"""
    admin_kp, admin_token = admin
    sid = unique_space.space_id
    tool = make_keypair(tool=True)
    tid = tool["id"]
    set_space_state(unique_space, f"auth/tools/{tid}", {"enabled": True, "tool_id": tid}, admin_token, admin_kp)
    set_space_state(
        unique_space, f"auth/tools/{tid}/rights/add_users",
        {"op": "create", "path": "state/auth/users/{any}"}, admin_token, admin_kp,
    )

    user = make_keypair()
    tool_token = authenticate_with_challenge(unique_space, tid, tool["private"])
    set_space_state(unique_space, f"auth/users/{user['id']}", {"enabled": True, "user_id": user["id"]}, tool_token, tool)
    assert unique_space.authz.is_active_member(sid, user["id"])

    delete_space_state(unique_space, f"auth/tools/{tid}", admin_token, admin_kp)

    assert not unique_space.authz.is_active_member(sid, tid)
    assert unique_space.authz.is_active_member(sid, user["id"])
    # The removed tool can't add anyone else
    other = make_keypair()
    with pytest.raises(ValueError):
        set_space_state(unique_space, f"auth/users/{other['id']}", {"enabled": True, "user_id": other["id"]}, tool_token, tool)


def test_trust_as_of_a_time(unique_space, admin):
    admin_kp, admin_token = admin
    sid = unique_space.space_id
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user)
    added_at = unique_space.state_store.get_state(sid, f"auth/users/{user['id']}")["server_timestamp"]
    removed_at = delete_space_state(unique_space, f"auth/users/{user['id']}", admin_token, admin_kp)

    assert not unique_space.authz.is_active_member(sid, user["id"], at_time=added_at - 1)
    assert unique_space.authz.is_active_member(sid, user["id"], at_time=added_at)
    assert unique_space.authz.is_active_member(sid, user["id"], at_time=removed_at - 1)
    assert not unique_space.authz.is_active_member(sid, user["id"], at_time=removed_at)


def test_member_rewriting_own_registration_stays_trusted(unique_space, admin):
    admin_kp, admin_token = admin
    sid = unique_space.space_id
    user = make_keypair()
    uid = user["id"]
    add_user(unique_space, admin_kp, admin_token, user,
             {"self": {"op": "modify", "path": f"state/auth/users/{uid}"}})
    user_token = authenticate_with_challenge(unique_space, uid, user["private"])
    set_space_state(unique_space, f"auth/users/{uid}", {"enabled": True, "user_id": uid, "description": "me"}, user_token, user)

    assert unique_space.state_store.get_state(sid, f"auth/users/{uid}")["sender"] == uid
    assert unique_space.authz.is_active_member(sid, uid)


def test_timestamps_strictly_increase_along_a_chain(unique_space, admin):
    admin_kp, admin_token = admin
    stamps = [
        set_space_state(unique_space, f"profiles/p{i}", {"i": i}, admin_token, admin_kp)
        for i in range(20)
    ]
    assert all(b > a for a, b in zip(stamps, stamps[1:]))


def test_capability_can_be_revoked_by_deleting_it(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {"chat": CHAT_WRITE})
    assert unique_space.check_permission(user["id"], "create", "topics/chat/messages/")

    delete_space_state(unique_space, f"auth/users/{user['id']}/rights/chat", admin_token, admin_kp)

    assert unique_space.authz.is_active_member(unique_space.space_id, user["id"])
    assert not unique_space.check_permission(user["id"], "create", "topics/chat/messages/")


def test_role_can_be_revoked_by_deleting_the_grant(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    uid = user["id"]
    add_user(unique_space, admin_kp, admin_token, user)
    set_space_state(unique_space, "auth/roles/chatter/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/users/{uid}/roles/chatter", {"user_id": uid, "role_id": "chatter"},
                    admin_token, admin_kp)
    assert unique_space.check_permission(uid, "create", "topics/chat/messages/")

    delete_space_state(unique_space, f"auth/users/{uid}/roles/chatter", admin_token, admin_kp)

    assert not unique_space.check_permission(uid, "create", "topics/chat/messages/")


def test_invitation_tool_can_grant_a_role_with_rights(unique_space, admin):
    """A tool with create on .../roles/user can grant that role, whatever rights it carries"""
    admin_kp, admin_token = admin
    tool = make_keypair(tool=True)
    tid = tool["id"]
    set_space_state(unique_space, "auth/roles/user/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/tools/{tid}", {"enabled": True, "tool_id": tid}, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/tools/{tid}/rights/add_users",
                    {"op": "create", "path": "state/auth/users/{any}"}, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/tools/{tid}/rights/grant_user",
                    {"op": "create", "path": "state/auth/users/{any}/roles/user"}, admin_token, admin_kp)

    user = make_keypair()
    uid = user["id"]
    tool_token = authenticate_with_challenge(unique_space, tid, tool["private"])
    set_space_state(unique_space, f"auth/users/{uid}", {"enabled": True, "user_id": uid}, tool_token, tool)
    set_space_state(unique_space, f"auth/users/{uid}/roles/user", {"user_id": uid, "role_id": "user"},
                    tool_token, tool)
    assert unique_space.check_permission(uid, "create", "topics/chat/messages/")

    # ...but no other role
    set_space_state(unique_space, "auth/roles/mod/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    with pytest.raises(ValueError):
        set_space_state(unique_space, f"auth/users/{uid}/roles/mod", {"user_id": uid, "role_id": "mod"},
                        tool_token, tool)
