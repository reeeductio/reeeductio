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


GOD = {"op": "write", "path": "{...}"}


def lookalike_paths(base):
    """Paths near {base}/rights/{cap} that must never be read as grants."""
    return [f"{base}/rights", f"{base}/rightsX", f"{base}/rights/a/b", f"{base}/rights/a/b/c"]


def test_h1_user_rights_only_loaded_one_segment_below_rights(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {})
    for path in lookalike_paths(f"auth/users/{user['id']}"):
        set_space_state(unique_space, path, GOD, admin_token, admin_kp)

    assert unique_space.authz._load_user_capabilities(unique_space.space_id, user["id"]) == []
    assert not unique_space.check_permission(user["id"], "write", "state/auth/roles/admin")

    # The real path still works
    set_space_state(unique_space, f"auth/users/{user['id']}/rights/god", GOD, admin_token, admin_kp)
    assert unique_space.check_permission(user["id"], "write", "state/auth/roles/admin")


def test_h1_role_rights_and_grants_only_loaded_one_segment_deep(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {})
    for path in lookalike_paths("auth/roles/r"):
        set_space_state(unique_space, path, GOD, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/users/{user['id']}/roles/r",
                    {"user_id": user["id"], "role_id": "r"}, admin_token, admin_kp)
    assert not unique_space.check_permission(user["id"], "write", "state/auth/roles/admin")

    # A role grant below the real path, or next to it, doesn't count either
    set_space_state(unique_space, "auth/roles/s/rights/god", GOD, admin_token, admin_kp)
    for path in (f"auth/users/{user['id']}/roles/s/x", f"auth/users/{user['id']}/rolesX"):
        set_space_state(unique_space, path, {"user_id": user["id"], "role_id": "s"}, admin_token, admin_kp)
    assert not unique_space.check_permission(user["id"], "write", "state/auth/roles/admin")

    set_space_state(unique_space, f"auth/users/{user['id']}/roles/s",
                    {"user_id": user["id"], "role_id": "s"}, admin_token, admin_kp)
    assert unique_space.check_permission(user["id"], "write", "state/auth/roles/admin")


def test_h1_tool_rights_only_loaded_one_segment_below_rights(unique_space, admin):
    admin_kp, admin_token = admin
    tool = make_keypair(tool=True)
    set_space_state(unique_space, f"auth/tools/{tool['id']}", {"tool_id": tool["id"]}, admin_token, admin_kp)
    for path in lookalike_paths(f"auth/tools/{tool['id']}"):
        set_space_state(unique_space, path, GOD, admin_token, admin_kp)
    assert unique_space.authz._load_tool_capabilities(unique_space.space_id, tool["id"]) == []
    assert not unique_space.check_permission(tool["id"], "write", "state/auth/roles/admin")

    set_space_state(unique_space, f"auth/tools/{tool['id']}/rights/god", GOD, admin_token, admin_kp)
    assert unique_space.check_permission(tool["id"], "write", "state/auth/roles/admin")


@pytest.mark.parametrize("cap", [
    ["write", "{...}"],
    {"op": "admin", "path": "{...}"},
    {"op": "write"},
    {"op": "write", "path": 5},
    {"op": "write", "path": "nowhere/{...}"},
    {"op": "write", "path": "{...}", "must_be_owner": "no"},
])
def test_h1_malformed_capabilities_rejected_on_write(unique_space, admin, cap):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {})
    with pytest.raises(ValueError):
        set_space_state(unique_space, f"auth/users/{user['id']}/rights/bad", cap, admin_token, admin_kp)


def test_h1_malformed_entries_skipped_on_load(unique_space, admin, monkeypatch):
    """Entries that got past the write checks (e.g. inserted into the database) are skipped."""
    import authorization
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {})
    monkeypatch.setattr(authorization, "is_valid_capability", lambda cap: True)
    set_space_state(unique_space, f"auth/users/{user['id']}/rights/bad",
                    {"op": "write", "path": "{...}", "must_be_owner": "no"}, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/users/{user['id']}/rights/bad2", ["write", "{...}"], admin_token, admin_kp)
    monkeypatch.undo()
    assert unique_space.authz._load_user_capabilities(unique_space.space_id, user["id"]) == []

    # Role grants whose expiry isn't a finite number are skipped too
    set_space_state(unique_space, "auth/roles/r/rights/god", GOD, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/users/{user['id']}/roles/r",
                    {"user_id": user["id"], "role_id": "r", "expires_at": "never"}, admin_token, admin_kp)
    assert not unique_space.check_permission(user["id"], "write", "state/auth/roles/admin")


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


# ============================================================================
# Shared helpers for the H5-H9 tests
# ============================================================================

import asyncio
import json
import random
import threading
import time

import signatures
from sqlite_data_store import SqliteDataStore
from sqlite_message_store import SqliteMessageStore
from space import Space

CHAT_WRITE = {"op": "write", "path": "topics/chat/{...}"}


def post_topic_message(space, topic_id, text, token, keypair):
    crypto = CryptoUtils()
    head = space.message_store.get_chain_head(space.space_id, topic_id)
    prev_hash = head["message_hash"] if head else None
    data = base64.b64encode(text.encode()).decode()
    message_hash = crypto.compute_message_hash(space.space_id, topic_id, "chat.text", prev_hash, data, keypair["id"])
    signature = crypto.base64_encode(keypair["private"].sign(signatures.message_signing_input(message_hash)))
    return asyncio.run(space.post_message(topic_id, message_hash, "chat.text", prev_hash, data, signature, token))


def write_data(space, path, contents, token, keypair):
    """Sign a data entry anchored to the current state head and write it."""
    data_b64 = base64.b64encode(json.dumps(contents).encode()).decode()
    head = space.message_store.get_chain_head(space.space_id, "state")
    state_head = head["message_hash"] if head else None
    signed_at = int(time.time() * 1000)
    signature = conftest.sign_data_entry(
        space.space_id, path, data_b64, keypair["private"], keypair["id"], signed_at, state_head)
    return space.set_data(path, data_b64, signature, keypair["id"], signed_at, state_head, token)


def fill_state(space, user, count):
    """Append filler state messages straight to the store (as a member rewriting their profile)."""
    store = space.message_store
    space_id = space.space_id
    crypto = CryptoUtils()
    head = store.get_chain_head(space_id, "state")["message_hash"]
    last_ts = store.get_message_by_hash(space_id, "state", head)["server_timestamp"]
    for i in range(count):
        data = base64.b64encode(b"x%d" % i).decode()
        msg_hash = crypto.compute_message_hash(space_id, "state", f"profiles/{user['id']}", head, data, user["id"])
        store.add_message(space_id, "state", msg_hash, f"profiles/{user['id']}", head, data,
                          user["id"], "sig", last_ts + 1 + i)
        head = msg_hash


# ============================================================================
# H5: current state is read from an index, with no limit
# ============================================================================

def test_h5_grants_and_revokes_after_10000_state_messages(unique_space, admin):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {})
    set_space_state(unique_space, "auth/roles/chatter/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    fill_state(unique_space, user, 10000)

    # A grant after the filler is seen...
    set_space_state(unique_space, f"auth/users/{user['id']}/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    assert unique_space.check_permission(user["id"], "create", "topics/chat/messages/")
    # ...and so is its revocation
    delete_space_state(unique_space, f"auth/users/{user['id']}/rights/chat", admin_token, admin_kp)
    assert not unique_space.check_permission(user["id"], "create", "topics/chat/messages/")

    # Same for a role grant and its revocation
    set_space_state(unique_space, f"auth/users/{user['id']}/roles/chatter",
                    {"user_id": user["id"], "role_id": "chatter"}, admin_token, admin_kp)
    assert unique_space.check_permission(user["id"], "create", "topics/chat/messages/")
    delete_space_state(unique_space, f"auth/users/{user['id']}/roles/chatter", admin_token, admin_kp)
    assert not unique_space.check_permission(user["id"], "create", "topics/chat/messages/")

    # And for a right removed from the role itself
    set_space_state(unique_space, f"auth/users/{user['id']}/roles/chatter",
                    {"user_id": user["id"], "role_id": "chatter"}, admin_token, admin_kp)
    delete_space_state(unique_space, "auth/roles/chatter/rights/chat", admin_token, admin_kp)
    assert not unique_space.check_permission(user["id"], "create", "topics/chat/messages/")


def test_h5_latest_per_path_after_delete(unique_space, admin):
    admin_kp, admin_token = admin
    store = unique_space.state_store
    sid = unique_space.space_id
    set_space_state(unique_space, "things/a", {"v": 1}, admin_token, admin_kp)
    set_space_state(unique_space, "things/a/child", {"v": 2}, admin_token, admin_kp)
    set_space_state(unique_space, "things/b", {"v": 3}, admin_token, admin_kp)
    delete_space_state(unique_space, "things/a", admin_token, admin_kp)

    # Deletes mean gone, and don't cascade to paths below
    assert store.get_state(sid, "things/a") is None
    assert store.get_state(sid, "things/a/child") is not None
    assert [m["type"] for m in store.list_state(sid, "things/")] == ["things/a/child", "things/b"]

    # Setting it again brings back the new value, not the old one
    set_space_state(unique_space, "things/a", {"v": 4}, admin_token, admin_kp)
    assert json.loads(base64.b64decode(store.get_state(sid, "things/a")["data"])) == {"v": 4}
    assert [m["type"] for m in store.list_state(sid, "things/")] == ["things/a", "things/a/child", "things/b"]


def replay_state(message_store, space_id):
    """Current state by replaying the whole state topic: path -> latest message (deletes dropped)."""
    latest = {}
    messages = message_store.get_messages(space_id, "state", limit=1_000_000)
    for msg in messages:
        latest[msg["type"]] = msg
    return {path: msg for path, msg in latest.items() if msg["data"]}


def generic_state_index_matches_replay(message_store, space_id, steps=300, seed=1234):
    """
    The current-state index gives exactly what a full replay gives, after a
    random sequence of writes and deletes (including deletes of paths with
    children, and of paths never written).
    """
    rng = random.Random(seed)
    paths = ["a", "a/x", "a/x/y", "a/z", "ab", "b", "b/x", "auth/users/U1", "auth/users/U1/rights/c1"]
    prefixes = ["", "a", "a/", "a/x", "ab", "b/", "auth/", "auth/users/U1/rights/", "zzz"]
    head = None
    for i in range(steps):
        path = rng.choice(paths)
        data = "" if rng.random() < 0.35 else base64.b64encode(b"v%d" % i).decode()
        msg_hash = f"M{seed}_{i}"
        message_store.add_message(space_id, "state", msg_hash, path, head, data, "U_writer", "sig", 1000 + i)
        head = msg_hash

        if i % 25 == 0 or i == steps - 1:
            expected = replay_state(message_store, space_id)
            for prefix in prefixes:
                got = message_store.list_current_state(space_id, prefix)
                want = [expected[p] for p in sorted(expected) if p.startswith(prefix)]
                assert [m["message_hash"] for m in got] == [m["message_hash"] for m in want], prefix
                assert got == want
            for p in paths:
                assert message_store.get_current_state(space_id, p) == expected.get(p), p


def test_h5_state_index_matches_full_replay_randomized(message_store, unique_space_id):
    generic_state_index_matches_replay(message_store, unique_space_id)


def test_h5_existing_sqlite_database_is_backfilled(temp_db_path, unique_space_id):
    """A database written before the index existed gets it built when opened."""
    import sqlite3
    store = SqliteMessageStore(temp_db_path)
    generic_state_index_matches_replay(store, unique_space_id, steps=60, seed=7)
    expected = replay_state(store, unique_space_id)

    # Make it look like a pre-index database
    conn = sqlite3.connect(temp_db_path)
    conn.execute("DROP TABLE state_current")
    conn.execute("DROP TABLE store_meta")
    conn.commit()
    conn.close()

    reopened = SqliteMessageStore(temp_db_path)
    got = reopened.list_current_state(unique_space_id, "")
    assert got == [expected[p] for p in sorted(expected)]


def test_h5_signatures_verified_once(unique_space, admin, monkeypatch):
    admin_kp, admin_token = admin
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {"chat": CHAT_WRITE})
    set_space_state(unique_space, "auth/roles/r/rights/x", {"op": "read", "path": "topics/x/{...}"}, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/users/{user['id']}/roles/r",
                    {"user_id": user["id"], "role_id": "r"}, admin_token, admin_kp)
    assert unique_space.check_permission(user["id"], "create", "topics/chat/messages/")

    calls = []
    real = unique_space.authz.crypto.verify_message_signature
    monkeypatch.setattr(unique_space.authz.crypto, "verify_message_signature",
                        lambda **kw: calls.append(kw) or real(**kw))
    for _ in range(5):
        assert unique_space.check_permission(user["id"], "create", "topics/chat/messages/")
        assert unique_space.check_permission(user["id"], "read", "topics/x/messages/")
    assert calls == []

    # A tampered entry (same hash, other contents) is still rejected: the hash
    # is recomputed on every use, so the cache can't vouch for it
    entry = dict(unique_space.state_store.get_state(unique_space.space_id, f"auth/users/{user['id']}/rights/chat"))
    entry["data"] = base64.b64encode(json.dumps({"op": "write", "path": "{...}"}).encode()).decode()
    assert not unique_space.authz._verify_state_entry_signature(unique_space.space_id, entry)


# ============================================================================
# H6: tools borrow their creator's capabilities, E(T) = R(T) ∩ R(creator(T)),
# and only users register tools. The cross-implementation cases are in
# shared-test-fixtures/h6_tool_scenarios.json (test_h6_shared_scenarios.py);
# these cover what only the backend can do.
# ============================================================================

GRANT_RIGHTS = {"op": "create", "path": "state/auth/users/{any}/rights/{...}"}
GRANT_ROLES = {"op": "create", "path": "state/auth/users/{any}/roles/{...}"}
MAKE_TOOLS = {"op": "create", "path": "state/auth/tools/{...}"}
GRANT_TOOL_RIGHTS = {"op": "create", "path": "state/auth/tools/{any}/rights/{...}"}
BLOBS_ALL = {"op": "write", "path": "blobs/{...}"}


def user_made_tool(space, admin_kp, admin_token, tool_rights, user_rights=None):
    """A user with tool-making and grant rights creates a tool and gives it rights they hold."""
    user = make_keypair()
    tool = make_keypair(tool=True)
    add_user(space, admin_kp, admin_token, user, user_rights if user_rights is not None else
             {"tools": MAKE_TOOLS, "grant": GRANT_RIGHTS, "roles": GRANT_ROLES, "chat": CHAT_WRITE})
    token = authenticate_with_challenge(space, user["id"], user["private"])
    set_space_state(space, f"auth/tools/{tool['id']}", {"tool_id": tool["id"]}, token, user)
    for cap_id, cap in tool_rights.items():
        set_space_state(space, f"auth/tools/{tool['id']}/rights/{cap_id}", cap, token, user)
    tool_token = authenticate_with_challenge(space, tool["id"], tool["private"])
    return user, tool, tool_token


def insert_signed_state(space, path, value, keypair):
    """A correctly signed state message appended straight to the store, skipping every check."""
    store, space_id = space.message_store, space.space_id
    crypto = CryptoUtils()
    data = CryptoUtils.base64_encode_object(value)
    head = store.get_chain_head(space_id, "state")
    prev_hash = head["message_hash"]
    last_ts = store.get_message_by_hash(space_id, "state", prev_hash)["server_timestamp"]
    message_hash = crypto.compute_message_hash(space_id, "state", path, prev_hash, data, keypair["id"])
    signature = crypto.base64_encode(keypair["private"].sign(signatures.message_signing_input(message_hash)))
    store.add_message(space_id, "state", message_hash, path, prev_hash, data, keypair["id"], signature,
                      max(int(time.time() * 1000), last_ts + 1))


def test_h6_tool_registrations_need_a_user_sender(unique_space, admin):
    """A tool can't register or re-register a tool; its other auth/tools/ writes are ordinary, within E(T)."""
    admin_kp, admin_token = admin
    user, maker, maker_token = user_made_tool(
        unique_space, admin_kp, admin_token,
        {"mk": {"op": "write", "path": "state/auth/tools/{...}"}, "g": GRANT_TOOL_RIGHTS, "c": CHAT_WRITE},
        {"tools": {"op": "write", "path": "state/auth/tools/{...}"}, "grant": GRANT_RIGHTS, "chat": CHAT_WRITE})
    inner = make_keypair(tool=True)
    with pytest.raises(ValueError, match="sent by a user"):
        set_space_state(unique_space, f"auth/tools/{inner['id']}", {"tool_id": inner["id"]}, maker_token, maker)
    assert not unique_space.is_member(inner["id"])

    # Re-registering a user-made tool (a modify) is rejected too, even with the rights for it
    other = make_keypair(tool=True)
    user_token = authenticate_with_challenge(unique_space, user["id"], user["private"])
    set_space_state(unique_space, f"auth/tools/{other['id']}", {"tool_id": other["id"]}, user_token, user)
    with pytest.raises(ValueError, match="sent by a user"):
        set_space_state(unique_space, f"auth/tools/{other['id']}", {"tool_id": other["id"]}, maker_token, maker)
    with pytest.raises(ValueError, match="sent by a user"):
        set_space_state(unique_space, f"auth/tools/{maker['id']}", {"tool_id": maker["id"]}, maker_token, maker)

    # Rights for a user-made tool are ordinary grants: allowed within the creator's rights
    set_space_state(unique_space, f"auth/tools/{other['id']}/rights/chat", CHAT_WRITE, maker_token, maker)
    with pytest.raises(ValueError, match="capability grant"):
        set_space_state(unique_space, f"auth/tools/{other['id']}/rights/god", GOD, maker_token, maker)
    other_token = authenticate_with_challenge(unique_space, other["id"], other["private"])
    post_topic_message(unique_space, "chat", "alive", other_token, other)


def test_h6_tool_registered_by_a_tool_has_no_rights(unique_space, admin):
    """A tool-made registration inserted straight into the database gives nothing either."""
    admin_kp, admin_token = admin
    user, maker, maker_token = user_made_tool(
        unique_space, admin_kp, admin_token, {"mk": MAKE_TOOLS},
        {"tools": MAKE_TOOLS, "grant": GRANT_RIGHTS, "tg": GRANT_TOOL_RIGHTS, "chat": CHAT_WRITE})
    inner = make_keypair(tool=True)
    insert_signed_state(unique_space, f"auth/tools/{inner['id']}", {"tool_id": inner["id"]}, maker)
    user_token = authenticate_with_challenge(unique_space, user["id"], user["private"])
    set_space_state(unique_space, f"auth/tools/{inner['id']}/rights/chat", CHAT_WRITE, user_token, user)
    assert unique_space.authz.verify_chain_of_trust(unique_space.space_id, inner["id"])
    assert unique_space.authz.tool_creator(unique_space.space_id, inner["id"]) is None
    assert not unique_space.check_permission(inner["id"], "create", "topics/chat/messages/")
    inner_token = authenticate_with_challenge(unique_space, inner["id"], inner["private"])
    with pytest.raises(ValueError, match="permission"):
        post_topic_message(unique_space, "chat", "hi", inner_token, inner)


def test_h6_tool_actions_are_bounded_by_the_creator(unique_space, admin, temp_blob_dir):
    """Topic, data and blob writes need the right in both the tool's and the creator's rights."""
    from filesystem_blob_store import FilesystemBlobStore
    unique_space.blob_store = unique_space.authz.blob_store = FilesystemBlobStore(temp_blob_dir)
    admin_kp, admin_token = admin
    user, tool, tool_token = user_made_tool(unique_space, admin_kp, admin_token, {},
                                            {"tools": MAKE_TOOLS})
    for cap_id, cap in (("c", CHAT_WRITE), ("d", DATA_NOTES_WRITE), ("b", BLOBS_ALL)):
        set_space_state(unique_space, f"auth/tools/{tool['id']}/rights/{cap_id}", cap, admin_token, admin_kp)
    blob = b"camera frame"
    blob_id = CryptoUtils.compute_blob_id(blob)

    with pytest.raises(ValueError, match="permission"):
        post_topic_message(unique_space, "chat", "hi", tool_token, tool)
    with pytest.raises(ValueError, match="permission"):
        write_data(unique_space, "notes/a", {"a": 1}, tool_token, tool)
    with pytest.raises(ValueError, match="permission"):
        unique_space.upload_blob(tool["id"], tool_token, blob_id, blob)
    with pytest.raises(ValueError, match="permission"):
        unique_space.get_messages("chat", tool_token)

    # Once the creator holds them, the tool may use them
    for cap_id, cap in (("c", CHAT_WRITE), ("d", DATA_NOTES_WRITE), ("b", BLOBS_ALL)):
        set_space_state(unique_space, f"auth/users/{user['id']}/rights/{cap_id}", cap, admin_token, admin_kp)
    post_topic_message(unique_space, "chat", "hi", tool_token, tool)
    write_data(unique_space, "notes/a", {"a": 1}, tool_token, tool)
    unique_space.upload_blob(tool["id"], tool_token, blob_id, blob)
    assert unique_space.download_blob(tool["id"], tool_token, blob_id) == blob
    assert len(unique_space.get_messages("chat", tool_token)) == 1
    assert unique_space.get_data("notes/a", tool_token)

    # And the reverse: a right the creator has but the tool doesn't
    set_space_state(unique_space, f"auth/users/{user['id']}/rights/other",
                    {"op": "write", "path": "topics/other/{...}"}, admin_token, admin_kp)
    with pytest.raises(ValueError, match="permission"):
        post_topic_message(unique_space, "other", "hi", tool_token, tool)

    # A tool with no blob capability can't touch blobs, though any user member can
    bare = make_keypair(tool=True)
    set_space_state(unique_space, f"auth/tools/{bare['id']}", {"tool_id": bare["id"]}, admin_token, admin_kp)
    bare_token = authenticate_with_challenge(unique_space, bare["id"], bare["private"])
    with pytest.raises(ValueError, match="permission"):
        unique_space.download_blob(bare["id"], bare_token, blob_id)
    with pytest.raises(ValueError, match="permission"):
        unique_space.upload_blob(bare["id"], bare_token, blob_id, blob)

    # Cascade: the creator loses blob rights, so the tool can't delete its blob
    delete_space_state(unique_space, f"auth/users/{user['id']}/rights/b", admin_token, admin_kp)
    with pytest.raises(ValueError, match="permission"):
        unique_space.delete_blob(tool["id"], tool_token, blob_id)


def test_h6_tool_grants_within_creator_rights(unique_space, admin):
    admin_kp, admin_token = admin
    set_space_state(unique_space, "auth/roles/chatter/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    set_space_state(unique_space, "auth/roles/boss/rights/all", GOD, admin_token, admin_kp)
    user, tool, tool_token = user_made_tool(unique_space, admin_kp, admin_token,
                                            {"g": GRANT_RIGHTS, "r": GRANT_ROLES})
    bob = make_keypair()
    add_user(unique_space, admin_kp, admin_token, bob, {})
    set_space_state(unique_space, f"auth/users/{bob['id']}/rights/chat", CHAT_WRITE, tool_token, tool)
    set_space_state(unique_space, f"auth/users/{bob['id']}/roles/chatter",
                    {"user_id": bob["id"], "role_id": "chatter"}, tool_token, tool)
    with pytest.raises(ValueError, match="capability grant"):
        set_space_state(unique_space, f"auth/users/{bob['id']}/rights/god", GOD, tool_token, tool)
    with pytest.raises(ValueError, match="role grant"):
        set_space_state(unique_space, f"auth/users/{bob['id']}/roles/boss",
                        {"user_id": bob["id"], "role_id": "boss"}, tool_token, tool)
    assert not unique_space.check_permission(bob["id"], "write", "state/auth/roles/admin")


def test_h6_tool_of_removed_creator_cannot_grant(unique_space, admin):
    admin_kp, admin_token = admin
    set_space_state(unique_space, "auth/roles/chatter/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    user, tool, tool_token = user_made_tool(unique_space, admin_kp, admin_token,
                                            {"g": GRANT_RIGHTS, "r": GRANT_ROLES, "c": CHAT_WRITE})
    bob = make_keypair()
    add_user(unique_space, admin_kp, admin_token, bob, {})
    post_topic_message(unique_space, "chat", "before", tool_token, tool)
    delete_space_state(unique_space, f"auth/users/{user['id']}", admin_token, admin_kp)
    assert unique_space.is_member(tool["id"])  # The tool stays registered, but powerless

    with pytest.raises(ValueError, match="permission"):
        post_topic_message(unique_space, "chat", "after", tool_token, tool)
    with pytest.raises(ValueError, match="capability grant"):
        set_space_state(unique_space, f"auth/users/{bob['id']}/rights/chat", CHAT_WRITE, tool_token, tool)
    with pytest.raises(ValueError, match="role grant"):
        set_space_state(unique_space, f"auth/users/{bob['id']}/roles/chatter",
                        {"user_id": bob["id"], "role_id": "chatter"}, tool_token, tool)
    assert not unique_space.check_permission(bob["id"], "create", "topics/chat/messages/")


def test_h6_tool_of_creator_who_lost_a_right_or_role(unique_space, admin):
    admin_kp, admin_token = admin
    set_space_state(unique_space, "auth/roles/chatter/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    user, tool, tool_token = user_made_tool(unique_space, admin_kp, admin_token, {"g": GRANT_RIGHTS, "c": CHAT_WRITE})
    bob = make_keypair()
    add_user(unique_space, admin_kp, admin_token, bob, {})
    # The creator holds chat both directly and through a role
    set_space_state(unique_space, f"auth/users/{user['id']}/roles/chatter",
                    {"user_id": user["id"], "role_id": "chatter"}, admin_token, admin_kp)
    delete_space_state(unique_space, f"auth/users/{user['id']}/rights/chat", admin_token, admin_kp)
    post_topic_message(unique_space, "chat", "via role", tool_token, tool)
    with pytest.raises(ValueError, match="capability grant"):  # Grants need a direct right
        set_space_state(unique_space, f"auth/users/{bob['id']}/rights/chat", CHAT_WRITE, tool_token, tool)
    delete_space_state(unique_space, f"auth/users/{user['id']}/roles/chatter", admin_token, admin_kp)
    with pytest.raises(ValueError, match="permission"):
        post_topic_message(unique_space, "chat", "no role", tool_token, tool)


def test_h6_admin_made_invitation_tool_still_grants_roles(unique_space, admin):
    admin_kp, admin_token = admin
    set_space_state(unique_space, "auth/roles/user/rights/chat", CHAT_WRITE, admin_token, admin_kp)
    tool = make_keypair(tool=True)
    set_space_state(unique_space, f"auth/tools/{tool['id']}", {"tool_id": tool["id"]}, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/tools/{tool['id']}/rights/add",
                    {"op": "create", "path": "state/auth/users/{any}"}, admin_token, admin_kp)
    set_space_state(unique_space, f"auth/tools/{tool['id']}/rights/role",
                    {"op": "create", "path": "state/auth/users/{any}/roles/user"}, admin_token, admin_kp)
    tool_token = authenticate_with_challenge(unique_space, tool["id"], tool["private"])
    carol = make_keypair()
    set_space_state(unique_space, f"auth/users/{carol['id']}", {"user_id": carol["id"]}, tool_token, tool)
    set_space_state(unique_space, f"auth/users/{carol['id']}/roles/user",
                    {"user_id": carol["id"], "role_id": "user"}, tool_token, tool)
    assert unique_space.check_permission(carol["id"], "create", "topics/chat/messages/")
    # The invitation itself can't use the rights it hands out
    assert not unique_space.check_permission(tool["id"], "create", "topics/chat/messages/")


# ============================================================================
# H8: no instance serves stale auth state
# ============================================================================

def two_instances(space_id, message_stores, data_stores):
    secret = base64.b64encode(CryptoUtils.sha256_hash_str("test secret")).decode('utf-8')
    return [Space(space_id, ms, ds, None, secret) for ms, ds in zip(message_stores, data_stores)]


def generic_removal_seen_by_other_instance(space_a, space_b, admin_kp):
    """Instance A warms up on a member; instance B removes them; A must see it at once."""
    admin_token_b = authenticate_with_challenge(space_b, admin_kp["user_id"], admin_kp["private"])
    user = make_keypair()
    add_user(space_b, admin_kp, admin_token_b, user, {"chat": CHAT_WRITE})
    set_space_state(space_b, "auth/roles/r/rights/x", {"op": "read", "path": "topics/x/{...}"}, admin_token_b, admin_kp)
    set_space_state(space_b, f"auth/users/{user['id']}/roles/r",
                    {"user_id": user["id"], "role_id": "r"}, admin_token_b, admin_kp)

    # A looks at the member several times (warming any cache it has)
    for _ in range(3):
        assert space_a.is_member(user["id"])
        assert space_a.authz.verify_chain_of_trust(space_a.space_id, user["id"])
        assert space_a.check_permission(user["id"], "create", "topics/chat/messages/")
        assert space_a.check_permission(user["id"], "read", "topics/x/messages/")

    # B revokes a right and a role: A sees both
    delete_space_state(space_b, f"auth/users/{user['id']}/rights/chat", admin_token_b, admin_kp)
    delete_space_state(space_b, f"auth/users/{user['id']}/roles/r", admin_token_b, admin_kp)
    assert not space_a.check_permission(user["id"], "create", "topics/chat/messages/")
    assert not space_a.check_permission(user["id"], "read", "topics/x/messages/")

    # B removes the member: A no longer treats them as present
    set_space_state(space_b, f"auth/users/{user['id']}/rights/chat", CHAT_WRITE, admin_token_b, admin_kp)
    assert space_a.check_permission(user["id"], "create", "topics/chat/messages/")
    delete_space_state(space_b, f"auth/users/{user['id']}", admin_token_b, admin_kp)
    assert not space_a.is_member(user["id"])
    assert not space_a.authz.verify_chain_of_trust(space_a.space_id, user["id"])
    assert not space_a.check_permission(user["id"], "create", "topics/chat/messages/")
    with pytest.raises(ValueError, match="Not a member"):
        authenticate_with_challenge(space_a, user["id"], user["private"])

    # And a removed tool can't write on A
    tool = make_keypair(tool=True)
    set_space_state(space_b, f"auth/tools/{tool['id']}", {"tool_id": tool["id"]}, admin_token_b, admin_kp)
    set_space_state(space_b, f"auth/tools/{tool['id']}/rights/w",
                    {"op": "write", "path": "state/notes/{...}"}, admin_token_b, admin_kp)
    tool_token = authenticate_with_challenge(space_a, tool["id"], tool["private"])
    set_space_state(space_a, "notes/1", {"n": 1}, tool_token, tool)
    delete_space_state(space_b, f"auth/tools/{tool['id']}", admin_token_b, admin_kp)
    with pytest.raises(ValueError):
        set_space_state(space_a, "notes/2", {"n": 2}, tool_token, tool)


def test_h8_removed_member_not_trusted_by_other_sqlite_instance(temp_db_path, unique_admin_keypair):
    """Two Space instances (as if two processes) on one SQLite database."""
    space_a, space_b = two_instances(
        unique_admin_keypair["space_id"],
        [SqliteMessageStore(temp_db_path), SqliteMessageStore(temp_db_path)],
        [SqliteDataStore(temp_db_path + ".a"), SqliteDataStore(temp_db_path + ".b")],
    )
    generic_removal_seen_by_other_instance(space_a, space_b, unique_admin_keypair)


# ============================================================================
# H9: tool use counting
# ============================================================================

def limited_tool(space, admin_kp, admin_token, use_limit, rights, **extra):
    tool = make_keypair(tool=True)
    set_space_state(space, f"auth/tools/{tool['id']}",
                    {"tool_id": tool["id"], "use_limit": use_limit, **extra}, admin_token, admin_kp)
    for cap_id, cap in rights.items():
        set_space_state(space, f"auth/tools/{tool['id']}/rights/{cap_id}", cap, admin_token, admin_kp)
    return tool, authenticate_with_challenge(space, tool["id"], tool["private"])


NOTES_WRITE = {"op": "write", "path": "state/notes/{...}"}
DATA_NOTES_WRITE = {"op": "write", "path": "data/notes/{...}"}


def test_h9_unauthorized_create_does_not_reset_counter(unique_space, admin):
    admin_kp, admin_token = admin
    tool, tool_token = limited_tool(unique_space, admin_kp, admin_token, 1, {"w": NOTES_WRITE})
    set_space_state(unique_space, "notes/1", {"n": 1}, tool_token, tool)
    assert unique_space.message_store.get_tool_usage(unique_space.space_id, tool["id"])["use_count"] == 1

    # A member without rights tries to (re)create the tool: rejected, counter untouched
    user = make_keypair()
    add_user(unique_space, admin_kp, admin_token, user, {})
    token = authenticate_with_challenge(unique_space, user["id"], user["private"])
    with pytest.raises(ValueError, match="permission"):
        set_space_state(unique_space, f"auth/tools/{tool['id']}",
                        {"tool_id": tool["id"], "use_limit": 1}, token, user)
    # So does the tool itself (it has no rights there)
    with pytest.raises(ValueError):
        set_space_state(unique_space, f"auth/tools/{tool['id']}",
                        {"tool_id": tool["id"], "use_limit": 1}, tool_token, tool)
    assert unique_space.message_store.get_tool_usage(unique_space.space_id, tool["id"])["use_count"] == 1
    with pytest.raises(ValueError, match="exceeded use limit"):
        set_space_state(unique_space, "notes/2", {"n": 2}, tool_token, tool)


def test_h9_recreating_a_tool_keeps_its_count(unique_space, admin):
    """Usage is created only if absent: delete + create doesn't reset it."""
    admin_kp, admin_token = admin
    tool, tool_token = limited_tool(unique_space, admin_kp, admin_token, 1, {"w": NOTES_WRITE})
    set_space_state(unique_space, "notes/1", {"n": 1}, tool_token, tool)
    delete_space_state(unique_space, f"auth/tools/{tool['id']}", admin_token, admin_kp)
    set_space_state(unique_space, f"auth/tools/{tool['id']}",
                    {"tool_id": tool["id"], "use_limit": 1}, admin_token, admin_kp)
    assert unique_space.message_store.get_tool_usage(unique_space.space_id, tool["id"])["use_count"] == 1
    with pytest.raises(ValueError, match="exceeded use limit"):
        set_space_state(unique_space, "notes/2", {"n": 2}, tool_token, tool)


def test_h9_create_if_absent_in_store(message_store, unique_space_id):
    message_store.initialize_tool_usage(unique_space_id, "T1")
    assert message_store.try_consume_tool_use(unique_space_id, "T1", 10, 1)
    message_store.initialize_tool_usage(unique_space_id, "T1")
    assert message_store.get_tool_usage(unique_space_id, "T1")["use_count"] == 1


def generic_use_limit_is_atomic(store, space_id, threads=20, limit=5):
    """Parallel attempts never take a tool past its limit."""
    store.initialize_tool_usage(space_id, "T_race")
    results = []
    barrier = threading.Barrier(threads)

    def attempt():
        barrier.wait()
        results.append(store.try_consume_tool_use(space_id, "T_race", limit, int(time.time() * 1000)))

    workers = [threading.Thread(target=attempt) for _ in range(threads)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert results.count(True) == limit
    assert results.count(False) == threads - limit
    assert store.get_tool_usage(space_id, "T_race")["use_count"] == limit


def test_h9_use_limit_is_atomic_under_concurrent_attempts(message_store, unique_space_id):
    generic_use_limit_is_atomic(message_store, unique_space_id)


def test_h9_concurrent_tool_data_writes_never_exceed_limit(unique_space, admin):
    """Through the Space API: parallel data writes by a limited tool."""
    admin_kp, admin_token = admin
    tool, tool_token = limited_tool(unique_space, admin_kp, admin_token, 3, {"d": DATA_NOTES_WRITE})
    outcomes = []
    barrier = threading.Barrier(10)

    def attempt(i):
        barrier.wait()
        try:
            write_data(unique_space, f"notes/{i}", {"i": i}, tool_token, tool)
            outcomes.append(True)
        except ValueError as e:
            assert "exceeded use limit" in str(e)
            outcomes.append(False)

    workers = [threading.Thread(target=attempt, args=(i,)) for i in range(10)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    assert outcomes.count(True) == 3
    assert unique_space.message_store.get_tool_usage(unique_space.space_id, tool["id"])["use_count"] == 3


def test_h9_data_writes_are_counted(unique_space, admin):
    admin_kp, admin_token = admin
    tool, tool_token = limited_tool(unique_space, admin_kp, admin_token, 3,
                                    {"d": DATA_NOTES_WRITE, "w": NOTES_WRITE})
    write_data(unique_space, "notes/a", {"a": 1}, tool_token, tool)
    set_space_state(unique_space, "notes/b", {"b": 1}, tool_token, tool)
    write_data(unique_space, "notes/c", {"c": 1}, tool_token, tool)
    with pytest.raises(ValueError, match="exceeded use limit"):
        write_data(unique_space, "notes/d", {"d": 1}, tool_token, tool)
    with pytest.raises(ValueError, match="exceeded use limit"):
        set_space_state(unique_space, "notes/e", {"e": 1}, tool_token, tool)


def test_h9_topic_messages_are_counted(unique_space, admin):
    admin_kp, admin_token = admin
    tool, tool_token = limited_tool(unique_space, admin_kp, admin_token, 1, {"c": CHAT_WRITE})
    post_topic_message(unique_space, "chat", "one", tool_token, tool)
    with pytest.raises(ValueError, match="exceeded use limit"):
        post_topic_message(unique_space, "chat", "two", tool_token, tool)


def test_h9_failed_write_gives_the_use_back(unique_space, admin, monkeypatch):
    admin_kp, admin_token = admin
    tool, tool_token = limited_tool(unique_space, admin_kp, admin_token, 1, {"d": DATA_NOTES_WRITE})

    def broken(*args, **kwargs):
        raise RuntimeError("storage down")
    monkeypatch.setattr(unique_space.data_store, "set_data", broken)
    with pytest.raises(RuntimeError):
        write_data(unique_space, "notes/a", {"a": 1}, tool_token, tool)
    monkeypatch.undo()
    assert unique_space.message_store.get_tool_usage(unique_space.space_id, tool["id"])["use_count"] == 0
    write_data(unique_space, "notes/a", {"a": 1}, tool_token, tool)


def test_h9_expired_tool_cannot_write(unique_space, admin):
    """Tool expires_at is enforced for writes (part of M4)."""
    admin_kp, admin_token = admin
    past = int(time.time() * 1000) - 1000
    tool, tool_token = limited_tool(unique_space, admin_kp, admin_token, 5,
                                    {"w": NOTES_WRITE, "d": DATA_NOTES_WRITE}, expires_at=past)
    with pytest.raises(ValueError, match="expired"):
        set_space_state(unique_space, "notes/1", {"n": 1}, tool_token, tool)
    with pytest.raises(ValueError, match="expired"):
        write_data(unique_space, "notes/1", {"n": 1}, tool_token, tool)

    future = int(time.time() * 1000) + 3_600_000
    tool2, tool2_token = limited_tool(unique_space, admin_kp, admin_token, 5, {"w": NOTES_WRITE}, expires_at=future)
    set_space_state(unique_space, "notes/2", {"n": 2}, tool2_token, tool2)
