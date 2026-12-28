"""
Unit tests for the client-side state replay and authorization.

A fake server serves hand-built state chains. Honest chains must replay; chains
containing a change the state before it didn't allow must be rejected, as must
forks, rollbacks and messages or data from writers who weren't allowed.
"""

import dataclasses
import json

import pytest

from reeeductio import ChainError, NotFoundError, UnauthorizedWriteError, authz
from reeeductio.crypto import generate_keypair
from reeeductio.local_store import LocalMessageStore
from reeeductio.replay import StateReplay, authorize_message

from .parity import both_classes, call
from .test_data_verification import (
    FakeDataServer,
    _patch_clients,  # noqa: F401  (autouse fixture)
)
from .test_data_verification import make_space as make_data_space
from .test_message_verification import FakeServer, StateChain, make_msg, make_space

CHAT_WRITE = {"op": "write", "path": "topics/chat/{...}"}
DATA_WRITE = {"op": "write", "path": "data/{...}"}


@pytest.fixture
def owner():
    return generate_keypair()


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def state(server, owner):
    chain = StateChain(owner.to_space_id())
    server.routes["topics/state/messages"] = chain
    return chain


@pytest.fixture
def space(server, owner, cls):
    return make_space(server, owner, cls=cls)


def uid(kp):
    return kp.to_user_id()


def tid(kp):
    return kp.to_tool_id()


def chat_msg(space_id, sender, ts, prev=None, text=b"hi", state_head=None):
    return make_msg(space_id, "chat", "chat.text", prev, text, sender, ts=ts, state_head=state_head)


# ------------------------------------------------------------------
# Honest chains
# ------------------------------------------------------------------


@both_classes
async def test_honest_delegation_chain_replays(space, state, owner, cls):
    alice, bob = generate_keypair(), generate_keypair()
    state.set_json("auth/roles/user/rights/chat", CHAT_WRITE, owner)
    state.register(owner, alice, {"users": {"op": "write", "path": "state/auth/users/{...}"}, "chat": CHAT_WRITE})
    state.set_json(f"auth/users/{uid(alice)}/roles/user", {"user_id": uid(alice), "role_id": "user"}, owner)
    # Alice adds Bob, gives him the role and a right she holds
    state.set_json(f"auth/users/{uid(bob)}", {"enabled": True, "user_id": uid(bob)}, alice)
    state.set_json(f"auth/users/{uid(bob)}/roles/user", {"user_id": uid(bob), "role_id": "user"}, alice)
    state.set_json(f"auth/users/{uid(bob)}/rights/chat", CHAT_WRITE, alice)

    replay = await call(space.sync_state())
    assert replay.head == state.messages[-1].message_hash
    assert json.loads(await call(space.get_plaintext_state(f"auth/users/{uid(bob)}"))) == {"enabled": True, "user_id": uid(bob)}


@both_classes
async def test_sync_is_incremental(space, state, owner, cls):
    state.set_json("profiles/a", 1, owner)
    await call(space.sync_state())
    state.set_json("profiles/b", 2, owner)
    assert await call(space.get_plaintext_state("profiles/b")) == "2"


def test_copy_is_structurally_isolated_and_shares_only_verified_messages(owner):
    sid = owner.to_space_id()
    first = make_msg(sid, "state", "profiles/a", None, b"1", owner, ts=100)
    deleted = make_msg(
        sid, "state", "profiles/a", first.message_hash, b"", owner, ts=101,
        state_head=first.message_hash,
    )
    replay = StateReplay(sid)
    replay.apply(first)
    replay.apply(deleted)

    candidate = replay.copy()

    assert candidate == replay
    assert candidate is not replay
    assert candidate.messages is not replay.messages
    assert candidate._index is not replay._index
    assert candidate._history is not replay._history
    assert candidate._history_positions is not replay._history_positions
    assert candidate._history["profiles/a"] is not replay._history["profiles/a"]
    assert candidate._history_positions["profiles/a"] is not replay._history_positions["profiles/a"]
    assert all(new is old for new, old in zip(candidate.messages, replay.messages, strict=True))
    assert candidate._history["profiles/a"][0] is first
    assert candidate._history["profiles/a"][1] is None

    # Sharing a verified entry must not bypass complete-entry comparison.
    tampered = dataclasses.replace(first, data="eA==")
    with pytest.raises(ChainError, match="complete verified state chain entry"):
        authorize_message(candidate, tampered)

    candidate_extension = make_msg(
        sid, "state", "profiles/candidate", deleted.message_hash, b"c", owner, ts=102,
        state_head=deleted.message_hash,
    )
    original_extension = make_msg(
        sid, "state", "profiles/original", deleted.message_hash, b"o", owner, ts=103,
        state_head=deleted.message_hash,
    )
    candidate.apply(candidate_extension)
    assert replay.head == deleted.message_hash
    assert len(replay.messages) == 2
    assert "profiles/candidate" not in replay._history
    assert candidate.head == candidate_extension.message_hash

    replay.apply(original_extension)
    assert candidate.head == candidate_extension.message_hash
    assert len(candidate.messages) == 3
    assert "profiles/original" not in candidate._history
    assert replay.head == original_extension.message_hash
    assert candidate.get("profiles/a") is None
    assert replay.get("profiles/a") is None


# ------------------------------------------------------------------
# Changes the state before them didn't allow
# ------------------------------------------------------------------


@both_classes
async def test_non_member_write_rejected(space, state, cls):
    state.set_json("profiles/x", 1, generate_keypair())
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


@both_classes
async def test_self_registration_rejected(space, state, cls):
    """A key that registers itself (as if inserted into the database)."""
    attacker = generate_keypair()
    state.set_json(f"auth/users/{uid(attacker)}", {"enabled": True, "user_id": uid(attacker)}, attacker)
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


@both_classes
async def test_member_without_permission_rejected(space, state, owner, cls):
    alice = generate_keypair()
    state.register(owner, alice)
    state.set_json("profiles/x", 1, alice)
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


@both_classes
async def test_privilege_escalation_rejected(space, state, owner, cls):
    """Alice can grant rights, but not ones she doesn't hold."""
    alice, bob = generate_keypair(), generate_keypair()
    state.register(owner, alice, {"grant": {"op": "write", "path": "state/auth/users/{...}"}})
    state.set_json(f"auth/users/{uid(bob)}", {"enabled": True, "user_id": uid(bob)}, alice)
    state.set_json(f"auth/users/{uid(bob)}/rights/god", {"op": "write", "path": "{...}"}, alice)
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


@both_classes
async def test_removed_member_cannot_write(space, state, owner, cls):
    alice = generate_keypair()
    state.register(owner, alice, {"profiles": {"op": "write", "path": "state/profiles/{...}"}})
    state.set_json("profiles/before", 1, alice)
    state.add(f"auth/users/{uid(alice)}", b"", owner)
    await call(space.sync_state())  # Everything so far is fine

    state.set_json("profiles/after", 1, alice)
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


@both_classes
async def test_revoked_capability_no_longer_applies(space, state, owner, cls):
    alice = generate_keypair()
    state.register(owner, alice, {"profiles": {"op": "write", "path": "state/profiles/{...}"}})
    state.add(f"auth/users/{uid(alice)}/rights/profiles", b"", owner)
    state.set_json("profiles/x", 1, alice)
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


@both_classes
async def test_removal_does_not_cascade(space, state, owner, cls):
    """Users who joined with an invitation tool stay members after it's deleted."""
    tool, carol = generate_keypair(), generate_keypair()
    state.set_json("auth/roles/user/rights/profiles", {"op": "write", "path": "state/profiles/{...}"}, owner)
    state.set_json(f"auth/tools/{tid(tool)}", {"enabled": True, "tool_id": tid(tool)}, owner)
    state.set_json(f"auth/tools/{tid(tool)}/rights/add", {"op": "create", "path": "state/auth/users/{any}"}, owner)
    state.set_json(
        f"auth/tools/{tid(tool)}/rights/role", {"op": "create", "path": "state/auth/users/{any}/roles/user"}, owner
    )
    state.set_json(f"auth/users/{uid(carol)}", {"enabled": True, "user_id": uid(carol)}, tool, as_tool=True)
    state.set_json(f"auth/users/{uid(carol)}/roles/user", {"user_id": uid(carol), "role_id": "user"}, tool, as_tool=True)
    state.add(f"auth/tools/{tid(tool)}", b"", owner)
    state.set_json("profiles/carol", 1, carol)

    await call(space.sync_state())

    # The deleted tool can't add anyone else
    state.set_json(f"auth/users/{uid(generate_keypair())}", {}, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="active member"):
        await call(space.sync_state())


@both_classes
async def test_tool_cannot_grant_other_roles(space, state, owner, cls):
    tool, carol = generate_keypair(), generate_keypair()
    state.set_json("auth/roles/mod/rights/all", {"op": "write", "path": "{...}"}, owner)
    state.set_json(f"auth/tools/{tid(tool)}", {"enabled": True, "tool_id": tid(tool)}, owner)
    state.set_json(f"auth/tools/{tid(tool)}/rights/add", {"op": "create", "path": "state/auth/users/{any}"}, owner)
    state.set_json(
        f"auth/tools/{tid(tool)}/rights/role", {"op": "create", "path": "state/auth/users/{any}/roles/user"}, owner
    )
    state.set_json(f"auth/users/{uid(carol)}", {"enabled": True, "user_id": uid(carol)}, tool, as_tool=True)
    await call(space.sync_state())  # Adding carol is allowed
    state.set_json(f"auth/users/{uid(carol)}/roles/mod", {"user_id": uid(carol), "role_id": "mod"}, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="roles/mod"):
        await call(space.sync_state())


# Tools borrow their creator's capabilities, E(T) = R(T) ∩ R(creator(T)),
# and only users register tools (AUDIT_2026_11 H6). These replay-level tests
# mirror the backend's test_audit_2026_11.py H6 tests and the TS stateReplay
# tests of the same names; the full cross-implementation cases are in
# shared-test-fixtures/h6_tool_scenarios.json (test_h6_shared_scenarios.py).

GRANT_RIGHTS = {"op": "create", "path": "state/auth/users/{any}/rights/{...}"}
GRANT_ROLES = {"op": "create", "path": "state/auth/users/{any}/roles/{...}"}
MAKE_TOOLS = {"op": "create", "path": "state/auth/tools/{...}"}
GOD = {"op": "write", "path": "{...}"}


def _user_made_tool(state, owner, alice, tool, tool_rights):
    """Alice (with tool-making and grant rights) creates a tool and gives it rights she holds."""
    state.register(owner, alice, {"tools": MAKE_TOOLS, "grant": GRANT_RIGHTS, "roles": GRANT_ROLES, "chat": CHAT_WRITE})
    state.set_json(f"auth/tools/{tid(tool)}", {"enabled": True, "tool_id": tid(tool)}, alice)
    for cap_id, cap in tool_rights.items():
        state.set_json(f"auth/tools/{tid(tool)}/rights/{cap_id}", cap, alice)


@both_classes
async def test_tool_cannot_launder_rights_its_creator_lacks(space, state, owner, cls):
    alice, tool = generate_keypair(), generate_keypair()
    _user_made_tool(state, owner, alice, tool, {"g": GRANT_RIGHTS})
    await call(space.sync_state())  # Everything so far is within Alice's rights
    state.set_json(f"auth/users/{uid(alice)}/rights/god", GOD, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="capability grant"):
        await call(space.sync_state())


@both_classes
async def test_tool_grant_within_creator_rights_accepted(space, state, owner, cls):
    alice, tool, bob = generate_keypair(), generate_keypair(), generate_keypair()
    _user_made_tool(state, owner, alice, tool, {"g": GRANT_RIGHTS})
    state.register(owner, bob)
    state.set_json(f"auth/users/{uid(bob)}/rights/chat", CHAT_WRITE, tool, as_tool=True)
    await call(space.sync_state())


@both_classes
async def test_tool_role_grant_limited_to_creator_rights(space, state, owner, cls):
    alice, tool, bob = generate_keypair(), generate_keypair(), generate_keypair()
    state.set_json("auth/roles/chatter/rights/chat", CHAT_WRITE, owner)
    state.set_json("auth/roles/admin/rights/all", GOD, owner)
    _user_made_tool(state, owner, alice, tool, {"g": GRANT_ROLES})
    state.register(owner, bob)
    # Alice holds the chatter role's rights, and the tool needn't
    chatter = {"user_id": uid(bob), "role_id": "chatter"}
    state.set_json(f"auth/users/{uid(bob)}/roles/chatter", chatter, tool, as_tool=True)
    await call(space.sync_state())
    state.set_json(f"auth/users/{uid(bob)}/roles/admin", {"user_id": uid(bob), "role_id": "admin"}, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="roles/admin"):
        await call(space.sync_state())


@both_classes
async def test_tool_of_removed_creator_cannot_grant(space, state, owner, cls):
    alice, tool, bob = generate_keypair(), generate_keypair(), generate_keypair()
    state.set_json("auth/roles/chatter/rights/chat", CHAT_WRITE, owner)
    _user_made_tool(state, owner, alice, tool, {"g": GRANT_RIGHTS, "r": GRANT_ROLES})
    state.register(owner, bob)
    state.add(f"auth/users/{uid(alice)}", b"", owner)  # Alice is removed
    await call(space.sync_state())  # The tool itself stays registered
    for path, value in (
        (f"auth/users/{uid(bob)}/rights/chat", CHAT_WRITE),
        (f"auth/users/{uid(bob)}/roles/chatter", {"user_id": uid(bob), "role_id": "chatter"}),
    ):
        state.set_json(path, value, tool, as_tool=True)
        with pytest.raises(UnauthorizedWriteError, match="grant"):
            await call(space.sync_state())
        state.messages.pop()


@both_classes
async def test_tool_of_creator_who_lost_the_right_cannot_grant(space, state, owner, cls):
    alice, tool, bob = generate_keypair(), generate_keypair(), generate_keypair()
    _user_made_tool(state, owner, alice, tool, {"g": GRANT_RIGHTS})
    state.register(owner, bob)
    state.add(f"auth/users/{uid(alice)}/rights/chat", b"", owner)  # Alice loses chat
    state.set_json(f"auth/users/{uid(bob)}/rights/chat", CHAT_WRITE, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="capability grant"):
        await call(space.sync_state())


@both_classes
async def test_tool_registration_by_a_tool_rejected(space, state, owner, cls):
    """A tool can't register or re-register a tool; its rights writes for tools are ordinary grants."""
    alice, tool, inner, other = generate_keypair(), generate_keypair(), generate_keypair(), generate_keypair()
    write_tools = {"op": "write", "path": "state/auth/tools/{...}"}
    state.register(owner, alice, {"tools": write_tools, "grant": GRANT_RIGHTS, "chat": CHAT_WRITE})
    state.set_json(f"auth/tools/{tid(tool)}", {"enabled": True, "tool_id": tid(tool)}, alice)
    state.set_json(f"auth/tools/{tid(tool)}/rights/mk", write_tools, alice)
    state.set_json(f"auth/tools/{tid(other)}", {"enabled": True, "tool_id": tid(other)}, alice)
    # Rights for a user-made tool, within the creator's rights: accepted
    state.set_json(f"auth/tools/{tid(other)}/rights/chat", CHAT_WRITE, tool, as_tool=True)
    await call(space.sync_state())
    for path in (f"auth/tools/{tid(inner)}", f"auth/tools/{tid(other)}", f"auth/tools/{tid(tool)}"):
        state.set_json(path, {"enabled": True, "tool_id": path.rsplit("/", 1)[1]}, tool, as_tool=True)
        with pytest.raises(UnauthorizedWriteError, match="sent by a user"):
            await call(space.sync_state())
        state.messages.pop()


@both_classes
async def test_tool_actions_bounded_by_creator(space, state, owner, cls):
    """A tool's message needs the right in both its own and its creator's rights."""
    alice, tool = generate_keypair(), generate_keypair()
    state.register(owner, alice, {"tools": MAKE_TOOLS})
    state.set_json(f"auth/tools/{tid(tool)}", {"enabled": True, "tool_id": tid(tool)}, alice)
    state.set_json(f"auth/tools/{tid(tool)}/rights/chat", CHAT_WRITE, owner)
    replay = await call(space.sync_state())
    msg = chat_msg(owner.to_space_id(), tool, ts=10_000)
    msg.sender = tid(tool)
    assert not authz.message_allowed(replay.view(), owner.to_space_id(), msg)
    state.set_json(f"auth/users/{uid(alice)}/rights/chat", CHAT_WRITE, owner)
    replay = await call(space.sync_state())
    assert authz.message_allowed(replay.view(), owner.to_space_id(), msg)
    # Cascade: Alice is removed, and the tool loses the right with her
    state.add(f"auth/users/{uid(alice)}", b"", owner)
    replay = await call(space.sync_state())
    assert not authz.message_allowed(replay.view(), owner.to_space_id(), msg)


def test_tool_registered_by_a_tool_has_no_rights(owner):
    """A tool-made registration present anyway (an honest server never accepts one) gives nothing."""
    from .test_h6_shared_scenarios import DictView

    alice, maker, inner = generate_keypair(), generate_keypair(), generate_keypair()
    space_id = owner.to_space_id()
    view = DictView()
    for path, value, sender in (
        (f"auth/users/{uid(alice)}", {"enabled": True, "user_id": uid(alice)}, uid(owner)),
        (f"auth/users/{uid(alice)}/rights/chat", CHAT_WRITE, uid(owner)),
        (f"auth/tools/{tid(maker)}", {"enabled": True, "tool_id": tid(maker)}, uid(alice)),
        (f"auth/tools/{tid(inner)}", {"enabled": True, "tool_id": tid(inner)}, tid(maker)),
        (f"auth/tools/{tid(inner)}/rights/chat", CHAT_WRITE, uid(alice)),
        (f"auth/tools/{tid(maker)}/rights/chat", CHAT_WRITE, uid(alice)),
    ):
        view.entries[path] = make_msg(space_id, "state", path, None, json.dumps(value).encode(), owner, ts=1)
        view.entries[path].sender = sender
    assert authz.tool_creator(view, space_id, tid(inner)) is None
    assert not authz.check_permission(view, space_id, tid(inner), "create", "topics/chat/messages/", 2)
    assert authz.tool_creator(view, space_id, tid(maker)) == uid(alice)
    assert authz.check_permission(view, space_id, tid(maker), "create", "topics/chat/messages/", 2)


@both_classes
async def test_expired_role_grants_nothing(space, state, owner, cls):
    alice = generate_keypair()
    state.set_json("auth/roles/user/rights/profiles", {"op": "write", "path": "state/profiles/{...}"}, owner)
    state.register(owner, alice)
    grant = {"user_id": uid(alice), "role_id": "user", "expires_at": 105}
    state.set_json(f"auth/users/{uid(alice)}/roles/user", grant, owner)  # ts 102
    state.set_json("profiles/early", 1, alice)  # ts 103: still valid
    await call(space.sync_state())

    state.add("profiles/pad1", b'"x"', owner)  # ts 104
    state.add("profiles/pad2", b'"x"', owner)  # ts 105
    state.set_json("profiles/late", 1, alice)  # ts 106: expired
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


@both_classes
async def test_deleted_path_reads_as_absent(space, state, owner, cls):
    state.set_json("profiles/x", 1, owner)
    state.add("profiles/x", b"", owner)
    with pytest.raises(NotFoundError):
        await call(space.get_plaintext_state("profiles/x"))


# ------------------------------------------------------------------
# Forks, rollbacks and bad ordering
# ------------------------------------------------------------------


@both_classes
async def test_chain_must_start_at_the_beginning(space, server, owner, cls):
    m0 = make_msg(owner.to_space_id(), "state", "profiles/a", None, b"1", owner, ts=100)
    m1 = make_msg(owner.to_space_id(), "state", "profiles/b", m0.message_hash, b"1", owner, ts=101)
    server.routes["topics/state/messages"] = [m1]  # Server hides the first message
    with pytest.raises(ChainError):
        await call(space.sync_state())


@both_classes
async def test_fork_detected(space, state, owner, cls):
    state.set_json("profiles/a", 1, owner)
    state.set_json("profiles/b", 1, owner)
    await call(space.sync_state())

    # The server drops the last message and builds a different future on the one before
    dropped = state.messages.pop()
    state.set_json("profiles/c", 1, owner)
    state.messages[-1].server_timestamp = dropped.server_timestamp + 1  # Still newer
    rebuilt = make_msg(
        owner.to_space_id(), "state", "profiles/c", state.messages[-2].message_hash, b"1", owner,
        ts=dropped.server_timestamp + 1,
    )
    state.messages[-1] = rebuilt
    with pytest.raises(ChainError):
        await call(space.sync_state())


@both_classes
async def test_fork_detected_across_restarts_with_local_store(server, owner, tmp_path, cls):
    store_path = tmp_path / "local.db"
    state = StateChain(owner.to_space_id())
    server.routes["topics/state/messages"] = state
    state.set_json("profiles/a", 1, owner)
    state.set_json("profiles/b", 1, owner)
    await call(make_space(server, owner, local_store=LocalMessageStore(store_path), cls=cls).sync_state())

    # Server rewrites history; a new client with the same local store notices
    rewritten = StateChain(owner.to_space_id())
    rewritten.set_json("profiles/a", 1, owner)
    rewritten.set_json("profiles/other", 1, owner)
    rewritten.messages[-1] = make_msg(
        owner.to_space_id(), "state", "profiles/other", rewritten.messages[0].message_hash, b"1", owner, ts=500
    )
    rewritten.set_json("profiles/more", 1, owner)
    server.routes["topics/state/messages"] = rewritten
    with pytest.raises(ChainError):
        await call(make_space(server, owner, local_store=LocalMessageStore(store_path), cls=cls).sync_state())


@both_classes
async def test_timestamps_must_increase(space, server, owner, cls):
    sid = owner.to_space_id()
    m0 = make_msg(sid, "state", "profiles/a", None, b"1", owner, ts=100)
    m1 = make_msg(sid, "state", "profiles/b", m0.message_hash, b"1", owner, ts=100)
    server.routes["topics/state/messages"] = [m0, m1]
    with pytest.raises(ChainError):
        await call(space.sync_state())


# ------------------------------------------------------------------
# Messages on other topics
# ------------------------------------------------------------------


@both_classes
async def test_message_senders_checked_at_signed_state_head(space, server, state, owner, cls):
    sid = owner.to_space_id()
    alice = generate_keypair()
    state.register(owner, alice, {"chat": CHAT_WRITE})
    authorized_head = state.messages[-1].message_hash
    state.add(f"auth/users/{uid(alice)}", b"", owner)
    removed_head = state.messages[-1].message_hash

    # Deliberately misleading timestamps cannot select a different state view.
    before = chat_msg(sid, alice, ts=999_999, state_head=authorized_head)
    server.routes["topics/chat/messages"] = [before]
    assert len(await call(space.get_messages("chat", use_cache=False))) == 1

    after = chat_msg(sid, alice, ts=1, prev=before.message_hash, state_head=removed_head)
    server.routes["topics/chat/messages"] = [before, after]
    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_messages("chat", use_cache=False, validate_chain=False))


@both_classes
async def test_message_from_non_member_rejected(space, server, state, owner, cls):
    state.set_json("profiles/a", 1, owner)
    server.routes["topics/chat/messages"] = [chat_msg(owner.to_space_id(), generate_keypair(), ts=200)]
    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_messages("chat", use_cache=False))


@both_classes
async def test_message_from_member_without_topic_rights_rejected(space, server, state, owner, cls):
    alice = generate_keypair()
    state.register(owner, alice, {"other": {"op": "write", "path": "topics/other/{...}"}})
    server.routes["topics/chat/messages"] = [chat_msg(owner.to_space_id(), alice, ts=200)]
    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_messages("chat", use_cache=False))


@both_classes
async def test_state_message_not_in_chain_rejected(space, server, state, owner, cls):
    state.set_json("profiles/a", 1, owner)
    stray = make_msg(owner.to_space_id(), "state", "profiles/b", None, b"1", owner, ts=300)
    server.routes["state"] = [stray]
    with pytest.raises(ChainError):
        await call(space.get_state_history())


# ------------------------------------------------------------------
# Data, checked as of its state head
# ------------------------------------------------------------------


@pytest.fixture
def data_server(owner):
    server = FakeDataServer()
    server.state = StateChain(owner.to_space_id())
    return server


@both_classes
async def test_data_from_member_with_rights_accepted(data_server, owner, cls):
    alice = generate_keypair()
    data_server.state.register(owner, alice, {"data": DATA_WRITE})
    await call(make_data_space(data_server, alice, space_id=owner.to_space_id(), cls=cls).set_plaintext_data("notes/a", b"x"))
    reader = make_data_space(data_server, owner, space_id=owner.to_space_id(), cls=cls)
    assert await call(reader.get_plaintext_data("notes/a")) == b"x"


@both_classes
async def test_data_from_member_without_rights_rejected(data_server, owner, cls):
    alice = generate_keypair()
    data_server.state.register(owner, alice, {"chat": CHAT_WRITE})
    await call(make_data_space(data_server, alice, space_id=owner.to_space_id(), cls=cls).set_plaintext_data("notes/a", b"x"))
    reader = make_data_space(data_server, owner, space_id=owner.to_space_id(), cls=cls)
    with pytest.raises(UnauthorizedWriteError):
        await call(reader.get_plaintext_data("notes/a"))


@both_classes
async def test_data_anchored_before_rights_were_granted_rejected(data_server, owner, cls):
    """The writer's rights are checked at the entry's own state head, not now."""
    alice = generate_keypair()
    sid = owner.to_space_id()
    data_server.state.register(owner, alice)
    await call(make_data_space(data_server, alice, space_id=sid, cls=cls).set_plaintext_data("notes/a", b"x"))
    data_server.state.set_json(f"auth/users/{uid(alice)}/rights/data", DATA_WRITE, owner)

    with pytest.raises(UnauthorizedWriteError):
        await call(make_data_space(data_server, owner, space_id=sid, cls=cls).get_plaintext_data("notes/a"))


@both_classes
async def test_data_anchored_to_unknown_state_head_rejected(data_server, owner, cls):
    sid = owner.to_space_id()
    data_server.state.set_json("profiles/a", 1, owner)
    await call(make_data_space(data_server, owner, space_id=sid, cls=cls).set_plaintext_data("notes/a", b"x"))
    # The server drops the state message the entry is anchored to
    data_server.state.messages.clear()
    with pytest.raises(UnauthorizedWriteError):
        await call(make_data_space(data_server, owner, space_id=sid, cls=cls).get_plaintext_data("notes/a"))


@both_classes
async def test_data_from_removed_member_anchored_after_removal_rejected(data_server, owner, cls):
    alice = generate_keypair()
    sid = owner.to_space_id()
    data_server.state.register(owner, alice, {"data": DATA_WRITE})
    data_server.state.add(f"auth/users/{uid(alice)}", b"", owner)
    await call(make_data_space(data_server, alice, space_id=sid, cls=cls).set_plaintext_data("notes/a", b"x"))
    with pytest.raises(UnauthorizedWriteError):
        await call(make_data_space(data_server, owner, space_id=sid, cls=cls).get_plaintext_data("notes/a"))


@both_classes
async def test_known_limit_backdated_data_from_removed_member_accepted(data_server, owner, cls):
    """
    Known limit: a removed member working with the server can anchor a new write
    to a state head from before their removal. Nothing in the data store can
    prove when it was really written.
    """
    from reeeductio import kvdata

    alice = generate_keypair()
    sid = owner.to_space_id()
    data_server.state.register(owner, alice, {"data": DATA_WRITE})
    old_head = data_server.state.messages[-1].message_hash
    data_server.state.add(f"auth/users/{uid(alice)}", b"", owner)

    alice_space = make_data_space(data_server, alice, space_id=sid)  # writes with the sync kvdata helper
    kvdata.set_data(alice_space.client, sid, "notes/a", b"x", uid(alice), alice.private_key, state_head=old_head)
    assert await call(make_data_space(data_server, owner, space_id=sid, cls=cls).get_plaintext_data("notes/a")) == b"x"


def _pruned_store(tmp_path, owner, messages):
    """A local store holding only some state messages, as if the oldest were deleted."""
    store = LocalMessageStore(tmp_path / "pruned.db")
    store.put_messages(owner.to_space_id(), messages)
    return store


@both_classes
async def test_fork_detected_with_gaps_in_the_local_store(server, owner, tmp_path, cls):
    """The cache can't seed the replay, but its newest message must still be in the server's chain."""
    sid = owner.to_space_id()
    seen = StateChain(sid)
    for p in ("a", "b", "c"):
        seen.set_json(f"profiles/{p}", 1, owner)
    store = _pruned_store(tmp_path, owner, seen.messages[1:])  # oldest pruned

    rewritten = StateChain(sid)
    rewritten.messages = seen.messages[:2]
    rewritten.add("profiles/other", b"1", owner)  # replaces the third message
    server.routes["topics/state/messages"] = rewritten
    with pytest.raises(ChainError, match="seen earlier"):
        await call(make_space(server, owner, local_store=store, cls=cls).sync_state())


@both_classes
async def test_gaps_in_the_local_store_are_fine_with_an_honest_server(server, owner, tmp_path, cls):
    state = StateChain(owner.to_space_id())
    for p in ("a", "b", "c"):
        state.set_json(f"profiles/{p}", 1, owner)
    store = _pruned_store(tmp_path, owner, state.messages[1:])
    server.routes["topics/state/messages"] = state
    assert (await call(make_space(server, owner, local_store=store, cls=cls).sync_state())).head == state.messages[-1].message_hash


# ------------------------------------------------------------------
# M4: tool expiry and STATE-visible use limits
# ------------------------------------------------------------------


def _register_tool(state, owner, tool, **definition):
    tool_id = tid(tool)
    state.set_json(
        f"auth/tools/{tool_id}",
        {"enabled": True, "tool_id": tool_id, **definition},
        owner,
    )
    state.set_json(
        f"auth/tools/{tool_id}/rights/profiles",
        {"op": "write", "path": "state/profiles/{...}"},
        owner,
    )


@both_classes
async def test_m4_tool_state_write_limit_is_incremental(space, state, owner, cls):
    tool = generate_keypair()
    _register_tool(state, owner, tool, use_limit=2)

    state.set_json("profiles/a", 1, tool, as_tool=True)
    await call(space.sync_state())
    state.set_json("profiles/b", 2, tool, as_tool=True)
    assert (await call(space.sync_state())).head == state.messages[-1].message_hash

    state.set_json("profiles/c", 3, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="exceeded use limit"):
        await call(space.sync_state())


@both_classes
async def test_m4_tool_limit_counts_deletes_and_survives_recreation(space, state, owner, cls):
    tool = generate_keypair()
    tool_id = tid(tool)
    _register_tool(state, owner, tool, use_limit=1)
    state.set_json("profiles/a", 1, tool, as_tool=True)
    await call(space.sync_state())

    state.add(f"auth/tools/{tool_id}", b"", owner)
    _register_tool(state, owner, tool, use_limit=1)
    state.set_json("profiles/b", 2, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="exceeded use limit"):
        await call(space.sync_state())


@both_classes
async def test_m4_tool_delete_consumes_a_use(space, state, owner, cls):
    tool = generate_keypair()
    _register_tool(state, owner, tool, use_limit=1)

    state.add("profiles/a", b"", tool, as_tool=True)
    await call(space.sync_state())
    state.set_json("profiles/b", 2, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="exceeded use limit"):
        await call(space.sync_state())


@both_classes
async def test_m4_tool_expiry_boundary_uses_the_event_timestamp(space, state, owner, cls):
    tool = generate_keypair()
    # Registration is 100 and its capability is 101.
    _register_tool(state, owner, tool, expires_at=102)

    state.set_json("profiles/at-boundary", 1, tool, as_tool=True)  # 102: valid
    await call(space.sync_state())
    state.set_json("profiles/expired", 2, tool, as_tool=True)  # 103: rejected
    with pytest.raises(UnauthorizedWriteError, match="expired"):
        await call(space.sync_state())


@both_classes
async def test_m4_zero_limit_rejects_the_first_tool_state_write(space, state, owner, cls):
    tool = generate_keypair()
    _register_tool(state, owner, tool, use_limit=0)
    await call(space.sync_state())

    state.set_json("profiles/x", 1, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="exceeded use limit"):
        await call(space.sync_state())


@both_classes
async def test_m4_explicit_null_limits_are_unrestricted(space, state, owner, cls):
    tool = generate_keypair()
    _register_tool(state, owner, tool, use_limit=None, expires_at=None)

    state.set_json("profiles/a", 1, tool, as_tool=True)
    state.set_json("profiles/b", 2, tool, as_tool=True)
    replay = await call(space.sync_state())
    assert replay.head == state.messages[-1].message_hash
    assert replay._tool_state_write_positions.get(tid(tool), []) == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("use_limit", -1),
        ("use_limit", 1.5),
        ("use_limit", "2"),
        ("use_limit", True),
        ("use_limit", []),
        ("use_limit", 2**53),
        ("expires_at", "soon"),
        ("expires_at", True),
        ("expires_at", []),
        ("expires_at", float("nan")),
        ("expires_at", float("inf")),
        ("expires_at", float("-inf")),
        ("expires_at", 2**53),
        pytest.param("expires_at", 10**1000, id="expires_at-huge-int"),
    ],
)
@both_classes
async def test_m4_malformed_tool_limits_fail_closed(space, state, owner, cls, field, value):
    tool = generate_keypair()
    _register_tool(state, owner, tool, **{field: value})
    await call(space.sync_state())  # The admin's registration itself is valid.

    state.set_json("profiles/x", 1, tool, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="invalid tool definition"):
        await call(space.sync_state())


@pytest.mark.parametrize("pruned", [False, True], ids=["full-cache", "pruned-cache"])
@both_classes
async def test_m4_limit_is_reconstructed_after_restart(server, owner, tmp_path, cls, pruned):
    state = StateChain(owner.to_space_id())
    server.routes["topics/state/messages"] = state
    tool = generate_keypair()
    _register_tool(state, owner, tool, use_limit=1)
    state.set_json("profiles/a", 1, tool, as_tool=True)
    store_path = tmp_path / "m4.db"
    await call(make_space(server, owner, local_store=LocalMessageStore(store_path), cls=cls).sync_state())

    if pruned:
        store_path = tmp_path / "m4-pruned.db"
        store = LocalMessageStore(store_path)
        store.put_messages(owner.to_space_id(), state.messages[1:])

    state.set_json("profiles/b", 2, tool, as_tool=True)
    fresh = make_space(server, owner, local_store=LocalMessageStore(store_path), cls=cls)
    with pytest.raises(UnauthorizedWriteError, match="exceeded use limit"):
        await call(fresh.sync_state())


def test_m4_replay_copy_isolates_tool_usage(owner):
    tool = generate_keypair()
    state = StateChain(owner.to_space_id())
    _register_tool(state, owner, tool, use_limit=1)
    state.set_json("profiles/a", 1, tool, as_tool=True)
    replay = StateReplay(owner.to_space_id())
    for msg in state.messages:
        replay.apply(msg)
    candidate = replay.copy()
    tool_id = tid(tool)

    assert candidate._tool_state_write_positions is not replay._tool_state_write_positions
    assert candidate._tool_state_write_positions[tool_id] is not replay._tool_state_write_positions[tool_id]

    head = replay.head
    ts = replay.head_timestamp + 1
    over_limit = make_msg(
        owner.to_space_id(), "state", "profiles/over", head, b"2", tool,
        ts=ts, as_tool=True, state_head=head,
    )
    with pytest.raises(UnauthorizedWriteError, match="exceeded use limit"):
        candidate.apply(over_limit)
    assert candidate.head == head
    assert len(candidate._tool_state_write_positions[tool_id]) == 1

    registration = json.dumps({"enabled": True, "tool_id": tool_id, "use_limit": 2}).encode()
    raised = make_msg(
        owner.to_space_id(), "state", f"auth/tools/{tool_id}", head, registration, owner,
        ts=ts, state_head=head,
    )
    candidate.apply(raised)
    accepted = make_msg(
        owner.to_space_id(), "state", "profiles/accepted", raised.message_hash, b"2", tool,
        ts=ts + 1, as_tool=True, state_head=raised.message_hash,
    )
    candidate.apply(accepted)
    assert len(candidate._tool_state_write_positions[tool_id]) == 2
    assert len(replay._tool_state_write_positions[tool_id]) == 1
    assert replay.head == head


def test_m4_off_state_authorization_does_not_consume_state_usage(owner):
    tool = generate_keypair()
    state = StateChain(owner.to_space_id())
    _register_tool(state, owner, tool, use_limit=1)
    tool_id = tid(tool)
    state.set_json(
        f"auth/tools/{tool_id}/rights/chat",
        {"op": "write", "path": "topics/chat/{...}"},
        owner,
    )
    replay = StateReplay(owner.to_space_id())
    for msg in state.messages:
        replay.apply(msg)
    head = replay.head
    chat = make_msg(
        owner.to_space_id(), "chat", "chat.text", None, b"hi", tool,
        ts=500, as_tool=True, state_head=head,
    )

    authorize_message(replay, chat)
    authorize_message(replay, chat)
    assert replay._tool_state_write_positions.get(tool_id, []) == []

    state_write = make_msg(
        owner.to_space_id(), "state", "profiles/a", head, b"1", tool,
        ts=501, as_tool=True, state_head=head,
    )
    replay.apply(state_write)
    assert len(replay._tool_state_write_positions[tool_id]) == 1

