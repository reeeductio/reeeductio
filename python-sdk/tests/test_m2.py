"""M2 signed state anchors, canonical wire validation, and cache persistence."""

import dataclasses
import sqlite3

import httpx
import pytest

import reeeductio.state as state_helpers
from reeeductio import ChainError, ValidationError
from reeeductio.crypto import encode_base64, generate_keypair
from reeeductio.local_store import LocalMessageStore
from reeeductio.messages import (
    compute_message_hash,
    post_message,
    validate_message_chain,
    validate_message_chain_with_anchor,
    verify_message,
    verify_message_hash,
)
from reeeductio.replay import StateReplay, authorize_message
from reeeductio import topic_cache

from .parity import both_classes, call
from .test_message_verification import (  # noqa: F401
    FakeServer,
    StateChain,
    _patch_clients,
    chain,
    make_msg,
    make_space,
)

VALID_ANCHOR = "MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY"
WRONG_ID_TYPE = "UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
CHAT_WRITE = {"op": "write", "path": "topics/chat/{...}"}


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def owner():
    return generate_keypair()


@pytest.mark.parametrize("field", ["prev_hash", "state_head"])
@both_classes
async def test_missing_required_nullable_anchor_is_rejected(server, owner, field, cls):
    space = make_space(server, owner, cls=cls)
    msg = make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner)
    raw = dataclasses.asdict(msg)
    del raw[field]
    server.routes["topics/chat/messages"] = {"messages": [raw]}

    with pytest.raises(ValidationError):
        await call(space.get_messages("chat", use_cache=False))


@pytest.mark.parametrize("field", ["prev_hash", "state_head"])
@pytest.mark.parametrize(
    "value",
    ["", "not base64!", WRONG_ID_TYPE, VALID_ANCHOR + "=", 0, [], {}],
)
def test_hash_helper_never_coerces_malformed_anchors_to_null(owner, field, value):
    anchors = {"prev_hash": None, "state_head": None}
    anchors[field] = value
    with pytest.raises(ValueError):
        compute_message_hash(
            owner.to_space_id(), "chat", "chat.text", anchors["prev_hash"],
            "aGk=", owner.to_user_id(), anchors["state_head"],
        )


def test_post_rejects_state_anchor_mismatch_before_network(owner):
    called = False

    def handler(request):
        nonlocal called
        called = True
        return httpx.Response(500)

    client = httpx.Client(base_url="http://fake", transport=httpx.MockTransport(handler))
    with pytest.raises(ChainError, match="state_head == prev_hash"):
        post_message(
            client, owner.to_space_id(), "state", "profiles/a", b"x", None,
            owner.to_user_id(), owner.private_key, VALID_ANCHOR,
        )
    assert not called


def test_correctly_hashed_state_mismatch_fails_every_direct_validator(owner):
    sid = owner.to_space_id()
    genesis = make_msg(sid, "state", "profiles/a", None, b"1", owner, ts=100)
    mismatched = make_msg(
        sid, "state", "profiles/b", genesis.message_hash, b"2", owner,
        ts=101, state_head=None,
    )
    assert mismatched.state_head != mismatched.prev_hash
    assert verify_message_hash(sid, mismatched)

    with pytest.raises(ChainError, match="state_head == prev_hash"):
        verify_message(sid, mismatched)
    assert not validate_message_chain(sid, [genesis, mismatched])
    assert not validate_message_chain_with_anchor(sid, [mismatched], genesis.message_hash)
    with pytest.raises(ChainError, match="state_head == prev_hash"):
        topic_cache.check_chain([genesis, mismatched], "state")

    replay = StateReplay(sid)
    replay.apply(genesis)
    with pytest.raises(ChainError, match="state_head == prev_hash"):
        replay.apply(mismatched)
    assert replay.head == genesis.message_hash


@pytest.mark.parametrize("field", ["prev_hash", "state_head"])
@pytest.mark.parametrize(
    "value",
    ["", "not base64!", WRONG_ID_TYPE, VALID_ANCHOR + "=", 0, [], {}],
)
def test_chain_validators_return_false_for_malformed_anchors(owner, field, value):
    sid = owner.to_space_id()
    first = make_msg(sid, "chat", "chat.text", None, b"first", owner, ts=1)
    second = make_msg(sid, "chat", "chat.text", first.message_hash, b"second", owner, ts=2)
    assert validate_message_chain(sid, [first, second])
    assert validate_message_chain_with_anchor(sid, [second], first.message_hash)

    malformed = dataclasses.replace(second, **{field: value})
    assert not validate_message_chain(sid, [first, malformed])
    assert not validate_message_chain_with_anchor(sid, [malformed], first.message_hash)


@pytest.mark.parametrize(
    "anchor_hash",
    ["", "not base64!", WRONG_ID_TYPE, VALID_ANCHOR + "=", 0, [], {}],
)
def test_anchored_chain_validator_rejects_malformed_anchor_even_when_empty(owner, anchor_hash):
    sid = owner.to_space_id()
    assert validate_message_chain_with_anchor(sid, [], None)
    assert validate_message_chain_with_anchor(sid, [], VALID_ANCHOR)
    assert not validate_message_chain_with_anchor(sid, [], anchor_hash)


def test_chain_validators_contain_hash_validation_value_errors(owner, monkeypatch):
    sid = owner.to_space_id()
    msg = make_msg(sid, "chat", "chat.text", None, b"hi", owner)

    def raise_value_error(*args, **kwargs):
        raise ValueError("malformed canonical anchor")

    monkeypatch.setattr("reeeductio.messages.verify_message_hash", raise_value_error)
    assert not validate_message_chain(sid, [msg])
    assert not validate_message_chain_with_anchor(sid, [msg], None)


@both_classes
async def test_valid_historical_anchor_works_for_list_single_and_gap_fill(server, owner, tmp_path, cls):
    sid = owner.to_space_id()
    alice = generate_keypair()
    state = StateChain(sid)
    state.register(owner, alice, {"chat": CHAT_WRITE})
    authorized_head = state.messages[-1].message_hash
    state.add(f"auth/users/{alice.to_user_id()}", b"", owner)
    server.routes["topics/state/messages"] = state

    # These timestamps precede the grant and removal. Only the signed historical
    # anchor selects the authorizing view; expiry is not involved (no expires_at).
    msgs = chain(sid, "chat", alice, 3, start_ts=1, state_head=authorized_head)
    server.routes["topics/chat/messages"] = msgs
    for msg in msgs:
        server.routes[f"topics/chat/messages/{msg.message_hash}"] = msg

    store = LocalMessageStore(tmp_path / "historical.db")
    space = make_space(server, owner, cls=cls, local_store=store)
    assert await call(space.get_messages("chat", use_cache=False)) == msgs
    assert await call(space.get_message("chat", msgs[1].message_hash, use_cache=False)) == msgs[1]

    # Fill m1 by hash while the current state already contains Alice's removal.
    store.put_message(sid, msgs[0])
    server.routes["topics/chat/messages"] = [msgs[2]]
    assert await call(space.get_messages("chat")) == msgs
    assert store.get_message(sid, "chat", msgs[1].message_hash).state_head == authorized_head
    assert store.get_head(sid, "chat").message_hash == msgs[2].message_hash


@both_classes
async def test_unknown_anchor_advances_neither_cache_nor_topic_head(server, owner, tmp_path, cls):
    sid = owner.to_space_id()
    server.routes["topics/state/messages"] = StateChain(sid)
    unknown = make_msg(sid, "chat", "chat.text", None, b"hi", owner, state_head=VALID_ANCHOR)
    server.routes["topics/chat/messages"] = [unknown]
    store = LocalMessageStore(tmp_path / "unknown.db")
    space = make_space(server, owner, cls=cls, local_store=store)

    with pytest.raises(ChainError, match="isn't in the verified state chain"):
        await call(space.get_messages("chat"))
    assert store.count_messages(sid) == 0
    assert store.get_head(sid, "chat") is None


def test_timestamp_tampering_does_not_change_authorization_view(owner):
    sid = owner.to_space_id()
    alice = generate_keypair()
    state = StateChain(sid)
    state.register(owner, alice, {"chat": CHAT_WRITE})
    authorized_head = state.messages[-1].message_hash
    state.add(f"auth/users/{alice.to_user_id()}", b"", owner)
    replay = StateReplay(sid)
    for msg in state.messages:
        replay.apply(msg)

    msg = make_msg(sid, "chat", "chat.text", None, b"hi", alice, ts=1, state_head=authorized_head)
    tampered = dataclasses.replace(msg, server_timestamp=999_999)
    verify_message(sid, tampered)  # server_timestamp remains outside hash/signature
    authorize_message(replay, msg)
    authorize_message(replay, tampered)


@both_classes
async def test_state_history_rejects_timestamp_change_for_verified_hash(server, owner, cls):
    space = make_space(server, owner, cls=cls)
    state = StateChain(space.space_id)
    original = state.set_json("profiles/a", 1, owner)
    server.routes["topics/state/messages"] = state
    server.routes["state"] = [dataclasses.replace(original, server_timestamp=999_999)]

    with pytest.raises(ChainError, match="changed the timestamp"):
        await call(space.get_state_history())
    assert space._state_replay.head == original.message_hash
    assert space._state_replay.head_timestamp == original.server_timestamp


@pytest.mark.parametrize("field", ["data", "signature", "prev_hash", "state_head"])
@both_classes
async def test_state_history_rejects_any_changed_field_without_advancing_replay_or_cache(
    server, owner, tmp_path, monkeypatch, field, cls
):
    store = LocalMessageStore(tmp_path / "history.db")
    space = make_space(server, owner, cls=cls, local_store=store)
    sid = space.space_id
    state = StateChain(sid)
    state.set_json("profiles/a", 1, owner)
    original = state.set_json("profiles/b", 2, owner)
    server.routes["topics/state/messages"] = state
    await call(space.sync_state())

    replay_before = list(space._state_replay.messages)
    replay_head_before = space._state_replay.head
    store_head_before = store.get_head(sid, "state")
    store_rows_before = store.get_messages(sid, "state", limit=100)
    store_count_before = store.count_messages(sid)

    changes = {
        "data": encode_base64(b"tampered"),
        "signature": encode_base64(b"\x00" * 64),
        "prev_hash": None,
        "state_head": None,
    }
    altered = dataclasses.replace(original, **{field: changes[field]})
    assert altered.message_hash == original.message_hash
    assert altered.server_timestamp == original.server_timestamp
    server.routes["state"] = [altered]

    # Isolate the high-level history check: the original replay route remains
    # fully verified, while the altered history object reaches authorize_message.
    monkeypatch.setattr(state_helpers, "verify_message", lambda *args, **kwargs: None)
    with pytest.raises(ChainError) as caught:
        await call(space.get_state_history())
    assert "complete verified state chain entry" in str(caught.value)

    assert space._state_replay.messages == replay_before
    assert space._state_replay.head == replay_head_before
    assert store.get_head(sid, "state") == store_head_before
    assert store.get_messages(sid, "state", limit=100) == store_rows_before
    assert store.count_messages(sid) == store_count_before


def test_local_store_round_trips_null_and_non_null_anchors(owner, tmp_path):
    path = tmp_path / "anchors.db"
    sid = owner.to_space_id()
    anchored = make_msg(sid, "chat", "chat.text", None, b"a", owner, state_head=VALID_ANCHOR)
    null_anchored = make_msg(sid, "other", "chat.text", None, b"b", owner, state_head=None)
    store = LocalMessageStore(path)
    store.put_message(sid, anchored)
    store.put_message(sid, null_anchored)

    reopened = LocalMessageStore(path)
    assert reopened.get_message(sid, "chat", anchored.message_hash).state_head == VALID_ANCHOR
    assert reopened.get_messages(sid, "chat")[0].state_head == VALID_ANCHOR
    assert reopened.get_latest_message(sid, "chat").state_head == VALID_ANCHOR
    assert reopened.get_message(sid, "other", null_anchored.message_hash).state_head is None
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3


def test_schema_v2_rows_are_dropped_not_interpreted_as_null_anchors(tmp_path):
    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as conn:
        conn.execute("""
            CREATE TABLE messages (
                message_hash TEXT PRIMARY KEY, space_id TEXT NOT NULL, topic_id TEXT NOT NULL,
                type TEXT NOT NULL, prev_hash TEXT, data TEXT NOT NULL, sender TEXT NOT NULL,
                signature TEXT NOT NULL, server_timestamp INTEGER NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE heads (
                space_id TEXT NOT NULL, topic_id TEXT NOT NULL, message_hash TEXT NOT NULL,
                server_timestamp INTEGER NOT NULL, PRIMARY KEY (space_id, topic_id)
            )
        """)
        conn.execute(
            "INSERT INTO messages VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("legacy", "s", "chat", "chat.text", None, "", "u", "sig", 1),
        )
        conn.execute("PRAGMA user_version = 2")

    store = LocalMessageStore(path)
    assert store.count_messages() == 0
    with sqlite3.connect(path) as conn:
        assert conn.execute("PRAGMA user_version").fetchone()[0] == 3
        columns = {row[1] for row in conn.execute("PRAGMA table_info(messages)")}
        assert "state_head" in columns
