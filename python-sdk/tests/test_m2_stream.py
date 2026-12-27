"""Sync/async parity for client-lifetime stream heads and live watermarks."""

import dataclasses

import pytest

from reeeductio import ChainError, SignatureError, UnauthorizedWriteError, ValidationError
from reeeductio.client import AsyncSpace
from reeeductio.crypto import generate_keypair
from reeeductio.local_store import LocalMessageStore
from reeeductio.models import Message
from reeeductio.streaming import LiveWatermark

from .parity import both_classes, call
from .test_message_verification import (  # noqa: F401
    FakeServer,
    StateChain,
    _patch_clients,
    chain,
    make_msg,
    make_space,
)


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def owner():
    return generate_keypair()


def install_stream(monkeypatch, space, batches, before_yield=None):
    """Script raw connections and capture the reused client-lifetime state."""
    states = []
    original_factory = space._new_stream_state

    if isinstance(space, AsyncSpace):
        async def factory():
            state = await original_factory()
            states.append(state)
            return state
    else:
        def factory():
            state = original_factory()
            states.append(state)
            return state

    monkeypatch.setattr(space, "_new_stream_state", factory)
    calls = 0

    def next_batch():
        nonlocal calls
        assert calls < len(batches), "unexpected reconnect"
        batch = batches[calls]
        calls += 1
        return batch

    def raw(msg):
        return dataclasses.asdict(msg) if isinstance(msg, Message) else msg

    if isinstance(space, AsyncSpace):
        async def fake_stream(self, include_pings=False):
            for msg in next_batch():
                if before_yield is not None:
                    before_yield(msg)
                yield raw(msg)

        monkeypatch.setattr(AsyncSpace, "stream", fake_stream)
    else:
        def fake_stream(self, include_pings=False):
            for msg in next_batch():
                if before_yield is not None:
                    before_yield(msg)
                yield raw(msg)

        monkeypatch.setattr(type(space), "stream", fake_stream)
    return states


async def drain(space):
    received = []
    try:
        if isinstance(space, AsyncSpace):
            async for msg in space.stream_messages():
                received.append(msg)
        else:
            for msg in space.stream_messages():
                received.append(msg)
    except Exception as e:
        return received, e
    return received, None


def live_space(server, owner, cls, store=None):
    space = make_space(server, owner, cls=cls, local_store=store)
    server.routes["topics/state/messages"] = StateChain(space.space_id)
    return space


@both_classes
async def test_cross_topic_watermark_accepts_then_rejects_without_commit(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "mark.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    first = make_msg(sid, "topic-a", "chat.text", None, b"a", owner, ts=1000)
    second = make_msg(sid, "topic-b", "chat.text", None, b"b", owner, ts=1001)
    older = make_msg(sid, "topic-c", "chat.text", None, b"c", owner, ts=999)
    states = install_stream(monkeypatch, space, [[first, second, older]])

    got, err = await drain(space)

    assert [m.message_hash for m in got] == [first.message_hash, second.message_hash]
    assert isinstance(err, ChainError) and "high-water mark" in str(err)
    assert states[0].watermark.maximum == 1001
    assert store.get_head(sid, "topic-a").message_hash == first.message_hash
    assert store.get_head(sid, "topic-b").message_hash == second.message_hash
    assert store.get_head(sid, "topic-c") is None
    assert store.get_message(sid, "topic-c", older.message_hash) is None
    assert set(states[0].heads) == {"topic-a", "topic-b"}


@both_classes
@pytest.mark.parametrize("invalid_kind", ["signature", "authorization"])
async def test_invalid_far_future_regular_message_advances_nothing(
    server, owner, tmp_path, monkeypatch, cls, invalid_kind
):
    store = LocalMessageStore(tmp_path / "invalid.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    first = make_msg(sid, "chat", "chat.text", None, b"ok", owner, ts=1000)
    if invalid_kind == "signature":
        bad = make_msg(
            sid, "chat", "chat.text", first.message_hash, b"bad", owner,
            ts=999_999, signer=generate_keypair(),
        )
        expected = SignatureError
    else:
        bad = make_msg(
            sid, "chat", "chat.text", first.message_hash, b"bad", generate_keypair(), ts=999_999,
        )
        expected = UnauthorizedWriteError
    states = install_stream(monkeypatch, space, [[first, bad]])

    got, err = await drain(space)

    assert [m.message_hash for m in got] == [first.message_hash]
    assert isinstance(err, expected)
    assert states[0].watermark.maximum == 1000
    assert states[0].heads["chat"].message_hash == first.message_hash
    assert store.get_head(sid, "chat").message_hash == first.message_hash
    assert store.get_message(sid, "chat", bad.message_hash) is None


@both_classes
async def test_unauthorized_far_future_state_does_not_commit_staged_replay(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "state.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    first = make_msg(sid, "chat", "chat.text", None, b"ok", owner, ts=1000)
    bad_state = make_msg(
        sid, "state", "profiles/bad", None, b"1", generate_keypair(), ts=999_999,
    )

    def before_yield(msg):
        if msg is bad_state:
            server.routes["topics/state/messages"] = [bad_state]

    states = install_stream(monkeypatch, space, [[first, bad_state]], before_yield)
    got, err = await drain(space)

    assert [m.message_hash for m in got] == [first.message_hash]
    assert isinstance(err, UnauthorizedWriteError)
    assert states[0].watermark.maximum == 1000
    assert space._state_replay.head is None
    assert store.get_head(sid, "state") is None
    assert store.get_head(sid, "chat").message_hash == first.message_hash
    assert store.count_messages(sid) == 1


@both_classes
async def test_accepted_state_advances_mark_and_rejected_regular_advances_nothing(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "state-mark.db")
    space = make_space(server, owner, cls=cls, local_store=store)
    sid = space.space_id
    state = StateChain(sid)
    state_msg = state.set_json("profiles/a", 1, owner)
    state_msg.server_timestamp = 2000
    server.routes["topics/state/messages"] = state
    older = make_msg(sid, "chat", "chat.text", None, b"old", owner, ts=1999)
    states = install_stream(monkeypatch, space, [[state_msg, older]])

    got, err = await drain(space)

    assert [m.message_hash for m in got] == [state_msg.message_hash]
    assert isinstance(err, ChainError) and "high-water mark" in str(err)
    assert states[0].watermark.maximum == 2000
    assert space._state_replay.head == state_msg.message_hash
    assert store.get_head(sid, "state").message_hash == state_msg.message_hash
    assert store.get_head(sid, "chat") is None
    assert store.get_message(sid, "chat", older.message_hash) is None


@both_classes
async def test_old_live_state_is_rejected_without_state_cache_or_mark_advancement(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "old-state.db")
    space = make_space(server, owner, cls=cls, local_store=store)
    sid = space.space_id
    state = StateChain(sid)
    committed = state.set_json("profiles/committed", 1, owner)
    server.routes["topics/state/messages"] = state
    newer = make_msg(
        sid, "chat", "chat.text", None, b"new", owner, ts=2000, state_head=committed.message_hash
    )
    old = make_msg(
        sid, "state", "profiles/old", committed.message_hash, b"2", owner,
        ts=1500, state_head=committed.message_hash,
    )

    def raw_stream(self, include_pings=False):
        yield dataclasses.asdict(newer)
        # Hide the valid old extension during the newer message's sync. Publish
        # it only for the second live arrival, below the established mark (2000).
        state.messages.append(old)
        yield dataclasses.asdict(old)

    if isinstance(space, AsyncSpace):
        async def async_raw_stream(self, include_pings=False):
            yield dataclasses.asdict(newer)
            state.messages.append(old)
            yield dataclasses.asdict(old)

        monkeypatch.setattr(AsyncSpace, "stream", async_raw_stream)
    else:
        monkeypatch.setattr(type(space), "stream", raw_stream)

    got, err = await drain(space)

    assert [m.message_hash for m in got] == [newer.message_hash]
    assert isinstance(err, ChainError) and "high-water mark" in str(err)
    assert space._stream_state.watermark.maximum == 2000
    assert space._state_replay.head == committed.message_hash
    assert store.get_head(sid, "state").message_hash == committed.message_hash
    assert store.get_message(sid, "state", old.message_hash) is None
    assert space._state_replay.get_message(old.message_hash) is None


@both_classes
async def test_reconnect_resets_only_watermark_after_verified_sync(server, owner, monkeypatch, cls):
    space = live_space(server, owner, cls)
    sid = space.space_id
    first = make_msg(sid, "topic-a", "chat.text", None, b"a", owner, ts=1000)
    older_on_new_connection = make_msg(sid, "topic-b", "chat.text", None, b"b", owner, ts=999)
    states = install_stream(monkeypatch, space, [[first], [older_on_new_connection]])

    got_first, err_first = await drain(space)
    assert err_first is None
    assert states[0].watermark.maximum == 1000
    assert states[0].heads["topic-a"].message_hash == first.message_hash

    got_second, err_second = await drain(space)

    assert err_first is None and err_second is None
    assert [m.message_hash for m in got_first] == [first.message_hash]
    assert [m.message_hash for m in got_second] == [older_on_new_connection.message_hash]
    assert len(states) == 2 and states[0] is states[1]
    assert states[0].watermark.maximum == 999
    assert states[0].heads["topic-a"].message_hash == first.message_hash
    assert states[0].heads["topic-b"].message_hash == older_on_new_connection.message_hash


@both_classes
async def test_gap_fill_and_rest_history_are_exempt_from_live_mark(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "gap.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    b0, b1, b2 = chain(sid, "topic-b", owner, 3, start_ts=1000)
    b2.server_timestamp = 2001
    first = make_msg(sid, "topic-a", "chat.text", None, b"a", owner, ts=2000)
    store.put_message(sid, b0)
    server.routes[f"topics/topic-b/messages/{b1.message_hash}"] = b1
    states = install_stream(monkeypatch, space, [[first, b2]])

    got, err = await drain(space)

    assert err is None
    # b1 is older than the preceding mark (2000), but is a REST gap fill.
    assert [m.message_hash for m in got] == [first.message_hash, b1.message_hash, b2.message_hash]
    assert states[0].watermark.maximum == 2001
    assert store.get_head(sid, "topic-b").message_hash == b2.message_hash

    ancient = make_msg(sid, "topic-c", "chat.text", None, b"old", owner, ts=1)
    server.routes["topics/topic-c/messages"] = [ancient]
    assert await call(space.get_messages("topic-c", use_cache=False)) == [ancient]
    assert states[0].watermark.maximum == 2001


@both_classes
async def test_duplicate_with_tampered_far_future_timestamp_advances_nothing(
    server, owner, monkeypatch, cls
):
    space = live_space(server, owner, cls)
    sid = space.space_id
    first = make_msg(sid, "chat", "chat.text", None, b"ok", owner, ts=1000)
    tampered = dataclasses.replace(first, server_timestamp=999_999)
    states = install_stream(monkeypatch, space, [[first, tampered]])

    got, err = await drain(space)

    assert [m.message_hash for m in got] == [first.message_hash]
    assert isinstance(err, ChainError) and "changed the timestamp" in str(err)
    assert states[0].watermark.maximum == 1000
    assert states[0].heads["chat"].server_timestamp == 1000


@both_classes
@pytest.mark.parametrize("field", ["prev_hash", "state_head"])
async def test_missing_anchor_terminates_stream_without_advancing_mark(
    server, owner, tmp_path, monkeypatch, cls, field
):
    store = LocalMessageStore(tmp_path / "missing.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    first = make_msg(sid, "chat", "chat.text", None, b"ok", owner, ts=1000)
    bad = make_msg(sid, "chat", "chat.text", first.message_hash, b"bad", owner, ts=999_999)
    raw = dataclasses.asdict(bad)
    del raw[field]
    states = install_stream(monkeypatch, space, [[first, raw]])

    got, err = await drain(space)

    assert [m.message_hash for m in got] == [first.message_hash]
    assert isinstance(err, ValidationError)
    assert states[0].watermark.maximum == 1000
    assert store.get_head(sid, "chat").message_hash == first.message_hash
    assert store.get_message(sid, "chat", bad.message_hash) is None


def test_watermark_rejection_does_not_advance(owner):
    mark = LiveWatermark()
    newer = make_msg(owner.to_space_id(), "topic-a", "chat.text", None, b"a", owner, ts=1000)
    older = make_msg(owner.to_space_id(), "topic-b", "chat.text", None, b"b", owner, ts=999)
    mark.check(newer)
    mark.advance(newer)
    with pytest.raises(ChainError):
        mark.check(older)
    assert mark.maximum == 1000
    mark.reset()
    assert mark.maximum is None
