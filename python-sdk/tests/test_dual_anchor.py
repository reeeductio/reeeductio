"""Reconcile durable topic heads with newer Space-lifetime anchors."""

import asyncio
import dataclasses

import pytest

from reeeductio import ChainError
from reeeductio.client import AsyncSpace
from reeeductio.crypto import generate_keypair
from reeeductio.local_store import ChainHead, LocalMessageStore

from .parity import both_classes, call
from .test_m2_stream import drain, install_stream, live_space
from .test_message_verification import (  # noqa: F401
    FakeServer,
    _patch_clients,
    chain,
    make_msg,
)


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def owner():
    return generate_keypair()


def serve_by_hash(server, topic_id, *messages):
    for msg in messages:
        server.routes[f"topics/{topic_id}/messages/{msg.message_hash}"] = msg


def anchors(space, store, topic_id="chat"):
    return store.get_head(space.space_id, topic_id), space._stream_state.heads.get(topic_id)


@both_classes
async def test_space_only_head_preserves_historical_reads_without_caching(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "space-only.db")
    space = live_space(server, owner, cls, store)
    m0, m1, m2 = chain(space.space_id, "chat", owner, 3, start_ts=1000)
    install_stream(monkeypatch, space, [[m2]])

    got, err = await drain(space)
    assert err is None and got == [m2]
    assert anchors(space, store) == (None, ChainHead(m2.message_hash, m2.server_timestamp))

    server.routes["topics/chat/messages"] = [m0, m1]
    serve_by_hash(server, "chat", m2)
    historical = await call(space.get_messages("chat", from_timestamp=1000, to_timestamp=1001))

    assert historical == [m0, m1]
    assert anchors(space, store) == (None, ChainHead(m2.message_hash, m2.server_timestamp))
    assert store.get_message(space.space_id, "chat", m1.message_hash) is None


@both_classes
async def test_reconnect_rejects_old_anchor_fork_then_advances_both_heads(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "reconnect.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    m0, m1, m2 = chain(sid, "chat", owner, 3, start_ts=1000)
    fork = make_msg(sid, "chat", "chat.text", m1.message_hash, b"fork", owner, ts=3000)
    m3 = make_msg(sid, "chat", "chat.text", m2.message_hash, b"m3", owner, ts=1003)
    install_stream(monkeypatch, space, [[m2], [fork], [m3]])
    serve_by_hash(server, "chat", m2)

    got, err = await drain(space)
    assert err is None and got == [m2]
    assert anchors(space, store) == (None, ChainHead(m2.message_hash, m2.server_timestamp))

    # A Space-only historical read is intentionally noncacheable. Seed the
    # legacy divergent state produced before that guard, with durable m1 and
    # verified Space m2, to exercise reconnect reconciliation itself.
    server.routes["topics/chat/messages"] = [m0, m1]
    assert await call(space.get_messages("chat", from_timestamp=1000, to_timestamp=1001)) == [m0, m1]
    store.put_messages(sid, [m0, m1])
    assert anchors(space, store) == (
        ChainHead(m1.message_hash, m1.server_timestamp),
        ChainHead(m2.message_hash, m2.server_timestamp),
    )

    got, err = await drain(space)
    assert got == [] and isinstance(err, ChainError)
    assert anchors(space, store) == (
        ChainHead(m1.message_hash, m1.server_timestamp),
        ChainHead(m2.message_hash, m2.server_timestamp),
    )
    assert store.get_message(sid, "chat", fork.message_hash) is None
    assert store.get_message(sid, "chat", m2.message_hash) is None

    got, err = await drain(space)
    assert err is None and [m.message_hash for m in got] == [m2.message_hash, m3.message_hash]
    assert anchors(space, store) == (
        ChainHead(m3.message_hash, m3.server_timestamp),
        ChainHead(m3.message_hash, m3.server_timestamp),
    )


@both_classes
async def test_historical_read_rejects_old_anchor_fork_without_mutation(
    server, owner, tmp_path, cls
):
    store = LocalMessageStore(tmp_path / "historical.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    m0, m1, m2 = chain(sid, "chat", owner, 3, start_ts=1000)
    fork = make_msg(sid, "chat", "chat.text", m1.message_hash, b"fork", owner, ts=3000)
    m3 = make_msg(sid, "chat", "chat.text", m2.message_hash, b"m3", owner, ts=1003)
    store.put_messages(sid, [m0, m1])
    space._stream_state.heads["chat"] = ChainHead(m2.message_hash, m2.server_timestamp)
    serve_by_hash(server, "chat", m2)

    server.routes["topics/chat/messages"] = [fork]
    with pytest.raises(ChainError):
        await call(space.get_messages("chat"))
    assert anchors(space, store) == (
        ChainHead(m1.message_hash, m1.server_timestamp),
        ChainHead(m2.message_hash, m2.server_timestamp),
    )
    assert store.get_message(sid, "chat", fork.message_hash) is None
    assert store.get_message(sid, "chat", m2.message_hash) is None

    server.routes["topics/chat/messages"] = [m2, m3]
    got = await call(space.get_messages("chat"))
    assert [m.message_hash for m in got] == [m0.message_hash, m1.message_hash, m2.message_hash, m3.message_hash]
    assert anchors(space, store) == (
        ChainHead(m3.message_hash, m3.server_timestamp),
        ChainHead(m3.message_hash, m3.server_timestamp),
    )


@both_classes
async def test_single_message_read_rejects_old_anchor_fork_without_mutation(
    server, owner, tmp_path, cls
):
    store = LocalMessageStore(tmp_path / "single.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    m0, m1, m2 = chain(sid, "chat", owner, 3, start_ts=1000)
    fork = make_msg(sid, "chat", "chat.text", m1.message_hash, b"fork", owner, ts=3000)
    m3 = make_msg(sid, "chat", "chat.text", m2.message_hash, b"m3", owner, ts=1003)
    store.put_messages(sid, [m0, m1])
    space._stream_state.heads["chat"] = ChainHead(m2.message_hash, m2.server_timestamp)
    serve_by_hash(server, "chat", m2, fork, m3)

    with pytest.raises(ChainError):
        await call(space.get_message("chat", fork.message_hash))
    assert anchors(space, store) == (
        ChainHead(m1.message_hash, m1.server_timestamp),
        ChainHead(m2.message_hash, m2.server_timestamp),
    )
    assert store.get_message(sid, "chat", fork.message_hash) is None
    assert store.get_message(sid, "chat", m2.message_hash) is None

    assert await call(space.get_message("chat", m3.message_hash)) == m3
    assert anchors(space, store) == (
        ChainHead(m3.message_hash, m3.server_timestamp),
        ChainHead(m3.message_hash, m3.server_timestamp),
    )
    assert store.get_message(sid, "chat", fork.message_hash) is None


@both_classes
async def test_reverse_ancestry_advances_space_to_durable_then_incoming(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "reverse.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    m0, m1, m2 = chain(sid, "chat", owner, 3, start_ts=1000)
    m3 = make_msg(sid, "chat", "chat.text", m2.message_hash, b"m3", owner, ts=1003)
    store.put_messages(sid, [m0, m1, m2])
    space._stream_state.heads["chat"] = ChainHead(m1.message_hash, m1.server_timestamp)
    install_stream(monkeypatch, space, [[m3]])

    got, err = await drain(space)

    assert err is None and [m.message_hash for m in got] == [m2.message_hash, m3.message_hash]
    assert anchors(space, store) == (
        ChainHead(m3.message_hash, m3.server_timestamp),
        ChainHead(m3.message_hash, m3.server_timestamp),
    )


@both_classes
@pytest.mark.parametrize("corruption", ["equal-timestamp", "changed-timestamp", "missing-newer"])
async def test_invalid_dual_anchors_fail_before_any_mutation(
    server, owner, tmp_path, monkeypatch, cls, corruption
):
    store = LocalMessageStore(tmp_path / f"{corruption}.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    m0, m1, m2 = chain(sid, "chat", owner, 3, start_ts=1000)
    m3 = make_msg(sid, "chat", "chat.text", m2.message_hash, b"m3", owner, ts=1003)
    store.put_messages(sid, [m0, m1])
    if corruption == "equal-timestamp":
        other = make_msg(sid, "chat", "chat.text", m0.message_hash, b"other", owner, ts=m1.server_timestamp)
        space_head = ChainHead(other.message_hash, other.server_timestamp)
    elif corruption == "changed-timestamp":
        space_head = ChainHead(m1.message_hash, m1.server_timestamp + 1)
    else:
        space_head = ChainHead(m2.message_hash, m2.server_timestamp)
    space._stream_state.heads["chat"] = space_head
    before = anchors(space, store)
    install_stream(monkeypatch, space, [[m3]])

    got, err = await drain(space)

    assert got == [] and isinstance(err, ChainError)
    assert anchors(space, store) == before
    assert store.get_message(sid, "chat", m3.message_hash) is None


@pytest.mark.asyncio
async def test_deferred_historical_read_and_stream_are_serialized(server, owner, tmp_path, monkeypatch):
    store = LocalMessageStore(tmp_path / "deferred.db")
    space = live_space(server, owner, AsyncSpace, store)
    sid = space.space_id
    m0, m1, m2 = chain(sid, "chat", owner, 3, start_ts=1000)
    fork = make_msg(sid, "chat", "chat.text", m1.message_hash, b"fork", owner, ts=3000)
    m3 = make_msg(sid, "chat", "chat.text", m2.message_hash, b"m3", owner, ts=1003)
    store.put_messages(sid, [m0, m1])
    space._stream_state.heads["chat"] = ChainHead(m2.message_hash, m2.server_timestamp)
    server.routes["topics/chat/messages"] = [m2, m3]
    serve_by_hash(server, "chat", m2)

    fetch_started = asyncio.Event()
    release_fetch = asyncio.Event()
    original_fetch = space._fetch_message_by_hash

    async def deferred_fetch(topic_id, message_hash):
        if message_hash == m2.message_hash:
            fetch_started.set()
            await release_fetch.wait()
        return await original_fetch(topic_id, message_hash)

    monkeypatch.setattr(space, "_fetch_message_by_hash", deferred_fetch)
    raw_started = asyncio.Event()

    async def fake_stream(self, include_pings=False):
        raw_started.set()
        yield dataclasses.asdict(fork)

    monkeypatch.setattr(AsyncSpace, "stream", fake_stream)
    historical_task = asyncio.create_task(space.get_messages("chat"))
    await asyncio.wait_for(fetch_started.wait(), timeout=1)
    stream = space.stream_messages()
    stream_task = asyncio.create_task(anext(stream))
    await asyncio.sleep(0.05)
    assert not raw_started.is_set()

    release_fetch.set()
    historical = await asyncio.wait_for(historical_task, timeout=1)
    assert historical[-1] == m3
    with pytest.raises(ChainError):
        await asyncio.wait_for(stream_task, timeout=1)
    assert raw_started.is_set()
    assert anchors(space, store) == (
        ChainHead(m3.message_hash, m3.server_timestamp),
        ChainHead(m3.message_hash, m3.server_timestamp),
    )
    await stream.aclose()
