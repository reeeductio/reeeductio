"""Client-lifetime stream fork anchors, reset ordering, and overlap serialization."""

import asyncio
import dataclasses
import queue
import threading
import time

import pytest

from reeeductio import ChainError
from reeeductio.client import AsyncSpace, Space
from reeeductio.crypto import generate_keypair
from reeeductio.local_store import ChainHead

from .parity import both_classes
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


@both_classes
async def test_no_store_reconnect_rejects_fork_then_accepts_pre_head_extension(
    server, owner, monkeypatch, cls
):
    space = live_space(server, owner, cls)
    sid = space.space_id
    first = make_msg(sid, "chat", "chat.text", None, b"first", owner, ts=1000)
    fork = make_msg(sid, "chat", "chat.text", None, b"fork", owner, ts=5000)
    extension = make_msg(sid, "chat", "chat.text", first.message_hash, b"next", owner, ts=1001)
    states = install_stream(monkeypatch, space, [[first], [fork], [extension]])

    got, err = await drain(space)
    assert err is None and [m.message_hash for m in got] == [first.message_hash]
    assert states[0].heads["chat"].message_hash == first.message_hash
    assert states[0].watermark.maximum == 1000

    got, err = await drain(space)
    assert got == [] and isinstance(err, ChainError)
    assert states[0].heads["chat"].message_hash == first.message_hash
    assert states[0].watermark.maximum is None  # reset succeeded; fork did not advance it

    got, err = await drain(space)
    assert err is None and [m.message_hash for m in got] == [extension.message_hash]
    assert states[0].heads["chat"].message_hash == extension.message_hash
    assert states[0].watermark.maximum == 1001
    assert all(state is states[0] for state in states)


@both_classes
async def test_failed_reconnect_sync_preserves_old_mark_and_heads(server, owner, monkeypatch, cls):
    space = live_space(server, owner, cls)
    first = make_msg(space.space_id, "chat", "chat.text", None, b"first", owner, ts=1000)
    extension = make_msg(
        space.space_id, "chat", "chat.text", first.message_hash, b"next", owner, ts=1001
    )
    states = install_stream(monkeypatch, space, [[first], [extension]])
    got, err = await drain(space)
    assert err is None and len(got) == 1

    # Reconnect holds the Space lock and calls the internal helper directly.
    if cls is AsyncSpace:
        async def fail_sync():
            raise ChainError("reset sync failed")
    else:
        def fail_sync():
            raise ChainError("reset sync failed")
    monkeypatch.setattr(space, "_sync_state_locked", fail_sync)

    got, err = await drain(space)
    assert got == [] and isinstance(err, ChainError)
    assert states[0].watermark.maximum == 1000
    assert states[0].heads["chat"].message_hash == first.message_hash


@pytest.mark.asyncio
async def test_async_overlapping_gap_and_reconnect_are_serialized(server, owner, monkeypatch):
    space = live_space(server, owner, AsyncSpace)
    sid = space.space_id
    m0, m1, m2 = chain(sid, "chat", owner, 3, start_ts=1000)
    fork = make_msg(sid, "chat", "chat.text", m0.message_hash, b"fork", owner, ts=2000)
    state = space._stream_state
    state.heads["chat"] = ChainHead(m0.message_hash, m0.server_timestamp)
    state.watermark.check(m0)
    state.watermark.advance(m0)

    batches = asyncio.Queue()
    await batches.put([m2])
    await batches.put([fork])
    second_raw_started = asyncio.Event()

    async def fake_stream(self, include_pings=False):
        batch = await batches.get()
        if batch[0] is fork:
            second_raw_started.set()
        for msg in batch:
            yield dataclasses.asdict(msg)

    monkeypatch.setattr(AsyncSpace, "stream", fake_stream)
    gap_started = asyncio.Event()
    release_gap = asyncio.Event()
    original_fetch = space._fetch_message_by_hash

    async def deferred_fetch(topic_id, message_hash):
        if message_hash == m1.message_hash:
            gap_started.set()
            await release_gap.wait()
            return m1
        return await original_fetch(topic_id, message_hash)

    monkeypatch.setattr(space, "_fetch_message_by_hash", deferred_fetch)
    first_stream = space.stream_messages()
    second_stream = space.stream_messages()
    first_task = asyncio.create_task(anext(first_stream))
    await asyncio.wait_for(gap_started.wait(), timeout=1)
    second_task = asyncio.create_task(anext(second_stream))
    await asyncio.sleep(0.05)

    assert not second_raw_started.is_set()
    assert state.heads["chat"].message_hash == m0.message_hash

    release_gap.set()
    first = await asyncio.wait_for(first_task, timeout=1)
    assert first.message_hash == m1.message_hash
    with pytest.raises(ChainError):
        await asyncio.wait_for(second_task, timeout=1)

    assert second_raw_started.is_set()
    assert state.heads["chat"].message_hash == m2.message_hash
    assert state.watermark.maximum is None  # second reset followed the first commit
    await first_stream.aclose()
    await second_stream.aclose()


def test_sync_overlapping_gap_and_reconnect_are_serialized(server, owner, monkeypatch):
    space = live_space(server, owner, Space)
    sid = space.space_id
    m0, m1, m2 = chain(sid, "chat", owner, 3, start_ts=1000)
    fork = make_msg(sid, "chat", "chat.text", m0.message_hash, b"fork", owner, ts=2000)
    state = space._stream_state
    state.heads["chat"] = ChainHead(m0.message_hash, m0.server_timestamp)
    state.watermark.check(m0)
    state.watermark.advance(m0)

    batches = queue.Queue()
    batches.put([m2])
    batches.put([fork])
    second_raw_started = threading.Event()

    def fake_stream(include_pings=False):
        batch = batches.get()
        if batch[0] is fork:
            second_raw_started.set()
        for msg in batch:
            yield dataclasses.asdict(msg)

    monkeypatch.setattr(space, "stream", fake_stream)
    gap_started = threading.Event()
    release_gap = threading.Event()
    original_fetch = space._fetch_message_by_hash

    def deferred_fetch(topic_id, message_hash):
        if message_hash == m1.message_hash:
            gap_started.set()
            assert release_gap.wait(timeout=1)
            return m1
        return original_fetch(topic_id, message_hash)

    monkeypatch.setattr(space, "_fetch_message_by_hash", deferred_fetch)
    first_stream = space.stream_messages()
    second_stream = space.stream_messages()
    results = {}
    second_attempting = threading.Event()

    def consume(name, stream):
        if name == "second":
            second_attempting.set()
        try:
            results[name] = next(stream)
        except Exception as e:
            results[name] = e

    first_thread = threading.Thread(target=consume, args=("first", first_stream))
    second_thread = threading.Thread(target=consume, args=("second", second_stream))
    first_thread.start()
    assert gap_started.wait(timeout=1)
    second_thread.start()
    assert second_attempting.wait(timeout=1)
    time.sleep(0.05)

    assert not second_raw_started.is_set()
    assert state.heads["chat"].message_hash == m0.message_hash

    release_gap.set()
    first_thread.join(timeout=1)
    second_thread.join(timeout=1)
    assert not first_thread.is_alive() and not second_thread.is_alive()
    assert results["first"].message_hash == m1.message_hash
    assert isinstance(results["second"], ChainError)
    assert second_raw_started.is_set()
    assert state.heads["chat"].message_hash == m2.message_hash
    assert state.watermark.maximum is None
    first_stream.close()
    second_stream.close()
