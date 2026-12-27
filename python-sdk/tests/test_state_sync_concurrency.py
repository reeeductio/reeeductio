"""Deferred-response regressions for serialized verified-state synchronization."""

import asyncio
import threading

import pytest

from reeeductio import ChainError
from reeeductio.client import AsyncSpace, Space
from reeeductio.crypto import generate_keypair
from reeeductio.replay import StateReplay

from .test_message_verification import make_msg


@pytest.fixture
def owner():
    return generate_keypair()


def make_space(owner, cls):
    space = cls(
        space_id=owner.to_space_id(),
        member_id=owner.to_user_id(),
        private_key=owner.private_key,
        symmetric_root=b"\x01" * 32,
        base_url="http://fake-backend",
    )
    assert space._local_store is None

    h = make_msg(space.space_id, "state", "profiles/h", None, b"h", owner, ts=100)
    h1 = make_msg(space.space_id, "state", "profiles/h1", h.message_hash, b"h1", owner, ts=101)
    h2 = make_msg(space.space_id, "state", "profiles/h2", h.message_hash, b"h2", owner, ts=102)
    replay = StateReplay(space.space_id)
    replay.apply(h)
    space._state_replay = replay
    return space, h, h1, h2


def deferred_batch(h, h2, response_kind):
    if response_kind == "stale-head":
        return [h]
    assert response_kind == "conflicting-fork"
    return [h, h2]


@pytest.mark.parametrize("response_kind", ["stale-head", "conflicting-fork"])
def test_sync_overlapping_sync_state_deferred_response_preserves_committed_head(
    owner, monkeypatch, response_kind
):
    space, h, h1, h2 = make_space(owner, Space)
    first_started = threading.Event()
    release_first = threading.Event()
    second_started = threading.Event()
    release_second = threading.Event()
    fetch_count = 0
    fetch_count_lock = threading.Lock()

    def deferred_fetch(topic_id, from_timestamp=None, to_timestamp=None, limit=100):
        nonlocal fetch_count
        assert topic_id == "state"
        with fetch_count_lock:
            fetch_count += 1
            call_number = fetch_count
        if call_number == 1:
            first_started.set()
            assert release_first.wait(timeout=2)
            return [h, h1]
        assert call_number == 2
        second_started.set()
        assert release_second.wait(timeout=2)
        return deferred_batch(h, h2, response_kind)

    monkeypatch.setattr(space, "_fetch_messages_from_server", deferred_fetch)
    results = {}

    def run(name):
        try:
            results[name] = space.sync_state()
        except Exception as e:
            results[name] = e

    first_thread = threading.Thread(target=run, args=("first",))
    second_thread = threading.Thread(target=run, args=("second",))
    try:
        first_thread.start()
        assert first_started.wait(timeout=1)
        second_thread.start()
        second_entered_early = second_started.wait(timeout=0.05)

        release_first.set()
        first_thread.join(timeout=1)
        assert not first_thread.is_alive()
        assert isinstance(results.get("first"), StateReplay)
        assert results["first"].head == h1.message_hash

        # The second fetch starts only after the first candidate has committed.
        assert second_started.wait(timeout=1)
        release_second.set()
        second_thread.join(timeout=1)
        assert not second_thread.is_alive()

        # H-only is stale once H1 is verified; H->H2 is a conflicting fork.
        # Either response fails before its isolated candidate can be committed.
        assert isinstance(results.get("second"), ChainError)
        assert space._state_replay is results["first"]
        assert space._state_replay.head == h1.message_hash
        assert not second_entered_early
    finally:
        release_first.set()
        release_second.set()
        first_thread.join(timeout=1)
        second_thread.join(timeout=1)


@pytest.mark.asyncio
@pytest.mark.parametrize("response_kind", ["stale-head", "conflicting-fork"])
async def test_async_overlapping_sync_state_deferred_response_preserves_committed_head(
    owner, monkeypatch, response_kind
):
    space, h, h1, h2 = make_space(owner, AsyncSpace)
    first_started = asyncio.Event()
    release_first = asyncio.Event()
    second_started = asyncio.Event()
    release_second = asyncio.Event()
    fetch_count = 0

    async def deferred_fetch(topic_id, from_timestamp=None, to_timestamp=None, limit=100):
        nonlocal fetch_count
        assert topic_id == "state"
        fetch_count += 1
        call_number = fetch_count
        if call_number == 1:
            first_started.set()
            await release_first.wait()
            return [h, h1]
        assert call_number == 2
        second_started.set()
        await release_second.wait()
        return deferred_batch(h, h2, response_kind)

    monkeypatch.setattr(space, "_fetch_messages_from_server", deferred_fetch)
    results = {}

    async def run(name):
        try:
            results[name] = await space.sync_state()
        except Exception as e:
            results[name] = e

    first_task = asyncio.create_task(run("first"))
    second_task = None
    try:
        await asyncio.wait_for(first_started.wait(), timeout=1)
        second_task = asyncio.create_task(run("second"))
        try:
            await asyncio.wait_for(second_started.wait(), timeout=0.05)
            second_entered_early = True
        except TimeoutError:
            second_entered_early = False

        release_first.set()
        await asyncio.wait_for(first_task, timeout=1)
        assert isinstance(results.get("first"), StateReplay)
        assert results["first"].head == h1.message_hash

        # The second fetch starts only after the first candidate has committed.
        await asyncio.wait_for(second_started.wait(), timeout=1)
        release_second.set()
        await asyncio.wait_for(second_task, timeout=1)

        # H-only is stale once H1 is verified; H->H2 is a conflicting fork.
        # Either response fails before its isolated candidate can be committed.
        assert isinstance(results.get("second"), ChainError)
        assert space._state_replay is results["first"]
        assert space._state_replay.head == h1.message_hash
        assert not second_entered_early
    finally:
        release_first.set()
        release_second.set()
        tasks = [first_task] + ([second_task] if second_task is not None else [])
        await asyncio.gather(*tasks)
