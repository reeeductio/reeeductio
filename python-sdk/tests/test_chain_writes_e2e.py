"""End-to-end tests for append (retry) vs compare-and-swap writes against a real backend."""

import asyncio
import threading
import uuid

import pytest

from reeeductio import AsyncSpace, ChainConflictError, LocalMessageStore, Space

pytestmark = pytest.mark.e2e

N_RACERS = 3  # each racer can lose at most N_RACERS - 1 rounds, within the retry limit


def _topic() -> str:
    return f"race-{uuid.uuid4().hex[:12]}"


def _spaces(cls, keypair, symmetric_root, base_url, n, local_stores=None):
    return [
        cls(
            space_id=keypair.to_space_id(),
            member_id=keypair.to_user_id(),
            private_key=keypair.private_key,
            symmetric_root=symmetric_root,
            base_url=base_url,
            local_store=local_stores[i] if local_stores else None,
        )
        for i in range(n)
    ]


class TestSyncChainWrites:
    def test_concurrent_appends_all_land(self, fresh_keypair, symmetric_root, base_url):
        clients = _spaces(Space, fresh_keypair, symmetric_root, base_url, N_RACERS)
        # Log in one at a time: concurrent logins with one keypair collide on
        # the server's single pending challenge per user (a separate issue).
        for c in clients:
            c.authenticate()
        topic = _topic()
        barrier = threading.Barrier(N_RACERS)
        results, errors = [], []

        def race(i):
            barrier.wait()
            try:
                results.append(clients[i].post_message(topic, "chat.text", f"racer {i}".encode()))
            except Exception as e:  # pragma: no cover - reported below
                errors.append(e)

        threads = [threading.Thread(target=race, args=(i,)) for i in range(N_RACERS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert errors == []
        msgs = clients[0].get_messages(topic)
        assert {m.message_hash for m in msgs} == {r.message_hash for r in results}
        assert msgs[0].prev_hash is None
        for prev, cur in zip(msgs, msgs[1:]):
            assert cur.prev_hash == prev.message_hash
        for c in clients:
            c.close()

    def test_compare_and_swap_rejects_moved_topic(self, fresh_keypair, symmetric_root, base_url):
        (space,) = _spaces(Space, fresh_keypair, symmetric_root, base_url, 1)
        topic = _topic()
        first = space.post_message(topic, "ledger.entry", b"one", prev_hash=None)
        space.post_message(topic, "ledger.entry", b"two")

        with pytest.raises(ChainConflictError):
            space.post_message(topic, "ledger.entry", b"three", prev_hash=first.message_hash)
        with pytest.raises(ChainConflictError):
            space.post_message(topic, "ledger.entry", b"genesis again", prev_hash=None)

        assert len(space.get_messages(topic)) == 2
        space.close()

    def test_cached_instances_alternate_writes(self, fresh_keypair, symmetric_root, base_url, tmp_path):
        a, b = _spaces(
            Space, fresh_keypair, symmetric_root, base_url, 2,
            local_stores=[LocalMessageStore(tmp_path / "a.db"), LocalMessageStore(tmp_path / "b.db")],
        )
        topic = _topic()
        for i in range(3):
            a.post_message(topic, "chat.text", f"a{i}".encode())
            a.get_messages(topic)
            b.post_message(topic, "chat.text", f"b{i}".encode())
            a.set_plaintext_state(f"profiles/{topic}/a", f"a{i}")
            b.set_plaintext_state(f"profiles/{topic}/b", f"b{i}")

        assert len(a.get_messages(topic, use_cache=False)) == 6
        a.close()
        b.close()


class TestAsyncChainWrites:
    @pytest.mark.asyncio
    async def test_concurrent_appends_all_land(self, fresh_keypair, symmetric_root, base_url):
        clients = _spaces(AsyncSpace, fresh_keypair, symmetric_root, base_url, N_RACERS)
        for c in clients:
            await c.authenticate()
        topic = _topic()

        results = await asyncio.gather(
            *(c.post_message(topic, "chat.text", f"racer {i}".encode()) for i, c in enumerate(clients))
        )
        state_results = await asyncio.gather(
            *(c.set_plaintext_state(f"profiles/{topic}/{i}", "v") for i, c in enumerate(clients))
        )

        msgs = await clients[0].get_messages(topic)
        assert {m.message_hash for m in msgs} == {r.message_hash for r in results}
        assert len({r.message_hash for r in state_results}) == N_RACERS
        for c in clients:
            await c.close()

    @pytest.mark.asyncio
    async def test_compare_and_swap_rejects_moved_topic(self, fresh_keypair, symmetric_root, base_url):
        (space,) = _spaces(AsyncSpace, fresh_keypair, symmetric_root, base_url, 1)
        topic = _topic()
        first = await space.post_message(topic, "ledger.entry", b"one", prev_hash=None)
        await space.post_message(topic, "ledger.entry", b"two")

        with pytest.raises(ChainConflictError):
            await space.post_message(topic, "ledger.entry", b"three", prev_hash=first.message_hash)

        assert len(await space.get_messages(topic)) == 2
        await space.close()
