"""
Unit tests for how writes pick prev_hash.

- prev_hash omitted (APPEND): fetch the head from the server, never the local
  cache, and retry with a fresh head when another writer gets in first.
- prev_hash given (a hash, or None for "topic must be empty"): compare-and-swap.
  One attempt; a conflict raises ChainConflictError.

These run against an in-memory fake of the backend's topic endpoints that
enforces the hash chain (a write is accepted only if its prev_hash is the
current head). Rival writers are real Space clients posting through the same
fake, so every stored message has a valid hash and signature.
"""

import inspect
import json

import httpx
import pytest

from reeeductio import APPEND, ChainConflictError, ChainError, StateHeadConflictError
from reeeductio.client import MAX_APPEND_ATTEMPTS, AsyncSpace, Space
from reeeductio.crypto import generate_keypair
from reeeductio.exceptions import AuthorizationError
from reeeductio.local_store import LocalMessageStore

from .parity import both_classes, call

BASE_URL = "http://fake-backend"
CALLER_HEADER = "X-Test-Caller"


class FakeChainServer:
    """Fake of GET/POST /spaces/{id}/topics/{topic}/messages with hash-chain checks."""

    def __init__(self):
        self.topics: dict[str, list[dict]] = {}
        self.clock = 1_000
        self.gets = 0
        self.get_topics: list[str] = []
        self.posts: list[tuple[str, str | None]] = []  # (caller, prev_hash sent)
        self.post_bodies: list[tuple[str, dict]] = []
        # Before each of the victim's next `racers` POSTs reaches the chain
        # check, `rival` appends a message to the same topic.
        self.victim: str | None = None
        self.rival: Space | None = None
        self.racers = 0
        self.race_topic: str | None = None
        self.forbid = False

    def head(self, topic: str) -> str | None:
        msgs = self.topics.get(topic, [])
        return msgs[-1]["message_hash"] if msgs else None

    def handler(self, request: httpx.Request) -> httpx.Response:
        caller = request.headers.get(CALLER_HEADER, "")
        parts = request.url.path.strip("/").split("/")
        # spaces/{space_id}/topics/{topic}/messages
        assert parts[0] == "spaces" and parts[2] == "topics" and parts[4] == "messages", request.url.path
        topic = parts[3]

        if request.method == "GET":
            self.gets += 1
            self.get_topics.append(topic)
            return self._get(topic, request.url.params)

        if request.method == "POST":
            body = json.loads(request.content)
            self.posts.append((caller, body["prev_hash"]))
            self.post_bodies.append((caller, body))
            if self.forbid:
                return httpx.Response(403, json={"detail": "No create permission"})
            if "state_head" not in body:
                return httpx.Response(400, json={"detail": "Missing state_head"})
            if caller == self.victim and self.racers > 0 and self.rival is not None:
                self.racers -= 1
                race_topic = self.race_topic or topic
                if race_topic == "state":
                    self.rival.set_plaintext_state("profiles/rival", "r", prev_hash=self.head(race_topic))
                else:
                    self.rival.post_message(race_topic, "rival", b"r", prev_hash=self.head(race_topic))
            if topic == "state" and body.get("state_head") != body.get("prev_hash"):
                return httpx.Response(400, json={"detail": "State anchor mismatch"})
            if body.get("state_head") != self.head("state"):
                return httpx.Response(409, json={"detail": "State head conflict"})
            if body["prev_hash"] != self.head(topic):
                return httpx.Response(409, json={"detail": "Chain conflict"})
            self.clock += 1
            msg = {
                "message_hash": body["message_hash"],
                "topic_id": topic,
                "type": body["type"],
                "sender": caller,
                "signature": body["signature"],
                "data": body["data"],
                "prev_hash": body["prev_hash"],
                "state_head": body["state_head"],
                "server_timestamp": self.clock,
            }
            self.topics.setdefault(topic, []).append(msg)
            return httpx.Response(201, json={"message_hash": msg["message_hash"], "server_timestamp": self.clock})

        return httpx.Response(405)

    def _get(self, topic: str, params) -> httpx.Response:
        msgs = list(self.topics.get(topic, []))
        frm = int(params["from"]) if "from" in params else None
        to = int(params["to"]) if "to" in params else None
        limit = int(params.get("limit", 100))
        reverse = frm is not None and to is not None and frm > to
        lo = min(x for x in (frm, to) if x is not None) if (frm is not None or to is not None) else None
        hi = max(x for x in (frm, to) if x is not None) if (frm is not None and to is not None) else None
        if not reverse and frm is not None and to is None:
            lo, hi = frm, None
        if lo is not None:
            msgs = [m for m in msgs if m["server_timestamp"] >= lo]
        if hi is not None:
            msgs = [m for m in msgs if m["server_timestamp"] <= hi]
        if reverse:
            msgs = msgs[::-1]
        return httpx.Response(200, json={"messages": msgs[:limit], "has_more": len(msgs) > limit})


@pytest.fixture
def server():
    return FakeChainServer()


@pytest.fixture
def owner():
    return generate_keypair()


@pytest.fixture(autouse=True)
def _patch_clients(monkeypatch):
    monkeypatch.setattr(Space, "client", property(lambda self: self._test_client))

    async def get_client(self):
        return self._test_client

    monkeypatch.setattr(AsyncSpace, "get_client", get_client)


def make_space(server, keypair, *, cls=Space, local_store=None, space_id=None, member_id=None):
    space = cls(
        space_id=space_id or keypair.to_space_id(),
        member_id=member_id or keypair.to_user_id(),
        private_key=keypair.private_key,
        symmetric_root=b"\x01" * 32,
        base_url=BASE_URL,
        local_store=local_store,
    )
    client_cls = httpx.AsyncClient if cls is AsyncSpace else httpx.Client
    space._test_client = client_cls(
        base_url=BASE_URL,
        transport=httpx.MockTransport(server.handler),
        headers={CALLER_HEADER: member_id or keypair.to_user_id()},
    )
    return space


def add_racer(server, owner, victim: Space, racers: int):
    server.victim = victim.member_id
    # Use the owner's admin key under its space identity so raced state messages
    # remain valid during the victim's verified re-synchronization.
    server.rival = make_space(
        server, owner, space_id=owner.to_space_id(), member_id=owner.to_space_id()
    )
    server.racers = racers


class TestAppend:
    def test_state_head_conflict_taxonomy_preserves_existing_catches(self):
        assert issubclass(StateHeadConflictError, ChainConflictError)
        assert issubclass(StateHeadConflictError, ChainError)

    def test_default_is_append(self):
        for cls in (Space, AsyncSpace):
            for name in ("post_message", "post_encrypted_message", "set_plaintext_state", "set_encrypted_state"):
                assert inspect.signature(getattr(cls, name)).parameters["prev_hash"].default is APPEND

    def test_append_retries_with_fresh_head_after_conflict(self, server, owner):
        space = make_space(server, owner)
        space.post_message("chat", "text", b"first")
        victim = make_space(server, generate_keypair(), space_id=owner.to_space_id())
        add_racer(server, owner, victim, racers=2)

        result = victim.post_message("chat", "text", b"mine")

        chain = server.topics["chat"]
        assert len(chain) == 4  # first, two rival messages, then ours
        assert chain[-1]["message_hash"] == result.message_hash
        assert chain[-1]["prev_hash"] == chain[-2]["message_hash"]
        victim_posts = [p for c, p in server.posts if c == victim.member_id]
        assert len(victim_posts) == 3

    def test_append_gives_up_after_retry_limit(self, server, owner):
        victim = make_space(server, owner)
        add_racer(server, owner, victim, racers=100)

        with pytest.raises(ChainConflictError) as exc:
            victim.post_message("chat", "text", b"mine")

        assert type(exc.value) is ChainConflictError  # topic conflicts keep the base type
        assert isinstance(exc.value, ChainError)  # existing `except ChainError` still catches it
        assert not isinstance(exc.value, StateHeadConflictError)
        assert len([1 for c, _ in server.posts if c == victim.member_id]) == MAX_APPEND_ATTEMPTS

    def test_state_setters_append_with_retry(self, server, owner):
        victim = make_space(server, owner)
        victim.set_plaintext_state("profiles/alice", "v0")
        add_racer(server, owner, victim, racers=1)

        result = victim.set_plaintext_state("profiles/alice", "v1")

        assert server.topics["state"][-1]["message_hash"] == result.message_hash

    def test_non_conflict_errors_are_not_retried(self, server, owner):
        space = make_space(server, owner)
        server.forbid = True

        with pytest.raises(ChainError) as exc:
            space.post_message("chat", "text", b"x")

        assert not isinstance(exc.value, ChainConflictError)
        assert len(server.posts) == 1


class TestCompareAndSwap:
    def test_explicit_hash_succeeds_when_topic_unchanged(self, server, owner):
        space = make_space(server, owner)
        first = space.post_message("ledger", "entry", b"one")
        posts_before = len(server.posts)
        ledger_gets_before = server.get_topics.count("ledger")

        second = space.post_message("ledger", "entry", b"two", prev_hash=first.message_hash)

        assert server.head("ledger") == second.message_hash
        assert len(server.posts) == posts_before + 1  # one CAS attempt
        assert server.get_topics.count("ledger") == ledger_gets_before  # no topic-head lookup; state is synced

    def test_explicit_hash_fails_once_when_topic_moved(self, server, owner):
        space = make_space(server, owner)
        first = space.post_message("ledger", "entry", b"one")
        space.post_message("ledger", "entry", b"two")
        posts_before = len(server.posts)

        with pytest.raises(ChainConflictError) as exc:
            space.post_message("ledger", "entry", b"three", prev_hash=first.message_hash)

        assert type(exc.value) is ChainConflictError
        assert not isinstance(exc.value, StateHeadConflictError)
        assert len(server.posts) == posts_before + 1  # not retried
        assert len(server.topics["ledger"]) == 2

    def test_none_requires_empty_topic(self, server, owner):
        space = make_space(server, owner)
        space.post_message("ledger", "entry", b"genesis", prev_hash=None)

        with pytest.raises(ChainConflictError):
            space.post_message("ledger", "entry", b"second genesis", prev_hash=None)

    def test_state_compare_and_swap(self, server, owner):
        space = make_space(server, owner)
        first = space.set_plaintext_state("ledger/x", "v0")
        space.set_plaintext_state("other/y", "unrelated")

        # Any write to the state topic moves its head, even on another path
        with pytest.raises(StateHeadConflictError) as exc:
            space.set_plaintext_state("ledger/x", "v1", prev_hash=first.message_hash)
        assert isinstance(exc.value, ChainConflictError)


class TestLocalStoreHead:
    """Regression: with a local_store, the head used to come from a stale cache."""

    def test_consecutive_posts_with_local_store(self, server, owner, tmp_path):
        space = make_space(server, owner, local_store=LocalMessageStore(tmp_path / "a.db"))

        for i in range(5):
            space.post_message("chat", "text", f"m{i}".encode())

        assert len(server.topics["chat"]) == 5

    def test_two_cached_instances_alternate(self, server, owner, tmp_path):
        a = make_space(server, owner, local_store=LocalMessageStore(tmp_path / "a.db"))
        b = make_space(server, owner, local_store=LocalMessageStore(tmp_path / "b.db"))

        for i in range(3):
            a.post_message("chat", "text", f"a{i}".encode())
            a.get_messages("chat")  # fill a's cache, which b's writes will make stale
            b.post_message("chat", "text", f"b{i}".encode())
            a.set_plaintext_state("profiles/a", f"a{i}")
            b.set_plaintext_state("profiles/b", f"b{i}")

        assert len(server.topics["chat"]) == 6
        assert len(server.topics["state"]) == 6


class TestAsync:
    @pytest.mark.asyncio
    async def test_append_retries_after_conflict(self, server, owner):
        victim = make_space(server, owner, cls=AsyncSpace)
        add_racer(server, owner, victim, racers=2)

        result = await victim.post_message("chat", "text", b"mine")

        assert server.head("chat") == result.message_hash
        assert len(server.topics["chat"]) == 3

    @pytest.mark.asyncio
    async def test_append_gives_up_after_retry_limit(self, server, owner):
        victim = make_space(server, owner, cls=AsyncSpace)
        add_racer(server, owner, victim, racers=100)

        with pytest.raises(ChainConflictError):
            await victim.set_plaintext_state("profiles/alice", "v")

        assert len([1 for c, _ in server.posts if c == victim.member_id]) == MAX_APPEND_ATTEMPTS

    @pytest.mark.asyncio
    async def test_compare_and_swap_not_retried(self, server, owner):
        space = make_space(server, owner, cls=AsyncSpace)
        first = await space.post_message("ledger", "entry", b"one")
        await space.post_message("ledger", "entry", b"two")

        with pytest.raises(ChainConflictError):
            await space.post_message("ledger", "entry", b"three", prev_hash=first.message_hash)
        with pytest.raises(ChainConflictError):
            await space.post_message("ledger", "entry", b"genesis", prev_hash=None)

    @pytest.mark.asyncio
    async def test_consecutive_posts_with_local_store(self, server, owner, tmp_path):
        space = make_space(server, owner, cls=AsyncSpace, local_store=LocalMessageStore(tmp_path / "a.db"))

        for i in range(5):
            await space.post_message("chat", "text", f"m{i}".encode())
            await space.set_plaintext_state("profiles/me", f"v{i}")

        assert len(server.topics["chat"]) == 5
        assert len(server.topics["state"]) == 5


@both_classes
async def test_append_resynchronizes_and_resigns_after_state_conflict(server, owner, cls):
    victim = make_space(server, generate_keypair(), space_id=owner.to_space_id(), cls=cls)
    add_racer(server, owner, victim, racers=1)
    server.race_topic = "state"

    result = await call(victim.post_message("chat", "text", b"mine"))

    bodies = [body for caller, body in server.post_bodies if caller == victim.member_id]
    assert len(bodies) == 2
    assert bodies[0]["state_head"] is None
    assert bodies[1]["state_head"] == server.head("state")
    assert bodies[0]["prev_hash"] == bodies[1]["prev_hash"] is None
    assert bodies[0]["message_hash"] != bodies[1]["message_hash"]
    assert bodies[0]["signature"] != bodies[1]["signature"]
    assert result.message_hash == bodies[1]["message_hash"]


@both_classes
async def test_explicit_cas_does_not_retry_state_conflict(server, owner, cls):
    victim = make_space(server, generate_keypair(), space_id=owner.to_space_id(), cls=cls)
    add_racer(server, owner, victim, racers=1)
    server.race_topic = "state"

    with pytest.raises(StateHeadConflictError, match="State head conflict") as exc:
        await call(victim.post_message("chat", "text", b"mine", prev_hash=None))
    assert isinstance(exc.value, ChainConflictError)

    bodies = [body for caller, body in server.post_bodies if caller == victim.member_id]
    assert len(bodies) == 1
    assert bodies[0]["state_head"] is None
    assert server.head("chat") is None
