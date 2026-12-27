"""
Unit tests for client-side verification of key-value data entries.

The server stores data entries but must not be trusted to return the right
one. Every entry is signed over space_id|path|data|signed_at, and the client
verifies that signature against the space and path it asked for. These tests
run against an in-memory fake of the /data endpoints that can be told to
misbehave: serve one path's entry for another, serve another space's entry,
or alter fields.
"""

import base64
import json

import httpx
import pytest

from reeeductio import SignatureError, ValidationError, kvdata
from reeeductio.client import AsyncSpace, Space
from reeeductio.crypto import encode_base64, generate_keypair

from .parity import both_classes, call

BASE_URL = "http://fake-backend"


class FakeDataServer:
    """Fake of GET/PUT /spaces/{id}/data/{path}, storing entries as the backend does."""

    def __init__(self):
        from .test_message_verification import StateChain  # noqa: F401  (type of self.state)

        self.entries: dict[tuple[str, str], dict] = {}  # (space_id, path) -> KVData body
        self.state = None  # StateChain served at topics/state/messages, if any
        # (space_id, path) requested -> (space_id, path) actually served
        self.redirects: dict[tuple[str, str], tuple[str, str]] = {}
        # (space_id, path) -> {field: value} overrides applied to the served entry
        self.tamper: dict[tuple[str, str], dict] = {}

    def handler(self, request: httpx.Request) -> httpx.Response:
        parts = request.url.path.strip("/").split("/", 3)
        if parts[2] == "topics" and request.method == "GET":
            import dataclasses

            from .test_message_verification import select_messages

            msgs = select_messages(self.state.messages if self.state else [], request.url.params)
            return httpx.Response(200, json={"messages": [dataclasses.asdict(m) for m in msgs], "has_more": False})
        assert parts[0] == "spaces" and parts[2] == "data", request.url.path
        key = (parts[1], parts[3])

        if request.method == "PUT":
            body = json.loads(request.content)
            self.entries[key] = body
            return httpx.Response(200, json={"path": key[1], "signed_at": body["signed_at"]})

        assert request.method == "GET"
        served = self.redirects.get(key, key)
        if served not in self.entries:
            return httpx.Response(404, json={"error": "not found"})
        entry = dict(self.entries[served])
        entry.update(self.tamper.get(key, {}))
        return httpx.Response(200, json=entry)


@pytest.fixture
def server():
    return FakeDataServer()


@pytest.fixture
def owner():
    return generate_keypair()


@pytest.fixture(autouse=True)
def _patch_clients(monkeypatch):
    monkeypatch.setattr(Space, "client", property(lambda self: self._test_client))

    async def get_client(self):
        return self._test_client

    monkeypatch.setattr(AsyncSpace, "get_client", get_client)


def make_space(server, keypair, *, space_id, cls=Space, user_symmetric_key=None):
    space = cls(
        space_id=space_id,
        member_id=keypair.to_user_id(),
        private_key=keypair.private_key,
        symmetric_root=b"\x01" * 32,
        base_url=BASE_URL,
        user_symmetric_key=user_symmetric_key,
    )
    client_cls = httpx.AsyncClient if cls is AsyncSpace else httpx.Client
    space._test_client = client_cls(base_url=BASE_URL, transport=httpx.MockTransport(server.handler))
    return space


@pytest.fixture
def space(server, owner, cls):
    return make_space(server, owner, space_id=owner.to_space_id(), cls=cls)


DATA_WRITE = {"op": "write", "path": "data/{...}"}


def add_members(server, owner, *keypairs, caps=None):
    """Owner (the admin) adds each keypair to the space, with data write rights by default."""
    from .test_message_verification import StateChain

    if server.state is None:
        server.state = StateChain(owner.to_space_id())
    for kp in keypairs:
        server.state.register(owner, kp, {"data": DATA_WRITE} if caps is None else caps)


# ------------------------------------------------------------------
# Honest server
# ------------------------------------------------------------------


@both_classes
async def test_round_trip_plaintext_and_encrypted(space, cls):
    await call(space.set_plaintext_data("profiles/alice", b"hello"))
    await call(space.set_encrypted_data("accounts/checking", b"secret"))

    assert await call(space.get_plaintext_data("profiles/alice")) == b"hello"
    assert await call(space.get_encrypted_data("accounts/checking")) == b"secret"


@both_classes
async def test_expected_signer_matches(space, owner, cls):
    await call(space.set_plaintext_data("profiles/alice", b"hello"))
    assert await call(space.get_plaintext_data("profiles/alice", expected_signer=owner.to_user_id())) == b"hello"


# ------------------------------------------------------------------
# Malicious server
# ------------------------------------------------------------------


@both_classes
async def test_swapped_encrypted_entries_rejected(space, server, cls):
    """The attack that motivated this: same key, so a swap would decrypt cleanly."""
    await call(space.set_encrypted_data("accounts/a", b"account A details"))
    await call(space.set_encrypted_data("accounts/b", b"account B details"))
    sid = space.space_id
    server.redirects[(sid, "accounts/a")] = (sid, "accounts/b")
    server.redirects[(sid, "accounts/b")] = (sid, "accounts/a")

    with pytest.raises(SignatureError):
        await call(space.get_encrypted_data("accounts/a"))
    with pytest.raises(SignatureError):
        await call(space.get_encrypted_data("accounts/b"))


@both_classes
async def test_swapped_plaintext_entries_rejected(space, server, cls):
    await call(space.set_plaintext_data("profiles/alice", b"alice"))
    await call(space.set_plaintext_data("profiles/bob", b"bob"))
    sid = space.space_id
    server.redirects[(sid, "profiles/alice")] = (sid, "profiles/bob")

    with pytest.raises(SignatureError):
        await call(space.get_plaintext_data("profiles/alice"))


@both_classes
async def test_entry_from_another_space_rejected(server, owner, cls):
    space_a = make_space(server, owner, space_id=owner.to_space_id(), cls=cls)
    other = generate_keypair()
    space_b = make_space(server, owner, space_id=other.to_space_id(), cls=cls)
    await call(space_b.set_plaintext_data("settings", b"from space B"))
    server.redirects[(space_a.space_id, "settings")] = (space_b.space_id, "settings")

    with pytest.raises(SignatureError):
        await call(space_a.get_plaintext_data("settings"))


@pytest.mark.parametrize(
    "field,value",
    [
        ("data", base64.b64encode(b"forged").decode()),
        ("signed_at", 12345),
        ("signature", base64.b64encode(b"\x00" * 64).decode()),
        ("signature", "not base64!!"),
        ("signed_by", "not-a-typed-id"),
        ("state_head", "M" + "A" * 43),
    ],
)
@both_classes
async def test_tampered_entry_rejected(space, server, field, value, cls):
    await call(space.set_plaintext_data("profiles/alice", b"hello"))
    server.tamper[(space.space_id, "profiles/alice")] = {field: value}

    with pytest.raises(SignatureError):
        await call(space.get_plaintext_data("profiles/alice"))


@both_classes
async def test_resigned_by_non_member_rejected(space, server, cls):
    """A key the server made up has a valid signature, but isn't a member."""
    from reeeductio import UnauthorizedWriteError

    await call(space.set_plaintext_data("profiles/alice", b"hello"))
    made_up = make_space(server, generate_keypair(), space_id=space.space_id, cls=cls)
    await call(made_up.set_plaintext_data("profiles/alice", b"evil"))

    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_plaintext_data("profiles/alice"))


@both_classes
async def test_resigned_by_another_member_caught_when_signer_pinned(space, server, owner, cls):
    """A member allowed to write the path passes authorization; expected_signer catches them."""
    await call(space.set_plaintext_data("profiles/alice", b"hello"))
    mallory_kp = generate_keypair()
    add_members(server, owner, mallory_kp)
    mallory = make_space(server, mallory_kp, space_id=space.space_id, cls=cls)
    await call(mallory.set_plaintext_data("profiles/alice", b"evil"))

    assert await call(space.get_plaintext_data("profiles/alice")) == b"evil"
    with pytest.raises(SignatureError):
        await call(space.get_plaintext_data("profiles/alice", expected_signer=space.member_id))


@both_classes
async def test_user_private_data_must_be_signed_by_self(server, owner, cls):
    user_key = b"\x02" * 32
    alice_kp, mallory_kp = generate_keypair(), generate_keypair()
    add_members(server, owner, alice_kp, mallory_kp)
    alice = make_space(server, alice_kp, space_id=owner.to_space_id(), user_symmetric_key=user_key, cls=cls)
    await call(alice.set_encrypted_user_data("notes", b"alice's notes"))
    assert await call(alice.get_encrypted_user_data("notes")) == b"alice's notes"

    # Another member, allowed to write there, writes into alice's namespace
    mallory = make_space(server, mallory_kp, space_id=owner.to_space_id(), cls=cls)
    await call(mallory.set_plaintext_data(f"user/{alice.member_id}/notes", b"overwritten"))

    with pytest.raises(SignatureError):
        await call(alice.get_encrypted_user_data("notes"))


@both_classes
async def test_user_private_entries_swapped_within_namespace_rejected(server, owner, cls):
    alice_kp = generate_keypair()
    add_members(server, owner, alice_kp)
    alice = make_space(server, alice_kp, space_id=owner.to_space_id(), user_symmetric_key=b"\x02" * 32, cls=cls)
    await call(alice.set_encrypted_user_data("notes", b"notes"))
    await call(alice.set_encrypted_user_data("password-hint", b"hint"))
    sid, me = alice.space_id, alice.member_id
    server.redirects[(sid, f"user/{me}/notes")] = (sid, f"user/{me}/password-hint")

    with pytest.raises(SignatureError):
        await call(alice.get_encrypted_user_data("notes"))


# ------------------------------------------------------------------
# Anchoring writes to the state head
# ------------------------------------------------------------------


@both_classes
async def test_write_retries_with_fresh_verified_state_head(server, owner, monkeypatch, cls):
    """A high-level write re-syncs a real StateChain and re-signs the new head after 409."""
    from .test_message_verification import StateChain

    sid = owner.to_space_id()
    server.state = StateChain(sid)
    m0 = server.state.set_json("profiles/a", 1, owner)
    puts = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "PUT":
            body = json.loads(request.content)
            puts.append(body)
            if len(puts) == 1:
                server.state.set_json("profiles/b", 2, owner)
                return httpx.Response(409, json={"detail": "State head conflict"})
        return server.handler(request)

    space = make_space(server, owner, space_id=sid, cls=cls)
    client_cls = httpx.AsyncClient if cls is AsyncSpace else httpx.Client
    space._test_client = client_cls(base_url=BASE_URL, transport=httpx.MockTransport(handler))
    monkeypatch.setattr("reeeductio.kvdata._head_backoff_seconds", lambda attempt: 0)

    sync_calls = 0
    original_sync = space.sync_state
    if cls is AsyncSpace:
        async def counted_sync():
            nonlocal sync_calls
            sync_calls += 1
            return await original_sync()
    else:
        def counted_sync():
            nonlocal sync_calls
            sync_calls += 1
            return original_sync()
    monkeypatch.setattr(space, "sync_state", counted_sync)

    class FakeNow:
        def __init__(self, milliseconds):
            self.milliseconds = milliseconds

        def timestamp(self):
            return self.milliseconds / 1000

    class FakeDateTime:
        values = iter([1000, 2000])

        @classmethod
        def now(cls, tz):
            return FakeNow(next(cls.values))

    monkeypatch.setattr("reeeductio.kvdata.datetime", FakeDateTime)
    await call(space.set_plaintext_data("notes/a", b"hello"))

    m1 = server.state.messages[-1]
    assert sync_calls == 2
    assert [body["state_head"] for body in puts] == [m0.message_hash, m1.message_hash]
    assert [body["signed_at"] for body in puts] == [1000, 2000]
    assert puts[0]["signature"] != puts[1]["signature"]
    for body, head in zip(puts, (m0, m1), strict=True):
        expected_signature = kvdata.compute_data_signature(
            space_id=sid,
            path="notes/a",
            data=b"hello",
            signed_at=body["signed_at"],
            private_key=owner.private_key,
            state_head=head.message_hash,
        )
        assert body["signature"] == encode_base64(expected_signature)
    assert space._state_replay is not None
    assert space._state_replay.head == m1.message_hash
    assert space._state_replay.messages == server.state.messages
    assert server.entries[(sid, "notes/a")]["state_head"] == m1.message_hash


# ------------------------------------------------------------------
# Field types (audit H2)
# ------------------------------------------------------------------


@pytest.mark.parametrize(
    "field,value",
    [
        ("data", []),
        ("data", 1),
        ("signature", {}),
        ("signed_by", 5),
        ("signed_at", 1.5),
        ("signed_at", "1700000000000"),
        ("signed_at", True),
        ("signed_at", 2**60),
        ("state_head", 0),
    ],
)
@both_classes
async def test_entry_with_wrong_field_type_rejected(space, server, field, value, cls):
    await call(space.set_plaintext_data("profiles/alice", b"hello"))
    server.tamper[(space.space_id, "profiles/alice")] = {field: value}
    with pytest.raises(ValidationError, match="from the server has"):
        await call(space.get_plaintext_data("profiles/alice"))
