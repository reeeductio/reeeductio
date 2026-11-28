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

from reeeductio import SignatureError
from reeeductio.client import AsyncSpace, Space
from reeeductio.crypto import generate_keypair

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
def space(server, owner):
    return make_space(server, owner, space_id=owner.to_space_id())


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


def test_round_trip_plaintext_and_encrypted(space):
    space.set_plaintext_data("profiles/alice", b"hello")
    space.set_encrypted_data("accounts/checking", b"secret")

    assert space.get_plaintext_data("profiles/alice") == b"hello"
    assert space.get_encrypted_data("accounts/checking") == b"secret"


def test_expected_signer_matches(space, owner):
    space.set_plaintext_data("profiles/alice", b"hello")
    assert space.get_plaintext_data("profiles/alice", expected_signer=owner.to_user_id()) == b"hello"


# ------------------------------------------------------------------
# Malicious server
# ------------------------------------------------------------------


def test_swapped_encrypted_entries_rejected(space, server):
    """The attack that motivated this: same key, so a swap would decrypt cleanly."""
    space.set_encrypted_data("accounts/a", b"account A details")
    space.set_encrypted_data("accounts/b", b"account B details")
    sid = space.space_id
    server.redirects[(sid, "accounts/a")] = (sid, "accounts/b")
    server.redirects[(sid, "accounts/b")] = (sid, "accounts/a")

    with pytest.raises(SignatureError):
        space.get_encrypted_data("accounts/a")
    with pytest.raises(SignatureError):
        space.get_encrypted_data("accounts/b")


def test_swapped_plaintext_entries_rejected(space, server):
    space.set_plaintext_data("profiles/alice", b"alice")
    space.set_plaintext_data("profiles/bob", b"bob")
    sid = space.space_id
    server.redirects[(sid, "profiles/alice")] = (sid, "profiles/bob")

    with pytest.raises(SignatureError):
        space.get_plaintext_data("profiles/alice")


def test_entry_from_another_space_rejected(server, owner):
    space_a = make_space(server, owner, space_id=owner.to_space_id())
    other = generate_keypair()
    space_b = make_space(server, owner, space_id=other.to_space_id())
    space_b.set_plaintext_data("settings", b"from space B")
    server.redirects[(space_a.space_id, "settings")] = (space_b.space_id, "settings")

    with pytest.raises(SignatureError):
        space_a.get_plaintext_data("settings")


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
def test_tampered_entry_rejected(space, server, field, value):
    space.set_plaintext_data("profiles/alice", b"hello")
    server.tamper[(space.space_id, "profiles/alice")] = {field: value}

    with pytest.raises(SignatureError):
        space.get_plaintext_data("profiles/alice")


def test_resigned_by_non_member_rejected(space, server):
    """A key the server made up has a valid signature, but isn't a member."""
    from reeeductio import UnauthorizedWriteError

    space.set_plaintext_data("profiles/alice", b"hello")
    made_up = make_space(server, generate_keypair(), space_id=space.space_id)
    made_up.set_plaintext_data("profiles/alice", b"evil")

    with pytest.raises(UnauthorizedWriteError):
        space.get_plaintext_data("profiles/alice")


def test_resigned_by_another_member_caught_when_signer_pinned(space, server, owner):
    """A member allowed to write the path passes authorization; expected_signer catches them."""
    space.set_plaintext_data("profiles/alice", b"hello")
    mallory_kp = generate_keypair()
    add_members(server, owner, mallory_kp)
    mallory = make_space(server, mallory_kp, space_id=space.space_id)
    mallory.set_plaintext_data("profiles/alice", b"evil")

    assert space.get_plaintext_data("profiles/alice") == b"evil"
    with pytest.raises(SignatureError):
        space.get_plaintext_data("profiles/alice", expected_signer=space.member_id)


def test_user_private_data_must_be_signed_by_self(server, owner):
    user_key = b"\x02" * 32
    alice_kp, mallory_kp = generate_keypair(), generate_keypair()
    add_members(server, owner, alice_kp, mallory_kp)
    alice = make_space(server, alice_kp, space_id=owner.to_space_id(), user_symmetric_key=user_key)
    alice.set_encrypted_user_data("notes", b"alice's notes")
    assert alice.get_encrypted_user_data("notes") == b"alice's notes"

    # Another member, allowed to write there, writes into alice's namespace
    mallory = make_space(server, mallory_kp, space_id=owner.to_space_id())
    mallory.set_plaintext_data(f"user/{alice.member_id}/notes", b"overwritten")

    with pytest.raises(SignatureError):
        alice.get_encrypted_user_data("notes")


def test_user_private_entries_swapped_within_namespace_rejected(server, owner):
    alice_kp = generate_keypair()
    add_members(server, owner, alice_kp)
    alice = make_space(server, alice_kp, space_id=owner.to_space_id(), user_symmetric_key=b"\x02" * 32)
    alice.set_encrypted_user_data("notes", b"notes")
    alice.set_encrypted_user_data("password-hint", b"hint")
    sid, me = alice.space_id, alice.member_id
    server.redirects[(sid, f"user/{me}/notes")] = (sid, f"user/{me}/password-hint")

    with pytest.raises(SignatureError):
        alice.get_encrypted_user_data("notes")


# ------------------------------------------------------------------
# Async client
# ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_swapped_encrypted_entries_rejected(server, owner):
    space = make_space(server, owner, space_id=owner.to_space_id(), cls=AsyncSpace)
    await space.set_encrypted_data("accounts/a", b"A")
    await space.set_encrypted_data("accounts/b", b"B")
    assert await space.get_encrypted_data("accounts/a") == b"A"

    sid = space.space_id
    server.redirects[(sid, "accounts/a")] = (sid, "accounts/b")
    with pytest.raises(SignatureError):
        await space.get_encrypted_data("accounts/a")


@pytest.mark.asyncio
async def test_async_plaintext_expected_signer(server, owner):
    space = make_space(server, owner, space_id=owner.to_space_id(), cls=AsyncSpace)
    await space.set_plaintext_data("profiles/alice", b"hello")
    assert await space.get_plaintext_data("profiles/alice", expected_signer=owner.to_user_id()) == b"hello"
    with pytest.raises(SignatureError):
        await space.get_plaintext_data("profiles/alice", expected_signer=generate_keypair().to_user_id())


@pytest.mark.asyncio
async def test_async_user_private_data_must_be_signed_by_self(server, owner):
    alice_kp, mallory_kp = generate_keypair(), generate_keypair()
    add_members(server, owner, alice_kp, mallory_kp)
    alice = make_space(
        server, alice_kp, space_id=owner.to_space_id(), cls=AsyncSpace, user_symmetric_key=b"\x02" * 32
    )
    await alice.set_encrypted_user_data("notes", b"notes")
    assert await alice.get_encrypted_user_data("notes") == b"notes"

    mallory = make_space(server, mallory_kp, space_id=owner.to_space_id(), cls=AsyncSpace)
    await mallory.set_plaintext_data(f"user/{alice.member_id}/notes", b"overwritten")
    with pytest.raises(SignatureError):
        await alice.get_encrypted_user_data("notes")


# ------------------------------------------------------------------
# Anchoring writes to the state head
# ------------------------------------------------------------------


def test_write_retries_with_fresh_state_head(server, owner, monkeypatch):
    """The server rejects a stale state head with 409; the SDK re-signs with the new head."""
    import dataclasses

    from .test_message_verification import make_msg

    sid = owner.to_space_id()
    m0 = make_msg(sid, "state", "profiles/a", None, b"a", owner, ts=1)
    m1 = make_msg(sid, "state", "profiles/b", m0.message_hash, b"b", owner, ts=2)
    heads = iter([m0, m1])
    puts = []

    def handler(request: httpx.Request) -> httpx.Response:
        parts = request.url.path.strip("/").split("/", 3)
        if parts[2] == "topics":
            return httpx.Response(200, json={"messages": [dataclasses.asdict(next(heads))], "has_more": False})
        body = json.loads(request.content)
        puts.append(body["state_head"])
        if len(puts) == 1:
            return httpx.Response(409, json={"detail": "State head conflict"})
        server.entries[(parts[1], parts[3])] = body
        return httpx.Response(200, json={"path": parts[3], "signed_at": body["signed_at"]})

    space = make_space(server, owner, space_id=sid)
    space._test_client = httpx.Client(base_url=BASE_URL, transport=httpx.MockTransport(handler))
    monkeypatch.setattr("reeeductio.kvdata._head_backoff_seconds", lambda attempt: 0)

    space.set_plaintext_data("notes/a", b"hello")
    assert puts == [m0.message_hash, m1.message_hash]
    assert server.entries[(sid, "notes/a")]["state_head"] == m1.message_hash
