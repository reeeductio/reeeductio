"""
Unit tests for client-side verification of messages and state.

Every message the client receives must be the one it asked for (topic, type,
hash), must have a hash that matches its content, and must be signed by its
sender. These tests serve hand-built messages from an in-memory fake server
that can return wrong, altered or forged messages.

Not covered here: a message signed by a keypair the server made up has a
valid hash and signature, so these checks accept it. Catching that needs
client-side authorization (see docs-internal/CLIENT_VERIFICATION_PLAN.md).
"""

import base64
import dataclasses

import httpx
import pytest

from reeeductio import ChainError, NotFoundError, SignatureError, UnauthorizedWriteError, ValidationError
from reeeductio.client import AsyncSpace, Space
from reeeductio import signatures
from reeeductio.crypto import encode_base64, generate_keypair
from reeeductio.local_store import LocalMessageStore
from reeeductio.messages import compute_message_hash
from reeeductio.models import Message

from .parity import both_classes, call

BASE_URL = "http://fake-backend"


_UNSET = object()


def make_msg(
    space_id, topic_id, msg_type, prev_hash, data: bytes, keypair, *, ts=1000, signer=None, as_tool=False,
    state_head=_UNSET,
) -> Message:
    """Build a v2 message with a coherent anchor unless a test explicitly overrides it."""
    sender = keypair.to_tool_id() if as_tool else keypair.to_user_id()
    data_b64 = encode_base64(data)
    if state_head is _UNSET:
        state_head = prev_hash if topic_id == "state" else None
    message_hash = compute_message_hash(space_id, topic_id, msg_type, prev_hash, data_b64, sender, state_head)
    signature = signatures.sign(signatures.message_signing_input(message_hash), (signer or keypair).private_key)
    return Message(
        message_hash=message_hash,
        topic_id=topic_id,
        type=msg_type,
        sender=sender,
        signature=encode_base64(signature),
        data=data_b64,
        prev_hash=prev_hash,
        state_head=state_head,
        server_timestamp=ts,
    )


def chain(space_id, topic_id, keypair, count, *, msg_type="chat.text", start_ts=1000, state_head=_UNSET) -> list[Message]:
    msgs, prev = [], None
    for i in range(count):
        m = make_msg(
            space_id, topic_id, msg_type, prev, f"m{i}".encode(), keypair,
            ts=start_ts + i, state_head=state_head,
        )
        msgs.append(m)
        prev = m.message_hash
    return msgs


def select_messages(msgs: list, params) -> list:
    """Filter and order messages for a list query the way the backend does (from/to/limit)."""
    def ts(m):
        return m.server_timestamp if isinstance(m, Message) else m["server_timestamp"]

    frm = int(params["from"]) if "from" in params else None
    to = int(params["to"]) if "to" in params else None
    limit = int(params.get("limit", 100))
    if frm is not None and to is not None and frm > to:
        sel = sorted((m for m in msgs if to <= ts(m) <= frm), key=ts, reverse=True)
    else:
        sel = sorted((m for m in msgs if (frm is None or ts(m) >= frm) and (to is None or ts(m) <= to)), key=ts)
    return sel[:limit]


class StateChain:
    """Builds a valid state chain, signed message by message."""

    def __init__(self, space_id: str):
        self.space_id = space_id
        self.messages: list[Message] = []

    def add(self, path: str, data: bytes, signer, *, signed_by=None, as_tool=False) -> Message:
        prev = self.messages[-1].message_hash if self.messages else None
        ts = self.messages[-1].server_timestamp + 1 if self.messages else 100
        msg = make_msg(self.space_id, "state", path, prev, data, signer, ts=ts, signer=signed_by, as_tool=as_tool)
        self.messages.append(msg)
        return msg

    def set_json(self, path: str, value, signer, *, as_tool=False) -> Message:
        import json as _json

        return self.add(path, _json.dumps(value).encode(), signer, as_tool=as_tool)

    def register(self, admin, member, caps: dict | None = None):
        """Admin adds member, with optional {cap_id: capability} rights."""
        mid = member.to_user_id()
        self.set_json(f"auth/users/{mid}", {"enabled": True, "user_id": mid}, admin)
        for cap_id, cap in (caps or {}).items():
            self.set_json(f"auth/users/{mid}/rights/{cap_id}", cap, admin)


class FakeServer:
    """Serves whatever messages the test puts in `routes`, keyed by URL path after /spaces/{id}/."""

    def __init__(self):
        self.routes: dict[str, object] = {}

    def handler(self, request: httpx.Request) -> httpx.Response:
        parts = request.url.path.strip("/").split("/", 2)
        assert parts[0] == "spaces", request.url.path
        route = parts[2]
        if route not in self.routes:
            return httpx.Response(404, json={"error": "not found"})
        body = self.routes[route]
        if isinstance(body, StateChain):
            body = body.messages
        if isinstance(body, list):
            body = select_messages(body, request.url.params)
            body = {"messages": [dataclasses.asdict(m) if isinstance(m, Message) else m for m in body]}
        elif isinstance(body, Message):
            body = dataclasses.asdict(body)
        return httpx.Response(200, json=body)


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def owner():
    return generate_keypair()


@pytest.fixture(autouse=True)
def _patch_clients(monkeypatch):
    monkeypatch.setattr(Space, "client", property(lambda self: self._test_client))

    async def get_client(self):
        return self._test_client

    monkeypatch.setattr(AsyncSpace, "get_client", get_client)


def make_space(server, keypair, *, cls=Space, local_store=None):
    space = cls(
        space_id=keypair.to_space_id(),
        member_id=keypair.to_user_id(),
        private_key=keypair.private_key,
        symmetric_root=b"\x01" * 32,
        base_url=BASE_URL,
        local_store=local_store,
    )
    client_cls = httpx.AsyncClient if cls is AsyncSpace else httpx.Client
    space._test_client = client_cls(base_url=BASE_URL, transport=httpx.MockTransport(server.handler))
    return space


@pytest.fixture
def space(server, owner, cls):
    return make_space(server, owner, cls=cls)


def forged(msg: Message, **changes) -> Message:
    return dataclasses.replace(msg, **changes)


# ------------------------------------------------------------------
# Honest server
# ------------------------------------------------------------------


@both_classes
async def test_honest_messages_and_state_verify(space, server, owner, cls):
    sid = space.space_id
    msgs = chain(sid, "chat", owner, 3)
    server.routes["topics/chat/messages"] = msgs
    server.routes[f"topics/chat/messages/{msgs[1].message_hash}"] = msgs[1]
    state = StateChain(sid)
    state.set_json("profiles/alice", "hello", owner)
    server.routes["topics/state/messages"] = state
    server.routes["state"] = state.messages

    assert [m.message_hash for m in await call(space.get_messages("chat", use_cache=False))] == [m.message_hash for m in msgs]
    assert (await call(space.get_message("chat", msgs[1].message_hash, use_cache=False))).message_hash == msgs[1].message_hash
    assert await call(space.get_plaintext_state("profiles/alice")) == '"hello"'
    assert len(await call(space.get_state_history())) == 1


@both_classes
async def test_state_delete_with_empty_data_verifies(space, server, owner, cls):
    """Empty data means delete; it's hashed like any other value, not skipped."""
    state = StateChain(space.space_id)
    state.set_json("profiles/x", {"v": 1}, owner)
    delete = state.add("profiles/x", b"", owner)
    assert delete.data == ""
    server.routes["topics/state/messages"] = state
    server.routes["state"] = state.messages

    with pytest.raises(NotFoundError):
        await call(space.get_plaintext_state("profiles/x"))
    assert (await call(space.get_state_history()))[-1].data == ""


# ------------------------------------------------------------------
# Wrong signature
# ------------------------------------------------------------------


@pytest.fixture
def bad_sig_msgs(owner):
    """Messages claiming to be from owner but signed by someone else, so the hash is still valid."""
    mallory = generate_keypair()
    sid = owner.to_space_id()
    return {
        "chat": make_msg(sid, "chat", "chat.text", None, b"hi", owner, signer=mallory),
        "state": make_msg(sid, "state", "profiles/alice", None, b"hi", owner, signer=mallory),
    }


@both_classes
async def test_get_messages_rejects_bad_signature(space, server, bad_sig_msgs, cls):
    server.routes["topics/chat/messages"] = [bad_sig_msgs["chat"]]
    with pytest.raises(SignatureError):
        await call(space.get_messages("chat", use_cache=False))
    # Per-message checks run even when chain validation is off
    with pytest.raises(SignatureError):
        await call(space.get_messages("chat", use_cache=False, validate_chain=False))


@both_classes
async def test_get_message_rejects_bad_signature(space, server, bad_sig_msgs, cls):
    m = bad_sig_msgs["chat"]
    server.routes[f"topics/chat/messages/{m.message_hash}"] = m
    with pytest.raises(SignatureError):
        await call(space.get_message("chat", m.message_hash, use_cache=False))


@both_classes
async def test_get_state_rejects_bad_signature(space, server, bad_sig_msgs, cls):
    server.routes["topics/state/messages"] = [bad_sig_msgs["state"]]
    with pytest.raises(SignatureError):
        await call(space.get_plaintext_state("profiles/alice"))


@both_classes
async def test_state_history_rejects_bad_signature(space, server, bad_sig_msgs, cls):
    server.routes["state"] = [bad_sig_msgs["state"]]
    with pytest.raises(SignatureError):
        await call(space.get_state_history())


@pytest.mark.parametrize("signature", ["", "not base64!!", base64.b64encode(b"\x00" * 64).decode()])
@both_classes
async def test_malformed_signature_rejected(space, server, owner, signature, cls):
    m = forged(make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner), signature=signature)
    server.routes["topics/chat/messages"] = [m]
    with pytest.raises(SignatureError):
        await call(space.get_messages("chat", use_cache=False))


# ------------------------------------------------------------------
# Wrong or altered message
# ------------------------------------------------------------------


@both_classes
async def test_missing_data_rejected(space, server, owner, cls):
    """A server can't skip the hash check by nulling out data."""
    m = forged(make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner), data=None)
    server.routes["topics/chat/messages"] = [m]
    # Caught by the field type check (audit H2) before the hash is computed
    with pytest.raises(ValidationError):
        await call(space.get_messages("chat", use_cache=False, validate_chain=False))


@pytest.mark.parametrize(
    "field,value",
    [
        ("data", encode_base64(b"forged")),
        ("type", "chat.other"),
        ("prev_hash", None),
        ("state_head", "MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY"),
    ],
)
@both_classes
async def test_altered_message_rejected(space, server, owner, field, value, cls):
    msgs = chain(space.space_id, "chat", owner, 2)
    server.routes["topics/chat/messages"] = [msgs[0], forged(msgs[1], **{field: value})]
    with pytest.raises(ChainError):
        await call(space.get_messages("chat", use_cache=False, validate_chain=False))


@both_classes
async def test_get_messages_rejects_other_topic(space, server, owner, cls):
    """Another topic's chain is internally valid, but it isn't the topic we asked for."""
    server.routes["topics/chat/messages"] = chain(space.space_id, "secret", owner, 2)
    with pytest.raises(ChainError):
        await call(space.get_messages("chat", use_cache=False))


@both_classes
async def test_get_message_rejects_different_message(space, server, owner, cls):
    msgs = chain(space.space_id, "chat", owner, 2)
    server.routes[f"topics/chat/messages/{msgs[0].message_hash}"] = msgs[1]
    with pytest.raises(ChainError):
        await call(space.get_message("chat", msgs[0].message_hash, use_cache=False))


@both_classes
async def test_state_history_rejects_non_state_messages(space, server, owner, cls):
    server.routes["state"] = chain(space.space_id, "chat", owner, 1)
    with pytest.raises(ChainError):
        await call(space.get_state_history())


@both_classes
async def test_message_from_another_space_rejected(space, server, owner, cls):
    other_space = generate_keypair().to_space_id()
    server.routes["topics/chat/messages"] = chain(other_space, "chat", owner, 1)
    with pytest.raises(ChainError):
        await call(space.get_messages("chat", use_cache=False))


@both_classes
async def test_unlinked_messages_rejected(space, server, owner, cls):
    """Each message verifies on its own, but the server left one out of the middle."""
    m0, _m1, m2 = chain(space.space_id, "chat", owner, 3)
    server.routes["topics/state/messages"] = StateChain(space.space_id)
    server.routes["topics/chat/messages"] = [m0, m2]
    with pytest.raises(ChainError):
        await call(space.get_messages("chat", use_cache=False))
    # Only the per-message checks run when chain validation is off
    assert len(await call(space.get_messages("chat", use_cache=False, validate_chain=False))) == 2


# ------------------------------------------------------------------
# Cache and gap fill
# ------------------------------------------------------------------


@both_classes
async def test_get_message_does_not_cache_unverified(server, owner, tmp_path, cls):
    store = LocalMessageStore(tmp_path / "a.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    m = forged(make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner), data=encode_base64(b"forged"))
    server.routes[f"topics/chat/messages/{m.message_hash}"] = m

    with pytest.raises(ChainError):
        await call(space.get_message("chat", m.message_hash))
    assert store.get_message(space.space_id, "chat", m.message_hash) is None


@both_classes
async def test_get_message_caches_verified_and_authorized(server, owner, tmp_path, cls):
    store = LocalMessageStore(tmp_path / "a.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    server.routes["topics/state/messages"] = StateChain(space.space_id)
    m = make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner)
    server.routes[f"topics/chat/messages/{m.message_hash}"] = m

    assert (await call(space.get_message("chat", m.message_hash))).message_hash == m.message_hash
    assert store.get_message(space.space_id, "chat", m.message_hash) is not None


@both_classes
async def test_get_message_rejects_unauthorized_sender_and_does_not_cache(server, owner, tmp_path, cls):
    """Validly signed, but by a key that isn't a member of the space."""
    store = LocalMessageStore(tmp_path / "a.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    server.routes["topics/state/messages"] = StateChain(space.space_id)
    m = make_msg(space.space_id, "chat", "chat.text", None, b"hi", generate_keypair())
    server.routes[f"topics/chat/messages/{m.message_hash}"] = m

    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_message("chat", m.message_hash))
    assert store.get_message(space.space_id, "chat", m.message_hash) is None


@both_classes
async def test_get_message_authorizes_cache_hits(server, owner, tmp_path, cls):
    """A message already in the local store is still checked against the verified state."""
    store = LocalMessageStore(tmp_path / "a.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    server.routes["topics/state/messages"] = StateChain(space.space_id)
    m = make_msg(space.space_id, "chat", "chat.text", None, b"hi", generate_keypair())
    store.put_message(space.space_id, m)

    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_message("chat", m.message_hash))


@both_classes
async def test_get_message_errors(space, server, owner, cls):
    m = make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner)
    with pytest.raises(NotFoundError):
        await call(space.get_message("chat", m.message_hash, use_cache=False))

    server.handler = lambda request: httpx.Response(500, text="boom")
    space._test_client = make_space(server, owner, cls=cls)._test_client
    with pytest.raises(ValidationError):
        await call(space.get_message("chat", m.message_hash, use_cache=False))


@both_classes
async def test_gap_fill_does_not_swallow_bad_message(server, owner, tmp_path, cls):
    store = LocalMessageStore(tmp_path / "a.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    m0, m1, m2 = chain(space.space_id, "chat", owner, 3)
    store.put_message(space.space_id, m0)

    # Newer page skips m1, so the client fills the gap by hash; the server forges m1
    server.routes["topics/chat/messages"] = [m2]
    server.routes[f"topics/chat/messages/{m1.message_hash}"] = forged(m1, data=encode_base64(b"forged"))

    with pytest.raises(ChainError):
        await call(space.get_messages("chat"))


@both_classes
async def test_new_messages_must_link_to_the_cache(server, owner, tmp_path, cls):
    """The server's newer page doesn't link to the cached chain, and it won't fill the gap."""
    store = LocalMessageStore(tmp_path / "a.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    m0, _m1, m2 = chain(space.space_id, "chat", owner, 3)
    store.put_message(space.space_id, m0)
    server.routes["topics/chat/messages"] = [m2]  # m1 is missing, and fetching it by hash 404s

    with pytest.raises(ChainError):
        await call(space.get_messages("chat"))
    assert store.get_message(space.space_id, "chat", m2.message_hash) is None


@both_classes
async def test_gap_fill_with_honest_server(server, owner, tmp_path, cls):
    store = LocalMessageStore(tmp_path / "a.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    m0, m1, m2 = chain(space.space_id, "chat", owner, 3)
    store.put_message(space.space_id, m0)
    server.routes["topics/chat/messages"] = [m2]
    server.routes[f"topics/chat/messages/{m1.message_hash}"] = m1

    assert [m.message_hash for m in await call(space.get_messages("chat"))] == [m.message_hash for m in (m0, m1, m2)]


# ------------------------------------------------------------------
# Async client
# ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_get_state_rejects_non_member_write(server, owner):
    space = make_space(server, owner, cls=AsyncSpace)
    state = StateChain(space.space_id)
    state.set_json("profiles/alice", "a", generate_keypair())  # never added to the space
    server.routes["topics/state/messages"] = state
    with pytest.raises(UnauthorizedWriteError):
        await space.get_plaintext_state("profiles/alice")


@pytest.mark.asyncio
async def test_async_stream_messages_rejects_bad_message(server, owner, bad_sig_msgs, monkeypatch):
    space = make_space(server, owner, cls=AsyncSpace)
    good = make_msg(space.space_id, "chat", "chat.text", None, b"ok", owner)

    async def fake_stream(self, include_pings=False):
        yield dataclasses.asdict(good)
        yield dataclasses.asdict(bad_sig_msgs["chat"])

    monkeypatch.setattr(AsyncSpace, "stream", fake_stream)
    received = []
    with pytest.raises(SignatureError):
        async for msg in space.stream_messages():
            received.append(msg.message_hash)
    assert received == [good.message_hash]


# ------------------------------------------------------------------
# Field types (audit H2): Message is a plain dataclass, so JSON of any type
# would otherwise get through Message(**json)
# ------------------------------------------------------------------

BAD_FIELDS = [
    ("data", []),
    ("data", 0),
    ("data", {}),
    ("data", "not base64!"),
    ("data", "aGVsbG8"),
    ("data", "aB=="),
    ("data", "aGVsbG8-"),
    ("data", "b|null"),
    ("data", " "),
    ("topic_id", 1),
    ("topic_id", ""),
    ("topic_id", "a"),
    ("topic_id", "Chat"),
    ("topic_id", "chat|other"),
    ("topic_id", "chat "),
    ("type", ["chat.text"]),
    ("type", ""),
    ("type", "/chat.text"),
    ("type", "chat.text/"),
    ("type", "chat//text"),
    ("type", "chat|text"),
    ("type", "chat text"),
    ("type", "chat/{any}"),
    ("type", "é"),
    ("type", "t|MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY"),
    ("sender", None),
    ("signature", 7),
    ("message_hash", {}),
    ("server_timestamp", 1000.5),
    ("server_timestamp", 1000.0),
    ("server_timestamp", "1000"),
    ("server_timestamp", True),
    ("server_timestamp", -(2**60)),
    ("prev_hash", 0),
    ("prev_hash", ""),
    ("prev_hash", "not base64!"),
    ("prev_hash", "UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"),
    ("state_head", 0),
    ("state_head", ""),
    ("state_head", []),
    ("state_head", "UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"),
    ("state_head", "MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY="),
    ("state_head", "MEjp92pzwPSZ/sS4dhG109sUTMnt6OfjHotO94M/3ZL3"),
]
BAD_FIELD_IDS = [f"{f}={v!r}" for f, v in BAD_FIELDS]


def _raw(*msgs: Message) -> dict:
    """A list response served as-is (the fake server's filtering can't handle odd timestamps)."""
    return {"messages": [dataclasses.asdict(m) for m in msgs], "has_more": False}


@pytest.mark.parametrize("field,value", BAD_FIELDS, ids=BAD_FIELD_IDS)
@both_classes
async def test_get_messages_rejects_wrong_field_type(space, server, owner, field, value, cls):
    m = forged(make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner), **{field: value})
    server.routes["topics/chat/messages"] = _raw(m)
    with pytest.raises(ValidationError, match="from the server has"):
        await call(space.get_messages("chat", use_cache=False, validate_chain=False))


@pytest.mark.parametrize("field,value", BAD_FIELDS, ids=BAD_FIELD_IDS)
@both_classes
async def test_get_message_rejects_wrong_field_type(space, server, owner, field, value, cls):
    m = make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner)
    server.routes[f"topics/chat/messages/{m.message_hash}"] = forged(m, **{field: value})
    with pytest.raises(ValidationError, match="from the server has"):
        await call(space.get_message("chat", m.message_hash, use_cache=False))


@pytest.mark.parametrize("field,value", BAD_FIELDS, ids=BAD_FIELD_IDS)
@both_classes
async def test_state_sync_rejects_wrong_field_type(space, server, owner, field, value, cls):
    state = StateChain(space.space_id)
    state.set_json("profiles/a", 1, owner)
    state.set_json("profiles/b", 1, owner)
    server.routes["topics/state/messages"] = _raw(state.messages[0], forged(state.messages[1], **{field: value}))
    with pytest.raises(ValidationError, match="from the server has"):
        await call(space.sync_state())


@both_classes
async def test_gap_fill_rejects_wrong_field_type(server, owner, tmp_path, cls):
    store = LocalMessageStore(tmp_path / "a.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    m0, m1, m2 = chain(space.space_id, "chat", owner, 3)
    store.put_message(space.space_id, m0)
    server.routes["topics/chat/messages"] = [m2]
    server.routes[f"topics/chat/messages/{m1.message_hash}"] = forged(m1, server_timestamp=1001.0)
    with pytest.raises(ValidationError, match="from the server has"):
        await call(space.get_messages("chat"))
    assert store.get_message(space.space_id, "chat", m2.message_hash) is None


@pytest.mark.parametrize("field,value", BAD_FIELDS, ids=BAD_FIELD_IDS)
@pytest.mark.asyncio
async def test_async_stream_messages_rejects_wrong_field_type(server, owner, monkeypatch, field, value):
    space = make_space(server, owner, cls=AsyncSpace)
    bad = forged(make_msg(space.space_id, "chat", "chat.text", None, b"hi", owner), **{field: value})

    async def fake_stream(self, include_pings=False):
        yield dataclasses.asdict(bad)

    monkeypatch.setattr(AsyncSpace, "stream", fake_stream)
    with pytest.raises(ValidationError, match="from the server has"):
        async for _ in space.stream_messages():
            pass
