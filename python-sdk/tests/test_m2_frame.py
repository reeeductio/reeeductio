"""Normative binary message-frame and centralized validation regressions."""

import dataclasses
import hashlib
import json
import struct

import httpx
import pytest

from reeeductio import ChainConflictError, StateHeadConflictError, ValidationError
from reeeductio.client import AsyncSpace
from reeeductio.crypto import generate_keypair
from reeeductio.local_store import LocalMessageStore
from reeeductio.messages import (
    compute_message_hash,
    encode_message_frame,
    get_messages,
    post_message,
    post_message_async,
    validate_message_chain,
    validate_message_chain_with_anchor,
    validate_message_fields,
)
from reeeductio.replay import StateReplay
from reeeductio import topic_cache

from .parity import both_classes, call
from .test_m2_stream import drain, install_stream
from .test_message_verification import (  # noqa: F401
    FakeServer,
    StateChain,
    _patch_clients,
    chain,
    make_msg,
    make_space,
)

PREFIX = b"reeeductio message v2|"
SPACE = "SAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
USER = "UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
DATA = "eyJyb2xlIjoiYWRtaW4ifQ=="
NULL_HASH = "MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY"
NON_NULL_HASH = "MEjp92pzwPSZ_sS4dhG109sUTMnt6OfjHotO94M_3ZL3"


def u32(value):
    return struct.pack(">I", value)


def raw_field(value):
    encoded = value.encode("utf-8") if isinstance(value, str) else value
    return u32(len(encoded)) + encoded


def raw_nullable(value):
    return u32(0xFFFFFFFF) if value is None else raw_field(value)


def raw_frame(fields):
    assert len(fields) == 7
    return PREFIX + u32(7) + b"".join(
        raw_nullable(value) if index in (3, 6) else raw_field(value)
        for index, value in enumerate(fields)
    )


def decode_frame(frame):
    assert frame.startswith(PREFIX)
    offset = len(PREFIX)

    def take_u32():
        nonlocal offset
        value = struct.unpack(">I", frame[offset : offset + 4])[0]
        offset += 4
        return value

    assert take_u32() == 7
    fields = []
    for index in range(7):
        length = take_u32()
        if index in (3, 6) and length == 0xFFFFFFFF:
            fields.append(None)
            continue
        raw = frame[offset : offset + length]
        assert len(raw) == length
        offset += length
        fields.append(raw.decode("utf-8"))
    assert offset == len(frame)
    return fields


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def owner():
    return generate_keypair()


@pytest.mark.parametrize(
    "topic_id,msg_type,prev_hash,state_head,expected_hash",
    [
        ("state", f"auth/users/{USER}", None, None, NULL_HASH),
        ("chat", "chat.text", None, NULL_HASH, NON_NULL_HASH),
    ],
)
def test_exact_binary_frame_and_shared_hash(topic_id, msg_type, prev_hash, state_head, expected_hash):
    fields = [SPACE, topic_id, msg_type, prev_hash, DATA, USER, state_head]
    frame = encode_message_frame(*fields)
    assert frame == raw_frame(fields)
    assert decode_frame(frame) == fields
    assert compute_message_hash(*fields) == expected_hash
    assert hashlib.sha256(frame).digest() == hashlib.sha256(raw_frame(fields)).digest()


def test_null_empty_data_null_text_and_utf8_byte_lengths():
    base = [SPACE, "chat", "chat.text", None, "", USER, None]
    empty_frame = encode_message_frame(*base)
    null_text_frame = encode_message_frame(SPACE, "chat", "chat.text", None, "null", USER, None)
    assert decode_frame(empty_frame)[4] == ""
    assert decode_frame(null_text_frame)[4] == "null"
    assert compute_message_hash(*base) != compute_message_hash(
        SPACE, "chat", "chat.text", None, "null", USER, None
    )
    assert raw_nullable(None) == u32(0xFFFFFFFF)
    assert raw_nullable("null") == u32(4) + b"null"
    with pytest.raises(ValueError):
        compute_message_hash(SPACE, "chat", "chat.text", None, None, USER, None)
    with pytest.raises(ValueError):
        compute_message_hash(SPACE, "chat", "chat.text", "null", DATA, USER, None)
    with pytest.raises(ValueError):
        compute_message_hash(SPACE, "chat", "chat.text", None, DATA, USER, "null")

    unicode_fields = [SPACE, "chat", "chat.text", None, DATA, "é", None]
    unicode_frame = encode_message_frame(*unicode_fields)
    assert decode_frame(unicode_frame) == unicode_fields
    assert u32(2) + "é".encode("utf-8") in unicode_frame
    assert u32(1) + "é".encode("utf-8") not in unicode_frame


def test_reviewer_pipe_collision_is_rejected_and_binary_frames_are_injective():
    # These different seven-field tuples have identical legacy pipe joining.
    fields_a = [SPACE, "chat", "t", NULL_HASH, DATA, USER, f"{NON_NULL_HASH}|x"]
    fields_b = [SPACE, "chat", f"t|{NULL_HASH}", DATA, USER, NON_NULL_HASH, "x"]
    legacy_a = "|".join("null" if value is None else value for value in fields_a)
    legacy_b = "|".join("null" if value is None else value for value in fields_b)
    assert legacy_a == legacy_b

    frame_a = raw_frame(fields_a)
    frame_b = raw_frame(fields_b)
    assert frame_a != frame_b
    assert hashlib.sha256(frame_a).digest() != hashlib.sha256(frame_b).digest()
    assert decode_frame(frame_a) == fields_a
    assert decode_frame(frame_b) == fields_b

    # A naive pipe re-split invents an eighth field and a different frame/hash.
    resplit = legacy_b.split("|")
    assert len(resplit) == 8
    resplit_frame = PREFIX + u32(len(resplit)) + b"".join(raw_field(value) for value in resplit)
    assert resplit_frame != frame_b
    assert hashlib.sha256(resplit_frame).digest() != hashlib.sha256(frame_b).digest()

    with pytest.raises(ValueError, match="type"):
        compute_message_hash(SPACE, "chat", f"t|{NULL_HASH}", None, DATA, USER, None)


def test_normative_resplit_pair_has_same_pipe_encoding_but_distinct_binary_frames():
    h = "MNe4FJD5dTrx-mqKQlF9QxleqxlmdNI3KyZNAbtXg1WN"
    d = "ZGF0YQ=="
    fields_a = [SPACE, "chat", "t|" + h, None, d, USER, None]
    fields_b = [SPACE, "chat", "t", h, "null|" + d, USER, None]

    def legacy(fields):
        return "|".join("null" if value is None else value for value in fields)

    expected_pipe = f"{SPACE}|chat|t|{h}|null|{d}|{USER}|null"
    assert legacy(fields_a) == legacy(fields_b) == expected_pipe

    frame_a = raw_frame(fields_a)
    frame_b = raw_frame(fields_b)
    assert frame_a != frame_b
    assert hashlib.sha256(frame_a).digest() != hashlib.sha256(frame_b).digest()
    assert decode_frame(frame_a) == fields_a
    assert decode_frame(frame_b) == fields_b

    with pytest.raises(ValueError, match="type"):
        compute_message_hash(*fields_a)
    with pytest.raises(ValueError, match="data"):
        compute_message_hash(*fields_b)


@pytest.mark.parametrize("index", [0, 5], ids=["space_id", "sender"])
@pytest.mark.parametrize("value", [None, 17, b"bytes"])
def test_frame_rejects_non_string_space_id_and_sender(index, value):
    fields = [SPACE, "chat", "chat.text", None, DATA, USER, None]
    fields[index] = value
    with pytest.raises(ValueError, match="strings"):
        encode_message_frame(*fields)
    with pytest.raises(ValueError, match="strings"):
        compute_message_hash(*fields)


INVALID_FIELDS = [
    ("topic_id", ""),
    ("topic_id", "a"),
    ("topic_id", "Chat"),
    ("topic_id", "-chat"),
    ("topic_id", "chat-"),
    ("topic_id", "chat|other"),
    ("topic_id", "chat "),
    ("topic_id", "a" * 65),
    ("topic_id", None),
    ("type", ""),
    ("type", "/chat.text"),
    ("type", "chat.text/"),
    ("type", "chat//text"),
    ("type", "chat|text"),
    ("type", "chat text"),
    ("type", "chat/{any}"),
    ("type", "é"),
    ("type", None),
    ("data", None),
    ("data", 0),
    ("data", "not base64!"),
    ("data", "aGVsbG8"),
    ("data", "aGVsbG8=="),
    ("data", "aB=="),
    ("data", "aGVsbG8-"),
    ("data", "aGVsbG8_"),
    ("data", "b|null"),
    ("data", " "),
]


@pytest.mark.parametrize("field,value", INVALID_FIELDS)
def test_central_validation_covers_hash_wire_chain_and_replay(owner, field, value):
    sid = owner.to_space_id()
    values = {
        "space_id": sid,
        "topic_id": "chat",
        "msg_type": "chat.text",
        "prev_hash": None,
        "data_b64": DATA,
        "sender": owner.to_user_id(),
        "state_head": None,
    }
    values[{"type": "msg_type", "data": "data_b64"}.get(field, field)] = value
    with pytest.raises(ValueError):
        compute_message_hash(**values)

    original = make_msg(sid, "state", "profiles/a", None, b"1", owner)
    malformed = dataclasses.replace(original, **{field: value})
    with pytest.raises(ValidationError):
        validate_message_fields(malformed)
    assert not validate_message_chain(sid, [malformed])
    assert not validate_message_chain_with_anchor(sid, [malformed], None)
    with pytest.raises(ValidationError):
        topic_cache.check_chain([malformed], "state")
    replay = StateReplay(sid)
    with pytest.raises(ValidationError):
        replay.apply(malformed)
    assert replay.head is None


def test_valid_validation_boundaries(owner):
    sid = owner.to_space_id()
    assert compute_message_hash(sid, "ab", "A._-", None, "", owner.to_user_id(), None)
    assert compute_message_hash(sid, "a" * 64, "a/b", None, "null", owner.to_user_id(), None)
    with pytest.raises(ValidationError):
        topic_cache.check_chain([], "a")
    assert topic_cache.check_chain([], "ab") == []


@pytest.mark.parametrize(
    "field,value",
    [("topic_id", "a"), ("msg_type", f"t|{NULL_HASH}")],
)
def test_post_rejects_invalid_fields_before_network(owner, field, value):
    called = False

    def handler(request):
        nonlocal called
        called = True
        return httpx.Response(500)

    client = httpx.Client(base_url="http://fake", transport=httpx.MockTransport(handler))
    kwargs = {
        "client": client,
        "space_id": owner.to_space_id(),
        "topic_id": "chat",
        "msg_type": "chat.text",
        "data": b"x",
        "prev_hash": None,
        "sender_public_key_typed": owner.to_user_id(),
        "sender_private_key": owner.private_key,
        "state_head": None,
    }
    kwargs[field] = value
    with pytest.raises(ValueError):
        post_message(**kwargs)
    assert not called


@both_classes
@pytest.mark.parametrize("topic_id", ["chat", "state"])
@pytest.mark.parametrize(
    "detail,expected_type",
    [
        pytest.param("State head conflict", StateHeadConflictError, id="state-head"),
        pytest.param("State head conflict: stale anchor", StateHeadConflictError, id="state-head-detail"),
        pytest.param("Chain conflict", ChainConflictError, id="chain"),
        pytest.param("Data operation conflict", ChainConflictError, id="other-operation"),
        pytest.param(
            "Data path conflict: State head conflict was not the cause",
            ChainConflictError,
            id="misleading-nested-detail",
        ),
        pytest.param("State head conflictish", ChainConflictError, id="similar-prefix"),
    ],
)
async def test_message_409_detail_classification(owner, cls, topic_id, detail, expected_type):
    posts = []

    def handler(request):
        posts.append(json.loads(request.content))
        return httpx.Response(409, json={"detail": detail})

    client_cls = httpx.AsyncClient if cls is AsyncSpace else httpx.Client
    client = client_cls(base_url="http://fake", transport=httpx.MockTransport(handler))
    function = post_message_async if cls is AsyncSpace else post_message

    with pytest.raises(ChainConflictError) as exc:
        await call(
            function(
                client=client,
                space_id=owner.to_space_id(),
                topic_id=topic_id,
                msg_type="chat.text" if topic_id == "chat" else "profiles/a",
                data=b"x",
                prev_hash=None,
                sender_public_key_typed=owner.to_user_id(),
                sender_private_key=owner.private_key,
                state_head=None,
            )
        )

    assert type(exc.value) is expected_type
    assert len(posts) == 1


def test_low_level_empty_list_rejects_invalid_topic_before_http():
    called = False

    def handler(request):
        nonlocal called
        called = True
        return httpx.Response(200, json={"messages": []})

    client = httpx.Client(base_url="http://fake", transport=httpx.MockTransport(handler))
    with pytest.raises(ValidationError):
        get_messages(client, SPACE, "a")
    assert not called


@both_classes
@pytest.mark.parametrize("topic_id", ["", "a", "Chat", "chat|other", "chat ", "a" * 65])
async def test_direct_space_rejects_invalid_topic_on_empty_cache_and_list(
    server, owner, tmp_path, topic_id, cls
):
    store = LocalMessageStore(tmp_path / "empty.db")
    space = make_space(server, owner, cls=cls, local_store=store)
    with pytest.raises(ValidationError):
        await call(space.get_messages(topic_id))
    assert store.count_messages(space.space_id) == 0


@both_classes
async def test_direct_space_rejects_invalid_topic_on_single_read_and_post(server, owner, cls):
    space = make_space(server, owner, cls=cls)
    with pytest.raises(ValidationError):
        await call(space.get_message("a", NULL_HASH))
    with pytest.raises(ValidationError):
        await call(space.post_message("a", "chat.text", b"x"))


@both_classes
@pytest.mark.parametrize("method", ["post_message", "set_plaintext_state"])
async def test_direct_write_rejects_invalid_type_before_state_sync(
    server, owner, monkeypatch, method, cls
):
    space = make_space(server, owner, cls=cls)
    if isinstance(space, AsyncSpace):
        async def fail_sync():
            raise AssertionError("state sync must not be reached")
    else:
        def fail_sync():
            raise AssertionError("state sync must not be reached")
    monkeypatch.setattr(space, "sync_state", fail_sync)

    with pytest.raises(ValidationError):
        if method == "post_message":
            await call(space.post_message("chat", "chat|text", b"x"))
        else:
            await call(space.set_plaintext_state("/leading-slash", "x"))


@both_classes
@pytest.mark.parametrize(
    "field,value",
    [("topic_id", "a"), ("type", "chat|text"), ("data", "aB==")],
)
async def test_gap_fill_rejects_malformed_fields_without_cache_advance(
    server, owner, tmp_path, field, value, cls
):
    store = LocalMessageStore(tmp_path / "gap.db")
    space = make_space(server, owner, cls=cls, local_store=store)
    sid = space.space_id
    server.routes["topics/state/messages"] = StateChain(sid)
    m0, m1, m2 = chain(sid, "chat", owner, 3)
    store.put_message(sid, m0)
    server.routes["topics/chat/messages"] = [m2]
    server.routes[f"topics/chat/messages/{m1.message_hash}"] = dataclasses.replace(m1, **{field: value})

    with pytest.raises(ValidationError):
        await call(space.get_messages("chat"))
    assert store.get_head(sid, "chat").message_hash == m0.message_hash
    assert store.get_message(sid, "chat", m2.message_hash) is None


@both_classes
@pytest.mark.parametrize(
    "field,value",
    [("topic_id", "a"), ("type", "chat|text"), ("data", "aB==")],
)
async def test_sync_async_streams_reject_malformed_fields_without_advancing(
    server, owner, tmp_path, monkeypatch, field, value, cls
):
    store = LocalMessageStore(tmp_path / "stream.db")
    space = make_space(server, owner, cls=cls, local_store=store)
    server.routes["topics/state/messages"] = StateChain(space.space_id)
    malformed = dataclasses.replace(
        make_msg(space.space_id, "chat", "chat.text", None, b"x", owner), **{field: value}
    )
    states = install_stream(monkeypatch, space, [[malformed]])

    got, err = await drain(space)
    assert got == []
    assert isinstance(err, ValidationError)
    assert states[0].watermark.maximum is None
    assert states[0].heads == {}
    assert store.count_messages(space.space_id) == 0
