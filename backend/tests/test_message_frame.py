"""Binary message-frame layout, injectivity, and shared validation tests."""

import asyncio
import hashlib
import struct
import sys
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).parent))

import conftest
import main as main_module
import message_frame as frame_module
from crypto import CryptoUtils
from identifiers import validate_message_anchors
from main import Message, MessagePost
from message_frame import (
    _field as _production_field,
    _validate_field_length,
    encode_message_frame,
)

from .test_signatures import (
    VECTOR_LEGACY_MESSAGE_HASH,
    VECTOR_MESSAGE_DATA,
    VECTOR_MESSAGE_HASH,
    VECTOR_SPACE_ID,
    VECTOR_USER_ID,
)


PREFIX = b"reeeductio message v2|"
COLLISION_TYPE = f"t|{VECTOR_MESSAGE_HASH}"
COLLISION_HASH = VECTOR_LEGACY_MESSAGE_HASH
COLLISION_DATA = "ZGF0YQ=="
INVALID_TOPICS = [
    "", "a", "a|", "Chat", "-chat", "chat-", "a" * 65, None, "é",
]
INVALID_TYPES = [
    "", "/chat", "chat/", "chat//text", "chat|text", "chat text",
    "chat/{...}", "é", None, COLLISION_TYPE,
]
INVALID_DATA = [
    None, 0, "|", "not base64!", "ZGF0YQ", "ZGF0YQ==\n",
    "ZGF0YR==", "-_8=", "Z===",
]


def _field(value):
    raw = value.encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def _nullable_field(value):
    return b"\xff\xff\xff\xff" if value is None else _field(value)


def _raw_frame(space_id, topic_id, msg_type, prev_hash, data, sender, state_head):
    """Test-only encoder: deliberately permits invalid fields for collision tests."""
    return b"".join((
        PREFIX,
        struct.pack(">I", 7),
        _field(space_id),
        _field(topic_id),
        _field(msg_type),
        _nullable_field(prev_hash),
        _field(data),
        _field(sender),
        _nullable_field(state_head),
    ))


def _old_pipe_frame(fields):
    return "|".join(
        "null" if value is None else value for value in fields
    ).encode("utf-8")


def _decode_frame(frame):
    """Independent test decoder returning fields and their encoded lengths."""
    assert frame.startswith(PREFIX)
    offset = len(PREFIX)
    count = struct.unpack_from(">I", frame, offset)[0]
    offset += 4
    assert count == 7
    fields = []
    lengths = []
    for index in range(count):
        length = struct.unpack_from(">I", frame, offset)[0]
        offset += 4
        lengths.append(length)
        if length == 0xFFFFFFFF:
            assert index in (3, 6)
            fields.append(None)
            continue
        raw = frame[offset:offset + length]
        assert len(raw) == length
        offset += length
        fields.append(raw.decode("utf-8"))
    assert offset == len(frame)
    return fields, lengths


def _hash_kwargs():
    return {
        "space_id": VECTOR_SPACE_ID,
        "topic_id": "chat",
        "msg_type": "chat.text",
        "prev_hash": None,
        "data": VECTOR_MESSAGE_DATA,
        "sender": VECTOR_USER_ID,
        "state_head": None,
    }


def _wire_payload(model):
    payload = {
        "type": "chat.text",
        "prev_hash": None,
        "data": VECTOR_MESSAGE_DATA,
        "message_hash": VECTOR_MESSAGE_HASH,
        "signature": "c2ln",
        "state_head": None,
    }
    if model is Message:
        payload.update(topic_id="chat", sender=VECTOR_USER_ID, server_timestamp=1)
    return payload


def test_binary_frame_round_trip_null_empty_and_utf8_lengths():
    frame = encode_message_frame(
        "é", "chat", "chat.text", None, "", VECTOR_USER_ID, None
    )
    fields, lengths = _decode_frame(frame)
    assert fields == ["é", "chat", "chat.text", None, "", VECTOR_USER_ID, None]
    assert lengths[0] == 2  # é is two UTF-8 bytes, not one character
    assert lengths[3] == lengths[6] == 0xFFFFFFFF
    assert lengths[4] == 0  # empty data, not null

    string_null = encode_message_frame(
        "é", "chat", "chat.text", None, "null", VECTOR_USER_ID, None
    )
    assert _decode_frame(string_null)[0][4] == "null"
    assert hashlib.sha256(string_null).digest() != hashlib.sha256(frame).digest()

    with pytest.raises(ValueError, match="Invalid data"):
        encode_message_frame(
            "é", "chat", "chat.text", None, None, VECTOR_USER_ID, None
        )
    with pytest.raises(ValueError, match="Invalid prev_hash"):
        validate_message_anchors("chat", "null", None)


def test_normative_resplit_pair_has_same_pipe_but_distinct_binary_frames():
    a = [
        VECTOR_SPACE_ID, "chat", "t|" + COLLISION_HASH, None,
        COLLISION_DATA, VECTOR_USER_ID, None,
    ]
    b = [
        VECTOR_SPACE_ID, "chat", "t", COLLISION_HASH,
        "null|" + COLLISION_DATA, VECTOR_USER_ID, None,
    ]
    expected_pipe = (
        f"{VECTOR_SPACE_ID}|chat|t|{COLLISION_HASH}|null|{COLLISION_DATA}|"
        f"{VECTOR_USER_ID}|null"
    ).encode("utf-8")
    assert _old_pipe_frame(a) == expected_pipe
    assert _old_pipe_frame(b) == expected_pipe

    frame_a = _raw_frame(*a)
    frame_b = _raw_frame(*b)
    assert frame_a != frame_b
    assert hashlib.sha256(frame_a).digest() != hashlib.sha256(frame_b).digest()
    assert _decode_frame(frame_a)[0] == a
    assert _decode_frame(frame_b)[0] == b

    with pytest.raises(ValueError, match="Invalid type"):
        encode_message_frame(*a)
    with pytest.raises(ValueError, match="Invalid data"):
        encode_message_frame(*b)
    with pytest.raises(ValueError, match="Invalid type"):
        CryptoUtils().compute_message_hash(*a)
    with pytest.raises(ValueError, match="Invalid data"):
        CryptoUtils().compute_message_hash(*b)


def test_reviewer_pipe_collision_is_rejected_and_resplit_changes_hash():
    # A test-only raw encoder proves that '|' is just a byte inside a
    # length-prefixed field, not a delimiter in the binary format.
    original = _raw_frame(
        VECTOR_SPACE_ID, "chat", COLLISION_TYPE, None,
        VECTOR_MESSAGE_DATA, VECTOR_USER_ID, None,
    )
    fields, _ = _decode_frame(original)
    assert fields[2] == COLLISION_TYPE

    pipe_type, injected_prev = COLLISION_TYPE.split("|", 1)
    resplit = _raw_frame(
        VECTOR_SPACE_ID, "chat", pipe_type, injected_prev,
        VECTOR_MESSAGE_DATA, VECTOR_USER_ID, None,
    )
    assert resplit != original
    assert hashlib.sha256(resplit).digest() != hashlib.sha256(original).digest()

    kwargs = _hash_kwargs()
    kwargs["msg_type"] = COLLISION_TYPE
    with pytest.raises(ValueError, match="Invalid type"):
        CryptoUtils().compute_message_hash(**kwargs)


@pytest.mark.parametrize("field,values", [
    ("topic_id", INVALID_TOPICS),
    ("msg_type", INVALID_TYPES),
    ("data", INVALID_DATA),
])
def test_every_hash_path_rejects_invalid_fields(field, values):
    for value in values:
        kwargs = _hash_kwargs()
        kwargs[field] = value
        with pytest.raises(ValueError):
            CryptoUtils().compute_message_hash(**kwargs)


@pytest.mark.parametrize("field", [
    "space_id", "topic_id", "msg_type", "prev_hash", "data", "sender", "state_head",
])
def test_frame_rejects_every_non_string_field_with_value_error(field):
    kwargs = _hash_kwargs()
    kwargs[field] = object()
    with pytest.raises(ValueError):
        encode_message_frame(**kwargs)


def test_field_length_guard_boundaries_without_large_allocation():
    assert _validate_field_length(0) == 0
    assert _validate_field_length(0xFFFFFFFE) == 0xFFFFFFFE
    for length in (-1, 0xFFFFFFFF, 0x100000000, True, 1.5):
        with pytest.raises(ValueError, match="Invalid field length"):
            _validate_field_length(length)
    with pytest.raises(ValueError, match="must be strings"):
        _production_field(object())


def test_invalid_type_precedes_state_path_processing(monkeypatch):
    def unexpected_path_validation(path):
        raise AssertionError("state-path processing occurred before type validation")

    monkeypatch.setattr(frame_module, "validate_user_path", unexpected_path_validation)
    with pytest.raises(ValueError, match="Invalid type"):
        encode_message_frame(
            VECTOR_SPACE_ID, "state", "bad|type", None,
            COLLISION_DATA, VECTOR_USER_ID, None,
        )


def test_hash_accepts_topic_boundaries_type_segments_and_empty_data():
    for topic in ("ab", "a" * 64):
        kwargs = _hash_kwargs()
        kwargs.update(topic_id=topic, msg_type="A0._-/segment-2", data="")
        assert CryptoUtils().compute_message_hash(**kwargs).startswith("M")


@pytest.mark.parametrize("model", [MessagePost, Message])
@pytest.mark.parametrize("field,values", [
    ("type", ["", "/chat", "chat/", "chat//text", "chat|text", "é", None, COLLISION_TYPE]),
    ("data", ["|", "ZGF0YQ", "ZGF0YR==", "-_8=", None, 0]),
])
def test_wire_models_share_type_and_data_validation(model, field, values):
    for value in values:
        payload = _wire_payload(model)
        payload[field] = value
        with pytest.raises(ValidationError):
            model(**payload)


@pytest.mark.parametrize("topic", INVALID_TOPICS)
def test_message_response_shares_topic_validation(topic):
    payload = _wire_payload(Message)
    payload["topic_id"] = topic
    with pytest.raises(ValidationError):
        Message(**payload)


@pytest.mark.parametrize("model", [MessagePost, Message])
def test_wire_models_require_canonical_message_hash(model):
    payload = _wire_payload(model)
    del payload["message_hash"]
    with pytest.raises(ValidationError):
        model(**payload)

    for value in ("", None, 0, VECTOR_USER_ID, VECTOR_MESSAGE_HASH + "="):
        payload = _wire_payload(model)
        payload["message_hash"] = value
        with pytest.raises(ValidationError):
            model(**payload)


@pytest.mark.parametrize("field,value", [
    ("topic_id", "chat|"),
    ("msg_type", COLLISION_TYPE),
    ("data", "ZGF0YQ"),
    ("message_hash", "not-a-message-id"),
])
def test_direct_space_post_cannot_bypass_frame_validation(
    unique_space, unique_admin_keypair, field, value
):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )
    kwargs = {
        "topic_id": "chat",
        "message_hash": VECTOR_MESSAGE_HASH,
        "msg_type": "chat.text",
        "prev_hash": None,
        "data": VECTOR_MESSAGE_DATA,
        "signature": "c2ln",
        "token": token,
        "state_head": None,
    }
    kwargs[field] = value
    with pytest.raises(ValueError):
        asyncio.run(unique_space.post_message(**kwargs))
    assert unique_space.message_store.get_messages(unique_space.space_id, "chat") == []


def test_direct_space_empty_list_still_validates_topic(
    unique_space, unique_admin_keypair, monkeypatch
):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )

    def unexpected_read(*args, **kwargs):
        raise AssertionError("store read occurred before topic validation")

    monkeypatch.setattr(unique_space.message_store, "get_messages", unexpected_read)
    with pytest.raises(ValueError, match="Invalid topic_id"):
        unique_space.get_messages("bad|", token)


def test_direct_space_lookup_validates_topic_and_message_hash(
    unique_space, unique_admin_keypair, monkeypatch
):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )

    def unexpected_read(*args, **kwargs):
        raise AssertionError("store read occurred before identifier validation")

    monkeypatch.setattr(unique_space.message_store, "get_message_by_hash", unexpected_read)
    with pytest.raises(ValueError, match="Invalid topic_id"):
        unique_space.get_message_by_hash("bad|", VECTOR_MESSAGE_HASH, token)
    with pytest.raises(ValueError, match="message_hash"):
        unique_space.get_message_by_hash("chat", "not-a-message-id", token)


def test_http_empty_list_still_validates_topic():
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials="unused")
    with pytest.raises(HTTPException) as caught:
        asyncio.run(main_module.get_messages(
            VECTOR_SPACE_ID, "bad|", credentials=credentials
        ))
    assert caught.value.status_code == 400


@pytest.mark.parametrize("topic,message_hash", [
    ("bad|", VECTOR_MESSAGE_HASH),
    ("chat", "not-a-message-id"),
])
def test_http_lookup_validates_topic_and_message_hash(topic, message_hash):
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials="unused")
    with pytest.raises(HTTPException) as caught:
        asyncio.run(main_module.get_message_by_hash(
            VECTOR_SPACE_ID, topic, message_hash, credentials
        ))
    assert caught.value.status_code == 400


@pytest.mark.parametrize("field,value", [
    ("type", COLLISION_TYPE),
    ("type", "chat//text"),
    ("data", "ZGF0YQ"),
    ("data", "ZGF0YR=="),
    ("message_hash", "not-a-message-id"),
])
def test_authorization_verification_cannot_bypass_validation(
    unique_space, unique_admin_keypair, field, value
):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )
    conftest.set_space_state(
        unique_space, "profiles/alice", {"v": 1}, token, admin
    )
    entry = unique_space.message_store.get_messages(unique_space.space_id, "state")[0]
    entry[field] = value
    assert not unique_space.authz._verify_state_entry_signature(
        unique_space.space_id, entry
    )


def test_direct_anchor_validator_rejects_state_mismatch():
    with pytest.raises(ValueError, match="state_head == prev_hash"):
        validate_message_anchors("state", None, VECTOR_MESSAGE_HASH)
