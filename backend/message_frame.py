"""Canonical binary message frames and their shared field validation.

This is the only production builder for the message-v2 hash input. Wire
models and direct callers use the same validators so no pipe-joined or
unvalidated alternate hash path remains.
"""

import base64
import binascii
import re
from typing import Optional

from identifiers import decode_canonical_message_id, validate_message_anchors
from path_validation import RESERVED_WILDCARDS, validate_user_path
from signatures import MESSAGE_LABEL


_TOPIC_ID_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$")
_TYPE_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")
_NULL_FIELD = b"\xff\xff\xff\xff"
_FIELD_COUNT = 7


def validate_topic_id(topic_id: object) -> str:
    """Return a canonical topic ID or raise ``ValueError``."""
    if not isinstance(topic_id, str) or _TOPIC_ID_PATTERN.fullmatch(topic_id) is None:
        raise ValueError(
            "Invalid topic_id format. Must be 2-64 characters, lowercase "
            "alphanumeric with hyphens/underscores, starting and ending with alphanumeric."
        )
    return topic_id


def validate_message_type(msg_type: object) -> str:
    """Return a nonempty ASCII slash-segmented message type."""
    if not isinstance(msg_type, str) or not msg_type or not msg_type.isascii():
        raise ValueError("Invalid type: expected a nonempty ASCII string")
    segments = msg_type.split("/")
    if any(segment in RESERVED_WILDCARDS for segment in segments):
        raise ValueError("Invalid type: reserved wildcard segments are not allowed")
    if any(_TYPE_SEGMENT_PATTERN.fullmatch(segment) is None for segment in segments):
        raise ValueError(
            "Invalid type: expected one or more nonempty [A-Za-z0-9._-] segments "
            "separated by single '/'"
        )
    return msg_type


def validate_message_data(data: object) -> str:
    """Return canonical padded standard base64, or the distinct empty string."""
    if not isinstance(data, str):
        raise ValueError("Invalid data: expected canonical standard base64 or empty string")
    if data == "":
        return data
    if "|" in data:
        raise ValueError("Invalid data: '|' is not allowed")
    try:
        raw = base64.b64decode(data.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("Invalid data: expected canonical standard base64") from exc
    if base64.b64encode(raw).decode("ascii") != data:
        raise ValueError("Invalid data: base64 is not canonical")
    return data


def validate_message_hash(message_hash: object) -> str:
    """Return a required canonical typed MESSAGE identifier."""
    try:
        decode_canonical_message_id(message_hash)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "message_hash must be a canonical typed MESSAGE identifier"
        ) from exc
    return message_hash


def _u32be(value: int) -> bytes:
    return value.to_bytes(4, "big")


def _validate_field_length(length: int) -> int:
    """Reject lengths that cannot be represented distinctly from null."""
    if (
        not isinstance(length, int)
        or isinstance(length, bool)
        or not 0 <= length < 0xFFFFFFFF
    ):
        raise ValueError("Invalid field length: expected 0 <= length < 0xffffffff")
    return length


def _field(value: object) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Message frame fields must be strings")
    raw = value.encode("utf-8")
    length = _validate_field_length(len(raw))
    return _u32be(length) + raw


def _nullable_field(value: Optional[str]) -> bytes:
    return _NULL_FIELD if value is None else _field(value)


def encode_message_frame(
    space_id: str,
    topic_id: str,
    msg_type: str,
    prev_hash: Optional[str],
    data: str,
    sender: str,
    state_head: Optional[str],
) -> bytes:
    """Build the exact binary frame hashed for message signature v2.

    Field lengths are UTF-8 byte lengths. Null anchors use 0xffffffff;
    empty data uses a zero length and remains distinct from null and "null".
    """
    topic_id = validate_topic_id(topic_id)
    msg_type = validate_message_type(msg_type)
    if topic_id == "state":
        # Canonical type validation always happens before state-path processing.
        validate_user_path(msg_type)
    data = validate_message_data(data)
    prev_hash, state_head = validate_message_anchors(
        topic_id, prev_hash, state_head
    )

    return b"".join((
        MESSAGE_LABEL,
        _u32be(_FIELD_COUNT),
        _field(space_id),
        _field(topic_id),
        _field(msg_type),
        _nullable_field(prev_hash),
        _field(data),
        _field(sender),
        _nullable_field(state_head),
    ))
