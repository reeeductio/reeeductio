"""
Domain-separated Ed25519 signatures.

One Ed25519 identity key signs several kinds of object (login challenges,
messages, data entries, admin-space registrations). Every signature input
starts with a versioned label naming its kind, so a signature made for one
kind can never verify as another. See docs-internal/SIGNATURES.md.

All signature inputs in the SDK are built here, and all signing and
verifying goes through :func:`sign` and :func:`verify`.

These labels must stay byte-identical to backend/signatures.py and
typescript-sdk/src/signatures.ts.
"""

from __future__ import annotations

import base64
import binascii

from .crypto import sign_data, verify_signature

# Labels: "reeeductio <kind> v<N>|". Each ends in "|" and none is a prefix of another.
AUTH_LABEL = b"reeeductio auth v1|"
MESSAGE_LABEL = b"reeeductio message v2|"
DATA_LABEL = b"reeeductio data v1|"
SPACE_REGISTRATION_LABEL = b"reeeductio space-registration v1|"

ALL_LABELS = (AUTH_LABEL, MESSAGE_LABEL, DATA_LABEL, SPACE_REGISTRATION_LABEL)

# Login challenges are standard base64 (with padding) of exactly this many random bytes.
CHALLENGE_BYTES = 32

# Header byte of a typed message identifier (MESSAGE type, version 0).
_MESSAGE_ID_HEADER = 0x30


def is_canonical_challenge(challenge: object) -> bool:
    """True if ``challenge`` is the canonical standard base64 of exactly 32 bytes.

    This is the only challenge format the server issues. Clients refuse to
    sign anything else, as a second line of defence behind the auth label.
    """
    if not isinstance(challenge, str):
        return False
    try:
        raw = base64.b64decode(challenge.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError):
        return False
    return len(raw) == CHALLENGE_BYTES and base64.b64encode(raw).decode("ascii") == challenge


def auth_signing_input(space_id: str, member_id: str, challenge: str) -> bytes:
    """``"reeeductio auth v1|" + space_id + "|" + member_id + "|" + challenge`` (UTF-8)."""
    return AUTH_LABEL + f"{space_id}|{member_id}|{challenge}".encode("utf-8")


def decode_canonical_message_id(value: object, *, field: str = "message_hash", nullable: bool = False) -> bytes | None:
    """Decode a canonical typed MESSAGE ID, or an explicit null when ``nullable`` is true.

    Canonical means unpadded URL-safe base64 which re-encodes to the exact input,
    exactly 33 decoded bytes, and the MESSAGE header 0x30. No other identifier
    type, empty string, padded/non-canonical encoding, or implicit null is accepted.
    """
    if value is None:
        if nullable:
            return None
        raise ValueError(f"{field} must be a canonical typed MESSAGE ID, not null")
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be a canonical typed MESSAGE ID string" + (" or null" if nullable else ""))
    try:
        encoded = value.encode("ascii")
        padded = encoded + b"=" * (-len(encoded) % 4)
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as e:
        raise ValueError(f"{field} is not canonical URL-safe base64") from e
    canonical = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if len(raw) != 33 or raw[0] != _MESSAGE_ID_HEADER or canonical != value:
        raise ValueError(f"{field} is not a canonical typed MESSAGE ID")
    return raw


def validate_nullable_message_id(value: object, *, field: str) -> str | None:
    """Validate and return a required-but-nullable typed MESSAGE ID without coercion."""
    decode_canonical_message_id(value, field=field, nullable=True)
    return value  # type: ignore[return-value]


def message_signing_input(message_hash: str | bytes) -> bytes:
    """``"reeeductio message v2|" + typed message ID bytes`` (33 bytes: 0x30 header + SHA-256).

    Args:
        message_hash: The typed message identifier, as its canonical 44-char
            URL-safe base64 string or its 33 raw bytes.
    """
    typed = (
        decode_canonical_message_id(message_hash)
        if isinstance(message_hash, str)
        else bytes(message_hash)
    )
    assert typed is not None
    if len(typed) != 33 or typed[0] != _MESSAGE_ID_HEADER:
        raise ValueError("Not a typed message identifier")
    return MESSAGE_LABEL + typed


def data_signing_input(
    space_id: str,
    path: str,
    data_b64: str,
    signed_at: int,
    state_head: str | None,
) -> bytes:
    """``"reeeductio data v1|" + space_id|path|data_b64|signed_at|state_head`` (UTF-8).

    ``data_b64`` is the standard base64 string exactly as sent and stored;
    ``state_head`` is written as ``null`` when the state chain was empty.
    """
    return DATA_LABEL + f"{space_id}|{path}|{data_b64}|{signed_at}|{state_head or 'null'}".encode("utf-8")


def space_registration_signing_input(space_id: str, created_by: str, created_at: int) -> bytes:
    """``"reeeductio space-registration v1|" + space_id|created_by|created_at`` (UTF-8)."""
    return SPACE_REGISTRATION_LABEL + f"{space_id}|{created_by}|{created_at}".encode("utf-8")


def sign(signing_input: bytes, private_key: bytes) -> bytes:
    """Sign a labelled input built by one of the ``*_signing_input`` helpers."""
    _require_labelled(signing_input)
    return sign_data(signing_input, private_key)


def verify(signing_input: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verify a signature over a labelled input. Returns False on any failure."""
    _require_labelled(signing_input)
    return verify_signature(signing_input, signature, public_key)


def _require_labelled(signing_input: bytes) -> None:
    if not any(signing_input.startswith(label) for label in ALL_LABELS):
        raise ValueError("Signature input must start with a reeeductio signature label")
