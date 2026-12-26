"""
Domain-separated Ed25519 signatures.

One Ed25519 identity key signs several kinds of object (login challenges,
messages, data entries, admin-space registrations). Every signature input
starts with a versioned label naming its kind, so a signature made for one
kind can never verify as another. See docs-internal/SIGNATURES.md.

All signature inputs in the backend are built here. Nothing else should
build signature input bytes by hand or call the raw Ed25519 verify.

These labels must stay byte-identical to python-sdk/reeeductio/signatures.py
and typescript-sdk/src/signatures.ts.
"""

import base64
import binascii
from typing import Optional, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from identifiers import IdType, decode_identifier

# Labels: "reeeductio <kind> v<N>|". Each ends in "|" and none is a prefix of another.
AUTH_LABEL = b"reeeductio auth v1|"
MESSAGE_LABEL = b"reeeductio message v1|"
DATA_LABEL = b"reeeductio data v1|"
SPACE_REGISTRATION_LABEL = b"reeeductio space-registration v1|"

ALL_LABELS = (AUTH_LABEL, MESSAGE_LABEL, DATA_LABEL, SPACE_REGISTRATION_LABEL)

# Header byte of a typed message identifier (MESSAGE type, version 0).
_MESSAGE_ID_HEADER = 0x30

# Login challenges are standard base64 (with padding) of exactly this many random bytes.
CHALLENGE_BYTES = 32


def is_canonical_challenge(challenge: object) -> bool:
    """True if ``challenge`` is the canonical standard base64 of exactly 32 bytes."""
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


def message_signing_input(message_hash: Union[str, bytes]) -> bytes:
    """``"reeeductio message v1|" + typed message ID bytes`` (33 bytes: header + SHA-256).

    Args:
        message_hash: The typed message identifier, as its 44-char string or its 33 raw bytes.
    """
    if isinstance(message_hash, str):
        tid = decode_identifier(message_hash)
        if tid.id_type != IdType.MESSAGE:
            raise ValueError(f"Expected MESSAGE type, got {tid.id_type.name}")
        typed = tid.to_bytes()
    else:
        typed = bytes(message_hash)
        if len(typed) != 33 or typed[0] != _MESSAGE_ID_HEADER:
            raise ValueError("Not a typed message identifier")
    return MESSAGE_LABEL + typed


def data_signing_input(
    space_id: str,
    path: str,
    data_b64: str,
    signed_at: int,
    state_head: Optional[str],
) -> bytes:
    """``"reeeductio data v1|" + space_id|path|data_b64|signed_at|state_head`` (UTF-8).

    ``state_head`` is written as ``null`` when the state chain was empty.
    """
    return DATA_LABEL + f"{space_id}|{path}|{data_b64}|{signed_at}|{state_head or 'null'}".encode("utf-8")


def space_registration_signing_input(space_id: str, created_by: str, created_at: int) -> bytes:
    """``"reeeductio space-registration v1|" + space_id|created_by|created_at`` (UTF-8)."""
    return SPACE_REGISTRATION_LABEL + f"{space_id}|{created_by}|{created_at}".encode("utf-8")


def sign(signing_input: bytes, private_key: Union[bytes, Ed25519PrivateKey]) -> bytes:
    """Sign a labelled input built by one of the ``*_signing_input`` helpers."""
    _require_labelled(signing_input)
    key = private_key if isinstance(private_key, Ed25519PrivateKey) else Ed25519PrivateKey.from_private_bytes(private_key)
    return key.sign(signing_input)


def verify(signing_input: bytes, signature: bytes, public_key: bytes) -> bool:
    """Verify an Ed25519 signature over a labelled input. Returns False on any failure."""
    _require_labelled(signing_input)
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, signing_input)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def _require_labelled(signing_input: bytes) -> None:
    if not any(signing_input.startswith(label) for label in ALL_LABELS):
        raise ValueError("Signature input must start with a reeeductio signature label")
