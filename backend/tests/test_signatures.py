"""
Domain-separated signatures (docs-internal/SIGNATURES.md, AUDIT_2026_11 C1).

The VECTORS below are shared byte-for-byte with
python-sdk/tests/test_signatures.py and typescript-sdk/src/__tests__/signatures.test.ts.
Ed25519 is deterministic, so all three implementations must produce exactly
these signatures. Regenerate with:  cd backend && .venv/bin/python tests/test_signatures.py
"""
import asyncio
import base64
import hashlib
import os
import struct
import sys

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

import signatures  # noqa: E402
from admin_space import AdminSpace, AdminSpaceValidationError  # noqa: E402
from crypto import CryptoUtils  # noqa: E402
from identifiers import encode_space_id, encode_user_id, encode_message_id  # noqa: E402
from message_frame import encode_message_frame  # noqa: E402
from space import Space  # noqa: E402

# --- Cross-codebase test vectors (keep identical in all three suites) -------

VECTOR_SEED = bytes(range(32))
VECTOR_PUBLIC_KEY_HEX = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
VECTOR_SPACE_ID = "SAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
VECTOR_USER_ID = "UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
VECTOR_CHALLENGE = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="  # base64(bytes 32..63)
VECTOR_MESSAGE_DATA = "eyJyb2xlIjoiYWRtaW4ifQ=="
VECTOR_LEGACY_MESSAGE_HASH = "MNe4FJD5dTrx-mqKQlF9QxleqxlmdNI3KyZNAbtXg1WN"
VECTOR_PIPE_V2_MESSAGE_HASH = "MIKOyHgVLCG4tpYK9KDr1gKvRkGHM2yCu_HA4WAYGyRQ"
VECTOR_PIPE_V2_MESSAGE_NON_NULL_HASH = "MN4Yr87ln5cqFIA4pE4cJ5q9RNzBXGkEQdK54S-R9Ai4"
VECTOR_MESSAGE_HASH = "MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY"
VECTOR_MESSAGE_NON_NULL_HASH = "MEjp92pzwPSZ_sS4dhG109sUTMnt6OfjHotO94M_3ZL3"
VECTOR_DATA_PATH = "profiles/alice"
VECTOR_DATA_B64 = "aGVsbG8="
VECTOR_TIMESTAMP = 1700000000000

VECTOR_AUTH_SIGNATURE = "bSvgpGR2ogH1GacOd4Htz7amUNGdEm2ZBPHnpl3+ScGCA1J3GFChqs1N1tjHun49LaYP+KGsgrGRy3IFWDmoAg=="
VECTOR_LEGACY_MESSAGE_SIGNATURE = "CFrSVDLPtvK4a88u/BhitMaesfxgvC9SAczM5VlkPlzOSjJLrwhfPb9YWwzOsRzxbqbgfCdMMECVtePgL3MMBQ=="
VECTOR_PIPE_V2_MESSAGE_SIGNATURE = "8RtKxIs09eHT82rD6LV1GzYROxzgaX3VI08LZ+Sd3icYEBbxItCTgFg0SkaMbD96IpFzK+EdNqjrwD8dkP2rBw=="
VECTOR_PIPE_V2_MESSAGE_NON_NULL_SIGNATURE = "Lk0Ew3ERO9K79k82aw4DUJn59cMKqFxbsSbTFEE5JrS0m3yiwcN5u9PkD7B8jhRn7dGILIpPfqCO/DFtATpDAw=="
VECTOR_MESSAGE_SIGNATURE = "PnCEmIIYmXyigvkoRni+9rhHHiTWlDZM22mt2OaY9SaEwuNo1zCAEHwoBsoCjkXoLTDt867GBkrZbuz2n3mpBw=="
VECTOR_MESSAGE_NON_NULL_SIGNATURE = "ixS9LhNGK5oUCPoYV0vgz4B4vkGQEzos0Ifjg0g5vWqskvsoF2z3yJQbWN6cHJzRVajUIC95BSYsfNPmXTLmAA=="
VECTOR_DATA_SIGNATURE = "GvtbSbF0nQbZ4tz73zShmTyaJvrNo8P9/Grt1reEluVi8GWMsQAqXKuqDBLhtgnsFqvuVNRM+5aZDj3LdRnXBQ=="
VECTOR_DATA_NULL_HEAD_SIGNATURE = "SseK+jioSwQGI/zVx2yRrNwWMwDumVnPRsAyWfO3/Pl69kVsRX2/JOWOo8E2zsNOGMjVXb0X5ekmXvQYcFN9DQ=="
VECTOR_SPACE_REGISTRATION_SIGNATURE = "0b0ujlYJp+hqI2mpAq6w+Dqo/8VebmFzsHiQmhhRaZZ5lsU3mF+xNBunsaWsrkbtdu7zNeDCDIcgaBewgqTiDQ=="

KEY = Ed25519PrivateKey.from_private_bytes(VECTOR_SEED)
PUB = KEY.public_key().public_bytes_raw()


def vector_inputs():
    return {
        "auth": signatures.auth_signing_input(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_CHALLENGE),
        "message": signatures.message_signing_input(VECTOR_MESSAGE_HASH),
        "message_non_null": signatures.message_signing_input(VECTOR_MESSAGE_NON_NULL_HASH),
        "data": signatures.data_signing_input(
            VECTOR_SPACE_ID, VECTOR_DATA_PATH, VECTOR_DATA_B64, VECTOR_TIMESTAMP, VECTOR_LEGACY_MESSAGE_HASH
        ),
        "data_null_head": signatures.data_signing_input(
            VECTOR_SPACE_ID, VECTOR_DATA_PATH, VECTOR_DATA_B64, VECTOR_TIMESTAMP, None
        ),
        "space_registration": signatures.space_registration_signing_input(
            VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_TIMESTAMP
        ),
    }


EXPECTED = {
    "auth": VECTOR_AUTH_SIGNATURE,
    "message": VECTOR_MESSAGE_SIGNATURE,
    "message_non_null": VECTOR_MESSAGE_NON_NULL_SIGNATURE,
    "data": VECTOR_DATA_SIGNATURE,
    "data_null_head": VECTOR_DATA_NULL_HEAD_SIGNATURE,
    "space_registration": VECTOR_SPACE_REGISTRATION_SIGNATURE,
}


def test_vector_identities():
    assert PUB.hex() == VECTOR_PUBLIC_KEY_HEX
    assert encode_space_id(PUB) == VECTOR_SPACE_ID
    assert encode_user_id(PUB) == VECTOR_USER_ID
    assert base64.b64decode(VECTOR_CHALLENGE) == bytes(range(32, 64))
    crypto = CryptoUtils()
    assert crypto.compute_message_hash(
        VECTOR_SPACE_ID, "state", f"auth/users/{VECTOR_USER_ID}", None,
        VECTOR_MESSAGE_DATA, VECTOR_USER_ID, state_head=None
    ) == VECTOR_MESSAGE_HASH
    assert crypto.compute_message_hash(
        VECTOR_SPACE_ID, "chat", "chat.text", None,
        VECTOR_MESSAGE_DATA, VECTOR_USER_ID, state_head=VECTOR_MESSAGE_HASH
    ) == VECTOR_MESSAGE_NON_NULL_HASH


def _test_field(value):
    raw = value.encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def _test_nullable_field(value):
    return b"\xff\xff\xff\xff" if value is None else _test_field(value)


def _test_frame(topic, msg_type, prev_hash, state_head):
    return b"".join((
        b"reeeductio message v2|",
        struct.pack(">I", 7),
        _test_field(VECTOR_SPACE_ID),
        _test_field(topic),
        _test_field(msg_type),
        _test_nullable_field(prev_hash),
        _test_field(VECTOR_MESSAGE_DATA),
        _test_field(VECTOR_USER_ID),
        _test_nullable_field(state_head),
    ))


def test_message_v2_hash_inputs_are_exact():
    null_frame = _test_frame(
        "state", f"auth/users/{VECTOR_USER_ID}", None, None
    )
    assert encode_message_frame(
        VECTOR_SPACE_ID, "state", f"auth/users/{VECTOR_USER_ID}", None,
        VECTOR_MESSAGE_DATA, VECTOR_USER_ID, None
    ) == null_frame
    assert encode_message_id(hashlib.sha256(null_frame).digest()) == VECTOR_MESSAGE_HASH

    non_null_frame = _test_frame(
        "chat", "chat.text", None, VECTOR_MESSAGE_HASH
    )
    assert encode_message_frame(
        VECTOR_SPACE_ID, "chat", "chat.text", None,
        VECTOR_MESSAGE_DATA, VECTOR_USER_ID, VECTOR_MESSAGE_HASH
    ) == non_null_frame
    assert encode_message_id(hashlib.sha256(non_null_frame).digest()) == VECTOR_MESSAGE_NON_NULL_HASH


def test_vector_signing_inputs_are_exact():
    inputs = vector_inputs()
    assert inputs["auth"] == (
        b"reeeductio auth v1|" + VECTOR_SPACE_ID.encode() + b"|" + VECTOR_USER_ID.encode()
        + b"|" + VECTOR_CHALLENGE.encode()
    )
    assert inputs["message"].hex() == (
        "7265656564756374696f206d6573736167652076327c30daf50140c4b194172e0dbeccbd6b2d44e6012931a3d8d22d07cf854b5ef33518"
    )
    assert inputs["message_non_null"].hex() == (
        "7265656564756374696f206d6573736167652076327c3048e9f76a73c0f499fec4b87611b5d3db144cc9ede8e7e31e8b4ef7833fdd92f7"
    )
    assert inputs["data"] == (
        f"reeeductio data v1|{VECTOR_SPACE_ID}|profiles/alice|aGVsbG8=|1700000000000|{VECTOR_LEGACY_MESSAGE_HASH}"
    ).encode()
    assert inputs["data_null_head"] == (
        f"reeeductio data v1|{VECTOR_SPACE_ID}|profiles/alice|aGVsbG8=|1700000000000|null"
    ).encode()
    assert inputs["space_registration"] == (
        f"reeeductio space-registration v1|{VECTOR_SPACE_ID}|{VECTOR_USER_ID}|1700000000000"
    ).encode()


@pytest.mark.parametrize("kind", sorted(EXPECTED))
def test_vector_signatures(kind):
    signing_input = vector_inputs()[kind]
    sig = signatures.sign(signing_input, VECTOR_SEED)
    assert base64.b64encode(sig).decode() == EXPECTED[kind]
    assert signatures.verify(signing_input, sig, PUB)


# --- Label rules -------------------------------------------------------------


def test_labels_are_well_formed_and_prefix_free():
    labels = signatures.ALL_LABELS
    assert len(set(labels)) == len(labels)
    assert signatures.MESSAGE_LABEL == b"reeeductio message v2|"
    for label in labels:
        assert label.startswith(b"reeeductio ") and label.endswith(b"|")
        version = label.rsplit(b" v", 1)[1][:-1]
        assert version.isdigit() and not version.startswith(b"0")
    for a in labels:
        for b in labels:
            if a != b:
                assert not b.startswith(a)


def test_unlabelled_input_cannot_be_signed_or_verified():
    with pytest.raises(ValueError):
        signatures.sign(b"hello", VECTOR_SEED)
    with pytest.raises(ValueError):
        signatures.verify(b"hello", b"\x00" * 64, PUB)


# --- Backend verification paths ---------------------------------------------


@pytest.fixture
def vector_space(message_store, data_store):
    secret = base64.b64encode(CryptoUtils.sha256_hash_str("test secret")).decode()
    return Space(VECTOR_SPACE_ID, message_store, data_store, None, secret)


def _issue(space, challenge=VECTOR_CHALLENGE):
    """Store a known challenge for the vector user, as create_challenge would."""
    space.create_challenge(VECTOR_USER_ID)
    space.challenges[VECTOR_USER_ID]["challenge"] = challenge


def test_backend_accepts_vector_auth_signature(vector_space):
    _issue(vector_space)
    assert vector_space.verify_challenge(VECTOR_USER_ID, VECTOR_CHALLENGE, VECTOR_AUTH_SIGNATURE)


def test_backend_rejects_unlabelled_auth_signature(vector_space):
    _issue(vector_space)
    old = base64.b64encode(KEY.sign(VECTOR_CHALLENGE.encode())).decode()
    with pytest.raises(ValueError, match="Invalid signature"):
        vector_space.verify_challenge(VECTOR_USER_ID, VECTOR_CHALLENGE, old)


def test_backend_rejects_auth_signature_for_another_space(vector_space):
    _issue(vector_space)
    other = signatures.auth_signing_input(encode_space_id(b"\x01" * 32), VECTOR_USER_ID, VECTOR_CHALLENGE)
    sig = base64.b64encode(KEY.sign(other)).decode()
    with pytest.raises(ValueError, match="Invalid signature"):
        vector_space.verify_challenge(VECTOR_USER_ID, VECTOR_CHALLENGE, sig)


@pytest.mark.parametrize("kind", sorted(k for k in EXPECTED if k != "auth"))
def test_backend_rejects_other_kinds_as_auth(vector_space, kind):
    _issue(vector_space)
    with pytest.raises(ValueError, match="Invalid signature"):
        vector_space.verify_challenge(VECTOR_USER_ID, VECTOR_CHALLENGE, EXPECTED[kind])


@pytest.mark.parametrize("challenge", [
    "",
    "not base64!",
    base64.b64encode(b"\x00" * 31).decode(),
    base64.b64encode(b"\x00" * 33).decode(),
    base64.urlsafe_b64encode(b"\xff" * 32).decode(),  # URL-safe alphabet
    base64.b64encode(b"\x00" * 32).decode().rstrip("="),  # no padding
    base64.b64encode(b"\x00" * 32).decode() + "\n",
    f"{VECTOR_SPACE_ID}|p|aGVsbG8=|1|null",
])
def test_backend_rejects_malformed_challenge(vector_space, challenge):
    _issue(vector_space, challenge)
    sig = base64.b64encode(KEY.sign(signatures.auth_signing_input(VECTOR_SPACE_ID, VECTOR_USER_ID, challenge))).decode()
    with pytest.raises(ValueError, match="malformed challenge"):
        vector_space.verify_challenge(VECTOR_USER_ID, challenge, sig)


def test_backend_issues_canonical_challenges(vector_space):
    for _ in range(20):
        assert signatures.is_canonical_challenge(vector_space.create_challenge(VECTOR_USER_ID)["challenge"])


@pytest.mark.parametrize("message_hash,signature", [
    (VECTOR_MESSAGE_HASH, VECTOR_MESSAGE_SIGNATURE),
    (VECTOR_MESSAGE_NON_NULL_HASH, VECTOR_MESSAGE_NON_NULL_SIGNATURE),
])
def test_backend_message_signature(crypto, message_hash, signature):
    sig = base64.b64decode(signature)
    assert crypto.verify_message_signature(message_hash, sig, PUB)
    from identifiers import decode_identifier
    old = KEY.sign(decode_identifier(message_hash).to_bytes())
    assert not crypto.verify_message_signature(message_hash, old, PUB)
    for kind in ("auth", "data", "space_registration"):
        assert not crypto.verify_message_signature(message_hash, base64.b64decode(EXPECTED[kind]), PUB)


@pytest.mark.parametrize("topic,msg_type,state_head,old_hash,old_signature", [
    (
        "state", f"auth/users/{VECTOR_USER_ID}", None,
        VECTOR_PIPE_V2_MESSAGE_HASH, VECTOR_PIPE_V2_MESSAGE_SIGNATURE,
    ),
    (
        "chat", "chat.text", VECTOR_PIPE_V2_MESSAGE_HASH,
        VECTOR_PIPE_V2_MESSAGE_NON_NULL_HASH, VECTOR_PIPE_V2_MESSAGE_NON_NULL_SIGNATURE,
    ),
])
def test_superseded_pipe_v2_vectors_are_rejected(
    vector_space, topic, msg_type, state_head, old_hash, old_signature
):
    prev_text = "null"
    state_text = "null" if state_head is None else state_head
    pipe_input = (
        f"{VECTOR_SPACE_ID}|{topic}|{msg_type}|{prev_text}|{VECTOR_MESSAGE_DATA}|"
        f"{VECTOR_USER_ID}|{state_text}"
    ).encode("utf-8")
    assert encode_message_id(hashlib.sha256(pipe_input).digest()) == old_hash

    # The same fields produce a different binary-v2 hash, so the old signed
    # message cannot pass full recomputation and posting verification.
    assert vector_space.compute_message_hash(
        topic, msg_type, None, VECTOR_MESSAGE_DATA, VECTOR_USER_ID, state_head
    ) != old_hash
    token = vector_space.create_jwt(VECTOR_USER_ID)["token"]
    with pytest.raises(ValueError, match="Message hash mismatch"):
        asyncio.run(vector_space.post_message(
            topic, old_hash, msg_type, None, VECTOR_MESSAGE_DATA,
            old_signature, token, state_head
        ))
    assert vector_space.message_store.get_messages(VECTOR_SPACE_ID, topic) == []


def test_backend_message_rejects_v1_unknown_and_unlabelled(crypto):
    from identifiers import decode_identifier
    legacy_raw = decode_identifier(VECTOR_LEGACY_MESSAGE_HASH).to_bytes()
    legacy_sig = base64.b64decode(VECTOR_LEGACY_MESSAGE_SIGNATURE)
    assert not crypto.verify_message_signature(VECTOR_LEGACY_MESSAGE_HASH, legacy_sig, PUB)

    for label in (b"reeeductio message v1|", b"reeeductio message v3|", b""):
        signing_input = label + legacy_raw
        signature = KEY.sign(signing_input)
        assert not crypto.verify_message_signature(VECTOR_LEGACY_MESSAGE_HASH, signature, PUB)
        with pytest.raises(ValueError):
            signatures.verify(signing_input, signature, PUB)


def _entry(signature, state_head=VECTOR_LEGACY_MESSAGE_HASH):
    return {"path": VECTOR_DATA_PATH, "data": VECTOR_DATA_B64, "signature": signature,
            "signed_by": VECTOR_USER_ID, "signed_at": VECTOR_TIMESTAMP, "state_head": state_head}


def test_backend_data_signature(data_store):
    assert data_store._verify_data_signature(VECTOR_SPACE_ID, _entry(VECTOR_DATA_SIGNATURE))
    assert data_store._verify_data_signature(VECTOR_SPACE_ID, _entry(VECTOR_DATA_NULL_HEAD_SIGNATURE, None))
    old_input = f"{VECTOR_SPACE_ID}|{VECTOR_DATA_PATH}|{VECTOR_DATA_B64}|{VECTOR_TIMESTAMP}|{VECTOR_LEGACY_MESSAGE_HASH}"
    old = base64.b64encode(KEY.sign(old_input.encode())).decode()
    assert not data_store._verify_data_signature(VECTOR_SPACE_ID, _entry(old))
    for kind in ("auth", "message", "message_non_null", "space_registration"):
        assert not data_store._verify_data_signature(VECTOR_SPACE_ID, _entry(EXPECTED[kind]))


def test_backend_space_registration_signature(message_store, data_store):
    admin = AdminSpace(encode_space_id(b"\x02" * 32), message_store, data_store, None, "secret")
    reg = {"created_by": VECTOR_USER_ID, "created_at": VECTOR_TIMESTAMP,
           "space_signature": VECTOR_SPACE_REGISTRATION_SIGNATURE}
    admin._verify_space_signature(VECTOR_SPACE_ID, reg)
    old_input = f"{VECTOR_SPACE_ID}|{VECTOR_USER_ID}|{VECTOR_TIMESTAMP}".encode()
    for sig in [base64.b64encode(KEY.sign(old_input)).decode(), VECTOR_AUTH_SIGNATURE,
                VECTOR_DATA_SIGNATURE, VECTOR_MESSAGE_SIGNATURE, VECTOR_MESSAGE_NON_NULL_SIGNATURE]:
        with pytest.raises(AdminSpaceValidationError):
            admin._verify_space_signature(VECTOR_SPACE_ID, {**reg, "space_signature": sig})


if __name__ == "__main__":
    for kind, signing_input in vector_inputs().items():
        print(f"{kind}: {base64.b64encode(signatures.sign(signing_input, VECTOR_SEED)).decode()}")
