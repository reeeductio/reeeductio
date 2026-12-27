"""
Domain-separated signatures (docs-internal/SIGNATURES.md, AUDIT_2026_11 C1).

The VECTORS below are shared byte-for-byte with backend/tests/test_signatures.py
and typescript-sdk/src/__tests__/signatures.test.ts. Ed25519 is deterministic,
so all three implementations must produce exactly these signatures.
Regenerate with:  cd backend && .venv/bin/python tests/test_signatures.py
"""

import base64
import dataclasses
import json

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from reeeductio import signatures
from reeeductio.auth import AsyncAuthSession, AuthSession, sign_challenge
from reeeductio.client import AdminClient, AsyncAdminClient
from reeeductio.crypto import Ed25519KeyPair, decode_urlsafe_base64, sign_data
from reeeductio.exceptions import AuthenticationError, ChainError, SignatureError
from reeeductio.kvdata import compute_data_signature, verify_data_entry
from reeeductio.messages import compute_message_hash, verify_message
from reeeductio.models import DataEntry, Message

from .parity import call

# --- Cross-codebase test vectors (keep identical in all three suites) -------

VECTOR_SEED = bytes(range(32))
VECTOR_PUBLIC_KEY_HEX = "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
VECTOR_SPACE_ID = "SAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
VECTOR_USER_ID = "UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
VECTOR_CHALLENGE = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="  # base64(bytes 32..63)
VECTOR_MESSAGE_DATA = "eyJyb2xlIjoiYWRtaW4ifQ=="
VECTOR_LEGACY_MESSAGE_HASH = "MNe4FJD5dTrx-mqKQlF9QxleqxlmdNI3KyZNAbtXg1WN"
VECTOR_MESSAGE_HASH = "MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY"
VECTOR_MESSAGE_NON_NULL_HASH = "MEjp92pzwPSZ_sS4dhG109sUTMnt6OfjHotO94M_3ZL3"
VECTOR_DATA_PATH = "profiles/alice"
VECTOR_DATA_B64 = "aGVsbG8="
VECTOR_TIMESTAMP = 1700000000000

VECTOR_AUTH_SIGNATURE = "bSvgpGR2ogH1GacOd4Htz7amUNGdEm2ZBPHnpl3+ScGCA1J3GFChqs1N1tjHun49LaYP+KGsgrGRy3IFWDmoAg=="
VECTOR_MESSAGE_SIGNATURE = "PnCEmIIYmXyigvkoRni+9rhHHiTWlDZM22mt2OaY9SaEwuNo1zCAEHwoBsoCjkXoLTDt867GBkrZbuz2n3mpBw=="
VECTOR_MESSAGE_NON_NULL_SIGNATURE = "ixS9LhNGK5oUCPoYV0vgz4B4vkGQEzos0Ifjg0g5vWqskvsoF2z3yJQbWN6cHJzRVajUIC95BSYsfNPmXTLmAA=="
SUPERSEDED_PIPE_V2_HASH = "MIKOyHgVLCG4tpYK9KDr1gKvRkGHM2yCu_HA4WAYGyRQ"
SUPERSEDED_PIPE_V2_NON_NULL_HASH = "MN4Yr87ln5cqFIA4pE4cJ5q9RNzBXGkEQdK54S-R9Ai4"
SUPERSEDED_PIPE_V2_SIGNATURE = "8RtKxIs09eHT82rD6LV1GzYROxzgaX3VI08LZ+Sd3icYEBbxItCTgFg0SkaMbD96IpFzK+EdNqjrwD8dkP2rBw=="
SUPERSEDED_PIPE_V2_NON_NULL_SIGNATURE = "Lk0Ew3ERO9K79k82aw4DUJn59cMKqFxbsSbTFEE5JrS0m3yiwcN5u9PkD7B8jhRn7dGILIpPfqCO/DFtATpDAw=="
VECTOR_DATA_SIGNATURE = "GvtbSbF0nQbZ4tz73zShmTyaJvrNo8P9/Grt1reEluVi8GWMsQAqXKuqDBLhtgnsFqvuVNRM+5aZDj3LdRnXBQ=="
VECTOR_DATA_NULL_HEAD_SIGNATURE = "SseK+jioSwQGI/zVx2yRrNwWMwDumVnPRsAyWfO3/Pl69kVsRX2/JOWOo8E2zsNOGMjVXb0X5ekmXvQYcFN9DQ=="
VECTOR_SPACE_REGISTRATION_SIGNATURE = "0b0ujlYJp+hqI2mpAq6w+Dqo/8VebmFzsHiQmhhRaZZ5lsU3mF+xNBunsaWsrkbtdu7zNeDCDIcgaBewgqTiDQ=="

PUB = Ed25519PrivateKey.from_private_bytes(VECTOR_SEED).public_key().public_bytes_raw()
KEYPAIR = Ed25519KeyPair(private_key=VECTOR_SEED, public_key=PUB)

EXPECTED = {
    "auth": VECTOR_AUTH_SIGNATURE,
    "message": VECTOR_MESSAGE_SIGNATURE,
    "message_non_null": VECTOR_MESSAGE_NON_NULL_SIGNATURE,
    "data": VECTOR_DATA_SIGNATURE,
    "data_null_head": VECTOR_DATA_NULL_HEAD_SIGNATURE,
    "space_registration": VECTOR_SPACE_REGISTRATION_SIGNATURE,
}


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


def test_vector_identities():
    assert PUB.hex() == VECTOR_PUBLIC_KEY_HEX
    assert KEYPAIR.to_space_id() == VECTOR_SPACE_ID
    assert KEYPAIR.to_user_id() == VECTOR_USER_ID
    assert base64.b64decode(VECTOR_CHALLENGE) == bytes(range(32, 64))
    assert compute_message_hash(
        VECTOR_SPACE_ID, "state", f"auth/users/{VECTOR_USER_ID}", None,
        VECTOR_MESSAGE_DATA, VECTOR_USER_ID, None,
    ) == VECTOR_MESSAGE_HASH
    assert compute_message_hash(
        VECTOR_SPACE_ID, "chat", "chat.text", None,
        VECTOR_MESSAGE_DATA, VECTOR_USER_ID, VECTOR_MESSAGE_HASH,
    ) == VECTOR_MESSAGE_NON_NULL_HASH


def test_vector_signing_inputs_are_exact():
    inputs = vector_inputs()
    assert inputs["auth"] == (
        f"reeeductio auth v1|{VECTOR_SPACE_ID}|{VECTOR_USER_ID}|{VECTOR_CHALLENGE}".encode()
    )
    assert inputs["message"].hex() == (
        "7265656564756374696f206d6573736167652076327c"
        "30daf50140c4b194172e0dbeccbd6b2d44e6012931a3d8d22d07cf854b5ef33518"
    )
    assert inputs["message_non_null"].hex() == (
        "7265656564756374696f206d6573736167652076327c"
        "3048e9f76a73c0f499fec4b87611b5d3db144cc9ede8e7e31e8b4ef7833fdd92f7"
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


def test_vector_via_sdk_entry_points():
    assert base64.b64encode(
        sign_challenge(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_CHALLENGE, VECTOR_SEED)
    ).decode() == VECTOR_AUTH_SIGNATURE
    data_sig = compute_data_signature(
        VECTOR_SPACE_ID, VECTOR_DATA_PATH, b"hello", VECTOR_TIMESTAMP, VECTOR_SEED, VECTOR_LEGACY_MESSAGE_HASH
    )
    assert base64.b64encode(data_sig).decode() == VECTOR_DATA_SIGNATURE


# --- Label rules -------------------------------------------------------------


def test_labels_are_well_formed_and_prefix_free():
    labels = signatures.ALL_LABELS
    assert len(set(labels)) == len(labels)
    for label in labels:
        assert label.startswith(b"reeeductio ") and label.endswith(b"|") and b" v" in label
    assert signatures.MESSAGE_LABEL == b"reeeductio message v2|"
    assert all(label.endswith(b" v1|") for label in labels if label != signatures.MESSAGE_LABEL)
    for a in labels:
        for b in labels:
            if a != b:
                assert not b.startswith(a)


def test_unlabelled_input_cannot_be_signed_or_verified():
    with pytest.raises(ValueError):
        signatures.sign(b"hello", VECTOR_SEED)
    with pytest.raises(ValueError):
        signatures.verify(b"hello", b"\x00" * 64, PUB)


# --- Verification rejects old formats and other kinds -----------------------


def _message(signature: str, *, non_null: bool = False) -> Message:
    return Message(
        message_hash=VECTOR_MESSAGE_NON_NULL_HASH if non_null else VECTOR_MESSAGE_HASH,
        topic_id="chat" if non_null else "state",
        type="chat.text" if non_null else f"auth/users/{VECTOR_USER_ID}",
        sender=VECTOR_USER_ID,
        signature=signature,
        data=VECTOR_MESSAGE_DATA,
        prev_hash=None,
        state_head=VECTOR_MESSAGE_HASH if non_null else None,
        server_timestamp=1,
    )


def _entry(signature: str) -> DataEntry:
    return DataEntry(data=VECTOR_DATA_B64, signature=signature, signed_by=VECTOR_USER_ID,
                     signed_at=VECTOR_TIMESTAMP, state_head=VECTOR_LEGACY_MESSAGE_HASH)


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def test_message_verification():
    verify_message(VECTOR_SPACE_ID, _message(VECTOR_MESSAGE_SIGNATURE))
    verify_message(VECTOR_SPACE_ID, _message(VECTOR_MESSAGE_NON_NULL_SIGNATURE, non_null=True))
    raw_hash = decode_urlsafe_base64(VECTOR_MESSAGE_HASH)
    unlabelled = _b64(sign_data(raw_hash, VECTOR_SEED))
    v1 = _b64(sign_data(b"reeeductio message v1|" + raw_hash, VECTOR_SEED))
    with pytest.raises(ValueError):
        signatures.sign(b"reeeductio message v1|" + raw_hash, VECTOR_SEED)
    for sig in [unlabelled, v1, VECTOR_AUTH_SIGNATURE, VECTOR_DATA_SIGNATURE, VECTOR_SPACE_REGISTRATION_SIGNATURE]:
        with pytest.raises(SignatureError):
            verify_message(VECTOR_SPACE_ID, _message(sig))


def test_superseded_pipe_v2_vectors_are_rejected():
    old_null = dataclasses.replace(
        _message(SUPERSEDED_PIPE_V2_SIGNATURE), message_hash=SUPERSEDED_PIPE_V2_HASH
    )
    old_non_null = dataclasses.replace(
        _message(SUPERSEDED_PIPE_V2_NON_NULL_SIGNATURE, non_null=True),
        message_hash=SUPERSEDED_PIPE_V2_NON_NULL_HASH,
        state_head=SUPERSEDED_PIPE_V2_HASH,
    )
    for msg in (old_null, old_non_null):
        with pytest.raises(ChainError):
            verify_message(VECTOR_SPACE_ID, msg)

    # Nor is there a fallback that accepts the old signatures over new hashes.
    for msg in (
        _message(SUPERSEDED_PIPE_V2_SIGNATURE),
        _message(SUPERSEDED_PIPE_V2_NON_NULL_SIGNATURE, non_null=True),
    ):
        with pytest.raises(SignatureError):
            verify_message(VECTOR_SPACE_ID, msg)


def test_data_entry_verification():
    verify_data_entry(VECTOR_SPACE_ID, VECTOR_DATA_PATH, _entry(VECTOR_DATA_SIGNATURE))
    old_input = f"{VECTOR_SPACE_ID}|{VECTOR_DATA_PATH}|{VECTOR_DATA_B64}|{VECTOR_TIMESTAMP}|{VECTOR_LEGACY_MESSAGE_HASH}"
    old = _b64(sign_data(old_input.encode(), VECTOR_SEED))
    for sig in [
        old, VECTOR_AUTH_SIGNATURE, VECTOR_MESSAGE_SIGNATURE,
        VECTOR_MESSAGE_NON_NULL_SIGNATURE, VECTOR_SPACE_REGISTRATION_SIGNATURE,
    ]:
        with pytest.raises(SignatureError):
            verify_data_entry(VECTOR_SPACE_ID, VECTOR_DATA_PATH, _entry(sig))


def test_auth_signature_does_not_verify_as_other_kinds():
    auth_sig = base64.b64decode(VECTOR_AUTH_SIGNATURE)
    inputs = vector_inputs()
    for kind in ("message", "message_non_null", "data", "data_null_head", "space_registration"):
        assert not signatures.verify(inputs[kind], auth_sig, PUB)
        assert not signatures.verify(inputs["auth"], base64.b64decode(EXPECTED[kind]), PUB)


# --- Challenge format check (refuse before signing) -------------------------

MALFORMED_CHALLENGES = [
    "",
    "not base64!",
    _b64(b"\x00" * 31),
    _b64(b"\x00" * 33),
    base64.urlsafe_b64encode(b"\xff" * 32).decode(),  # URL-safe alphabet
    _b64(b"\x00" * 32).rstrip("="),  # no padding
    _b64(b"\x00" * 32) + "\n",
    VECTOR_CHALLENGE[:-2] + "9=",  # non-canonical trailing bits
    f"{VECTOR_SPACE_ID}|profiles/alice|aGVsbG8=|1|null",  # a data-entry input
    "reeeductio data v1|" + VECTOR_SPACE_ID,
]


def test_canonical_challenge_rule():
    assert signatures.is_canonical_challenge(VECTOR_CHALLENGE)
    assert not signatures.is_canonical_challenge(None)
    assert not signatures.is_canonical_challenge(123)
    for c in MALFORMED_CHALLENGES:
        assert not signatures.is_canonical_challenge(c), c


def _server(challenge, calls: list, space_id=VECTOR_SPACE_ID):
    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path.endswith("/auth/challenge"):
            return httpx.Response(200, json={"challenge": challenge, "expires_at": 0, "space_id": space_id})
        body = json.loads(request.content)
        assert base64.b64decode(body["signature"])  # only reached for good challenges
        return httpx.Response(200, json={"token": "t", "expires_at": 0})

    return handler


def _inject(monkeypatch, handler):
    for cls in (httpx.Client, httpx.AsyncClient):
        original = cls.__init__

        def patched(self, *args, _orig=original, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            _orig(self, *args, **kwargs)

        monkeypatch.setattr(cls, "__init__", patched)


def _session(kind):
    if kind == "sync":
        return AuthSession(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_SEED, "http://evil")
    if kind == "async":
        return AsyncAuthSession(VECTOR_SPACE_ID, VECTOR_USER_ID, VECTOR_SEED, "http://evil")
    if kind == "admin":
        return AdminClient(KEYPAIR, "http://evil")
    return AsyncAdminClient(KEYPAIR, "http://evil")


SESSION_KINDS = ["sync", "async", "admin", "async-admin"]


@pytest.mark.parametrize("kind", SESSION_KINDS)
@pytest.mark.parametrize("challenge", MALFORMED_CHALLENGES)
@pytest.mark.asyncio
async def test_malformed_challenge_is_refused_without_signing(monkeypatch, kind, challenge):
    calls: list = []
    _inject(monkeypatch, _server(challenge, calls))
    with pytest.raises(AuthenticationError, match="malformed login challenge"):
        await call(_session(kind).authenticate())
    assert not any(p.endswith("/auth/verify") for p in calls)


@pytest.mark.parametrize("kind", SESSION_KINDS)
@pytest.mark.asyncio
async def test_canonical_challenge_is_signed_with_auth_label(monkeypatch, kind):
    sent: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/auth/challenge"):
            return httpx.Response(
                200, json={"challenge": VECTOR_CHALLENGE, "expires_at": 0, "space_id": VECTOR_SPACE_ID}
            )
        sent.update(json.loads(request.content))
        return httpx.Response(200, json={"token": "t", "expires_at": 0})

    _inject(monkeypatch, handler)
    await call(_session(kind).authenticate())
    assert sent["signature"] == VECTOR_AUTH_SIGNATURE


@pytest.mark.parametrize("kind", ["admin", "async-admin"])
@pytest.mark.parametrize("space_id", [None, "", "not-a-space", VECTOR_USER_ID])
@pytest.mark.asyncio
async def test_admin_challenge_requires_a_space_id(monkeypatch, kind, space_id):
    calls: list = []
    _inject(monkeypatch, _server(VECTOR_CHALLENGE, calls, space_id=space_id))
    with pytest.raises(AuthenticationError, match="space_id"):
        await call(_session(kind).authenticate())
    assert not any(p.endswith("/auth/verify") for p in calls)
