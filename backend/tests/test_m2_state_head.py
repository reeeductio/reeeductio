"""Backend coverage for signed message state anchors (M2, signature v2)."""

import asyncio
import base64
import hashlib
import json
import sqlite3
import threading
import sys
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).parent))

import conftest
import main as main_module
import signatures
from crypto import CryptoUtils
from exceptions import ChainConflictError, StateHeadConflictError
from identifiers import encode_message_id
from main import Message, MessagePost
from space import Space
from sqlite_data_store import SqliteDataStore
from sqlite_message_store import SqliteMessageStore

from .test_audit_2026_11 import CHAT_WRITE, limited_tool, two_instances
from .test_message_frame import _raw_frame
from .test_signatures import (
    VECTOR_MESSAGE_HASH,
    VECTOR_SPACE_ID,
    VECTOR_USER_ID,
)


def _id(number):
    return encode_message_id(bytes([number]) * 32)


def _add(store, space_id, topic_id, message_hash, prev_hash, state_head, timestamp, msg_type="chat.text", data="data"):
    store.add_message(
        space_id=space_id,
        topic_id=topic_id,
        message_hash=message_hash,
        msg_type=msg_type,
        prev_hash=prev_hash,
        data=data,
        sender=VECTOR_USER_ID,
        signature="sig",
        server_timestamp=timestamp,
        state_head=state_head,
    )


def generic_state_head_round_trip_and_current_reads(store, space_id):
    """Null/non-null anchors survive every selector, including after advancement."""
    h0, h1, r0, r1 = (_id(n) for n in (1, 2, 3, 4))
    path = "profiles/alice"
    _add(store, space_id, "state", h0, None, None, 1, path, "v0")
    _add(store, space_id, "chat", r0, None, h0, 2, data="r0")

    assert store.get_message_by_hash(space_id, "chat", r0)["state_head"] == h0
    current = store.get_current_state(space_id, path)
    assert current["message_hash"] == h0 and current["state_head"] is None
    assert store.list_current_state(space_id, "profiles/") == [current]

    _add(store, space_id, "state", h1, h0, h0, 3, path, "v1")
    _add(store, space_id, "chat", r1, r0, h1, 4, data="r1")

    # Historical messages and their original anchors remain readable.
    assert store.get_message_by_hash(space_id, "state", h0)["state_head"] is None
    assert store.get_message_by_hash(space_id, "chat", r0)["state_head"] == h0
    assert [m["state_head"] for m in store.get_messages(space_id, "chat")] == [h0, h1]

    # Current-state selectors return the new message and its own signed anchor.
    current = store.get_current_state(space_id, path)
    assert current["message_hash"] == h1 and current["state_head"] == h0
    assert store.list_current_state(space_id, "profiles/") == [current]
    recent = store.get_most_recent_message(space_id, "state", path)
    assert recent["message_hash"] == h1 and recent["state_head"] == h0


def generic_stale_anchor_with_correct_destination_prev(store, space_id):
    """A valid topic CAS must not allow an append under a stale state anchor."""
    h0, h1, r0, r1 = (_id(n) for n in (11, 12, 13, 14))
    _add(store, space_id, "state", h0, None, None, 1, "profiles/alice")
    _add(store, space_id, "chat", r0, None, h0, 2)
    _add(store, space_id, "state", h1, h0, h0, 3, "profiles/bob")

    with pytest.raises(StateHeadConflictError, match="State head conflict"):
        _add(store, space_id, "chat", r1, r0, h0, 4)

    assert store.get_message_by_hash(space_id, "chat", r1) is None
    assert store.get_chain_head(space_id, "chat")["message_hash"] == r0
    assert store.get_chain_head(space_id, "state")["message_hash"] == h1
    assert store.get_current_state(space_id, "profiles/bob")["message_hash"] == h1


def generic_state_head_must_equal_prev(store, space_id):
    """The transactional dual CAS also rejects a misencoded state append."""
    h0, h1 = _id(21), _id(22)
    _add(store, space_id, "state", h0, None, None, 1, "profiles/alice")
    with pytest.raises(StateHeadConflictError, match="State head conflict"):
        _add(store, space_id, "state", h1, h0, None, 2, "profiles/bob")
    assert store.get_message_by_hash(space_id, "state", h1) is None
    assert store.get_chain_head(space_id, "state")["message_hash"] == h0


def generic_concurrent_appends_preserve_dual_head_invariant(store, space_id):
    """Race a regular append and a state append, allowing either serial order."""
    h0, h1, regular = _id(31), _id(32), _id(33)
    _add(store, space_id, "state", h0, None, None, 1, "profiles/alice")
    barrier = threading.Barrier(3)
    results = {}

    def run(name, fn):
        barrier.wait()
        try:
            fn()
            results[name] = None
        except Exception as exc:  # asserted below, including unexpected types
            results[name] = exc

    threads = [
        threading.Thread(target=run, args=("regular", lambda: _add(
            store, space_id, "chat", regular, None, h0, 2))),
        threading.Thread(target=run, args=("state", lambda: _add(
            store, space_id, "state", h1, h0, h0, 3, "profiles/bob"))),
    ]
    for thread in threads:
        thread.start()
    barrier.wait()
    for thread in threads:
        thread.join(20)
        assert not thread.is_alive()

    assert results["state"] is None
    regular_error = results["regular"]
    if regular_error is not None:
        assert isinstance(regular_error, StateHeadConflictError)
        assert "State head conflict" in str(regular_error)
        assert store.get_message_by_hash(space_id, "chat", regular) is None
    else:
        # Success is linearizable only before the competing state append.
        assert store.get_message_by_hash(space_id, "chat", regular)["state_head"] == h0
    assert store.get_chain_head(space_id, "state")["message_hash"] == h1


def _signed_message(space, keypair, topic_id, msg_type, prev_hash, state_head, data):
    message_hash = space.compute_message_hash(
        topic_id, msg_type, prev_hash, data, keypair["id"], state_head
    )
    signature = space.crypto.base64_encode(
        keypair["private"].sign(signatures.message_signing_input(message_hash))
    )
    return {
        "type": msg_type,
        "prev_hash": prev_hash,
        "data": data,
        "message_hash": message_hash,
        "signature": signature,
        "state_head": state_head,
    }


def generic_revocation_interleaving_releases_tool_use(space_a, space_b, admin_kp):
    """Pause A after authorization/reservation, revoke on B, then resume A."""
    admin_token_a = conftest.authenticate_with_challenge(
        space_a, admin_kp["user_id"], admin_kp["private"]
    )
    admin_token_b = conftest.authenticate_with_challenge(
        space_b, admin_kp["user_id"], admin_kp["private"]
    )
    tool, tool_token = limited_tool(
        space_a, admin_kp, admin_token_a, 1, {"chat": CHAT_WRITE}
    )
    space_id = space_a.space_id
    anchor = conftest.current_state_head(space_a.message_store, space_id)
    data = base64.b64encode(b"must not be appended").decode()
    message = _signed_message(
        space_a, tool, "chat", "chat.text", None, anchor, data
    )

    entered_append = threading.Event()
    resume_append = threading.Event()
    original_add = space_a.message_store.add_message
    errors = []

    def paused_add(*args, **kwargs):
        # post_message has authorized and reserved the tool use at this point.
        entered_append.set()
        assert resume_append.wait(20)
        return original_add(*args, **kwargs)

    def post():
        try:
            asyncio.run(space_a.post_message(
                topic_id="chat",
                message_hash=message["message_hash"],
                msg_type="chat.text",
                prev_hash=None,
                data=data,
                signature=message["signature"],
                token=tool_token,
                state_head=anchor,
            ))
        except Exception as exc:
            errors.append(exc)

    space_a.message_store.add_message = paused_add
    thread = threading.Thread(target=post)
    thread.start()
    try:
        assert entered_append.wait(20), "post did not reach the append"
        usage = space_a.message_store.get_tool_usage(space_id, tool["id"])
        assert usage["use_count"] == 1  # reserved, not leaked yet

        # B commits H -> H1 while A's destination prev_hash remains valid.
        conftest.delete_space_state(
            space_b, f"auth/tools/{tool['id']}/rights/chat", admin_token_b, admin_kp
        )
        new_anchor = conftest.current_state_head(space_b.message_store, space_id)
        assert new_anchor != anchor
    finally:
        resume_append.set()
        thread.join(20)
        space_a.message_store.add_message = original_add

    assert not thread.is_alive()
    assert len(errors) == 1 and isinstance(errors[0], StateHeadConflictError)
    assert "State head conflict" in str(errors[0])
    assert space_a.message_store.get_messages(space_id, "chat") == []
    assert space_a.message_store.get_tool_usage(space_id, tool["id"])["use_count"] == 0
    assert conftest.current_state_head(space_a.message_store, space_id) == new_anchor


# ---------------------------------------------------------------------------
# SQLite and API coverage
# ---------------------------------------------------------------------------


def test_sqlite_state_head_contract(message_store, unique_space_id):
    generic_state_head_round_trip_and_current_reads(message_store, unique_space_id)


def test_sqlite_stale_anchor_with_correct_destination_prev(message_store, unique_space_id):
    generic_stale_anchor_with_correct_destination_prev(message_store, unique_space_id)


def test_sqlite_state_head_must_equal_prev(message_store, unique_space_id):
    generic_state_head_must_equal_prev(message_store, unique_space_id)


def test_sqlite_concurrent_appends_preserve_dual_head_invariant(message_store, unique_space_id):
    generic_concurrent_appends_preserve_dual_head_invariant(message_store, unique_space_id)


def test_sqlite_two_instance_revocation_interleaving(tmp_path, unique_admin_keypair):
    db_path = str(tmp_path / "messages.db")
    space_a, space_b = two_instances(
        unique_admin_keypair["space_id"],
        [SqliteMessageStore(db_path), SqliteMessageStore(db_path)],
        [SqliteDataStore(str(tmp_path / "a.db")), SqliteDataStore(str(tmp_path / "b.db"))],
    )
    generic_revocation_interleaving_releases_tool_use(space_a, space_b, unique_admin_keypair)


def test_sqlite_legacy_schema_fails_fast(temp_db_path):
    conn = sqlite3.connect(temp_db_path)
    conn.execute("""
        CREATE TABLE messages (
            space_id TEXT NOT NULL,
            topic_id TEXT NOT NULL,
            message_hash TEXT NOT NULL PRIMARY KEY,
            type TEXT NOT NULL,
            prev_hash TEXT,
            data TEXT NOT NULL,
            sender TEXT NOT NULL,
            signature TEXT NOT NULL,
            server_timestamp INTEGER NOT NULL
        )
    """)
    conn.execute("""
        INSERT INTO messages VALUES (
            'space', 'state', 'legacy', 'profiles/alice', NULL,
            'data', 'sender', 'sig', 1
        )
    """)
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="recreate the space"):
        SqliteMessageStore(temp_db_path)


def test_sqlite_unmarked_legacy_rows_are_not_backfilled(temp_db_path):
    store = SqliteMessageStore(temp_db_path)
    _add(store, "space", "chat", _id(40), None, None, 1)
    conn = sqlite3.connect(temp_db_path)
    conn.execute("DELETE FROM store_meta WHERE key = 'message_schema_version'")
    conn.commit()
    conn.close()
    with pytest.raises(RuntimeError, match="recreate the space"):
        SqliteMessageStore(temp_db_path)


def _model_payload(model):
    payload = {
        "type": "chat.text",
        "prev_hash": None,
        "data": "ZGF0YQ==",
        "message_hash": VECTOR_MESSAGE_HASH,
        "signature": "c2ln",
        "state_head": None,
    }
    if model is Message:
        payload.update(topic_id="chat", sender=VECTOR_USER_ID, server_timestamp=1)
    return payload


@pytest.mark.parametrize("model", [MessagePost, Message])
def test_message_models_require_nullable_canonical_state_head(model):
    payload = _model_payload(model)
    del payload["state_head"]
    with pytest.raises(ValidationError):
        model(**payload)

    assert model(**_model_payload(model)).state_head is None
    non_null = _model_payload(model)
    non_null["state_head"] = VECTOR_MESSAGE_HASH
    assert model(**non_null).state_head == VECTOR_MESSAGE_HASH


INVALID_MESSAGE_ANCHORS = [
    "",
    "null",
    0,
    False,
    [],
    {},
    VECTOR_USER_ID,  # canonical ID, but the wrong identifier type
    VECTOR_SPACE_ID,
    VECTOR_MESSAGE_HASH + "=",  # padded, non-canonical encoding
    base64.urlsafe_b64encode(b"\x31" + bytes(32)).decode(),  # ID version 1
]


@pytest.mark.parametrize("model", [MessagePost, Message])
def test_message_models_require_nullable_canonical_prev_hash(model):
    payload = _model_payload(model)
    del payload["prev_hash"]
    with pytest.raises(ValidationError):
        model(**payload)

    assert model(**_model_payload(model)).prev_hash is None
    non_null = _model_payload(model)
    non_null["prev_hash"] = VECTOR_MESSAGE_HASH
    assert model(**non_null).prev_hash == VECTOR_MESSAGE_HASH


@pytest.mark.parametrize("model", [MessagePost, Message])
@pytest.mark.parametrize("bad_anchor", INVALID_MESSAGE_ANCHORS)
def test_message_models_reject_invalid_prev_hash(model, bad_anchor):
    payload = _model_payload(model)
    payload["prev_hash"] = bad_anchor
    with pytest.raises(ValidationError) as caught:
        model(**payload)
    assert "prev_hash must be a canonical typed MESSAGE identifier" in str(caught.value)


@pytest.mark.parametrize("model", [MessagePost, Message])
@pytest.mark.parametrize("bad_anchor", INVALID_MESSAGE_ANCHORS)
def test_message_models_reject_invalid_state_head(model, bad_anchor):
    payload = _model_payload(model)
    payload["state_head"] = bad_anchor
    with pytest.raises(ValidationError) as caught:
        model(**payload)
    assert "state_head must be a canonical typed MESSAGE identifier" in str(caught.value)


@pytest.mark.parametrize("bad_anchor", ["", "null", 0, False, VECTOR_USER_ID, VECTOR_MESSAGE_HASH + "="])
def test_hash_rejects_invalid_state_head_without_aliasing_null(bad_anchor):
    with pytest.raises(ValueError, match="Invalid state_head"):
        CryptoUtils().compute_message_hash(
            VECTOR_SPACE_ID, "chat", "chat.text", None,
            "ZGF0YQ==", VECTOR_USER_ID, bad_anchor
        )


def test_state_head_mismatch_is_rejected_before_hash_or_signature(unique_space, unique_admin_keypair):
    token = conftest.authenticate_with_challenge(
        unique_space, unique_admin_keypair["user_id"], unique_admin_keypair["private"]
    )
    conftest.set_space_state(
        unique_space, "profiles/alice", {"v": 1}, token, unique_admin_keypair
    )
    prev = conftest.current_state_head(unique_space.message_store, unique_space.space_id)
    with pytest.raises(ValueError, match="state_head == prev_hash"):
        asyncio.run(unique_space.post_message(
            topic_id="state",
            message_hash=VECTOR_MESSAGE_HASH,
            msg_type="profiles/bob",
            prev_hash=prev,
            data="ZGF0YQ==",
            signature="c2ln",
            token=token,
            state_head=None,
        ))
    assert len(unique_space.message_store.get_messages(unique_space.space_id, "state")) == 1


@pytest.mark.parametrize("topic_id", ["chat", "state"])
def test_post_message_stale_initial_anchor_precedes_authorization_reads(
    unique_space, unique_admin_keypair, monkeypatch, topic_id
):
    """The append CAS cannot replace post_message's initial fail-fast gate."""
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )
    conftest.set_space_state(
        unique_space, "profiles/alice", {"v": 1}, token, admin
    )
    stale_anchor = conftest.current_state_head(
        unique_space.message_store, unique_space.space_id
    )
    msg_type = "profiles/stale" if topic_id == "state" else "chat.text"
    prev_hash = stale_anchor if topic_id == "state" else None
    data = base64.b64encode(json.dumps({"v": 2}).encode()).decode()
    message = _signed_message(
        unique_space, admin, topic_id, msg_type, prev_hash, stale_anchor, data
    )
    conftest.set_space_state(
        unique_space, "profiles/bob", {"v": 3}, token, admin
    )

    forbidden_calls = []
    def forbidden(name):
        def call(*args, **kwargs):
            forbidden_calls.append(name)
            raise AssertionError(f"unexpected state/authorization read: {name}")
        return call

    for owner, name in (
        (unique_space, "_tool_write_gate"),
        (unique_space, "_reserve_tool_use"),
        (unique_space, "check_permission"),
        (unique_space, "_check_state_operation"),
        (unique_space.state_store, "get_state"),
        (unique_space.message_store, "get_message_by_hash"),
        (unique_space.message_store, "add_message"),
    ):
        monkeypatch.setattr(owner, name, forbidden(name))

    with pytest.raises(StateHeadConflictError, match="State head conflict"):
        asyncio.run(unique_space.post_message(
            topic_id=topic_id,
            message_hash=message["message_hash"],
            msg_type=msg_type,
            prev_hash=prev_hash,
            data=data,
            signature=message["signature"],
            token=token,
            state_head=stale_anchor,
        ))
    assert forbidden_calls == []


def test_null_anchor_is_valid_only_for_actual_empty_state(unique_space, unique_admin_keypair):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(unique_space, admin["user_id"], admin["private"])
    data = base64.b64encode(b"chat").decode()

    empty_state_message = _signed_message(
        unique_space, admin, "chat", "chat.text", None, None, data
    )
    asyncio.run(unique_space.post_message(
        "chat", empty_state_message["message_hash"], "chat.text", None, data,
        empty_state_message["signature"], token, None
    ))
    stored = unique_space.message_store.get_message_by_hash(
        unique_space.space_id, "chat", empty_state_message["message_hash"]
    )
    assert stored["state_head"] is None

    conftest.set_space_state(unique_space, "profiles/alice", {"v": 1}, token, admin)
    assert conftest.current_state_head(unique_space.message_store, unique_space.space_id) is not None
    stale_null_message = _signed_message(
        unique_space, admin, "other", "chat.text", None, None, data
    )
    with pytest.raises(StateHeadConflictError, match="State head conflict"):
        asyncio.run(unique_space.post_message(
            "other", stale_null_message["message_hash"], "chat.text", None, data,
            stale_null_message["signature"], token, None
        ))
    assert unique_space.message_store.get_messages(unique_space.space_id, "other") == []


def test_tampered_anchor_and_v1_signature_are_rejected(unique_space, unique_admin_keypair):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(unique_space, admin["user_id"], admin["private"])
    conftest.set_space_state(unique_space, "profiles/alice", {"v": 1}, token, admin)
    h0 = conftest.current_state_head(unique_space.message_store, unique_space.space_id)
    data = base64.b64encode(b"chat").decode()
    original = _signed_message(unique_space, admin, "chat", "chat.text", None, h0, data)
    conftest.set_space_state(unique_space, "profiles/bob", {"v": 2}, token, admin)
    h1 = conftest.current_state_head(unique_space.message_store, unique_space.space_id)

    # Recompute the hash for H1 but reuse the signature made for H0.
    tampered_hash = unique_space.compute_message_hash(
        "chat", "chat.text", None, data, admin["id"], h1
    )
    with pytest.raises(ValueError, match="Invalid message signature"):
        asyncio.run(unique_space.post_message(
            "chat", tampered_hash, "chat.text", None, data,
            original["signature"], token, h1
        ))

    # Changing only the wire anchor invalidates the original hash as well.
    with pytest.raises(ValueError, match="Message hash mismatch"):
        asyncio.run(unique_space.post_message(
            "chat", original["message_hash"], "chat.text", None, data,
            original["signature"], token, h1
        ))

    # A v1 signature over the same typed ID has no compatibility fallback.
    current = _signed_message(unique_space, admin, "chat", "chat.text", None, h1, data)
    from identifiers import decode_identifier
    raw_id = decode_identifier(current["message_hash"]).to_bytes()
    v1_signature = admin["private"].sign(b"reeeductio message v1|" + raw_id)
    with pytest.raises(ValueError, match="Invalid message signature"):
        asyncio.run(unique_space.post_message(
            "chat", current["message_hash"], "chat.text", None, data,
            base64.b64encode(v1_signature).decode(), token, h1
        ))
    assert unique_space.message_store.get_messages(unique_space.space_id, "chat") == []


def test_historical_state_anchor_remains_verifiable(unique_space, unique_admin_keypair):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(unique_space, admin["user_id"], admin["private"])
    conftest.set_space_state(unique_space, "profiles/alice", {"v": 1}, token, admin)
    first = unique_space.message_store.get_messages(unique_space.space_id, "state")[0]
    conftest.set_space_state(unique_space, "profiles/bob", {"v": 2}, token, admin)
    assert conftest.current_state_head(unique_space.message_store, unique_space.space_id) != first["message_hash"]
    assert unique_space.authz._verify_state_entry_signature(unique_space.space_id, first)

    tampered = dict(first)
    tampered["state_head"] = conftest.current_state_head(unique_space.message_store, unique_space.space_id)
    assert not unique_space.authz._verify_state_entry_signature(unique_space.space_id, tampered)


def test_validly_signed_mismatched_state_anchor_is_rejected_by_authorization(
    unique_space, unique_admin_keypair, user_keypair, monkeypatch
):
    """A valid Ed25519 signature must not legitimize state_head != prev_hash."""
    admin = unique_admin_keypair
    user_id = user_keypair["user_id"]
    prefix = f"auth/users/{user_id}/rights/"
    path = prefix + "chat"
    prev_hash, state_head = _id(101), _id(102)
    data = base64.b64encode(json.dumps(CHAT_WRITE).encode()).decode()

    # Build the canonical frame without the state-anchor invariant so the
    # entry's hash and Ed25519 signature are independently valid. This models
    # a corrupt or hostile stored row reaching the authorization verifier.
    frame = _raw_frame(
        unique_space.space_id, "state", path, prev_hash,
        data, admin["user_id"], state_head,
    )
    message_hash = encode_message_id(hashlib.sha256(frame).digest())
    signature = unique_space.crypto.base64_encode(
        admin["private"].sign(signatures.message_signing_input(message_hash))
    )
    entry = {
        "message_hash": message_hash,
        "topic_id": "state",
        "type": path,
        "prev_hash": prev_hash,
        "state_head": state_head,
        "data": data,
        "sender": admin["user_id"],
        "signature": signature,
        "server_timestamp": 1,
    }
    assert entry["state_head"] != entry["prev_hash"]
    assert unique_space.crypto.verify_message_signature(
        message_hash, base64.b64decode(signature), admin["public_bytes"]
    )
    assert not unique_space.authz._verify_state_entry_signature(
        unique_space.space_id, entry
    )

    # Exercise the real capability-loading/permission path, not just the
    # verifier helper. No other capability or role can make this check pass.
    def forged_list_state(space_id, requested_prefix):
        assert space_id == unique_space.space_id
        assert requested_prefix == prefix
        return [entry]

    monkeypatch.setattr(unique_space.state_store, "list_state", forged_list_state)
    monkeypatch.setattr(
        unique_space.authz, "is_active_member", lambda *args, **kwargs: True
    )
    monkeypatch.setattr(
        unique_space.authz, "_load_role_capabilities", lambda *args, **kwargs: []
    )
    assert not unique_space.check_permission(
        user_id, "write", "topics/chat/messages/"
    )


@pytest.mark.parametrize("topic_id", ["chat", "state"])
def test_http_state_head_conflict_is_409(unique_space, unique_admin_keypair, monkeypatch, topic_id):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(unique_space, admin["user_id"], admin["private"])
    conftest.set_space_state(unique_space, "profiles/alice", {"v": 1}, token, admin)
    anchor = conftest.current_state_head(unique_space.message_store, unique_space.space_id)
    if topic_id == "state":
        msg_type = "profiles/stale"
        prev_hash = anchor
    else:
        msg_type = "chat.text"
        prev_hash = None
    message = _signed_message(
        unique_space, admin, topic_id, msg_type, prev_hash, anchor,
        base64.b64encode(json.dumps({"v": 2}).encode()).decode(),
    )
    conftest.set_space_state(unique_space, "profiles/bob", {"v": 3}, token, admin)

    monkeypatch.setattr(main_module.space_manager, "get_space", lambda space_id: unique_space)
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    with pytest.raises(HTTPException) as caught:
        if topic_id == "state":
            asyncio.run(main_module.put_state(
                unique_space.space_id, msg_type, MessagePost(**message), credentials
            ))
        else:
            asyncio.run(main_module.post_message(
                unique_space.space_id, topic_id, MessagePost(**message), credentials
            ))
    assert caught.value.status_code == 409
    assert "State head conflict" in caught.value.detail
    assert unique_space.message_store.get_message_by_hash(
        unique_space.space_id, topic_id, message["message_hash"]
    ) is None


@pytest.mark.parametrize("topic_id", ["chat", "state"])
def test_http_transactional_chain_conflict_is_409(
    unique_space, unique_admin_keypair, monkeypatch, topic_id
):
    """The store's typed CAS error crosses Space and both endpoint handlers."""
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )
    conftest.set_space_state(
        unique_space, "profiles/alice", {"v": 1}, token, admin
    )
    anchor = conftest.current_state_head(
        unique_space.message_store, unique_space.space_id
    )
    if topic_id == "state":
        msg_type = "profiles/transactional"
        prev_hash = anchor
    else:
        msg_type = "chat.text"
        prev_hash = None
    message = _signed_message(
        unique_space, admin, topic_id, msg_type, prev_hash, anchor,
        base64.b64encode(b"transactional conflict").decode(),
    )

    calls = []
    conflict_detail = "State head conflict: transactional regression"

    def conflict_add(*args, **kwargs):
        calls.append((args, kwargs))
        raise StateHeadConflictError(conflict_detail)

    monkeypatch.setattr(unique_space.message_store, "add_message", conflict_add)
    monkeypatch.setattr(main_module.space_manager, "get_space", lambda space_id: unique_space)
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    with pytest.raises(HTTPException) as caught:
        if topic_id == "state":
            asyncio.run(main_module.put_state(
                unique_space.space_id, msg_type, MessagePost(**message), credentials
            ))
        else:
            asyncio.run(main_module.post_message(
                unique_space.space_id, topic_id, MessagePost(**message), credentials
            ))

    assert len(calls) == 1  # proves the append path, not the initial check, fired
    assert caught.value.status_code == 409
    assert caught.value.detail == conflict_detail  # no ValueError wrapping/text matching
    assert unique_space.message_store.get_message_by_hash(
        unique_space.space_id, topic_id, message["message_hash"]
    ) is None
