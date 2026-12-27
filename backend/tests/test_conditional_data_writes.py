"""Conditional KV writes: revocation, locking, retries, and HTTP conflicts."""

import asyncio
import base64
import json
import multiprocessing
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
import sys

import pytest
from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials

sys.path.insert(0, str(Path(__file__).parent))

import conftest
import main as main_module
from crypto import CryptoUtils
from data_store import DataStore
from exceptions import ChainConflictError, StateHeadConflictError
from firestore_data_store import FirestoreDataStore
from firestore_message_store import FirestoreMessageStore
from main import KVData
from space import Space
from sqlite_data_store import SqliteDataStore
from sqlite_message_store import SqliteMessageStore

from .test_audit_2026_11 import (
    DATA_NOTES_WRITE,
    limited_tool,
    two_instances,
)


def _json_data(value):
    return base64.b64encode(json.dumps(value).encode()).decode()


def _signed_entry(space, keypair, path, data_b64, signed_at, state_head):
    signature = conftest.sign_data_entry(
        space.space_id, path, data_b64, keypair["private"], keypair["user_id"],
        signed_at, state_head,
    )
    return {
        "path": path,
        "data": data_b64,
        "signature": signature,
        "signed_by": keypair["user_id"],
        "signed_at": signed_at,
        "state_head": state_head,
    }


def _set_with_entry(space, entry, token):
    return space.set_data(
        entry["path"], entry["data"], entry["signature"], entry["signed_by"],
        entry["signed_at"], entry["state_head"], token,
    )


def _direct_conditional_set(space, entry, expected_operation):
    return space.data_store.set_data_if_state_head(
        space.space_id, entry["path"], entry["data"], entry["signature"],
        entry["signed_by"], entry["signed_at"], entry["state_head"],
        expected_operation, space.message_store,
    )


def _tokens(space_a, space_b, admin_kp):
    return (
        conftest.authenticate_with_challenge(
            space_a, admin_kp["user_id"], admin_kp["private"]
        ),
        conftest.authenticate_with_challenge(
            space_b, admin_kp["user_id"], admin_kp["private"]
        ),
    )


def _sqlite_pair(tmp_path, admin_kp, same_file=False):
    message_path = str(tmp_path / "messages.db")
    data_path = message_path if same_file else str(tmp_path / "data.db")
    spaces = two_instances(
        admin_kp["space_id"],
        [SqliteMessageStore(message_path), SqliteMessageStore(message_path)],
        [SqliteDataStore(data_path), SqliteDataStore(data_path)],
    )
    return spaces, message_path, data_path


def _firestore_pair(admin_kp):
    return two_instances(
        admin_kp["space_id"],
        [
            FirestoreMessageStore(project_id="test-project"),
            FirestoreMessageStore(project_id="test-project"),
        ],
        [
            FirestoreDataStore(project_id="test-project"),
            FirestoreDataStore(project_id="test-project"),
        ],
    )


@contextmanager
def _paused_method(owner, name, entered, resume):
    original = getattr(owner, name)

    def paused(*args, **kwargs):
        entered.set()
        if not resume.wait(20):
            raise RuntimeError(f"timed out waiting to resume {name}")
        return original(*args, **kwargs)

    setattr(owner, name, paused)
    try:
        yield original
    finally:
        setattr(owner, name, original)


def _start_thread(fn):
    errors = []

    def run():
        try:
            fn()
        except Exception as exc:
            errors.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    return thread, errors


def _finish_thread(thread):
    thread.join(20)
    assert not thread.is_alive(), "thread did not finish"


def generic_revocation_wins_set(space_a, space_b, admin_kp):
    token_a, token_b = _tokens(space_a, space_b, admin_kp)
    tool, tool_token = limited_tool(
        space_a, admin_kp, token_a, 1, {"d": DATA_NOTES_WRITE}
    )
    anchor = conftest.current_state_head(space_a.message_store, space_a.space_id)
    entry = _signed_entry(
        space_a, tool, "notes/a", _json_data({"v": 1}),
        int(time.time() * 1000), anchor,
    )
    entered, resume = threading.Event(), threading.Event()

    with _paused_method(
        space_a.data_store, "set_data_if_state_head", entered, resume
    ):
        thread, errors = _start_thread(lambda: _set_with_entry(space_a, entry, tool_token))
        try:
            assert entered.wait(20), "set_data did not reach the conditional write"
            assert space_a.message_store.get_tool_usage(
                space_a.space_id, tool["id"]
            )["use_count"] == 1

            conftest.delete_space_state(
                space_b, f"auth/tools/{tool['id']}/rights/d", token_b, admin_kp
            )
            new_head = conftest.current_state_head(
                space_b.message_store, space_b.space_id
            )
            assert new_head != anchor
        finally:
            resume.set()
            _finish_thread(thread)

    assert len(errors) == 1 and isinstance(errors[0], StateHeadConflictError)
    assert "State head conflict" in str(errors[0])
    assert space_a.data_store.get_data(space_a.space_id, "notes/a") is None
    assert conftest.current_state_head(space_a.message_store, space_a.space_id) == new_head
    assert space_a.message_store.get_tool_usage(
        space_a.space_id, tool["id"]
    )["use_count"] == 0


def generic_revocation_wins_delete(space_a, space_b, admin_kp):
    token_a, token_b = _tokens(space_a, space_b, admin_kp)
    tool, tool_token = limited_tool(
        space_a, admin_kp, token_a, 1, {"d": DATA_NOTES_WRITE}
    )
    original = _signed_entry(
        space_a, admin_kp, "notes/a", _json_data({"original": True}),
        int(time.time() * 1000),
        conftest.current_state_head(space_a.message_store, space_a.space_id),
    )
    _set_with_entry(space_a, original, token_a)
    anchor = conftest.current_state_head(space_a.message_store, space_a.space_id)
    entered, resume = threading.Event(), threading.Event()

    with _paused_method(
        space_a.data_store, "delete_data_if_state_head", entered, resume
    ):
        thread, errors = _start_thread(
            lambda: space_a.delete_data("notes/a", tool_token)
        )
        try:
            assert entered.wait(20), "delete did not reach the conditional write"
            assert space_a.message_store.get_tool_usage(
                space_a.space_id, tool["id"]
            )["use_count"] == 1
            conftest.delete_space_state(
                space_b, f"auth/tools/{tool['id']}/rights/d", token_b, admin_kp
            )
            new_head = conftest.current_state_head(
                space_b.message_store, space_b.space_id
            )
            assert new_head != anchor
        finally:
            resume.set()
            _finish_thread(thread)

    assert len(errors) == 1 and isinstance(errors[0], StateHeadConflictError)
    assert space_a.data_store.get_data(space_a.space_id, "notes/a")["data"] == original["data"]
    assert conftest.current_state_head(space_a.message_store, space_a.space_id) == new_head
    assert space_a.message_store.get_tool_usage(
        space_a.space_id, tool["id"]
    )["use_count"] == 0


def generic_genesis_race(space_a, space_b, admin_kp):
    token_a, token_b = _tokens(space_a, space_b, admin_kp)
    assert conftest.current_state_head(space_a.message_store, space_a.space_id) is None
    entry = _signed_entry(
        space_a, admin_kp, "notes/genesis", _json_data({"v": 1}),
        int(time.time() * 1000), None,
    )
    entered, resume = threading.Event(), threading.Event()

    with _paused_method(
        space_a.data_store, "set_data_if_state_head", entered, resume
    ):
        thread, errors = _start_thread(lambda: _set_with_entry(space_a, entry, token_a))
        try:
            assert entered.wait(20)
            conftest.set_space_state(
                space_b, "profiles/first", {"v": 1}, token_b, admin_kp
            )
            new_head = conftest.current_state_head(
                space_b.message_store, space_b.space_id
            )
            assert new_head is not None
        finally:
            resume.set()
            _finish_thread(thread)

    assert len(errors) == 1 and isinstance(errors[0], StateHeadConflictError)
    assert space_a.data_store.get_data(space_a.space_id, "notes/genesis") is None
    assert conftest.current_state_head(space_a.message_store, space_a.space_id) == new_head


def generic_conditional_revalidation(space, admin_kp):
    token = conftest.authenticate_with_challenge(
        space, admin_kp["user_id"], admin_kp["private"]
    )
    now = int(time.time() * 1000)
    head = conftest.current_state_head(space.message_store, space.space_id)
    original = _signed_entry(
        space, admin_kp, "notes/a", _json_data({"v": 1}), now + 1000, head
    )
    _set_with_entry(space, original, token)

    older = _signed_entry(
        space, admin_kp, "notes/a", _json_data({"v": 0}), now, head
    )
    with pytest.raises(ChainConflictError, match="replay conflict") as replay:
        _direct_conditional_set(space, older, "modify")
    assert type(replay.value) is ChainConflictError
    assert space.data_store.get_data(space.space_id, "notes/a")["signed_at"] == now + 1000

    missing = _signed_entry(
        space, admin_kp, "notes/missing", _json_data({"v": 1}), now + 1000, head
    )
    with pytest.raises(ChainConflictError, match="operation conflict") as operation:
        _direct_conditional_set(space, missing, "modify")
    assert type(operation.value) is ChainConflictError
    assert space.data_store.get_data(space.space_id, "notes/missing") is None

    with pytest.raises(ChainConflictError, match="Data path conflict"):
        space.data_store._validate_conditional_stored_path(
            "notes/a", {"path": "other/path"}
        )

    # Empty data is an actual delete and must match the authorized operation.
    delete = _signed_entry(space, admin_kp, "notes/a", "", now + 2000, head)
    _direct_conditional_set(space, delete, "delete")
    assert space.data_store.get_data(space.space_id, "notes/a") is None
    assert space.data_store.delete_data_if_state_head(
        space.space_id, "notes/a", head, space.message_store
    ) is False


# ---------------------------------------------------------------------------
# SQLite locking, journal, and pairing tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("same_file", [False, True], ids=["separate", "same-file"])
def test_sqlite_message_lock_blocks_revocation(tmp_path, unique_admin_keypair, same_file):
    (space_a, space_b), _, _ = _sqlite_pair(tmp_path, unique_admin_keypair, same_file)
    token_a, token_b = _tokens(space_a, space_b, unique_admin_keypair)
    conftest.set_space_state(
        space_a, "profiles/initial", {"v": 0}, token_a, unique_admin_keypair
    )
    anchor = conftest.current_state_head(space_a.message_store, space_a.space_id)
    entry = _signed_entry(
        space_a, unique_admin_keypair, "notes/a", _json_data({"v": 1}),
        int(time.time() * 1000), anchor,
    )
    entered, resume = threading.Event(), threading.Event()
    b_started, b_done = threading.Event(), threading.Event()
    original_add = space_b.message_store.add_message

    def signaling_add(*args, **kwargs):
        b_started.set()
        return original_add(*args, **kwargs)

    space_b.message_store.add_message = signaling_add

    def revoke():
        try:
            conftest.set_space_state(
                space_b, "profiles/revocation", {"v": 1}, token_b, unique_admin_keypair
            )
        finally:
            b_done.set()

    with _paused_method(space_a.data_store, "_revalidate_state_head", entered, resume):
        thread_a, errors_a = _start_thread(lambda: _set_with_entry(space_a, entry, token_a))
        assert entered.wait(20), "A did not hold the message lock"
        thread_b, errors_b = _start_thread(revoke)
        try:
            assert b_started.wait(20)
            time.sleep(0.2)
            assert not b_done.is_set(), "revocation committed while A held the message lock"
        finally:
            resume.set()
            _finish_thread(thread_a)
            _finish_thread(thread_b)
        space_b.message_store.add_message = original_add

    assert errors_a == [] and errors_b == []
    assert space_a.data_store.get_data(space_a.space_id, "notes/a") is not None
    assert conftest.current_state_head(space_a.message_store, space_a.space_id) != anchor


def _revocation_process(message_path, data_path, space_id, admin_kp, go, started, done, queue):
    try:
        secret = base64.b64encode(CryptoUtils.sha256_hash_str("test secret")).decode()
        space = Space(
            space_id, SqliteMessageStore(message_path), SqliteDataStore(data_path), None, secret
        )
        token = conftest.authenticate_with_challenge(
            space, admin_kp["user_id"], admin_kp["private"]
        )
        if not go.wait(20):
            raise RuntimeError("child was not released")
        started.set()
        conftest.set_space_state(space, "profiles/process", {"v": 1}, token, admin_kp)
        queue.put(("ok", conftest.current_state_head(space.message_store, space_id)))
    except Exception as exc:
        queue.put(("error", repr(exc)))
    finally:
        done.set()


def test_sqlite_multiprocess_revocation_waits_for_message_lock(tmp_path, unique_admin_keypair):
    if "fork" not in multiprocessing.get_all_start_methods():
        pytest.skip("fork is required for this multiprocessing regression")
    (space_a, _), message_path, data_path = _sqlite_pair(tmp_path, unique_admin_keypair)
    token_a = conftest.authenticate_with_challenge(
        space_a, unique_admin_keypair["user_id"], unique_admin_keypair["private"]
    )
    anchor = conftest.current_state_head(space_a.message_store, space_a.space_id)
    entry = _signed_entry(
        space_a, unique_admin_keypair, "notes/a", _json_data({"v": 1}),
        int(time.time() * 1000), anchor,
    )

    ctx = multiprocessing.get_context("fork")
    go, started, done = ctx.Event(), ctx.Event(), ctx.Event()
    queue = ctx.Queue()
    child = ctx.Process(
        target=_revocation_process,
        args=(
            message_path, data_path, space_a.space_id, unique_admin_keypair,
            go, started, done, queue,
        ),
    )
    # Fork before A opens its transaction connection.
    child.start()
    entered, resume = threading.Event(), threading.Event()
    with _paused_method(space_a.data_store, "_revalidate_state_head", entered, resume):
        thread, errors = _start_thread(lambda: _set_with_entry(space_a, entry, token_a))
        try:
            assert entered.wait(20)
            go.set()
            assert started.wait(20)
            time.sleep(0.2)
            assert not done.is_set(), "child revocation committed under A's lock"
        finally:
            resume.set()
            _finish_thread(thread)
            child.join(20)

    assert not child.is_alive()
    assert child.exitcode == 0
    assert errors == []
    status, detail = queue.get(timeout=5)
    assert status == "ok", detail
    assert detail != anchor


@pytest.mark.parametrize("same_file", [False, True], ids=["separate", "same-file"])
def test_sqlite_wal_is_rejected(tmp_path, unique_admin_keypair, same_file):
    (space_a, _), message_path, data_path = _sqlite_pair(
        tmp_path, unique_admin_keypair, same_file
    )
    # For separate files, put only the attached data DB in WAL mode to prove
    # that both participants are checked. Same-file uses the shared main DB.
    wal_path = data_path
    conn = sqlite3.connect(wal_path)
    assert conn.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
    conn.close()

    token = conftest.authenticate_with_challenge(
        space_a, unique_admin_keypair["user_id"], unique_admin_keypair["private"]
    )
    entry = _signed_entry(
        space_a, unique_admin_keypair, "notes/a", _json_data({"v": 1}),
        int(time.time() * 1000), None,
    )
    with pytest.raises(RuntimeError, match="WAL"):
        _set_with_entry(space_a, entry, token)
    assert space_a.data_store.get_data(space_a.space_id, "notes/a") is None


def test_sqlite_memory_and_mismatched_pairings_fail_closed(tmp_path, unique_admin_keypair):
    memory_data = object.__new__(SqliteDataStore)
    memory_data.db_path = ":memory:"
    memory_messages = object.__new__(SqliteMessageStore)
    memory_messages.db_path = ":memory:"
    with pytest.raises(RuntimeError, match="file-backed"):
        memory_data.delete_data_if_state_head("space", "notes/a", None, memory_messages)

    data = SqliteDataStore(str(tmp_path / "data.db"))
    with pytest.raises(RuntimeError, match="paired SqliteMessageStore"):
        data.delete_data_if_state_head("space", "notes/a", None, object())


class _UnsupportedStore(DataStore):
    def get_data(self, space_id, path):
        return None

    def set_data(self, space_id, path, data, signature, signed_by, signed_at, state_head=None):
        raise AssertionError("unchecked fallback must not be used")

    def delete_data(self, space_id, path):
        raise AssertionError("unchecked fallback must not be used")

    def list_data(self, space_id, prefix):
        return []


def test_generic_store_fails_closed_instead_of_unchecked_fallback():
    store = _UnsupportedStore()
    with pytest.raises(NotImplementedError):
        store.set_data_if_state_head(
            "space", "notes/a", "", "sig", "user", 1, None, "delete", object()
        )
    with pytest.raises(NotImplementedError):
        store.delete_data_if_state_head("space", "notes/a", None, object())


def test_firestore_pairing_mismatch_fails_before_transaction():
    data = FirestoreDataStore.__new__(FirestoreDataStore)
    DataStore.__init__(data)
    data.project_id, data.database_id = "project-a", "(default)"
    message = FirestoreMessageStore.__new__(FirestoreMessageStore)
    message.project_id, message.database_id = "project-b", "(default)"
    with pytest.raises(RuntimeError, match="same Firestore project and database"):
        data._require_message_pairing(message)
    with pytest.raises(RuntimeError, match="paired FirestoreMessageStore"):
        data._require_message_pairing(object())


# ---------------------------------------------------------------------------
# Space ordering and HTTP conflict mapping
# ---------------------------------------------------------------------------


def test_initial_head_read_precedes_tool_gate_for_set_and_delete(
    unique_space, unique_admin_keypair, monkeypatch
):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )
    head = conftest.current_state_head(unique_space.message_store, unique_space.space_id)
    entry = _signed_entry(
        unique_space, admin, "notes/a", _json_data({"v": 1}),
        int(time.time() * 1000), head,
    )
    events = []
    original_head = unique_space.message_store.get_chain_head
    original_gate = unique_space._tool_write_gate

    def recording_head(*args, **kwargs):
        events.append("head")
        return original_head(*args, **kwargs)

    def recording_gate(*args, **kwargs):
        events.append("gate")
        return original_gate(*args, **kwargs)

    monkeypatch.setattr(unique_space.message_store, "get_chain_head", recording_head)
    monkeypatch.setattr(unique_space, "_tool_write_gate", recording_gate)
    _set_with_entry(unique_space, entry, token)
    assert events[:2] == ["head", "gate"]

    events.clear()
    unique_space.delete_data("notes/a", token)
    assert events[:2] == ["head", "gate"]


def test_http_put_data_genesis_conflict_is_409(unique_space, unique_admin_keypair, monkeypatch):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )
    entry = _signed_entry(
        unique_space, admin, "notes/genesis", _json_data({"v": 1}),
        int(time.time() * 1000), None,
    )
    conftest.set_space_state(
        unique_space, "profiles/first", {"v": 1}, token, admin
    )
    monkeypatch.setattr(main_module.space_manager, "get_space", lambda space_id: unique_space)
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    with pytest.raises(HTTPException) as caught:
        asyncio.run(main_module.put_data(
            unique_space.space_id, "notes/genesis", KVData(**entry), credentials
        ))
    assert caught.value.status_code == 409
    assert unique_space.data_store.get_data(unique_space.space_id, "notes/genesis") is None


@pytest.mark.parametrize("route", ["put", "delete"])
def test_http_transactional_data_conflict_is_409(
    unique_space, unique_admin_keypair, monkeypatch, route
):
    admin = unique_admin_keypair
    token = conftest.authenticate_with_challenge(
        unique_space, admin["user_id"], admin["private"]
    )
    head = conftest.current_state_head(unique_space.message_store, unique_space.space_id)
    entry = _signed_entry(
        unique_space, admin, "notes/a", _json_data({"v": 1}),
        int(time.time() * 1000), head,
    )
    detail = "State head conflict: transactional data regression"

    def conflict(*args, **kwargs):
        raise StateHeadConflictError(detail)

    if route == "put":
        monkeypatch.setattr(unique_space.data_store, "set_data_if_state_head", conflict)
    else:
        monkeypatch.setattr(unique_space.data_store, "delete_data_if_state_head", conflict)
    monkeypatch.setattr(main_module.space_manager, "get_space", lambda space_id: unique_space)
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    with pytest.raises(HTTPException) as caught:
        if route == "put":
            asyncio.run(main_module.put_data(
                unique_space.space_id, "notes/a", KVData(**entry), credentials
            ))
        else:
            asyncio.run(main_module.delete_data(
                unique_space.space_id, "notes/a", credentials
            ))
    assert caught.value.status_code == 409
    assert caught.value.detail == detail


# SQLite wrappers for the shared deterministic races.
def test_sqlite_revocation_wins_set(tmp_path, unique_admin_keypair):
    (space_a, space_b), _, _ = _sqlite_pair(tmp_path, unique_admin_keypair)
    generic_revocation_wins_set(space_a, space_b, unique_admin_keypair)


def test_sqlite_revocation_wins_delete(tmp_path, unique_admin_keypair):
    (space_a, space_b), _, _ = _sqlite_pair(tmp_path, unique_admin_keypair)
    generic_revocation_wins_delete(space_a, space_b, unique_admin_keypair)


def test_sqlite_genesis_race(tmp_path, unique_admin_keypair):
    (space_a, space_b), _, _ = _sqlite_pair(tmp_path, unique_admin_keypair)
    generic_genesis_race(space_a, space_b, unique_admin_keypair)


def test_sqlite_conditional_revalidation(unique_space, unique_admin_keypair):
    generic_conditional_revalidation(unique_space, unique_admin_keypair)


def test_sqlite_same_file_revocation_wins_set(tmp_path, unique_admin_keypair):
    (space_a, space_b), _, _ = _sqlite_pair(
        tmp_path, unique_admin_keypair, same_file=True
    )
    generic_revocation_wins_set(space_a, space_b, unique_admin_keypair)
