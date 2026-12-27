"""Regression tests for AUDIT_2026_11 M7 data-path containment."""

import base64
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import conftest
from data_store import DataStore
from firestore_data_store import FirestoreDataStore
from exceptions import ChainConflictError
from path_validation import PathValidationError


INVALID_PATHS = [
    "a~b~c",       # Collides with a/b/c in Firestore document IDs.
    "a|b",         # Ambiguous in the |-joined signature input.
    "a/{any}",     # Reserved wildcard.
    "a/{custom}",  # Unknown braced expression.
    "a//b",        # Empty interior segment.
    "a b",         # Invalid segment character.
    "a/%",         # Invalid segment character / SQL LIKE wildcard.
    "/a/b/c",      # Leading slash alias.
    "a/b/c/",      # Trailing slash alias (valid only as a list prefix).
    "a/b/c//",     # Repeated trailing slashes.
    "///a/b/c///",
    "",
    "/",
]

# A single trailing slash is meaningful for a subtree list prefix, but not for
# a data entry. Every other invalid entry path is also an invalid list prefix.
INVALID_LIST_PREFIXES = [path for path in INVALID_PATHS if path != "a/b/c/"]


def _entry(path, data="ZA==", signed_by="U_signer"):
    return {
        "path": path,
        "data": data,
        "signature": "c2ln",
        "signed_by": signed_by,
        "signed_at": 123,
        "state_head": None,
    }


def _mock_firestore_store(entry=None):
    """Build a Firestore store around mocks, without constructing a client."""
    store = FirestoreDataStore.__new__(FirestoreDataStore)
    DataStore.__init__(store)
    store.db = MagicMock()
    kv_collection = store.db.collection.return_value \
        .document.return_value.collection.return_value
    doc_ref = kv_collection.document.return_value
    if entry is not None:
        doc = MagicMock()
        doc.exists = True
        doc.to_dict.return_value = entry
        doc_ref.get.return_value = doc
    return store, doc_ref, kv_collection


def test_data_path_validation_rejects_slash_aliases():
    assert DataStore._validate_data_path("a/b/c") == "a/b/c"
    for path in ("/a/b/c", "a/b/c/", "///a/b/c///"):
        with pytest.raises(PathValidationError, match="start or end"):
            DataStore._validate_data_path(path)


@pytest.mark.parametrize("path", INVALID_PATHS)
def test_space_data_operations_reject_invalid_paths_before_access(
    unique_space, monkeypatch, path
):
    def unexpected_access(*args, **kwargs):
        raise AssertionError("invalid path reached authentication, permission, or storage")

    monkeypatch.setattr(unique_space, "authenticate_request", unexpected_access)
    monkeypatch.setattr(unique_space, "check_permission", unexpected_access)
    monkeypatch.setattr(unique_space.data_store, "get_data", unexpected_access)
    monkeypatch.setattr(unique_space.data_store, "set_data_if_state_head", unexpected_access)
    monkeypatch.setattr(unique_space.data_store, "delete_data_if_state_head", unexpected_access)

    operations = [
        lambda: unique_space.get_data(path, "bad-token"),
        lambda: unique_space.set_data(
            path, "ZA==", "c2ln", "U_signer", 123, None, "bad-token"
        ),
        lambda: unique_space.delete_data(path, "bad-token"),
    ]
    for operation in operations:
        with pytest.raises(ValueError, match="Invalid path"):
            operation()


def test_space_permission_check_uses_exact_requested_path(unique_space, monkeypatch):
    monkeypatch.setattr(
        unique_space, "authenticate_request", lambda token: {"id": "U_member"}
    )
    checked_paths = []

    def deny(member_id, operation, path, **kwargs):
        checked_paths.append(path)
        return False

    monkeypatch.setattr(unique_space, "check_permission", deny)
    with pytest.raises(ValueError, match="No read permission"):
        unique_space.get_data("a/b", "token")
    assert checked_paths == ["data/a/b"]


@pytest.mark.parametrize("path", INVALID_PATHS)
def test_sql_store_rejects_invalid_paths_for_every_operation(
    sqlite_data_store, unique_space_id, path
):
    operations = [
        lambda: sqlite_data_store.get_data(unique_space_id, path),
        lambda: sqlite_data_store.set_data(
            unique_space_id, path, "ZA==", "c2ln", "U_signer", 123, None
        ),
        lambda: sqlite_data_store.delete_data(unique_space_id, path),
    ]
    # An empty prefix means list-all and one trailing slash is a valid subtree
    # prefix. The other invalid entry paths are invalid as list prefixes too.
    if path and path in INVALID_LIST_PREFIXES:
        operations.append(lambda: sqlite_data_store.list_data(unique_space_id, path))

    for operation in operations:
        with pytest.raises(PathValidationError):
            operation()


@pytest.mark.parametrize("path", INVALID_PATHS)
def test_firestore_store_rejects_invalid_paths_before_document_access(path):
    store, _, _ = _mock_firestore_store()
    space_id = "C_space"
    operations = [
        lambda: store.get_data(space_id, path),
        lambda: store.set_data(space_id, path, "ZA==", "c2ln", "U_signer", 123, None),
        lambda: store.delete_data(space_id, path),
    ]
    if path and path in INVALID_LIST_PREFIXES:
        operations.append(lambda: store.list_data(space_id, path))

    for operation in operations:
        with pytest.raises(PathValidationError):
            operation()
    store.db.collection.assert_not_called()


def test_space_valid_crud_uses_canonical_path(unique_space, unique_admin_keypair):
    space_id = unique_space.space_id
    token = conftest.authenticate_with_challenge(
        unique_space,
        unique_admin_keypair["user_id"],
        unique_admin_keypair["private"],
    )
    head = unique_space.message_store.get_chain_head(space_id, "state")
    state_head = head["message_hash"] if head else None
    path = "notes/a"
    data = base64.b64encode(b"value").decode("ascii")
    signed_at = int(time.time() * 1000)
    signature = conftest.sign_data_entry(
        space_id,
        path,
        data,
        unique_admin_keypair["private"],
        unique_admin_keypair["user_id"],
        signed_at,
        state_head,
    )

    unique_space.set_data(
        path, data, signature, unique_admin_keypair["user_id"],
        signed_at, state_head, token,
    )
    assert unique_space.get_data(path, token)["data"] == data

    unique_space.delete_data(path, token)
    with pytest.raises(ValueError, match="Data not found"):
        unique_space.get_data(path, token)


def test_sql_valid_crud_uses_canonical_path_and_rejects_tilde(
    sqlite_data_store, unique_admin_keypair
):
    space_id = unique_admin_keypair["space_id"]
    path = "a/b/c"
    data = base64.b64encode(b"value").decode("ascii")
    signature = conftest.sign_data_entry(
        space_id, path, data, unique_admin_keypair["private"],
        unique_admin_keypair["user_id"], 123, None,
    )
    sqlite_data_store.set_data(
        space_id, path, data, signature, unique_admin_keypair["user_id"], 123, None
    )
    assert sqlite_data_store.get_data(space_id, path)["data"] == data

    with pytest.raises(PathValidationError):
        sqlite_data_store.set_data(
            space_id, "a~b~c", "b3ZlcnJpdGU=", "c2ln", "U_signer", 125, None
        )
    assert sqlite_data_store.get_data(space_id, path)["data"] == data

    assert sqlite_data_store.delete_data(space_id, path) is True
    assert sqlite_data_store.get_data(space_id, path) is None


def test_sql_list_prefix_allows_trailing_slash_and_filters_like_overmatches(
    sqlite_data_store, unique_admin_keypair
):
    space_id = unique_admin_keypair["space_id"]
    paths = ("team_a/one", "team_a/two", "teamXa/three")
    for index, path in enumerate(paths):
        data = base64.b64encode(f"value-{index}".encode()).decode("ascii")
        signature = conftest.sign_data_entry(
            space_id, path, data, unique_admin_keypair["private"],
            unique_admin_keypair["user_id"], 123 + index, None,
        )
        sqlite_data_store.set_data(
            space_id, path, data, signature, unique_admin_keypair["user_id"], 123 + index, None
        )

    # SQL LIKE treats '_' as a wildcard and also returns teamXa/three. The
    # exact-prefix check discards that over-match.
    entries = sqlite_data_store.list_data(space_id, "team_a/")
    assert [entry["path"] for entry in entries] == ["team_a/one", "team_a/two"]


def test_sql_list_rejects_legacy_invalid_stored_path(
    sqlite_data_store, unique_space_id, monkeypatch
):
    connection = MagicMock()
    connection.cursor.return_value.fetchall.return_value = [_entry("a~b~c")]

    @contextmanager
    def fake_connection():
        yield connection

    monkeypatch.setattr(sqlite_data_store, "get_connection", fake_connection)
    with pytest.raises(ValueError, match="Invalid stored data path"):
        sqlite_data_store.list_data(unique_space_id, "")


def test_sql_row_with_mismatched_stored_path_is_rejected(
    sqlite_data_store, unique_space_id, monkeypatch
):
    connection = MagicMock()
    connection.cursor.return_value.fetchone.return_value = _entry("other/path")

    @contextmanager
    def fake_connection():
        yield connection

    monkeypatch.setattr(sqlite_data_store, "get_connection", fake_connection)
    sqlite_data_store._cache = None
    with pytest.raises(ValueError, match="Data path mismatch"):
        sqlite_data_store.get_data(unique_space_id, "a/b/c")
    with pytest.raises(ValueError, match="Data path mismatch"):
        sqlite_data_store.delete_data(unique_space_id, "a/b/c")
    assert all(
        "DELETE" not in call.args[0]
        for call in connection.cursor.return_value.execute.call_args_list
    )


def test_sql_cached_record_with_mismatched_path_is_rejected_before_db_access(
    sqlite_data_store, unique_space_id, monkeypatch
):
    cache_key = f"kv_data:{unique_space_id}:a/b/c"
    sqlite_data_store._cache.set(cache_key, _entry("other/path"))

    def unexpected_connection():
        raise AssertionError("mismatched cache entry fell through to the database")

    monkeypatch.setattr(sqlite_data_store, "get_connection", unexpected_connection)
    with pytest.raises(ValueError, match="Data path mismatch"):
        sqlite_data_store.get_data(unique_space_id, "a/b/c")
    with pytest.raises(ValueError, match="Data path mismatch"):
        sqlite_data_store.delete_data(unique_space_id, "a/b/c")


def test_firestore_valid_crud_uses_canonical_path_and_checks_document_id():
    store, doc_ref, kv_collection = _mock_firestore_store()
    requested_path = "a/b/c"
    data = base64.b64encode(b"value").decode("ascii")

    # Use a real signature over the exact caller-supplied path, as the SDKs do.
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from identifiers import encode_space_id, encode_user_id

    private = ed25519.Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes_raw()
    user_id = encode_user_id(public_bytes)
    space_id = encode_space_id(public_bytes)
    signature = conftest.sign_data_entry(
        space_id, requested_path, data, private, user_id, 123, None
    )
    store.set_data(space_id, requested_path, data, signature, user_id, 123, None)

    kv_collection.document.assert_called_with("a~b~c")
    stored = doc_ref.set.call_args.args[0]
    assert stored["path"] == requested_path

    doc = MagicMock()
    doc.exists = True
    doc.to_dict.return_value = stored
    doc_ref.get.return_value = doc
    assert store.get_data(space_id, requested_path)["path"] == requested_path
    assert store.delete_data(space_id, requested_path) is True
    doc_ref.delete.assert_called_once_with()


def test_firestore_mismatched_stored_path_is_not_read_or_deleted():
    store, doc_ref, _ = _mock_firestore_store(_entry("other/path"))
    with pytest.raises(ValueError, match="Data path mismatch"):
        store.get_data("C_space", "a/b/c")
    with pytest.raises(ValueError, match="Data path mismatch"):
        store.delete_data("C_space", "a/b/c")
    doc_ref.delete.assert_not_called()


def test_firestore_list_rejects_legacy_invalid_stored_path():
    store, _, kv_collection = _mock_firestore_store()
    doc = MagicMock()
    doc.to_dict.return_value = _entry("a~b~c")
    query = kv_collection.where.return_value.where.return_value.order_by.return_value
    query.stream.return_value = [doc]

    with pytest.raises(ValueError, match="Invalid stored data path"):
        store.list_data("C_space", "a/")


def test_firestore_missing_stored_path_is_rejected():
    entry = _entry("a/b/c")
    del entry["path"]
    store, _, _ = _mock_firestore_store(entry)
    with pytest.raises(ValueError, match="Data path mismatch"):
        store.get_data("C_space", "a/b/c")


def test_firestore_list_rejects_mismatched_stored_path():
    store, _, kv_collection = _mock_firestore_store()
    doc = MagicMock()
    doc.to_dict.return_value = _entry("other/path")
    query = kv_collection.where.return_value.where.return_value.order_by.return_value
    query.stream.return_value = [doc]

    with pytest.raises(ValueError, match="Data path mismatch"):
        store.list_data("C_space", "a/")


def test_space_reads_writes_and_deletes_reject_swapped_record(unique_space, monkeypatch):
    monkeypatch.setattr(
        unique_space, "authenticate_request", lambda token: {"id": "U_member"}
    )
    monkeypatch.setattr(unique_space, "check_permission", lambda *args, **kwargs: True)
    monkeypatch.setattr(
        unique_space.data_store, "get_data", MagicMock(return_value=_entry("other/path"))
    )
    set_data = MagicMock()
    raw_delete = MagicMock()
    monkeypatch.setattr(unique_space.data_store, "set_data_if_state_head", set_data)
    monkeypatch.setattr(unique_space.data_store, "delete_data", raw_delete)
    monkeypatch.setattr(
        unique_space.data_store, "_get_data_with_cursor",
        MagicMock(return_value=_entry("other/path"))
    )

    with pytest.raises(ValueError, match="Data path mismatch"):
        unique_space.get_data("a/b/c", "token")
    with pytest.raises(ValueError, match="Data path mismatch"):
        unique_space.set_data(
            "a/b/c", "ZA==", "c2ln", "U_member", int(time.time() * 1000), None, "token"
        )
    # Delete revalidates the row inside its conditional transaction.
    with pytest.raises(ChainConflictError, match="Data path conflict"):
        unique_space.delete_data("a/b/c", "token")
    set_data.assert_not_called()
    raw_delete.assert_not_called()


def test_opaque_readers_reject_invalid_and_mismatched_paths(unique_space, monkeypatch):
    get_data = MagicMock(return_value=_entry("opaque/server/other"))
    monkeypatch.setattr(unique_space.data_store, "get_data", get_data)
    with pytest.raises(ValueError, match="Data path mismatch"):
        unique_space._get_opaque_server()

    get_data.reset_mock()
    with pytest.raises(ValueError, match="Invalid path"):
        unique_space.opaque_login_init("bad~username", "AA==")
    get_data.assert_not_called()


def test_ownership_reader_rejects_invalid_and_mismatched_paths(authz):
    store = MagicMock()
    authz.data_store = store
    store.get_data.return_value = _entry("other/path", signed_by="U_member")
    assert not authz._verify_data_ownership("C_space", "a/b/c", "U_member")

    store.get_data.return_value = _entry("a/b/c", signed_by="U_member")
    assert authz._verify_data_ownership("C_space", "a/b/c", "U_member")

    store.get_data.reset_mock()
    for path in ("/a/b/c", "a/b/c/", "a~b~c"):
        assert not authz._verify_data_ownership("C_space", path, "U_member")
    store.get_data.assert_not_called()
