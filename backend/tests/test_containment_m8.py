"""API-level regressions for audit finding M8 (verified presigned uploads)."""

import sys
import time
from pathlib import Path

import jwt
import pytest

sys.path.insert(0, str(Path(__file__).parent))

from crypto import CryptoUtils
from blob_store import BlobUploadConflictError
from filesystem_blob_store import FilesystemBlobStore
from conftest import set_space_state, delete_space_state
from test_containment_m5 import admin_api, delete_blob as admin_delete_blob
from test_audit_2026_11 import (
    BLOB_UPLOAD,
    blob_member,
    presigning,  # noqa: F401 - imported pytest fixture
)


def test_m8_completion_without_staging_creates_no_reference(presigning):
    space, store, (admin_kp, admin_token), call, complete = presigning
    blob_id = CryptoUtils.compute_blob_id(b"not staged")
    initiated = call("INITIATE", admin_token, blob_id)
    assert initiated.status_code == 201
    assert store.get_blob_metadata(blob_id) is None

    # Do not populate store.staged: the attempt exists, but no bytes do.
    response = call("POST", admin_token, blob_id, initiated.json()["upload_id"])
    assert response.status_code == 404
    assert store.get_blob_metadata(blob_id) is None
    assert store.get_blob(blob_id) is None


def test_m8_completion_rechecks_capability(presigning):
    space, store, (admin_kp, admin_token), call, complete = presigning
    alice, alice_token = blob_member(space, admin_kp, admin_token, {"up": BLOB_UPLOAD})
    data = b"revoked before completion"
    blob_id = CryptoUtils.compute_blob_id(data)
    initiated = call("INITIATE", alice_token, blob_id)
    assert initiated.status_code == 201

    delete_space_state(space, f"auth/users/{alice['id']}/rights/up", admin_token, admin_kp)
    response = complete(alice_token, initiated.json(), data)
    assert response.status_code == 403
    assert store.get_blob_metadata(blob_id) is None


def test_m8_completion_rechecks_active_membership(presigning):
    space, store, (admin_kp, admin_token), call, complete = presigning
    alice, alice_token = blob_member(space, admin_kp, admin_token, {"up": BLOB_UPLOAD})
    data = b"disabled before completion"
    blob_id = CryptoUtils.compute_blob_id(data)
    initiated = call("INITIATE", alice_token, blob_id)
    assert initiated.status_code == 201

    set_space_state(
        space,
        f"auth/users/{alice['id']}",
        {"enabled": False, "user_id": alice["id"]},
        admin_token,
        admin_kp,
    )
    response = complete(alice_token, initiated.json(), data)
    assert response.status_code == 403
    assert store.get_blob_metadata(blob_id) is None


def test_m8_attempt_cannot_be_completed_by_another_member(presigning):
    space, store, (admin_kp, admin_token), call, complete = presigning
    alice, alice_token = blob_member(space, admin_kp, admin_token, {"up": BLOB_UPLOAD})
    bob, bob_token = blob_member(space, admin_kp, admin_token, {"up": BLOB_UPLOAD})
    data = b"member-bound attempt"
    blob_id = CryptoUtils.compute_blob_id(data)
    initiated = call("INITIATE", alice_token, blob_id)
    assert initiated.status_code == 201
    store.staged[initiated.json()["upload_id"]] = data

    response = call("POST", bob_token, blob_id, initiated.json()["upload_id"])
    assert response.status_code == 400
    assert store.get_blob_metadata(blob_id) is None
    assert complete(alice_token, initiated.json(), data).status_code == 200


def test_m8_direct_store_bypasses_attempt_gate(unique_space, temp_blob_dir, monkeypatch):
    """Direct-only stores return before authorization or tool-use reservation."""
    monkeypatch.setattr(unique_space, "blob_store", FilesystemBlobStore(temp_blob_dir))
    blob_id = CryptoUtils.compute_blob_id(b"direct")

    def unexpected_gate(*args, **kwargs):
        raise AssertionError("direct store ran the presigned-attempt write gate")

    monkeypatch.setattr(unique_space, "_tool_write_gate", unexpected_gate)
    monkeypatch.setattr(unique_space, "authorize_blob_upload", unexpected_gate)
    assert unique_space.create_blob_upload_attempt("U-direct", "unused", blob_id, 1024) is None


def test_m8_space_delete_metadata_conflict_maps_to_409(presigning, monkeypatch):
    space, store, (admin_kp, admin_token), call, complete = presigning
    blob_id = CryptoUtils.compute_blob_id(b"delete conflict")

    def conflict(*args, **kwargs):
        raise BlobUploadConflictError("retry metadata conflict")

    monkeypatch.setattr(space, "delete_blob", conflict)
    assert call("DELETE", admin_token, blob_id).status_code == 409


def test_m8_admin_delete_metadata_conflict_maps_to_409(admin_api, monkeypatch):
    def conflict(*args, **kwargs):
        raise BlobUploadConflictError("retry metadata conflict")

    monkeypatch.setattr(admin_api["store"], "delete_blob", conflict)
    response = admin_delete_blob(admin_api, admin_api["owner_token"])
    assert response.status_code == 409


def test_m8_download_metadata_conflict_maps_to_409(presigning, monkeypatch):
    space, store, (admin_kp, admin_token), call, complete = presigning
    blob_id = CryptoUtils.compute_blob_id(b"download conflict")

    def conflict(*args, **kwargs):
        raise BlobUploadConflictError("retry metadata conflict")

    monkeypatch.setattr(space, "get_blob_download_url", conflict)
    assert call("GET", admin_token, blob_id).status_code == 409

    monkeypatch.setattr(space, "get_blob_download_url", lambda *args, **kwargs: None)
    monkeypatch.setattr(space, "download_blob", conflict)
    assert call("GET", admin_token, blob_id).status_code == 409


def _blob_request(call, method, token, blob_id):
    if method == "COMPLETE":
        return call("POST", token, blob_id, "A" * 43)
    return call(method, token, blob_id)


@pytest.mark.parametrize("method", ["INITIATE", "COMPLETE", "GET", "DELETE", "PUT"])
@pytest.mark.parametrize("kind", ["invalid", "expired", "wrong-space"])
def test_m8_blob_jwt_failures_map_to_401(presigning, method, kind):
    space, store, (admin_kp, admin_token), call, complete = presigning
    if kind == "invalid":
        token = "not-a-jwt"
    else:
        now = int(time.time())
        token = jwt.encode(
            {
                "space_id": "S-wrong-space" if kind == "wrong-space" else space.space_id,
                "id": admin_kp["user_id"],
                "iat": now - 10,
                "exp": now - 1 if kind == "expired" else now + 3600,
            },
            space.jwt_secret,
            algorithm=space.jwt_algorithm,
        )
    blob_id = CryptoUtils.compute_blob_id(b"jwt validation")
    assert _blob_request(call, method, token, blob_id).status_code == 401


@pytest.mark.parametrize("method", ["INITIATE", "COMPLETE", "GET", "DELETE", "PUT"])
def test_m8_malformed_blob_id_maps_to_400(presigning, method):
    space, store, (admin_kp, admin_token), call, complete = presigning
    assert _blob_request(call, method, admin_token, "not-a-blob").status_code == 400
