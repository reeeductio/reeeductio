"""Regression tests for admin-space authorization on global blob deletion (M5)."""
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))

import conftest
from crypto import CryptoUtils
from identifiers import encode_user_id
from space_manager import SpaceManager

set_space_state = conftest.set_space_state
delete_space_state = conftest.delete_space_state
authenticate_with_challenge = conftest.authenticate_with_challenge


def make_keypair():
    private = ed25519.Ed25519PrivateKey.generate()
    public_bytes = private.public_key().public_bytes_raw()
    user_id = encode_user_id(public_bytes)
    return {"private": private, "id": user_id, "user_id": user_id}


def add_user(space, admin_kp, admin_token, user):
    set_space_state(
        space,
        f"auth/users/{user['id']}",
        {"enabled": True, "user_id": user["id"]},
        admin_token,
        admin_kp,
    )


@pytest.fixture
def admin_api(unique_admin_keypair, fs_blob_store, tmp_path, monkeypatch):
    """Run the real admin endpoint against an isolated admin space and blob store."""
    import main

    space_id = unique_admin_keypair["space_id"]
    manager = SpaceManager(
        base_storage_dir=str(tmp_path / "spaces"),
        blob_store=fs_blob_store,
        jwt_secret="m5-test-secret-with-at-least-32-bytes",
        admin_space_id=space_id,
        auto_create_spaces=True,
    )
    monkeypatch.setattr(main, "space_manager", manager)
    monkeypatch.setattr(main, "blob_store", fs_blob_store)
    monkeypatch.setattr(main.config.admin, "space_id", space_id)

    space = manager.get_space(space_id)
    owner_token = authenticate_with_challenge(
        space, unique_admin_keypair["user_id"], unique_admin_keypair["private"]
    )
    blob_data = b"global admin deletion test"
    blob_id = CryptoUtils.compute_blob_id(blob_data)
    fs_blob_store.add_blob(blob_id, blob_data, space_id, unique_admin_keypair["user_id"])
    client = TestClient(main.app)

    try:
        yield {
            "client": client,
            "space": space,
            "store": fs_blob_store,
            "owner": unique_admin_keypair,
            "owner_token": owner_token,
            "blob_id": blob_id,
            "blob_data": blob_data,
        }
    finally:
        client.close()
        manager.evict_space(space_id)


def delete_blob(api, token):
    return api["client"].delete(
        f"/admin/blobs/{api['blob_id']}",
        headers={"Authorization": f"Bearer {token}"},
    )


def test_space_owner_can_delete_blob(admin_api):
    response = delete_blob(admin_api, admin_api["owner_token"])

    assert response.status_code == 204
    assert admin_api["store"].get_blob(admin_api["blob_id"]) is None


def test_ordinary_admin_space_member_cannot_delete_blob(admin_api):
    member = make_keypair()
    add_user(admin_api["space"], admin_api["owner"], admin_api["owner_token"], member)
    member_token = authenticate_with_challenge(
        admin_api["space"], member["id"], member["private"]
    )
    assert admin_api["space"].is_active_member(member["id"])
    assert not admin_api["space"].is_space_admin(member["id"])

    response = delete_blob(admin_api, member_token)

    assert response.status_code == 403
    assert admin_api["store"].get_blob(admin_api["blob_id"]) == admin_api["blob_data"]


@pytest.mark.parametrize("removal", ["disabled", "removed"])
def test_disabled_or_removed_member_with_valid_jwt_cannot_delete_blob(admin_api, removal):
    member = make_keypair()
    space = admin_api["space"]
    owner = admin_api["owner"]
    owner_token = admin_api["owner_token"]
    add_user(space, owner, owner_token, member)
    member_token = authenticate_with_challenge(space, member["id"], member["private"])

    member_path = f"auth/users/{member['id']}"
    if removal == "disabled":
        set_space_state(
            space,
            member_path,
            {"enabled": False, "user_id": member["id"]},
            owner_token,
            owner,
        )
    else:
        delete_space_state(space, member_path, owner_token, owner)

    # The old token still verifies and is unexpired, but membership is no longer active.
    assert space.verify_jwt(member_token)["id"] == member["id"]
    assert not space.is_active_member(member["id"])

    response = delete_blob(admin_api, member_token)

    assert response.status_code == 403
    assert admin_api["store"].get_blob(admin_api["blob_id"]) == admin_api["blob_data"]


def test_invalid_token_is_unauthorized_and_leaves_blob_present(admin_api):
    response = delete_blob(admin_api, "not-a-valid-jwt")

    assert response.status_code == 401
    assert admin_api["store"].get_blob(admin_api["blob_id"]) == admin_api["blob_data"]
