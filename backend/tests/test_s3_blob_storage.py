"""S3 blob-store tests against pinned MinIO or an external S3 service."""

import base64
import concurrent.futures
import hashlib
import json
import threading
import time

import httpx
import pytest
from botocore.exceptions import ClientError

from blob_store import (
    BlobUploadConflictError,
    BlobUploadExpiredError,
    BlobUploadIntegrityError,
    BlobUploadNotFoundError,
)
from config import S3BlobConfig
from s3_blob_store import S3BlobStore
import s3_blob_store as s3_module

# Import generic direct-store tests.
import sys
import os
sys.path.insert(0, os.path.dirname(__file__))
import conftest
from test_blob_storage import (
    generic_blob_upload,
    generic_blob_duplicate_reference_idempotent,
    generic_blob_invalid_id_rejection,
    generic_blob_retrieval_nonexistent,
    generic_blob_reference_removal,
    generic_blob_deletion_nonexistent,
    generic_blob_deduplication,
)


SPACE = "space1"
USER = "user1"
MAX_SIZE = 1024 * 1024


def _attempt(store, blob_id, space=SPACE, user=USER, max_size=MAX_SIZE):
    return store.create_upload_attempt(blob_id, space, user, max_size)


def _post(form, data, overrides=None):
    fields = dict(form["upload_fields"])
    if overrides:
        fields.update(overrides)
    with httpx.Client(trust_env=False, follow_redirects=False, timeout=30) as client:
        return client.post(
            form["upload_url"],
            data=fields,
            files={"file": ("blob", data, "application/octet-stream")},
        )


def _complete(store, form, space=SPACE, user=USER, max_size=MAX_SIZE):
    return store.complete_upload_attempt(
        form["blob_id"], space, user, form["upload_id"], max_size
    )


def _upload(store, data, space=SPACE, user=USER, max_size=MAX_SIZE):
    blob_id = store_crypto.compute_blob_id(data)
    form = _attempt(store, blob_id, space, user, max_size)
    response = _post(form, data)
    assert response.status_code == 201, response.text
    result = _complete(store, form, space, user, max_size)
    return blob_id, form, result


def _store_with_flags(s3_emulator, size_enforced, checksum_enforced):
    return S3BlobStore(S3BlobConfig(
        bucket_name=s3_emulator["bucket_name"],
        endpoint_url=s3_emulator["endpoint_url"],
        access_key_id=s3_emulator["access_key_id"],
        secret_access_key=s3_emulator["secret_access_key"],
        region_name=s3_emulator["region_name"],
        presigned_url_expiration=300,
        presigned_post_size_enforced=size_enforced,
        presigned_post_checksum_enforced=checksum_enforced,
    ))


def _read_json(store, key):
    response = store.s3_client.get_object(Bucket=store.bucket_name, Key=key)
    return json.loads(response["Body"].read()), response["ETag"]


def _write_json(store, key, value, etag):
    return store.s3_client.put_object(
        Bucket=store.bucket_name,
        Key=key,
        Body=json.dumps(value).encode(),
        ContentType="application/json",
        IfMatch=etag,
    )


# A local crypto helper avoids changing the shared generic-test fixtures.
class _Crypto:
    @staticmethod
    def compute_blob_id(data):
        from crypto import CryptoUtils
        return CryptoUtils.compute_blob_id(data)


store_crypto = _Crypto()


# ============================================================================
# Direct-store behavior (unchanged API)
# ============================================================================

def test_s3_blob_upload(s3_blob_store, crypto):
    generic_blob_upload(s3_blob_store, crypto)


def test_s3_blob_duplicate_reference_idempotent(s3_blob_store, crypto):
    generic_blob_duplicate_reference_idempotent(s3_blob_store, crypto)


def test_s3_blob_invalid_id_rejection(s3_blob_store):
    generic_blob_invalid_id_rejection(s3_blob_store)


def test_s3_blob_retrieval_nonexistent(s3_blob_store, crypto):
    generic_blob_retrieval_nonexistent(s3_blob_store, crypto)


def test_s3_blob_reference_removal(s3_blob_store, crypto):
    generic_blob_reference_removal(s3_blob_store, crypto)


def test_s3_blob_deletion_nonexistent(s3_blob_store, crypto):
    generic_blob_deletion_nonexistent(s3_blob_store, crypto)


def test_s3_blob_deduplication(s3_blob_store, crypto):
    generic_blob_deduplication(s3_blob_store, crypto)


def test_s3_admin_delete_then_add_recreates_content_and_reference(s3_blob_store, crypto):
    data = b"admin tombstone replacement"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, SPACE, USER)
    assert s3_blob_store.delete_blob(blob_id) is True
    assert s3_blob_store.get_blob(blob_id) is None
    assert s3_blob_store.get_blob_metadata(blob_id) is None

    s3_blob_store.add_blob(blob_id, data, "space2", "user2")
    assert s3_blob_store.get_blob(blob_id) == data
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata is not None and metadata.has_reference("space2")


def test_s3_admin_delete_does_not_rebase_onto_normal_add(s3_blob_store, crypto, monkeypatch):
    data = b"admin versus normal add"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, "old-space", "old-user")
    original_delete = s3_blob_store.s3_client.delete_object
    started = threading.Event()
    resume = threading.Event()
    blocked = False

    def controlled_delete(Bucket, Key):
        nonlocal blocked
        if not blocked:
            blocked = True
            started.set()
            if not resume.wait(5):
                raise RuntimeError("timed out waiting to resume admin delete")
        return original_delete(Bucket=Bucket, Key=Key)

    monkeypatch.setattr(s3_blob_store.s3_client, "delete_object", controlled_delete)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(s3_blob_store.delete_blob, blob_id)
        try:
            assert started.wait(5)
            # The normal add finishes the old deletion and commits a new generation.
            s3_blob_store.add_blob(blob_id, data, "new-space", "new-user")
        finally:
            resume.set()
        with pytest.raises(BlobUploadConflictError):
            future.result(10)

    assert s3_blob_store.get_blob(blob_id) == data
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata is not None and metadata.has_reference("new-space")


def test_s3_admin_delete_does_not_rebase_onto_normal_remove(s3_blob_store, crypto, monkeypatch):
    data = b"admin versus normal remove"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, SPACE, USER)
    original_delete = s3_blob_store.s3_client.delete_object
    started = threading.Event()
    resume = threading.Event()
    blocked = False

    def controlled_delete(Bucket, Key):
        nonlocal blocked
        if not blocked:
            blocked = True
            started.set()
            if not resume.wait(5):
                raise RuntimeError("timed out waiting to resume admin delete")
        return original_delete(Bucket=Bucket, Key=Key)

    monkeypatch.setattr(s3_blob_store.s3_client, "delete_object", controlled_delete)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(s3_blob_store.delete_blob, blob_id)
        try:
            assert started.wait(5)
            assert s3_blob_store.remove_blob_reference(blob_id, SPACE, USER) is True
        finally:
            resume.set()
        with pytest.raises(BlobUploadConflictError):
            future.result(10)

    assert s3_blob_store.get_blob(blob_id) is None
    assert s3_blob_store.get_blob_metadata(blob_id) is None


def test_s3_add_recovers_interrupted_deleting(s3_blob_store, crypto, monkeypatch):
    data = b"adder finishes interrupted deletion"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, "old-space", "old-user")
    old_metadata, _ = s3_blob_store._read_metadata(blob_id)
    old_key = s3_blob_store._get_content_key(blob_id, old_metadata["generation"])
    original_delete = s3_blob_store.s3_client.delete_object
    failed = False

    def fail_once(Bucket, Key):
        nonlocal failed
        if Key == old_key and not failed:
            failed = True
            raise ClientError(
                {"Error": {"Code": "InternalError", "Message": "transient"},
                 "ResponseMetadata": {"HTTPStatusCode": 500}},
                "DeleteObject",
            )
        return original_delete(Bucket=Bucket, Key=Key)

    monkeypatch.setattr(s3_blob_store.s3_client, "delete_object", fail_once)
    with pytest.raises(ClientError):
        s3_blob_store.remove_blob_reference(blob_id, "old-space", "old-user")
    raw, _ = _read_json(s3_blob_store, f"blobs/{blob_id}.meta")
    assert raw["state"] == "deleting" and raw["references"]

    monkeypatch.setattr(s3_blob_store.s3_client, "delete_object", original_delete)
    s3_blob_store.add_blob(blob_id, data, "new-space", "new-user")
    new_metadata, _ = s3_blob_store._read_metadata(blob_id)
    new_key = s3_blob_store._get_content_key(blob_id, new_metadata["generation"])
    assert new_key != old_key
    assert s3_blob_store._head(old_key) is None
    assert s3_blob_store._head(new_key) is not None
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata.has_reference("new-space") and not metadata.has_reference("old-space")
    assert s3_blob_store.get_blob(blob_id) == data


def test_s3_member_can_retry_interrupted_delete(
    unique_space, unique_admin_keypair, s3_blob_store, crypto, monkeypatch
):
    space = unique_space
    admin_kp = unique_admin_keypair
    admin_token = conftest.authenticate_with_challenge(
        space, admin_kp["user_id"], admin_kp["private"]
    )
    monkeypatch.setattr(space, "blob_store", s3_blob_store)
    monkeypatch.setattr(space.authz, "blob_store", s3_blob_store)
    data = b"member retries interrupted deletion"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, space.space_id, admin_kp["user_id"])
    metadata, _ = s3_blob_store._read_metadata(blob_id)
    content_key = s3_blob_store._get_content_key(blob_id, metadata["generation"])
    original_delete = s3_blob_store.s3_client.delete_object
    failed = False

    def fail_once(Bucket, Key):
        nonlocal failed
        if Key == content_key and not failed:
            failed = True
            raise ClientError(
                {"Error": {"Code": "InternalError", "Message": "transient"},
                 "ResponseMetadata": {"HTTPStatusCode": 500}},
                "DeleteObject",
            )
        return original_delete(Bucket=Bucket, Key=Key)

    monkeypatch.setattr(s3_blob_store.s3_client, "delete_object", fail_once)
    with pytest.raises(ClientError):
        s3_blob_store.remove_blob_reference(blob_id, space.space_id, admin_kp["user_id"])
    assert s3_blob_store.get_blob_metadata(blob_id) is None
    assert s3_blob_store.get_blob_deletion_metadata(blob_id).has_reference(space.space_id)

    monkeypatch.setattr(s3_blob_store.s3_client, "delete_object", original_delete)
    assert space.delete_blob(admin_kp["user_id"], admin_token, blob_id) is True
    assert s3_blob_store.get_blob(blob_id) is None
    assert s3_blob_store.get_blob_metadata(blob_id) is None


# ============================================================================
# Presigned POST and completion
# ============================================================================

def test_s3_create_attempt_has_no_reference_or_canonical_content(s3_blob_store, crypto):
    data = b"attempt initiation is not an upload"
    blob_id = crypto.compute_blob_id(data)
    form = _attempt(s3_blob_store, blob_id)

    assert len(form["upload_id"]) == 43
    assert form["upload_fields"]["success_action_status"] == "201"
    assert form["upload_fields"]["x-amz-checksum-sha256"] == base64.b64encode(
        hashlib.sha256(data).digest()
    ).decode()
    field_names = {key.lower() for key in form["upload_fields"]}
    assert "signature" in field_names or "x-amz-signature" in field_names
    assert s3_blob_store.get_blob(blob_id) is None
    assert s3_blob_store.get_blob_metadata(blob_id) is None


def test_s3_presigned_post_completion_and_repeat(s3_blob_store, crypto):
    data = b"Content uploaded through presigned POST"
    blob_id, form, result = _upload(s3_blob_store, data)

    assert result == {"blob_id": blob_id, "size": len(data)}
    assert s3_blob_store.get_blob(blob_id) == data
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata is not None and metadata.has_reference(SPACE)
    assert len(metadata.references) == 1

    # Staging is gone, but a completed repeat needs only the active reference
    # and canonical object and cannot add a duplicate.
    assert _complete(s3_blob_store, form) == result
    assert len(s3_blob_store.get_blob_metadata(blob_id).references) == 1


def test_s3_completion_without_upload_creates_no_reference(s3_blob_store, crypto):
    blob_id = crypto.compute_blob_id(b"never uploaded")
    form = _attempt(s3_blob_store, blob_id)
    with pytest.raises(BlobUploadNotFoundError):
        _complete(s3_blob_store, form)
    assert s3_blob_store.get_blob_metadata(blob_id) is None
    assert s3_blob_store.get_blob(blob_id) is None


def test_s3_cross_space_known_id_cannot_complete_without_bytes(s3_blob_store, crypto):
    data = b"victim space bytes"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, "victim-space", "victim-user")

    attacker = _attempt(s3_blob_store, blob_id, "attacker-space", "attacker-user")
    with pytest.raises(BlobUploadNotFoundError):
        _complete(s3_blob_store, attacker, "attacker-space", "attacker-user")
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata.has_reference("victim-space")
    assert not metadata.has_reference("attacker-space")


def test_s3_attempt_is_bound_to_member_and_blob(s3_blob_store, crypto):
    data = b"member binding"
    blob_id = crypto.compute_blob_id(data)
    form = _attempt(s3_blob_store, blob_id)
    assert _post(form, data).status_code == 201

    with pytest.raises(BlobUploadIntegrityError):
        _complete(s3_blob_store, form, user="user2")
    other_id = crypto.compute_blob_id(b"different blob")
    with pytest.raises(BlobUploadIntegrityError):
        s3_blob_store.complete_upload_attempt(
            other_id, SPACE, USER, form["upload_id"], MAX_SIZE
        )
    assert _complete(s3_blob_store, form)["size"] == len(data)


def test_s3_correct_checksum_field_with_different_bytes_is_rejected(s3_blob_store, crypto):
    expected = b"expected payload"
    different = b"X" * len(expected)
    blob_id = crypto.compute_blob_id(expected)
    form = _attempt(s3_blob_store, blob_id)
    response = _post(form, different)
    assert response.status_code == 400
    assert "XAmzContentChecksumMismatch" in response.text
    with pytest.raises(BlobUploadNotFoundError):
        _complete(s3_blob_store, form)
    assert s3_blob_store.get_blob_metadata(blob_id) is None


def test_s3_wrong_checksum_field_is_rejected(s3_blob_store, crypto):
    data = b"checksum field policy"
    blob_id = crypto.compute_blob_id(data)
    form = _attempt(s3_blob_store, blob_id)
    wrong = base64.b64encode(hashlib.sha256(b"wrong").digest()).decode()
    response = _post(form, data, {"x-amz-checksum-sha256": wrong})
    assert response.status_code == 403
    assert s3_blob_store.get_blob_metadata(blob_id) is None


def test_s3_oversize_post_is_rejected(s3_blob_store, crypto):
    data = b"Z" * 65
    blob_id = crypto.compute_blob_id(data)
    form = _attempt(s3_blob_store, blob_id, max_size=16)
    response = _post(form, data)
    assert response.status_code == 400
    assert "EntityTooLarge" in response.text
    with pytest.raises(BlobUploadNotFoundError):
        _complete(s3_blob_store, form, max_size=16)


def test_s3_existing_blob_can_be_referenced_after_real_upload(s3_blob_store, crypto):
    data = b"deduplicated after proof of bytes"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, SPACE, USER)
    form = _attempt(s3_blob_store, blob_id, "space2", "user2")
    assert _post(form, data).status_code == 201
    assert _complete(s3_blob_store, form, "space2", "user2")["size"] == len(data)
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata.has_reference(SPACE) and metadata.has_reference("space2")
    assert len(metadata.references) == 2


def test_s3_sequential_dedup_same_member_preserves_assignment(s3_blob_store, crypto):
    data = b"sequential dedup"
    blob_id, first, _ = _upload(s3_blob_store, data)
    second = _attempt(s3_blob_store, blob_id)
    assert _post(second, data).status_code == 201
    assert _complete(s3_blob_store, second)["size"] == len(data)
    assert len(s3_blob_store.get_blob_metadata(blob_id).references) == 1
    assert _complete(s3_blob_store, first)["size"] == len(data)
    assert _complete(s3_blob_store, second)["size"] == len(data)


def test_s3_dedup_does_not_copy_existing_canonical(s3_blob_store, crypto, monkeypatch):
    data = b"dedup without a copy"
    blob_id, first, _ = _upload(s3_blob_store, data)
    second = _attempt(s3_blob_store, blob_id)
    assert _post(second, data).status_code == 201

    def unexpected_copy(*args, **kwargs):
        raise AssertionError("dedup copied live canonical content")

    monkeypatch.setattr(s3_blob_store.s3_client, "copy_object", unexpected_copy)
    assert _complete(s3_blob_store, second)["size"] == len(data)
    assert len(s3_blob_store.get_blob_metadata(blob_id).references) == 1


def test_s3_existing_legacy_checksum_missing_is_verified_without_copy(
    s3_blob_store, crypto, monkeypatch
):
    data = b"legacy canonical without checksum"
    blob_id, first, _ = _upload(s3_blob_store, data)
    metadata, _ = s3_blob_store._read_metadata(blob_id)
    content_key = s3_blob_store._get_content_key(blob_id, metadata["generation"])
    s3_blob_store.s3_client.put_object(
        Bucket=s3_blob_store.bucket_name, Key=content_key, Body=data
    )
    second = _attempt(s3_blob_store, blob_id)
    assert _post(second, data).status_code == 201

    def unexpected_copy(*args, **kwargs):
        raise AssertionError("legacy canonical content was overwritten")

    monkeypatch.setattr(s3_blob_store.s3_client, "copy_object", unexpected_copy)
    assert _complete(s3_blob_store, second)["size"] == len(data)
    head = s3_blob_store.s3_client.head_object(
        Bucket=s3_blob_store.bucket_name, Key=content_key, ChecksumMode="ENABLED"
    )
    assert "ChecksumSHA256" not in head
    assert s3_blob_store.get_blob(blob_id) == data


def test_s3_dedup_revalidates_assignment_before_completion(s3_blob_store, crypto, monkeypatch):
    data = b"dedup commit race"
    blob_id, first, _ = _upload(s3_blob_store, data)
    second = _attempt(s3_blob_store, blob_id)
    assert _post(second, data).status_code == 201
    original_promote = s3_blob_store._promote_staging

    def remove_and_readd_during_promote(*args, **kwargs):
        assert s3_blob_store.remove_blob_reference(blob_id, SPACE, USER) is True
        s3_blob_store.add_blob(blob_id, data, SPACE, USER)
        return original_promote(*args, **kwargs)

    monkeypatch.setattr(s3_blob_store, "_verify_or_promote_staging", remove_and_readd_during_promote)
    with pytest.raises(BlobUploadConflictError):
        _complete(s3_blob_store, second)
    record, _ = _read_json(
        s3_blob_store, f"staging/attempts/{second['upload_id']}.json"
    )
    assert record["state"] == "pending"
    assert s3_blob_store.get_blob(blob_id) == data
    assert s3_blob_store.get_blob_metadata(blob_id).get_reference(SPACE, USER) is not None


def test_s3_legacy_canonical_object_without_checksum_is_replaced(s3_blob_store, crypto):
    data = b"legacy direct object"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.s3_client.put_object(
        Bucket=s3_blob_store.bucket_name,
        Key=f"blobs/{blob_id}",
        Body=data,
    )
    form = _attempt(s3_blob_store, blob_id)
    assert _post(form, data).status_code == 201
    _complete(s3_blob_store, form)
    metadata, _ = s3_blob_store._read_metadata(blob_id)
    head = s3_blob_store.s3_client.head_object(
        Bucket=s3_blob_store.bucket_name,
        Key=s3_blob_store._get_content_key(blob_id, metadata["generation"]),
        ChecksumMode="ENABLED",
    )
    assert head["ChecksumSHA256"] == base64.b64encode(hashlib.sha256(data).digest()).decode()


def test_s3_streaming_fallback_hashes_actual_bytes(s3_blob_store, crypto):
    data = b"fallback must hash this content"
    blob_id, form, _ = _upload(s3_blob_store, data)
    # A separate attempt whose staging object is rewritten without checksum
    # metadata forces the bounded GET+SHA256 path.
    second = _attempt(s3_blob_store, blob_id, user="user2")
    assert _post(second, data).status_code == 201
    staging_key = f"staging/objects/{SPACE}/user2/{second['upload_id']}/{blob_id}"
    s3_blob_store.s3_client.put_object(
        Bucket=s3_blob_store.bucket_name, Key=staging_key, Body=data
    )
    assert _complete(s3_blob_store, second, user="user2")["size"] == len(data)
    assert s3_blob_store.get_blob(blob_id) == data


def test_s3_fallback_never_reads_or_puts_whole_blob(
    s3_blob_store, s3_emulator, crypto, monkeypatch
):
    store = _store_with_flags(
        s3_emulator, size_enforced=True, checksum_enforced=False
    )
    data = b"streamed fallback without buffering"
    blob_id = crypto.compute_blob_id(data)
    form = _attempt(store, blob_id)
    assert _post(form, data).status_code == 201
    staging_key = f"staging/objects/{SPACE}/{USER}/{form['upload_id']}/{blob_id}"
    store.s3_client.put_object(
        Bucket=store.bucket_name, Key=staging_key, Body=data
    )
    original_get = store.s3_client.get_object

    class NoReadBody:
        def __init__(self, body):
            self.body = body

        def iter_chunks(self, chunk_size):
            return self.body.iter_chunks(chunk_size)

        def read(self, *args, **kwargs):
            raise AssertionError("fallback called unbounded Body.read()")

    def get_object(**kwargs):
        response = original_get(**kwargs)
        if kwargs.get("Key") == staging_key:
            response["Body"] = NoReadBody(response["Body"])
        return response

    monkeypatch.setattr(store.s3_client, "get_object", get_object)

    def unexpected_backend_put(*args, **kwargs):
        raise AssertionError("fallback wrote blob bytes through the backend")

    monkeypatch.setattr(store, "_put_content", unexpected_backend_put)
    assert _complete(store, form)["size"] == len(data)
    assert store.get_blob(blob_id) == data


def test_s3_expired_attempt_cannot_create_reference(s3_blob_store, crypto):
    data = b"expired attempt"
    blob_id = crypto.compute_blob_id(data)
    form = _attempt(s3_blob_store, blob_id)
    assert _post(form, data).status_code == 201
    attempt_key = f"staging/attempts/{form['upload_id']}.json"
    record, etag = _read_json(s3_blob_store, attempt_key)
    record["expires_at"] = int(time.time() * 1000) - 1
    _write_json(s3_blob_store, attempt_key, record, etag)
    with pytest.raises(BlobUploadExpiredError):
        _complete(s3_blob_store, form)
    assert s3_blob_store.get_blob_metadata(blob_id) is None


def test_s3_repeat_after_reference_removal_does_not_recreate(s3_blob_store, crypto):
    data = b"completed attempts are single assignment"
    blob_id, form, _ = _upload(s3_blob_store, data)
    assert s3_blob_store.remove_blob_reference(blob_id, SPACE, USER) is True
    with pytest.raises(BlobUploadConflictError):
        _complete(s3_blob_store, form)
    assert s3_blob_store.get_blob_metadata(blob_id) is None
    assert s3_blob_store.get_blob(blob_id) is None


def test_s3_completed_repeat_rejects_remove_and_readd(s3_blob_store, crypto):
    data = b"assignment generations"
    blob_id, first, _ = _upload(s3_blob_store, data)
    second = _attempt(s3_blob_store, blob_id)
    assert _post(second, data).status_code == 201

    # Both attempts observed the first assignment. Remove/re-add invalidates
    # the first repeat and prevents the second from adopting the new assignment.
    assert s3_blob_store.remove_blob_reference(blob_id, SPACE, USER) is True
    s3_blob_store.add_blob(blob_id, data, SPACE, USER)
    with pytest.raises(BlobUploadConflictError):
        _complete(s3_blob_store, first)
    with pytest.raises(BlobUploadConflictError):
        _complete(s3_blob_store, second)

    # With no reference present, the second attempt can create its own assignment.
    assert s3_blob_store.remove_blob_reference(blob_id, SPACE, USER) is True
    assert _complete(s3_blob_store, second)["size"] == len(data)
    with pytest.raises(BlobUploadConflictError):
        _complete(s3_blob_store, first)
    assert _complete(s3_blob_store, second)["size"] == len(data)


def test_s3_pending_reference_crash_recovery_verifies_and_completes(s3_blob_store, crypto):
    data = b"crash after reference before attempt update"
    blob_id, form, result = _upload(s3_blob_store, data)
    attempt_key = f"staging/attempts/{form['upload_id']}.json"
    record, etag = _read_json(s3_blob_store, attempt_key)
    record["state"] = "pending"
    _write_json(s3_blob_store, attempt_key, record, etag)

    assert _complete(s3_blob_store, form) == result
    record, _ = _read_json(s3_blob_store, attempt_key)
    assert record["state"] == "completed"


def test_s3_recovery_cannot_recreate_disappeared_reference(s3_blob_store, crypto, monkeypatch):
    data = b"recovery is adopt only"
    blob_id, form, _ = _upload(s3_blob_store, data)
    s3_blob_store.add_blob(blob_id, data, "other-space", "other-user")
    attempt_key = f"staging/attempts/{form['upload_id']}.json"
    record, etag = _read_json(s3_blob_store, attempt_key)
    record["state"] = "pending"
    _write_json(s3_blob_store, attempt_key, record, etag)

    # Remove this member's reference after recovery has observed it, while
    # another reference keeps the blob active.
    original_adopt = s3_blob_store._adopt_reference_with_retry

    def remove_then_adopt(*args, **kwargs):
        assert s3_blob_store.remove_blob_reference(blob_id, SPACE, USER) is False
        return original_adopt(*args, **kwargs)

    monkeypatch.setattr(s3_blob_store, "_adopt_reference_with_retry", remove_then_adopt)
    with pytest.raises(BlobUploadConflictError):
        _complete(s3_blob_store, form)
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata.get_reference(SPACE, USER) is None
    assert metadata.has_reference("other-space")
    record, _ = _read_json(s3_blob_store, attempt_key)
    assert record["state"] == "pending"


def test_s3_pending_recovery_rejects_bad_canonical_content(s3_blob_store, crypto):
    data = b"recovery must verify canonical hash"
    blob_id, form, _ = _upload(s3_blob_store, data)
    attempt_key = f"staging/attempts/{form['upload_id']}.json"
    record, etag = _read_json(s3_blob_store, attempt_key)
    record["state"] = "pending"
    _write_json(s3_blob_store, attempt_key, record, etag)
    metadata, _ = s3_blob_store._read_metadata(blob_id)
    s3_blob_store.s3_client.put_object(
        Bucket=s3_blob_store.bucket_name,
        Key=s3_blob_store._get_content_key(blob_id, metadata["generation"]),
        Body=b"corrupted",
        ChecksumAlgorithm="SHA256",
    )
    with pytest.raises(BlobUploadIntegrityError):
        _complete(s3_blob_store, form)
    record, _ = _read_json(s3_blob_store, attempt_key)
    assert record["state"] == "pending"


def test_s3_invalid_upload_id_fails_before_completion(s3_blob_store, crypto):
    blob_id = crypto.compute_blob_id(b"invalid id")
    with pytest.raises(BlobUploadIntegrityError):
        s3_blob_store.complete_upload_attempt(
            blob_id, SPACE, USER, "../not-an-id", MAX_SIZE
        )


def test_s3_rejects_max_size_above_single_operation_limit(s3_blob_store, crypto):
    blob_id = crypto.compute_blob_id(b"too large a configuration")
    with pytest.raises(BlobUploadIntegrityError):
        _attempt(s3_blob_store, blob_id, max_size=5 * 1024**3 + 1)


def test_s3_presigned_attempts_require_verified_size_enforcement(s3_emulator, crypto):
    store = _store_with_flags(s3_emulator, size_enforced=False, checksum_enforced=True)
    blob_id = crypto.compute_blob_id(b"size gate")
    assert not store.supports_presigned_uploads
    assert _attempt(store, blob_id) is None


def test_s3_unverified_checksum_enforcement_streams_despite_claim(
    s3_emulator, crypto, monkeypatch
):
    store = _store_with_flags(s3_emulator, size_enforced=True, checksum_enforced=False)
    expected = b"expected canonical bytes"
    different = b"X" * len(expected)
    blob_id = crypto.compute_blob_id(expected)
    store.add_blob(blob_id, expected, SPACE, USER)
    form = _attempt(store, blob_id, user="user2")
    assert _post(form, expected).status_code == 201
    staging_key = f"staging/objects/{SPACE}/user2/{form['upload_id']}/{blob_id}"
    store.s3_client.put_object(
        Bucket=store.bucket_name, Key=staging_key, Body=different
    )

    # Simulate a store that records the claimed checksum without validating the
    # payload. The configured fallback must hash bytes, not trust this claim.
    expected_claim = base64.b64encode(hashlib.sha256(expected).digest()).decode()
    original_head = store._head

    def head_with_claim(key, checksum=False):
        head = original_head(key, checksum=checksum)
        if key == staging_key and head is not None:
            head = dict(head)
            head["ChecksumSHA256"] = expected_claim
        return head

    monkeypatch.setattr(store, "_head", head_with_claim)
    with pytest.raises(BlobUploadIntegrityError):
        _complete(store, form, user="user2")
    assert store.get_blob(blob_id) == expected
    metadata = store.get_blob_metadata(blob_id)
    assert metadata.has_reference(SPACE) and metadata.get_reference(SPACE, "user2") is None


def test_s3_copy_source_if_match_rejects_stale_etag(s3_blob_store, crypto):
    data = b"copy precondition"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, SPACE, USER)
    metadata, _ = s3_blob_store._read_metadata(blob_id)
    source_key = s3_blob_store._get_content_key(blob_id, metadata["generation"])
    with pytest.raises(ClientError) as caught:
        s3_blob_store.s3_client.copy_object(
            Bucket=s3_blob_store.bucket_name,
            Key=f"blobs/{crypto.compute_blob_id(b'other')}",
            CopySource={"Bucket": s3_blob_store.bucket_name, "Key": source_key},
            CopySourceIfMatch='"stale"',
            ChecksumAlgorithm="SHA256",
        )
    assert caught.value.response["ResponseMetadata"]["HTTPStatusCode"] == 412


# ============================================================================
# Concurrent attempts and reference metadata
# ============================================================================

def test_s3_concurrent_completion_is_idempotent(s3_blob_store, crypto):
    data = b"concurrent completion"
    blob_id = crypto.compute_blob_id(data)
    form = _attempt(s3_blob_store, blob_id)
    assert _post(form, data).status_code == 201
    barrier = threading.Barrier(2)

    def complete():
        barrier.wait()
        return _complete(s3_blob_store, form)

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: complete(), range(2)))
    assert all(result["size"] == len(data) for result in results)
    assert len(s3_blob_store.get_blob_metadata(blob_id).references) == 1
    record, _ = _read_json(
        s3_blob_store, f"staging/attempts/{form['upload_id']}.json"
    )
    assert record["state"] == "completed"


def test_s3_simultaneous_first_upload_conflict_then_fresh_dedup(s3_blob_store, crypto):
    data = b"simultaneous first uploads"
    blob_id = crypto.compute_blob_id(data)
    first = _attempt(s3_blob_store, blob_id)
    second = _attempt(s3_blob_store, blob_id)
    assert _post(first, data).status_code == 201
    assert _post(second, data).status_code == 201

    assert _complete(s3_blob_store, first)["size"] == len(data)
    with pytest.raises(BlobUploadConflictError):
        _complete(s3_blob_store, second)

    # A fresh attempt observes the winner and follows the normal dedup path.
    third = _attempt(s3_blob_store, blob_id)
    assert _post(third, data).status_code == 201
    assert _complete(s3_blob_store, third)["size"] == len(data)
    assert len(s3_blob_store.get_blob_metadata(blob_id).references) == 1


def test_s3_concurrent_direct_reference_additions_all_survive(s3_blob_store, s3_emulator, crypto):
    # Use a second store instance against the same bucket to exercise the
    # multi-instance conditional-write path rather than only threads in one object.
    other = S3BlobStore(S3BlobConfig(
        bucket_name=s3_emulator["bucket_name"],
        endpoint_url=s3_emulator["endpoint_url"],
        access_key_id=s3_emulator["access_key_id"],
        secret_access_key=s3_emulator["secret_access_key"],
        region_name=s3_emulator["region_name"],
        presigned_url_expiration=300,
    ))
    data = b"sixteen direct references"
    blob_id = crypto.compute_blob_id(data)
    stores = [s3_blob_store, other]
    barrier = threading.Barrier(16)

    def add(i):
        barrier.wait()
        stores[i % 2].add_blob(blob_id, data, f"space-{i}", f"user-{i}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        list(pool.map(add, range(16)))
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata is not None and len(metadata.references) == 16
    assert s3_blob_store.get_blob(blob_id) == data
    objects = s3_blob_store.s3_client.list_objects_v2(
        Bucket=s3_blob_store.bucket_name,
        Prefix=f"blobs/{blob_id}.objects/",
    ).get("Contents", [])
    assert len(objects) == 1  # CAS losers clean their uncommitted generations


def test_s3_last_reference_race_retry_recreates_content(s3_blob_store, crypto, monkeypatch):
    """Pause a real completion across removal and exercise its actual retry."""
    data = b"last reference race"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, "old-space", "old-user")
    old_metadata, _ = s3_blob_store._read_metadata(blob_id)
    form = _attempt(s3_blob_store, blob_id, "new-space", "new-user")
    assert _post(form, data).status_code == 201

    attempting = threading.Event()
    resume = threading.Event()
    blocked = False
    original_write = s3_blob_store._write_metadata
    new_ref_key = "new-space:new-user"

    def controlled_write(blob_id, state, references, etag=None, if_none=False, generation=None):
        nonlocal blocked
        if state == "active" and new_ref_key in references and not blocked:
            blocked = True
            attempting.set()
            if not resume.wait(5):
                raise RuntimeError("timed out waiting to resume completion")
        return original_write(
            blob_id, state, references, etag=etag, if_none=if_none, generation=generation
        )

    monkeypatch.setattr(s3_blob_store, "_write_metadata", controlled_write)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(_complete, s3_blob_store, form, "new-space", "new-user")
        try:
            assert attempting.wait(5)
            # The remover wins while completion is between content promotion and
            # its first active-metadata CAS.
            assert s3_blob_store.remove_blob_reference(blob_id, "old-space", "old-user") is True
        finally:
            resume.set()
        assert future.result(10)["size"] == len(data)

    assert s3_blob_store.get_blob(blob_id) == data
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata is not None
    assert not metadata.has_reference("old-space")
    assert metadata.has_reference("new-space")
    assert len(metadata.references) == 1
    new_metadata, _ = s3_blob_store._read_metadata(blob_id)
    assert new_metadata["generation"] != old_metadata["generation"]


@pytest.mark.parametrize("new_space,new_user", [("new-space", "new-user"), ("old-space", "old-user")])
def test_s3_stale_remover_cannot_delete_new_generation(s3_blob_store, crypto, monkeypatch, new_space, new_user):
    """Two removers plus same- or different-key adds cannot delete new content."""
    data = b"stale remover generation race"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, "old-space", "old-user")
    old_metadata, _ = s3_blob_store._read_metadata(blob_id)
    old_key = s3_blob_store._get_content_key(blob_id, old_metadata["generation"])

    first_started = threading.Event()
    resume_first = threading.Event()
    blocked = False
    original_delete = s3_blob_store.s3_client.delete_object

    def controlled_delete(Bucket, Key):
        nonlocal blocked
        if Key == old_key and not blocked:
            blocked = True
            first_started.set()
            if not resume_first.wait(5):
                raise RuntimeError("timed out waiting to resume first remover")
        return original_delete(Bucket=Bucket, Key=Key)

    monkeypatch.setattr(s3_blob_store.s3_client, "delete_object", controlled_delete)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(
            s3_blob_store.remove_blob_reference, blob_id, "old-space", "old-user"
        )
        try:
            assert first_started.wait(5)
            # R2 finishes the old deletion while R1 is paused.
            second = pool.submit(
                s3_blob_store.remove_blob_reference, blob_id, "old-space", "old-user"
            )
            assert second.result(10) is True
            # A new add writes a new immutable generation and active metadata.
            s3_blob_store.add_blob(blob_id, data, new_space, new_user)
            new_metadata, _ = s3_blob_store._read_metadata(blob_id)
            new_key = s3_blob_store._get_content_key(blob_id, new_metadata["generation"])
            assert new_key != old_key
        finally:
            resume_first.set()
        # R1 resumes with the old key. Its generation/assignment check stops it
        # from removing or deleting the new assignment.
        with pytest.raises(BlobUploadConflictError):
            first.result(10)

    assert s3_blob_store.get_blob(blob_id) == data
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata is not None and metadata.has_reference(new_space)
    assert s3_blob_store._head(new_key) is not None


def test_s3_ambiguous_metadata_write_is_never_cleaned(s3_blob_store, crypto, monkeypatch):
    data = b"ambiguous commit outcome"
    blob_id = crypto.compute_blob_id(data)
    original_put_json = s3_blob_store._put_json
    committed = threading.Event()

    def ambiguous_write(key, value, etag=None, if_none=False):
        if key == s3_blob_store._get_metadata_key(blob_id) and value.get("state") == "active":
            def commit_later():
                original_put_json(key, value, etag=etag, if_none=if_none)
                committed.set()

            threading.Timer(0.1, commit_later).start()
            raise ClientError(
                {
                    "Error": {"Code": "RequestTimeout", "Message": "ambiguous outcome"},
                    "ResponseMetadata": {"HTTPStatusCode": 500},
                },
                "PutObject",
            )
        return original_put_json(key, value, etag=etag, if_none=if_none)

    monkeypatch.setattr(s3_blob_store, "_put_json", ambiguous_write)
    with pytest.raises(ClientError):
        s3_blob_store.add_blob(blob_id, data, SPACE, USER)
    assert committed.wait(2)
    # The delayed write committed active metadata. Cleanup must not have
    # deleted its content during the ambiguous outcome.
    assert s3_blob_store.get_blob(blob_id) == data
    assert s3_blob_store.get_blob_metadata(blob_id).get_reference(SPACE, USER) is not None


def test_s3_dedup_rechecks_expiry_after_promotion(s3_blob_store, crypto, monkeypatch):
    data = b"dedup expiry boundary"
    blob_id, first, _ = _upload(s3_blob_store, data)
    second = _attempt(s3_blob_store, blob_id)
    assert _post(second, data).status_code == 201
    attempt_key = f"staging/attempts/{second['upload_id']}.json"
    record, etag = _read_json(s3_blob_store, attempt_key)
    real_time = s3_module.time.time
    record["expires_at"] = int(real_time() * 1000) + 60
    _write_json(s3_blob_store, attempt_key, record, etag)

    offset = {"seconds": 0}
    monkeypatch.setattr(s3_module.time, "time", lambda: real_time() + offset["seconds"])
    metadata, _ = s3_blob_store._read_metadata(blob_id)
    s3_blob_store.s3_client.delete_object(
        Bucket=s3_blob_store.bucket_name,
        Key=s3_blob_store._get_content_key(blob_id, metadata["generation"]),
    )
    original_promote = s3_blob_store._promote_staging

    def promote_then_advance(*args, **kwargs):
        result = original_promote(*args, **kwargs)
        offset["seconds"] = 1
        return result

    monkeypatch.setattr(s3_blob_store, "_promote_staging", promote_then_advance)
    with pytest.raises(BlobUploadExpiredError):
        _complete(s3_blob_store, second)
    record, _ = _read_json(s3_blob_store, attempt_key)
    assert record["state"] == "pending"


def test_s3_legacy_same_millisecond_readd_is_rejected(s3_blob_store, crypto, monkeypatch):
    frozen = 1_700_000_000.0
    monkeypatch.setattr(s3_module.time, "time", lambda: frozen)
    data = b"legacy same millisecond"
    blob_id = crypto.compute_blob_id(data)
    s3_blob_store.add_blob(blob_id, data, SPACE, USER)
    s3_blob_store.add_blob(blob_id, data, "other-space", "other-user")

    # Strip the assignment to simulate a legacy reference whose identity is
    # pinned to its original metadata ETag rather than a timestamp alone.
    metadata, etag = s3_blob_store._read_metadata(blob_id)
    references = dict(metadata["references"])
    legacy = dict(references[f"{SPACE}:{USER}"])
    legacy.pop("assignment_id", None)
    legacy["uploaded_at"] = int(frozen * 1000)
    references[f"{SPACE}:{USER}"] = legacy
    original_write = s3_blob_store._write_metadata
    original_write(blob_id, "active", references, etag=etag, generation=metadata["generation"])

    attempting = threading.Event()
    resume = threading.Event()
    blocked = False
    ref_key = f"{SPACE}:{USER}"

    def controlled_write(blob_id, state, references, etag=None, if_none=False, generation=None):
        nonlocal blocked
        if state == "active" and ref_key not in references and not blocked:
            blocked = True
            attempting.set()
            if not resume.wait(5):
                raise RuntimeError("timed out waiting to resume legacy removal")
        return original_write(
            blob_id, state, references, etag=etag, if_none=if_none, generation=generation
        )

    monkeypatch.setattr(s3_blob_store, "_write_metadata", controlled_write)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(s3_blob_store.remove_blob_reference, blob_id, SPACE, USER)
        try:
            assert attempting.wait(5)
            # A second remover commits the removal, then a new assignment is
            # added with the same uploaded_at millisecond.
            assert s3_blob_store.remove_blob_reference(blob_id, SPACE, USER) is False
            s3_blob_store.add_blob(blob_id, data, SPACE, USER)
        finally:
            resume.set()
        with pytest.raises(BlobUploadConflictError):
            future.result(10)

    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata.get_reference(SPACE, USER) is not None
    assert s3_blob_store.get_blob(blob_id) == data


def test_s3_lifecycle_warning_accepts_split_and_prefix_rules(s3_blob_store, monkeypatch):
    warnings = []
    monkeypatch.setattr(
        s3_module.logger,
        "warning",
        lambda message, *args: warnings.append(message % args if args else message),
    )
    monkeypatch.setattr(
        s3_blob_store.s3_client,
        "get_bucket_lifecycle_configuration",
        lambda **kwargs: {
            "Rules": [
                {
                    "ID": "attempts",
                    "Status": "Enabled",
                    "Filter": {"And": {"Prefix": "staging/attempts/"}},
                    "Expiration": {"Days": 2},
                },
                {
                    "ID": "objects",
                    "Status": "Enabled",
                    "Filter": {"Prefix": "staging/objects/"},
                    "Expiration": {"Days": 2},
                },
            ]
        },
    )
    s3_blob_store._warn_if_staging_lifecycle_missing()
    assert warnings == []


def test_s3_lifecycle_warning_detects_gap_and_expiry(s3_blob_store, monkeypatch):
    warnings = []
    monkeypatch.setattr(
        s3_module.logger,
        "warning",
        lambda message, *args: warnings.append(message % args if args else message),
    )
    current = {
        "Rules": [
            {
                "ID": "attempts",
                "Status": "Enabled",
                "Filter": {"Prefix": "staging/attempts/"},
                "Expiration": {"Days": 2},
            }
        ]
    }
    monkeypatch.setattr(
        s3_blob_store.s3_client,
        "get_bucket_lifecycle_configuration",
        lambda **kwargs: current,
    )
    s3_blob_store._warn_if_staging_lifecycle_missing()
    assert any("staging/objects/" in warning for warning in warnings)

    warnings.clear()
    current["Rules"].append(
        {
            "ID": "objects",
            "Status": "Enabled",
            "Filter": {"Prefix": "staging/objects/"},
            "Expiration": {"Days": 1},
        }
    )
    current["Rules"][0]["Expiration"]["Days"] = 1
    s3_blob_store.presigned_url_expiration = 90000
    s3_blob_store._warn_if_staging_lifecycle_missing()
    assert any("exceeds" in warning for warning in warnings)


# ============================================================================
# Downloads and metadata
# ============================================================================

def test_s3_get_download_url(s3_blob_store, crypto):
    blob_data = b"Content to download via presigned URL"
    blob_id = crypto.compute_blob_id(blob_data)
    s3_blob_store.add_blob(blob_id, blob_data, SPACE, USER)
    download_url = s3_blob_store.get_download_url(blob_id)
    assert download_url is not None
    assert "X-Amz-Signature" in download_url or "Signature" in download_url
    assert s3_blob_store.bucket_name in download_url


def test_s3_get_download_url_nonexistent(s3_blob_store, crypto):
    blob_id = crypto.compute_blob_id(b"nonexistent content")
    assert s3_blob_store.get_download_url(blob_id) is None


def test_s3_presigned_download_works(s3_blob_store, crypto):
    blob_data = b"Content to download via presigned URL"
    blob_id = crypto.compute_blob_id(blob_data)
    s3_blob_store.add_blob(blob_id, blob_data, SPACE, USER)
    response = httpx.get(s3_blob_store.get_download_url(blob_id), trust_env=False)
    assert response.status_code == 200
    assert response.content == blob_data


def test_s3_blob_metadata_persistence(s3_blob_store, crypto):
    blob_data = b"Metadata test content"
    blob_id = crypto.compute_blob_id(blob_data)
    s3_blob_store.add_blob(blob_id, blob_data, "test_space", "test_user")
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata is not None and len(metadata.references) == 1
    assert metadata.references[0].space_id == "test_space"
    assert metadata.references[0].uploaded_by == "test_user"
    assert metadata.references[0].uploaded_at > 0


def test_s3_blob_metadata_multiple_references(s3_blob_store, crypto):
    blob_data = b"Multi-ref test content"
    blob_id = crypto.compute_blob_id(blob_data)
    for space, user in (("space1", "user1"), ("space2", "user2"), ("space3", "user3")):
        s3_blob_store.add_blob(blob_id, blob_data, space, user)
    metadata = s3_blob_store.get_blob_metadata(blob_id)
    assert metadata is not None and len(metadata.references) == 3
    assert {ref.space_id for ref in metadata.references} == {"space1", "space2", "space3"}


def test_s3_blob_metadata_deleted_with_blob(s3_blob_store, crypto):
    blob_data = b"Cleanup test content"
    blob_id = crypto.compute_blob_id(blob_data)
    s3_blob_store.add_blob(blob_id, blob_data, SPACE, USER)
    assert s3_blob_store.remove_blob_reference(blob_id, SPACE, USER) is True
    assert s3_blob_store.get_blob(blob_id) is None
    assert s3_blob_store.get_blob_metadata(blob_id) is None
    # The raw object is now a logical tombstone, not an active reference set.
    raw, _ = _read_json(s3_blob_store, f"blobs/{blob_id}.meta")
    assert raw["state"] == "deleted" and raw["references"] == {}
