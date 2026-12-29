"""
Blob storage helpers for reeeductio.

Provides utilities for uploading, downloading, and managing encrypted blobs.
"""

from __future__ import annotations

import base64
import os

import httpx

from .crypto import compute_hash, to_blob_id, encrypt_aes_gcm, decrypt_aes_gcm
from .exceptions import BlobError, NotFoundError
from .models import BlobCreated, EncryptedBlobCreated


def compute_blob_id(data: bytes) -> str:
    """
    Compute blob identifier from content.

    The blob_id is a content-addressed identifier based on SHA256 hash.

    Args:
        data: Raw blob data

    Returns:
        44-char base64 blob identifier with 'B' prefix
    """
    hash_bytes = compute_hash(data)
    return to_blob_id(hash_bytes)


# Hosts a presigned URL may use over plain http (local development and the e2e MinIO)
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def check_presigned_url(url: object) -> str:
    """
    Check that a presigned upload or download URL from the server is safe to use.

    It must be https, except that http is allowed for localhost and 127.0.0.1
    (local development, and the e2e MinIO setup).

    Raises:
        BlobError: If the URL isn't a string, or uses another scheme or plain http elsewhere
    """
    if not isinstance(url, str):
        raise BlobError("Presigned blob URL from the server is not a string")
    try:
        parsed = httpx.URL(url)
    except Exception as e:
        raise BlobError(f"Presigned blob URL from the server is malformed: {e}") from e
    if parsed.scheme == "https" and parsed.host:
        return url
    if parsed.scheme == "http" and parsed.host in _LOCAL_HOSTS:
        return url
    raise BlobError(f"Presigned blob URL must use https (http only for localhost), got {parsed.scheme}://{parsed.host}")


def verify_blob_content(blob_id: str, content: bytes) -> bytes:
    """
    Check that downloaded bytes are the blob that was asked for.

    Blobs are content-addressed, so the typed blob ID computed from the bytes
    must equal the requested ID exactly.

    Returns:
        content, unchanged

    Raises:
        BlobError: If the content doesn't match blob_id
    """
    actual = compute_blob_id(content)
    if actual != blob_id:
        raise BlobError(f"Downloaded content for blob {blob_id} hashes to {actual}")
    return content


def _upload_result(blob_id: str, size: int, result: dict) -> BlobCreated:
    """The locally computed blob ID and size, after checking the server agrees."""
    reported_id = result.get("blob_id", blob_id)
    reported_size = result.get("size", size)
    if reported_id != blob_id or reported_size != size:
        raise BlobError(
            f"Server reported blob {reported_id!r} ({reported_size!r} bytes) for upload of {blob_id} ({size} bytes)"
        )
    return BlobCreated(blob_id=blob_id, size=size)


def _presigned_upload(result: dict, blob_id: str) -> tuple[str, str, dict[str, str]]:
    """Validate an S3 POST initiation response and return its URL, ID, and safe form fields."""
    if result.get("blob_id") != blob_id:
        raise BlobError(f"Server reported blob {result.get('blob_id')!r} for upload of {blob_id}")
    upload_url = check_presigned_url(result.get("upload_url"))

    upload_id = result.get("upload_id")
    if not isinstance(upload_id, str) or len(upload_id) != 43:
        raise BlobError("Presigned upload ID must be exactly 43 canonical base64url characters")
    try:
        decoded_id = base64.b64decode(upload_id + "=", altchars=b"-_", validate=True)
    except Exception as e:
        raise BlobError("Presigned upload ID must be exactly 43 canonical base64url characters") from e
    if len(decoded_id) != 32 or base64.urlsafe_b64encode(decoded_id).decode("ascii").rstrip("=") != upload_id:
        raise BlobError("Presigned upload ID must be exactly 43 canonical base64url characters")

    upload_fields = result.get("upload_fields")
    if not isinstance(upload_fields, dict):
        raise BlobError("Presigned upload fields from the server must be an object")
    fields: dict[str, str] = {}
    for name, value in upload_fields.items():
        if not isinstance(name, str) or not isinstance(value, str):
            raise BlobError("Presigned upload field names and values must be strings")
        normalized_name = name.casefold()
        if normalized_name in {"file", "success_action_redirect"}:
            raise BlobError(f"Presigned upload field {name!r} is not allowed")
        if normalized_name == "success_action_status":
            if value != "201":
                raise BlobError("Presigned success_action_status must be '201'")
            continue
        fields[name] = value
    # Set the expected response status ourselves, and let httpx append the file
    # part after all data fields so a server field cannot replace it.
    fields["success_action_status"] = "201"
    return upload_url, upload_id, fields


def _initiation_path(space_id: str, blob_id: str) -> str:
    return f"/spaces/{space_id}/blobs/{blob_id}/uploads"


def _completion_path(space_id: str, blob_id: str, upload_id: str) -> str:
    return f"/spaces/{space_id}/blobs/{blob_id}/uploads/{upload_id}/complete"


def _direct_upload_required(response: httpx.Response) -> bool:
    if response.status_code != 409:
        return False
    try:
        result = response.json()
    except Exception:
        return False
    return isinstance(result, dict) and result.get("code") == "DIRECT_UPLOAD_REQUIRED"


def _completed_upload_result(result: object, blob_id: str, size: int) -> BlobCreated:
    if not isinstance(result, dict):
        raise BlobError("Failed to complete blob upload: unexpected response from the server")
    if "blob_id" not in result or "size" not in result:
        raise BlobError("Failed to complete blob upload: response must include blob_id and size")
    reported_id = result["blob_id"]
    reported_size = result["size"]
    if not isinstance(reported_id, str) or isinstance(reported_size, bool) or not isinstance(reported_size, int):
        raise BlobError("Failed to complete blob upload: blob_id must be a string and size an integer")
    return _upload_result(blob_id, size, result)


def upload_blob(
    client: httpx.Client,
    space_id: str,
    data: bytes,
) -> BlobCreated:
    """
    Upload encrypted blob to the space.

    The blob_id is computed from the content hash, and that local ID (and the
    local size) is what's returned. The server's reported ID is never used.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        data: Encrypted blob data

    Returns:
        BlobCreated with blob_id and size

    Raises:
        BlobError: If upload fails, a presigned URL isn't https, or the server
            reports a different blob ID or size
    """
    # Compute blob ID from content
    blob_id = compute_blob_id(data)
    direct_upload = False

    try:
        # Initiation carries metadata only. Direct-only stores explicitly ask
        # for the fallback PUT, so presigned bytes are never sent to the backend.
        response = client.post(_initiation_path(space_id, blob_id))
        if _direct_upload_required(response):
            direct_upload = True
            response = client.put(
                f"/spaces/{space_id}/blobs/{blob_id}",
                content=data,
                headers={"Content-Type": "application/octet-stream"},
            )
        response.raise_for_status()
        result = response.json()
    except httpx.HTTPStatusError as e:
        raise BlobError(f"Failed to upload blob: {e.response.text}") from e
    except Exception as e:
        raise BlobError(f"Failed to upload blob: {e}") from e
    if not isinstance(result, dict):
        raise BlobError("Failed to upload blob: unexpected response from the server")

    # Only an actual fallback PUT may return a direct result. Every successful
    # initiation response must contain a valid presigned attempt.
    if not direct_upload:
        upload_url, upload_id, fields = _presigned_upload(result, blob_id)
        try:
            # Use a clean client so backend authorization is never sent to S3.
            s3_response = httpx.post(
                upload_url,
                data=fields,
                files={"file": ("blob", data, "application/octet-stream")},
            )
        except Exception as e:
            raise BlobError(f"Failed to upload blob to S3: {e}") from e
        if s3_response.status_code != 201:
            raise BlobError(
                f"Failed to upload blob to S3: expected HTTP 201, got {s3_response.status_code}: {s3_response.text}"
            )
        try:
            completion = client.post(_completion_path(space_id, blob_id, upload_id))
            completion.raise_for_status()
            completion_result = completion.json()
        except httpx.HTTPStatusError as e:
            raise BlobError(f"Failed to complete blob upload: {e.response.text}") from e
        except Exception as e:
            raise BlobError(f"Failed to complete blob upload: {e}") from e
        return _completed_upload_result(completion_result, blob_id, len(data))

    # Direct upload completed (server stored the blob)
    return _upload_result(blob_id, len(data), result)


async def upload_blob_async(
    client: httpx.AsyncClient,
    space_id: str,
    data: bytes,
) -> BlobCreated:
    """
    Async version of upload_blob.

    Args:
        client: Authenticated async httpx client
        space_id: Typed space identifier
        data: Encrypted blob data

    Returns:
        BlobCreated with blob_id and size (always the locally computed ones)

    Raises:
        BlobError: If upload fails, a presigned URL isn't https, or the server
            reports a different blob ID or size
    """
    # Compute blob ID from content
    blob_id = compute_blob_id(data)
    direct_upload = False

    try:
        response = await client.post(_initiation_path(space_id, blob_id))
        if _direct_upload_required(response):
            direct_upload = True
            response = await client.put(
                f"/spaces/{space_id}/blobs/{blob_id}",
                content=data,
                headers={"Content-Type": "application/octet-stream"},
            )
        response.raise_for_status()
        result = response.json()
    except httpx.HTTPStatusError as e:
        raise BlobError(f"Failed to upload blob: {e.response.text}") from e
    except Exception as e:
        raise BlobError(f"Failed to upload blob: {e}") from e
    if not isinstance(result, dict):
        raise BlobError("Failed to upload blob: unexpected response from the server")

    if not direct_upload:
        upload_url, upload_id, fields = _presigned_upload(result, blob_id)
        try:
            # Use a clean client so backend authorization is never sent to S3.
            async with httpx.AsyncClient() as s3_client:
                s3_response = await s3_client.post(
                    upload_url,
                    data=fields,
                    files={"file": ("blob", data, "application/octet-stream")},
                )
        except Exception as e:
            raise BlobError(f"Failed to upload blob to S3: {e}") from e
        if s3_response.status_code != 201:
            raise BlobError(
                f"Failed to upload blob to S3: expected HTTP 201, got {s3_response.status_code}: {s3_response.text}"
            )
        try:
            completion = await client.post(_completion_path(space_id, blob_id, upload_id))
            completion.raise_for_status()
            completion_result = completion.json()
        except httpx.HTTPStatusError as e:
            raise BlobError(f"Failed to complete blob upload: {e.response.text}") from e
        except Exception as e:
            raise BlobError(f"Failed to complete blob upload: {e}") from e
        return _completed_upload_result(completion_result, blob_id, len(data))

    # Direct upload completed (server stored the blob)
    return _upload_result(blob_id, len(data), result)


def encrypt_and_upload_blob(
    client: httpx.Client,
    space_id: str,
    data: bytes,
    associated_data: bytes | None = None,
) -> EncryptedBlobCreated:
    """
    Encrypt and upload a blob to the space.

    Generates a random AES-256 data encryption key (DEK), encrypts the data
    using AES-GCM-256, and uploads the encrypted blob.
    The blob_id is computed from the encrypted content hash.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        data: Plaintext blob data to encrypt
        associated_data: Optional additional authenticated data (AAD)

    Returns:
        EncryptedBlobCreated with blob_id, size, and the generated DEK

    Raises:
        BlobError: If upload fails
    """
    key = os.urandom(32)
    encrypted = encrypt_aes_gcm(data, key, associated_data)
    result = upload_blob(client, space_id, encrypted)
    return EncryptedBlobCreated(blob_id=result.blob_id, size=result.size, key=key)


async def encrypt_and_upload_blob_async(
    client: httpx.AsyncClient,
    space_id: str,
    data: bytes,
    associated_data: bytes | None = None,
) -> EncryptedBlobCreated:
    """
    Async version of encrypt_and_upload_blob.

    Args:
        client: Authenticated async httpx client
        space_id: Typed space identifier
        data: Plaintext blob data to encrypt
        associated_data: Optional additional authenticated data (AAD)

    Returns:
        EncryptedBlobCreated with blob_id, size, and the generated DEK

    Raises:
        BlobError: If upload fails
    """
    key = os.urandom(32)
    encrypted = encrypt_aes_gcm(data, key, associated_data)
    result = await upload_blob_async(client, space_id, encrypted)
    return EncryptedBlobCreated(blob_id=result.blob_id, size=result.size, key=key)


def _presigned_download_url(response: httpx.Response) -> str | None:
    """The presigned URL if the server answered with one instead of the blob's bytes."""
    if "application/json" not in response.headers.get("content-type", ""):
        return None
    result = response.json()
    if isinstance(result, dict) and "download_url" in result:
        return check_presigned_url(result["download_url"])
    return None


def download_blob(
    client: httpx.Client,
    space_id: str,
    blob_id: str,
) -> bytes:
    """
    Download encrypted blob from the space.

    Whether the server returns the bytes or a presigned URL, the bytes are
    checked against blob_id before they're returned.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        blob_id: Typed blob identifier

    Returns:
        Encrypted blob data

    Raises:
        BlobError: If download fails, a presigned URL isn't https, or the
            content doesn't match blob_id
    """
    try:
        response = client.get(f"/spaces/{space_id}/blobs/{blob_id}")
        response.raise_for_status()
        download_url = _presigned_download_url(response)
        if download_url is not None:
            # Download from S3 directly
            s3_response = httpx.get(download_url)
            s3_response.raise_for_status()
            content = s3_response.content
        else:
            # Direct download (server returned the blob content)
            content = response.content
    except BlobError:
        raise
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            raise NotFoundError(f"Blob not found: {blob_id}") from e
        raise BlobError(f"Failed to download blob: {e.response.text}") from e
    except Exception as e:
        raise BlobError(f"Failed to download blob: {e}") from e
    return verify_blob_content(blob_id, content)


async def download_blob_async(
    client: httpx.AsyncClient,
    space_id: str,
    blob_id: str,
) -> bytes:
    """
    Async version of download_blob.

    Args:
        client: Authenticated async httpx client
        space_id: Typed space identifier
        blob_id: Typed blob identifier

    Returns:
        Encrypted blob data

    Raises:
        BlobError: If download fails, a presigned URL isn't https, or the
            content doesn't match blob_id
    """
    try:
        response = await client.get(f"/spaces/{space_id}/blobs/{blob_id}")
        response.raise_for_status()
        download_url = _presigned_download_url(response)
        if download_url is not None:
            # Download from S3 directly
            async with httpx.AsyncClient() as s3_client:
                s3_response = await s3_client.get(download_url)
                s3_response.raise_for_status()
                content = s3_response.content
        else:
            # Direct download (server returned the blob content)
            content = response.content
    except BlobError:
        raise
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            raise NotFoundError(f"Blob not found: {blob_id}") from e
        raise BlobError(f"Failed to download blob: {e.response.text}") from e
    except Exception as e:
        raise BlobError(f"Failed to download blob: {e}") from e
    return verify_blob_content(blob_id, content)


def delete_blob(
    client: httpx.Client,
    space_id: str,
    blob_id: str,
) -> None:
    """
    Delete blob from the space.

    Needs delete on blobs/{blob_id} (for example the owner-only
    {"op": "delete", "path": "blobs/{any}", "must_be_owner": true}); the space admin holds every right.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        blob_id: Typed blob identifier

    Raises:
        BlobError: If deletion fails
    """
    try:
        response = client.delete(f"/spaces/{space_id}/blobs/{blob_id}")
        response.raise_for_status()
    except httpx.HTTPStatusError as e:
        raise BlobError(f"Failed to delete blob: {e.response.text}") from e
    except Exception as e:
        raise BlobError(f"Failed to delete blob: {e}") from e


async def delete_blob_async(
    client: httpx.AsyncClient,
    space_id: str,
    blob_id: str,
) -> None:
    """
    Async version of delete_blob.

    Args:
        client: Authenticated async httpx client
        space_id: Typed space identifier
        blob_id: Typed blob identifier

    Raises:
        BlobError: If deletion fails
    """
    try:
        response = await client.delete(f"/spaces/{space_id}/blobs/{blob_id}")
        response.raise_for_status()
    except httpx.HTTPStatusError as e:
        raise BlobError(f"Failed to delete blob: {e.response.text}") from e
    except Exception as e:
        raise BlobError(f"Failed to delete blob: {e}") from e


class BlobEncryption:
    """
    Helper class for encrypting/decrypting blobs using space key.

    Note: This is a placeholder. Actual encryption implementation depends
    on your chosen symmetric encryption scheme (e.g., AES-GCM, ChaCha20-Poly1305).
    """

    def __init__(self, space_key: bytes):
        """
        Initialize blob encryption.

        Args:
            space_key: Shared symmetric key for the space
        """
        self.space_key = space_key

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt blob content.

        Args:
            plaintext: Unencrypted blob data

        Returns:
            Encrypted blob data

        Note:
            This is a placeholder. Implement with actual encryption
            (e.g., using cryptography library for AES-GCM).
        """
        raise NotImplementedError(
            "Blob encryption not yet implemented. Use a library like 'cryptography' to implement AES-GCM or similar."
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Decrypt blob content.

        Args:
            ciphertext: Encrypted blob data

        Returns:
            Decrypted blob data

        Note:
            This is a placeholder. Implement with actual decryption.
        """
        raise NotImplementedError(
            "Blob decryption not yet implemented. Use a library like 'cryptography' to implement AES-GCM or similar."
        )
