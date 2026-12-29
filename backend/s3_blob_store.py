"""S3-compatible blob storage with verified presigned uploads.

Canonical bytes and references live under ``blobs/``. Short-lived attempt
records and staged bytes live under the operator-cleaned ``staging/`` prefix.
No client API exposes attempt records or staging objects.
"""

import base64
import hashlib
import json
import logging
import random
import re
import secrets
import time
from typing import Optional

from blob_store import (
    BlobStore,
    BlobMetadata,
    BlobReference,
    BlobUploadConflictError,
    BlobUploadExpiredError,
    BlobUploadIntegrityError,
    BlobUploadNotFoundError,
    BlobUploadTooLargeError,
)
from identifiers import extract_hash
from config import S3BlobConfig

try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError as e:
    raise ImportError(
        "boto3 is required for S3BlobStore. Install it with: pip install boto3"
    ) from e


logger = logging.getLogger(__name__)


class _MetadataConflict(Exception):
    """A retryable conditional-write or copy-source conflict."""


class _DefinitiveCasConflict(_MetadataConflict):
    """A conditional JSON write was definitively rejected, not ambiguous."""


class S3BlobStore(BlobStore):
    """Store blobs in S3-compatible object storage."""

    _MAX_SINGLE_OPERATION_SIZE = 5 * 1024 * 1024 * 1024
    _MAX_RETRIES = 50
    _COMPONENT = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
    _UPLOAD_ID = re.compile(r"^[A-Za-z0-9_-]{43}$")

    @property
    def supports_presigned_uploads(self) -> bool:
        # Unknown stores fail closed to direct upload until an operator has
        # verified the POST size policy with an oversize canary.
        return self.presigned_post_size_enforced

    def __init__(self, config: S3BlobConfig):
        self.bucket_name = config.bucket_name
        self.presigned_url_expiration = config.presigned_url_expiration
        self.presigned_post_size_enforced = config.presigned_post_size_enforced
        self.presigned_post_checksum_enforced = config.presigned_post_checksum_enforced
        self.ClientError = ClientError

        session_kwargs = {}
        if config.access_key_id and config.secret_access_key:
            session_kwargs["aws_access_key_id"] = config.access_key_id
            session_kwargs["aws_secret_access_key"] = config.secret_access_key

        session = boto3.Session(**session_kwargs)
        if config.endpoint_url:
            self.s3_client = session.client(
                "s3",
                region_name=config.region_name,
                endpoint_url=config.endpoint_url,
            )
        else:
            self.s3_client = session.client("s3", region_name=config.region_name)

        public_endpoint = getattr(config, "public_endpoint_url", None) or config.endpoint_url
        if public_endpoint and public_endpoint != config.endpoint_url:
            self.presigned_client = session.client(
                "s3",
                region_name=config.region_name,
                endpoint_url=public_endpoint,
            )
        else:
            self.presigned_client = self.s3_client

        self._ensure_bucket_exists()
        self._warn_if_staging_lifecycle_missing()

    # ------------------------------------------------------------------
    # Basic S3 and validation helpers
    # ------------------------------------------------------------------

    def _ensure_bucket_exists(self):
        try:
            self.s3_client.head_bucket(Bucket=self.bucket_name)
        except self.ClientError as e:
            if self._status(e) == 404:
                self.s3_client.create_bucket(Bucket=self.bucket_name)
            else:
                raise

    @staticmethod
    def _lifecycle_prefix(rule: dict) -> Optional[str]:
        if "Prefix" in rule:
            return rule["Prefix"]
        filter_value = rule.get("Filter", {})
        if "Prefix" in filter_value:
            return filter_value["Prefix"]
        return filter_value.get("And", {}).get("Prefix")

    @staticmethod
    def _prefix_covers(prefix: Optional[str], required: str) -> bool:
        return prefix is not None and (prefix == "" or required.startswith(prefix))

    def _warn_if_staging_lifecycle_missing(self):
        """Warn only; lifecycle configuration is an operator responsibility."""
        try:
            response = self.s3_client.get_bucket_lifecycle_configuration(
                Bucket=self.bucket_name
            )
            rules = [
                rule for rule in response.get("Rules", [])
                if rule.get("Status") == "Enabled" and "Expiration" in rule
            ]
            required_prefixes = ("staging/attempts/", "staging/objects/")
            uncovered = []
            for required in required_prefixes:
                covering = [
                    rule for rule in rules
                    if self._prefix_covers(self._lifecycle_prefix(rule), required)
                ]
                if not covering:
                    uncovered.append(required)
                    continue
                days = [
                    rule["Expiration"].get("Days")
                    for rule in covering
                    if isinstance(rule["Expiration"].get("Days"), int)
                ]
                if days and self.presigned_url_expiration > min(days) * 86400:
                    logger.warning(
                        "presigned_url_expiration=%ss exceeds the %s-day lifecycle "
                        "coverage for %s; attempt records may be removed while valid",
                        self.presigned_url_expiration,
                        min(days),
                        required,
                    )
            if uncovered:
                logger.warning(
                    "S3 bucket %s has no enabled lifecycle rule covering %s; "
                    "abandoned M8 attempts will not be cleaned up",
                    self.bucket_name,
                    ", ".join(uncovered),
                )
        except Exception as e:
            logger.warning(
                "Could not verify the staging/ lifecycle rule on S3 bucket %s: %s",
                self.bucket_name,
                e,
            )

    @staticmethod
    def _status(exc: ClientError) -> Optional[int]:
        return exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")

    @classmethod
    def _is_missing(cls, exc: ClientError) -> bool:
        code = exc.response.get("Error", {}).get("Code", "")
        return cls._status(exc) == 404 or code in ("NoSuchKey", "NotFound", "404")

    @classmethod
    def _is_conflict(cls, exc: ClientError) -> bool:
        return cls._status(exc) in (409, 412)

    @staticmethod
    def _backoff(attempt: int):
        time.sleep(random.uniform(0, min(0.05, 0.002 * attempt)))

    @classmethod
    def _validate_component(cls, value: str, label: str):
        if not isinstance(value, str) or not cls._COMPONENT.fullmatch(value):
            raise BlobUploadIntegrityError(f"Invalid {label} for S3 key")

    @classmethod
    def _validate_upload_id(cls, upload_id: str):
        if not isinstance(upload_id, str) or not cls._UPLOAD_ID.fullmatch(upload_id):
            raise BlobUploadIntegrityError("Invalid upload_id format")
        try:
            raw = base64.b64decode(
                upload_id + "=", altchars=b"-_", validate=True
            )
        except Exception as e:
            raise BlobUploadIntegrityError("Invalid upload_id encoding") from e
        canonical = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
        if len(raw) != 32 or canonical != upload_id:
            raise BlobUploadIntegrityError("Non-canonical upload_id")

    @classmethod
    def _validate_max_size(cls, max_size: int):
        if (
            isinstance(max_size, bool)
            or not isinstance(max_size, int)
            or not 0 < max_size <= cls._MAX_SINGLE_OPERATION_SIZE
        ):
            raise BlobUploadIntegrityError(
                "max_size must be between 1 byte and the 5 GiB single-operation limit"
            )

    def _validate_content_id(self, blob_id: str, data: bytes):
        if hashlib.sha256(data).digest() != extract_hash(blob_id):
            raise BlobUploadIntegrityError("blob_id does not match the content SHA-256")

    def _validate_upload_blob_id(self, blob_id: str):
        try:
            self._validate_blob_id(blob_id)
        except ValueError as e:
            raise BlobUploadIntegrityError(str(e)) from e

    @staticmethod
    def _expected_checksum(blob_id: str) -> str:
        return base64.b64encode(extract_hash(blob_id)).decode("ascii")

    def _get_s3_key(self, blob_id: str) -> str:
        """Legacy canonical key, retained for pre-generation objects."""
        return f"blobs/{blob_id}"

    def _get_content_key(self, blob_id: str, generation: Optional[str]) -> str:
        if generation is None:
            return self._get_s3_key(blob_id)
        if not isinstance(generation, str) or not re.fullmatch(r"[a-f0-9]{32}", generation):
            raise BlobUploadConflictError("Invalid blob content generation")
        return f"blobs/{blob_id}.objects/{generation}"

    def _get_metadata_key(self, blob_id: str) -> str:
        return f"blobs/{blob_id}.meta"

    def _get_staging_key(
        self, blob_id: str, space_id: str, uploaded_by: str, upload_id: str
    ) -> str:
        return f"staging/objects/{space_id}/{uploaded_by}/{upload_id}/{blob_id}"

    def _get_attempt_key(self, upload_id: str) -> str:
        self._validate_upload_id(upload_id)
        return f"staging/attempts/{upload_id}.json"

    def _head(self, key: str, checksum: bool = False) -> Optional[dict]:
        kwargs = {"Bucket": self.bucket_name, "Key": key}
        if checksum:
            kwargs["ChecksumMode"] = "ENABLED"
        try:
            return self.s3_client.head_object(**kwargs)
        except self.ClientError as e:
            if self._is_missing(e):
                return None
            raise

    def _get_json(self, key: str):
        try:
            response = self.s3_client.get_object(Bucket=self.bucket_name, Key=key)
            value = json.loads(response["Body"].read().decode("utf-8"))
            etag = response.get("ETag")
        except self.ClientError as e:
            if self._is_missing(e):
                return None, None
            raise
        if not isinstance(value, dict):
            raise BlobUploadConflictError(f"Invalid JSON object at {key}")
        if not etag:
            head = self._head(key)
            if head is None:
                return None, None
            etag = head["ETag"]
        return value, etag

    def _put_json(self, key: str, value: dict, etag: Optional[str] = None, if_none: bool = False):
        kwargs = {
            "Bucket": self.bucket_name,
            "Key": key,
            "Body": json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8"),
            "ContentType": "application/json",
        }
        if if_none:
            kwargs["IfNoneMatch"] = "*"
        elif etag is not None:
            kwargs["IfMatch"] = etag
        else:
            raise ValueError("A conditional JSON write needs an ETag or if_none")
        try:
            response = self.s3_client.put_object(**kwargs)
        except self.ClientError as e:
            if self._is_conflict(e):
                raise _DefinitiveCasConflict() from e
            raise
        new_etag = response.get("ETag")
        if not new_etag:
            head = self._head(key)
            if head is None:
                raise BlobUploadConflictError(f"JSON object disappeared after write: {key}")
            new_etag = head["ETag"]
        return new_etag

    # ------------------------------------------------------------------
    # Canonical content and reference metadata
    # ------------------------------------------------------------------

    def _put_content(self, blob_id: str, data: bytes, generation: Optional[str] = None):
        self._validate_content_id(blob_id, data)
        return self.s3_client.put_object(
            Bucket=self.bucket_name,
            Key=self._get_content_key(blob_id, generation),
            Body=data,
            ContentType="application/octet-stream",
            ChecksumAlgorithm="SHA256",
        )

    def _read_metadata(self, blob_id: str):
        value, etag = self._get_json(self._get_metadata_key(blob_id))
        if value is None:
            return {"state": "missing", "references": {}, "generation": None}, None
        state = value.get("state", "active")  # legacy metadata was active
        references = value.get("references", {})
        generation = value.get("generation")
        if generation is not None and (
            not isinstance(generation, str) or not re.fullmatch(r"[a-f0-9]{32}", generation)
        ):
            raise BlobUploadConflictError("Invalid blob content generation")
        if state not in ("active", "deleting", "deleted") or not isinstance(references, dict):
            raise BlobUploadConflictError("Invalid blob reference metadata")
        return {"state": state, "references": references, "generation": generation}, etag

    def _write_metadata(
        self, blob_id: str, state: str, references: dict, etag=None, if_none=False,
        generation: Optional[str] = None,
    ):
        return self._put_json(
            self._get_metadata_key(blob_id),
            {"state": state, "references": references, "generation": generation},
            etag=etag,
            if_none=if_none,
        )

    @staticmethod
    def _new_assignment_id() -> str:
        return secrets.token_hex(16)

    def _new_reference(self, space_id: str, uploaded_by: str, assignment_id: str) -> dict:
        return {
            "space_id": space_id,
            "uploaded_by": uploaded_by,
            "uploaded_at": int(time.time() * 1000),
            "assignment_id": assignment_id,
        }

    def _finish_deletion(self, blob_id: str, metadata: dict, etag: str):
        """Help finish an observed deletion before retrying an addition."""
        generation = metadata["generation"]
        content_key = self._get_content_key(blob_id, generation)
        try:
            self.s3_client.delete_object(Bucket=self.bucket_name, Key=content_key)
        except self.ClientError as e:
            raise _MetadataConflict() from e
        self._write_metadata(
            blob_id, "deleted", {}, etag=etag, generation=generation
        )

    def _add_reference_with_retry(
        self,
        blob_id: str,
        space_id: str,
        uploaded_by: str,
        ensure_content,
        force_content=False,
        before_commit=None,
        expected_assignment_id=None,
    ):
        """Add a reference, retrying read/content/CAS with generation-scoped deletes."""
        ref_key = self._get_reference_key(space_id, uploaded_by)
        for attempt in range(1, self._MAX_RETRIES + 1):
            owned_generation = None
            try:
                metadata, etag = self._read_metadata(blob_id)
                state = metadata["state"]
                if state == "deleting":
                    self._finish_deletion(blob_id, metadata, etag)
                    raise _MetadataConflict()
                generation = metadata["generation"]
                if state in ("deleted", "missing"):
                    # A new active generation is immutable. Any stale remover
                    # still holds only the previous generation's key.
                    generation = self._new_assignment_id()
                    owned_generation = generation
                references = dict(metadata["references"])
                already_present = state == "active" and ref_key in references
                content = ensure_content(
                    force=(force_content and not already_present)
                    or state in ("deleted", "missing"),
                    generation=generation,
                )
                if already_present:
                    reference = references[ref_key]
                    if not isinstance(reference, dict):
                        raise BlobUploadConflictError("Invalid blob reference entry")
                    existing_assignment = reference.get("assignment_id")
                    if expected_assignment_id is not None and existing_assignment != expected_assignment_id:
                        raise BlobUploadConflictError(
                            "Reference assignment does not match the upload attempt"
                        )
                    assignment_id = existing_assignment
                    if expected_assignment_id is None and (
                        not isinstance(assignment_id, str) or not assignment_id
                    ):
                        assignment_id = self._new_assignment_id()
                        reference = dict(reference)
                        reference["assignment_id"] = assignment_id
                        references[ref_key] = reference
                        self._write_metadata(
                            blob_id, "active", references, etag=etag,
                            generation=generation,
                        )
                    return content, assignment_id, generation

                assignment_id = expected_assignment_id or self._new_assignment_id()
                references[ref_key] = self._new_reference(
                    space_id, uploaded_by, assignment_id
                )
                if before_commit is not None:
                    before_commit()
                self._write_metadata(
                    blob_id,
                    "active",
                    references,
                    etag=etag,
                    if_none=state == "missing",
                    generation=generation,
                )
                owned_generation = None  # committed; never clean this generation
                return content, assignment_id, generation
            except _DefinitiveCasConflict:
                # Only a definitive conditional-write rejection is safe to
                # clean. Timeouts and other ambiguous outcomes are left for
                # reconciliation because the write may later commit.
                if owned_generation is not None:
                    self._cleanup_uncommitted_generation(blob_id, owned_generation)
                if attempt == self._MAX_RETRIES:
                    break
                self._backoff(attempt)
            except _MetadataConflict:
                if attempt == self._MAX_RETRIES:
                    break
                self._backoff(attempt)
            except Exception:
                raise
        raise BlobUploadConflictError("Blob reference metadata did not converge")

    def _cleanup_uncommitted_generation(self, blob_id: str, generation: str):
        """Best-effort cleanup after a lost CAS; never delete a referenced generation."""
        try:
            metadata, _ = self._read_metadata(blob_id)
            if metadata.get("generation") == generation:
                return  # the write actually committed; this generation is live
            self.s3_client.delete_object(
                Bucket=self.bucket_name,
                Key=self._get_content_key(blob_id, generation),
            )
        except Exception:
            # Cleanup is best-effort. Operator reconciliation remains the backstop.
            logger.warning(
                "Could not clean uncommitted blob generation %s for %s",
                generation,
                blob_id,
                exc_info=True,
            )

    def _require_reference_assignment(
        self, blob_id: str, ref_key: str, assignment_id: str, generation: Optional[str]
    ):
        """Revalidate the exact reference immediately before attempt completion."""
        metadata, _ = self._read_metadata(blob_id)
        reference = metadata["references"].get(ref_key)
        if (
            metadata["state"] != "active"
            or not isinstance(reference, dict)
            or reference.get("assignment_id") != assignment_id
            or metadata["generation"] != generation
        ):
            raise BlobUploadConflictError(
                "Reference assignment or generation changed before completion"
            )

    def _adopt_reference_with_retry(
        self, blob_id: str, space_id: str, uploaded_by: str,
        expected_assignment_id: str, max_size: int,
    ):
        """Finish an existing attempt reference without ever creating one."""
        ref_key = self._get_reference_key(space_id, uploaded_by)
        for attempt in range(1, self._MAX_RETRIES + 1):
            metadata, _ = self._read_metadata(blob_id)
            reference = metadata["references"].get(ref_key)
            if metadata["state"] != "active" or reference is None:
                raise BlobUploadConflictError(
                    "Reference disappeared during recovery; refusing to create it"
                )
            if not isinstance(reference, dict) or reference.get("assignment_id") != expected_assignment_id:
                raise BlobUploadConflictError(
                    "Reference assignment changed during recovery; refusing to adopt it"
                )
            generation = metadata["generation"]
            try:
                canonical = self._verify_canonical_for_recovery(
                    blob_id, max_size, generation
                )
            except _MetadataConflict:
                if attempt == self._MAX_RETRIES:
                    break
                self._backoff(attempt)
                continue
            if canonical is None:
                raise BlobUploadConflictError("Recovery canonical object is missing")
            return canonical, expected_assignment_id, generation
        raise BlobUploadConflictError("Reference recovery did not converge")

    def add_blob(self, blob_id: str, data: bytes, space_id: str, uploaded_by: str) -> None:
        """Store content and conditionally add a reference."""
        self._validate_blob_id(blob_id)
        self._validate_content_id(blob_id, data)
        self._validate_component(space_id, "space_id")
        self._validate_component(uploaded_by, "uploaded_by")

        def ensure_content(force=False, generation=None):
            content_key = self._get_content_key(blob_id, generation)
            if not force:
                head = self._head(content_key, checksum=True)
                if head is not None:
                    return head
            self._put_content(blob_id, data, generation=generation)
            head = self._head(content_key, checksum=True)
            if head is None:
                raise BlobUploadConflictError("Canonical content disappeared after upload")
            return head

        self._add_reference_with_retry(
            blob_id, space_id, uploaded_by, ensure_content, force_content=False
        )

    def get_blob(self, blob_id: str) -> Optional[bytes]:
        metadata, _ = self._read_metadata(blob_id)
        if metadata["state"] != "active":
            return None
        content_key = self._get_content_key(blob_id, metadata["generation"])
        try:
            response = self.s3_client.get_object(
                Bucket=self.bucket_name, Key=content_key
            )
            return response["Body"].read()
        except self.ClientError as e:
            if self._is_missing(e):
                return None
            raise

    def get_blob_metadata(self, blob_id: str) -> Optional[BlobMetadata]:
        metadata, _ = self._read_metadata(blob_id)
        if metadata["state"] != "active":
            return None
        references = [
            BlobReference(
                space_id=ref_data["space_id"],
                uploaded_by=ref_data["uploaded_by"],
                uploaded_at=ref_data["uploaded_at"],
            )
            for ref_data in metadata["references"].values()
        ]
        return BlobMetadata(references=references) if references else None

    def get_blob_deletion_metadata(self, blob_id: str) -> Optional[BlobMetadata]:
        """Return retained references only while deletion is in progress."""
        metadata, _ = self._read_metadata(blob_id)
        if metadata["state"] != "deleting":
            return None
        references = [
            BlobReference(
                space_id=ref_data["space_id"],
                uploaded_by=ref_data["uploaded_by"],
                uploaded_at=ref_data["uploaded_at"],
            )
            for ref_data in metadata["references"].values()
        ]
        return BlobMetadata(references=references) if references else None

    def remove_blob_reference(self, blob_id: str, space_id: str, uploaded_by: str) -> bool:
        """Remove only the generation and assignment originally observed."""
        ref_key = self._get_reference_key(space_id, uploaded_by)
        observed = False
        original_generation = None
        original_assignment = None
        original_uploaded_at = None
        original_metadata_etag = None
        for attempt in range(1, self._MAX_RETRIES + 1):
            try:
                metadata, etag = self._read_metadata(blob_id)
                state = metadata["state"]
                generation = metadata["generation"]
                reference = metadata["references"].get(ref_key)
                if not observed:
                    observed = True
                    original_generation = generation
                    if isinstance(reference, dict):
                        original_assignment = reference.get("assignment_id")
                        original_uploaded_at = reference.get("uploaded_at")
                        if original_assignment is None:
                            # Legacy identity is pinned to the exact metadata
                            # version, avoiding any upgrade/reset window.
                            original_metadata_etag = etag
                elif generation != original_generation:
                    raise BlobUploadConflictError(
                        "Blob generation changed during removal; refusing to delete it"
                    )
                if original_metadata_etag is not None and etag != original_metadata_etag:
                    raise BlobUploadConflictError(
                        "Legacy reference metadata changed during removal"
                    )

                content_key = self._get_content_key(blob_id, generation)
                if state in ("missing", "deleted"):
                    return False
                if state == "deleting":
                    self.s3_client.delete_object(Bucket=self.bucket_name, Key=content_key)
                    self._write_metadata(
                        blob_id, "deleted", {}, etag=etag, generation=generation
                    )
                    return True

                references = dict(metadata["references"])
                if reference is None:
                    return False
                if not isinstance(reference, dict):
                    raise BlobUploadConflictError("Invalid blob reference entry")
                if original_assignment is not None and reference.get("assignment_id") != original_assignment:
                    raise BlobUploadConflictError(
                        "Reference assignment changed during removal"
                    )
                if original_uploaded_at is not None and reference.get("uploaded_at") != original_uploaded_at:
                    raise BlobUploadConflictError(
                        "Reference was re-created during removal"
                    )
                deleting_references = dict(references)
                del references[ref_key]
                if references:
                    self._write_metadata(
                        blob_id, "active", references, etag=etag, generation=generation
                    )
                    return False

                deleting_etag = self._write_metadata(
                    blob_id, "deleting", deleting_references, etag=etag, generation=generation
                )
                self.s3_client.delete_object(Bucket=self.bucket_name, Key=content_key)
                self._write_metadata(
                    blob_id, "deleted", {}, etag=deleting_etag, generation=generation
                )
                return True
            except _MetadataConflict:
                if attempt == self._MAX_RETRIES:
                    break
                self._backoff(attempt)
        raise BlobUploadConflictError("Blob reference removal did not converge")

    def delete_blob(self, blob_id: str) -> bool:
        """Admin deletion, scoped to the generation and metadata version first observed."""
        observed = False
        original_generation = None
        original_metadata_etag = None
        for attempt in range(1, self._MAX_RETRIES + 1):
            try:
                metadata, etag = self._read_metadata(blob_id)
                state = metadata["state"]
                generation = metadata["generation"]
                if not observed:
                    observed = True
                    original_generation = generation
                    original_metadata_etag = etag
                elif (
                    generation != original_generation
                    or etag != original_metadata_etag
                ):
                    raise BlobUploadConflictError(
                        "Blob changed during administrative deletion; refusing to rebase it"
                    )

                content_key = self._get_content_key(blob_id, generation)
                content = self._head(content_key)
                if state in ("missing", "deleted") and content is None:
                    return False
                if state != "deleting":
                    etag = self._write_metadata(
                        blob_id,
                        "deleting",
                        metadata["references"],
                        etag=etag,
                        if_none=state == "missing",
                        generation=generation,
                    )
                    # Our own transition is part of the operation, not a
                    # concurrent modification that should invalidate it.
                    original_metadata_etag = etag
                self.s3_client.delete_object(Bucket=self.bucket_name, Key=content_key)
                self._write_metadata(
                    blob_id, "deleted", {}, etag=etag, generation=generation
                )
                return True
            except _MetadataConflict:
                if attempt == self._MAX_RETRIES:
                    break
                self._backoff(attempt)
        raise BlobUploadConflictError("Administrative blob deletion did not converge")

    # ------------------------------------------------------------------
    # Pending attempts and verified staging
    # ------------------------------------------------------------------

    def create_upload_attempt(
        self, blob_id: str, space_id: str, uploaded_by: str, max_size: int
    ) -> Optional[dict]:
        """Create a pending record and presigned POST, without a blob reference."""
        if not self.presigned_post_size_enforced:
            return None
        self._validate_upload_blob_id(blob_id)
        self._validate_component(space_id, "space_id")
        self._validate_component(uploaded_by, "uploaded_by")
        self._validate_max_size(max_size)
        if (
            isinstance(self.presigned_url_expiration, bool)
            or not isinstance(self.presigned_url_expiration, int)
            or self.presigned_url_expiration <= 0
        ):
            raise BlobUploadIntegrityError("presigned_url_expiration must be a positive integer")

        now = int(time.time() * 1000)
        metadata, _ = self._read_metadata(blob_id)
        observed_reference = metadata["references"].get(
            self._get_reference_key(space_id, uploaded_by)
        )
        observed_assignment = (
            observed_reference.get("assignment_id")
            if isinstance(observed_reference, dict) else None
        )
        for _ in range(3):
            upload_id = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
            attempt_key = self._get_attempt_key(upload_id)
            record = {
                "version": 1,
                "state": "pending",
                "space_id": space_id,
                "uploaded_by": uploaded_by,
                "blob_id": blob_id,
                "assignment_id": self._new_assignment_id(),
                "observed_reference": metadata["state"] == "active" and observed_reference is not None,
                "observed_assignment_id": observed_assignment,
                "observed_generation": metadata["generation"],
                "issued_at": now,
                "expires_at": now + self.presigned_url_expiration * 1000,
            }
            try:
                self._put_json(attempt_key, record, if_none=True)
                break
            except _MetadataConflict:
                continue  # extraordinarily unlikely random-ID collision
        else:
            raise BlobUploadConflictError("Could not allocate a unique upload attempt")

        staging_key = self._get_staging_key(blob_id, space_id, uploaded_by, upload_id)
        checksum = self._expected_checksum(blob_id)
        try:
            form = self.presigned_client.generate_presigned_post(
                Bucket=self.bucket_name,
                Key=staging_key,
                Fields={
                    "Content-Type": "application/octet-stream",
                    "x-amz-checksum-sha256": checksum,
                    "success_action_status": "201",
                },
                Conditions=[
                    {"Content-Type": "application/octet-stream"},
                    {"x-amz-checksum-sha256": checksum},
                    ["content-length-range", 0, max_size],
                    {"success_action_status": "201"},
                ],
                ExpiresIn=self.presigned_url_expiration,
            )
        except Exception:
            try:
                self.s3_client.delete_object(Bucket=self.bucket_name, Key=attempt_key)
            except Exception:
                logger.warning("Could not roll back attempt record %s", attempt_key, exc_info=True)
            raise

        return {
            "blob_id": blob_id,
            "upload_id": upload_id,
            "upload_url": form["url"],
            "upload_fields": form["fields"],
        }

    def _read_attempt(self, blob_id: str, space_id: str, uploaded_by: str, upload_id: str):
        record, etag = self._get_json(self._get_attempt_key(upload_id))
        if record is None:
            raise BlobUploadNotFoundError("Unknown upload attempt")
        valid_times = all(
            not isinstance(record.get(field), bool)
            and isinstance(record.get(field), int)
            for field in ("issued_at", "expires_at")
        )
        valid_assignment = (
            isinstance(record.get("assignment_id"), str)
            and bool(record.get("assignment_id"))
        )
        observed_assignment = record.get("observed_assignment_id")
        observed_generation = record.get("observed_generation")
        valid_observed = (
            isinstance(record.get("observed_reference"), bool)
            and (
                observed_assignment is None
                or (isinstance(observed_assignment, str) and bool(observed_assignment))
            )
            and (
                observed_generation is None
                or (
                    isinstance(observed_generation, str)
                    and re.fullmatch(r"[a-f0-9]{32}", observed_generation)
                )
            )
            and (
                record.get("observed_reference")
                or observed_assignment is None
            )
        )
        if (
            record.get("version") != 1
            or record.get("state") not in ("pending", "completed")
            or not valid_assignment
            or not valid_observed
            or record.get("space_id") != space_id
            or record.get("uploaded_by") != uploaded_by
            or record.get("blob_id") != blob_id
            or not valid_times
            or record["expires_at"] < record["issued_at"]
        ):
            raise BlobUploadIntegrityError("Invalid or mismatched upload attempt")
        return record, etag

    def _hash_verified_object(
        self, blob_id: str, object_key: str, max_size: int, description: str = "Staging"
    ) -> tuple[str, int]:
        """Stream an object's hash without retaining its bytes; return ETag and size."""
        try:
            response = self.s3_client.get_object(Bucket=self.bucket_name, Key=object_key)
            body = response["Body"]
            size = 0
            hasher = hashlib.sha256()
            for chunk in body.iter_chunks(1024 * 1024):
                size += len(chunk)
                if size > max_size:
                    raise BlobUploadTooLargeError(f"{description} blob exceeds max_size")
                hasher.update(chunk)
            etag = response.get("ETag")
        except self.ClientError as e:
            if self._is_missing(e):
                raise BlobUploadNotFoundError(f"{description} object not found") from e
            raise
        if not etag:
            raise BlobUploadIntegrityError(f"{description} object has no ETag for guarded copy")
        if hasher.digest() != extract_hash(blob_id):
            raise BlobUploadIntegrityError(f"{description} content does not match blob_id")
        return etag, size

    def _verify_staging(self, blob_id: str, staging_key: str, max_size: int):
        head = self._head(staging_key, checksum=True)
        if head is None:
            raise BlobUploadNotFoundError("Staging object not found")
        size = head.get("ContentLength")
        if not isinstance(size, int) or size > max_size:
            raise BlobUploadTooLargeError("Staged blob exceeds max_size")
        claimed = head.get("ChecksumSHA256")
        if claimed is None or not self.presigned_post_checksum_enforced:
            # Unless payload enforcement was explicitly verified, hash the
            # actual bytes even when a checksum claim is present.
            etag, _ = self._hash_verified_object(
                blob_id, staging_key, max_size, description="Staging"
            )
            return head, etag
        try:
            claimed_bytes = base64.b64decode(claimed, validate=True)
        except Exception as e:
            raise BlobUploadIntegrityError("Malformed staging ChecksumSHA256") from e
        if claimed_bytes != extract_hash(blob_id):
            raise BlobUploadIntegrityError("Staging checksum does not match blob_id")
        return head, None

    def _promote_staging(
        self, blob_id: str, staging_key: str, max_size: int, generation: Optional[str],
        verification=None,
    ) -> dict:
        staging_head, fallback_etag = verification or self._verify_staging(
            blob_id, staging_key, max_size
        )
        canonical_key = self._get_content_key(blob_id, generation)
        source_etag = fallback_etag or staging_head["ETag"]
        try:
            # The source ETag comes from the same GET whose chunks were hashed
            # on the fallback path, or from HEAD on the verified fast path.
            self.s3_client.copy_object(
                Bucket=self.bucket_name,
                Key=canonical_key,
                CopySource={"Bucket": self.bucket_name, "Key": staging_key},
                CopySourceIfMatch=source_etag,
                ChecksumAlgorithm="SHA256",
            )
        except self.ClientError as e:
            if self._is_conflict(e):
                raise _MetadataConflict() from e
            raise

        canonical = self._head(canonical_key, checksum=True)
        expected = self._expected_checksum(blob_id)
        if (
            canonical is None
            or canonical.get("ContentLength") != staging_head.get("ContentLength")
            or (
                canonical.get("ChecksumSHA256") is not None
                and canonical.get("ChecksumSHA256") != expected
            )
        ):
            raise BlobUploadIntegrityError("Canonical object failed post-copy verification")
        # A missing destination checksum is acceptable here: the source bytes
        # were hashed and the copy was guarded by that exact source ETag.
        return canonical

    def _verify_or_promote_staging(
        self, blob_id: str, staging_key: str, max_size: int, generation: Optional[str]
    ) -> dict:
        """Verify staging always, but copy only when canonical content is missing."""
        verification = self._verify_staging(blob_id, staging_key, max_size)
        content_key = self._get_content_key(blob_id, generation)
        if self._head(content_key, checksum=True) is not None:
            canonical = self._verify_canonical_for_recovery(blob_id, max_size, generation)
            if canonical is None:
                raise _MetadataConflict()
            return canonical
        return self._promote_staging(
            blob_id, staging_key, max_size, generation, verification=verification
        )

    def _verify_canonical_for_recovery(
        self, blob_id: str, max_size: int, generation: Optional[str]
    ) -> Optional[dict]:
        """Verify canonical size/hash before recovering a pending attempt."""
        canonical_key = self._get_content_key(blob_id, generation)
        canonical = self._head(canonical_key, checksum=True)
        if canonical is None:
            return None
        size = canonical.get("ContentLength")
        if not isinstance(size, int) or not 0 <= size <= max_size:
            raise BlobUploadTooLargeError("Canonical blob exceeds max_size")
        claimed = canonical.get("ChecksumSHA256")
        if claimed is None:
            _, hashed_size = self._hash_verified_object(
                blob_id, canonical_key, max_size, description="Canonical"
            )
            canonical["ContentLength"] = hashed_size
            canonical["ChecksumSHA256"] = self._expected_checksum(blob_id)
            return canonical
        try:
            claimed_bytes = base64.b64decode(claimed, validate=True)
        except Exception as e:
            raise BlobUploadIntegrityError("Malformed canonical ChecksumSHA256") from e
        if claimed_bytes != extract_hash(blob_id):
            raise BlobUploadIntegrityError("Canonical checksum does not match blob_id")
        return canonical

    def _cleanup_staging(self, staging_key: str):
        try:
            self.s3_client.delete_object(Bucket=self.bucket_name, Key=staging_key)
        except Exception:
            # Lifecycle cleanup is the backstop. A later repeat can retry this.
            logger.warning("Could not delete staging object %s", staging_key, exc_info=True)

    def _complete_once(
        self, blob_id: str, space_id: str, uploaded_by: str, upload_id: str, max_size: int
    ) -> dict:
        attempt, attempt_etag = self._read_attempt(
            blob_id, space_id, uploaded_by, upload_id
        )
        metadata, _ = self._read_metadata(blob_id)
        ref_key = self._get_reference_key(space_id, uploaded_by)
        reference = metadata["references"].get(ref_key)
        reference_exists = metadata["state"] == "active" and reference is not None
        reference_assignment = (
            reference.get("assignment_id") if isinstance(reference, dict) else None
        )
        staging_key = self._get_staging_key(blob_id, space_id, uploaded_by, upload_id)
        canonical_key = self._get_content_key(blob_id, metadata["generation"])

        def check_attempt_expiry():
            if int(time.time() * 1000) > attempt["expires_at"]:
                raise BlobUploadExpiredError("Upload attempt has expired")

        if attempt["state"] == "completed":
            self._cleanup_staging(staging_key)
            if (
                not reference_exists
                or not attempt.get("assignment_id")
                or attempt.get("assignment_id") != reference_assignment
            ):
                raise BlobUploadConflictError(
                    "Completed upload's reference assignment is absent or changed; refusing to recreate it"
                )
            canonical = self._head(canonical_key, checksum=True)
            if canonical is None:
                raise BlobUploadConflictError("Completed upload's canonical object is missing")
            return {"blob_id": blob_id, "size": canonical["ContentLength"]}

        if reference_exists:
            if reference_assignment == attempt["assignment_id"]:
                # Crash recovery is adopt-only for the attempt's own reference.
                canonical, assignment_id, recovery_generation = self._adopt_reference_with_retry(
                    blob_id,
                    space_id,
                    uploaded_by,
                    attempt["assignment_id"],
                    max_size,
                )
            elif (
                attempt["observed_reference"]
                and attempt["observed_assignment_id"] is not None
                and reference_assignment == attempt["observed_assignment_id"]
                and metadata["generation"] == attempt["observed_generation"]
            ):
                # Sequential dedup may adopt the assignment that existed at
                # initiation, but only after fresh staging proof. Any removal
                # or re-add changes the assignment/generation and fails below.
                check_attempt_expiry()
                canonical = self._verify_or_promote_staging(
                    blob_id, staging_key, max_size, metadata["generation"]
                )
                # Promotion may cross the expiry boundary; dedup must still
                # be unexpired at the commit, not only when it began.
                check_attempt_expiry()
                assignment_id = reference_assignment
                recovery_generation = metadata["generation"]
            else:
                raise BlobUploadConflictError(
                    "Reference assignment changed during recovery; refusing to adopt it"
                )
            self._require_reference_assignment(
                blob_id, ref_key, assignment_id, recovery_generation
            )
            completed = dict(attempt)
            completed["state"] = "completed"
            completed["assignment_id"] = assignment_id
            self._put_json(
                self._get_attempt_key(upload_id), completed, etag=attempt_etag
            )
            self._cleanup_staging(staging_key)
            return {"blob_id": blob_id, "size": canonical["ContentLength"]}

        if int(time.time() * 1000) > attempt["expires_at"]:
            raise BlobUploadExpiredError("Upload attempt has expired")

        def ensure_content(force=False, generation=None):
            return self._verify_or_promote_staging(
                blob_id, staging_key, max_size, generation
            )

        canonical, assignment_id, generation = self._add_reference_with_retry(
            blob_id,
            space_id,
            uploaded_by,
            ensure_content,
            force_content=False,
            before_commit=check_attempt_expiry,
            expected_assignment_id=attempt["assignment_id"],
        )
        # This also covers a reference that appeared concurrently while the
        # add was retrying: no pending attempt becomes completed without a
        # fresh canonical size/hash verification.
        canonical = self._verify_canonical_for_recovery(blob_id, max_size, generation)
        if canonical is None:
            raise _MetadataConflict()
        self._require_reference_assignment(blob_id, ref_key, assignment_id, generation)
        completed = dict(attempt)
        completed["state"] = "completed"
        completed["assignment_id"] = assignment_id
        self._put_json(
            self._get_attempt_key(upload_id), completed, etag=attempt_etag
        )
        self._cleanup_staging(staging_key)
        return {"blob_id": blob_id, "size": canonical["ContentLength"]}

    def complete_upload_attempt(
        self,
        blob_id: str,
        space_id: str,
        uploaded_by: str,
        upload_id: str,
        max_size: int,
    ) -> dict:
        """Verify staging, promote content, and commit reference/attempt state."""
        self._validate_upload_blob_id(blob_id)
        self._validate_component(space_id, "space_id")
        self._validate_component(uploaded_by, "uploaded_by")
        self._validate_upload_id(upload_id)
        self._validate_max_size(max_size)
        for attempt in range(1, self._MAX_RETRIES + 1):
            try:
                return self._complete_once(
                    blob_id, space_id, uploaded_by, upload_id, max_size
                )
            except BlobUploadNotFoundError:
                # A concurrent winner may have committed and removed staging
                # after this attempt read its initial state. Re-read reference
                # state so repeat/recovery rules run instead of failing blindly.
                metadata, _ = self._read_metadata(blob_id)
                reference = metadata["references"].get(
                    self._get_reference_key(space_id, uploaded_by)
                )
                if metadata["state"] == "active" and reference is not None:
                    if attempt == self._MAX_RETRIES:
                        break
                    self._backoff(attempt)
                    continue
                raise
            except _MetadataConflict:
                if attempt == self._MAX_RETRIES:
                    break
                self._backoff(attempt)
        raise BlobUploadConflictError("Upload completion did not converge")

    # ------------------------------------------------------------------
    # Downloads
    # ------------------------------------------------------------------

    def get_download_url(self, blob_id: str) -> Optional[str]:
        metadata, _ = self._read_metadata(blob_id)
        if metadata["state"] != "active":
            return None
        content_key = self._get_content_key(blob_id, metadata["generation"])
        if self._head(content_key) is None:
            return None
        return self.presigned_client.generate_presigned_url(
            ClientMethod="get_object",
            Params={"Bucket": self.bucket_name, "Key": content_key},
            ExpiresIn=self.presigned_url_expiration,
        )
