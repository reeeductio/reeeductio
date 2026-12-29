# Review of the M8 implementation

Reviewed: the uncommitted working copy on branch `security-audit-2026-11`, 2026-12-28, against `docs-internal/M8_DESIGN.md` and `docs-internal/M8_DESIGN_REVIEW.md`.

## Summary

There is no longer a way to attach a blob without uploading it. Every path that creates a reference first requires a staging object that the backend has verified, and the cross-space attack fails.

The design review's four must-fix items are all addressed:

- Upload attempts are stored server-side instead of being HMAC'd IDs.
- A `deleting`/`deleted` tombstone sequence with per-generation content keys handles the last-reference race.
- Completion skips the use-count check.
- Legacy canonical objects without a stored checksum are handled.

The SDKs check the server's form fields and build the completion path locally, as the design review asked.

Items 1 and 2 below should be fixed before M8 is marked done.

### Test run for this review

`tests/test_containment_m8.py`, `tests/test_s3_blob_storage.py` and `tests/test_audit_2026_11.py`: 99 passed, 46 skipped. All 46 skipped tests are the real-MinIO tests ("S3 emulator not available"), so the race and tombstone tests were not exercised in this run. The SDK suites and e2e were not run.

## Findings

### 1. The fallback path holds whole blobs in backend memory (Medium)

`backend/s3_blob_store.py`: `_read_verified_bytes` (lines 785–806), `_promote_staging` (lines 829–833), `_verify_canonical_for_recovery`.

This path runs whenever `presigned_post_checksum_enforced` is false, which is the default.

- `_read_verified_bytes` keeps the whole staging object in a `bytearray` and then copies it with `bytes(data)`. That is about twice `max_blob_size` per completion, and `max_blob_size` may be up to 5 GiB.
- `_promote_staging` then writes the blob back to S3 from memory.
- `_verify_canonical_for_recovery` buffers the same way.
- Users have no limit on attempts, so one member can complete many 100 MB uploads at once and exhaust backend memory.

**Fix:** hash while streaming without keeping the bytes. Then call `CopyObject` with `CopySourceIfMatch` set to the ETag from that `GetObject`, which ties the copy to the bytes that were hashed. Recovery only needs the hash, not the data.

### 2. One failed delete leaves a blob stuck in `deleting` (Medium/Low)

`backend/s3_blob_store.py`: `remove_blob_reference` (lines 567–574) and `_add_reference_with_retry` (lines 352–353).

`remove_blob_reference` writes `deleting`, then calls `delete_object`, then writes `deleted`. If anything fails in between (a transient S3 error, not just a crash), the exception escapes and the state stays `deleting`. After that:

- Every add treats `deleting` as a conflict and gives up after 50 retries, which takes about 1.3 seconds.
- A member's delete gets "Blob not found", because `get_blob_metadata` returns `None` for any state other than `active` (`Space.delete_blob`).

Only `admin_delete_blob` can recover it. Blob IDs are content hashes, so until then that exact content can't be uploaded to any space. The design doc doesn't list this residual.

**Fix:** when an adder sees `deleting`, it should finish the deletion itself: delete that generation's content key, CAS to `deleted`, then go on as normal. That is safe because `deleting` never has references, and the `deleting` branch of `remove_blob_reference` already does exactly this.

### 3. Two simultaneous uploads of the same blob by one member: one fails for good (Low; may be intended)

`backend/s3_blob_store.py`: `_complete_once` (lines 901–924).

Say attempts A and B by the same member are both started before either completes, and A completes first. B then finds a reference with an assignment that is neither its own nor the one it observed at start, so it gets a 409 on every retry. Both SDKs used to treat 409 as success and no longer do. So, for example, two tabs uploading the same file means one of them reports an error.

The design restricts adoption on purpose, but the restriction doesn't look necessary. B has just proved it holds the bytes, and the reference is per (space, member) anyway, so adopting any active reference for the same member is safe. Nothing gets created or brought back.

**Fix:** let a completion with fresh, unexpired staging proof adopt any active reference for the same (space, member). If the strict rule stays, document that this SDK error is expected.

### 4. Completion overwrites live content it doesn't need to touch (Low)

`backend/s3_blob_store.py`: `_add_reference_with_retry` (lines 372–376) and the dedup branch of `_complete_once` (lines 913–915).

On the new-reference and dedup paths, completion copies staging onto the live generation's content key even when that content already exists. That is a needless write. If a remover deletes the content during the copy, the copy re-creates an object under `blobs/*.objects/`. The staging lifecycle rule doesn't cover that prefix, so the object stays until an operator removes it.

**Fix:** still verify staging, but only copy when the canonical object is missing.

## Nits

- `_warn_if_staging_lifecycle_missing` doesn't recognise rules written as `Filter.And.Prefix`, or narrower rules such as `staging/attempts/`. It may warn when cleanup is in fact set up, or miss a gap.
- Nothing checks `presigned_url_expiration` against the lifecycle period. If it is set above a one-day rule, attempt records can expire while their attempts are still valid. That fails safe but will confuse users.
