# M8 design — verified presigned S3 uploads

Status: implemented and verified on pinned MinIO on 2026-12-28 within the documented scope, including with repository-locked boto3/botocore 1.42.18. Backend, both SDKs, and live Compose e2e pass. AWS/external S3 has not been tested. This document records the protocol, evidence, and residual limits; M8 is fixed only within that scope.

## 1. Goal and non-goals

Audit finding M8 has three parts:

1. Requesting a presigned S3 upload URL currently adds a space/member reference before any bytes are uploaded. A member who knows a blob ID from another space can attach that blob without uploading it.
2. `server.max_blob_size` is not enforced for presigned uploads.
3. S3 reference metadata is updated with an unconditional JSON read/modify/write, so concurrent updates can be lost.

**Goal:** preserve direct-to-S3 uploads while ensuring that a reference is created only after the backend verifies an upload attempt belonging to that space, member, and blob ID; enforce the size limit in S3; and prevent concurrent reference updates from being silently lost.

**Non-goals:**

- defending against a malicious backend or S3 service creating references itself;
- changing the high-level Python or TypeScript blob-upload APIs;
- changing direct filesystem/SQLite uploads or presigned downloads;
- providing trusted wall-clock expiry or a new defense against server–user collusion;
- making the copy, reference update, attempt update, and staging delete one atomic multi-object transaction;
- repairing references created by the old eager-reference bug; or
- claiming protection against blob omission/replacement on download. The existing SDK content-hash checks remain the client-side download guarantee.

## 2. Why a simple completion callback is insufficient

Adding a client-called completion endpoint for the existing canonical `blobs/{blob_id}` key does not close the original attack. A malicious member could request an upload attempt for a known blob ID, call completion without uploading, and pass an object-exists/checksum check because another space already uploaded that object.

Requiring an `upload_id` does not help by itself: the member can request an ID and then call completion without using the corresponding URL. The completion proof must be bound to a **specific backend-recorded upload attempt**. The selected design uses a pending attempt record and a unique staging object.

Disabling presigned uploads and sending all bytes through the backend remains the simpler alternative. It was not selected because this design preserves direct-to-S3 uploads.

## 3. Selected upload protocol

### 3.1 Initiate

Presigned initiation is metadata-only:

```text
POST /spaces/{space_id}/blobs/{blob_id}/uploads
```

Direct `PUT /spaces/{space_id}/blobs/{blob_id}` remains the direct-upload path.
Presigned attempts require `presigned_post_size_enforced=true`; otherwise the
initiation route returns `409 DIRECT_UPLOAD_REQUIRED` and SDKs use direct PUT.
The flag defaults to false so an unverified store cannot receive staging uploads.
For an enabled S3-backed store, the backend:

1. Authenticates the member and checks active membership, current tool expiry, and `create` permission on `blobs/{blob_id}`.
2. Applies both phases of the tool write gate—access/expiry and use-limit—and reserves one tool use, if applicable.
3. Generates a strict, canonical base64url upload ID containing 32 random bytes. The ID contains no client-supplied timestamp or authorization data.
4. Conditionally creates a small **pending attempt record** under the staging prefix. The backend-written record contains the space, member, blob ID, issuance time, expiry, `pending` state, a fresh attempt `assignment_id`, and the currently observed reference assignment/content generation (if any). This record is not a blob reference and is never consulted by download authorization.
5. Derives the staging object key entirely on the backend:
   ```text
   staging/objects/{space_id}/{member_id}/{upload_id}/{blob_id}
   ```
   The attempt record lives separately at `staging/attempts/{upload_id}.json`.
6. Returns a presigned **POST** URL and its form fields. The policy contains the exact staging key, required content type, expected SHA-256 checksum derived from `blob_id`, `content-length-range` from zero through `server.max_blob_size`, and the configured expiration.
7. Does **not** add a canonical blob reference.

The `201` response contains `blob_id`, `upload_url`, `upload_id`, and `upload_fields`; the initiation request has no body. If attempt-record or URL generation fails, the backend releases the reserved tool use and removes or abandons the attempt record.

A pending attempt record was selected over a stateless HMAC ID because it also gives an explicit completed state for repeat-completion rules. It avoids introducing another shared signing key and makes unknown IDs and server-selected expiry directly checkable. Attempt records and staging objects share a lifecycle prefix.

### 3.2 Upload to staging

The SDK uploads the bytes directly to S3 with a multipart POST using the returned fields. It does not send the backend's authorization header to S3. The existing HTTPS rule for presigned URLs remains; plain HTTP is allowed only for the existing local-development hosts.

Before constructing the form, each SDK:

- rejects case-insensitive server fields named `file` or `success_action_redirect`;
- requires any server-supplied `success_action_status` to equal the single expected value, then sets that value itself; and
- adds the `file` part itself, last, so server fields cannot replace it.

S3 must enforce the size policy before initiation is enabled; a completion-time size check alone is not sufficient because oversized bytes would already have consumed staging storage. Checksum metadata is used on the fast path only when `presigned_post_checksum_enforced=true`; otherwise completion always streams and hashes the bytes.

Browser deployments require bucket CORS rules allowing cross-origin POST and the relevant form fields. Wildcard-origin MinIO e2e configuration does not prove that a production CORS configuration is correct.

### 3.3 Complete

After S3 accepts the upload, the SDK calls:

```text
POST /spaces/{space_id}/blobs/{blob_id}/uploads/{upload_id}/complete
```

The SDK constructs this backend path locally; it does not follow a server-supplied completion URL with its JWT.

The backend performs these steps:

1. Authenticates the member and re-checks active membership, current tool expiry, and `create` permission. The tool gate is split into an **access/expiry phase** and a **use-limit/reservation phase**. Completion uses only the access/expiry phase and does not inspect or reserve another use. Direct upload and URL initiation use both phases.
2. Validates the upload ID's strict format before constructing any S3 key, then reads its attempt record. An unknown ID, malformed record, or space/member/blob mismatch fails closed. Expiry comes from the backend-written record, not from the client.
3. Applies the repeat/recovery rules in section 3.5 before attempting a new reference.
4. For a new completion, requires a `pending`, unexpired attempt and calls `HeadObject` with `ChecksumMode=ENABLED` on the staging object. It requires an acceptable `ContentLength` and an exact `ChecksumSHA256` match for the hash derived from `blob_id` when checksum enforcement was verified, using the fallback in section 3.4 otherwise.
5. Copies the staging object to the current immutable generation key, `blobs/{blob_id}.objects/{generation}`, with `CopySourceIfMatch` set to the ETag returned by that `HEAD`, and requests `ChecksumAlgorithm=SHA256` on the destination. Legacy `blobs/{blob_id}` objects remain readable. The source guard closes the check/copy window; a stale source causes a fresh `HEAD` and retry. The presigned POST may be reused until it expires, so every retry revalidates the current staging object.
6. Always performs this verified copy for a new completion, even if a canonical object already exists. This avoids trusting a legacy canonical object that lacks a stored checksum. Direct `add_blob` writes are also changed to store SHA-256 checksums from now on.
7. Adds the space/member reference through the tombstone-aware metadata path in section 5.
8. Re-reads the reference and requires its `assignment_id` and content generation to match the values being completed, then conditionally marks the attempt record `completed` and deletes the staging object. A crash after reference creation but before the attempt update is recovered by the pending-plus-existing-reference rule below.
9. Returns `{blob_id, size}`. The SDK checks these against its locally computed ID and size, preserving H3.

### 3.4 Checksum verification and fallback

On the fast path, `HeadObject` uses `ChecksumMode=ENABLED`; AWS does not necessarily return `ChecksumSHA256` without it. For a single-part upload with a SHA-256 checksum, S3 can then return both `ContentLength` and `ChecksumSHA256`. This is a stored, upload-validated checksum, not a fresh hash computed when `HEAD` is called. ETag is never accepted as a content hash.

The compatibility spike must prove that **the correct checksum field accompanied by different bytes is rejected**. Merely rejecting a wrong checksum field could mean that S3 records the claim without validating the payload. Runtime behavior is explicit configuration, not an assumption based on the presence of metadata:

- `presigned_post_size_enforced` defaults to false. It must be set true only after an oversize canary is rejected; otherwise initiation returns `DIRECT_UPLOAD_REQUIRED`.
- `presigned_post_checksum_enforced` defaults to false. It must be set true only after different bytes with the correct checksum field are rejected. When false, completion streams and hashes even if `ChecksumSHA256` is present.

If POST checksum enforcement or checksum metadata is unavailable, completion streams the staging object in bounded chunks and computes SHA-256 without retaining the blob. The `GetObject` ETag from that same read guards `CopyObject`, so the copied bytes are the bytes that were hashed. Existing canonical content is verified rather than overwritten; copying happens only when canonical content is missing. Clients still upload directly to S3, and the fallback does not write blob bytes back through the backend.

If the POST policy does not enforce `content-length-range`, presigned initiation is disabled for that store and clients must use direct upload. The design must not silently accept a temporary-storage size-limit residual and still claim this M8 goal is met.

### 3.5 Repeat completion and crash recovery

Repeat behavior is explicit:

- After the normal authentication/authorization checks, a `completed` attempt with the exact active `(space, member)` reference, a matching per-reference `assignment_id`, and an existing object in the current content generation returns that object's size. Staging is not required and no tool use is consumed.
- A `completed` attempt whose reference was removed, or whose `assignment_id` changed through a later remove/re-add, is refused. It never adds the reference back, even if a staging object remains.
- A `pending` attempt whose own `assignment_id` already exists represents a crash after reference creation but before the attempt update. Recovery is **adopt-only**: it verifies the canonical object and assignment, and can never create a missing reference or adopt a different/newer assignment.
- Sequential dedup may adopt an assignment different from the attempt's own only when that exact assignment and generation were observed at initiation, the attempt is unexpired, and fresh staging proof is verified. Expiry is checked both before and after promotion. A removal or re-add changes the assignment/generation and is refused. Every completion revalidates assignment and generation immediately before marking the attempt completed.
- A `pending` attempt without the reference may create it only while unexpired and after all staging checks succeed. Two simultaneous first uploads by one member can therefore produce an intentional 409 for the loser; a fresh attempt observes the winner and succeeds through normal dedup. The strict rule is retained rather than allowing stale adoption.
- Attempt expiry prevents a **new** reference; it does not turn an already-completed, still-referenced upload into a new write.
- Attempt records eventually expire under the staging lifecycle rule. Once the record is gone, a repeat fails safely rather than recreating anything. Idempotent success is therefore guaranteed only during attempt-record retention.

## 4. Authorization, expiry, storage, and migration semantics

- A use-limited tool pays once at URL issuance. Abandoned attempts still consume that use; cancellation/refunds would require separate handling and are not part of M8.
- Completion re-checks current access and permission without rechecking the already-reserved use count. Revocation or tool expiry between initiation and completion prevents a new reference.
- A previously issued upload URL may still upload to staging, but it cannot complete after the attempt expires or current authorization fails. Presigned download behavior is unchanged.
- Missing staging objects, checksum mismatches, oversize objects, expired attempts, unknown attempts, and authorization failures create no reference.
- Lifecycle configuration is an **operator/infrastructure step**, not a runtime backend mutation. `PutBucketLifecycleConfiguration` replaces the bucket's whole configuration and requires additional IAM permission. Operations documentation must provide rules covering both `staging/attempts/` and `staging/objects/` (a parent `staging/` rule also works); startup evaluates `Prefix`, `Filter.Prefix`, and `Filter.And.Prefix`, including separate rules for each prefix, and warns about gaps or when `presigned_url_expiration` exceeds the covering lifecycle period. S3 lifecycle expiration is at least one day, which is intentionally longer than the completion window. Attempt-record retention has the same lower bound.
- A member can abandon repeated staging objects of up to `max_blob_size` each until lifecycle cleanup. This is similar to repeated direct uploads of varying junk and is not a new class of storage abuse; rate limiting remains separate.
- Single POST and single `CopyObject` operations cap at 5 GiB. S3 presigned configuration must reject `max_blob_size` above that limit; the 100 MiB default is unaffected.
- Canonical copy, reference update, attempt update, and staging delete are not atomic. CAS losers make a best-effort cleanup of their uncommitted generation only when current metadata does not point to it; crashes and cleanup failures can still leave unreferenced generation objects or completed attempts with staging left behind. These grant no additional access and are handled by recovery rules and operator cleanup; no atomicity is claimed. The staging lifecycle does not cover `blobs/*.objects/`, so generation reconciliation is an operator backstop.
- Existing eager references, including cross-space references created by the old bug, are not repaired. The supported deployment is a fresh bucket/spaces, consistent with the audit's other clean-break changes. An existing deployment needs a separate operator cleanup/migration before relying on the new guarantee.
- Old and new SDK/backend combinations are not supported side by side.
- SDK initiation is metadata-only, so new presigned uploads do not send bytes to the backend before S3. Direct-only stores return `DIRECT_UPLOAD_REQUIRED` and SDKs fall back to direct PUT. Older SDKs that only know direct PUT send bytes once through the backend and remain on the direct path.

## 5. Concurrency-safe reference metadata: tombstone sequence

Conditional ETag writes alone do not order metadata creation against canonical-content deletion. The selected mechanism is a small state machine in the per-blob metadata object plus **immutable generation-scoped content keys**:

- `active`: contains the current references and the current content `generation`, read from `blobs/{blob_id}.objects/{generation}` (legacy `blobs/{blob_id}` when generation is null).
- `deleting`: the last reference is being removed from the generation observed by that remover.
- `deleted`: a tombstone for the old generation; no active references exist. A later add allocates a fresh generation rather than reusing the old key.

Each reference also has an `assignment_id`. Completed attempts record the assignment they adopted, so removing and re-adding a reference invalidates older completed repeats without invalidating repeats after unrelated reference changes.

### Last-reference removal

1. Conditionally change `active` to `deleting` with `PutObject IfMatch` on the ETag that was read.
2. Delete only the observed generation's content key while the metadata is `deleting`. Another remover or an adder may finish the same old deletion; neither can delete a newer generation created after its read. The old references are retained only for authorized delete retries, while normal metadata reads still treat `deleting` as having no active references.

If deletion is interrupted, an adder that observes `deleting` finishes that old generation's deletion, conditionally writes `deleted`, and then retries its add with a fresh generation. `Space.delete_blob` can use the retained references to authorize a member's retry. This avoids permanently stranding content after a transient S3 error.
3. Conditionally change `deleting` to `deleted` with `IfMatch` on the new metadata ETag. The final step is a conditional PUT tombstone, **not** a conditional metadata `DeleteObject`.

Every retry must still match the generation and reference assignment originally observed. Legacy entries without an assignment are pinned to the exact metadata ETag captured on first read; any metadata change, including a same-millisecond re-add, produces a conflict. There is no legacy upgrade or identity-reset window, and protection never depends solely on `uploaded_at`.

Administrative deletion follows the same start-time rule: it captures the original generation and metadata ETag, including its own transition to `deleting`. A concurrent add or remove changes that identity and produces 409 rather than allowing the admin retry to rebase onto and delete newer content.

### Reference addition

Direct uploads and presigned completion follow the same algorithm:

1. Read the metadata state. If it is `deleting`, retry with bounded backoff or return a retryable conflict; do not add a reference or report success.
2. Ensure content from the bytes already held by a direct uploader or from verified staging. Active metadata uses its current generation. A `deleted` or missing metadata state allocates a fresh generation and writes content to that new key before creating an active reference.
3. Conditionally write the updated metadata using `IfMatch` for an existing state or `If-None-Match: *` for a missing one. A `deleted` tombstone is replaced with `active` only after content has been recreated.
4. On any ETag conflict, retry the whole read/state/content/metadata sequence. An addition that raced with deletion therefore recreates content if necessary instead of pointing a new reference at missing bytes. Only a **definitive conditional-write rejection** triggers best-effort cleanup of an uncommitted generation, and only when current metadata does not reference it. Timeouts and other ambiguous outcomes are never cleaned because the write may commit later; those remain for operator reconciliation. The winning generation is never cleaned.

Non-last removals use the same conditional active-metadata update. Readers treat `deleting` and `deleted` as having no active references. Tombstones are small and may remain; their cleanup is not required for correctness.

This sequence does not rely on conditional `DeleteObject` for metadata. If conditional content deletion is added as an optimization, its support must be tested separately and correctness must not depend on it.

Verification must include deterministic races:

- concurrent additions all survive;
- concurrent additions and removals neither lose additions nor resurrect removed references;
- the review's exact completion/delete/recreate race cannot leave a reference without content;
- two removers plus same- or different-key additions cannot let a stale remover delete the new generation or assignment;
- an adder observing `deleting` retries and recreates content after the tombstone, while CAS losers clean only unreferenced generations;
- dedup cannot complete if its observed assignment changes during promotion; and
- repeated completion remains idempotent only for the same assignment and cannot recreate a removed or re-added reference.

**Compatibility gate:** conditional `PutObject IfMatch` and `If-None-Match` behavior must work on supported AWS/MinIO paths. If it cannot, implementation stops for a further design decision rather than silently weakening the race guarantee or changing deletion semantics.

## 6. File-by-file implementation plan

### Backend API and authorization

**Files:** `backend/main.py`, `backend/space.py`, `backend/blob_store.py`, `backend/config.py`

- Extend the presigned-upload response model with `upload_id` and `upload_fields`.
- Add metadata-only `POST .../uploads` initiation, direct-PUT fallback with `DIRECT_UPLOAD_REQUIRED`, the authenticated completion route, and 409 error mapping.
- Validate blob IDs before authorization (400), map invalid/expired/wrong-space JWTs to 401, and preserve 403 for actual permission denials and defined conflict statuses elsewhere.
- Move presigned initiation/completion into `Space` methods so direct and presigned authorization stay aligned.
- Split tool access/expiry checks from use-limit reservation; completion uses only the former.
- Remove the eager `add_blob_reference()` call from URL issuance.
- Validate the S3 5 GiB single-operation ceiling against `max_blob_size` and add default-false size/checksum capability flags.
- Keep direct filesystem/SQLite uploads and presigned downloads unchanged.
- Optionally warn at startup when the operator-managed staging lifecycle rule is absent; do not replace bucket lifecycle configuration at runtime.

### S3 attempts, staging, promotion, and metadata

**File:** `backend/s3_blob_store.py`

- Add strict upload IDs, conditional pending/completed attempt records, and backend-derived staging keys.
- Replace presigned PUT generation with the policy-constrained presigned POST.
- Add `ChecksumMode=ENABLED` staging `HEAD`, capability-gated streaming hash fallback, source-ETag-guarded copy, and destination SHA-256 checksums.
- Update direct `add_blob` to store checksums on new canonical writes.
- Implement generation-scoped content keys, per-reference assignment IDs, repeat/recovery rules, and tombstone-aware reference metadata.
- Remove all unconditional reference-metadata read/modify/write sequences.

### Python SDK

**File:** `python-sdk/reeeductio/blobs.py`

- Update sync and async branches to use metadata-only initiation with explicit direct-PUT fallback, validate the new response, enforce the form-field rules, POST to S3, and call completion with backend authentication.
- Validate completion ID/size against local values. Only an actual fallback PUT may return a direct result; malformed or field-free initiation responses cannot report success.
- Retire the old presigned-PUT upload branch; retain presigned download handling.
- Leave high-level `Space` and `AsyncSpace` APIs unchanged.

### TypeScript SDK

**File:** `typescript-sdk/src/blobs.ts`

- Parse and validate the new response fields, use metadata-only initiation with explicit direct-PUT fallback, and apply the same case-insensitive form-field checks.
- Upload with `FormData`/`Blob`, without sending backend authorization to S3 or blob bytes during initiation.
- Call the locally constructed completion path with backend authentication.
- Preserve local blob ID/size checks and existing download behavior. Require a valid attempt after initiation, translate malformed JSON to `BlobError`, and map blob 409s to `BlobError` while preserving FastAPI `detail`.

### Test and deployment configuration

**Files:** `backend/tests/conftest.py`, `backend/docker-compose.e2e.yml`, `backend/config.e2e.yaml`

- Pin the tested MinIO image digest in both testcontainers and Compose rather than using `latest`: `ghcr.io/coollabsio/minio@sha256:69b55a1c1c5dc285ce04db96689f5b2102317fc77a50680a1874ca6efd1c87f9` (`RELEASE.2025-10-15T17-29-55Z`). Re-run the spikes if a different image is selected.
- Configure the staging lifecycle rule through the e2e infrastructure setup.
- Retain broad e2e CORS only for tests; document the narrower production POST/CORS requirements separately.

### Documentation

After implementation and verification, update:

- `API.md`
- `docs/reference/api.md`
- `docs/concepts/blobs.md`
- `docs/getting-started/self-hosting.md` — operator lifecycle, POST CORS, IAM, and migration cleanup;
- `docs/reference/server-config.md` — the 5 GiB ceiling and attempt expiry;
- `docs-internal/SECURITY.md`
- `docs-internal/AUDIT_2026_11.md`

M8 may be marked fixed only after backend, both SDKs, MinIO integration, concurrency tests, and live e2e pass. L16 documentation must also describe initiation-time accounting and completion-time access/expiry checks without a second use-count check.

## 7. Compatibility spikes and results

### Spike 1 — POST, checksums, and copy

Pin the MinIO version first, then prove on MinIO and external S3 where available:

1. A policy-enforced oversize POST is rejected.
2. **The correct `x-amz-checksum-sha256` field with different bytes is rejected.** This is the essential payload-validation test.
3. `HeadObject` with `ChecksumMode=ENABLED` returns the expected `ChecksumSHA256`.
4. `CopyObject` honors `CopySourceIfMatch`, rejects a stale source ETag, and supports the selected destination checksum behavior.
5. The streaming-hash fallback works if checksum enforcement or metadata is unavailable. If size-policy enforcement itself fails, presigned initiation is disabled for that store.

### Spike 2 — Conditional metadata and tombstones

1. Test `PutObject IfMatch` and `If-None-Match` by name on AWS and MinIO, including missing-object creation and stale-ETag rejection.
2. Exercise the complete `active → deleting → deleted` sequence and the review's exact last-reference race.
3. Test attempt-record pending/completed transitions under concurrent completion.
4. Conditional `DeleteObject IfMatch` is not required for the design. If used as an optimization, test it separately by name on AWS general-purpose buckets and MinIO.

Any unsupported required primitive is reported before production implementation proceeds.

### Results on 2026-12-28

The executable spike is `/tmp/opencode/m8_spike.py`. It used this exact image:

```text
ghcr.io/coollabsio/minio@sha256:69b55a1c1c5dc285ce04db96689f5b2102317fc77a50680a1874ca6efd1c87f9
MinIO RELEASE.2025-10-15T17-29-55Z
```

Four runs completed with no required-check failures:

- Initial run: **27 PASS / 1 INFO** (`/tmp/opencode/m8-spike-results-run1.json`).
- Expanded run 2: **27 PASS / 2 INFO** (`/tmp/opencode/m8-spike-results-run2.json`).
- Expanded run 3: **27 PASS / 2 INFO** (`/tmp/opencode/m8-spike-results-run3.json`).
- Expanded run with the repository-locked **boto3/botocore 1.42.18**: **27 PASS / 2 INFO** (`/tmp/opencode/m8-spike-results-locked.json`). The first three runs used boto3/botocore 1.45.8.

The passing checks establish that this MinIO build:

- accepts a correct presigned POST and returns 201;
- rejects **different bytes accompanied by the correct checksum field** with `400 XAmzContentChecksumMismatch`;
- rejects a wrong checksum field with 403 and an over-policy-size POST with `400 EntityTooLarge`;
- returns the exact full-object SHA-256 and size from `HeadObject ChecksumMode=ENABLED`; the comparison HEAD without that mode omitted `ChecksumSHA256`;
- stores SHA-256 for direct `PutObject ChecksumAlgorithm=SHA256` and copied objects;
- honors `CopySourceIfMatch`, rejecting a stale source ETag with 412;
- honors `PutObject IfMatch` and `If-None-Match=*`, including stale/existing-object 412 responses;
- allows exactly one winner for two concurrent pending-to-completed attempt updates;
- passes the deterministic stale-completion/last-reference tombstone race, ending with content present and only the new active reference; and
- preserves all 16 references and the content during 16 concurrent reference additions using conditional retries.

The two INFO results in the expanded runs are deliberate optional probes, not passes. MinIO returned **204 for `DeleteObject IfMatch` with a stale ETag and removed the object**. Conditional delete is therefore unsafe to rely on here, confirming the design's decision to use conditional PUT tombstones instead.

No external S3 environment variables or credentials were available, so **AWS/external S3 remains unverified**. These results justified starting the MinIO-backed implementation; they are not a claim of universal S3 compatibility. All spike containers were removed; production implementation began only after these results.

## 8. Regression tests

**New file:** `backend/tests/test_containment_m8.py`

- URL issuance creates an attempt record but no blob reference.
- Completion without upload fails and creates no reference.
- The original cross-space known-blob-ID attack fails.
- Successful staging upload/completion creates exactly one reference.
- A blob first uploaded directly can subsequently complete through presigned upload; legacy canonical objects without checksums do not break completion.
- Wrong/missing checksum, correct-checksum-field-with-different-bytes, oversize, expired attempt, malformed/unknown upload ID, and cross-member completion fail closed.
- Revocation or tool expiry between initiation and completion is denied.
- A `use_limit=1` tool pays at initiation and can complete; completion does not reject its own exhausted count or charge again.
- Repeated completion succeeds only for the same reference assignment, fails after removal or remove/re-add, and recovers a pending attempt whose reference was already written.
- Direct uploads and explicit `DIRECT_UPLOAD_REQUIRED` fallback remain unchanged, with empty metadata-only initiation bodies. Field-free or ID/size-only initiation responses cannot report success without a PUT, S3 POST, or completion.
- Invalid, expired, and wrong-space JWTs map to 401 across all blob routes; malformed blob IDs map to 400; metadata conflicts preserve their defined 409 status, including downloads and admin deletion.

**File:** `backend/tests/test_s3_blob_storage.py`

- Real MinIO/external-S3 POST checksum and size enforcement, including the correct-field/different-bytes case.
- `HeadObject.ChecksumMode=ENABLED` behavior and streaming fallback even when a checksum claim is present but enforcement is unverified.
- Default-disabled size/checksum capability gates and direct fallback when size enforcement is unverified.
- Source-ETag-guarded server-side promotion and destination checksums.
- Pending/completed attempt races and assignment invalidation after remove/re-add.
- Concurrent reference updates with definitive-CAS-loser cleanup and ambiguous-write preservation, a real paused-completion retry, the exact last-reference race, two removers racing with same- or different-key adds, sequential dedup with post-promotion expiry checks and no live-content copy, legacy same-millisecond re-adds, commit-time assignment revalidation, bounded streaming without `Body.read()` or backend blob writes, interrupted-deletion recovery, simultaneous-first-upload retry, lifecycle gap/expiry checks, and admin-delete-versus-add/remove races.

**SDK and e2e files:**

- Update Python's fake `BlobServer` and H3 tests for POST plus completion, covering sync and async.
- Update `typescript-sdk/src/__tests__/blobs.test.ts` and `audit_2026_11.test.ts` for form-field rejection, fixed success status, completion, and error handling.
- Update Python sync/async e2e, `typescript-sdk/src/__tests__/e2e/blobs.e2e.test.ts`, and `backend/tests/e2e/test_e2e_basic.py`.

## 9. Final verification required

- Full backend suite, including existing Firestore coverage and the real S3/MinIO suite.
- Full Python SDK suite, including sync/async presigned completion tests.
- Full TypeScript suite with type-check and lint clean.
- Live Compose e2e for backend, Python, and TypeScript against the pinned MinIO version.
- Focused cross-space attack, payload-checksum, size, tool-accounting, repeat-after-removal, stale-copy, and concurrency regressions.
- Public documentation build, including operator lifecycle and production POST/CORS instructions.

## 10. Implementation verification (2026-12-28)

- Backend: **761 passed / 8 skipped**, including 56 real-MinIO S3 tests and 28 API-level M8 containment tests.
- Python SDK: **1385 passed / 101 e2e deselected** in the unit run, then **1486 passed** including all 101 live e2e tests and sync/async POST+completion coverage.
- TypeScript: **933 unit tests passed**, type-check and lint clean; **43 live e2e tests passed**.
- Live Compose against rebuilt images and the pinned MinIO image: backend **7 passed**, Python **101 passed**, TypeScript **43 passed**. The formerly failing backend blob e2e test now passes.
- `openapi.yaml` and the live FastAPI-generated schema include the new attempt fields, completion route, and response models; the strict MkDocs build passed.
- All temporary Compose containers, the test volume, and build images were removed after verification. AWS/external-S3 verification remains outstanding.
