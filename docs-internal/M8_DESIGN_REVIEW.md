# Review of the M8 design (verified presigned S3 uploads)

Reviewed: `docs-internal/M8_DESIGN.md`, 2026-12-28, against the current `backend/s3_blob_store.py`, `backend/main.py` (`upload_blob`, lines 947–1001) and `backend/space.py` (`upload_blob`, lines 1275–1316).

## Summary

Staging the upload under a key tied to one upload attempt does close the original attack. A member can't complete for a blob ID without getting bytes that hash to it into their own staging key, and the full SHA-256 can be recovered from the blob ID (`compute_blob_id` encodes the full SHA-256). Identifiers use URL-safe base64, so no `/` can appear in an ID and a staging key can't be made to mimic another space's or member's prefix. Most of the design holds up.

Items 1 and 4 below would fail outright if built as written. Items 2 and 3 change the protocol itself. All four should be settled in the design doc before the spikes start.

## Must fix before implementing

### 1. The rule for repeated completion breaks for blobs uploaded the normal way

Step 3.3.5 says completion either copies the staging object or "verifies the canonical object if it already exists." But `add_blob` writes the canonical object with a plain `put_object` and no `ChecksumAlgorithm` (`backend/s3_blob_store.py`, lines 168–188). That object has no stored `ChecksumSHA256`, so a check that fails closed will reject every presigned completion for a blob that was first uploaded directly.

Two possible fixes:

- trust a canonical object the backend wrote, since a malicious backend is already out of scope; or
- always overwrite it with `CopyObject` using `ChecksumAlgorithm=SHA256`, and have `add_blob` store checksums from now on.

### 2. "Unknown upload ID" can't be detected as specified

The upload ID is just a timestamp plus a random suffix, and the backend keeps no record of it. So the backend can't tell an ID it issued from one the client made up, and the expiry timestamp is whatever the client says. Most of the damage is limited because a made-up ID points at a staging key nobody can write to. But the expiry check is only meaningful if the ID is authenticated.

Fix: make the upload ID an HMAC over (space, member, blob, issued_at, nonce) using a backend key, or store pending attempts. In either case, check the ID's format strictly before building an S3 key from it.

### 3. Conditional ETag writes alone don't fix the race on the last reference

Section 5 lists the right test but no mechanism that would pass it. Here is the race:

1. Completion finds the canonical object exists and skips the copy.
2. The remover conditionally deletes the metadata.
3. Completion creates new metadata with `If-None-Match: *`.
4. The remover deletes the canonical object.

The new reference now points at nothing. A conditional write on the metadata object can't order the blob deletion against it.

What closes it is a tombstone sequence:

- the remover conditionally writes a "deleting" state, deletes the content, then conditionally deletes the metadata;
- anyone adding a reference who sees "deleting" retries, or re-creates the content from staging or from the bytes they hold.

Conditional `DeleteObject` support also differs between AWS general-purpose buckets and MinIO. Spike 2 should test it by name, not just "conditional metadata behavior."

### 4. Completion can't reuse `_tool_write_gate` unchanged

`_tool_write_gate` combines the expiry and enabled checks with the use-limit check. A `use_limit=1` tool that paid when the URL was issued would be rejected at completion, which contradicts step 3.3.2. The design should say the gate gets split, so completion checks expiry and enabled status but not the use count.

## Should address

- **What spike 1 has to prove.** Step 3.4 relies on S3 checking the bytes against the checksum field during a POST upload. It isn't enough to see that a wrong checksum field gets rejected. The test that matters is: the correct `x-amz-checksum-sha256` field plus different bytes must be rejected. A server that only records the claimed checksum would pass the weaker test and leave M8 open. Pin the MinIO image version (`backend/docker-compose.e2e.yml` uses `minio/minio:latest`) so the result can be reproduced.
- **A fallback in case the spike fails.** Decide now what happens if MinIO doesn't enforce the checksum on POST. The obvious fallback is for completion to stream the staging object through the backend and hash it before copying. That works everywhere, and clients still upload straight to S3. Writing it down means a failed spike doesn't send the work back to the design stage.
- **`HeadObject` needs `ChecksumMode=ENABLED`.** On AWS, `ChecksumSHA256` isn't returned without it. Say so in step 3.3.4, or the implementation will fail closed and look like a portability problem.
- **Guard the copy.** Use `CopySourceIfMatch` with the ETag from the `HEAD` call. That costs nothing and closes the window between checking and copying. The presigned POST can be reused until it expires.
- **Specify the repeat-completion path.** The staging object is deleted after the first success, so a repeat call can't verify staging again. Spell out the rule: after the auth checks, if the reference for (space, member) exists and the canonical object exists, return its size. Also confirm that a repeat call after the reference was removed doesn't add it back. It shouldn't, but it deserves a test.
- **Make the lifecycle rule an operator step.** `PutBucketLifecycleConfiguration` replaces the bucket's whole lifecycle configuration, and calling it at runtime needs an extra IAM permission. Making it a documented operator or infra step (with a check at startup that warns if it's missing) is safer than having the backend change bucket config. S3 lifecycle rules can't expire objects in less than a day, so the rule will always run well after the completion window closes. That's fine, but the design should state it.
- **CORS.** The TypeScript SDK in browsers will now send a cross-origin POST. Bucket CORS rules and the self-hosting docs need POST allowed. MinIO in e2e allows every origin (`MINIO_API_CORS_ALLOW_ORIGIN: "*"`), so the e2e tests won't catch this.
- **SDK checks on the form fields.** The SDK should refuse server-supplied fields that would override `file` or add `success_action_redirect`, and it should fix `success_action_status`.

## Minor

- **References the bug already created.** Eager references to blobs that were never uploaded, and blobs attached across spaces, will stay. If this is a fresh deployment (the same assumption M7 makes), say so; otherwise add a cleanup step.
- **Size of a copy.** `CopyObject` and a single POST each cap at 5 GB. That's fine with the 100 MB default `max_blob_size`, but note it as a limit on that setting.
- **Junk in staging.** A member can fill staging with junk of their choosing, up to `max_blob_size` per object. That's no worse than direct uploads today. One line in section 4 would stop a reviewer raising it as new.
