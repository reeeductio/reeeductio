# M2 design baseline — unsigned `server_timestamp`

Status: implemented and verified 2026-12-26 within the scoped guarantee, including the follow-up verified data-write and stream-reset fixes. The binary length-prefixed frame replaces the initial pipe-joined v2 encoding after delimiter-collision review. Signature v2 and the atomic write design are retained. Clock-based expiry is decoupled and risk-accepted as described in section 5; replay, offline, freshness, data-store omission/replacement, and collusion protection are not claimed.

This note records the implementation constraints for audit finding M2. It is intentionally narrower than a freshness or collusion-defense protocol. reeeductio prioritizes simplicity over perfection, and collusion between a malicious server and a user is out of scope. Clock-based authorization expiry is also decoupled: it remains an honest-server defense against malicious clients, with no guarantee against a compromised or malicious server (section 5).

## 1. Goal and non-goals

**Goal:** stop the server from changing which signed state context authorizes a message by editing an unsigned `server_timestamp`. A signed state anchor selects the authorization context; the timestamp remains useful as untrusted transport and query metadata.

**Non-goals:**

- proving when a message was really created;
- preventing replay or omission of old signed messages;
- protecting an offline victim from a server working with a user;
- providing a global order between independent topic chains; or
- providing a trusted wall clock for role, capability, tool or invitation expiry; or
- serializing concurrent independent Space instances that share one mutable local store. The SDK boundary is **one active writer per store**; sequential reopen/share is supported, but concurrent independent writers require separate stores.

A server alone cannot forge a new user signature. The server-only case is therefore manipulation of a signature it already possesses, including a signature captured from a post attempt, and the resulting false acceptance or rejection of the authorization context. Risk-accepted expiry outcomes are excluded from this goal as described in section 5.

## 2. Message format and signature version

Add a **required-but-nullable** `state_head` field to every message wire model and persist it everywhere messages are stored. Accept only a canonical typed message ID string or JSON `null`; reject a missing field, an empty string, or any other type. Use one uniform rule for all topics:

- For a regular topic, the writer sets `state_head` to the head of its verified state replay (`null` for empty state).
- For the `state` topic, `state_head` must equal `prev_hash`: the previous state head, or `null` for genesis. A state write is authorized against the state before that write.

The v2 message hash is SHA-256 over a binary, length-prefixed frame rather than delimiter-joined text:

```text
ASCII("reeeductio message v2|") || u32be(7) ||
field(space_id) || field(topic_id) || field(type) ||
nullable_field(prev_hash) || field(data) || field(sender) ||
nullable_field(state_head)

field(value) = u32be(len(UTF8(value))) || UTF8(value)
nullable_field(null) = u32be(0xffffffff)
nullable_field(value) = field(value)
```

Lengths are unsigned 32-bit big-endian **byte** counts and must be at most `0xfffffffe`; encoders reject larger values so a real field can never be mistaken for the null sentinel. Fields remain in the order space ID, topic ID, type, previous hash, data, sender, state head. Empty data has length zero and is distinct from null; null is also distinct from the four-character string `null`. A pipe inside a field is just a byte and cannot change the field boundaries. No runtime decoder is required: every implementation independently builds the same frame from the received JSON fields, hashes it, and verifies the hash and signature.

The message ID remains the existing 33-byte typed identifier: header `0x30` followed by the 32-byte SHA-256 of the frame. The signature input is:

```text
ASCII("reeeductio message v2|") || the 33 raw message-ID bytes
```

Verifiers accept exactly message signature v2 and reject v1, unknown versions, unlabelled input, and the superseded pipe-joined v2 encoding. There is no compatibility fallback in this clean-break release. The typed-ID header version remains 0 because its encoding is unchanged. Login, data-entry, registration, and encryption-AAD formats are unchanged.

Validation is centralized in the frame builder and wire-field validation so no posting or verification path can bypass it:

- `topic_id` preserves the existing `^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$` rule and is checked on direct backend calls and both SDKs, including empty-list requests.
- `type` is a nonempty ASCII string of one or more `/`-separated segments, each matching `[A-Za-z0-9._-]+`. Leading/trailing slashes, empty segments, `|`, whitespace, wildcards, and other characters are rejected. Existing state-path validation also applies.
- `data` is canonical standard base64 with correct padding, or the empty string. Strict decoding followed by re-encoding must reproduce the exact input; whitespace, URL-safe alphabet, bad padding or trailing bits, and `|` are rejected.
- `prev_hash`, `state_head`, and `message_hash` retain their required-nullable canonical typed-MESSAGE-ID checks. Missing or malformed values are never coerced to null.

`server_timestamp` remains outside the hash and signature. It retains its existing type checks, per-topic ordering checks, range-query behavior, and cache metadata, but must no longer select the state view used for ordinary message authorization. SQL and Firestore stores, SDK local stores, and cache schema versions must all preserve `state_head` so it can be verified after a read.

## 3. Write path

1. The client synchronizes and verifies its state replay before signing. A regular message uses `replay.head` as `state_head`; a state message uses its previous state head for both `prev_hash` and `state_head`.
2. The backend authenticates and performs stateless validation, including the v2 hash/signature and `state_head == prev_hash` for a state message. Before any stateful authorization reads, it reads the current state head and requires it to equal the supplied anchor.
3. The backend performs the existing authorization and tool-use reservation against that anchor.
4. Inside the store's existing append transaction, it requires both `destination_head == prev_hash` and `current_state_head == state_head`. For a state append these are the same head, so it requires `current_head == prev_hash == state_head`. The message and `state_current`/topic metadata are written atomically.
5. A destination mismatch raises `ChainConflictError`; a state-anchor mismatch raises its `StateHeadConflictError` subclass, preserving tool-use release and HTTP 409 handling. The client synchronizes verified state, recomputes the hash, re-signs, and retries.

The initial check and transactional recheck are both required. A successful final recheck proves that no state append occurred after the initial check, so all authorization reads in between used the signed anchor; one initial check before the authorization sequence is sufficient. Destination-topic CAS alone is insufficient because a revocation can commit while the destination `prev_hash` remains valid.

SQLite retains `BEGIN IMMEDIATE` before either head read. Firestore reads both the destination and state topic documents before any transaction write and uses optimistic transaction conflicts/retries; a retry must re-read and reject a now-stale anchor. The no-op base SQL write hook is not a correctness boundary for a future shared multi-writer SQL backend, which would need a real serializable transaction or common per-space mutex. Every state append can invalidate an in-flight regular message, so retries must re-sign rather than reuse the old signature. Ordinary Firestore `get_messages` also reads the parent topic before querying messages: message documents cannot prove the parent's `message_schema_version` marker. That extra read is an intentional residual cost, covered by legacy tests for both a missing parent marker and a missing per-message `state_head`.

SDK default APPEND retries must re-synchronize and recompute/re-sign with fresh topic and state heads. Explicit `prev_hash` / `prevHash` CAS remains one attempt and must never be blindly retried. State-anchor conflicts use `StateHeadConflictError`, a `ChainConflictError` subclass, so existing retry loops and `except ChainConflictError` callers keep working while callers can distinguish them from destination-topic and KV-row conflicts. Both SDKs classify only structured `state_head_conflict` codes or exact normalized `State head conflict` / `State head conflict: …` details as the subclass; generic, misleading, topic, and KV path/replay/operation conflicts remain base `ChainConflictError`. Automatic retries re-synchronize and recompute both heads; explicit CAS surfaces either class after one attempt.

### Data writes use the same verified-anchor discipline

Data entries are not messages and do not gain a chain or freshness guarantee from this design, but their write path must not select an unverified server head:

- Automatic Python and TypeScript data writes require a `head_provider` / `headProvider` backed by a freshly synchronized, fully verified `StateReplay`; high-level Space and OPAQUE writers supply that provider. It is called afresh on every attempt, and each retry recomputes `signed_at` and the signature. Only chain conflicts are retried, up to the existing four attempts.
- An explicit string or null anchor is an alternative, not an additional option: it signs exactly one caller-selected CAS attempt, including on conflict. Null requires empty state. Omission or supplying both an anchor and provider fails validation before data-write I/O. Explicit and provider results must be canonical typed message IDs or null before signing.
- The server reverse-head response is not a verified-head provider. A signature on that response alone proves neither chain membership nor currency. Low-level signature-only data helpers likewise do not prove write authorization; high-level reads must synchronize and authorize at `view_at_head` / `viewAtHead`.
- `Space.set_data` captures and checks the current head before the tool gate and other stateful authorization reads. `Space.delete_data` captures its expected head at the same boundary. Conditional set/delete store methods re-read the head in the data-write transaction and revalidate the stored path, `signed_at` replay ordering, and expected operation. Unsupported store pairings fail closed rather than falling back to an unchecked write; conflicts release tool use and map to HTTP 409.
- SQLite uses one connection with `messages.db` as main, attaches a distinct `data.db`, and executes `BEGIN IMMEDIATE` before either read. Same-file stores use the main schema without attaching. Only file-backed rollback-journal databases are supported; WAL is rejected explicitly. Firestore uses one optimistic transaction with fresh state-topic and KV reads on every attempt and at most 50 attempts.

These checks close the new-stale-write revocation race and narrow KV-row races. They do not make historical anchors invalid, prevent replay of entries written before revocation, completely revalidate every `must_be_owner`/ownership ordering condition, or make tool-use reservation crash-atomic. SQLite busy timeouts are availability errors, and the mutable data cache remains single-process only.

## 4. Read and replay path

For every message received from the server:

1. Validate all fields, including `state_head` as a string or `null`.
2. Recompute the hash and verify the signature.
3. Synchronize the verified state replay and require the anchor to identify a position in that chain (`null` identifies empty state).
4. Authorize the sender at `view_at_head(state_head)` / `viewAtHead(stateHead)`, never at `server_timestamp` or a timestamp-selected view. The former `view_at_time` / `viewAtTime` helpers and their dedicated timestamp indexes were removed during review closure.
5. For state messages, additionally require `state_head == prev_hash` and apply the message sequentially against the preceding state.

The state-message invariant must be enforced by a shared helper used by full verification, the post path, state replay, and direct chain validators; a hash-only chain validator must not bypass it. Rejected messages must advance neither the cache, topic head, nor live watermark.

Historical anchors remain valid on reads. Requiring the current head on every read would make old messages unreadable after every subsequent state change. The signed anchor prevents the server from silently substituting a different authorization context; it does not prevent replay of the complete old signed message. The same historical-anchor rule applies to data entries: a server can still omit a data entry or replace a current value with an older signed value for the same path, and a client without a previously verified value cannot detect that substitution.

## 5. Clock-based expiry is decoupled and risk-accepted

A state hash identifies a chain position, not trusted wall-clock time. Consequently, signed state-head authorization does **not** solve role, capability, tool or invitation `expires_at` semantics.

**Decision (2026-12-26):** retain the existing clock-based expiry checks as a defense for an **honest server against malicious clients**, including backdated writes within the accepted clock-skew rules. Risk-accept that they provide **no protection when the server is compromised or malicious**. A malicious server controls unsigned `server_timestamp` values and can replay old signed messages and state; clients cannot derive a trusted wall clock from `state_head`.

No signed writer-time field or alternative expiry protocol is part of M2. The existing expiry behavior may remain unchanged, but its outcome is outside M2's client-side guarantee and test claims. Do not describe signed anchors as fixing expiry or rely on `expires_at` as a compromised-server security boundary. This accepted risk is stated in SECURITY.md and CLIENT_VERIFICATION_PLAN.md.

Expiry is therefore not an M2 implementation blocker. M2's done criteria cover the signed authorization context and live WebSocket watermark only; they do not include a compromised-server expiry guarantee.

## 6. Live WebSocket high-water mark

Use a second, independent check only for live WebSocket arrivals:

- Keep one connection-local maximum `server_timestamp` across fully verified and accepted messages observed on that connection, including observed state messages. This space-wide-observed mark is intended to catch cross-topic backdating; per-topic chain checks remain separate and authoritative for chain continuity.
- If a newly arriving live message has a timestamp older than the mark, reject it with an explicit stream/chain error rather than silently dropping it.
- Advance the mark only after the message passes all verification, authorization, and chain checks. Check the outer live message after those checks but before caching or advancing topic heads. An invalid far-future message must not poison the mark, and a rejected message must advance neither cache, heads, nor watermark.
- Serialize the entire live operation, including gap fetches, authorization, cache writes, head updates, and watermark check/set, across all streams belonging to one Space. TypeScript shares one heads map and serialization domain across its MessageStreams; Python reuses one sync/async stream-state object and its lock per Space. Overlapping connections therefore cannot plan and commit from the same old head, while each connection keeps an independent watermark. Holding the TypeScript queue across network fetches is an **intentional throughput residual**: unrelated topics and connections in one Space can wait for one another, but weakening it would reopen anchor check/commit races. Independent Space instances retain independent queues and remain concurrent, subject to the one-active-writer store boundary.
- Do not apply the mark to REST history, gap fills, or replay after restart.
- Reset or re-baseline **only the mark** on reconnect and after subscription changes, following a successful verified sync. Failed sync leaves the old mark and topic heads intact. Topic fork heads persist for the Space lifetime in both SDKs and are never cleared by reset. Creating another TypeScript `MessageStream` on the same Space shares those heads; only a separate Space instance starts a new observation epoch.

The current backend has no subscribe/unsubscribe handshake. It registers accepted sockets and broadcasts to them subject to per-member read permission; state messages go to every active member, user or tool, with no capability. Python and TS stream helpers have no topic filter. Configurable subscriptions are future work. Once subscriptions exist, the mark describes only the observed subscription stream, not the whole space. A new client process, a separate Space instance, or a no-store reader with no previously observed heads still cannot detect forks it never observed.

This is a conservative local anomaly check. Honest cross-topic delivery can be out of order, and a malicious server can advance timestamps to cause denial of service. Those availability tradeoffs are accepted for this optional hardening layer; the mark is not a cryptographic timestamp guarantee.

The baseline live rule still authorizes at the signed historical anchor. If old-anchor messages are to be rejected online, a separate current-or-monotonic-state-head rule and resync policy are required. That optional rule is not part of the baseline and is not a collusion defense.

## 7. Verification completed

- The reviewer’s re-split collision is rejected, and test-only encoding examples prove that `|` inside a field is data rather than a delimiter. Null, empty data, and the string `null` remain distinct, and UTF-8 lengths count bytes.
- Cross-codebase hash/signature vectors for the binary frame and version, including null anchors and state messages; superseded pipe-joined v2 vectors are rejected.
- For REST history, gap fills and replay, changing `server_timestamp` does not change the state view or authorization context selected for a message; changing `state_head` invalidates the signature. Live-watermark acceptance and expiry outcomes are separate rules (sections 5 and 6).
- Unknown anchors are rejected; valid historical anchors remain accepted; regular messages cannot use an anchor outside the verified chain.
- State messages with `state_head != prev_hash` are rejected.
- Backend stale-head conflicts and concurrent state/append cases on SQL and Firestore.
- Default APPEND retries re-sign with fresh heads; explicit CAS remains one attempt. Direct chain validators enforce the state-anchor invariant.
- Automatic data writes use verified providers, including OPAQUE callers; malicious server head answers are not selected, every retry re-synchronizes and re-signs, omission/conflicting specifications fail before I/O, and explicit hash/null CAS makes exactly one attempt.
- Conditional data set/delete transactions reject revocation and genesis races, preserve tool-use release, revalidate KV-row conditions, handle same-file SQLite without self-deadlock, reject WAL and mismatched pairings, and re-read Firestore state after optimistic retries.
- Public state synchronization serializes candidate preparation, verification, and commit with streams, resets, and data-head providers; delayed stale or conflicting candidates cannot replace a newer verified head.
- Durable and Space-lifetime topic heads are reconciled before stream, historical-list, and single-message commits. Every returned or evidence row must belong to a continuous proven hash chain, proof-only fetches are authorized, and every proven descendant advances the Space anchor even when it is deliberately not cached. Store membership alone is not ancestry proof. Contradictory anchors or missing/over-limit links fail without cache or head mutation within the one-active-writer-per-store boundary.
- Live older-than-watermark messages fail explicitly; invalid future messages do not advance the mark; history and gap fills remain exempt. Concurrent live arrivals cannot race cache, head, or watermark updates, and rejected messages advance none of them.
- Reconnect and subscription-change re-baselining resets only the watermark, preserves topic heads, rejects no-store post-reconnect forks, accepts valid extensions of the preserved head, and leaves state unchanged after failed sync. Python sync/async overlap and TS stream coverage exercise the locking rules.
- Documentation tests or review checks confirm that no document claims freshness, global ordering, collusion protection, compromised-server expiry protection, or data-store replay/omission/replacement prevention.

The retired TS backdated-removal `it.fails` test was replaced with two ordinary tests: backdating cannot replace a post-removal signed anchor, and a valid historical anchor remains stable across timestamp changes. No expected-failure marker remains.

## 8. Initial pipe-format verification (superseded)

- Backend: **565 passed, 8 skipped**, including Firestore emulator tests and deterministic revocation/transaction races.
- Python SDK: **845 passed, 100 e2e tests deselected**, including sync/async anchor, cache, CAS, and watermark coverage.
- TypeScript: **597 passed**, with type-check and lint clean, including deferred-promise stream serialization and reconnect coverage.
- Live Compose e2e: backend **6 passed and 1 failed** (only the known pre-existing `TestBlobs::test_upload_and_download_blob`, `backend/TODO.md` item 26), Python **100 passed**, and TypeScript **43 passed**.

These results applied to the initial pipe-joined v2 encoding and are superseded by the binary frame revision. No result claims freshness, replay prevention, offline protection, global ordering, collusion resistance, or compromised-server expiry protection.

## 9. Binary frame verification results (2026-12-26)

- Backend: **613 passed, 8 skipped**, including Firestore emulator tests, strict frame validation, and deterministic revocation/transaction races.
- Python SDK: **1059 passed, 100 e2e tests deselected**, including the exact normative collision pair, direct UTF-8 encoding, and sync/async watermark coverage.
- TypeScript: **781 passed**, with type-check and lint clean, including full-match validation, stream serialization, reconnects, and the null-sentinel boundary.
- Live Compose e2e: backend **6 passed and 1 failed** (only the known pre-existing `TestBlobs::test_upload_and_download_blob`, `backend/TODO.md` item 26), Python **100 passed**, and TypeScript **43 passed**.

The binary-frame implementation meets section 7's scoped checks. It does not claim freshness, replay prevention, offline protection, global ordering, collusion resistance, or compromised-server expiry protection.

## 10. Conditional data-write, stream-reset, and review-closure verification (2026-12-26–27)

- Backend: **642 passed, 8 skipped**, including Firestore emulator tests, deterministic set/delete/genesis revocation races, SQLite same-file and multiprocessing locking, WAL/pairing rejection, transactional-versus-plain read mutation checks, initial-anchor ordering, signed state-anchor invariant checks, and HTTP 409 taxonomy. The standalone Firestore suite passed **77 tests in each of two consecutive runs** after hermetic cleanup changes.
- Python SDK: **1237 passed, 100 e2e tests deselected**, including canonical provider/explicit anchors, real-chain verified retries, OPAQUE writers, serialized state sync, durable/Space-head reconciliation, ancestry proof and authorization for every returned historical row, cacheability-independent descendant advancement, live store-row proofs, real sync transport coverage, exact conflict classification, and sync/async overlap races.
- TypeScript: **846 passed**, with type-check and lint clean, including verified providers, OPAQUE writers, explicit CAS, malicious-head rejection, Space-lifetime cross-stream fork anchors, durable/Space-head reconciliation, fresh and cached-row ancestry proof, cacheability-independent descendant advancement, batch-conflict rejection, direct `authorizeMessage` field validation, exact conflict classification, live store-row proofs, reset serialization, and overlapping-stream coverage.
- Deliberate mutation checks killed writer-anchor substitution, old live STATE watermark removal, SQLite/Firestore transactional recheck removal, plain-read substitution, initial-gate removal, state-anchor invariant removal, `authorizeMessage` field-validation removal, sync transport regressions, clone-isolation regressions, and conflict-classification regressions. Inputs and mutation logs are under `/tmp/opencode/`; no mutation markers remain in the source.
- Python `StateReplay.copy()` now copies mutable containers while sharing only entries documented as immutable. Its 10,000-message median fell from **44.412 ms** for deepcopy to **0.1037 ms** (about **411× faster**, 99.76% less median time), with bidirectional candidate-isolation tests. TypeScript similarly shares only private frozen message entries while copying arrays/maps. Both implementations still copy chain/history containers in linear time; this removes deep-copy object overhead, not the O(n) container copy, so persistent O(1) snapshots remain future work.
- Unused `view_at_time` / `viewAtTime` and confirmed test-only reset/convenience helpers were removed. Production reconnect/reset APIs remain. Stream documentation now covers `prev_hash`, `state_head`, and verified state-sync caching; OpenAPI 409 text covers both destination and state anchors.
- Test repeatability now uses random identities, fresh temporary SQLite storage and sidecar cleanup, isolated global space-manager state, and synchronous emulator-wide Firestore deletion before and after each Firestore test, including nested and orphaned subcollections.

- Live Compose e2e after review closure: backend **6 passed and 1 failed** (only the known pre-existing `TestBlobs::test_upload_and_download_blob`, `backend/TODO.md` item 26), Python **100 passed**, and TypeScript **43 passed**. The run used the locally available MinIO-compatible image and a temporary healthcheck override; temporary resources were removed afterwards.

These are the latest unit/integration and live results. The implementation still does not claim freshness, replay prevention, offline protection, global ordering, collusion resistance, compromised-server expiry protection, or data-store omission/replacement prevention.
