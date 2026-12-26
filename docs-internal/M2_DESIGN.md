# M2 design baseline — unsigned `server_timestamp`

Status: design baseline agreed 2026-12-26; not implemented. Clock-based expiry is decoupled and risk-accepted as described in section 5. The exact signed-byte layout/signature version and cross-topic state-head atomicity design on SQL and Firestore remain decisions to settle before implementation.

This note records the implementation constraints for audit finding M2. It is intentionally narrower than a freshness or collusion-defense protocol. reeeductio prioritizes simplicity over perfection, and collusion between a malicious server and a user is out of scope. Clock-based authorization expiry is also decoupled: it remains an honest-server defense against malicious clients, with no guarantee against a compromised or malicious server (section 5).

## 1. Goal and non-goals

**Goal:** stop the server from changing which signed state context authorizes a message by editing an unsigned `server_timestamp`. A signed state anchor selects the authorization context; the timestamp remains useful as untrusted transport and query metadata.

**Non-goals:**

- proving when a message was really created;
- preventing replay or omission of old signed messages;
- protecting an offline victim from a server working with a user;
- providing a global order between independent topic chains; or
- providing a trusted wall clock for role, capability, tool or invitation expiry.

A server alone cannot forge a new user signature. The server-only case is therefore manipulation of a signature it already possesses, including a signature captured from a post attempt, and the resulting false acceptance or rejection of the authorization context. Risk-accepted expiry outcomes are excluded from this goal as described in section 5.

## 2. Message format and signature version

Add a nullable `state_head` field to the message wire format, models, and hash input. Use one uniform rule for all topics:

- For a regular topic, the writer sets `state_head` to the head of its verified state replay (`null` for empty state).
- For the `state` topic, `state_head` must equal `prev_hash`: the previous state head, or `null` for genesis. A state write is authorized against the state before that write.
- Append the field to the hash input in an explicitly specified, unambiguous encoding; use `null` for the empty anchor. Update `SIGNATURES.md` with the exact byte layout before implementation.

Changing the hash input and the meaning of the signature requires a message-signature version bump under `SIGNATURES.md`; do not silently reuse the current v1 format. There is no compatibility fallback in this clean-break release. Existing spaces are already being recreated for the earlier protocol changes.

`server_timestamp` remains on the wire and retains its existing type checks, per-topic ordering checks, range-query behavior, and cache metadata. It must no longer select the state view used for ordinary message authorization.

## 3. Write path

1. The client synchronizes and verifies its state replay before signing.
2. A regular message uses `replay.head` as `state_head`. A state message uses its previous state head for both `prev_hash` and `state_head`.
3. The honest backend requires the anchor to be current at write time and authorizes against that anchor. A stale anchor is a conflict and the client retries with a fresh verified head.
4. The backend must not knowingly append under a stale anchor. The head check, authorization, and append must be atomic, or the store operation must re-check the anchor in the same transaction and fail with a conflict. The current topic-CAS alone does not prove cross-topic state-head atomicity; this is an implementation requirement, not an assumption about the existing stores.

For state appends, the existing state-topic transaction can provide the required serialization. Regular-topic appends need an explicit cross-topic state-head check/transaction design on both SQL and Firestore.

## 4. Read and replay path

For every message received from the server:

1. Validate all fields, including `state_head` as a string or `null`.
2. Recompute the hash and verify the signature.
3. Synchronize the verified state replay and require the anchor to identify a position in that chain (`null` identifies empty state).
4. Authorize the sender at `view_at_head(state_head)` / `viewAtHead(stateHead)`, not at `view_at_time(server_timestamp)` and without the current five-second timestamp slack.
5. For state messages, additionally require `state_head == prev_hash` and apply the message sequentially against the preceding state.

Historical anchors remain valid on reads. Requiring the current head on every read would make old messages unreadable after every subsequent state change. The signed anchor prevents the server from silently substituting a different authorization context; it does not prevent replay of the complete old signed message.

## 5. Clock-based expiry is decoupled and risk-accepted

A state hash identifies a chain position, not trusted wall-clock time. Consequently, signed state-head authorization does **not** solve role, capability, tool or invitation `expires_at` semantics.

**Decision (2026-12-26):** retain the existing clock-based expiry checks as a defense for an **honest server against malicious clients**, including backdated writes within the accepted clock-skew rules. Risk-accept that they provide **no protection when the server is compromised or malicious**. A malicious server controls unsigned `server_timestamp` values and can replay old signed messages and state; clients cannot derive a trusted wall clock from `state_head`.

No signed writer-time field or alternative expiry protocol is part of M2. The existing expiry behavior may remain unchanged, but its outcome is outside M2's client-side guarantee and test claims. Do not describe signed anchors as fixing expiry or rely on `expires_at` as a compromised-server security boundary. This accepted risk is stated in SECURITY.md and CLIENT_VERIFICATION_PLAN.md.

Expiry is therefore not an M2 implementation blocker. M2's done criteria cover the signed authorization context and live WebSocket watermark only; they do not include a compromised-server expiry guarantee.

## 6. Live WebSocket high-water mark

Use a second, independent check only for live WebSocket arrivals:

- Keep one connection-local maximum `server_timestamp` across fully verified and accepted messages observed on that connection, including observed state messages. This space-wide-observed mark is intended to catch cross-topic backdating; per-topic chain checks remain separate and authoritative for chain continuity.
- If a newly arriving live message has a timestamp older than the mark, reject it with an explicit stream/chain error rather than silently dropping it.
- Advance the mark only after the message passes all verification, authorization, and chain checks. An invalid far-future message must not poison the mark.
- Do not apply the mark to REST history, gap fills, or replay after restart.
- Reset or re-baseline the mark on reconnect and after subscription changes, following a verified sync.

The current backend has no subscribe/unsubscribe handshake. It registers accepted sockets and broadcasts to them subject to per-member read permission; state messages go to every active member, user or tool, with no capability. Python and TS stream helpers have no topic filter. Configurable subscriptions are future work. Once subscriptions exist, the mark describes only the observed subscription stream, not the whole space.

This is a conservative local anomaly check. Honest cross-topic delivery can be out of order, and a malicious server can advance timestamps to cause denial of service. Those availability tradeoffs are accepted for this optional hardening layer; the mark is not a cryptographic timestamp guarantee.

The baseline live rule still authorizes at the signed historical anchor. If old-anchor messages are to be rejected online, a separate current-or-monotonic-state-head rule and resync policy are required. That optional rule is not part of the baseline and is not a collusion defense.

## 7. Required tests before calling the work done

- Cross-codebase hash/signature vectors for the new field and version, including null anchors and state messages.
- For REST history, gap fills and replay, changing `server_timestamp` does not change the state view or authorization context selected for a message; changing `state_head` invalidates the signature. Live-watermark acceptance and expiry outcomes are separate rules (sections 5 and 6).
- Unknown anchors are rejected; valid historical anchors remain accepted; regular messages cannot use an anchor outside the verified chain.
- State messages with `state_head != prev_hash` are rejected.
- Backend stale-head conflicts and concurrent state/append cases on SQL and Firestore.
- Live older-than-watermark messages fail explicitly; invalid future messages do not advance the mark; history and gap fills remain exempt.
- Reconnect and subscription-change re-baselining, plus Python sync/async parity and TS stream coverage.
- Documentation tests or review checks confirm that no document claims freshness, global ordering, collusion protection, or compromised-server expiry protection.

The existing TS backdated-removal `it.fails` test encodes the retired server–user collusion goal. Replace it with the applicable tests above when implementation starts; do not leave it as a permanent expected failure or claim that a signed anchor alone makes it pass.
