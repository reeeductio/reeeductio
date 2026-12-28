# Client-side verification plan

Status: in progress (opened 2026-11-27)

## Problem

The SDKs are meant to protect users from a malicious or compromised server. Today they mostly don't. The backend checks signatures, hashes and authorization on write, but the Python and TypeScript clients accept almost anything the server sends back. A server that misbehaves can:

- serve one path's encrypted value in place of another's (data and state). Everything under the same key decrypts cleanly, because no ciphertext is bound to its context
- invent messages or state from any sender, with valid hashes. The hash covers the sender but needs no key to compute, and no client checks message signatures
- make up `auth/` state (members, capabilities, roles), which is plaintext

The key fact behind the whole plan: **a valid signature proves nothing unless the client also checks that the signer is a real member.** The server can generate keypairs of its own. That leaves two real defenses:

1. **Symmetric keys the server doesn't hold.** If every ciphertext is bound to its context with AES-GCM associated data (AAD), the server can't move old ciphertexts or make new ones.
2. **A chain of trust the client checks.** `space_id` is the creator's public key, so a client can check that a signer reaches it through `auth/users/...` (or `auth/tools/...`) entries.

### Out of scope

A removed member working with a malicious server can still backdate data writes. See the known limit under step 3. Protection against a compromised server for clock-based authorization expiry is also risk-accepted; see the expiry rule below.

For state and messages, the goal is **fork detection**, not fork prevention. A malicious server can always drop the end of a chain, and a member working with it can then append a different history. A client with a local store has a head it has already seen, so a chain that doesn't contain that head proves a fork or rollback. That is a hard failure. The head is stored explicitly per topic and never chosen by timestamp; see "Local store: fork anchors" below. A brand-new client can't detect this. Closing that gap would need clients to compare heads with each other (for example signed checkpoints passed between them), which is future work.

Rollback and omission are accepted for the data store. A server can serve an older signed value at the same path, or answer 404. Data is plain signed key-value storage. State exists for anything that needs client-checkable history.

## What the clients do today

Python ([client.py](../python-sdk/reeeductio/client.py), [state.py](../python-sdk/reeeductio/state.py), [messages.py](../python-sdk/reeeductio/messages.py)) and TypeScript ([client.ts](../typescript-sdk/src/client.ts), [state.ts](../typescript-sdk/src/state.ts), [messages.ts](../typescript-sdk/src/messages.ts)) behave the same way unless noted.

| Read path | Hash | Signature | Other gaps |
|---|---|---|---|
| `get_messages` / `getMessages` | yes | no | With no cache, the chain is anchored to its own first message. The returned `topic_id` is never compared with the topic requested, so another topic's chain also passes |
| `get_message` (single) | no (Python) | no | Unverified messages are written to the local store |
| `stream_messages` | no | no | |
| `get_state(path)` | no | no | Never checks that `type == path` or `topic_id == "state"`, so any state message can be served for any path |
| `get_state_history` | no | no | |
| Chain validation helpers | | | Skip the hash check when `data` is missing. Python skips on `None`, TS on any falsy value, **including `""`** |
| Data (`get_*_data`) | n/a | yes (see below) | No AAD |

### `data: null` vs `data: ""`

No message is ever created with `data: null`. The backend requires the field ([main.py](../backend/main.py) `MessagePost`, `Message`), and SQL stores it as `TEXT NOT NULL`. **Empty data (`""`) means a state delete.** See [space.py](../backend/space.py) `operation = "delete"`, and the CLI's user and tool removal, which calls `set_plaintext_state(path, "")`. These delete messages carry a normal hash over the empty string, so they need no special case: always verify the hash, and reject a message whose `data` is missing.

## Already done (uncommitted as of 2026-11-27)

The data store now checks signatures on read, in both SDKs:

- `verify_data_entry` / `verifyDataEntry` checks the signature against the space and the path *requested*. It raises or throws `SignatureError`, a subclass of `ValidationError`.
- An optional `expected_signer` / `expectedSigner` on the data getters. User-private reads always require that the caller signed the entry.
- Tests: [test_data_verification.py](../python-sdk/tests/test_data_verification.py) and [kvdata.test.ts](../typescript-sdk/src/__tests__/kvdata.test.ts).

**This alone doesn't stop the data swap attack.** A server can sign account B's ciphertext as a new entry at `accounts/A` with a keypair it made itself. It's only caught where the caller passes `expected_signer`. Step 2 below (now done) fixes it for encrypted data. Keep the signature check anyway: it is the base that step 3 (chain of trust) builds on.

## Plan

### Step 1: small holes (both SDKs) — done 2026-11-27

Tests: [test_message_verification.py](../python-sdk/tests/test_message_verification.py) and [messageVerification.test.ts](../typescript-sdk/src/__tests__/messageVerification.test.ts). In TS, streamed messages are verified in `handleIncomingMessage`. Apps must call it for every streamed message.


- Verify hashes everywhere a message comes in: `get_state`, `get_state_history`, `get_message`, gap fill, `stream_messages`, plus the existing `get_messages`.
- Check the returned `topic_id` against the topic requested. In `get_state`, also check `type == path` and `topic_id == "state"`.
- Remove the missing-data skip in the chain helpers. Reject `data` that is `None` or `undefined`, and hash `""` like any other value.
- Verify message signatures: Ed25519 over `reeeductio message v2|` + the decoded `message_hash` (see [SIGNATURES.md](SIGNATURES.md)), with the key taken from `sender`. The v2 hash includes the required-nullable `state_head`. On its own this only proves the sender's key signed. It matters once steps 2 and 3 are in.
- Verify messages before writing them to the local store.
- Error type: `ChainError` for hash and chain failures, `SignatureError` for signature failures.
- Type-check every field before hashing (added 2026-11 for audit H2): `message_hash`, `topic_id`, `type`, `sender`, `signature` and `data` must be strings, `prev_hash` a string or null, `server_timestamp` a safe integer. Data entries likewise (`data`, `signature`, `signed_by` strings, `signed_at` a safe integer, `state_head` a string or null). Failures raise `ValidationError`. In TS, `data: []` hashed like `""` but read as a write.

### Step 2: bind every ciphertext with AAD (both SDKs) — done 2026-11-27

Built as `message_aad` / `messageAad` and `data_aad` / `dataAad` in each SDK's crypto module. Tests: [test_aad_binding.py](../python-sdk/tests/test_aad_binding.py) and [aadBinding.test.ts](../typescript-sdk/src/__tests__/aadBinding.test.ts), which include a format vector shared by both SDKs. Change from the table below: state uses the message AAD (topic `state`, path as the type) instead of a separate state label, since state messages are just messages. The OPAQUE credential wrap is unchanged. Each user's wrap key comes from their own password, so swapped blobs can't decrypt.

**Not yet done:** wipe and re-import the Absurd Music space. Its existing ciphertexts won't decrypt with the new SDKs.

The server holds no symmetric keys, so a ciphertext tied to its context can't be moved or re-signed by the server. This is the real fix for every piece of encrypted content: data, state and messages.

AAD strings as planned. The leading label separates the cases and gives room for future versions:

| Content | AAD |
|---|---|
| Data, shared | `reeeductio data v1\|{space_id}\|{path}\|{signed_by}` |
| Data, user-private | same as shared, under the user data key |
| State | `reeeductio state v1\|{space_id}\|{path}\|{sender}` |
| Messages | `reeeductio message v1\|{space_id}\|{topic_id}\|{type}\|{sender}` |

The writer's ID is in the AAD so the server can't re-sign the same ciphertext under a keypair it made itself. Leave `prev_hash` out, since the AAD has to be fixed before the append-retry loop knows the head. An insider who holds the key can still forge content. Step 3 handles insiders for plaintext. For encrypted content, insiders are out of scope.

**Migration: clean break.** The only deployed instance is one Absurd Music space with a handful of albums, and all of it can be re-imported from a laptop. Losing play counts is acceptable. No support for reading old ciphertexts. Wipe and re-import after shipping.

Blobs already accept optional AAD, and their DEKs live inside encrypted data or messages that step 2 already binds. No change is needed unless an app wants blob-level binding. Blob downloads are checked against their content-addressed ID, and uploads use the locally computed ID (audit H3), so a plaintext blob can't be swapped either.

### Step 3: client-side authorization (both SDKs) — done 2026-11-27

Built as `authz.py` / `authz.ts` (the rules) and `replay.py` / `replay.ts` (the replay, plus `authorize_message` and `authorize_data_entry`). State reads, message reads and data reads all check against the verified replay. Under M2, ordinary message authorization uses the signed `state_head` and `view_at_head` / `viewAtHead`, not the unsigned server timestamp or the former five-second timestamp allowance. Tests: [test_state_replay.py](../python-sdk/tests/test_state_replay.py), [stateReplay.test.ts](../typescript-sdk/src/__tests__/stateReplay.test.ts), and parity tests against the real backend ([test_state_replay_e2e.py](../python-sdk/tests/test_state_replay_e2e.py), [stateReplay.e2e.test.ts](../typescript-sdk/src/__tests__/e2e/stateReplay.e2e.test.ts)).

Two more backend bugs turned up while porting, now fixed on both sides: deleting a capability or role grant failed (the grant check ran on the empty data), and a tool could only grant roles with no rights (role grants checked the tool's user rights, which tools never have).

Still open:
- The TypeScript SDK can't act as a tool, so invitation flows are covered end to end only from Python.
- For data, the client can't tell create from modify, so `must_be_owner` on modify is taken on trust. The backend's conditional path/replay/operation rechecks narrow write races but do not completely revalidate every ownership ordering condition.
- The admin space's extra rules (space registrations) aren't replayed; the general rules still apply.

**Tool limits and expiry (M4, implemented 2026-12-27).** The Python and TypeScript replays derive each tool's accepted, limited STATE-write positions from the verified chain. A write consumes budget only when the registration in force immediately before it has a non-null `use_limit`, exactly matching the backend. Before accepting another state message from that tool, both SDKs check that registration: a non-negative safe-integer `use_limit` must exceed the prior limited-STATE-write count, and `expires_at` must not be earlier than the event's `server_timestamp` (equality remains valid). Unlimited writes are uncounted, so adding, removing, or re-adding a limit cannot make an honest history fail replay. Deletes count while limited, delete/recreate does not reset usage, malformed definitions fail closed, and rejected candidates do not increment usage. Cache reconstruction and replay `copy()` / `clone()` preserve or isolate this derived state correctly. Read-side topic/data authorization never increments it. The shared `m4_tool_usage_scenarios.json` transitions run against the backend and both replays and assert identical decisions and counts.

This is deliberately a **STATE-visible lower-bound check**, not a replica of the backend's all-write counter: limited topic, data, and blob writes are invisible to state replay. It detects excess limited state writes in verified histories without falsely rejecting an honest history merely because off-state writes also consumed the backend budget or because a limit was added after earlier unlimited writes. Expiry remains the accepted honest-server defense described below, not a compromised-server guarantee.


This protects plaintext content, above all `auth/` state and state deletes (which have empty data and so no ciphertext). It also replaces `expected_signer` as the general check on who wrote something. The client checks capabilities, not just membership.

#### Rules decided 2026-11-27 (backend part done)

The backend didn't enforce member removal: a delete (empty data) still counted as a value, so a removed user kept their login, session and rights. Before porting, the rules were settled and the backend fixed to match:

- **Delete means gone.** A state message with empty data deletes its path, effective from that message. Deleted paths read as absent everywhere: membership, trust, "does this exist" (so re-creating counts as `create`), and rights and role listings. Deleting `auth/users/{id}` or `auth/tools/{id}` removes the member. No `disabled_at` or similar fields: the chain's own events and timestamps are enough.
- **No cascade.** A member is trusted (active) if their registration currently exists and says `"enabled": true` (AUDIT_2026_11 M9), and its signer was active when it was written. Removing someone doesn't remove the members they added. Otherwise, deleting a used invitation tool would lock out everyone who joined with it.
- **Server checks current state; clients look into the past.** Every incoming write is checked against current state. The server's only look at history is a best-effort tampering guard (M6): for registrations, user/tool/role capabilities and role grants, it requires a valid signature and walks the signer back to the space admin, judging activity at `server_timestamp - 1`. On an append-only honest store that answer is stable, so it's cached per auth-entry message hash while the entry currently in force is read fresh. Hash and signature verification precede every cache lookup, preventing a hash-reusing forgery from inheriting or poisoning cached trust. It catches simple records inserted straight into the database with a fresh key, but it does not re-authorize the historical grant, detect every forged delete, prevent replay, or stop server–user collusion. Because `server_timestamp` is unsigned, an attacker who rewrites existing database history can also manipulate this guard and its cache. Clients still replay and authorize every state write against the preceding verified state.
- **Timestamps strictly increase along each topic's chain.** Each message gets a timestamp later than the one it links to. This keeps transport and clock-based expiry behavior ordered; ordinary M2 authorization selects state by the signed head instead.
- **Clock-based authorization expiry is an honest-server defense only (risk accepted 2026-12-26).** Where implemented, an honest backend compares role, capability, tool or invitation `expires_at` with the event's own time: the new message's `server_timestamp`, or a data entry's `signed_at`. This defends against malicious clients within the accepted clock-skew rules. A malicious server controls unsigned timestamps and can replay old signed messages and state, so clients get no compromised-server expiry guarantee. This is decoupled from M2's signed-authorization work.
- **Port what's enforced, not what's written.** `verify_tool_creation` is never called. Tool creation is authorized by `create` on `state/auth/tools/{id}`, plus the usual capability-grant checks. Granting an individual capability counts only the granter's direct rights, while role grants also count rights held through roles. That difference is unchanged for now.
- Removed: the chain-of-trust cache (never cleared), the defensive signer checks (they read `signed_by`, a field state messages don't have, so they never ran), and the self-signed check (it would have revoked members who edit their own registration).

Tests: [test_member_removal.py](../backend/tests/test_member_removal.py).

#### State: replay forward, once

- The client replays the `state` topic forward from `prev_hash = null`, never from a starting point the server picks. It keeps the result in its local store. The only starting trust is the root key, which is `space_id`. The first message needs no special rule: the general rule below applies to the empty state, in which only the root key has any rights, so only the root key can write it.
- Each new state message is checked against the state just before it: valid hash and signature, a trusted sender, and the capability for that operation (`create`, `modify` or `delete` on `state/{path}`).
- The rules are ported from the backend's [authorization.py](../backend/authorization.py): the chain of trust back to the creator's public key, plus capability and role evaluation. They must match exactly. An honest server applies the same rules on write, so any message the client rejects means the server misbehaved. That is a hard failure, not a fork to resolve.
- **M2 (implemented 2026-12-26):** order and the selected authorization context come from the hash chain and signed `state_head`, not from `server_timestamp`. The hash uses a binary length-prefixed frame so field contents cannot be re-split, with strict topic/type slug and canonical-base64 data validation. Regular messages authorize at `view_at_head` / `viewAtHead`; state messages require `state_head == prev_hash`, including in direct chain validators. `server_timestamp` remains unsigned; its use in clock-based expiry is only the accepted honest-server behavior described above. The former timestamp-view helpers were removed.
- **Conflict taxonomy:** state-anchor failures use `StateHeadConflictError`, a `ChainConflictError` subclass, while destination-topic and KV-row conflicts remain base `ChainConflictError`. Existing retry handlers catch the base class. Both SDKs require a structured `state_head_conflict` code or exact normalized state-head detail for the subclass; generic, misleading, and KV path/replay/operation details do not qualify.
- This is state resolution, but done once and only forward. Nothing ever re-resolves the past.
- The same replayed state is used to authorize message senders on other topics.

#### Data: authorize against a point in state

The data store has no order the client can check against state, so each entry carries its own anchor:

- **Field `state_head`:** the hash of the newest state message the writer had verified. It is covered by the data signature: `space_id|path|base64(data)|signed_at|state_head`.
- **Reader:** require `state_head` to be in the reader's verified state chain, syncing state first if the head is newer than the local copy. Then check that at that point in the chain, `signed_by` was a trusted member and held `write` on `data/{path}`. Reject the entry if `state_head` isn't in the chain. Valid historical anchors remain readable.
- **Writer:** automatic writes require a provider backed by a freshly synchronized, fully verified `StateReplay`; high-level Space and OPAQUE writers supply `sync_state()` / `syncState()` providers. Every conflict retry calls the provider again and recomputes `signed_at` and the signature. An explicit string or null anchor instead selects exactly one caller-responsible CAS attempt. Omission, supplying both, or malformed/noncanonical anchors fails before data-write I/O. Never use the server's reverse-head response as an automatic write anchor: its signature alone does not prove chain membership or currency.
- **Backend:** require the supplied head to be current before stateful authorization, then conditionally recheck it inside the set/delete data-write transaction. The transaction also revalidates stored path, `signed_at` replay ordering, and expected operation; SQLite holds the message write lock and Firestore retries with fresh snapshots. Conflicts map to HTTP 409 and unsupported store pairings fail closed.
- **Low-level helpers:** signature/expected-signer checks alone do not prove chain membership, currency, or write authorization. High-level callers must use the verified replay and `authorize_data_entry` / `authorizeDataEntry`; explicit-head writers are responsible for their CAS choice.

This avoids comparing state timestamps: `signed_at` is the writer's clock and state times are the server's. It does not make `signed_at` a trusted freshness or compromised-server expiry signal.

#### Known limit: ex-members working with a malicious server

A removed member still holds their key. Working with a malicious server, they can write a data entry anchored to a `state_head` from before their removal, and readers will accept it. No scheme inside the data store can prevent this. The only real defense for encrypted data is to rotate the data key when a member is removed, so their new ciphertexts won't decrypt. Today the space's symmetric root never changes, so key rotation is future work. Until then, this limit is accepted.

Independently of collusion, the data store remains vulnerable to omission and replacement: a server can answer 404 or serve an older signed value at the same path. Historical anchors remain valid, and conditional writes only prevent new stale writes; they do not retroactively revoke or make old entries unreplayable. Tool-use reservation is separate from the data transaction, so a process crash can still leak a reserved use.

### Local store: fork anchors (audit H4 and M1) — done 2026-11

The audit found that the local store could be used against the fork detection above: rows were overwritten (so a server could rewrite a cached `server_timestamp`, which no hash or signature covers), the "newest" cached message was picked by timestamp, topic reads accepted a new chain from genesis, and messages were cached before they were authorized. Both SDKs now follow these rules ([topic_cache.py](../python-sdk/reeeductio/topic_cache.py), [topic_cache.ts](../typescript-sdk/src/topic_cache.ts)):

**Concurrency boundary:** use **one active Space writer per mutable local store**. Sequential close/reopen or sequential use of the same persistent store is supported. Concurrent independent Space instances writing the same store are explicitly unsupported; their per-Space locks do not serialize one another, and the no-mutation/fork guarantees below do not claim to cover that configuration. Concurrent independent clients need separate stores.

- **The store never overwrites a message.** The first verified copy of a hash is kept.
- **Each topic has an explicit head**, the newest message of its cached chain, kept in its own row (`get_head` / `getHead`). It advances only along the chain (the new message's `prev_hash` is the head and its timestamp is later), survives restarts, and is kept when older messages are pruned. It is the fork anchor.
- **State:** `sync_state` rebuilds the cached chain from the stored head by following `prev_hash`, and the head must be in the verified chain afterwards. Each fetch starts at the verified head's timestamp and the server must return the head first, so dropping or replacing it is caught even when nothing new was added. Only `sync_state` writes state to the store; `get_messages("state")` and `get_message("state", …)` are answered from the verified replay. Candidate preparation, verification, and commit are serialized with streams, resets, and data-head providers so a delayed candidate cannot replace a newer verified head.
- **Other topics:** new messages must extend the reconciled durable/Space head, directly or through gap fills fetched by hash. A `prev_hash` of null, a link elsewhere, or a timestamp at or before the message linked to is a `ChainError`. The chain is checked on every read, cached or not.
- **Durable and Space heads are reconciled before every stream or historical cache commit.** If they differ, their ancestry must be proven with hash-linked messages before either advances. Every returned or evidence row must belong to a continuous proven chain, proof-only fetches are authorized too, and every proven descendant advances the Space anchor even when deliberately not cached. Store membership alone is not ancestry proof. Valid historical ancestors and extensions remain readable; contradictory anchors, missing links, and over-limit gaps fail without cache or head mutation within the one-active-writer boundary above.
- **Timestamps strictly increase along every chain,** in the cache, gap fills and streams (part of audit M2). Timestamp order may choose an ancestry-walk direction, but is never evidence of ancestry by itself.
- **Authorize before caching,** on every path, and cache only what extends the reconciled chain.
- **Streams** (Python `stream_messages`, TS `handleIncomingMessage`) follow the same rules against the cached head, or the last streamed message of the topic when there is no store. These no-store topic heads are persistent Space-lifetime fork anchors in both SDKs, not connection-local watermark state; reconnect reset preserves them.

### Live WebSocket watermark (M2) — done 2026-12-26

Each connection also keeps a high-water mark over fully verified and accepted **live** arrivals, including state messages. An older arrival raises an explicit chain error. The mark advances only after verification, authorization, chain checks, and cache/head commits; invalid far-future messages and other rejections advance neither cache, heads, nor mark. REST history, gap fills, and replay after restart are exempt. Reconnects and subscription changes reset **only the mark** after successful verified sync, and creating a TypeScript connection URL performs that reset automatically. Topic heads survive reset; failed sync leaves both the old mark and heads intact.

TypeScript shares Space-lifetime topic heads and a serialization domain across all MessageStreams from one Space, including gap fetches, commits, and reset; each stream retains its own high-water mark. Python reuses one Space-lifetime sync/async stream-state object and lock across reconnects, covering planning, gap fetches, authorization, commits, and head updates so overlapping connections cannot race from the same old head. Creating another stream on the same Space does not start a new observation epoch; a separate Space instance does. The mark covers only observed live traffic, not the whole space, and is an anomaly check rather than a cryptographic timestamp or freshness guarantee.

A brand-new client, a separate Space instance, or one reading with `use_cache=False` and no previously observed heads still can't detect a fork it never observed: it has no head to compare with. Creating another stream on the same Space does not erase its anchors, and resetting the watermark is not permission to forget topic fork heads.

## Testing

Use the same approach as the data tests: an in-memory fake server that can be told to misbehave. Each step should cover at least:

- swapped, spliced or retargeted messages and state, including entries from another topic or path
- a nulled `data` field, an altered `type` or `topic_id`, a bad signature
- a message signed by a keypair the server made itself, with a valid hash and signature
- for step 2: a ciphertext moved to another path or topic, and a ciphertext re-signed under a new sender
- for step 3:
  - a chain of trust broken at each link
  - a state change the prior state doesn't allow
  - a removed member (a delete) who then writes state
  - a tool created by an untrusted user
  - data whose `state_head` isn't in the chain
  - data from a signer without `write` at its `state_head`
  - data anchored before the signer joined

Run the e2e suites against the local stack after each step (`restart_e2e_containers.sh`).

### Python sync/async parity

The Python SDK's `Space` and `AsyncSpace` each have their own copy of most of the client logic, so every check is written twice. The Python security unit tests (`test_aad_binding.py`, `test_state_replay.py`, `test_message_verification.py`, `test_data_verification.py`) run each test against both classes, using `@both_classes` from [tests/parity.py](../python-sdk/tests/parity.py). Each async test was checked to fail when the matching async code is broken. [test_api_parity.py](../python-sdk/tests/test_api_parity.py) fails if a method or parameter is in one class and missing from the other. Both classes share one verified message fetch (`messages.get_messages` / `get_message` and their async versions). New security tests should use `@both_classes` too.
