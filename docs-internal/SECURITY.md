# Security

rEEEductio has been designed from the ground up to be secure against a variety of threats,
including a compromised server (or database) that tries to read, modify, or forge the
space's contents.

At the same time, this is a hobby project that has not been independently reviewed for security.
Use it at your own peril.

## Integrity

The space public key is the root of trust for everything in the space.

### Message Integrity
Every message must be signed by its sender, who must be a member of the space.

Messages are identified by the SHA-256 hash of their content.

Each message includes the hash of the previous message in the given topic.

### State Integrity
Each update to the Space state is transmitted and stored as a message in the special "state" topic in the space.  

The validity of the state can be verified by replaying the sequence of updates, verifying that each update is authorized under the previous state.

### Signed State Anchors and Live Streams (M2)

Message signature v2 includes a required-but-nullable `state_head` in the message hash and signature. The hash uses a binary length-prefixed frame, so `|` inside a field cannot change field boundaries or enable re-splitting. Topic and type use restricted slug forms, and data must be canonical standard base64 (or empty), with strict validation on every posting and verification path. Regular messages authorize the sender at that signed position in the verified state chain; unknown anchors are rejected, while valid historical anchors remain readable. State messages additionally require `state_head == prev_hash`, including in direct chain validators. An honest backend checks the anchor before authorization and re-checks both destination and state heads in the append transaction. SDK APPEND retries re-sign with fresh heads; explicit CAS is one attempt. State synchronization is serialized with stream/reset/data-head operations, and durable plus Space-lifetime topic heads are reconciled before stream or historical cache commits. Every returned historical row must have proven hash-chain ancestry; proof-only fetches are authorized, store membership alone is not ancestry proof, and every proven descendant advances the Space anchor even when not cached. Unproven forks fail without cache or head mutation within the SDK's **one-active-writer-per-mutable-store** boundary. Sequential reopen/share is supported; concurrent independent Space writers on one store are unsupported and require separate stores.

State-anchor conflicts use `StateHeadConflictError`, a `ChainConflictError` subclass, so existing retry handlers remain compatible while callers can distinguish them from destination-topic and KV-row conflicts. Both SDKs accept only structured `state_head_conflict` codes or exact normalized state-head details for this subclass; generic, misleading, topic, and KV path/replay/operation conflicts remain base `ChainConflictError`.

The TypeScript Space-wide queue intentionally remains held across network fetches to preserve anchor atomicity, so unrelated work in one Space can wait. Firestore also retains a parent-topic read for every message list because message documents cannot prove the parent schema marker. These are documented throughput costs. Python replay copying now isolates mutable containers while sharing only immutable verified entries; its 10,000-message median fell from 44.412 ms to 0.1037 ms. Both SDKs still copy chain/history containers linearly rather than providing O(1) snapshots.

V1 message signatures and the superseded pipe-joined v2 encoding are rejected with no fallback; existing spaces must be recreated, and legacy message stores fail fast rather than inventing null anchors.

Live WebSocket streams also keep a connection-local high-water mark over fully verified and accepted arrivals. Older live arrivals fail explicitly, invalid messages do not advance the mark, and REST history, gap fills, and replay are exempt. Reconnects and subscription changes reset **only the mark** after a successful verified sync; topic fork heads survive, and failed sync leaves both unchanged. Both SDKs keep topic fork heads for the Space lifetime and serialize stream operations across that Space, preventing overlapping connections from committing from the same old head. TypeScript shares its heads and serialization domain across all MessageStreams from one Space; Python reuses one sync/async stream-state object and lock per Space. Each connection retains its own high-water mark. A new Space instance or client process still cannot detect forks it never observed.

These mechanisms make the authorization anchor tamper-evident; they do **not** prove freshness, prevent replay or omission of old signed messages, protect an offline victim, provide global ordering, or defend against server–user collusion. Clock-based expiry remains the separate honest-server-only defense and accepted compromised-server risk described below.

### Blob Integrity
Blobs are identified by the SHA-256 hash of their content. Direct uploads are hash-checked by the backend. S3 presigned uploads use metadata-only initiation, backend-recorded pending attempts, and unique staging objects: initiation sends no blob bytes and creates no reference. Presigned attempts are disabled until operators verify size-policy enforcement; checksum metadata is trusted only when payload enforcement was separately verified, otherwise completion always streams and hashes the actual bytes. Authenticated completion rechecks membership, current tool expiry, and `create` permission, promotes with a source-ETag guard, and creates the reference only afterward. Conditional attempt updates and `active → deleting → deleted` reference tombstones prevent lost updates. Immutable generation-scoped content keys prevent a stale remover from deleting a newer generation, and per-reference assignment IDs prevent completed attempts from succeeding after remove/re-add. Sequential dedup must match the assignment and generation observed at initiation and provide fresh staging proof; recovery is adopt-only, and every completion revalidates both immediately before commit. Only definitive conditional-write rejections trigger best-effort cleanup of unreferenced generations; ambiguous write outcomes are left for reconciliation. Checksum fallback streams hashes without buffering whole blobs and copies only missing canonical content. Adders and authorized members can finish interrupted `deleting` states instead of leaving content stranded. Legacy references are pinned to their original metadata ETag during removal, so identity checks never depend on millisecond timestamps and have no upgrade/reset window. Administrative deletion also keeps its original generation and metadata version and returns 409 on concurrent modification instead of deleting newer content.

The backend doesn't re-check hashes on download, so both SDKs hash every downloaded blob (direct, presigned URL or redirect) and reject content whose blob ID doesn't match the request before returning bytes. SDKs also use their locally computed upload ID/size and strictly validate completion responses. Presigned URLs must be `https` (`http` only for localhost). Operators must configure staging lifecycle cleanup and POST/GET CORS. Unreferenced objects can remain after partial failures, abandoned staging is removed only by lifecycle, old eager/cross-space references are not repaired, and AWS/external-S3 behavior still requires deployment-specific verification. See [M8_DESIGN.md](M8_DESIGN.md).

### KV Data Store Integrity
Each entry in the Space's key-value store is signed by the user who uploaded it. The signature covers the space, state path (the key), data (the value), writer timestamp, and signed `state_head`.

Automatic SDK writes require an explicit verified-head provider backed by a freshly synchronized state replay, including OPAQUE flows; every retry re-synchronizes and re-signs. An explicit string or null anchor instead selects one caller-responsible CAS attempt. Omitting both, supplying both, or supplying a malformed anchor fails before data-write I/O. A server-provided head signature alone is not proof of chain membership or currency. High-level reads synchronize and authorize the signer at the entry's verified historical anchor; low-level signature-only helpers do not prove write authorization.

The honest backend captures the state head before stateful authorization and uses conditional set/delete transactions that recheck the head and KV-row path, replay ordering, and expected operation. SQLite takes its message write lock before those reads; Firestore retries with fresh snapshots. Conflicts map to HTTP 409 and unsupported store pairings fail closed. These checks prevent a new write from committing with a stale authorization anchor, but do not completely revalidate every ownership/`must_be_owner` ordering condition or make tool-use reservation crash-atomic.

**WARNING**
Unlike the event-sourced key-value store for the space's state, the "data" kv store is not backed by a chain of messages. Historical anchors remain valid on reads, so old signed entries remain replayable, including entries written before a revocation. A compromised server can omit an entry or replace the current value for a given key with any previous signed value for the same key. Conditional writes do not provide retroactive revocation or replay prevention.

The attack can be mitigated somewhat because data entries are timestamped. A client that has the previous entry already cached can compare timestamps and see that a newer entry has been replaced by an older entry. However, a new client or one querying the given key for the first time will not detect the attack; client-chosen timestamps are not a compromised-server freshness guarantee.

The real solution is simply to store any security-sensitive kv data in the space's state rather than in the data store.

### Signature Domain Separation
One Ed25519 identity key signs several kinds of object. Every signed input starts with a versioned label that names its kind, so a signature made for one purpose can never verify as another. Without this, a malicious server could send a data entry or a message hash as the login "challenge" and get back a valid signature on it (finding C1 in [AUDIT_2026_11.md](AUDIT_2026_11.md)).

| Kind | Signed input |
|------|--------------|
| Login | `reeeductio auth v1\|{space_id}\|{member_id}\|{challenge}` |
| Message / state update | `reeeductio message v2\|` followed by the 33-byte typed message hash |
| Data entry | `reeeductio data v1\|{space_id}\|{path}\|{data}\|{signed_at}\|{state_head}` |
| Admin-space registration | `reeeductio space-registration v1\|{space_id}\|{created_by}\|{created_at}` |

The labels and the exact byte layouts are specified in [SIGNATURES.md](SIGNATURES.md), which also covers versioning and how to add a new kind. Signatures without a label are rejected everywhere; there is no fallback.

**Breaking protocol change (November 2026).** Labelled signatures replaced the old unlabelled ones with no compatibility path. Messages, state and data written before the change no longer verify, and old clients can no longer log in. Existing spaces must be recreated.

## Accounts

### Users
Each user is identified by their user id, a 44-byte base64 string beginning with the letter "U" that encodes the user's 32-byte Ed25519 public key.  

A user is made a member of the space by writing their user id to the space state at `auth/users/{user_id}`.

So the first non-root user must be added by the root user.  Then additional users can be added by any member of the space who has the right to create new state entries under `auth/users/`.

### Tools
Tools are like limited user accounts for use by bots or for providing special powers to human users.  Unlike user accounts, tools cannot have roles
- Tools are Ed25519 keypairs identified by `T_` prefix
- Stored at `/state/auth/tools/{tool_id}`
- Can only perform actions explicitly granted via capabilities
- Optional `use_limit` restricts the total number of successful writes
- Optional `expires_at` blocks authentication, reads, writes, and streams after expiry
- Tool usage is tracked separately from regular users

## Authorization

### Capabilities
Granular, signed permissions that control access:
- Each capability specifies an operation (`read`, `create`, `update`, `write`, `delete`) and a path pattern
- Path patterns support wildcards: `{self}`, `{any}`, `{other}`, `{...}` (recursive)

Capabilities can be granted directly to users or to roles
- User capabilities: `/state/auth/users/{user_id}/rights/{capability_id}`
- Role capabilities: `/state/auth/roles/{role_id}/rights/{capability_id}`
- Tool capabilities: `/state/auth/tools/{tool_id}/rights/{capability_id}`

### Role-Based Access Control
Roles provide reusable permission sets for users
- Roles are defined at `/state/auth/roles/{role_id}` with associated capabilities
- Users are granted roles at `/state/auth/users/{user_id}/roles/{role_id}`
- Users inherit all capabilities from their assigned roles
- Role grants can have optional expiration times

### Expiry trust boundary (accepted risk)

Where implemented, clock-based role, capability, tool and invitation `expires_at` checks are retained as a defense for an **honest server against malicious clients**, including backdated writes within the accepted clock-skew rules. They provide **no guarantee against a compromised or malicious server**. The server controls unsigned `server_timestamp` values and can replay old signed messages and state; a signed `state_head` identifies a chain position, not a trusted wall-clock time.

This risk was explicitly accepted on 2026-12-26 and is decoupled from M2's signed-authorization work. Do not rely on `expires_at` as a compromised-server security boundary or describe signed state anchors as solving expiry. See [M2_DESIGN.md](M2_DESIGN.md#5-clock-based-expiry-is-decoupled-and-risk-accepted).

SDK-created invitations default to one complete user/role pair (`use_limit=2`) and a 24-hour lifetime. `max_users=N` / `maxUsers=N` sets `2*N` total writes, not an exact user limit. The invitation private key is a bearer credential for fresh identities, not a person-level ban or mute control. Both SDKs verify tool limits and expiry for accepted STATE writes made while a limit is in force during replay; the backend remains authoritative for limited topic, data, and blob writes, which state replay cannot see. Previously issued presigned S3 POSTs may still write to staging, but completion rechecks current tool expiry and permission before creating a reference. Previously issued presigned download URLs remain usable until their own expiry.


## Authentication

### Cryptographic Authentication
A user authenticates to the space by signing a challenge from the server.

The server's challenge is the standard base64 (with `=` padding) of exactly 32 random bytes. Before signing, clients check that the challenge is exactly that: it must decode strictly to 32 bytes and re-encode to the identical string. Anything else is refused with an authentication error, and nothing is signed or sent to `/auth/verify`. The backend also rejects malformed challenges at verify time.

The client then signs the UTF-8 string

```
reeeductio auth v1|{space_id}|{member_id}|{challenge}
```

binding the login to its purpose, the space and the member. For the admin space, the client learns `space_id` from the `/admin/auth/challenge` response. The challenge format check is an extra layer; the label is what actually stops the login being misused (see below).

### Password-based Login with OPAQUE
Spaces and users within those spaces can optionally enroll themselves to enable a more traditional username and password via the OPAQUE protocol.  This makes Space accounts more convenient for normal users and more compatible with existing infrastructure like password managers.

Note that successful completion of the OPAQUE protocol does not authenticate the user to the Space.  Instead it provides the user with an encrypted copy of their keys for the Space, and a decryption key that can be used to unwrap them.  The user can then use the decrypted private key to authenticate to the space via the normal cryptographic auth mechanism.