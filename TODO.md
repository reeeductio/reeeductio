1. ~~Per-topic message encryption keys, so we could provide some users with limited access to only certain topics~~ ✓
2. ~~Change "channel" to "queue"^H^H^Hspace everywhere to emphasize the "encrypted pubsub" approach, and to sound less like a Telegram/Signal/Matrix/IRC competitor~~ ✓
3. ~~Role-based access control.  Add state under roles/{role_name}/rights/ with the rights for that role.~~ ✓
4. ~~Figure out a plan for /create/channel/{channel_id} or /channels/{channel_id}/create and an /admin API~~ ✓
5. ~~Figure out a plan for /login~~ ✓
6. ~~Add spec for websocket on /channel/{channel_id}/stream~~ ✓
7. ~~Separate keys into "tools" and "users", where users inherit the "user" role by default but tools have only their specific rights~~ ✓
8. ~~Add "self" wildcard for paths~~ ✓
9. ~~Python client library~~ ✓
10. ~~TypeScript client library~~ ✓
11. Allow "@" character in paths, to enable email addresses as usernames in the login program
12. ~~High level client SDKs should have `setEncryptedState()` and `setPlaintextState()` but no ambiguous `setState()` function so it's always super clear what you're exposing to the server~~ ✓
13. Clean up README and other docs for human consumption
14. ~~Rename "new" Python sdk to just python-sdk~~ ✓
15. Add developer docs with hints on how to build a chat app or a forum etc
16. Add developer docs for setting up the backend server
17. ~~Submit opaque_snake and python-sdk to pypi~~
18. ~~Submit typescript-sdk to npm~~
19. ~~Submit backend container image to GHCR~~
20. ~~Add user symmetric key to client SDKs~~ ✓
21. Refactor WebSocket design
    - Add `subscribe` and `unsubscribe` commands
    - Only send messages on topics to which the client is subscribed
    - Automatically subscribe every client to `state` topic, but allow `unsubscribe`
22. Add Markdown doc on invitations
    - QR code
    - Join tool
    - OPAQUE
23. ~~TypeScript SDK: don't use the client's clock to find the chain head~~ ✓
    - `_setState` and `postMessage` in `typescript-sdk/src/client.ts` look up the head with `from: Date.now(), to: 0, limit: 1`. If the client's clock is behind the server's, the message the server just wrote is "in the future", so the lookup misses it and the next write sends a stale `prev_hash` and fails with 409. Seen with `enableOpaque` against a server in a Lima VM. Phones' clocks drift, so this can happen in production too
    - Use an upper bound the client's clock can't affect (e.g. `Number.MAX_SAFE_INTEGER`), or add an explicit "latest" query or `GET .../head` endpoint (the backend already has `get_chain_head`)
    - Chain back-to-back writes from the returned `message_hash` instead of looking up the head again (e.g. `createRole` -> `grantCapabilityToRole` in `enableOpaque`)
    - Retry idempotent helpers on 409. Concurrent writers can still race. It would help if the 409 body included the current head hash
24. TypeScript SDK: keep keys as non-extractable WebCrypto `CryptoKey`s
    - `Space` takes `keyPair.privateKey` and `symmetricRoot` as raw `Uint8Array`s and does all its crypto with `@noble`, so any code running in the app's origin (XSS, a compromised dependency) can copy the keys and keep using them from anywhere. With non-extractable `CryptoKey`s, an attacker can only act while the page is compromised and open
    - Accept key handles, or a narrow signer/decryptor interface, instead of raw bytes for the private key and `symmetricRoot`
    - Derive the message, state, data, and topic keys inside WebCrypto (HKDF from a non-extractable base key) as non-extractable keys too. Sign with WebCrypto Ed25519 and encrypt and decrypt with WebCrypto AES-GCM
    - Keep the derivation byte-for-byte the same as the Python SDK's. All the existing key derivation and signature test vectors must still pass
    - Let OPAQUE login and key import go straight to non-extractable keys (`importKey`/`unwrapKey` with `extractable: false`), so raw bytes exist only briefly
    - WebCrypto is async, so check which sync APIs (e.g. `deriveTopicKey`) have to become async
    - Ed25519 in WebCrypto is recent. Decide what happens on browsers without it: refuse, or fall back to raw keys
    - Motivated by Absurd Money issue 0034
25. SDKs: let invitations assign any roles, not just `user`
    - `createInvitation` (TypeScript) and `create_invitation` (Python) always grant the invitation tool `create` on `state/auth/users/{any}/roles/user` and nothing else, so an app that wants invitees in its own role (e.g. `partner`, `viewer`) has to rebuild the invitation from `createTool` and `grantCapabilityToTool` by hand
    - Take a list of role IDs (default `['user']`, so existing callers don't change) and grant one `create` capability per role on `state/auth/users/{any}/roles/{role}`
    - Optionally take an expiry for the role grants, since `RoleGrant` already has `expires_at` and the server checks it (useful for time-boxed access like an accountant at tax time)
    - Size the use limit to the number of writes the invitee needs (create the user, plus one per role). Since audit M4, `createInvitation` / `create_invitation` set `use_limit = 2 * maxUsers` (one user entry plus the single `user` role grant) and a 24-hour default expiry; with a list of roles this becomes `maxUsers * (1 + roles.length)`
    - Add the matching "accept invitation" helper on the invitee's side: authenticate as the tool, create `auth/users/{U}` for a fresh keypair, and assign each role the invitation allows
    - Motivated by Absurd Money issue 0031
26. Make OPAQUE login work across SDKs
    - A username registered from the TypeScript SDK can't log in from the Python SDK, and vice versa. Each SDK works on its own against the backend
    - It fails in the OPAQUE handshake (`finish_login` in `opaque_snake` raises `AuthenticationError`; `finishLogin` in `@serenity-kit/opaque` fails), before the credential blob is unwrapped. The credential wrap format itself is now the same in both SDKs, with cross-SDK test vectors
    - `opaque_snake` was designed to be compatible with `@serenity-kit/opaque`, so this should work. The fix may be in the SDKs or in `opaque_snake` itself
    - Suspects: client-side key stretching settings (`keyStretching`), client/server identity values, or the base64 conversion between the two libraries (`urlSafeToStandardBase64` in `typescript-sdk/src/opaque.ts`)
    - Start with a test that registers through one library and logs in through the other, using fixed inputs
    - Once it works, remove the warning in `docs/how-to/password-login.md`
27. ~~Client SDKs must verify what the server returns (URGENT). See [docs-internal/CLIENT_VERIFICATION_PLAN.md](docs-internal/CLIENT_VERIFICATION_PLAN.md)~~ ✓
    - Done: hashes, signatures and topic/path checks on every read; AAD on every ciphertext; signed `state_head` on data; client-side replay and authorization of state, messages and data; member removal and grant revocation on the backend
    - Still to do: wipe and re-import the Absurd Music space (old ciphertexts and data signatures no longer verify)
    - Open: TypeScript SDK can't act as a tool; key rotation on member removal
    - Partly done (audit M4): clients check tool `use_limit` and `expires_at` on state writes during replay. Topic, data and blob writes aren't visible to replay, so the client's count is a lower bound on the server's, not full enforcement
28. Decide how much the backend should trust its own database
    - Prompted by audit finding M6 (see [docs-internal/AUDIT_2026_11.md](docs-internal/AUDIT_2026_11.md)): rights and role entries only need a valid signature from *some* key, so anyone who can write to the DB can insert `auth/users/{me}/rights/x` signed with a fresh key and the backend accepts it. The chain-of-trust guard checks only registrations, so it protects one kind of entry and not the others
    - First decide whether "an attacker who can write to the DB but doesn't run the backend" is in the threat model at all (a leaked Firestore credential, a shared SQLite file, a compromised backup restore). Write the answer into [docs-internal/SECURITY.md](docs-internal/SECURITY.md) and [docs/security/threat-model.md](docs/security/threat-model.md)
    - If it's in scope, list every DB-backed input to authorization and decide for each whether the backend re-verifies it: state messages and the current-state index (H5), rights and role entries (M6), role grants, tool definitions and tool usage counters (H9), data entries, blob metadata and references (M8), OPAQUE records (M3), login challenges (L4) and space registrations in the admin space (M10)
    - If it's out of scope, say so plainly and decide what the chain-of-trust guard is for: keep it as defense in depth with its limits documented, or remove it so it doesn't suggest a guarantee it doesn't give
    - Either way, spell out what clients catch on their own. SDK state replay already rejects rights entries from untrusted signers, so a DB-only attacker can fool the backend but not a verifying client. Decide whether "the backend is fooled, but clients notice" is acceptable
    - Evaluate running a full Matrix-style state resolution when the backend first loads a space. That means replaying the whole state chain from genesis and authorizing each message against the state before it, as SDK replay does, instead of trusting stored rights, roles and the current-state index. This would turn many per-entry checks into one, and it would catch a forged row that never went through the chain. Open questions:
        - the cost of a cold load on long chains, given Cloud Run cold starts and several instances
        - whether to cache the result keyed by head hash
        - what to do when replay fails: refuse to serve the space, or quarantine the bad entries and alert
        - how to keep the backend's replay rules matched to the SDKs', for example with the shared scenario fixtures
        - whether it still helps when an attacker writes after the space has loaded
    - If it's in scope, the main answer is probably a separate DB integrity layer (item 29) rather than per-rule checks in `authorization.py`. Every write already goes through authorization before it's stored, so M6 is really a storage-integrity problem
    - M6 has landed as an interim, best-effort guard (`_state_entry_trusted` in `backend/authorization.py`): rights and role-grant entries need a signer who was active when they were written. Revisit it once this item is decided. If item 29 is the route, it becomes defense in depth, and the `test_m6_*` tests become store-level tampering tests
    - Add to the list of DB-backed inputs: the admin-space registry (audit M11, which accepts a registration row without checking its signature), plus `tool_creator` and the `must_be_owner` state-ownership check, which read an entry's `sender` without verifying the entry
29. Add a DB integrity layer to the backend
    - Goal: detect rows that weren't written by the backend, whoever wrote them (a leaked Firestore credential, a shared SQLite file, a tampered backup), without making `authorization.py` defend against its own store. Depends on item 28 putting that attacker in scope
    - Shape: a wrapper around the store interfaces (`sql_message_store`, the Firestore stores, the data, blob-metadata and tool-usage stores). It protects each row on write, checks it on every read, and fails closed on a mismatch. Authorization and `Space` stay unchanged
    - Investigate what's available off the shelf before building anything:
        - tamper-evident or ledger databases and features, such as immudb, ledger tables in Azure SQL / SQL Server, and Amazon QLDB (reportedly discontinued, so check before relying on it)
        - transparency-log libraries such as Trillian or Tessera, for an append-only, verifiable log of state changes
        - managed MAC keys and rotation: Google Cloud KMS MAC keys, Secret Manager, and Tink's MAC primitive and keysets
        - whether Firestore or SQLite offer anything built in, such as encryption at rest with integrity, or audit logs, and what that does and doesn't cover
        - for each: does it work with both Firestore and SQLite, does it fit Cloud Run, what does it cost per read and write, and does it detect deleted or rolled-back rows, or only edited ones
    - If we build it ourselves, the simplest version is an HMAC on every row with a backend-only key, kept in the config file or a secret manager rather than the DB. Questions:
        - what it buys: an attacker with DB access but not the key can no longer forge or edit a row. That includes rows nobody signs, such as tool usage counters, login challenges, blob metadata and references, the current-state index and space registrations
        - what it doesn't buy: no help if the backend itself or its config is compromised, and that is already out of scope as the server-only threat
        - binding: a valid row can be copied or rolled back. The MAC has to cover the space, collection and key or path, and some version or head reference. Even then, deleting rows or putting back an old set of them goes undetected without something covering the whole set, such as a MAC over the chain head or a per-space counter. That part touches the stores' transaction design
        - operations: rotating the key and dual-key verification, sharing it across instances, the Firestore and SQLite migration, and what happens when the key is lost
    - Compare it against the other options in item 28: signatures the backend re-verifies on every entry (they don't cover unsigned rows), and full state resolution at load time (it doesn't catch writes made after the space has loaded)
    - Test at the store level: tamper with any row in any collection (edit, copy to another key, roll back, delete), and the next read must fail
