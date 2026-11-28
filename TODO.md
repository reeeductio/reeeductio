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
    - Take a `useLimit` and default it to the number of writes the invitee needs (create the user, plus one per role), so an invitation is single-use by default. The server already enforces `use_limit` on tools, but `createInvitation` never sets it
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
    - Open: TypeScript SDK can't act as a tool; tool use limits aren't checked on the client; key rotation on member removal
