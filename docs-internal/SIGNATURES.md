# Signature domain separation

Status: normative. Introduced 2026-11 as the fix for finding C1 in [AUDIT_2026_11.md](AUDIT_2026_11.md).

Audience: maintainers who implement or review Ed25519 signing in the backend, the Python SDK or the TypeScript SDK. Anything that signs or verifies must follow this document, and the three codebases must agree byte for byte.

## 1. Purpose and threat

Each member has one Ed25519 identity key. The same key signs several kinds of object: login challenges, messages and state updates, data-store entries, and (for the space key) admin-space registrations. Before this change, each kind was signed as bare bytes with no indication of what it was. If two kinds can ever produce the same bytes, a signature on one is a valid signature on the other.

The login challenge made this exploitable. The client signed whatever string the server sent, so a malicious server could send a data-entry signing input (or a message hash that happened to be valid UTF-8) as the "challenge" and get back a valid data entry or state message signed by the user, the space admin included (C1).

The fix has two layers:

1. **Layer 1, challenge format check.** Clients only sign a challenge that looks exactly like one the server issues (section 5). This is a cheap extra check, not the defence.
2. **Layer 2, labelled signatures.** Every signed input starts with a versioned label naming its kind. Labels are distinct and no label is a prefix of another, so the inputs of two different kinds can never be equal, whatever the fields contain. This is the defence.

## 2. Signature kinds

All signatures are plain Ed25519 (RFC 8032, no prehash, no context) over the bytes below. "UTF-8" means the whole string, label included, is encoded as UTF-8 with no terminator. `|` is a single ASCII 0x7C byte.

| Kind | Label | Signed bytes | Signer | Verifiers |
|------|-------|--------------|--------|-----------|
| Login | `reeeductio auth v1\|` | UTF-8 of `reeeductio auth v1\|{space_id}\|{member_id}\|{challenge}` | The member logging in (user `U…` or tool `T…`) | Backend, at `/auth/verify` and `/admin/auth/verify` |
| Message / state update | `reeeductio message v2\|` | ASCII bytes of the label, then the **33 raw bytes** of the typed message ID (header byte `0x30` + 32-byte SHA-256) | The message `sender` | Backend on post; both SDKs on every read and in state replay |
| Data entry | `reeeductio data v1\|` | UTF-8 of `reeeductio data v1\|{space_id}\|{path}\|{data}\|{signed_at}\|{state_head}` | `signed_by` | Backend on write (and on read for Firestore if configured); both SDKs on every read |
| Admin-space registration | `reeeductio space-registration v1\|` | UTF-8 of `reeeductio space-registration v1\|{space_id}\|{created_by}\|{created_at}` | The **space** key of the space being registered | Backend, when `spaces/{space_id}` is written in the admin space |

### Message v2 hash frame

The message hash is SHA-256 over this binary sequence, not delimiter-joined text:

```text
ASCII("reeeductio message v2|") || u32be(7) ||
field(space_id) || field(topic_id) || field(type) ||
nullable_field(prev_hash) || field(data) || field(sender) ||
nullable_field(state_head)

field(value) = u32be(len(UTF8(value))) || UTF8(value)
nullable_field(null) = u32be(0xffffffff)
nullable_field(value) = field(value)
```

Lengths are unsigned 32-bit big-endian byte counts and must be at most `0xfffffffe`; encoders reject larger values so a real field can never be mistaken for the null sentinel. Empty data has length zero and is distinct from null; null is distinct from the string `null`. A pipe inside a field is just a byte and cannot change field boundaries. No runtime decoder is required: implementations independently build the frame from JSON fields, hash it, and verify the hash and signature.

Validation is centralized in the frame builder and wire-field validation:

- `topic_id` matches `^[a-z0-9][a-z0-9_-]{0,62}[a-z0-9]$` on every backend and SDK path, including empty-list requests.
- `type` is a nonempty ASCII string of `/`-separated segments matching `[A-Za-z0-9._-]+`. Leading/trailing slashes, empty segments, `|`, whitespace, wildcards, and other characters are rejected. Existing state-path validation also applies.
- `data` is canonical standard base64 with correct padding, or the empty string. Strict decoding followed by re-encoding must reproduce the exact input. Whitespace, URL-safe alphabet, bad padding or trailing bits, and `|` are rejected.
- `prev_hash`, `state_head`, and `message_hash` retain required-nullable canonical typed-MESSAGE-ID checks. Missing or malformed values are never coerced to null.

Field encodings:

- `space_id`, `member_id`, `created_by`: typed identifiers exactly as on the wire (44 characters, URL-safe base64 with no padding, e.g. `S…`, `U…`, `T…`).
- `challenge`: the challenge string exactly as issued (44 characters, standard base64 with `=` padding). It is signed as its text, not decoded.
- Typed message ID: the message's `message_hash` string decoded from URL-safe base64 to its 33 bytes. For message signature v2, the hash is SHA-256 of the binary frame above. The typed-ID header remains `0x30` (identifier version 0).
- `path`: the canonical data path, as requested (no leading or trailing `/`).
- `data`: the entry's standard base64 (with padding) string exactly as sent and stored. It is never re-encoded before verifying.
- `signed_at`, `created_at`: base-10 integer milliseconds, no leading zeros, no sign.
- `state_head` in a data entry: the typed message ID string of the state head the writer saw. When there was no state, or the field is absent, null or empty, it is written as the four characters `null`.
- `state_head` in a message v2: a required-but-nullable field containing a canonical typed message ID string or JSON `null`. Missing fields, empty strings and other types are rejected. It is encoded as `nullable_field(state_head)` after `sender` in the binary frame.

Implementations:

| Codebase | Labels and input builders | Sign/verify call sites |
|----------|---------------------------|------------------------|
| Backend | `backend/signatures.py` | Login: `space.py` (`Space.verify_challenge`). Messages: `crypto.py` (`CryptoUtils.verify_message_signature`, used by `space.py` and `authorization.py`). Data: `data_store.py` (`DataStore._verify_data_signature`). Registration: `admin_space.py` (`AdminSpace._verify_space_signature`). |
| Python SDK | `python-sdk/reeeductio/signatures.py` | Login: `auth.py` (`sign_challenge`, `sign_admin_challenge`, used by `AuthSession`, `AsyncAuthSession`, `AdminClient`, `AsyncAdminClient`). Messages: `messages.py` (`post_message`, `post_message_async`, `verify_message`). Data: `kvdata.py` (`compute_data_signature`, `verify_data_entry`). Registration: `client.py` (`AdminClient.create_space`, `AsyncAdminClient.create_space`). |
| TypeScript SDK | `typescript-sdk/src/signatures.ts` | Login: `auth.ts` (`signChallenge`, used by `AuthSession`, `AdminAuthSession`). Messages: `messages.ts` (`postMessage`, `verifyMessage`). Data: `kvdata.ts` (`computeDataSignature`, `verifyDataEntry`). The TS SDK does not create admin-space registrations. |

OPAQUE adds no signature kind of its own: its records are ordinary data entries (`opaque/server/setup`, `opaque/users/{username}`). Invitations are tool keys that log in and write state like any other member, so they use the login and message kinds.

### Admin-space login

Admin clients log in through `/admin/auth/challenge` before they know the admin space ID. The challenge response therefore carries `space_id` (the backend includes it for every space, and the regular SDK sessions ignore it in favour of the ID they already hold). Admin clients require it to be a well-formed space ID (`S…`, 44 characters, 33 bytes decoded) and refuse to sign otherwise. The label already stops this login being used as any other kind of signature. A malicious server can still pick which space ID goes into an admin login, so for the admin space the space binding only holds against an honest server.

## 3. Label rules

1. A label has the form `reeeductio <kind> v<N>|`, all ASCII: the word `reeeductio`, one space, a lower-case kind name (letters and `-`), one space, `v` and a positive decimal version, and a trailing `|`.
2. Every label ends in `|`, and the kind name contains no space or `|`. So no label is a prefix of another, and a label is never ambiguous with the field that follows it.
3. The label is the first thing in the signed bytes, every time. Nothing is signed without a label.
4. Each codebase defines its labels as constants in **one** module (the files in the table above), and lists them all in `ALL_LABELS`.
5. All signing and verifying goes through that module's `sign` / `verify` helpers, with input built by its `*_signing_input` / `*SigningInput` helpers. No other code builds signature input by hand or calls the raw Ed25519 primitive. The helpers refuse input that doesn't start with a known label, which catches mistakes in tests and new code.
6. The raw primitives (`reeeductio.crypto.sign_data` / `verify_signature` in Python, `signData` / `verifySignature` in `typescript-sdk/src/crypto.ts`) are internal and no longer exported from the SDK package roots. The backend's `CryptoUtils` no longer has a raw `verify_signature`. Use `reeeductio.signatures` or the `sign` / `verify` exports of the TS package instead.

The AES-GCM associated-data strings (`reeeductio message v1|…`, `reeeductio data v1|…`, see [CLIENT_VERIFICATION_PLAN.md](CLIENT_VERIFICATION_PLAN.md)) follow the same naming style but are a different primitive: they are only ever passed to AES-GCM and never signed, and the signature helpers can't produce them because their fields differ. Don't sign an AAD string.

## 4. Versioning

- **When to bump.** Any change to the signed bytes of a kind (a field added, removed or reordered, a different separator, a different encoding of a field such as base64 variant or `null` handling) or to what the signature means (who may sign it, what a verifier concludes from it) needs a new version. Changes that leave the bytes and meaning identical (renaming a helper, moving a file) do not.
- **How to bump.** Add a new label (`v2`) for that kind. Change all three codebases in the same release, in lockstep: label constant, input builder, every signer and verifier, the docs in this file and in SECURITY.md / API.md / openapi.yaml, and the test vectors (section 6). Never reuse a retired label for a different layout.
- **Verifiers and unknown or old versions.** A verifier accepts exactly the current label for each kind and rejects everything else: older versions, unknown versions, and unlabelled input. There is no fallback and no "try the old format too". If a future release really needs a migration window, that is a separate design decision, written up here first.
- **This release is a clean break.** v1 replaced the unlabelled signatures with no compatibility. Data, messages and state signed before it fail verification, and old clients can't log in. Existing spaces must be recreated.
- **Message v2 (decided 2026-12-26; binary frame revised before first commit).** Message and state signatures use `reeeductio message v2|` and the binary length-prefixed frame above, including `state_head` after `sender`. V1 signatures and the superseded pipe-joined v2 encoding are rejected with no fallback; existing spaces must be recreated. The typed-ID header version and encryption AAD are unchanged. Backend, both SDKs, stores, API models and test vectors must change in lockstep.

### Adding a new signature kind

1. Pick a kind name that isn't used (check `ALL_LABELS` in all three codebases) and write its row in the table in section 2: label, exact byte layout with every field's encoding, signer, verifiers.
2. Add the label constant and an `*_signing_input` builder to `backend/signatures.py`, `python-sdk/reeeductio/signatures.py` and `typescript-sdk/src/signatures.ts` (skip a codebase only if it never signs or verifies that kind, and say so in the table). Add the label to `ALL_LABELS`.
3. Route every signer and verifier through `sign` / `verify` with that builder.
4. Add a vector for it to all three `test_signatures` suites (section 6), plus tests that an unlabelled signature and each other kind's vector signature are rejected for it.
5. Update SECURITY.md, and API.md / openapi.yaml if the signature crosses the API.

## 5. Login challenge format (layer 1)

The backend issues `base64.b64encode(secrets.token_bytes(32))`: standard base64 with the `+` `/` alphabet and `=` padding, 44 characters, the last one `=`.

Before signing, every client checks the challenge is exactly that. The check is strict:

1. It must be a string.
2. It must decode as standard base64 with no characters outside the alphabet (no whitespace, no URL-safe `-` `_`, padding required).
3. The decoded value must be exactly 32 bytes.
4. Re-encoding those bytes must give back the identical string, which rules out non-zero trailing bits and other non-canonical forms.

If any check fails, the client raises `AuthenticationError` (both SDKs) before signing anything, and never calls `/auth/verify`. This applies to `AuthSession`, `AsyncAuthSession`, `AdminClient` and `AsyncAdminClient` in Python and to `AuthSession` and `AdminAuthSession` in TypeScript. The backend applies the same check in `Space.verify_challenge` and rejects a malformed challenge before looking at the signature.

This check is in addition to the auth label, not instead of it. The label alone is enough to stop a login signature being used as any other kind. The format check means the client never signs server-chosen bytes beyond 32 random-looking bytes, which narrows what a malicious server could do if a future kind were ever added without a label.

## 6. Cross-codebase test vectors

A fixed seed and fixed inputs, with the expected signatures hard-coded, are checked identically in:

- `backend/tests/test_signatures.py`
- `python-sdk/tests/test_signatures.py`
- `typescript-sdk/src/__tests__/signatures.test.ts`

Ed25519 is deterministic, so any difference in a signing input between the codebases shows up as a different signature. The vector values:

| Name | Value |
|------|-------|
| Seed | bytes `0x00, 0x01, …, 0x1f` |
| Public key (hex) | `03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8` |
| Space ID / user ID | `SAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4` / `UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4` |
| Challenge | `ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=` (bytes `0x20…0x3f`) |
| Legacy v1 message hash (data vectors and v1-rejection tests) | `MNe4FJD5dTrx-mqKQlF9QxleqxlmdNI3KyZNAbtXg1WN`, the hash of a state message at `auth/users/{user}` with data `eyJyb2xlIjoiYWRtaW4ifQ==`, sent by the user, `prev_hash` null |
| Message v2 null anchor (binary frame) | State topic, type `auth/users/{user}`, `prev_hash=null`, `state_head=null`, the same data and sender. Hash `MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY`; signature `PnCEmIIYmXyigvkoRni+9rhHHiTWlDZM22mt2OaY9SaEwuNo1zCAEHwoBsoCjkXoLTDt867GBkrZbuz2n3mpBw==` |
| Message v2 non-null anchor (binary frame) | Topic `chat`, type `chat.text`, `prev_hash=null`, `state_head=` the null-anchor hash above, the same data and sender. Hash `MEjp92pzwPSZ_sS4dhG109sUTMnt6OfjHotO94M_3ZL3`; signature `ixS9LhNGK5oUCPoYV0vgz4B4vkGQEzos0Ifjg0g5vWqskvsoF2z3yJQbWN6cHJzRVajUIC95BSYsfNPmXTLmAA==` |
| Data entry | path `profiles/alice`, data `aGVsbG8=`, `signed_at` `1700000000000`, `state_head` the legacy v1 message hash (and a second case with `null`) |
| Registration | the space ID, `created_by` the user ID, `created_at` `1700000000000` |

Each suite checks the derived identities, the exact signing-input bytes, the expected signature for every kind, that the SDK or backend entry points produce or accept those signatures, and that each kind's signature (and the old unlabelled signature) is rejected by every other kind's verifier.

To regenerate (only after a deliberate version bump), print the new signatures from the backend implementation and paste them into all three suites:

```
cd backend && .venv/bin/python tests/test_signatures.py
```

Then run all three suites. They must agree without editing anything else.
