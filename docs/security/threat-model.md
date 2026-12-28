# Threat Model

This page describes what rEEEductio is designed to protect against, what it explicitly does not protect against, and the honest status of its security review.

## Principals

| Principal | Description |
|-----------|-------------|
| **Space creator** | Holds the space's Ed25519 private key; has full implicit access to the space |
| **Space member** | A user or tool with explicitly granted capabilities |
| **Server operator** | Runs the rEEEductio server and has access to the database and object store |
| **Network attacker** | Can observe or intercept traffic between client and server |
| **Passive third party** | Can read data that leaks outside the system (e.g. backups, logs) |

## In scope — threats we aim to prevent

### Honest-but-curious server

A server that follows the protocol correctly but reads everything it can.

- **Message content**: Server sees only AES-GCM ciphertext. Without the `symmetricRoot`, content cannot be decrypted.
- **State content**: Same — encrypted at rest.
- **Blob content**: Encrypted with a per-blob DEK. The server stores ciphertext only.
- **Forgery**: The server cannot forge messages, state or data *from existing members*, because it doesn't have their Ed25519 private keys. It also can't get away with writes signed by a keypair it made up. Clients replay the state chain from the start and check each change against the state before it, then check every message sender and data writer against that verified state. Encrypted content has a second layer: the server has no keys to make ciphertexts, and moved ciphertexts fail to decrypt (see [associated data](internals.md#binding-ciphertexts-to-their-context)).

### Message tampering

- Each message includes an Ed25519 signature from its sender. A modified message will have an invalid signature.
- Each message includes `prev_hash` — the SHA-256 hash of the previous message. Inserting, deleting, or reordering messages breaks the chain and is detected by clients.

### Unauthorized access

- Non-members cannot authenticate (the challenge-response requires an Ed25519 private key that only space members hold).
- Members are limited to their granted capabilities; the server enforces these against the signed capability entries in the space's state.
- Removed members are disabled (`"enabled": false`), not deleted. Bringing one back is a modify, so it needs `modify` rights: an invitation, which can only create users, can't re-admit someone who was removed. (Deleting a member's entry outright is still possible, and then anyone who can create users can re-create it; the SDK's `remove_user` / `removeUser` never do that.)

### Privilege escalation through tool creation

- Only users can create tools. A tool registration sent by anything other than a user is rejected, and if one is present anyway it gives the tool no rights.
- A tool acts on its creator's behalf with a subset of the creator's powers. Everything it does, including any grants it makes, must be allowed both by its own capabilities and by its creator's current rights. So no tool can ever do more than the user who created it.
- If the creator loses a right or is removed (disabled), their tools lose it too, immediately.
- A tool can still grant capabilities and roles that it doesn't hold itself, as long as its creator could grant them. That is how invitation tools work. Treat a tool's private key like a password for whatever its capabilities allow.
- Tools can have a write budget and an expiry. Expired tools cannot authenticate, read, or write. SDK invitations default to two writes and 24 hours; `max_users=N` / `maxUsers=N` sets `2*N` total writes. This bounds use but does not identify the holder: someone with an invitation key can create fresh identities until the budget or expiry is reached, so it is not a person-level ban or mute mechanism.

### Password interception (OPAQUE)

- When OPAQUE is enabled, passwords are never transmitted to the server. The OPAQUE protocol is designed so the server cannot recover the password even with a full database dump.

## Partially in scope — detectable but not fully preventable

### Message withholding

A malicious server can refuse to deliver messages. Clients cannot force delivery. However:
- The hash chain means clients that do receive messages can verify they form a contiguous, unforked sequence.
- A gap between the last cached message and new messages is detectable.

### Forks and rollbacks

A malicious server can drop the end of the state chain, and a member working with it can then build a different history. Clients detect this, but can't prevent it. A client that has seen a later head (kept in its local store between runs) finds the server's chain doesn't extend it, and fails with `ChainError`. A brand-new client can't tell.

### Removed members working with the server

A removed member still holds their key. Working with a malicious server, they can write a data entry anchored to a `state_head` from before their removal, and clients will accept it. Nothing in the data store can show when an entry was really written. Rotating the data key on removal would stop it for encrypted data; that isn't implemented yet.

### Message replay (state and data)

- **State**: The full history is in the chain; clients can detect if the server presents an older state as current, because newer signed entries would be missing.
- **Data (KV)**: A compromised server *can* silently replay an old value for a key to a client that has never seen the newer value. This is a known weakness — use State for security-sensitive data.

### Metadata

The server learns: which space IDs exist, which user IDs authenticate, when they connect, and approximately how much data is in each topic. This is traffic analysis, not content analysis, but it is real information leakage.

## Out of scope — threats we do not aim to prevent

### Compromised client

If an attacker controls the client device, they can read plaintext directly. No server-side design can prevent this.

### Compromised `symmetricRoot`

The `symmetricRoot` is the root encryption secret. Anyone who has it can decrypt all content in the space — past and future. Protecting it is the user's responsibility (use OS keychain, secrets manager, OPAQUE for recovery).

### Denial of service

The server can be taken offline or overloaded. rEEEductio has no built-in DoS mitigation.

### Physical access to the server

An attacker with physical access to the server hardware or database files sees encrypted content. But combined with the `symmetricRoot` (from a captured client), they could decrypt everything. Protect the server like any other sensitive infrastructure.

### Anonymity

rEEEductio does not hide who is communicating with whom. For anonymity, route traffic through Tor or a VPN before reaching the rEEEductio server.

### Supply chain attacks

rEEEductio depends on third-party libraries (`@noble/ed25519`, `@noble/ciphers`, `@noble/hashes`, `@serenity-kit/opaque`, etc.). Compromised dependencies could undermine all security guarantees. Use dependency pinning and integrity checking in production.

## Audit status

| Area | Status |
|------|--------|
| Cryptographic design | Self-reviewed; not independently audited |
| Implementation | Self-reviewed; no formal code review |
| Dependencies | Reputable libraries; no formal audit of dependencies |
| Penetration testing | None |

**Recommendation**: Do not rely on rEEEductio for life-critical or legally regulated data without an independent security review.

## Related pages

- [Security Overview](overview.md) — what the system protects
- [Security Internals](internals.md) — cryptographic design details
