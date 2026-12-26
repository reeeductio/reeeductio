# State & Data

Besides messages and blobs, a space has two key-value stores: **State** and **Data**. Both are signed, both can be encrypted, and both are addressed by slash-separated paths. They are built for different jobs:

- **State** is a small, hash-chained log for things where history and tamper-evidence matter: who is in the space, what they're allowed to do, and shared settings you might need to audit.
- **Data** is the general-purpose key-value store for your application's records: user settings, per-user private data, documents, index entries, and write-once records. It can hold many entries without slowing anything else down.

If you are storing application data and don't need an audit trail of every change, use **Data**.

---

## Data — the application key-value store

Each data entry is a single signed value at a path. Writing to a path replaces the previous value. There is no history and no hash chain, so data entries are independent of each other. You can have thousands of them without affecting the cost of reading or validating state.

### What data is good for

- **Per-user private data**: settings, drafts, and bookmarks, encrypted with a key that only that user has (see [User-private data](#user-private-data))
- **Application records**: profiles, documents, and lookup tables keyed by ID
- **Immutable records**: receipts, attestations, and finalized results that are written once and never change. Rollback and history don't matter when there is only ever one version, and a `create`-only capability lets the server enforce that the record can't be overwritten (see [Write-once records](#write-once-records)).
- **Frequently changing values**: presence, cursors, and "last read" markers

### Reading and writing data

=== "Python"

    ```python
    # Encrypted with the space's data key (readable by every space member)
    space.set_encrypted_data('docs/D123', b'{"title": "Q3 plan"}')
    doc = space.get_encrypted_data('docs/D123')   # -> bytes

    # Plaintext (still signed, but the server can read it)
    space.set_plaintext_data('presence/alice', b'online')
    status = space.get_plaintext_data('presence/alice')   # -> b'online'
    ```

=== "TypeScript"

    ```typescript
    import { stringToBytes, bytesToString } from 'reeeductio';

    // Encrypted with the space's data key (readable by every space member)
    await space.setEncryptedData('docs/D123', stringToBytes('{"title": "Q3 plan"}'));
    const doc = bytesToString(await space.getEncryptedData('docs/D123'));

    // Plaintext (still signed, but the server can read it)
    await space.setPlaintextData('presence/alice', stringToBytes('online'));
    const status = bytesToString(await space.getPlaintextData('presence/alice'));
    ```

The SDK signs each write with the writer's key, over the space ID, path, value and timestamp. On every read, the SDK checks that signature against the space and path it asked for, so a server can't serve one path's value (or another space's) in place of another. To also check *who* wrote a value, pass the writer's ID as `expected_signer` / `expectedSigner`. The user-data methods below always require that the value was written by you.

Data entry paths are canonical: they cannot start or end with `/`. Use `docs/D123`, not `/docs/D123` or `docs/D123/`; these are rejected rather than treated as separate aliases.

The server rejects a write whose signature is older than the value already stored, which blocks replay of stale values. Data is a plain key-value store, though: a misbehaving server could still serve an older value or claim one is missing. Use state when you need history the client can check.

!!! note "Data paths are looked up by key"
    There is no "list all entries under a prefix" call. You reach a data entry by knowing its path. Use predictable paths (`user/{id}/settings`, `orders/{order_id}`), or keep an index somewhere: in a message, a state entry, or another data entry.

### User-private data

Encrypting with the space's data key protects values from the server, but **every member of the space can decrypt them**. For data that should be readable only by one user, pass a `user_symmetric_key` / `userSymmetricKey` when constructing the `Space`, then use the user-data methods:

=== "Python"

    ```python
    space = Space(
        space_id=space_id,
        member_id=user_id,
        private_key=private_key,
        symmetric_root=symmetric_root,
        user_symmetric_key=user_key,   # 32 bytes, never shared with the space
    )

    space.set_encrypted_user_data('settings', b'{"theme": "dark"}')
    settings = space.get_encrypted_user_data('settings')
    ```

=== "TypeScript"

    ```typescript
    const space = new Space({
      spaceId,
      keyPair,
      symmetricRoot,
      userSymmetricKey: userKey,   // 32 bytes, never shared with the space
    });

    await space.setEncryptedUserData('settings', stringToBytes('{"theme": "dark"}'));
    const settings = await space.getEncryptedUserData('settings');
    ```

These methods:

- store the value at `user/{your_member_id}/{path}`, so `'settings'` above lands at `user/U.../settings`
- encrypt with a key derived from `user_symmetric_key`, so other members and the server can't read it

In both SDKs, [OPAQUE password login](../how-to/password-login.md) stores and recovers the user key (`user_symmetric_key` in Python, `userSymmetricKey` in TypeScript) along with the user's other credentials, so you don't have to manage it separately.

Non-admin users need a capability on their own subtree to write there. See [Granting access to data](#granting-access-to-data).

### Write-once records

For records that should never change after they are written, grant only the `create` operation. `create` succeeds only if nothing exists at the path yet, so the server rejects any later attempt to overwrite the record:

```python
space.grant_capability_to_role(
    role_name='member',
    cap_id='submit-receipts',
    capability={'op': 'create', 'path': 'data/receipts/{any}'},
)
```

Because entries are independent, you can accumulate as many of these as you like. Writing them to state would make every one of them part of the hash-chained state log forever.

!!! note
    The space creator has implicit full access, so they can still overwrite or delete these records. Write-once enforcement applies to everyone who gets their access through capabilities.

### Rollback: the one thing state does better

Every data entry is signed, so a server cannot forge a value. But it isn't chained. A compromised server could serve an *older* signed value for a path in place of the latest one, and a client that never saw the newer value would not notice. State's hash chain makes that kind of rollback detectable. See the [Security Overview](../security/overview.md).

How much this matters depends on the data:

- **Write-once records**: not at all. There is only ever one version, so there is nothing older to roll back to.
- **Settings, drafts, and app records**: usually acceptable. The worst case is a stale value.
- **Security decisions** (who may do what, which key is current): use state. This is why the authorization system lives there.

### Granting access to data

The space creator can read and write everything. Every other user or tool needs capabilities on paths prefixed with `data/`:

| Goal | Capability |
|------|------------|
| Each user reads and writes their own private subtree | `{'op': 'write', 'path': 'data/user/{self}/{...}'}` |
| Members read shared app records | `{'op': 'read', 'path': 'data/docs/{any}'}` |
| Members add records but can't change them | `{'op': 'create', 'path': 'data/receipts/{any}'}` |
| Members edit only entries they wrote | `{'op': 'modify', 'path': 'data/docs/{any}', 'must_be_owner': True}` |

See [Manage Permissions](../how-to/manage-permissions.md) for how to grant these.

---

## State — the hash-chained log

State is a key-value store where every write is an event in an append-only, hash-chained log. The current value at a path is the most recent write, and the full history is always there. Think of it like a Git repository: you see HEAD, but every previous commit is still available and can't be silently rewritten.

The space's own authorization data (users, roles, capabilities) lives in state under `auth/`, and the server validates the state chain when making authorization decisions. Every state entry stays in the chain permanently, so keep state for a small number of entries that benefit from that.

### What state is good for

- Membership, roles, and capabilities (managed for you by the SDK)
- Shared space configuration that needs an audit trail
- Values where you need to know who changed what, and when

### Reading and writing state

=== "Python"

    ```python
    # Plaintext
    space.set_plaintext_state('config/space-name', 'Design Team')
    name = space.get_plaintext_state('config/space-name')   # -> 'Design Team'

    # Encrypted with the space's state key
    space.set_encrypted_state('config/webhook', '{"url": "https://..."}')
    webhook = space.get_encrypted_state('config/webhook')
    ```

=== "TypeScript"

    ```typescript
    import { stringToBytes, bytesToString } from 'reeeductio';

    // Plaintext
    await space.setPlaintextState('config/space-name', stringToBytes('Design Team'));
    const name = bytesToString(await space.getPlaintextState('config/space-name'));

    // Encrypted with the space's state key
    await space.setEncryptedState('config/webhook', stringToBytes('{"url": "https://..."}'));
    const webhook = await space.getEncryptedState('config/webhook');
    ```

State writes append to the end of the chain by default. See [Appending vs. compare-and-swap](../how-to/send-messages.md#appending-vs-compare-and-swap) if you need to detect concurrent writers.

### State history

=== "Python"

    ```python
    for entry in space.get_state_history():
        # For state entries, `type` holds the state path
        print(entry.type, entry.sender, entry.server_timestamp)
    ```

=== "TypeScript"

    ```typescript
    const history = await space.getStateHistory();
    for (const entry of history.messages) {
      // For state entries, `type` holds the state path
      console.log(entry.type, entry.sender, entry.server_timestamp);
    }
    ```

---

## State vs. Data — which to use?

| | State | Data |
|---|---|---|
| History | Every write kept forever, hash-chained | Latest value only |
| Integrity | Signed and chained; rollback is detectable | Signed per entry; a compromised server could serve an older value |
| Scale | Keep small; every entry is in the chain | Many entries is fine |
| Per-user private encryption | No | Yes (`set_encrypted_user_data`) |
| Write-once enforcement | No (history already preserves old values) | Yes, with a `create`-only capability |
| Best for | Membership, permissions, auditable config | App records, user settings, immutable records |

Use **State** when you need the history, or when serving a stale value would be a security problem. Use **Data** for everything else.

### Common mistakes

These patterns work around features that data already provides:

- **Per-user values as state keys** (`state/prefs/alice`, `state/prefs/bob`, ...). Use `set_encrypted_user_data` instead. It keeps the values out of the state chain and makes them private to each user.
- **Encrypting a value yourself before writing it to state** to hide it from other members. Use `user_symmetric_key` and the user-data methods instead. State encryption uses a key that every member shares.
- **Using state for write-once records** to make sure they can't change. Use data with a `create`-only capability instead. The server enforces that the record is never overwritten, without the record joining the chain forever.

## Related concepts

- [Spaces](spaces.md) — State and Data both live inside a space
- [Access Control](access-control.md) — capabilities for `state/` and `data/` paths
- [Topics & Messages](topics-and-messages.md) — for ordered event streams and chat
- [Blobs](blobs.md) — for large binary payloads
