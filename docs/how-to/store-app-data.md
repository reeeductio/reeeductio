# Store App Data

This guide shows how to use the data store for three common jobs: private per-user settings, shared records, and write-once records. For background on when to use data instead of state, see [State & Data](../concepts/state-and-data.md).

## 1. Grant members access (admin, once)

The space creator can read and write everything. Other members need capabilities on `data/` paths. Set up a role once:

=== "Python"

    ```python
    space.create_role('member')

    # Private per-user subtree: user/{their id}/...
    space.grant_capability_to_role('member', 'own-data',
        {'op': 'write', 'path': 'data/user/{self}/{...}'})

    # Shared documents: anyone can read and add; only the author can edit
    space.grant_capability_to_role('member', 'read-docs',
        {'op': 'read', 'path': 'data/docs/{any}'})
    space.grant_capability_to_role('member', 'add-docs',
        {'op': 'create', 'path': 'data/docs/{any}'})
    space.grant_capability_to_role('member', 'edit-own-docs',
        {'op': 'modify', 'path': 'data/docs/{any}', 'must_be_owner': True})

    # Write-once receipts: create only, so they can never be overwritten
    space.grant_capability_to_role('member', 'read-receipts',
        {'op': 'read', 'path': 'data/receipts/{any}'})
    space.grant_capability_to_role('member', 'file-receipts',
        {'op': 'create', 'path': 'data/receipts/{any}'})

    space.assign_role_to_user('U...', 'member')
    ```

=== "CLI"

    ```bash
    reeeductio-admin role create member
    reeeductio-admin role grant member --cap-id own-data      --op write  --path "data/user/{self}/{...}"
    reeeductio-admin role grant member --cap-id read-docs     --op read   --path "data/docs/{any}"
    reeeductio-admin role grant member --cap-id add-docs      --op create --path "data/docs/{any}"
    reeeductio-admin role grant member --cap-id edit-own-docs --op modify --path "data/docs/{any}" --must-be-owner
    reeeductio-admin role grant member --cap-id read-receipts --op read   --path "data/receipts/{any}"
    reeeductio-admin role grant member --cap-id file-receipts --op create --path "data/receipts/{any}"
    reeeductio-admin user assign-role U... --role member
    ```

See [Manage Permissions](manage-permissions.md) for more on roles and capabilities.

## 2. Private per-user settings

Construct the `Space` with a 32-byte `user_symmetric_key` / `userSymmetricKey` that only this user holds. The user-data methods store values under `user/{member_id}/` and encrypt them with a key derived from it. Other members and the server can't read these values.

=== "Python"

    ```python
    import json
    from reeeductio import Space

    space = Space(
        space_id='S...',
        member_id='U...',
        private_key=private_key,
        symmetric_root=symmetric_root,
        user_symmetric_key=user_key,
    )

    space.set_encrypted_user_data('settings', json.dumps({'theme': 'dark'}).encode())
    settings = json.loads(space.get_encrypted_user_data('settings'))
    ```

=== "TypeScript"

    ```typescript
    import { Space, stringToBytes, bytesToString } from 'reeeductio';

    const space = new Space({ spaceId, keyPair, symmetricRoot, userSymmetricKey: userKey });

    await space.setEncryptedUserData('settings', stringToBytes(JSON.stringify({ theme: 'dark' })));
    const settings = JSON.parse(bytesToString(await space.getEncryptedUserData('settings')));
    ```

!!! tip "Where the user key comes from"
    In both SDKs, OPAQUE password registration generates a user key if the `Space` doesn't have one. In Python, `opaque_login()` returns it as `user_symmetric_key` in the recovered credentials. In TypeScript, `Space.fromOpaqueLogin()` sets it as the `Space`'s `userSymmetricKey`. Without OPAQUE, generate 32 random bytes once per user and store them wherever you keep the user's private key.

!!! warning "Don't build this out of state"
    Don't use one state path per user (`profiles/alice`, `profiles/bob`, ...), and don't encrypt values yourself before writing them to state. State encryption uses a key that every member shares, and every state write stays in the space's hash-chained log forever.

## 3. Shared records

Values encrypted with `set_encrypted_data` / `setEncryptedData` use the space's data key. Every member can read them, and the server can't.

=== "Python"

    ```python
    doc_id = 'D123'
    space.set_encrypted_data(f'docs/{doc_id}', json.dumps({'title': 'Q3 plan'}).encode())
    doc = json.loads(space.get_encrypted_data(f'docs/{doc_id}'))
    ```

=== "TypeScript"

    ```typescript
    const docId = 'D123';
    await space.setEncryptedData(`docs/${docId}`, stringToBytes(JSON.stringify({ title: 'Q3 plan' })));
    const doc = JSON.parse(bytesToString(await space.getEncryptedData(`docs/${docId}`)));
    ```

With the capabilities from step 1, any member can add a document, but only its author can change it afterwards.

!!! note "Finding entries"
    Data can't be listed by prefix. Readers need to know the path. Use IDs that readers already have (a message that mentions `D123`, a user ID), or keep an index entry, such as `docs/index`, that lists the IDs.

## 4. Write-once records

A record written under a `create`-only capability can never be overwritten by a member. This fits receipts, signed attestations, and finalized results. Because each one is an independent entry, you can store as many as you need without growing the state log.

=== "Python"

    ```python
    from reeeductio.exceptions import ReeeductioError

    receipt = json.dumps({'order': 'O-981', 'amount': 4200}).encode()
    space.set_encrypted_data('receipts/O-981', receipt)

    try:
        space.set_encrypted_data('receipts/O-981', b'tampered')
    except ReeeductioError as e:
        print('Rejected:', e)   # no "modify" permission
    ```

=== "TypeScript"

    ```typescript
    const receipt = stringToBytes(JSON.stringify({ order: 'O-981', amount: 4200 }));
    await space.setEncryptedData('receipts/O-981', receipt);

    try {
      await space.setEncryptedData('receipts/O-981', stringToBytes('tampered'));
    } catch (e) {
      console.log('Rejected:', e);   // no "modify" permission
    }
    ```

Write-once records also avoid data's one weakness. A compromised server could serve an older version of a value that changes, but a write-once record only ever has one version. See [Rollback](../concepts/state-and-data.md#rollback-the-one-thing-state-does-better).

The space creator still has full access, so they can overwrite or delete any record.

## Related

- [State & Data](../concepts/state-and-data.md) — concepts and trade-offs
- [Manage Permissions](manage-permissions.md) — roles and capabilities
- [Password Login (OPAQUE)](password-login.md) — recovering keys from a password
