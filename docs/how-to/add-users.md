# Add Users

This guide covers how to add other users to an existing space, assign them roles, and remove them when needed.

## Prerequisites

- You are the space creator (or have `write` capability on `auth/users/{any}`).
- You have the new user's user ID (`U...`). They generate this from their own Ed25519 keypair.

## How users get their user ID

Each user generates their own keypair independently. Their user ID is the public key encoded with a `U` prefix:

=== "Python"

    ```python
    import os
    from reeeductio.crypto import generate_keypair, to_user_id, to_space_id

    private_key, public_key = generate_keypair()
    symmetric_root = os.urandom(32)   # will be shared with them by the space creator

    user_id  = to_user_id(public_key)   # share this with the space creator
    space_id = to_space_id(public_key)  # their own space ID (for their private space)
    print('My user ID:', user_id)
    ```

=== "TypeScript"

    ```typescript
    import { generateKeyPair, toUserId } from 'reeeductio';

    const keyPair = await generateKeyPair();
    const userId = toUserId(keyPair.publicKey);
    console.log('My user ID:', userId);  // share this with the space creator
    ```

## Adding a user (space creator / admin)

### Step 1 — Register the user in the space

=== "Python"

    ```python
    from reeeductio import Space

    space = Space(
        space_id='S...',
        member_id='U...',   # your own user ID
        private_key=...,
        symmetric_root=...,
        base_url='http://localhost:8000',
    )

    # Add the new user (written with "enabled": true)
    space.add_user('U...')   # their user ID
    ```

=== "CLI"

    ```bash
    reeeductio-admin user add U... \
        --space-key <your-private-key-hex> \
        --symmetric-root <symmetric-root-hex>
    ```

### Step 2 — Share the symmetric root

The `symmetric_root` is the shared secret that unlocks encryption for the space. Send it to the new user over a secure channel (e.g. Signal, an encrypted email, or in-person).

!!! warning "Share the symmetric root securely"
    Anyone who has the `symmetric_root` can decrypt all content in the space. Never send it in plaintext over an untrusted channel.

### Step 3 — Assign a role (optional but recommended)

Without a role, a newly added user has no topic, data, or blob capabilities, so they can't read those resources or upload/download files (blobs need capabilities too; see [Blobs need capabilities](manage-permissions.md#blobs-need-capabilities)). Like every active member, they can still read the whole `state` topic. Assign them a role:

=== "Python"

    ```python
    # First create the role if it doesn't exist yet
    space.create_role('member')
    space.grant_capability_to_role('member', 'read-topics', {'op': 'read', 'path': 'topics/{any}'})
    space.grant_capability_to_role('member', 'post-topics', {'op': 'create', 'path': 'topics/{any}/messages/{any}'})

    # Then assign it
    space.assign_role_to_user('U...', 'member')
    ```

=== "CLI"

    ```bash
    # Create role and grant capabilities
    reeeductio-admin role create member
    reeeductio-admin role grant member --cap-id read-topics --op read --path "topics/{any}"
    reeeductio-admin role grant member --cap-id post-topics --op create --path "topics/{any}/messages/{any}"

    # Assign to user
    reeeductio-admin user assign-role U... --role member
    ```

## Inviting with a link or QR code

Instead of registering a user yourself, create an expiring invitation tool:

=== "Python"

    ```python
    # Default: use_limit=2 and expiry 24 hours from creation
    invite = space.create_invitation()

    # Allow five complete user/role pairs, with a custom absolute expiry
    invite = space.create_invitation(
        max_users=5,
        expires_at=1_800_000_000_000,  # milliseconds
    )
    ```

=== "TypeScript"

    ```typescript
    // Default: useLimit=2 and expiry 24 hours from creation
    const invite = await space.createInvitation();

    // Allow five complete user/role pairs, with a custom absolute expiry
    const invite = await space.createInvitation('For guests', {
      maxUsers: 5,
      expiresAt: 1_800_000_000_000,  // milliseconds
    });
    ```

Share the invitation **private key** through the QR code or another secure channel. The recipient generates their own user keypair, authenticates with the invitation tool key, creates their user entry, and assigns the baseline `user` role.

`max_users` / `maxUsers=N` sets a total budget of `2*N` writes, not an exact limit on user accounts: the holder can use the writes for role-less users or role grants instead. Active role-less users can still read `state`. The invitation key is a bearer credential, so don't share it with someone who must remain banned or muted; they could use it to create a fresh identity. Disabling the tool prevents further invitations but does not remove users already created.

## The new user connects

Once added, the new user connects using the space ID and the shared `symmetric_root`, plus their own keypair:

=== "Python"

    ```python
    from reeeductio import Space

    space = Space(
        space_id='S...',          # provided by the space creator
        member_id='U...',         # their own user ID
        private_key=...,          # their own private key
        symmetric_root=...,       # shared by the space creator
        base_url='http://localhost:8000',
    )
    msgs = space.get_messages('general')
    ```

=== "TypeScript"

    ```typescript
    import { Space } from 'reeeductio';

    const space = new Space({
      spaceId: 'S...',          // provided by the space creator
      keyPair,                  // their own key pair
      symmetricRoot,            // shared by the space creator
      baseUrl: 'http://localhost:8000',
    });
    const { messages } = await space.getMessages('general');
    ```

## Removing a user

Removing a user disables them: their entry at `auth/users/{id}` is rewritten with `"enabled": false` rather than deleted. A disabled user can no longer log in, write anything, or use their rights, and any open real-time connection is closed.

=== "Python"

    ```python
    space.remove_user(user_id)
    ```

=== "TypeScript"

    ```typescript
    await space.removeUser(userId);
    ```

=== "CLI"

    ```bash
    reeeductio-admin user remove U...
    ```

Because the disabled entry still exists, bringing the user back is a *modify*, which needs `modify` (or `write`) rights on `auth/users/{id}`. An invitation, which can only *create* users, can't re-admit someone you removed. To re-enable a user, add them again with `add_user` / `createUser`.

A plain removal keeps the user's rights and role assignments, inert while they're disabled, so re-enabling them restores what they had. To remove those too, purge:

=== "Python"

    ```python
    space.remove_user(user_id, purge=True)
    ```

=== "TypeScript"

    ```typescript
    await space.removeUser(userId, { purge: true });
    ```

=== "CLI"

    ```bash
    reeeductio-admin user remove U... --purge
    ```

Purging disables the user first, then deletes their `auth/users/{id}/rights/...` and `auth/users/{id}/roles/...` entries, so they are never active with their rights in place.

!!! warning "Don't delete user entries"
    Deleting `auth/users/{id}` outright (writing empty data) is still allowed, but a deleted entry counts as absent: anyone who can *create* users, invitations included, can then re-create it, and the user comes back with any rights and roles that weren't purged. Use `remove_user` / `removeUser`, which disable instead.

!!! note "Encryption keys"
    Removing a user does not rotate the `symmetric_root`. They still have the copy you gave them. If you need to ensure a removed user cannot decrypt future messages, rotate the space's encryption keys by creating a new space and migrating members.

## Granting direct capabilities (without a role)

For one-off permissions, you can grant a capability directly to a user:

=== "Python"

    ```python
    space.grant_capability_to_user(
        user_id='U...',
        cap_id='read-audit-log',
        capability={'op': 'read', 'path': 'topics/audit-log'},
    )
    ```

=== "CLI"

    ```bash
    reeeductio-admin user grant U... \
        --cap-id read-audit-log \
        --op read \
        --path "topics/audit-log"
    ```

## Related

- [Manage Permissions](manage-permissions.md) — in-depth roles and capabilities
- [Tool Accounts](tool-accounts.md) — add bots and service accounts
- [Access Control](../concepts/access-control.md) — concept overview
