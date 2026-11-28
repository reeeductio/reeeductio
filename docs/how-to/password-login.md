# Password Login (OPAQUE)

By default, rEEEductio uses public-key authentication — you authenticate by signing a challenge with your Ed25519 private key. There are no passwords.

OPAQUE is an **optional** add-on that lets users protect their credentials with a password. It does not replace the keypair — instead, it lets you recover your private key, symmetric root and user-private key from a password, so you don't have to store them in plaintext.

!!! note "Optional feature"
    OPAQUE requires one-time setup by the space admin. If you just want to get started, skip this page — the default keypair authentication works fine.

## What OPAQUE is (and isn't)

OPAQUE is an *asymmetric Password Authenticated Key Exchange* (aPAKE) protocol. In rEEEductio, it is used exclusively for **credential recovery**, not for access control.

- Your Ed25519 keypair is still randomly generated, not derived from your password.
- Your password is never sent to the server, not even hashed.
- You can change your password by re-registering the same username (see [Changing your password](#changing-your-password)). Your public key and space ID stay the same.
- OPAQUE lets you reconstruct your `privateKey`, `symmetricRoot` and `userSymmetricKey` from a password. The private key is then used for the normal challenge-response login.
- The `userSymmetricKey` is a key only you hold. It is not shared with other members, and it encrypts your [user-private data](../concepts/state-and-data.md#user-private-data) (`set_encrypted_user_data` / `setEncryptedUserData`). Registration stores the Space's existing user key, or generates a random one if the Space has none.

!!! warning "Use the same SDK to register and log in"
    A username registered with the Python SDK can't log in from the TypeScript SDK, and vice versa. The login fails during the OPAQUE handshake because the two SDKs' OPAQUE client libraries aren't yet compatible. For now, register and log in with the same SDK.

## OPAQUE login flow

```mermaid
sequenceDiagram
    participant U as User (browser)
    participant S as Server

    note over U,S: Registration (once, when setting up password)
    U->>U: Use existing keypair + symmetricRoot<br/>(+ userSymmetricKey, or a random one)
    U->>U: OPAQUE registration init (client-side)
    U->>S: POST /opaque/register/init
    S-->>U: OPAQUE registration response
    U->>U: OPAQUE registration finish → export_key
    U->>U: Wrap (privateKey + symmetricRoot + userSymmetricKey) with export_key
    U->>S: POST /opaque/register/finish\n(stores encrypted credentials on server)

    note over U,S: Login (subsequent visits)
    U->>U: OPAQUE login init (client-side)
    U->>S: POST /opaque/login/init
    S-->>U: OPAQUE login response
    U->>U: OPAQUE login finish → export_key
    U->>U: Unwrap (privateKey + symmetricRoot + userSymmetricKey) from export_key
    U->>S: POST /spaces/{spaceId}/auth/challenge
    S-->>U: challenge
    U->>U: Sign challenge with recovered privateKey
    U->>S: POST /spaces/{spaceId}/auth/verify
    S-->>U: JWT token
```

The key insight: the server never sees your password. It only sees OPAQUE protocol messages from which the password cannot be recovered.

## Setup: enable OPAQUE for a space

OPAQUE requires one-time admin setup before any user can register. The space admin runs:

=== "Python"

    ```python
    from reeeductio import Space

    space = Space(space_id=..., member_id=..., private_key=..., symmetric_root=..., base_url=...)
    space.enable_opaque()
    ```

=== "TypeScript"

    ```typescript
    import { Space } from 'reeeductio';

    const space = new Space({ spaceId, keyPair, symmetricRoot, baseUrl });
    await space.enableOpaque();
    ```

This generates an OPAQUE server setup, stores it in the space's data store, and creates the `opaque-user` role with the capabilities users need to register and change passwords. It only needs to be done once, and it is safe to run again.

## Registering a password

Once OPAQUE is enabled, any member can register a password from an authenticated Space. The Space's keypair, symmetric root and user key are stored under the username, wrapped with a key derived from the password. If the Space has no user key, a random one is generated and stored; you get it back at the next login.

=== "Python"

    ```python
    space.opaque_register('alice', 'my-secure-password')
    ```

=== "TypeScript"

    ```typescript
    await space.opaqueRegister('alice', 'my-secure-password');
    ```

## Logging in with a password

Once registered, a user can recover their credentials and log in using only their username and password:

=== "Python"

    `opaque_login()` returns the recovered credentials. Pass all three keys into a `Space`, including `user_symmetric_key`, so user-private data works:

    ```python
    from reeeductio import Space, opaque_login

    base_url = 'http://localhost:8000'
    space_id = 'S...'

    credentials = opaque_login(base_url, space_id, 'alice', 'my-secure-password')

    space = Space(
        space_id=space_id,
        member_id=credentials.keypair.to_user_id(),
        private_key=credentials.keypair.private_key,
        symmetric_root=credentials.symmetric_root,
        user_symmetric_key=credentials.user_symmetric_key,
        base_url=base_url,
    )
    # space authenticates on its first request
    ```

    For `AsyncSpace`, use `opaque_login_async()` with the same arguments.

=== "TypeScript"

    `Space.fromOpaqueLogin()` recovers the credentials and returns a `Space` with the keypair, symmetric root and user key already set:

    ```typescript
    import { Space } from 'reeeductio';

    const space = await Space.fromOpaqueLogin({
      baseUrl: 'http://localhost:8000',
      spaceId: 'S...',
      username: 'alice',
      password: 'my-secure-password',
    });
    // space authenticates on its first request
    ```

    The lower-level `loginWithOpaque({ baseUrl, spaceId, username, password })` returns `{ credentials, keyPair }` instead of a `Space`.

!!! note "Records registered with older TypeScript SDK versions"
    Older TypeScript SDK versions stored only the private key and symmetric root, with no user key. Those records still log in, but the user key comes back as `None` / `null`, so user-private data and password changes are unavailable. To fix this, log in and call `opaque_register()` / `opaqueRegister()` again with the same username. That stores a new random user key, which the next login returns.

## Changing your password

To change your password, re-register the same username with the new password. The SDKs wrap this up as:

- Python: `space.change_opaque_password(username, new_password)`
- TypeScript: `space.changeOpaquePassword(username, newPassword)`

Both run the normal OPAQUE registration again and overwrite the stored record at `opaque/users/{username}`. The same `privateKey`, `symmetricRoot` and `userSymmetricKey` are wrapped under the new password, so your public key and space ID do not change. Once the new record is stored, logging in with the new password works and the old password stops working.

The Space must have a user key, so log in with OPAQUE first (in Python, passing `user_symmetric_key` into the `Space` as shown above). If the Space has no user key, `change_opaque_password()` / `changeOpaquePassword()` raises an error rather than replace the stored key.

Only the user who originally registered the username can change its password. The server checks that the existing record was signed by the authenticated caller. If someone else signed it, registration fails with `409 Conflict` ("already registered"), just as it does for a new registration of a name that is taken.

!!! note "Spaces set up before password change was added"
    Overwriting your own record needs a `modify` capability on `data/opaque/users/{any}` with `must_be_owner: true`. The OPAQUE setup step grants this, but spaces that were set up before the capability was added do not have it. In those spaces the space admin needs to run the OPAQUE setup again (`enable_opaque()` / `enableOpaque()`) to add it. Until then, password changes are rejected when the new record is written.

## Security properties

| Property | Guarantee |
|----------|-----------|
| Password never leaves the client | ✅ The OPAQUE protocol is designed so the server cannot learn your password |
| Server compromise | ✅ An attacker who steals the server database cannot recover passwords offline (no password hash to crack) |
| Credential recovery | ✅ You can recover `privateKey`, `symmetricRoot` and `userSymmetricKey` from your password alone |
| Rate limiting | ✅ The server enforces rate limits on OPAQUE login attempts |
| Password change | ✅ Re-registers the same username with a new password; only the user who registered it can do this; public key and space ID unchanged |

!!! warning "Not a backup for lost credentials"
    OPAQUE lets you recover credentials *if you registered a password before losing them*. If you never registered a password and lose your private key, the data is unrecoverable — by design.

## Related

- [Spaces](../concepts/spaces.md) — how authentication normally works (challenge-response)
- [Tool Accounts](tool-accounts.md) — for bot/service accounts that don't need password login
