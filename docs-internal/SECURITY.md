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

### Blob Integrity
Blobs are identified by the SHA-256 hash of their content. The server checks the hash when a blob is uploaded directly, and S3 upload URLs enforce the SHA-256 checksum. The backend doesn't re-check it on download, so the clients do: both SDKs hash every downloaded blob (direct, presigned URL or redirect) and reject content whose blob ID doesn't match the one requested, before returning any bytes. On upload, the SDKs always use the blob ID they computed themselves and reject a server reply that names a different one. Presigned URLs must be `https` (`http` only for localhost).

### KV Data Store Integrity
Each entry the the Space's key-value store is signed by the user who uploaded it.  The signature covers both the state path (ie the key) and the data stored at that path (ie the value).

**WARNING**
Unlike the event-sourced key-value store for the space's state, the "data" kv store is not backed by a block chain of messages.
Therefore entries in the kv data are not secure against a replacement attack, where a compromised server can replace the current value for a given key with any previous value for the same key.

The attack can be mitigated somewhat because data entries are timestamped.
A client that has the previous entry already cached can compare timestamps and see that a newer entry has been replaced by an older entry.
However, a new client or one querying the given key for the first time will not detect the attack.

The real solution is simply to store any security-sensitive kv data in the space's state rather than in the data store.

### Signature Domain Separation
One Ed25519 identity key signs several kinds of object. Every signed input starts with a versioned label that names its kind, so a signature made for one purpose can never verify as another. Without this, a malicious server could send a data entry or a message hash as the login "challenge" and get back a valid signature on it (finding C1 in [AUDIT_2026_11.md](AUDIT_2026_11.md)).

| Kind | Signed input |
|------|--------------|
| Login | `reeeductio auth v1\|{space_id}\|{member_id}\|{challenge}` |
| Message / state update | `reeeductio message v1\|` followed by the 33-byte typed message hash |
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
- Optional `use_limit` restricts total number of state writes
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