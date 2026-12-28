# Access Control

rEEEductio uses a **capability-based** permission system. Instead of a fixed set of admin/member roles, you define exactly what each user or bot is allowed to do — and those permissions are enforced cryptographically, not just checked at the API layer.

## Key concepts

### Space creator

The creator of a space (the entity whose Ed25519 public key is encoded in the space ID) has implicit full access to everything in the space. You don't need to grant yourself permissions — you're the root of trust.

### Users

Every human participant in a space is identified by their **user ID** (`U...`). Users authenticate with an Ed25519 private key and can be granted permissions directly or through roles.

### Roles

A **role** is a named collection of capabilities (e.g. `"member"`, `"moderator"`, `"viewer"`). You define roles yourself — there are no built-in role names. Once a role exists, you assign it to users and attach capabilities to it.

### Capabilities

A **capability** is a single permission: one operation on one resource path. Every capability has:

| Field | Description |
|-------|-------------|
| `op` | What the holder can do: `read`, `create`, `modify`, `delete`, or `write` |
| `path` | Which resource it applies to (supports wildcards) |
| `must_be_owner` | Optional: restricts to the holder's own resources only |

**Operations:**
- `read` — read-only
- `create` — write, only if the object does not yet exist
- `modify` — write, only if the object already exists
- `delete` — delete an existing object
- `write` — full write access (implies create, modify, delete)

**Path wildcards:**
- `{any}` — matches exactly one path segment (e.g. `topics/{any}` matches `topics/general`)
- `{...}` — matches any number of segments at any depth
- `{self}` — matches the authenticated user's own ID (useful for "each user can only write their own profile")

### Blobs need capabilities

Uploading, downloading and deleting blobs (encrypted files) needs a capability on `blobs/...`, like everything else. Being a member of the space doesn't give blob access on its own. Most spaces add these to whatever role their ordinary members get (for example a `user` role):

| Capability | Allows |
|------------|--------|
| `{"op": "create", "path": "blobs/{any}"}` | uploading blobs |
| `{"op": "read", "path": "blobs/{any}"}` | downloading the space's blobs |
| `{"op": "delete", "path": "blobs/{any}", "must_be_owner": true}` | deleting blobs you uploaded |

A moderator who may delete anyone's blobs gets `delete` on `blobs/{any}` without `must_be_owner`. See [Manage Permissions](../how-to/manage-permissions.md#blobs-need-capabilities).

### Tool accounts

**Tools** are bot or service accounts. They authenticate just like users but have no ambient authority apart from reading the space's state (its members, roles and rights), which every active member can do. Every other operation must be covered by an explicit capability. This makes them safe to use for automation without risking accidental privilege escalation.

A tool also borrows its creator's rights: it can only do what both its own capabilities *and* the user who created it allow. So a tool that uploads blobs needs `create` on `blobs/...`, and so does its creator.

---

## How authorization works

```mermaid
flowchart LR
    R[Request] --> CC{Is space creator?}
    CC -->|Yes| A[Allow]
    CC -->|No| LC[Load user capabilities]
    LC --> DC[Direct capabilities on user]
    LC --> RC[Capabilities via assigned roles]
    DC & RC --> CE{Capability\nmatches\nrequest?}
    CE -->|Yes| A
    CE -->|No| D[Deny]
```

All authorization state (users, roles, capabilities) is stored in the space's **State** store under `auth/`, and every entry must carry a valid cryptographic signature. The server verifies the chain of trust before accepting any change.

---

## Adding users to a space

### Direct addition (admin)

If you have full access to the space, you can add a user directly by their user ID:

```python
# Python SDK / CLI
space.add_user(user_id='U...')
space.create_role('member')
space.assign_role_to_user(user_id='U...', role_name='member')
```

### Invitation links and QR codes (self-registration)

Generate an expiring invitation tool and share its private key out-of-band:

```python
# Defaults: one complete user/role pair and a 24-hour lifetime
invite = space.create_invitation()

# Or choose a larger total-write budget and an absolute expiry (milliseconds)
invite = space.create_invitation(max_users=5, expires_at=1_800_000_000_000)
# Share invite.private_key with the invitee through a QR code or secure channel
```

The recipient uses the invitation keypair to authenticate as a tool, create their own user entry, and assign the baseline `user` role. The invitation has only those two capabilities.

`max_users=N` sets `use_limit=2*N`: one write for a user entry and one for a role grant. This is a **total-write budget**, not an exact user limit—the holder can divert writes to role-less users or role grants. Active users can read the `state` topic even without a role.

Treat the invitation private key as a bearer credential. Its holder can create fresh identities until the write budget or expiry is reached, so invitations are not a person-level ban or mute mechanism. Disabling the invitation tool stops further use; users it already created remain members and must be removed separately.

---

## Defining roles and capabilities

```python
# Create a role
space.create_role('moderator')

# Grant capabilities to the role
space.grant_capability_to_role(
    role_name='moderator',
    cap_id='read-all-topics',
    capability={'op': 'read', 'path': 'topics/{any}'},
)
space.grant_capability_to_role(
    role_name='moderator',
    cap_id='delete-any-message',
    capability={'op': 'delete', 'path': 'topics/{any}/messages/{any}'},
)

# Assign role to a user
space.assign_role_to_user(user_id='U...', role_name='moderator')
```

---

## Example: read-only guest role

```python
# Create a viewer role
space.create_role('viewer')

# Let viewers read all topics
space.grant_capability_to_role(
    role_name='viewer',
    cap_id='read-topics',
    capability={'op': 'read', 'path': 'topics/{any}'},
)

# Invite a guest
invite = space.create_invitation()
# ... share invite key with guest ...
# When they join, assign them the viewer role
space.assign_role_to_user(user_id='U...', role_name='viewer')
```

---

## Example: user-private data

The `{self}` wildcard lets you give each user write access to *only* their own data:

```python
space.grant_capability_to_role(
    role_name='member',
    cap_id='own-data',
    capability={'op': 'write', 'path': 'data/user/{self}/{...}'},
)
```

A user with this capability can read and write anything under `data/user/{their_own_id}/`, and nothing under any other user's prefix. That prefix is where `set_encrypted_user_data` / `setEncryptedUserData` store values, so this one capability is all a user needs for private settings and drafts. See [User-private data](state-and-data.md#user-private-data).

The same wildcard works for state paths (`state/profiles/{self}`), but prefer data for per-user values. State is a shared, permanent log, which suits membership and permissions better than per-user records.

---

## State paths used by the authorization system

All auth state lives under the `auth/` prefix and follows this layout:

```
auth/
├── users/{user_id}                     ← user entry
│   ├── roles/{role_name}               ← role assignment
│   └── rights/{cap_id}                 ← direct capability
├── roles/{role_name}                   ← role definition
│   └── rights/{cap_id}                 ← role's capability
└── tools/{tool_id}                     ← tool entry
    └── rights/{cap_id}                 ← tool's capability
```

You generally don't need to interact with these paths directly — the SDK methods handle it. But understanding the layout helps when debugging permissions or building advanced tooling.

## Related concepts

- [Spaces](spaces.md) — access control is per-space
- [State & Data](state-and-data.md) — auth data lives in State; app data usually belongs in Data
- [Topics & Messages](topics-and-messages.md) — topic read/write is controlled by capabilities
