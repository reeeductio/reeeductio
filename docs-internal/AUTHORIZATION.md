# Authorization in Reeeductio

Reeeductio's authorization could be called a "half capability" system.  It uses capability objects to store user's rights in the system, but it is not a strict capability system.  It does have ambient authority because clients are not required to present a capability along with each request.  So it does not prevent confused deputies, but the usability improvement seems to be worth it.

The basic idea is to use some sub-tree of the space's state space to store authentication and authorization data.  In general the space state is very flexible and can be used by the application in almost any way, because the server does not need to understand it.  But the /auth subtree is special because the server does use it to decide how to authorize requests.

## The Basic Scheme

In the most basic version of this scheme, we store user keys under /auth/users/{user_public_key} with the user's capabilities in /auth/users/{u_p_k}/rights/{cap_id}.  Each capability (like every state entry) must be signed by a valid public key that is authorized to write there.  A user counts only while their entry says `"enabled": true` (see [Active members](#active-members-enabled-disabled-removed)).

Each capability contains
* The public key for the subject (ie the user)
* The operation
* The state prefix for the object
* The timestamp when this access was granted
* The timestamp (if any) when this access shall expire (TODO)
* The grantor's signature over the above
* The public key that granted the capability

A new capability may be written to the state IFF
1. The grantor public key is also an active user in the space, or the space creator
2. The grantor public key has at least as much power as is being granted (ie, a more powerful operation on a prefix of the granted prefix), counting everything it holds at the time of the grant: its direct capabilities and the capabilities of its unexpired roles (AUDIT_2026_11 L15; role grants are checked the same way)
3. The grantor public key is authorized to write or create under the prefix /auth/users/{u_p_k}/rights/

The space creator key is the super-admin and is always implicitly authorized to perform any action in the space.

The set of operations for a capability includes:
- "write"
- "create"
- "read"
- "modify" (should be "update" to match "CRUD"?)
- "delete"

In this scheme, "write" dominates all other operations, so a user who has a write capability on some object may grant any lesser operation on that object.

## Role-Based Access Control

It would be convenient to have RBAC.  Otherwise the application must be careful to grant each new user the rights that they need for every subtree of the state that is used in the application.  It would be much more pleasant and less error-prone if we could simply give the new user a role like "user" or "default" and have all of the default permissions granted to them.

We could put roles under /auth/roles/{role_id} and their rights under /auth/roles{r_id}/rights/.  Here role_id can be human readable, like "admin" or "user" or "default", this is much nicer than requiring it to be a hash, as it's just an identifier.

Then the role grants for a user would go under /auth/users/{user_public_key}/roles/{role_id}.  Contents would be similar to the contents of a capability entry:
* User's public key
* Role being granted
* Timestamp when granted
* Timestamp for expiry
* Signature over the above
* Signer's public key

In order to grant a role to a user, the grantor must
* Have power that dominates the role's power
* Have write or create access to /auth/users/{u_p_k}/roles/

## Active members: enabled, disabled, removed

User and tool registrations (`auth/users/{id}`, `auth/tools/{id}`) carry an `enabled` field. A member is **active** only if their registration in force is a JSON object with `"enabled": true` (the JSON boolean), and its signer was active when they wrote it (checked back through history to the space owner). A missing registration, a missing field, `false`, any non-boolean value, or data that isn't a JSON object all read as **disabled**: the check fails closed. The space owner is always active.

There is one active-membership check in each codebase, used for everything: login, every write (the signer must be active, for member creation and everything else), loading a member's rights and roles, a tool's creator, capability and role grants, blobs, and the WebSocket stream; and, on the client side, the state replay. `is_active_member` in `backend/authorization.py` (with `Space.is_active_member`) and `python-sdk/reeeductio/authz.py`, `isActiveMember` in `typescript-sdk/src/authz.ts`. A disabled member's rights and role grants stay in the state but are inert.

**Backend auth-entry tampering guard (M6).** When loading current user rights, tool rights, role rights or role grants, the backend requires both a valid signature and a signer who was active at `server_timestamp - 1`, recursively back to the space owner. Later removal does not cascade, so entries signed while the signer was active remain valid. Historical answers are cached by `(space_id, message_hash)` only after hash and signature verification; current entries are always read fresh, and a hash-reusing forgery can neither inherit nor poison cached trust. This catches simple direct-database insertions signed by a fresh key, but it is only best-effort: it does not re-authorize the historical grant, prevent replay or server–user collusion, or inspect every forged delete. Since `server_timestamp` is unsigned, rewriting existing database history can also defeat the guard and its cache. Client replay separately authorizes every state write against the preceding verified state.

**Removing someone means disabling them** (AUDIT_2026_11 M9). The SDK helpers `remove_user` / `removeUser` and `remove_tool` / `removeTool` write `{"user_id": …, "enabled": false}` (or `tool_id`) instead of deleting the entry. Because a disabled entry still exists, writing it again is a `modify`, not a `create`:

- **Re-enabling needs `modify`** (or `write`) on `state/auth/users/{id}` (or `auth/tools/{id}`). Invitation tools hold only `create`, so an invitation (whose key may have been seen by many people) can't re-admit someone who was removed, or re-create them.
- **Re-enabling restores the old rights.** Rights and role grants survive a plain removal, so they come back with the member. To remove them for good, `remove_user(…, purge=True)` / `removeUser(…, {purge: true})` disables the user *first*, then deletes their `auth/users/{id}/rights/…` and `…/roles/…` entries (for tools, `…/rights/…`). Disabling first means there's no point at which they are active with their rights in place. Re-enabling is just `add_user` / `createUser` again (for tools, re-writing the registration with `"enabled": true`).
- **Deleting a registration outright is still allowed** (an accepted risk). A deleted path reads as absent, so it can then be re-created by anyone with `create` rights, invitation tools included, and the member comes back with whatever rights and role grants survived. The SDK helpers never delete registrations, so the safe path is the default.

Disabling doesn't cascade, like removal: what a member granted, and the members they added, while active stay in place. The one exception is a tool's effective rights, which follow its creator: a tool whose creator is disabled has no rights (see [Tools borrow their creator's capabilities](#tools-borrow-their-creators-capabilities)).

The cross-implementation cases (each non-`true` value, a disabled tool, an invitation trying to re-enable, a `modify` holder re-enabling, delete then re-create, a disabled creator, the purge order) are in `shared-test-fixtures/m9_enabled_scenarios.json`, run by all three test suites.

## Limited Use Tools

It would be nice if we could give out limited "API key" style keys.

One motivating example is moderation.  When a user gets banned it is often better if the ban comes from a generic "mod" account rather than from an individual moderator.  This can reduce drama because it reduces the temptation for the banned user to lash out at the individual moderator.

Another example is for "bot" accounts where I want to give limited access to some computer, not a human.  Maybe the bot sends notifications from some other service, eg Github.  Or maybe one day I will finally build my encrypted security camera; then the camera needs to upload photos and videos, but it doesn't need to do anything else in the space.

The big motivating example is letting users join the space from a text message.  This is *almost* like joining from a QR code.  In either case, we want to create some special key that can create new users in the room.  But we *do not* want the key itself to be usable as a user key.  We don't want it posting messages, and we definitely don't want it downloading and decrypting everything that's already in the room.  The naive version would be to include the symmetric root key in the invite / QR code.  But then if we are not careful, if the join key is a full user key, then anyone who learns the invite can connect to the space as the join key, download all of our messages (and our state) and decrypt everything, all without ever being detected.  So we definitely don't want that.  It seems the solution is to make the join key *not* a full regular user in the space.  So then a new user (either legitimate or a bad guy who saw the invite) must create a new user key in the space WHERE WE CAN SEE THEM, and only then can they download our data and use the symmetric root to decrypt it.  An incremental improvement above and beyond that would be to encrypt the symmetric root with a key-wrap key (KWK) and save it somewhere in the state.  We include the KWK in the invite instead of the root key.  Then the new users can connect, download the wrapped key, and unwrap with the KWK to recover the root secret.  It doesn't prevent a malicious chat platform from stealing all of our stuff, but it does prevent them from doing it without our notice.

I think the critical factor for tools must be that a tool has different authorization requirements from those of a user.
* A tool acts on behalf of the user who created it, and borrows that user's capabilities: it can do only what *both* its own capabilities and its creator's current rights allow (see [Tools borrow their creator's capabilities](#tools-borrow-their-creators-capabilities)). So a tool is a narrowing of its creator, never an extension.
* A tool can create users and grant rights and roles. Unlike a user, it is not required to *hold* what it grants: an invitation tool grants the "user" role without having it. But everything it grants must be within its creator's rights.
* Only users create tools: a tool registration is valid only if a user sends it, so a tool can never register (or re-register) a tool. Other writes by tools under `auth/tools/` (tool rights) are ordinary writes, bounded like everything else a tool does.
* A tool does not inherit any rights other than those it is explicitly granted in the state

As an extra step, it would be cool if each tool could have a limited number of uses.  (Like in Minecraft, ha!) This requires the space to keep track of the use count for each tool, but oh well that's not *too* much extra work.  All we need is one more table in the database.

Tools are stored in the space state just like users, but under a different prefix, and are active only while enabled, like users:
* Tool metadata: `auth/tools/{tool_public_key}` (with `"enabled": true`)
* Tool capabilities: `auth/tools/{tool_public_key}/rights/{cap_id}`

This is parallel to user storage:
* User metadata: `auth/users/{user_public_key}` (with `"enabled": true`)
* User capabilities: `auth/users/{user_public_key}/rights/{cap_id}`

The key differences between tools and users are:
1. **No ambient authority, apart from reading state** - Tools ONLY have the capabilities explicitly granted in `auth/tools/{id}/rights/`, and only as far as their creator also holds them. The one exception, shared with users, is reading state (see [What isn't capability-based](#what-isnt-capability-based)). They cannot read other topics' messages, access user data, upload or download blobs (which needs a capability for users too, see [Blobs need capabilities](#blobs-need-capabilities)), or perform any actions without explicit capabilities. However, unexpired tools CAN authenticate via challenge/verify to obtain JWT tokens for making API requests (e.g., security camera uploading photos).
2. **Use-count limiting** - Tools can have a `use_limit` field: the number of writes the tool may ever make (see [Tool use limits](#tool-use-limits))
3. **Expiration** - Tools can have an `expires_at` timestamp (ms) after which the server refuses their authentication, reads, writes, and streams

### Tool Permission Model

Tools use the same path-based capability system as regular users. Their capabilities are stored in the state at `auth/tools/{tool_public_key}/rights/{cap_id}` just like user capabilities are stored at `auth/users/{user_public_key}/rights/{cap_id}`. What a tool can actually do is further limited by its creator's rights (see [Tools borrow their creator's capabilities](#tools-borrow-their-creators-capabilities)).

**Why tools grant roles, not arbitrary capabilities:**

Role names are human-readable and predictable ("user", "admin", "moderator"), so we can give a tool the capability `{"op": "create", "path": "auth/users/{any}/roles/user"}` and it can ONLY grant the "user" role. This path-based limiting works perfectly for roles.

Arbitrary capability grants don't work as well because:
* Capability IDs are unpredictable hashes
* Many equivalent ways to express the same permission
* Cannot meaningfully embed capability constraints in paths

**Best practice:** If you need a tool to grant specific permissions, create a role with those permissions, then give the tool `create` access to that role's path.

**Example: Camera provisioning tool**

```
// Role definition
auth/roles/camera → {"role_id": "camera", "description": "Upload photos only"}
auth/roles/camera/rights/cap_001 → {"op": "create", "path": "photos/{...}", ...}

// Tool definition
auth/tools/T_camera_tool → {"tool_id": "T_camera_tool", "enabled": true, "use_limit": 50, ...}

// Tool's capabilities
auth/tools/T_camera_tool/rights/cap_001 → {"op": "create", "path": "auth/users/{any}"}
auth/tools/T_camera_tool/rights/cap_002 → {"op": "create", "path": "auth/users/{any}/roles/camera"}
```

This tool can create new users and grant them the "camera" role, but cannot grant any other role. Its creator must be able to do both too, and to grant every capability of the "camera" role: if they lose that, so does the tool.

### Path-Content Consistency Enforcement

To prevent privilege escalation attacks, the server enforces that data content matches the path for authorization-critical writes:

**For role grants at `auth/users/{user_id}/roles/{role_id}`:**
* Data MUST contain `"role_id": "{role_id}"` matching the path
* Data MUST contain `"user_id": "{user_id}"` matching the path

**For role definitions at `auth/roles/{role_id}`:**
* Data MUST contain `"role_id": "{role_id}"` matching the path

**For tool definitions at `auth/tools/{tool_id}`:**
* Data MUST contain `"tool_id": "{tool_id}"` matching the path

This prevents attacks where a tool with permission to write `auth/users/U123/roles/user` tries to write `{"role_id": "admin"}` to that path. Even though the tool has authorization for the path, the write is rejected because the data doesn't match.

### Tool Creation Requirements

A tool is created by writing its registration at `auth/tools/{tool_id}`, then its rights at `auth/tools/{tool_id}/rights/{cap_id}`. Each is an ordinary state write:

1. **Only users register tools.** A write that sets a tool registration (`auth/tools/{tool_id}` itself, create or modify) is rejected unless its sender is a user (a `U…` ID). The server rejects it, and a client replaying the state chain raises `UnauthorizedWriteError` on one, as for any write an honest server would reject.
2. The registration needs `create` or `write` permission on `state/auth/tools/{tool_id}`, and the writer must be an active member (like every write).
3. **Each right given to the tool goes through the grant check**: the writer must hold a superset of the capability (and the right to grant capabilities), exactly as when granting to a user.
4. Every state write is signed by its writer.

The sender of the registration in force is the tool's **creator**. Rule 1 is also applied on read, failing closed: a registration whose sender isn't an active user gives that tool no rights at all, on the server and in client replay. That covers registrations left by older code, which let tools create tools, and any inserted straight into the database. (The space owner signs as its `U…` ID, so tools it creates are fine.)

Other writes by tools under `auth/tools/` are ordinary writes. A tool with the right path permission in `E(T)` may write or delete rights for a tool, or delete a registration, and each such write goes through the usual checks; rights it writes for a tool are grants, so they must be within the writing tool's creator's rights, and they only take effect within the receiving tool's own creator's rights. There is no blanket ban, because the system's safety comes from `E(T) = R(T) ∩ R(creator(T))`, and no rule is needed that doesn't protect that property. The rule that the creator is a user is what keeps the model flat: no chains of tools, so no recursion and no cycles.

Rule 3 means you cannot create a tool more powerful than yourself when you create it. The borrowing rule below keeps it that way afterwards.

(The `tool_id` path-content consistency rule above is documented but not yet enforced on write. There used to be a `verify_tool_creation` check for these rules, but it was never called and has been removed.)

### Tools borrow their creator's capabilities

A tool's **effective rights** are the intersection of its own capabilities and its creator's current rights:

```
E(T) = R(T) ∩ R(creator(T))
```

`R(T)` is what is granted at `auth/tools/{T}/rights/`. `creator(T)` is the sender of the current `auth/tools/{T}` registration, and must be a currently active user (registered and enabled); otherwise `E(T)` is empty. `R(creator)` is everything the creator holds right now: their direct capabilities and their unexpired roles, or everything if the creator is the space owner.

This applies to **every capability-based permission check a tool makes**, through the same `check_permission`: state writes, non-state topic messages and reads, data reads and writes, blob uploads, downloads and deletes, and the non-state WebSocket read filter. Reading state is the deliberate active-membership exception for users and tools alike, described below.

**Intersection on concrete actions.** The intersection is not computed on capability patterns. Each concrete action `(op, path)` the tool attempts is allowed if and only if both of these hold:

1. the tool's own capabilities allow it, with wildcards resolved against the tool: `{self}` is the tool's ID, `{other}` is anyone but the tool, and `must_be_owner` means the tool owns the resource; and
2. the creator would be allowed to do the same action themselves, with wildcards resolved against the creator (the tool acts on the creator's behalf): `{self}` is the creator's ID, `{other}` is anyone but the creator, `must_be_owner` means the creator owns the resource, and role expiry is judged at the time of the action.

For example, if Alice holds `write state/profiles/{self}` and gives her tool the same capability, the tool can write neither `profiles/{tool}` (Alice's `{self}` is Alice) nor `profiles/{alice}` (the tool's `{self}` is the tool). If Alice also holds `write state/profiles/{other}`, the tool can write `profiles/{tool}`.

**Grants.** When a tool grants a capability (`auth/users/{id}/rights/…`, `auth/tools/{id}/rights/…`, `auth/roles/{id}/rights/…`) or a role (`auth/users/{id}/roles/{role}`):

1. it needs `create` (or `write`) permission on the grant's path from `E(T)`, which is what limits an invitation tool to granting one role: `{"op": "create", "path": "state/auth/users/{any}/roles/user"}`; and
2. what it grants must be within the creator's rights: the ordinary user grant check (the right to grant, plus a superset of what is granted) is run against the creator, as they stand at the time of the grant, counting the creator's direct capabilities and unexpired roles.

The tool itself doesn't need to hold what it grants. Without rule 2, a user with tool-creation and grant rights could create a tool, give it the grant right, and have it grant the user anything (AUDIT_2026_11 H6).

**Revocation cascades for tools, not for users.** Because `E(T)` is computed from the creator's rights at every check, a tool loses a right the moment its creator does, and loses everything if its creator is disabled or removed. The tool stays registered and enabled, but powerless. Grants made by *users* don't cascade (see "Removal doesn't cascade" in `is_active_member`): users are principals in their own right, and a user's rights stand on their own once granted. A tool is a delegation, a way for its creator to act with less than their full authority, so it can never be worth more than its creator. (What a tool already granted stays granted, like any user's grant: the users an invitation added remain members after its creator leaves.)

**Invitations.** An invitation is a tool with `create state/auth/users/{any}` and `create state/auth/users/{any}/roles/user`, made by someone who could add the user themselves:

- made by the space owner, it always works;
- made by a non-admin user, it works as long as that user can add users and grant the `user` role: they need `create` on `auth/users/{any}` and the right to grant roles, and must hold every capability of the `user` role (normally because they have the role). To give the invitation its two capabilities they also need the right to grant capabilities and to hold those two. All of these may come from roles: grants count the grantor's direct capabilities and unexpired roles alike (before L15 was fixed, capability grants counted only direct ones);
- made by a user who can't grant `user`, the invitation can add the new user entry but its role grant is rejected.

If the creator later loses those rights, or is disabled or removed, the invitation stops working. An invitation can never re-enable a disabled user: that is a `modify` (see [Active members](#active-members-enabled-disabled-removed)).

SDK-created invitations default to `max_users=1` / `maxUsers=1`, `use_limit=2`, and an absolute expiry 24 hours after creation; both settings are overridable. `max_users=N` sets `use_limit=2*N`, one write for a user entry and one for a role grant. This is a **total-write budget**, not an exact user limit: the holder can divert writes to role-less users or role grants. Active role-less users can still read the whole `state` topic. Deleting a baseline role grant as a mute does not stop an invitation with remaining budget from re-creating that absent path; disabling a user's registration does prevent the invitation from re-enabling them.

An invitation private key is a bearer credential for creating fresh identities. It is not a person-level ban or mute mechanism: don't share it with someone who must stay banned, and disable users already created separately. Disabling the invitation tool stops further use but does not cascade to users it already added.

The rule is in one small place in each codebase: `invalid_tool_registration`, `tool_creator` and `_tool_permission` in `backend/authorization.py` (with the grant checks in `verify_capability_grant` / `verify_role_grant`); the same three in `python-sdk/reeeductio/authz.py`; `invalidToolRegistration`, `toolCreator` and `toolPermission` in `typescript-sdk/src/authz.ts`. The shared scenarios in `shared-test-fixtures/h6_tool_scenarios.json` are run by all three test suites.

### Tool use limits

A tool with `"use_limit": N` in its registration may make at most N successful writes, ever:

- **What counts:** every write by the tool: a message post on any topic (including state writes, so a grant or a member creation is one use), a data write or delete, and a blob upload. Reads and logins don't count. A write that is rejected, or fails, doesn't count.
- **Atomicity:** the use is counted after the write has been authorized and just before it is committed, with one atomic "increment if below limit" step (a conditional `UPDATE` on SQL, a transaction on Firestore), and given back if the commit fails. Parallel requests, on any number of server instances, can't exceed the limit.
- **The counter** is created (at 0) when the tool's registration is created by an authorized write, only if no counter exists. Nothing resets it: deleting and re-creating the tool keeps its count.
- **Malformed limits fail closed:** a `use_limit` that isn't a non-negative safe integer stops the tool writing; an `expires_at` that isn't a finite number in the common safe-integer domain also fails current authentication, read, and stream access. Write-limit malformation or exhaustion does not block login or reads.
- **Expiry:** once `expires_at` (ms) has passed, an honest server refuses the tool's new logins and refreshes, reads with existing JWTs, writes, new presigned-URL issuance, and WebSocket delivery; open sockets are closed on a due frame (frame checks are rate-limited to one per five seconds per socket), keep-alive, or broadcast. Expiry is checked independently of M9's enabled-only membership, and an exhausted `use_limit` does not block reads or logins. Previously issued presigned S3 URLs remain usable until their own expiry. This is a defense against malicious clients, not a compromised-server guarantee; that risk is accepted (see [SECURITY.md](SECURITY.md#expiry-trust-boundary-accepted-risk)).

The authoritative count lives on the server (it's operational metadata, not state). Both SDK replays independently count accepted **STATE** writes made while the registration has a non-null `use_limit`, and enforce the registration's current limit and expiry on those writes. Unlimited writes do not consume budget; adding, removing, or re-adding a limit preserves exactly the backend's earlier limited-write count. This detects excess limited state writes in a verified history and reconstructs the count after restart, but topic/data/blob writes are invisible to state replay, so generic all-write enforcement remains server-side only. Rejected writes and repeated read authorization don't consume the replay count.

### Blobs need capabilities

Blob operations are ordinary capability checks, for users and tools alike, through `check_permission` on `blobs/{blob_id}`:

- **upload** (direct, or requesting a presigned S3 upload URL): `create`;
- **download** (direct, or a presigned download URL): `read`, and the blob must be referenced in this space (that decides which blobs belong to the space, not who may act on them);
- **delete** (removes the caller's reference): `delete`, and the blob must be referenced in this space.

`must_be_owner` on a blob capability means the holder has a reference to the blob in this space, i.e. uploaded it to the space. Every case also needs a JWT for an active member. There is no ambient blob access: a member with no blob capability can do nothing with blobs (this replaced "any member may upload and download; the uploader or the admin may delete"). The recommended capabilities for whatever role a space gives its ordinary members (say `user`):

```
auth/roles/user/rights/upload-blobs     → {"op": "create", "path": "blobs/{any}"}
auth/roles/user/rights/download-blobs   → {"op": "read",   "path": "blobs/{any}"}
auth/roles/user/rights/delete-own-blobs → {"op": "delete", "path": "blobs/{any}", "must_be_owner": true}
```

A moderator gets `delete` on `blobs/{any}` without `must_be_owner`. The space owner holds everything.

A tool's blob checks are the same checks of `E(T)`: it needs its own capability on `blobs/…`, and its creator needs the same capability (borrowing). Note that `must_be_owner` is resolved per principal, like `{self}`: a tool that uploaded a blob owns it, but its creator doesn't, so an owner-only delete held by both doesn't let the tool delete its own upload; the creator needs an unrestricted `delete`.

Blobs aren't in the state chain, so clients don't replay these checks; the shared scenarios check blob uploads as plain `create blobs/{id}` permission checks.

### What isn't capability-based

Everything a member does to a resource is a capability check (for a tool, of `E(T)`), except these membership rules, which are about who belongs to the space rather than about acting on a resource:

- login (challenge/verify) and connecting to the WebSocket stream: any active member, users and tools (a tool whose creator is disabled or gone can still log in, but has no rights);
- reading state: any active member, users and tools alike, may read the whole `state` topic (`GET /topics/state/messages` and its alias `GET /state`), a state message by hash, any one state path (`GET /state/{path}`) and `state` messages on the stream. No capability is involved, so `read` capabilities on `state/...` or `topics/state/...` have no effect. This is the one ambient right, and it is deliberate: nothing works without it. Writing state needs the chain head, and checking any message needs the members, roles and rights in state. A disabled or removed member's unexpired JWT can neither read state nor refresh;
- OPAQUE: only the space admin may create the OPAQUE setup, and only members may register OPAQUE usernames.

### Real-time stream (WebSocket)

`/spaces/{space_id}/stream` sends a member each new message only if that member may read it through the REST API:

- a message on topic `t` needs `read` on `topics/{t}/messages/`, the same check as `GET /topics/{t}/messages`;
- a `state` message goes to any active member, user or tool, matching `GET /topics/state/messages`.

For non-state topics, tools follow the same rules: a tool only receives topics its effective rights let it read, so it needs the read capability, and so does its creator. State is the ambient exception above. Membership is checked when the socket connects (a disabled or removed member's still-valid JWT is refused), at each keep-alive, and at each broadcast; a write that disables or deletes `auth/users/{id}` or `auth/tools/{id}` closes that member's open sockets. Each broadcast is checked against current state, so revoking a right or a role, or a role expiring, takes effect from the next message. (Decisions are cached per member and topic only until the state chain head moves or a relevant role expiry passes.)

### Path Syntax

**User-created paths** (for state writes, message topics, etc.) must use slug format:
- Segments separated by `/`
- Each segment contains only: `[a-zA-Z0-9._-]`
- Data entry paths reject leading and trailing `/`; list prefixes may end in one `/` (see [Exact data paths](#exact-data-paths-m7))
- Examples: `profiles/alice`, `topics/general/messages`, `files/photo.jpg`

**Capability path patterns** (for permission grants) can additionally use wildcards:
- `{self}` - Resolves to the acting user's public key
- `{any}` - Matches exactly one path segment at that position
- `{other}` - Matches any segment except the acting user's public key
- `{...}` - Matches any remaining segments at any depth (rest wildcard)

**Exact Depth vs Prefix Matching:**

Without `{...}`, patterns require exact depth matching:
- `auth/users/{any}` matches `auth/users/U_alice` ✅
- `auth/users/{any}` DOES NOT match `auth/users/U_alice/roles/admin` ❌ (too many segments)
- `topics/{any}/messages` matches `topics/general/messages` ✅
- `topics/{any}/messages` DOES NOT match `topics/general/messages/msg1` ❌

With `{...}`, patterns match any depth from that point forward:
- `{...}` matches ANY path at ANY depth (global wildcard)
- `auth/users/{...}` matches `auth/users/U_alice` ✅
- `auth/users/{...}` matches `auth/users/U_alice/roles/admin` ✅
- `topics/{any}/messages/{...}` matches `topics/general/messages/msg1` ✅
- `topics/{any}/messages/{...}` matches `topics/general/messages/msg1/replies/reply2` ✅

**Examples:**
- `profiles/{self}` - Can ONLY access your own profile entry (exact depth)
- `profiles/{self}/{...}` - Can access everything under your profile at any depth
- `topics/{any}/messages/{...}` - Can access messages in any topic at any depth
- `auth/users/{other}/banned` - Can write to other users' banned flag (exact depth)
- `auth/roles/{any}/rights/{...}` - Can manage all rights for any role at any depth

**Forbidden in user paths:**
- Reserved wildcards: `{self}`, `{any}`, `{other}`, `{...}`
- Any braced expressions: `{foo}`, `{id}`, etc.
- Special characters: spaces, quotes, backslashes, etc.

The server rejects any state write with a path containing reserved wildcards or invalid characters.

### Exact data paths (M7)

Data entry paths are canonical: they cannot start or end with `/`. The exact caller-supplied string is used for the `data/{path}` permission check, signature input, storage key and record path, and comparisons. Thus `/notes/a`, `notes/a/` and `notes/a//` are rejected rather than becoming aliases of `notes/a`. List prefixes preserve their exact spelling and may end in one `/` for subtree queries; an empty prefix means list all, while leading slashes and repeated trailing slashes are invalid.

Empty interior segments, reserved or unknown wildcards, `~`, `|`, and characters outside `[a-zA-Z0-9._-]` within a segment are invalid. Reads and deletes require the stored `path` to equal the requested path exactly; a mismatch fails closed and is never deleted. List entries must have valid canonical stored paths beginning with the exact requested prefix, and SQL `LIKE` over-matches are discarded.

A legacy record with an invalid stored path fails the whole affected listing rather than being silently returned or skipped. That fail-closed behavior is accepted for a fresh deployment; an existing deployment with such records needs to remove or migrate them before relying on listing.
