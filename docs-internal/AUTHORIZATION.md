# Authorization in Reeeductio

Reeeductio's authorization could be called a "half capability" system.  It uses capability objects to store user's rights in the system, but it is not a strict capability system.  It does have ambient authority because clients are not required to present a capability along with each request.  So it does not prevent confused deputies, but the usability improvement seems to be worth it.

The basic idea is to use some sub-tree of the space's state space to store authentication and authorization data.  In general the space state is very flexible and can be used by the application in almost any way, because the server does not need to understand it.  But the /auth subtree is special because the server does use it to decide how to authorize requests.

## The Basic Scheme

In the most basic version of this scheme, we store user keys under /auth/users/{user_public_key} with the user's capabilities in /auth/users/{u_p_k}/rights/{cap_id}.  Each capability (like every state entry) must be signed by a valid public key that is authorized to write there.

Each capability contains
* The public key for the subject (ie the user)
* The operation
* The state prefix for the object
* The timestamp when this access was granted
* The timestamp (if any) when this access shall expire (TODO)
* The grantor's signature over the above
* The public key that granted the capability

A new capability may be written to the state IFF
1. The grantor public key is also a user in the space, or the space creator
2. The grantor public key has at least as much power as is being granted (ie, a more powerful operation on a prefix of the granted prefix)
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

## Limited Use Tools

It would be nice if we could give out limited "API key" style keys.

One motivating example is moderation.  When a user gets banned it is often better if the ban comes from a generic "mod" account rather than from an individual moderator.  This can reduce drama because it reduces the temptation for the banned user to lash out at the individual moderator.

Another example is for "bot" accounts where I want to give limited access to some computer, not a human.  Maybe the bot sends notifications from some other service, eg Github.  Or maybe one day I will finally build my encrypted security camera; then the camera needs to upload photos and videos, but it doesn't need to do anything else in the space.

The big motivating example is letting users join the space from a text message.  This is *almost* like joining from a QR code.  In either case, we want to create some special key that can create new users in the room.  But we *do not* want the key itself to be usable as a user key.  We don't want it posting messages, and we definitely don't want it downloading and decrypting everything that's already in the room.  The naive version would be to include the symmetric root key in the invite / QR code.  But then if we are not careful, if the join key is a full user key, then anyone who learns the invite can connect to the space as the join key, download all of our messages (and our state) and decrypt everything, all without ever being detected.  So we definitely don't want that.  It seems the solution is to make the join key *not* a full regular user in the space.  So then a new user (either legitimate or a bad guy who saw the invite) must create a new user key in the space WHERE WE CAN SEE THEM, and only then can they download our data and use the symmetric root to decrypt it.  An incremental improvement above and beyond that would be to encrypt the symmetric root with a key-wrap key (KWK) and save it somewhere in the state.  We include the KWK in the invite instead of the root key.  Then the new users can connect, download the wrapped key, and unwrap with the KWK to recover the root secret.  It doesn't prevent a malicious chat platform from stealing all of our stuff, but it does prevent them from doing it without our notice.

I think the critical factor for tools must be that a tool has different authorization requirements from those of a user.
* A tool can create users and tools, and can grant rights.  Unlike a user, it is not required to have all of the powers that it itself is granting.  So for example we can have a tool that can create new users, and can grant them the "user" role even though it does not have that role itself.  It can only create users (and grant the role if we want to make it explicit).  But it can never grant more than its creator could grant directly (see [Grants made by tools](#grants-made-by-tools)).
* A tool does not inherit any rights other than those it is explicitly granted in the state

As an extra step, it would be cool if each tool could have a limited number of uses.  (Like in Minecraft, ha!) This requires the space to keep track of the use count for each tool, but oh well that's not *too* much extra work.  All we need is one more table in the database.

Tools are stored in the space state just like users, but under a different prefix:
* Tool metadata: `auth/tools/{tool_public_key}`
* Tool capabilities: `auth/tools/{tool_public_key}/rights/{cap_id}`

This is parallel to user storage:
* User metadata: `auth/users/{user_public_key}`
* User capabilities: `auth/users/{user_public_key}/rights/{cap_id}`

The key differences between tools and users are:
1. **No ambient authority** - Tools ONLY have the capabilities explicitly granted in `auth/tools/{id}/rights/`. They cannot read messages, access user data, or perform any actions without explicit capabilities. However, tools CAN authenticate via challenge/verify to obtain JWT tokens for making API requests (e.g., security camera uploading photos).
2. **Use-count limiting** - Tools can have a `use_limit` field: the number of writes the tool may ever make (see [Tool use limits](#tool-use-limits))
3. **Expiration** - Tools can have an `expires_at` timestamp (ms) after which the server refuses their writes

### Tool Permission Model

Tools use the same path-based capability system as regular users. Their capabilities are stored in the state at `auth/tools/{tool_public_key}/rights/{cap_id}` just like user capabilities are stored at `auth/users/{user_public_key}/rights/{cap_id}`.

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
auth/tools/T_camera_tool → {"tool_id": "T_camera_tool", "use_limit": 50, ...}

// Tool's capabilities
auth/tools/T_camera_tool/rights/cap_001 → {"op": "create", "path": "auth/users/{any}"}
auth/tools/T_camera_tool/rights/cap_002 → {"op": "create", "path": "auth/users/{any}/roles/camera"}
```

This tool can create new users and grant them the "camera" role, but cannot grant any other role.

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

1. The registration needs `create` or `write` permission on `state/auth/tools/{tool_id}`, and the writer must be trusted (like every write).
2. **Each right given to the tool goes through the grant check**: the writer must hold a superset of the capability (and the right to grant capabilities), exactly as when granting to a user.
3. Every state write is signed by its writer.

The critical security property is #2: you cannot create a tool more powerful than yourself. For example, if you only have the "user" role, you cannot give a tool the capability `{"op": "create", "path": "state/auth/users/{any}/roles/admin"}` because you lack that capability yourself.

(The `tool_id` path-content consistency rule above is documented but not yet enforced on write. There used to be a `verify_tool_creation` check for these rules, but it was never called and has been removed; rules 1 and 2 are enforced by the ordinary write checks.)

### Grants made by tools

A tool that grants a capability (`auth/users/{id}/rights/…`, `auth/tools/{id}/rights/…`, `auth/roles/{id}/rights/…`) or a role (`auth/users/{id}/roles/{role}`) is limited twice. The grant must be within both:

1. **The tool's own rights.** It needs `create` (or `write`) permission on the grant's path. This is what limits an invitation tool to granting one role: `{"op": "create", "path": "state/auth/users/{any}/roles/user"}`. The tool doesn't need to hold the rights it grants.
2. **Its creator's rights, as they stand at the time of the grant.** The grant must be one the creator could make directly, by the user rules above (the grant right plus a superset of what's granted). The creator is the sender of the tool's registration in force at `auth/tools/{tool_id}`, and must still be trusted. If the creator has since been removed, or has lost the right, the tool's grants fail. A tool created by another tool answers to that tool's creator, and so on up the chain; a cycle is rejected. Tools created by the space admin can grant anything their own rights allow.

Without rule 2, a user with tool-creation and grant rights could create a tool, give it the grant right, and have it grant the user anything (AUDIT_2026_11 H6). The backend (`authorization.py`) and both SDKs' state replays (`authz.py`, `authz.ts`) apply the same rule.

### Tool use limits

A tool with `"use_limit": N` in its registration may make at most N successful writes, ever:

- **What counts:** every write by the tool: a message post on any topic (including state writes, so a grant or a member creation is one use), a data write or delete, and a blob upload. Reads and logins don't count. A write that is rejected, or fails, doesn't count.
- **Atomicity:** the use is counted after the write has been authorized and just before it is committed, with one atomic "increment if below limit" step (a conditional `UPDATE` on SQL, a transaction on Firestore), and given back if the commit fails. Parallel requests, on any number of server instances, can't exceed the limit.
- **The counter** is created (at 0) when the tool's registration is created by an authorized write, only if no counter exists. Nothing resets it: deleting and re-creating the tool keeps its count.
- **Malformed limits fail closed:** a `use_limit` that isn't a non-negative integer, or an `expires_at` that isn't a number, stops the tool writing.
- **Expiry:** once `expires_at` (ms) has passed, the server refuses all the tool's writes. Reads and logins by an expired tool aren't blocked yet (AUDIT_2026_11 M4).

The count lives on the server (it's operational metadata, not state), so clients can't check it; see M4.

### Real-time stream (WebSocket)

`/spaces/{space_id}/stream` sends a member each new message only if that member may read it through the REST API:

- a message on topic `t` needs `read` on `topics/{t}/messages/`, the same check as `GET /topics/{t}/messages`;
- a `state` message goes to any member, as `GET /topics/state/messages` allows (the stream additionally requires the member to still be registered).

Tools follow the same rules, so a tool only receives topics it has a read capability for. Membership is checked when the socket connects (a removed member's still-valid JWT is refused), at each keep-alive, and at each broadcast; deleting `auth/users/{id}` or `auth/tools/{id}` closes that member's open sockets. Each broadcast is checked against current state, so revoking a right or a role, or a role expiring, takes effect from the next message. (Decisions are cached per member and topic only until the state chain head moves or a relevant role expiry passes.)

### Path Syntax

**User-created paths** (for state writes, message topics, etc.) must use slug format:
- Segments separated by `/`
- Each segment contains only: `[a-zA-Z0-9._-]`
- No leading or trailing slashes (normalized by server)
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
