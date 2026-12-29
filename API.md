## API Endpoints

All space endpoints are scoped under `/spaces/{space_id}/`. Except where noted,
every endpoint requires an `Authorization: Bearer <jwt>` header.

### Authentication

```
POST /spaces/{space_id}/auth/challenge
POST /spaces/{space_id}/auth/verify
POST /spaces/{space_id}/auth/refresh
```

Authentication uses challenge-response with Ed25519 signatures:
1. Client requests challenge with their public key. The response is
   `{challenge, expires_at, space_id}`, where `challenge` is the standard base64
   (with padding) of exactly 32 random bytes.
2. Client checks the challenge is in exactly that format (refusing to sign
   anything else), then signs the UTF-8 string
   `reeeductio auth v1|{space_id}|{public_key}|{challenge}`
3. Server verifies signature and issues JWT token

Every signature in the protocol starts with a label naming what is signed; see
[docs-internal/SIGNATURES.md](docs-internal/SIGNATURES.md).

`challenge` and `verify` are unauthenticated; `refresh` exchanges a valid token
for a new one.

### OPAQUE (Password-Based Key Recovery)

```
POST /spaces/{space_id}/opaque/setup
POST /spaces/{space_id}/opaque/register/init
POST /spaces/{space_id}/opaque/register/finish
POST /spaces/{space_id}/opaque/login/init
POST /spaces/{space_id}/opaque/login/finish
```

Lets a user recover their Ed25519 keypair from a password without the server
learning the password:
- `setup` generates the space's OPAQUE server setup (space admins only). The
  client signs and stores it via the `/data` API at `opaque/server/setup`.
- `register/*` requires authentication — only space members may register a
  username. `register/finish` returns the `password_file` for the client to
  store via `/data` alongside its `encrypted_credentials` and `public_key`.
- `login/*` is unauthenticated. `login/finish` returns the encrypted
  credentials blob, **not** a session token — the client still authenticates via
  `/auth/challenge` and `/auth/verify` using the recovered keypair.

Returns `501` if OPAQUE is not enabled for the space, `429` on rate limiting.

### State Management

```
GET /spaces/{space_id}/state?from=&to=&limit=
GET /spaces/{space_id}/state/{path}
PUT /spaces/{space_id}/state/{path}
```

State is event-sourced: entries are messages on the reserved `state` topic, with
the state path carried in the message's `type` field.

- `GET /state` queries the raw state message log (effectively an alias for
  `GET /topics/state/messages`) and returns a `MessagesResponse`.
- `GET /state/{path}` returns the current *materialized* value at that path as a
  single message.
- `PUT /state/{path}` posts a state message. The body is a message (see
  [Messages](#messages)) whose `type` must equal `{path}`, or the server
  returns `400`. Returns `{message_hash, server_timestamp}`.

There is no `DELETE` on state — the log is append-only.

Well-known state paths:
- `auth/users/{user_id}` - User identity
- `auth/users/{user_id}/rights/{capability_id}` - User capabilities
- `auth/users/{user_id}/roles/{role_id}` - Role grants to users
- `auth/roles/{role_id}` - Role definitions
- `auth/roles/{role_id}/rights/{capability_id}` - Role capabilities
- `auth/tools/{tool_id}` - Tool definitions (with optional use_limit)
- `auth/tools/{tool_id}/rights/{capability_id}` - Tool capabilities
- `topics/{topic_id}/metadata` - Topic information
- `user/{user_id}/*` - User-specific encrypted data

Note that paths are given *without* the `state/` prefix; the prefixed form
(`state/auth/users/...`) is used only when naming a resource in a capability.

### Data (Simple Key-Value Store)

```
GET    /spaces/{space_id}/data/{path}
PUT    /spaces/{space_id}/data/{path}
DELETE /spaces/{space_id}/data/{path}
```

A plain mutable key-value store, separate from the event-sourced state log. Used
for values that are overwritten in place rather than appended, such as the
OPAQUE server setup and per-user password files.

Each data entry includes:
- `data` - Base64-encoded content
- `signature` - Ed25519 signature over `reeeductio data v1|space_id|path|data|signed_at|state_head`
  (`state_head` is `null` if the state chain was empty)
- `state_head` - The state chain head the writer saw
- `signed_by` - Typed user/tool identifier of the signer
- `signed_at` - Unix timestamp in milliseconds

`PUT` returns `{path, signed_at}`; `DELETE` returns `204`.

### Messages

```
GET  /spaces/{space_id}/topics/{topic_id}/messages?from=&to=&limit=
POST /spaces/{space_id}/topics/{topic_id}/messages
GET  /spaces/{space_id}/topics/{topic_id}/messages/{message_hash}
```

Fetching a message by hash is scoped to its topic, not just the space.

Messages form a blockchain-style chain:
- Each message includes `prev_hash` pointing to the previous message
- Server validates chain integrity and returns `409` on a conflict
- Queries are time-based (using server timestamps) for efficiency
- `limit` defaults to 100, max 1000; responses carry a `has_more` flag

A posted message has `type`, optional `prev_hash`, base64 `data` (max 100 KiB),
`message_hash`, and `signature` (Ed25519 over the bytes `reeeductio message v1|`
followed by the 33 decoded bytes of `message_hash`). Stored messages
additionally carry `topic_id`, `sender`, and `server_timestamp`. `POST` returns
`201` with `{message_hash, server_timestamp}`.

### Blobs

```
PUT    /spaces/{space_id}/blobs/{blob_id}
POST   /spaces/{space_id}/blobs/{blob_id}/uploads
POST   /spaces/{space_id}/blobs/{blob_id}/uploads/{upload_id}/complete
GET    /spaces/{space_id}/blobs/{blob_id}
DELETE /spaces/{space_id}/blobs/{blob_id}
```

Content-addressed storage for encrypted files/attachments, scoped per space.

The client computes `blob_id` itself (a typed identifier over the SHA256 of the
content) and names it in the URL; the server rejects the upload with `400` if
the content does not hash to the given `blob_id`.

Behavior depends on the configured blob store:
- **Direct storage**: `PUT` takes the raw bytes as the request body and returns
  `201` with `{blob_id, size}`. `GET` returns the bytes as
  `application/octet-stream`.
- **Pre-signed POST storage** (e.g. S3): metadata-only `POST .../uploads`
  returns `201` with `{blob_id, upload_url, upload_id, upload_fields}` but creates
  no blob reference or request-body upload. The client submits those fields and
  the bytes as a multipart POST, then calls the authenticated completion endpoint.
  Direct-only stores answer `409 DIRECT_UPLOAD_REQUIRED`, and the SDK falls back
  to the direct `PUT`. Completion verifies the
  staged size and SHA-256, promotes the object, and only then creates the
  reference. `GET` returns `{blob_id, download_url}` for direct download.

The S3 POST policy and completion both enforce `server.max_blob_size`; violations
are rejected with `413`. Unknown or mismatched attempts receive `404` or `400`,
expired attempts `410`, and attempt/metadata conflicts `409`. `DELETE` returns
`204` and requires the corresponding blob-delete capability.

### Real-Time Streaming

```
WS /spaces/{space_id}/stream?token=<jwt>
```

WebSocket feed of new messages in the space. The JWT is passed as a query
parameter rather than a header; the connection closes with code `1008` if
authentication fails.

### Health

```
GET /health
```

Unauthenticated. Returns `{status, timestamp}`.

### Admin

```
POST   /admin/auth/challenge
POST   /admin/auth/verify
GET    /admin/space
DELETE /admin/blobs/{blob_id}
```

Convenience endpoints for the server's configured admin space, so clients need
not know its space ID up front. `auth/challenge` and `auth/verify` mirror the
per-space equivalents (the challenge response's `space_id` tells the client
which space ID to put in the signed auth input); `GET /admin/space` returns `{space_id}`, after which
clients perform admin operations through the normal `/spaces/{space_id}/*`
state and message endpoints.

`DELETE /admin/blobs/{blob_id}` removes a blob directly from storage, bypassing
space-scoped ownership checks, for cleaning up orphaned blobs.

All admin endpoints return `404` if no admin space is configured.
