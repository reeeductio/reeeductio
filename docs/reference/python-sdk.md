# Python SDK Reference

**Package:** `reeeductio`
**Install:** `pip install reeeductio`
**Requires:** Python ≥ 3.11

The main entry point is the `Space` class. Import it with:

```python
from reeeductio import Space
```

---

## `Space`

High-level client for interacting with a rEEEductio space.

### Constructor

```python
Space(
    space_id: str,
    member_id: str,
    private_key: bytes,
    symmetric_root: bytes,
    base_url: str = "http://localhost:8000",
    auto_authenticate: bool = True,
    local_store: LocalMessageStore | None = None,
    user_symmetric_key: bytes | None = None,
)
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `space_id` | `str` | 44-char space identifier (`S...`) |
| `member_id` | `str` | Your user ID (`U...`) or tool ID (`T...`) |
| `private_key` | `bytes` | 32-byte Ed25519 private key |
| `symmetric_root` | `bytes` | 32-byte root encryption key |
| `base_url` | `str` | Server URL (default: `http://localhost:8000`) |
| `auto_authenticate` | `bool` | Authenticate automatically on first call (default: `True`) |
| `local_store` | `LocalMessageStore \| None` | Optional local message cache |
| `user_symmetric_key` | `bytes \| None` | Optional 32-byte key that only this user holds. Enables `set_encrypted_user_data` / `get_encrypted_user_data`. Stored and recovered by OPAQUE login. |

Use as a context manager to ensure the HTTP client is closed:
```python
with Space(...) as space:
    msgs = space.get_messages('general')
```

### Derived attributes

| Attribute | Type | Description |
|-----------|------|-------------|
| `space_id` | `str` | Space identifier |
| `member_id` | `str` | This member's user/tool ID |
| `message_key` | `bytes` | Derived message encryption key |
| `state_key` | `bytes` | Derived state encryption key |
| `data_key` | `bytes` | Derived data encryption key (shared by all members) |
| `user_data_key` | `bytes \| None` | User-private data key derived from `user_symmetric_key`, or `None` |

---

## Authentication

### `authenticate() → str`

Perform challenge-response authentication. Returns a JWT token. Usually called automatically.

```python
token = space.authenticate()
```

---

## Messages

Every message the SDK reads from the server is verified: from `get_messages`, `get_message`, `stream_messages`, state reads and state history. The SDK checks that it is the message asked for (topic, hash, and path for state), that its hash matches its content, and that its sender signed it. A failure raises `ChainError` (wrong message or hash) or `SignatureError` (bad signature). These checks don't yet prove the sender is a member of the space.

### `post_message(topic_id, msg_type, data, prev_hash=APPEND) → MessageCreated`

Post raw (unencrypted) bytes to a topic.

Leave `prev_hash` out to append after the newest message, retrying if another writer gets in first. Pass a hash (or `None` for an empty topic) for compare-and-swap, which raises `ChainConflictError` instead of retrying. See [Appending vs. compare-and-swap](../how-to/send-messages.md#appending-vs-compare-and-swap).

```python
result = space.post_message('general', 'chat.text', encrypted_bytes)
print(result.message_hash)  # M...
```

### `post_encrypted_message(topic_id, msg_type, data, prev_hash=APPEND) → MessageCreated`

Encrypt `data` client-side with the topic key, then post it.

```python
result = space.post_encrypted_message('general', 'chat.text', b'Hello!')
```

### `decrypt_message_data(msg, topic_id) → bytes`

Decrypt the `data` field of a message returned by `get_messages`.

```python
msgs = space.get_messages('general')
for msg in msgs:
    plaintext = space.decrypt_message_data(msg, 'general')
```

### `get_messages(topic_id, from_timestamp=None, to_timestamp=None, limit=100) → list[Message]`

Retrieve messages from a topic. Results are ordered by `server_timestamp` ascending. They must form one chain with strictly increasing timestamps, or `ChainError` is raised. With a `local_store`, new messages must also extend the topic's cached head, so a server that forks or rolls back a cached topic is caught; messages are cached only after they're authorized. `get_messages('state')` is answered from the verified state (see `sync_state`).

```python
msgs = space.get_messages('general', limit=50)
```

### `get_message(topic_id, message_hash, use_cache=True) → Message`

Retrieve a single message by its hash.

### `derive_topic_key(topic_id) → bytes`

Derive the 32-byte encryption key for a topic. Rarely needed directly.

---

## State

State reads come from **verified state**, not from the server's answer. The SDK fetches the state chain from its first message and checks each change against the state just before it, using the same rules the server applies on write. It also checks that the chain extends what this client has already seen, so a fork or rollback is detected. A deleted path (empty data) has no value. If a check fails, the SDK raises `ChainError`, `SignatureError` or `UnauthorizedWriteError`.

The same verified state is used to check every message sender (as of the message's timestamp) and every data writer (as of the entry's `state_head`).

### `sync_state() → StateReplay`

Bring the verified state up to date and return it. The first call replays the whole chain, or starts from the local store if there is one. Later calls fetch only new messages. State reads, message reads and data reads call this for you.

### `get_plaintext_state(path) → str`

Get the current value at a state path as a UTF-8 string.

```python
profile = space.get_plaintext_state('profiles/alice')
```

### `get_encrypted_state(path, key=None) → str`

Get and decrypt the value at a state path.

### `set_plaintext_state(path, data, prev_hash=APPEND) → MessageCreated`

Write a UTF-8 string value to a state path.

```python
space.set_plaintext_state('profiles/alice', '{"name": "Alice"}')
```

### `set_encrypted_state(path, data, prev_hash=APPEND, key=None) → MessageCreated`

Encrypt and write a value to a state path.

### `get_state_history(from_timestamp=None, to_timestamp=None, limit=100) → list[Message]`

Retrieve the full event log of state changes.

---

## Blobs

### `encrypt_and_upload_blob(data) → EncryptedBlobCreated`

Encrypt `data` with a random per-blob DEK and upload it. Returns `blob_id` and `dek`.

```python
result = space.encrypt_and_upload_blob(open('photo.jpg', 'rb').read())
# Save result.blob_id and result.dek — you need both to download
```

### `download_and_decrypt_blob(blob_id, key) → bytes`

Download and decrypt a blob using its DEK.

```python
data = space.download_and_decrypt_blob(blob_id, dek)
```

### `upload_plaintext_blob(data) → BlobCreated`

Upload unencrypted bytes. Returns `blob_id`.

### `download_plaintext_blob(blob_id) → bytes`

Download unencrypted bytes.

### `delete_blob(blob_id) → None`

Delete a blob.

---

## Data (KV store)

The general-purpose store for application records. Each path holds one signed value, with no history. Writing again replaces the value. See [State & Data](../concepts/state-and-data.md) for when to use data instead of state.

Non-admin members need a capability on `data/{path}` to read or write. See [Granting access to data](../concepts/state-and-data.md#granting-access-to-data).

### `get_plaintext_data(path, expected_signer=None) → bytes`

Get a value from the key-value store. Raises `NotFoundError` if nothing is stored at `path`.

The SDK checks the entry's signature against this space and `path`, so the server can't hand you a value written somewhere else. Raises `SignatureError` if the check fails. Pass `expected_signer` (a typed user or tool ID) to also require that a particular member wrote the value.

### `get_encrypted_data(path, key=None, expected_signer=None) → bytes`

Get and decrypt a value. Decrypts with `data_key` (shared by all space members) unless you pass `key`. The signature is checked as for `get_plaintext_data` before decrypting.

### `set_plaintext_data(path, data) → int`

Set a value. Returns the signed timestamp.

```python
space.set_plaintext_data('presence/alice', b'online')
```

### `set_encrypted_data(path, data, key=None) → int`

Encrypt with `data_key` (or `key`) and set a value. Every space member can decrypt it; the server cannot.

```python
space.set_encrypted_data('docs/D123', b'{"title": "Q3 plan"}')
```

### `set_encrypted_user_data(path, data) → int`

Store a value that only this user can read. Writes to `user/{member_id}/{path}`, encrypted with `user_data_key`, which is derived from `user_symmetric_key`. Other space members and the server cannot decrypt it. Raises `ValueError` if the `Space` was constructed without `user_symmetric_key`.

```python
space.set_encrypted_user_data('settings', b'{"theme": "dark"}')   # stored at user/U.../settings
```

### `get_encrypted_user_data(path) → bytes`

Read and decrypt a value written with `set_encrypted_user_data`. `path` is relative to `user/{member_id}/`.

---

## Authorization

### `add_user(user_id, description=None) → MessageCreated`

Register a user in the space (writes `{"user_id": …, "enabled": true}` to `auth/users/{user_id}`). For a user who was removed (disabled), this re-enables them, which needs `modify` rights on the entry.

### `remove_user(user_id, purge=False) → MessageCreated`

Remove a user by disabling them (`"enabled": false`), not deleting the entry, so that nobody with only `create` rights (an invitation, say) can re-admit them. With `purge=True`, the user is disabled first and then their `rights/…` and `roles/…` entries are deleted.

### `create_tool(tool_id, description=None, *, use_limit=None, expires_at=None) → MessageCreated`

Register a tool account (enabled). `use_limit` bounds successful writes and `expires_at` is an absolute milliseconds timestamp. An expired tool cannot authenticate, read, or write.

### `create_invitation(description=None, *, max_users=1, expires_at=None) → Ed25519KeyPair`

Create an invitation tool with capabilities to create users and assign the baseline `user` role. The default is `use_limit=2` and expiry 24 hours from creation. `max_users=N` sets `use_limit=2*N`; this is a total-write budget, not an exact user limit or a person-level ban mechanism. `expires_at` overrides the default with an absolute milliseconds timestamp.

### `remove_tool(tool_id, purge=False) → MessageCreated`

Remove a tool by disabling it, as `remove_user`. With `purge=True`, its `rights/…` entries are deleted after it is disabled.

### `create_role(role_name, description=None) → MessageCreated`

Create a role definition.

### `grant_capability_to_role(role_name, cap_id, capability) → MessageCreated`

Grant a capability to a role. `capability` is `{"op": "read|create|...", "path": "..."}`.

### `assign_role_to_user(user_id, role_name) → MessageCreated`

Assign a role to a user.

### `grant_capability_to_user(user_id, cap_id, capability) → MessageCreated`

Grant a direct capability to a user.

### `grant_capability_to_tool(tool_id, cap_id, capability) → MessageCreated`

Grant a capability to a tool.

---

## Crypto utilities

```python
from reeeductio.crypto import (
    generate_keypair,
    to_space_id,
    to_user_id,
    to_tool_id,
    string_to_bytes,
    bytes_to_string,
    encode_base64,
    decode_base64,
)
```

### `generate_keypair() → tuple[bytes, bytes]`

Returns `(private_key, public_key)` as 32-byte values.

### `to_space_id(public_key) → str`

Encode an Ed25519 public key as a space ID (`S...`).

### `to_user_id(public_key) → str`

Encode as a user ID (`U...`).

### `to_tool_id(public_key) → str`

Encode as a tool ID (`T...`).

---

## Exceptions

| Exception | When raised |
|-----------|-------------|
| `AuthenticationError` | Challenge-response or token refresh failed |
| `AuthorizationError` | Server returned 403 |
| `NotFoundError` | Resource does not exist (404) |
| `ValidationError` | Invalid request or data |
| `SignatureError` | Subclass of `ValidationError`: a message's or data entry's signature is invalid. For data, this includes a signature that doesn't cover the requested space and path, or one not made by `expected_signer` |
| `UnauthorizedWriteError` | The server presented a write its signer wasn't allowed to make: a state change the state before it didn't allow, a message from someone who couldn't post to its topic, or a data entry its writer couldn't write as of its `state_head`. An honest server rejects these |
| `ChainError` | Message chain integrity check failed, or a post failed |
| `ChainConflictError` | Subclass of `ChainError`: another writer posted first (409). Raised for compare-and-swap writes, or after the append retries run out |
| `BlobError` | Blob upload or download failed |
| `OpaqueError` | OPAQUE protocol error |

```python
from reeeductio.exceptions import NotFoundError, ChainError

try:
    data = space.get_plaintext_state('profiles/alice')
except NotFoundError:
    print('No profile yet')
```

---

## Models

Key types returned by SDK methods:

| Type | Fields |
|------|--------|
| `Message` | `message_hash`, `prev_hash`, `type`, `data`, `sender`, `signature`, `server_timestamp` |
| `MessageCreated` | `message_hash`, `server_timestamp` |
| `BlobCreated` | `blob_id`, `size` |
| `EncryptedBlobCreated` | `blob_id`, `size`, `dek` (32-byte DEK) |
| `DataEntry` | `path`, `data`, `signed_by`, `signature`, `timestamp` |

---

## CLI

The `reeeductio-admin` CLI tool is included with the package:

```bash
reeeductio-admin --help

# Key commands
reeeductio-admin space generate        # Generate new space credentials
reeeductio-admin space create          # Register a space on the server
reeeductio-admin user add U...         # Add a user
reeeductio-admin user assign-role U... --role member
reeeductio-admin role create member
reeeductio-admin role grant member --cap-id read-all --op read --path "topics/{any}"
reeeductio-admin tool add T...
reeeductio-admin tool grant T... --cap-id post-alerts --op create --path "topics/alerts/messages/{any}"
```
