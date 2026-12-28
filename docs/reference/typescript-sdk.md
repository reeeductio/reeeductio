# TypeScript SDK Reference

**Package:** `@reeeductio/client`
**Requires:** Node.js ≥ 18 or a modern browser (Web Crypto API required)

The main entry point is the `Space` class:

```typescript
import { Space } from '@reeeductio/client';
```

---

## `Space`

High-level client for interacting with a rEEEductio space.

### Constructor

```typescript
new Space({
  spaceId: string,
  keyPair: KeyPair,
  symmetricRoot: Uint8Array,
  baseUrl?: string,
  fetch?: typeof fetch,
  localStore?: MessageStore,
  userSymmetricKey?: Uint8Array,
})
```

| Parameter | Type | Description |
|-----------|------|-------------|
| `spaceId` | `string` | 44-char space identifier (`S...`) |
| `keyPair` | `KeyPair` | Ed25519 key pair for signing |
| `symmetricRoot` | `Uint8Array` | 32-byte root encryption key |
| `baseUrl` | `string` | Server URL (default: `http://localhost:8000`) |
| `fetch` | `typeof fetch` | Custom fetch implementation (Node.js or browser) |
| `localStore` | `MessageStore \| undefined` | Optional local message cache |
| `userSymmetricKey` | `Uint8Array \| undefined` | Optional 32-byte key that only this user holds. Enables `setEncryptedUserData` / `getEncryptedUserData`. Stored by `opaqueRegister` and recovered by `Space.fromOpaqueLogin`. |

```typescript
const space = new Space({
  spaceId: 'S...',
  keyPair: { privateKey, publicKey },
  symmetricRoot,
  baseUrl: 'https://my-server.example.com',
});
```

### Derived attributes

| Attribute | Type | Description |
|-----------|------|-------------|
| `spaceId` | `string` | Space identifier |
| `keyPair` | `KeyPair` | This member's key pair |
| `messageKey` | `Uint8Array` | Derived message encryption key |
| `stateKey` | `Uint8Array` | Derived state encryption key |
| `dataKey` | `Uint8Array` | Derived data encryption key (shared by all members) |
| `userDataKey` | `Uint8Array \| null` | User-private data key derived from `userSymmetricKey`, or `null` |

### `getUserId() → string`

Returns the user ID derived from this space's key pair.

```typescript
const userId = space.getUserId(); // 'U...'
```

---

## Authentication

### `authenticate() → Promise<string>`

Perform challenge-response authentication. Returns a JWT token. Usually called automatically on the first API call.

```typescript
const token = await space.authenticate();
```

### `static Space.fromOpaqueLogin(options) → Promise<Space>`

Create a `Space` by logging in with a username and password via OPAQUE. The returned `Space` has the user's keypair, symmetric root and `userSymmetricKey` recovered from the stored credentials.

```typescript
const space = await Space.fromOpaqueLogin({
  baseUrl: 'https://my-server.example.com',
  spaceId: 'S...',
  username: 'alice',
  password: 'my-password',
});
```

---

## Messages

Every message the SDK reads from the server is verified: from `getMessages`, `getMessage`, `handleIncomingMessage`, state reads and state history. The SDK checks that it is the message asked for (topic, hash, and path for state), that its hash matches its content, and that its sender signed it. A failure throws `ChainError` (wrong message or hash) or `SignatureError` (bad signature). These checks don't yet prove the sender is a member of the space.

### `postMessage(topicId, msgType, data, prevHash?) → Promise<MessageCreated>`

Post raw (unencrypted) bytes to a topic.

Omit `prevHash` to append after the newest message, retrying if another writer gets in first. Pass a hash (or `null` for an empty topic) for compare-and-swap, which throws `ChainConflictError` instead of retrying. See [Appending vs. compare-and-swap](../how-to/send-messages.md#appending-vs-compare-and-swap).

```typescript
const result = await space.postMessage('general', 'chat.text', encryptedBytes);
console.log(result.message_hash); // M...
```

### `postEncryptedMessage(topicId, msgType, plaintext, prevHash?) → Promise<MessageCreated>`

Encrypt `plaintext` client-side with the topic key, then post it.

```typescript
const encoder = new TextEncoder();
const result = await space.postEncryptedMessage(
  'general',
  'chat.text',
  encoder.encode('Hello!')
);
```

### `decryptMessageData(msg, topicId) → Uint8Array`

Decrypt the `data` field of a message returned by `getMessages`.

```typescript
const messages = await space.getMessages('general');
for (const msg of messages.messages) {
  const plaintext = space.decryptMessageData(msg, 'general');
  console.log(new TextDecoder().decode(plaintext));
}
```

### `getMessages(topicId, query?, options?) → Promise<MessagesResponse>`

Retrieve messages from a topic. Results are ordered by `server_timestamp` ascending. They must form one chain with strictly increasing timestamps, or `ChainError` is thrown. With a `localStore`, new messages must also extend the topic's cached head, so a server that forks or rolls back a cached topic is caught; messages are cached only after they're authorized. `getMessages('state')` is answered from the verified state (see `syncState`).

```typescript
const result = await space.getMessages('general', { limit: 50 });
for (const msg of result.messages) {
  const text = space.decryptMessageData(msg, 'general');
}
```

| Query field | Type | Description |
|-------------|------|-------------|
| `from` | `number` | Start timestamp (ms) |
| `to` | `number` | End timestamp (ms) |
| `limit` | `number` | Max messages (default 100, max 1000) |

### `getMessage(topicId, messageHash, options?) → Promise<Message>`

Retrieve a single message by its hash.

```typescript
const msg = await space.getMessage('general', 'M...');
```

### `deriveTopicKey(topicId) → Uint8Array`

Derive the 32-byte encryption key for a topic. Rarely needed directly.

---

## State

State reads come from **verified state**, not from the server's answer. The SDK fetches the state chain from its first message and checks each change against the state just before it, using the same rules the server applies on write. It also checks that the chain extends what this client has already seen, so a fork or rollback is detected. A deleted path (empty data) has no value. If a check fails, the SDK throws `ChainError`, `SignatureError` or `UnauthorizedWriteError`.

The same verified state is used to check every message sender (as of the message's timestamp) and every data writer (as of the entry's `state_head`).

### `syncState() → Promise<StateReplay>`

Bring the verified state up to date and return it. The first call replays the whole chain, or starts from the local store if there is one. Later calls fetch only new messages. State reads, message reads and data reads call this for you.

### `getPlaintextState(path) → Promise<Uint8Array>`

Get the current value at a state path as raw bytes.

```typescript
const data = await space.getPlaintextState('profiles/alice');
const profile = JSON.parse(new TextDecoder().decode(data));
```

### `getEncryptedState(path) → Promise<Uint8Array>`

Get and decrypt the value at a state path.

### `setPlaintextState(path, data, prevHash?) → Promise<MessageCreated>`

Write bytes to a state path.

```typescript
const encoder = new TextEncoder();
await space.setPlaintextState(
  'profiles/alice',
  encoder.encode(JSON.stringify({ name: 'Alice' }))
);
```

### `setEncryptedState(path, data, prevHash?) → Promise<MessageCreated>`

Encrypt and write a value to a state path.

### `getStateHistory(query?) → Promise<MessagesResponse>`

Retrieve the full event log of state changes.

---

## Blobs

### `encryptAndUploadBlob(data, associatedData?) → Promise<EncryptedBlobCreated>`

Encrypt `data` with a random per-blob DEK and upload it. Returns `blob_id` and `key` (the DEK).

```typescript
const result = await space.encryptAndUploadBlob(fileBytes);
// Save result.blob_id and result.key — you need both to download
```

### `downloadAndDecryptBlob(blobId, key, associatedData?) → Promise<Uint8Array>`

Download and decrypt a blob using its DEK.

```typescript
const data = await space.downloadAndDecryptBlob(blobId, dek);
```

### `uploadPlaintextBlob(data) → Promise<BlobCreated>`

Upload unencrypted bytes. Returns `blob_id`.

### `downloadPlaintextBlob(blobId) → Promise<Uint8Array>`

Download unencrypted bytes.

### `deleteBlob(blobId) → Promise<void>`

Delete a blob.

---

## Data (KV store)

The general-purpose store for application records. Each path holds one signed value, with no history. Writing again replaces the value. See [State & Data](../concepts/state-and-data.md) for when to use data instead of state.

Non-admin members need a capability on `data/{path}` to read or write. See [Granting access to data](../concepts/state-and-data.md#granting-access-to-data).

### `getPlaintextData(path, expectedSigner?) → Promise<Uint8Array>`

Get a value from the key-value store. Throws `NotFoundError` if nothing is stored at `path`.

The SDK checks the entry's signature against this space and `path`, so the server can't hand you a value written somewhere else. Throws `SignatureError` if the check fails. Pass `expectedSigner` (a typed user or tool ID) to also require that a particular member wrote the value.

### `getEncryptedData(path, key?, expectedSigner?) → Promise<Uint8Array>`

Get and decrypt a value. Decrypts with `dataKey` (shared by all space members) unless you pass `key`. The signature is checked as for `getPlaintextData` before decrypting.

### `setPlaintextData(path, data) → Promise<DataSetResponse>`

Set a value. Returns the response with a signed timestamp.

```typescript
await space.setPlaintextData('presence/alice', stringToBytes('online'));
```

### `setEncryptedData(path, data, key?) → Promise<DataSetResponse>`

Encrypt with `dataKey` (or `key`) and set a value. Every space member can decrypt it; the server cannot.

```typescript
await space.setEncryptedData('docs/D123', stringToBytes('{"title": "Q3 plan"}'));
```

### `setEncryptedUserData(path, data) → Promise<DataSetResponse>`

Store a value that only this user can read. Writes to `user/{userId}/{path}`, encrypted with `userDataKey`, which is derived from `userSymmetricKey`. Other space members and the server cannot decrypt it. Throws if the `Space` was constructed without `userSymmetricKey`.

```typescript
await space.setEncryptedUserData('settings', stringToBytes('{"theme": "dark"}'));  // stored at user/U.../settings
```

### `getEncryptedUserData(path) → Promise<Uint8Array>`

Read and decrypt a value written with `setEncryptedUserData`. `path` is relative to `user/{userId}/`.

---

## Authorization

### `createUser(userId, description?, prevHash?) → Promise<MessageCreated>`

Register a user in the space (writes `{"user_id": …, "enabled": true}` to `auth/users/{userId}`). For a user who was removed (disabled), this re-enables them, which needs `modify` rights on the entry.

### `removeUser(userId, options?) → Promise<MessageCreated>`

Remove a user by disabling them (`"enabled": false`), not deleting the entry, so that nobody with only `create` rights (an invitation, say) can re-admit them. With `{ purge: true }`, the user is disabled first and then their `rights/…` and `roles/…` entries are deleted.

### `createTool(description, options?) → Promise<ToolCreated>`

Register a tool account (enabled). Options include `useLimit`, `expiresAt` (absolute milliseconds), `capabilities`, and `prevHash`. An expired tool cannot authenticate, read, or write. Returns a `ToolCreated` with the tool's `keyPair`.

```typescript
const { keyPair, tool } = await space.createTool('CI/CD poster', {
  useLimit: 50,
  expiresAt: Date.now() + 24 * 60 * 60 * 1000,
});
// Save keyPair.privateKey securely
```

### `createInvitation(description?, options?) → Promise<KeyPair>`

Create an invitation tool with capabilities to create users and assign the baseline `user` role. Options are `maxUsers` (default 1) and `expiresAt` (default 24 hours from creation). The tool receives `useLimit=2*maxUsers`: a total-write budget, not an exact user limit or a person-level ban mechanism.

### `removeTool(toolId, options?) → Promise<MessageCreated>`

Remove a tool by disabling it, as `removeUser`. With `{ purge: true }`, its `rights/…` entries are deleted after it is disabled.

### `createRole(roleName, description?, prevHash?) → Promise<MessageCreated>`

Create a role definition.

### `grantCapabilityToRole(roleName, capId, capability, prevHash?) → Promise<MessageCreated>`

Grant a capability to a role. `capability` is `{ op: 'read' | 'create' | ..., path: '...' }`.

### `assignRoleToUser(userId, roleName, prevHash?) → Promise<MessageCreated>`

Assign a role to a user.

### `grantCapabilityToUser(userId, capId, capability, prevHash?) → Promise<MessageCreated>`

Grant a direct capability to a user.

### `grantCapabilityToTool(toolId, capId, capability, prevHash?) → Promise<MessageCreated>`

Grant a capability to a tool.

---

## WebSocket

### `getWebSocketConnectionUrl() → Promise<string>`

Get an authenticated WebSocket URL. The token is embedded in the URL query string.

```typescript
const wsUrl = await space.getWebSocketConnectionUrl();
const ws = new WebSocket(wsUrl);
ws.onmessage = (event) => {
  const msg = JSON.parse(event.data) as Message;
  const plaintext = space.decryptMessageData(msg, msg.topic_id);
};
```

### `handleIncomingMessage(message) → Promise<void>`

Verify an incoming WebSocket message, check its sender against the verified state, and check that it extends its topic's chain (the cached head, or the last message accepted for the topic when there's no local store), filling any gap from the server. Then cache it in the local store if it extends the cached chain. Call this for every streamed message: it is where streamed messages are verified, whether or not you use a local store. Throws `ChainError`, `SignatureError` or `UnauthorizedWriteError` if the message fails.

---

## Crypto utilities

```typescript
import {
  generateKeyPair,
  toSpaceId,
  toUserId,
  toToolId,
  stringToBytes,
  bytesToString,
  encodeBase64,
  decodeBase64,
  encodeUrlSafeBase64,
  decodeUrlSafeBase64,
  deriveKey,
} from '@reeeductio/client';
```

### `generateKeyPair() → Promise<KeyPair>`

Returns `{ privateKey, publicKey }` as 32-byte `Uint8Array` values.

### `toSpaceId(publicKey) → string`

Encode an Ed25519 public key as a space ID (`S...`).

### `toUserId(publicKey) → string`

Encode as a user ID (`U...`).

### `toToolId(publicKey) → string`

Encode as a tool ID (`T...`).

### `deriveKey(rootKey, info, length?) → Uint8Array`

Derive a key using HKDF-SHA256.

---

## OPAQUE (password-based key recovery)

### `opaqueRegister(username, password) → Promise<OpaqueRegistrationResult>`

Register OPAQUE credentials for the current user. Wraps the keypair, symmetric root and `userSymmetricKey`; if the `Space` has no `userSymmetricKey`, a random one is generated and stored, and the next `fromOpaqueLogin` returns it.

### `enableOpaque() → Promise<EnableOpaqueResult>`

Enable OPAQUE for this space (admin only).

---

## Exceptions

| Exception | When raised |
|-----------|-------------|
| `AuthenticationError` | Challenge-response or token refresh failed |
| `AuthorizationError` | Server returned 403 |
| `NotFoundError` | Resource does not exist (404) |
| `ValidationError` | Invalid request or data (400) |
| `SignatureError` | Subclass of `ValidationError`: a message's or data entry's signature is invalid. For data, this includes a signature that doesn't cover the requested space and path, or one not made by `expectedSigner` |
| `UnauthorizedWriteError` | The server presented a write its signer wasn't allowed to make: a state change the state before it didn't allow, a message from someone who couldn't post to its topic, or a data entry its writer couldn't write as of its `state_head`. An honest server rejects these |
| `ChainError` | Message chain integrity check failed |
| `ChainConflictError` | Subclass of `ChainError`: another writer posted first (409). Thrown for compare-and-swap writes, or after the append retries run out |
| `BlobError` | Blob upload or download failed |
| `OpaqueError` | OPAQUE protocol error |
| `OpaqueNotEnabledError` | OPAQUE not enabled on server (501) |
| `OpaqueRateLimitError` | Too many OPAQUE attempts (429) |
| `StreamError` | WebSocket stream error |

```typescript
import { NotFoundError, ChainError } from '@reeeductio/client';

try {
  const data = await space.getPlaintextState('profiles/alice');
} catch (e) {
  if (e instanceof NotFoundError) {
    console.log('No profile yet');
  }
}
```

---

## Models

Key types returned by SDK methods:

| Type | Fields |
|------|--------|
| `Message` | `message_hash`, `topic_id`, `prev_hash`, `type`, `data`, `sender`, `signature`, `server_timestamp` |
| `MessagesResponse` | `messages: Message[]`, `has_more: boolean` |
| `MessageCreated` | `message_hash`, `server_timestamp` |
| `BlobCreated` | `blob_id`, `size` |
| `EncryptedBlobCreated` | `blob_id`, `size`, `key` (32-byte DEK as `Uint8Array`) |
| `DataSetResponse` | `path`, `signed_at` |
| `KeyPair` | `privateKey: Uint8Array`, `publicKey: Uint8Array` |
| `Capability` | `op: CapabilityOp`, `path: string` |
| `ToolCreated` | `tool_id`, `keyPair`, `description` |

### `CapabilityOp`

```typescript
type CapabilityOp = 'read' | 'create' | 'modify' | 'delete' | 'write';
```

---

## Local message store

The SDK ships two `MessageStore` implementations for offline-first caching:

| Class | Environment | Backend |
|-------|-------------|---------|
| `InMemoryMessageStore` | Node.js or browser | In-memory map |
| `IndexedDBMessageStore` | Browser only | IndexedDB |

```typescript
import { Space, InMemoryMessageStore } from '@reeeductio/client';

const store = new InMemoryMessageStore();
const space = new Space({ ..., localStore: store });
```

To write your own store, implement `MessageStore`. A store must never overwrite a message it already holds, and must keep a head per topic (`getHead`) that `putMessage(s)` advances only as `advancesHead` says (the message links to the head with a later timestamp, or the topic has no head yet). The head is the client's fork anchor; it must survive pruning older messages.
