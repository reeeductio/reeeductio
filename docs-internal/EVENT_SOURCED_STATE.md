# Event-Sourced State Architecture

## Overview

This document describes the event-sourced state management architecture implemented in the Reeeductio backend. In this design, **messages are the source of truth**, and the state store serves as a materialized view (cache) for performance.

## Core Principles

### 1. Messages as Source of Truth

State changes are represented as messages in the `state` topic. The message chain provides:
- **Immutable audit log** - Every state change is recorded
- **Causal ordering** - Changes are sequenced via prev_hash references
- **Conflict detection** - Concurrent writes are detected via chain validation
- **Replay capability** - State can be reconstructed by replaying events

### 2. Current State as a Materialized View

The state store (`EventSourcedStateStore`) answers "what is at this path now?" and "what is under this prefix now?" from a **current-state index** that each message store keeps next to the chain (see [Current-state index](#current-state-index)):
- **Fast lookups** - one indexed read per path
- **Prefix listings** - the latest message of every path under a prefix, with no limit
- **Always consistent** - the index is written in the same transaction as the chain append, so it can't disagree with a replay

The index can be rebuilt at any time by replaying the state topic.

## Current-state index

(Introduced for AUDIT_2026_11 H5. Before it, `list_state` scanned only the oldest 10,000 state messages, so later grants and revocations were invisible.)

**Rule.** For each path, the index holds the most recent message on the `state` topic whose `type` is that path, deletes included. Reading it gives exactly what replaying the whole chain gives:
- `get_current_state(space_id, path)`: that message, or None if there is none or it's a delete.
- `list_current_state(space_id, prefix)`: the current message of every path starting with `prefix`, ordered by path, leaving out deletes. There is no limit. A delete affects only its own path: deleting `a` leaves `a/x` in place (no cascade).

**Writes.** `add_message` updates the index inside the transaction that checks the chain head and appends the message, so the index and the chain move together:
- SQL: table `state_current (space_id, path, message_hash, prev_hash, data, sender, signature, server_timestamp)`, primary key `(space_id, path)`, upserted by `add_message`. A delete is stored as a row with empty data. On SQLite the transaction starts with `BEGIN IMMEDIATE`, so the head check, the insert and the upsert hold the write lock together even if several processes share a file.
- Firestore: documents `spaces/{space_id}/state_current/{sha256(path)}` (IDs can't contain `/`), each with a `path` field, written (or tombstoned) in the chain-append transaction. That transaction already reads `topics/state`, so state appends for a space are serialized by Firestore across all instances.

**Reads.** A point lookup by path, and a prefix listing as a range on `path` (`path >= prefix AND path < prefix + U+FFFF`; paths are ASCII slugs). On SQL the range uses the primary key; on Firestore it's a single-field range plus order on `path`, which the automatic single-field index covers, so no composite index is needed.

**Why an index rather than a query.** Firestore has no "latest row per group" query, and the chain-append transaction is the natural place to keep a per-path document current. SQL could use a grouped query instead, but uses the same index so both stores behave identically.

**Signatures.** The authorization engine checks a state message's hash and signature the first time it uses it and caches the success by `(space_id, message_hash, signature)`. The hash is recomputed from the fields on every use, so the cache only skips the Ed25519 check for a message with exactly the contents that were verified.

**Databases from before the index.**
- SQLite: opening the store backfills the index once from the messages table (latest message per path, in one write transaction) and records `state_index_version` in a `store_meta` table.
- Firestore: a state chain started by this code is marked with `state_index_version: 1` on `topics/state` at its first message. The first read of an unmarked space calls `backfill_state_index`, which writes the latest message of each path with `create()` (never overwriting a document a newer append wrote) and then sets the marker. It is safe while other instances write, but backend versions that don't maintain the index must not write to the same database afterwards.

## Caching and multiple instances

(AUDIT_2026_11 H8.) The backend can run as several instances against one Firestore database (Cloud Run allows up to 3; see `backend/CLOUD_RUN.md`). A write is handled by one instance, and the others never hear about it. So:

1. **No in-process cache may hold current state, or anything derived from it**, unless it is re-validated against the database on every use. Membership, rights, roles, tool definitions and chain heads are read from the store each time.
2. **Immutable facts may be cached anywhere**: a message by its hash, the result of verifying a message's signature, and anything that depends only on history before a given message (timestamps strictly increase along a chain, and chains are append-only, so that history never changes). This is an honest-store assumption, not a guarantee against an attacker who rewrites existing database rows. In particular, M6's auth-entry trust check selects history with the unsigned `server_timestamp`; its cache is safe across instances on an append-only honest store, but is only a best-effort guard against database tampering.
3. **Mutable entries may be cached only by a store that declares `single_process = True`**: one whose database is used by one server process. Today that is only the per-space SQLite stores (`SqliteMessageStore`, `SqliteDataStore`). `FirestoreMessageStore` and `FirestoreDataStore` leave it False. Don't point several processes at one SQLite file: the data-store cache would go stale (the message store would stay correct).

Every in-process cache in the backend, and why it's safe:

| Cache | Where | Safe across instances? |
|-------|-------|------------------------|
| State by path (was an LRU of current state) | `EventSourcedStateStore` | Removed. Reads go to the current-state index. |
| Chain heads | `SqlMessageStore` | Removed. Always read from the database. |
| Messages by hash | `SqlMessageStore._cache` | Yes: content-addressed and never modified. |
| Data entries | `SqlDataStore._cache` (SQLite only) | Only single-process (rule 3). Writes through the store invalidate it. |
| Data entries | `FirestoreDataStore` | Removed (it was never read). |
| "Index complete" markers | `FirestoreMessageStore._state_index_ready` | Yes: the marker is only ever set, never cleared. |
| Registration/capability/role-grant signer active when written (M6) | `AuthorizationEngine._entry_trust_cache`, keyed by `(space_id, message_hash)` | Yes on an append-only honest store: depends on history before that message, while the entry currently in force is read fresh. Hash/signature verification precedes every cache lookup. Best-effort only against database rewriting because `server_timestamp` is unsigned. |
| Signature verified | `AuthorizationEngine._verified_signatures`, keyed by `(space, hash, signature)` | Yes: immutable; the hash is recomputed on each use. |
| Tool definitions (`use_limit`, `expires_at`, creator) | `Space`, `AuthorizationEngine` | Not cached: read from the index on each write and current authentication/read/stream access check. |
| Use counts | message store | Not cached: atomic in the database. |
| Stream decisions | `Space._stream_decisions` | Yes: valid only for the state chain head read fresh at each broadcast, and only until a relevant role expiry. Tool expiry is checked before a cached decision is used. |
| Open sockets | `Space.websockets` | Per instance by nature. A removal made elsewhere or tool expiry is caught at the next due frame (frame-triggered checks are rate-limited to one per five seconds per socket), keep-alive, or broadcast. (An instance only broadcasts messages posted through it.) |
| Login challenges, OPAQUE pending logins/registrations | `Space` | Per instance: a login must finish on the instance that started it, or it fails (closed). Not auth state. |
| OPAQUE server | `Space._opaque_server` | Yes: the setup entry is re-read on each use and the server rebuilt if it changed. |
| Space objects and the admin-space registration check | `SpaceManager._spaces` | The Space objects hold only the caches above. Unless `auto_create_spaces` is enabled, a regular space's registration is re-read on every lookup and a deregistered space is evicted and closed (M10). The remote read is outside the manager's instance-wide lock, so it does not serialize unrelated spaces. |

### 3. Dual Authorization

State modifications via the state topic require two levels of authorization:

1. **Topic-level**: Can the user post to the `state` topic?
2. **State-level**: Can the user create/modify/delete that specific state path?

This prevents privilege escalation where a user with limited state access tries to modify unauthorized paths.

## Architecture

### Message Structure for State Events

State changes are posted as messages to the `state` topic with this structure:

```python
{
    "message_hash": "M_...",      # Unique message identifier
    "type": "/auth/users/U_alice", # State path (stored in type field)
    "data": "base64_encoded_data", # State content (empty string for deletion)
    "sender": "U_admin",           # Who made the change
    "signature": "base64_sig",     # Message signature
    "prev_hash": "M_...",          # Previous message hash (for chain)
    "server_timestamp": 1234567890 # When change was committed
}
```

**Key design decisions:**
- State path is stored in the `type` field
- Empty `data` ("") indicates deletion
- Non-empty `data` indicates set/create operation

### State Store Schema

The state store maintains the current state with metadata:

```python
{
    "path": "/auth/users/U_alice",
    "data": "base64_encoded_data",
    "signature": "base64_sig",
    "signed_by": "U_admin",
    "signed_at": 1234567890
}
```

## Implementation Details

### Writing State Changes

There are two paths for writing state:

#### Path 1: Direct State API (`set_state()`, `delete_state()`)

Used by server initialization and legacy code:

```python
space.set_state(path, data, token, signature, signed_by, signed_at)
```

This performs **dual write**:
1. Writes to state topic (source of truth)
2. Writes to state store (cache)

Implementation in [space.py:442-523](backend/space.py#L442-L523):

```python
def set_state(self, path: str, data: str, token: str,
              signature: str, signed_by: str, signed_at: int) -> None:
    # 1. Verify signature
    self.crypto.verify_state_signature(...)

    # 2. Check authorization
    if not self.check_permission(signed_by, operation, path):
        raise ValueError(f"No {operation} permission for path: {path}")

    # 3. Write to message store (source of truth)
    message_hash = self.compute_message_hash(...)
    self.message_store.add_message(
        space_id=self.space_id,
        topic_id="state",
        message_hash=message_hash,
        msg_type=path,  # Path goes in type field
        ...
    )

    # 4. Write to state store (cache)
    self.state_store.set_state(...)
```

#### Path 2: Message API (`post_message()`)

Used by clients to modify state:

```python
await space.post_message(
    topic_id="state",
    message_hash=computed_hash,
    msg_type=state_path,
    data=base64_data,
    ...
)
```

This performs **single write** to the message chain, then updates cache.

Implementation in [space.py:677-766](backend/space.py#L677-L766):

```python
async def post_message(self, topic_id: str, message_hash: str,
                       msg_type: str, prev_hash: str, data: str,
                       signature: str, token: str) -> int:
    # 1. Authenticate user
    user = self._verify_jwt(token)
    sender = user["id"]

    # 2. Verify message signature
    self.crypto.verify_message_signature(...)

    # 3. Check topic-level permission
    if not self.check_permission(sender, "create", topic_path):
        raise ValueError("No post permission")

    # 4. For state, also check state-level permission
    if topic_id == "state":
        path = msg_type  # Path is in type field

        # Determine operation: create, modify, or delete
        if data:
            existing = self.state_store.get_state(self.space_id, path)
            operation = "modify" if existing else "create"
        else:
            operation = "delete"

        # Check permission for specific state path
        if not self.check_permission(sender, operation, path):
            raise ValueError(f"No {operation} permission for state path: {path}")

    # 5. Write to message chain (source of truth)
    self.message_store.add_message(...)

    # 6. Update state cache if this is a state event
    if topic_id == "state":
        self._apply_state_event({
            "type": msg_type,
            "data": data,
            "sender": sender,
            "signature": signature,
            "server_timestamp": server_timestamp
        })
```

### Applying State Events

(Historical: the backend no longer keeps a separate state cache. The current-state index is updated by the message store inside `add_message`; see [Current-state index](#current-state-index).)

The `_apply_state_event()` helper updates the state cache without re-authorizing:

Implementation in [space.py:569-600](backend/space.py#L569-L600):

```python
def _apply_state_event(self, message: Dict[str, Any]) -> None:
    """
    Apply a state event to the state store (internal use only).

    Does NOT perform authorization checks since the message
    has already been validated and committed to the chain.
    """
    path = message["type"]
    data = message["data"]

    if data:
        # Set operation (non-empty data)
        self.state_store.set_state(
            space_id=self.space_id,
            path=path,
            data=data,
            signature=message["signature"],
            signed_by=message["sender"],
            signed_at=message["server_timestamp"]
        )
    else:
        # Delete operation (empty data)
        self.state_store.delete_state(self.space_id, path)
```

**Important**: This method does NOT check authorization because:
- The message has already passed authorization checks in `post_message()`
- The message is committed to the immutable chain
- We're just synchronizing the cache

### State Reconstruction

The state store can be rebuilt by replaying the state topic:

```python
def rebuild_state_from_events(space_id: str, message_store, state_store):
    """Rebuild state store by replaying state topic"""
    # Get all state events in order
    events = message_store.get_messages(space_id, "state")

    # Apply each event in sequence
    for event in events:
        path = event["type"]
        data = event["data"]

        if data:
            # Set operation
            state_store.set_state(
                space_id=space_id,
                path=path,
                data=data,
                signature=event["signature"],
                signed_by=event["sender"],
                signed_at=event["server_timestamp"]
            )
        else:
            # Delete operation
            state_store.delete_state(space_id, path)
```

See test in [test_state_events.py:144-175](backend/tests/test_state_events.py#L144-L175).

## Security Model

### Operation Types

State authorization uses three operation types:

- **`create`**: Creating new state that doesn't exist
- **`modify`**: Updating existing state
- **`delete`**: Removing existing state

The operation is determined in [space.py:739-748](backend/space.py#L739-L748):

```python
if data:
    existing = self.state_store.get_state(self.space_id, path)
    operation = "modify" if existing else "create"
else:
    operation = "delete"
```

### Capability Format

Capabilities grant permissions for operations on path patterns:

```python
{
    "op": "modify",                    # Operation: create, modify, delete
    "path": "profiles/U_alice/{...}"  # Path pattern ({...} is wildcard)
}
```

Stored at: `auth/users/{user_id}/rights/{capability_id}`

### Privilege Escalation Prevention

The dual authorization prevents privilege escalation attacks:

**Attack scenario**: User with `profiles/{user_id}/*` permission tries to grant themselves `auth/*` permission.

**Prevention**:
1. User can post to `state` topic (has topic-level capability)
2. User tries to create state at `auth/users/{user_id}/rights/cap_admin`
3. State-level check fails: user lacks `create` permission for `auth/` paths
4. Message is rejected before being committed to chain

See test in [test_state_events.py:443-536](backend/tests/test_state_events.py#L443-L536).

## Conflict Detection

### Chain Validation

The message store enforces chain integrity via compare-and-swap:

```python
def add_message(self, space_id, topic_id, message_hash,
                msg_type, prev_hash, ...):
    # Get current chain head
    current_head = self.get_chain_head(space_id, topic_id)

    # Verify prev_hash matches current head
    if current_head and prev_hash != current_head["message_hash"]:
        raise ChainConflictError(
            f"Chain conflict: prev_hash={prev_hash} but "
            f"expected prev_hash={current_head['message_hash']}"
        )

    # Atomic write with chain validation
    # (Implementation varies by backend)
```

### Handling Conflicts

When a client encounters a conflict:

1. Get the new chain head
2. Re-validate the operation against current state
3. Retry with updated `prev_hash`

This ensures serializability of state modifications. State-anchor mismatches use `StateHeadConflictError`, a `ChainConflictError` subclass; destination-topic and KV-row conflicts remain the base class. Existing retry handlers can catch the base class, while callers that need the distinction catch the subclass. Both SDKs require an exact state-head code/detail rather than an arbitrary substring.

## Testing

### Test Coverage

The event-sourced state implementation is verified by:

1. **Dual write tests** ([test_state_events.py:25-142](backend/tests/test_state_events.py#L25-L142))
   - Verify `set_state()` writes to both topic and store
   - Verify `delete_state()` writes deletion events

2. **Replay tests** ([test_state_events.py:144-175](backend/tests/test_state_events.py#L144-L175))
   - Reconstruct state from events
   - Verify consistency with direct state API

3. **Integration tests** ([test_state_events.py:324-384](backend/tests/test_state_events.py#L324-L384))
   - Verify `post_message()` updates state cache
   - End-to-end message → state flow

4. **Security tests** ([test_state_events.py:386-536](backend/tests/test_state_events.py#L386-L536))
   - Block unauthorized state modifications
   - Prevent privilege escalation attacks

5. **Conflict detection tests** ([test_state_events.py:263-321](backend/tests/test_state_events.py#L263-L321))
   - Verify ChainConflictError on wrong prev_hash
   - Ensure chain integrity

### Running Tests

```bash
# All state events tests
uv run pytest backend/tests/test_state_events.py -v

# Specific security test
uv run pytest backend/tests/test_state_events.py::test_post_message_privilege_escalation_blocked -v

# Chain conflict test
uv run pytest backend/tests/test_state_events.py::test_chain_conflict_detection -v
```

## Benefits

### 1. Auditability
Every state change is recorded with:
- Who made the change (`sender`)
- When it was made (`server_timestamp`)
- What changed (`data`)
- Why it was allowed (implicit from authorization checks)

### 2. Consistency
- Chain validation prevents race conditions
- CAS operations ensure atomic updates
- No lost updates even with concurrent clients

### 3. Flexibility
- State store can be rebuilt from events
- Multiple materialized views possible (cache, search index, analytics)
- Event replay enables time-travel debugging

### 4. Security
- Dual authorization prevents privilege escalation
- Immutable audit log detects tampering
- Cryptographic signatures verify authenticity

### 5. Performance
- State cache provides fast reads
- Write-through cache keeps cache synchronized
- No need to scan message history for current state

## Migration Path

### For Existing Code

Existing code using the state API continues to work:

```python
# This still works
space.set_state(path, data, token, signature, signed_by, signed_at)
space.delete_state(path, token)
```

These methods perform dual writes to maintain consistency.

### For New Code

New client code should use the message API:

```python
# Compute message hash
message_hash = compute_message_hash(
    space_id=space_id,
    topic_id="state",
    prev_hash=chain_head,
    encrypted_payload=data,
    sender=user_id
)

# Sign message
signature = sign_message(message_hash, private_key)

# Post to state topic
await space.post_message(
    topic_id="state",
    message_hash=message_hash,
    msg_type=state_path,
    prev_hash=chain_head,
    data=data,
    signature=signature,
    token=jwt_token
)
```

This provides:
- Better concurrency handling (explicit prev_hash)
- Client-side conflict detection
- Integration with message streaming

## Future Enhancements

### 1. State Snapshots

Periodically create state snapshots to speed up reconstruction:

```python
# Instead of replaying all events from beginning:
snapshot = load_snapshot(space_id, snapshot_id)
events_since = get_messages_since(snapshot.last_message_hash)
replay(events_since)
```

### 2. Event Compaction

Compact old events while preserving audit trail:

```python
# Keep: Latest state + last N changes + snapshots
# Archive: Older events to cold storage
# Delete: Never (audit requirement)
```

### 3. Read Replicas

Create read-only replicas for scaling:

```python
# Primary: Handles writes, updates state cache
# Replicas: Subscribe to state, maintain read-only cache
# Benefit: Horizontal read scaling
```

### 4. Change Notifications

Notify clients of state changes via WebSocket:

```python
# Client subscribes to state path pattern
subscribe("auth/users/{user_id}/*")

# Server pushes state matching pattern
on_state_event(event => {
    update_local_cache(event)
    trigger_ui_update()
})
```

## Related Files

- [backend/space.py](backend/space.py) - Space class with state methods
- [backend/tests/test_state_events.py](backend/tests/test_state_events.py) - Test suite
- [backend/message_store.py](backend/message_store.py) - MessageStore interface
- [backend/state_store.py](backend/state_store.py) - StateStore interface
- [backend/exceptions.py](backend/exceptions.py) - ChainConflictError definition
- [backend/sqlite_message_store.py](backend/sqlite_message_store.py) - SQLite implementation
- [backend/firestore_message_store.py](backend/firestore_message_store.py) - Firestore implementation

## References

- [Event Sourcing Pattern](https://martinfowler.com/eaaDev/EventSourcing.html)
- [CQRS Pattern](https://martinfowler.com/bliki/CQRS.html)
- [Capability-Based Security](https://en.wikipedia.org/wiki/Capability-based_security)
