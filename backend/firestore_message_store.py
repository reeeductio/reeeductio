"""
Firestore implementation of MessageStore for E2EE messaging system

Uses Google Cloud Firestore for message persistence with blockchain-style
message chains per topic. Supports multi-instance deployments with automatic
consistency and efficient time-range queries.
"""

import hashlib
import threading
from typing import Optional, List, Dict, Any, Set
from google.api_core.exceptions import Conflict
from google.cloud import firestore
from google.cloud.firestore_v1.base_query import FieldFilter
from message_store import MessageStore
from exceptions import ChainConflictError, StateHeadConflictError


class FirestoreMessageStore(MessageStore):
    """Firestore-based message storage implementation"""

    def __init__(self, project_id: Optional[str] = None, database_id: str = "(default)"):
        """
        Initialize Firestore message store

        Args:
            project_id: GCP project ID (uses default credentials if None)
            database_id: Firestore database ID (default: "(default)")
        """
        super().__init__()
        self.database_id = database_id
        # No cache for remote storage (multi-instance safety)
        self._cache = None
        # Spaces whose current-state index is known to be complete. The marker
        # this caches is only ever set, never cleared, so caching it is safe
        # across instances.
        self._state_index_ready: Set[str] = set()
        self._state_index_lock = threading.Lock()

        if project_id:
            self.db = firestore.Client(project=project_id, database=database_id)
        else:
            self.db = firestore.Client(database=database_id)
        self.project_id = self.db.project

    MESSAGE_SCHEMA_VERSION = 2
    STATE_INDEX_VERSION = 2

    @staticmethod
    def _legacy_schema_error() -> RuntimeError:
        return RuntimeError(
            "Legacy Firestore message document lacks the v2 state_head schema; "
            "recreate the space rather than backfilling a null anchor"
        )

    @classmethod
    def _check_topic_document(cls, doc) -> Dict[str, Any]:
        if not doc.exists:
            return {}
        data = doc.to_dict()
        if data.get('message_schema_version') != cls.MESSAGE_SCHEMA_VERSION:
            raise cls._legacy_schema_error()
        return data

    @classmethod
    def _message_from_data(cls, doc_data: Dict[str, Any], topic_id: str) -> Dict[str, Any]:
        if 'state_head' not in doc_data:
            raise cls._legacy_schema_error()
        return {
            'message_hash': doc_data['message_hash'],
            'topic_id': topic_id,
            'type': doc_data['type'],
            'prev_hash': doc_data['prev_hash'],
            'data': doc_data['data'],
            'sender': doc_data['sender'],
            'signature': doc_data['signature'],
            'server_timestamp': doc_data['server_timestamp'],
            'state_head': doc_data['state_head']
        }

    @staticmethod
    def _state_doc_id(path: str) -> str:
        """Document ID for a state path (paths contain '/', which IDs can't)"""
        return hashlib.sha256(path.encode("utf-8")).hexdigest()

    def _state_ref(self, space_id: str, path: str):
        return self.db.collection('spaces').document(space_id) \
                      .collection('state_current').document(self._state_doc_id(path))

    def add_message(
        self,
        space_id: str,
        topic_id: str,
        message_hash: str,
        msg_type: str,
        prev_hash: Optional[str],
        data: str,
        sender: str,
        signature: str,
        server_timestamp: int,
        state_head: Optional[str]
    ) -> None:
        """Append with an atomic destination-head and state-head CAS.

        Both topic documents are read before any transaction write. Firestore
        retries re-run these reads, so a retried stale anchor is rejected.
        """
        @firestore.transactional
        def add_message_transaction(transaction):
            space_ref = self.db.collection('spaces').document(space_id)
            topic_ref = space_ref.collection('topics').document(topic_id)
            state_topic_ref = space_ref.collection('topics').document('state')
            msg_ref = topic_ref.collection('messages').document(message_hash)

            # Firestore requires every read before the first write. Reading
            # both documents here makes the dual-head CAS optimistic: a
            # concurrent commit conflicts and retries this whole function.
            topic_doc = topic_ref.get(transaction=transaction)
            state_topic_doc = (
                topic_doc if topic_id == 'state'
                else state_topic_ref.get(transaction=transaction)
            )
            topic_data = self._check_topic_document(topic_doc)
            state_topic_data = self._check_topic_document(state_topic_doc)
            current_head = topic_data.get('chain_head')
            current_state_head = state_topic_data.get('chain_head')

            # Validate chain continuity (CAS condition)
            if current_head != prev_hash:
                # Format error message with truncated hashes
                if current_head is None:
                    expected = "None (first message)"
                else:
                    expected = current_head[:16] + "..."
                if prev_hash is None:
                    got = "None"
                else:
                    got = prev_hash[:16] + "..."

                raise ChainConflictError(
                    f"Chain conflict in topic '{topic_id}': "
                    f"expected prev_hash={expected}, got {got}. "
                    f"Another message was added concurrently."
                )

            if current_state_head != state_head:
                raise StateHeadConflictError(
                    f"State head conflict: expected state_head={current_state_head}, "
                    f"got {state_head}. Another state message was added concurrently."
                )

            # Insert message (both heads validated in this transaction)
            transaction.set(msg_ref, {
                'message_hash': message_hash,
                'type': msg_type,
                'prev_hash': prev_hash,
                'data': data,
                'sender': sender,
                'signature': signature,
                'server_timestamp': server_timestamp,
                'state_head': state_head
            })

            # Update chain head
            topic_update = {
                'chain_head': message_hash,
                'last_updated': server_timestamp,
                'message_schema_version': self.MESSAGE_SCHEMA_VERSION
            }

            if topic_id == "state":
                # Keep the current-state index in step, in the same
                # transaction. A delete is kept as a row with empty data, so
                # a missing row always means "never written".
                transaction.set(self._state_ref(space_id, msg_type), {
                    'path': msg_type,
                    'message_hash': message_hash,
                    'prev_hash': prev_hash,
                    'data': data,
                    'sender': sender,
                    'signature': signature,
                    'server_timestamp': server_timestamp,
                    'state_head': state_head
                })
                if not topic_doc.exists:
                    # A state chain started by this code is indexed from its
                    # first message
                    topic_update['state_index_version'] = self.STATE_INDEX_VERSION

            transaction.set(topic_ref, topic_update, merge=True)

        # Execute transaction
        transaction = self.db.transaction(max_attempts=50)
        add_message_transaction(transaction)

    def get_messages(
        self,
        space_id: str,
        topic_id: str,
        from_ts: Optional[int] = None,
        to_ts: Optional[int] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Query messages with time-based filtering

        Uses indexed queries on server_timestamp for efficient retrieval.
        Results are returned in chronological order unless from_ts > to_ts,
        in which case they are returned in reverse-chronological order.
        """
        reverse_order = (
            from_ts is not None and
            to_ts is not None and
            from_ts > to_ts
        )
        range_start = to_ts if reverse_order else from_ts
        range_end = from_ts if reverse_order else to_ts

        topic_ref = self.db.collection('spaces').document(space_id) \
                          .collection('topics').document(topic_id)
        # Intentional parent read, including for nonempty result sets: message
        # documents cannot prove the topic's schema marker is current. The
        # per-message conversion below independently rejects missing state_head.
        self._check_topic_document(topic_ref.get())
        query = topic_ref.collection('messages').order_by('server_timestamp')

        # Apply time range filters
        if range_start is not None:
            query = query.where(filter=FieldFilter('server_timestamp', '>=', range_start))
        if range_end is not None:
            query = query.where(filter=FieldFilter('server_timestamp', '<=', range_end))

        # Apply limit
        if reverse_order:
            query = query.limit_to_last(limit)
        else:
            query = query.limit(limit)

        # Execute query and convert to list
        results = []
        docs = query.get() if reverse_order else query.stream()
        for doc in docs:
            results.append(self._message_from_data(doc.to_dict(), topic_id))

        if reverse_order:
            results.reverse()
        if results or not reverse_order:
            return results

        # Fallback for reverse-order queries that unexpectedly return empty.
        # Use the chain head and direct lookup to avoid missing the latest message.
        head = self.get_chain_head(space_id, topic_id)
        if not head:
            return results
        head_hash = head.get('message_hash')
        if not head_hash:
            return results

        message = self.get_message_by_hash(space_id, topic_id, head_hash)
        if not message:
            return results

        ts = message.get('server_timestamp')
        if ts is None:
            return results
        if range_start is not None and ts < range_start:
            return results
        if range_end is not None and ts > range_end:
            return results

        return [message]

    def get_message_by_hash(
        self,
        space_id: str,
        topic_id: str,
        message_hash: str
    ) -> Optional[Dict[str, Any]]:
        """
        Get a specific message by its hash

        With topic_id provided, this is a direct document lookup - very fast!
        No index needed, no collection group query required.
        """
        topic_ref = self.db.collection('spaces').document(space_id) \
                          .collection('topics').document(topic_id)
        self._check_topic_document(topic_ref.get())
        doc_ref = topic_ref.collection('messages').document(message_hash)

        doc = doc_ref.get()
        if not doc.exists:
            return None

        return self._message_from_data(doc.to_dict(), topic_id)

    def get_chain_head(
        self,
        space_id: str,
        topic_id: str
    ) -> Optional[Dict[str, Any]]:
        """
        Get the most recent message in a topic (chain head)

        Reads from the topic document which is updated atomically
        with each message addition.
        """
        topic_ref = self.db.collection('spaces').document(space_id) \
                          .collection('topics').document(topic_id)

        doc = topic_ref.get()
        if not doc.exists:
            return None

        data = self._check_topic_document(doc)
        if 'chain_head' not in data:
            return None

        return {
            'message_hash': data['chain_head']
        }

    def get_most_recent_message(
        self,
        space_id: str,
        topic_id: str,
        type: str,
        at_or_before: Optional[int] = None
    ) -> Optional[Dict[str, Any]]:
        """
        Get the most recent message of a given type, optionally as of a timestamp

        Uses indexed query on server_timestamp filtered by type for efficient retrieval.
        The range filter is on the ordered field, so the existing index covers it.
        """
        topic_ref = self.db.collection('spaces').document(space_id) \
                          .collection('topics').document(topic_id)
        self._check_topic_document(topic_ref.get())
        query = topic_ref.collection('messages') \
                      .where(filter=FieldFilter('type', '==', type))
        if at_or_before is not None:
            query = query.where(filter=FieldFilter('server_timestamp', '<=', at_or_before))
        query = query.order_by('server_timestamp', direction=firestore.Query.DESCENDING) \
                     .limit(1)

        # Execute query
        docs = list(query.stream())
        if not docs:
            return None

        return self._message_from_data(docs[0].to_dict(), topic_id)

    # ------------------------------------------------------------------
    # Current state index
    # ------------------------------------------------------------------

    @classmethod
    def _state_doc_to_message(cls, doc_data: Dict[str, Any]) -> Dict[str, Any]:
        if 'state_head' not in doc_data:
            raise cls._legacy_schema_error()
        return {
            'message_hash': doc_data['message_hash'],
            'topic_id': 'state',
            'type': doc_data['path'],
            'prev_hash': doc_data['prev_hash'],
            'data': doc_data['data'],
            'sender': doc_data['sender'],
            'signature': doc_data['signature'],
            'server_timestamp': doc_data['server_timestamp'],
            'state_head': doc_data['state_head']
        }

    def _ensure_state_index(self, space_id: str) -> None:
        """
        Make sure the space's current-state index is complete before reading it.

        A state chain started by this code is indexed from its first message.
        One started before the index existed is backfilled once, here.
        """
        if space_id in self._state_index_ready:
            return
        topic_ref = self.db.collection('spaces').document(space_id) \
                          .collection('topics').document('state')
        topic_doc = topic_ref.get()
        if not topic_doc.exists:
            return  # No state yet; the first write will mark the index
        topic_data = self._check_topic_document(topic_doc)
        if topic_data.get('state_index_version') == self.STATE_INDEX_VERSION:
            with self._state_index_lock:
                self._state_index_ready.add(space_id)
            return
        self.backfill_state_index(space_id)

    def backfill_state_index(self, space_id: str) -> None:
        """
        Build the current-state index for a state chain written before it existed.

        Safe to run while other instances write: every write by this code
        updates the index in its chain transaction, so an index document that
        already exists is at least as new as anything older code wrote, and a
        missing one is filled in with create(), which never overwrites. When
        done, the topic is marked so no instance backfills it again.

        Older code that doesn't maintain the index must not write to the same
        database once this has run.
        """
        topic_ref = self.db.collection('spaces').document(space_id) \
                          .collection('topics').document('state')
        topic_doc = topic_ref.get()
        self._check_topic_document(topic_doc)
        latest: Dict[str, Dict[str, Any]] = {}
        query = topic_ref.collection('messages').order_by('server_timestamp')
        for doc in query.stream():
            msg = doc.to_dict()
            # Validate the whole chain before creating any index document.
            if 'state_head' not in msg:
                raise self._legacy_schema_error()
            path = msg['type']
            current = latest.get(path)
            if current is None or msg['server_timestamp'] > current['server_timestamp']:
                latest[path] = msg

        for path, msg in latest.items():
            try:
                self._state_ref(space_id, path).create({
                    'path': path,
                    'message_hash': msg['message_hash'],
                    'prev_hash': msg['prev_hash'],
                    'data': msg['data'],
                    'sender': msg['sender'],
                    'signature': msg['signature'],
                    'server_timestamp': msg['server_timestamp'],
                    'state_head': msg['state_head']
                })
            except Conflict:
                pass  # Written by a chain append, which is newer

        topic_ref.set({
            'state_index_version': self.STATE_INDEX_VERSION,
            'message_schema_version': self.MESSAGE_SCHEMA_VERSION
        }, merge=True)
        with self._state_index_lock:
            self._state_index_ready.add(space_id)

    def get_current_state(
        self,
        space_id: str,
        path: str
    ) -> Optional[Dict[str, Any]]:
        """Current state at a path, from the state index (None if absent or deleted)"""
        self._ensure_state_index(space_id)
        doc = self._state_ref(space_id, path).get()
        if not doc.exists:
            return None
        doc_data = doc.to_dict()
        if not doc_data.get('data') or doc_data.get('path') != path:
            return None
        return self._state_doc_to_message(doc_data)

    def list_current_state(
        self,
        space_id: str,
        prefix: str
    ) -> List[Dict[str, Any]]:
        """
        Current state of every path under prefix, ordered by path (deletes left out).

        A range query on the single field 'path', so Firestore's automatic
        single-field index covers it; no composite index is needed.
        """
        self._ensure_state_index(space_id)
        index_ref = self.db.collection('spaces').document(space_id) \
                          .collection('state_current')
        if prefix:
            # Paths are ASCII slugs, so every path starting with prefix sorts
            # in [prefix, prefix + U+FFFF)
            query = index_ref.where(filter=FieldFilter('path', '>=', prefix)) \
                             .where(filter=FieldFilter('path', '<', prefix + '\uffff')) \
                             .order_by('path')
        else:
            query = index_ref.order_by('path')

        results = []
        for doc in query.stream():
            doc_data = doc.to_dict()
            if not doc_data.get('data') or not doc_data['path'].startswith(prefix):
                continue
            results.append(self._state_doc_to_message(doc_data))
        return results

    # ------------------------------------------------------------------
    # Tool usage
    # ------------------------------------------------------------------

    def _tool_usage_ref(self, space_id: str, tool_id: str):
        return self.db.collection('spaces').document(space_id) \
                      .collection('tool_usage').document(tool_id)

    def initialize_tool_usage(self, space_id: str, tool_id: str) -> None:
        """Create the usage record (use_count=0) if there isn't one; never resets"""
        try:
            self._tool_usage_ref(space_id, tool_id).create({
                'use_count': 0,
                'last_used_at': None
            })
        except Conflict:
            pass  # Already exists; keep its count

    def try_consume_tool_use(
        self,
        space_id: str,
        tool_id: str,
        use_limit: int,
        timestamp: int
    ) -> bool:
        """Atomically count one use if below use_limit (in a transaction)"""
        doc_ref = self._tool_usage_ref(space_id, tool_id)

        @firestore.transactional
        def consume(transaction):
            snapshot = doc_ref.get(transaction=transaction)
            count = snapshot.get('use_count') if snapshot.exists else 0
            if count >= use_limit:
                return False
            transaction.set(doc_ref, {
                'use_count': count + 1,
                'last_used_at': timestamp
            }, merge=True)
            return True

        # Contended transactions are retried; allow plenty of attempts so
        # parallel uses fail only on the limit, not on contention
        return consume(self.db.transaction(max_attempts=50))

    def release_tool_use(self, space_id: str, tool_id: str) -> None:
        """Give back one counted use (never below 0)"""
        doc_ref = self._tool_usage_ref(space_id, tool_id)

        @firestore.transactional
        def release(transaction):
            snapshot = doc_ref.get(transaction=transaction)
            if snapshot.exists and snapshot.get('use_count') > 0:
                transaction.update(doc_ref, {'use_count': snapshot.get('use_count') - 1})

        release(self.db.transaction(max_attempts=50))

    def get_tool_usage(self, space_id: str, tool_id: str) -> Optional[Dict[str, Any]]:
        """
        Get tool usage statistics from Firestore.

        This is operational metadata (NOT part of space state).

        Args:
            space_id: Space identifier
            tool_id: Tool identifier (T_*)

        Returns:
            Dictionary with use_count and last_used_at, or None if not found
        """
        doc_ref = self.db.collection('spaces').document(space_id) \
                        .collection('tool_usage').document(tool_id)

        doc = doc_ref.get()
        if not doc.exists:
            return None

        data = doc.to_dict()
        return {
            'use_count': data['use_count'],
            'last_used_at': data.get('last_used_at')
        }
