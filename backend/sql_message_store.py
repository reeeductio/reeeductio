"""
SQL-based implementation of MessageStore

Provides a common base class for SQL database implementations (SQLite, PostgreSQL, MySQL)
with database-agnostic SQL queries. Concrete classes only need to implement connection
management and placeholder formatting.
"""

from abc import abstractmethod
from typing import Optional, List, Dict, Any, ContextManager
from contextlib import contextmanager
from message_store import MessageStore
from exceptions import ChainConflictError, StateHeadConflictError


class SqlMessageStore(MessageStore):
    """
    Abstract SQL-based message store

    Implements all SQL logic using standard SQL syntax. Subclasses only need to:
    1. Implement __init__() with database-specific connection setup
    2. Implement get_connection() for database-specific connections
    3. Implement _get_placeholder() to return the appropriate parameter placeholder
    4. Optionally override _init_db() for database-specific schema tweaks
    """

    @abstractmethod
    def get_connection(self) -> ContextManager[Any]:
        """
        Context manager for database connections

        Must yield a connection object that:
        - Supports cursor() method
        - Supports commit() and rollback()
        - Has a row_factory that returns dict-like rows

        Implementations should use @contextmanager decorator.
        """
        pass

    @abstractmethod
    def _get_placeholder(self, position: int = 0) -> str:
        """
        Get the parameter placeholder for this database

        Args:
            position: Parameter position (0-indexed), used for PostgreSQL $1, $2, etc.

        Returns:
            - SQLite: "?"
            - PostgreSQL: "$1", "$2", etc.
            - MySQL: "%s"
        """
        pass

    def __init__(self):
        """Initialize the SQL message store"""
        super().__init__()

    def _begin_write(self, cursor) -> None:
        """
        Start a write transaction that holds the database's write lock from its
        first statement, so both head checks and the append are atomic.
        Subclasses override this with their database's syntax.

        The no-op base implementation is NOT safe for a future shared
        multi-writer SQL backend: its driver must provide a real write lock or
        serializable compare-and-swap before this class is used there.
        """
        pass

    def _init_db(self):
        """Initialize database schema"""
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Messages table - blockchain-style message chains
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    space_id TEXT NOT NULL,
                    topic_id TEXT NOT NULL,
                    message_hash TEXT NOT NULL PRIMARY KEY,
                    type TEXT NOT NULL,
                    prev_hash TEXT,
                    data TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    server_timestamp INTEGER NOT NULL,
                    state_head TEXT
                )
            """)

            # Create indexes for message queries
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_messages_topic
                ON messages(space_id, topic_id, server_timestamp)
            """)

            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_messages_timestamp
                ON messages(space_id, topic_id, server_timestamp DESC)
            """)

            # Index for filtering by type (useful for state events)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_messages_type
                ON messages(space_id, topic_id, type)
            """)

            # Tool usage table - operational metadata for use-limited tools
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS tool_usage (
                    space_id TEXT NOT NULL,
                    tool_id TEXT NOT NULL,
                    use_count INTEGER NOT NULL DEFAULT 0,
                    last_used_at INTEGER,
                    PRIMARY KEY (space_id, tool_id)
                )
            """)

            # Create index for faster tool usage queries
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_tool_usage_space
                ON tool_usage(space_id)
            """)

            # Current state index: the most recent "state" topic message for
            # each path, deletes included (data = ''). Written in the same
            # transaction as the chain append, so it always matches a replay
            # of the chain. The primary key orders rows by path for prefix
            # listings.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS state_current (
                    space_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    message_hash TEXT NOT NULL,
                    prev_hash TEXT,
                    data TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    server_timestamp INTEGER NOT NULL,
                    state_head TEXT,
                    PRIMARY KEY (space_id, path)
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS store_meta (
                    key TEXT NOT NULL PRIMARY KEY,
                    value TEXT NOT NULL
                )
            """)

            self._check_message_schema(cursor)
            conn.commit()

        self._backfill_state_index()

    MESSAGE_SCHEMA_VERSION = "2"

    def _check_message_schema(self, cursor) -> None:
        """Fail closed on pre-v2 schemas instead of inventing null anchors."""
        ph = self._get_placeholder
        try:
            cursor.execute("SELECT state_head FROM messages LIMIT 0")
            cursor.execute("SELECT state_head FROM state_current LIMIT 0")
        except Exception as exc:
            raise RuntimeError(
                "Legacy message schema lacks state_head; recreate the space with the v2 message format"
            ) from exc

        cursor.execute(
            f"SELECT value FROM store_meta WHERE key = {ph(0)}",
            ("message_schema_version",)
        )
        marker = cursor.fetchone()
        cursor.execute("SELECT COUNT(*) AS count FROM messages")
        has_messages = cursor.fetchone()["count"] > 0
        if marker is None:
            if has_messages:
                raise RuntimeError(
                    "Legacy message rows have no v2 schema marker; recreate the space rather than backfilling state_head"
                )
            cursor.execute(
                f"INSERT INTO store_meta (key, value) VALUES ({ph(0)}, {ph(1)})",
                ("message_schema_version", self.MESSAGE_SCHEMA_VERSION)
            )
        elif marker["value"] != self.MESSAGE_SCHEMA_VERSION:
            raise RuntimeError(
                "Unsupported legacy message schema; recreate the space with the v2 message format"
            )

    STATE_INDEX_VERSION = "2"

    def _backfill_state_index(self) -> None:
        """
        Build the current-state index from the messages table, once.

        Databases created before the index existed have state messages but no
        index rows. This fills in the latest message per path, in one write
        transaction, and records that it's done. Rows already present were
        written by add_message and are at least as new, so they're kept.
        """
        ph = self._get_placeholder
        with self.get_connection() as conn:
            cursor = conn.cursor()
            self._begin_write(cursor)
            cursor.execute(
                f"SELECT value FROM store_meta WHERE key = {ph(0)}",
                ("state_index_version",)
            )
            row = cursor.fetchone()
            if row and row["value"] == self.STATE_INDEX_VERSION:
                return
            cursor.execute("""
                INSERT INTO state_current
                (space_id, path, message_hash, prev_hash, data, sender, signature, server_timestamp, state_head)
                SELECT m.space_id, m.type, m.message_hash, m.prev_hash, m.data,
                       m.sender, m.signature, m.server_timestamp, m.state_head
                FROM messages m
                WHERE m.topic_id = 'state' AND m.server_timestamp = (
                    SELECT MAX(m2.server_timestamp) FROM messages m2
                    WHERE m2.space_id = m.space_id AND m2.topic_id = 'state' AND m2.type = m.type
                )
                ON CONFLICT (space_id, path) DO NOTHING
            """)
            cursor.execute(f"""
                INSERT INTO store_meta (key, value) VALUES ({ph(0)}, {ph(1)})
                ON CONFLICT (key) DO UPDATE SET value = excluded.value
            """, ("state_index_version", self.STATE_INDEX_VERSION))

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
        """
        Add a new message with atomic destination and state-head validation.

        This implements compare-and-swap (CAS) on the chain head to prevent
        race conditions. The transaction ensures atomicity between checking
        the current head and inserting the new message.

        Raises:
            ChainConflictError: If either destination prev_hash or the signed
                state_head doesn't match its current chain head
        """
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()
            # Hold the write lock from the head check to the insert
            self._begin_write(cursor)

            # Get current chain head (within transaction for atomicity)
            cursor.execute(f"""
                SELECT message_hash
                FROM messages
                WHERE space_id = {ph(0)} AND topic_id = {ph(1)}
                ORDER BY server_timestamp DESC
                LIMIT 1
            """, (space_id, topic_id))

            row = cursor.fetchone()
            current_head = row["message_hash"] if row else None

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

            # Cross-topic CAS: the signed authorization anchor must still be
            # current in this same write transaction. For a state append this
            # reads the same head as above and enforces prev_hash == state_head.
            cursor.execute(f"""
                SELECT message_hash
                FROM messages
                WHERE space_id = {ph(0)} AND topic_id = 'state'
                ORDER BY server_timestamp DESC
                LIMIT 1
            """, (space_id,))
            state_row = cursor.fetchone()
            current_state_head = state_row["message_hash"] if state_row else None
            if current_state_head != state_head:
                raise StateHeadConflictError(
                    f"State head conflict: expected state_head={current_state_head}, "
                    f"got {state_head}. Another state message was added concurrently."
                )

            # Build query with appropriate placeholders
            placeholders = ", ".join([ph(i) for i in range(10)])

            # Insert message (both heads validated - we own the new heads)
            cursor.execute(f"""
                INSERT INTO messages
                (space_id, topic_id, message_hash, type, prev_hash,
                 data, sender, signature, server_timestamp, state_head)
                VALUES ({placeholders})
            """, (
                space_id, topic_id, message_hash, msg_type, prev_hash,
                data, sender, signature, server_timestamp, state_head
            ))

            # Keep the current-state index in step, in the same transaction
            if topic_id == "state":
                values = ", ".join([ph(i) for i in range(9)])
                cursor.execute(f"""
                    INSERT INTO state_current
                    (space_id, path, message_hash, prev_hash, data, sender, signature, server_timestamp, state_head)
                    VALUES ({values})
                    ON CONFLICT (space_id, path) DO UPDATE SET
                        message_hash = excluded.message_hash,
                        prev_hash = excluded.prev_hash,
                        data = excluded.data,
                        sender = excluded.sender,
                        signature = excluded.signature,
                        server_timestamp = excluded.server_timestamp,
                        state_head = excluded.state_head
                """, (
                    space_id, msg_type, message_hash, prev_hash,
                    data, sender, signature, server_timestamp, state_head
                ))

            # Transaction commits on context exit

    def get_messages(
        self,
        space_id: str,
        topic_id: str,
        from_ts: Optional[int] = None,
        to_ts: Optional[int] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """Query messages with time-based filtering"""
        ph = self._get_placeholder
        reverse_order = (
            from_ts is not None and
            to_ts is not None and
            from_ts > to_ts
        )
        range_start = to_ts if reverse_order else from_ts
        range_end = from_ts if reverse_order else to_ts

        with self.get_connection() as conn:
            cursor = conn.cursor()

            query = """
                SELECT message_hash, topic_id, type, prev_hash,
                       data, sender, signature, server_timestamp, state_head
                FROM messages
                WHERE space_id = {0} AND topic_id = {1}
            """
            params: List[Any] = [space_id, topic_id]
            param_idx = 2

            if range_start is not None:
                query += f" AND server_timestamp >= {{{param_idx}}}"
                params.append(range_start)
                param_idx += 1

            if range_end is not None:
                query += f" AND server_timestamp <= {{{param_idx}}}"
                params.append(range_end)
                param_idx += 1

            order = "DESC" if reverse_order else "ASC"
            query += f" ORDER BY server_timestamp {order} LIMIT {{{param_idx}}}"
            params.append(limit)

            # Format query with placeholders
            query = query.format(*[ph(i) for i in range(len(params))])

            cursor.execute(query, params)

            messages = []
            for row in cursor.fetchall():
                messages.append({
                    "message_hash": row["message_hash"],
                    "topic_id": row["topic_id"],
                    "type": row["type"],
                    "prev_hash": row["prev_hash"],
                    "data": row["data"],
                    "sender": row["sender"],
                    "signature": row["signature"],
                    "server_timestamp": row["server_timestamp"],
                    "state_head": row["state_head"]
                })

            return messages

    def get_message_by_hash(
        self,
        space_id: str,
        topic_id: str,
        message_hash: str
    ) -> Optional[Dict[str, Any]]:
        """Get a specific message by its hash"""
        # Check cache if present
        if self._cache is not None:
            cache_key = f"message:{space_id}:{topic_id}:{message_hash}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                return cached

        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
                SELECT message_hash, topic_id, type, prev_hash,
                       data, sender, signature, server_timestamp, state_head
                FROM messages
                WHERE space_id = {ph(0)} AND topic_id = {ph(1)} AND message_hash = {ph(2)}
            """, (space_id, topic_id, message_hash))

            row = cursor.fetchone()
            if not row:
                return None

            result = {
                "message_hash": row["message_hash"],
                "topic_id": row["topic_id"],
                "type": row["type"],
                "prev_hash": row["prev_hash"],
                "data": row["data"],
                "sender": row["sender"],
                "signature": row["signature"],
                "server_timestamp": row["server_timestamp"],
                "state_head": row["state_head"]
            }

            # Store in cache if present
            if self._cache is not None:
                cache_key = f"message:{space_id}:{topic_id}:{message_hash}"
                self._cache.set(cache_key, result)

            return result

    def get_chain_head(
        self,
        space_id: str,
        topic_id: str
    ) -> Optional[Dict[str, Any]]:
        """
        Get the most recent message in a topic (chain head).

        Never cached: another process or instance may have moved it.
        """
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
                SELECT message_hash
                FROM messages
                WHERE space_id = {ph(0)} AND topic_id = {ph(1)}
                ORDER BY server_timestamp DESC
                LIMIT 1
            """, (space_id, topic_id))

            row = cursor.fetchone()
            if not row:
                return None

            return {
                "message_hash": row["message_hash"]
            }

    def get_most_recent_message(
        self,
        space_id: str,
        topic_id: str,
        type: str,
        at_or_before: Optional[int] = None
    ) -> Optional[Dict[str, Any]]:
        """Get the most recent message of a given type, optionally as of a timestamp"""
        ph = self._get_placeholder

        params: tuple = (space_id, topic_id, type)
        time_filter = ""
        if at_or_before is not None:
            time_filter = f" AND server_timestamp <= {ph(3)}"
            params = params + (at_or_before,)

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
                SELECT message_hash, topic_id, type, prev_hash,
                       data, sender, signature, server_timestamp, state_head
                FROM messages
                WHERE space_id = {ph(0)} AND topic_id = {ph(1)} AND type = {ph(2)}{time_filter}
                ORDER BY server_timestamp DESC
                LIMIT 1
            """, params)

            row = cursor.fetchone()
            if not row:
                return None

            return {
                "message_hash": row["message_hash"],
                "topic_id": row["topic_id"],
                "type": row["type"],
                "prev_hash": row["prev_hash"],
                "data": row["data"],
                "sender": row["sender"],
                "signature": row["signature"],
                "server_timestamp": row["server_timestamp"],
                "state_head": row["state_head"]
            }

    @staticmethod
    def _row_to_message(row) -> Dict[str, Any]:
        return {
            "message_hash": row["message_hash"],
            "topic_id": "state",
            "type": row["path"],
            "prev_hash": row["prev_hash"],
            "data": row["data"],
            "sender": row["sender"],
            "signature": row["signature"],
            "server_timestamp": row["server_timestamp"],
            "state_head": row["state_head"]
        }

    def get_current_state(
        self,
        space_id: str,
        path: str
    ) -> Optional[Dict[str, Any]]:
        """Current state at a path, from the state index (None if absent or deleted)"""
        ph = self._get_placeholder
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
                SELECT path, message_hash, prev_hash, data, sender, signature, server_timestamp, state_head
                FROM state_current
                WHERE space_id = {ph(0)} AND path = {ph(1)} AND data != ''
            """, (space_id, path))
            row = cursor.fetchone()
            return self._row_to_message(row) if row else None

    def list_current_state(
        self,
        space_id: str,
        prefix: str
    ) -> List[Dict[str, Any]]:
        """Current state of every path under prefix, ordered by path (deletes left out)"""
        ph = self._get_placeholder
        with self.get_connection() as conn:
            cursor = conn.cursor()
            # Paths are ASCII slugs, so every path starting with prefix sorts
            # in [prefix, prefix + U+FFFF). The range uses the primary key.
            cursor.execute(f"""
                SELECT path, message_hash, prev_hash, data, sender, signature, server_timestamp, state_head
                FROM state_current
                WHERE space_id = {ph(0)} AND path >= {ph(1)} AND path < {ph(2)} AND data != ''
                ORDER BY path
            """, (space_id, prefix, prefix + "\uffff"))
            return [
                self._row_to_message(row) for row in cursor.fetchall()
                if row["path"].startswith(prefix)
            ]

    def initialize_tool_usage(self, space_id: str, tool_id: str) -> None:
        """Create the usage record (use_count=0) if there isn't one; never resets"""
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()
            placeholders = ", ".join([ph(i) for i in range(3)])
            cursor.execute(f"""
                INSERT INTO tool_usage
                (space_id, tool_id, use_count)
                VALUES ({placeholders})
                ON CONFLICT (space_id, tool_id) DO NOTHING
            """, (space_id, tool_id, 0))

    def try_consume_tool_use(
        self,
        space_id: str,
        tool_id: str,
        use_limit: int,
        timestamp: int
    ) -> bool:
        """Atomically count one use if below use_limit (conditional UPDATE)"""
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()
            self._begin_write(cursor)
            cursor.execute(f"""
                INSERT INTO tool_usage (space_id, tool_id, use_count)
                VALUES ({ph(0)}, {ph(1)}, 0)
                ON CONFLICT (space_id, tool_id) DO NOTHING
            """, (space_id, tool_id))
            # Parameters must be in the order they appear in the SQL
            cursor.execute(f"""
                UPDATE tool_usage
                SET use_count = use_count + 1, last_used_at = {ph(0)}
                WHERE space_id = {ph(1)} AND tool_id = {ph(2)} AND use_count < {ph(3)}
            """, (timestamp, space_id, tool_id, use_limit))
            return cursor.rowcount == 1

    def release_tool_use(self, space_id: str, tool_id: str) -> None:
        """Give back one counted use (never below 0)"""
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
                UPDATE tool_usage
                SET use_count = use_count - 1
                WHERE space_id = {ph(0)} AND tool_id = {ph(1)} AND use_count > 0
            """, (space_id, tool_id))

    def get_tool_usage(self, space_id: str, tool_id: str) -> Optional[Dict[str, Any]]:
        """
        Get tool usage statistics.

        This is operational metadata (NOT part of space state).

        Args:
            space_id: Space identifier
            tool_id: Tool identifier (T_*)

        Returns:
            Dictionary with use_count and last_used_at, or None if not found
        """
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
                SELECT use_count, last_used_at
                FROM tool_usage
                WHERE space_id = {ph(0)} AND tool_id = {ph(1)}
            """, (space_id, tool_id))

            row = cursor.fetchone()
            if not row:
                return None

            return {
                "use_count": row["use_count"],
                "last_used_at": row["last_used_at"]
            }
