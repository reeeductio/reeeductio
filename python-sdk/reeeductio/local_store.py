"""
Local SQLite message store for client-side caching.

Provides offline access and reduces network requests by caching
messages fetched from the server.
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, NamedTuple

from .models import Message

# Schema version, kept in PRAGMA user_version. Version 3 adds the signed
# state_head anchor. Older caches are dropped cleanly: a legacy row must never
# be reinterpreted as a v2 message with an explicit null anchor.
_SCHEMA_VERSION = 3


class ChainHead(NamedTuple):
    """The newest message of a topic's cached chain: the client's fork anchor."""

    message_hash: str
    server_timestamp: int


class LocalMessageStore:
    """
    Local SQLite cache for messages.

    This is a cache of messages the client has already verified. The client
    (Space / AsyncSpace) writes only messages that extend what it has cached,
    after checking them, so each topic's rows form one contiguous piece of its
    hash chain.

    Concurrency precondition: ONE ACTIVE WRITER per mutable store. Sequential
    close/reopen and sequential sharing are supported, but concurrent independent
    Space / AsyncSpace writers sharing one store are unsupported. Per-Space locks
    do not serialize independent instances, and there is no distributed transaction
    protocol. Rejection and no-mutation guarantees apply only within that
    single-active-writer boundary.

    Rows are never overwritten: putting a message whose hash is already stored
    keeps the stored row. (``server_timestamp`` isn't covered by the hash or
    signature, so a server could otherwise rewrite it.)

    Each topic also has a head row: the newest message of the cached chain.
    A put advances it only when the message links to it (``prev_hash`` is the
    head and the timestamp is later), or sets it when the topic has none. The
    head is the client's fork anchor: anything the server sends later must
    extend it. It is never chosen by timestamp.

    Usage:
        store = LocalMessageStore("~/.reeeductio/cache.db")

        # Store messages the client has verified
        store.put_message(space_id, message)

        # Retrieve cached messages
        messages = store.get_messages(space_id, topic_id, limit=100)

        # Check if a message exists locally
        msg = store.get_message(space_id, topic_id, message_hash)
    """

    def __init__(self, db_path: str | Path):
        """
        Initialize local message store.

        Args:
            db_path: Path to SQLite database file. Parent directories
                     will be created if they don't exist.
        """
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        """Context manager for database connections."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        """Initialize the schema, cleanly discarding caches from older protocols."""
        with self._connection() as conn:
            cursor = conn.cursor()
            version = cursor.execute("PRAGMA user_version").fetchone()[0]
            if version < _SCHEMA_VERSION:
                cursor.execute("DROP TABLE IF EXISTS messages")
                cursor.execute("DROP TABLE IF EXISTS heads")

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    message_hash TEXT PRIMARY KEY,
                    space_id TEXT NOT NULL,
                    topic_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    prev_hash TEXT,
                    state_head TEXT,
                    data TEXT NOT NULL,
                    sender TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    server_timestamp INTEGER NOT NULL
                )
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_messages_topic_time
                ON messages(space_id, topic_id, server_timestamp)
            """)
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_messages_type
                ON messages(space_id, topic_id, type)
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS heads (
                    space_id TEXT NOT NULL,
                    topic_id TEXT NOT NULL,
                    message_hash TEXT NOT NULL,
                    server_timestamp INTEGER NOT NULL,
                    PRIMARY KEY (space_id, topic_id)
                )
            """)
            if version < _SCHEMA_VERSION:
                cursor.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")

    def put_message(self, space_id: str, message: Message) -> None:
        """
        Store a message in the local cache.

        A message that is already stored is left as it is. The topic's head
        advances to this message if it links to the head (see put_messages).

        Args:
            space_id: Space the message belongs to
            message: Message to store
        """
        self.put_messages(space_id, [message])

    def put_messages(self, space_id: str, messages: list[Message]) -> None:
        """
        Store multiple messages in the local cache.

        Messages already stored (by hash) are left as they are, never
        overwritten. Taken in order, each message that links to its topic's
        head (``prev_hash`` equal to the head, with a later timestamp) becomes
        the new head; the first message of a topic with no head becomes its
        head. Pass a chain segment oldest first.

        Args:
            space_id: Space the messages belong to
            messages: Messages to store
        """
        if not messages:
            return

        with self._connection() as conn:
            cursor = conn.cursor()
            cursor.executemany(
                """
                INSERT OR IGNORE INTO messages
                (message_hash, space_id, topic_id, type, prev_hash, state_head,
                 data, sender, signature, server_timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        msg.message_hash,
                        space_id,
                        msg.topic_id,
                        msg.type,
                        msg.prev_hash,
                        msg.state_head,
                        msg.data,
                        msg.sender,
                        msg.signature,
                        msg.server_timestamp,
                    )
                    for msg in messages
                ],
            )

            heads: dict[str, ChainHead | None] = {}
            for msg in messages:
                if msg.topic_id not in heads:
                    heads[msg.topic_id] = self._read_head(cursor, space_id, msg.topic_id)
                head = heads[msg.topic_id]
                if head is None or (
                    msg.prev_hash == head.message_hash and msg.server_timestamp > head.server_timestamp
                ):
                    new_head = ChainHead(msg.message_hash, msg.server_timestamp)
                    cursor.execute(
                        """
                        INSERT OR REPLACE INTO heads (space_id, topic_id, message_hash, server_timestamp)
                        VALUES (?, ?, ?, ?)
                        """,
                        (space_id, msg.topic_id, new_head.message_hash, new_head.server_timestamp),
                    )
                    heads[msg.topic_id] = new_head

    @staticmethod
    def _read_head(cursor: sqlite3.Cursor, space_id: str, topic_id: str) -> ChainHead | None:
        cursor.execute(
            "SELECT message_hash, server_timestamp FROM heads WHERE space_id = ? AND topic_id = ?",
            (space_id, topic_id),
        )
        row = cursor.fetchone()
        return ChainHead(row["message_hash"], row["server_timestamp"]) if row else None

    def get_head(self, space_id: str, topic_id: str) -> ChainHead | None:
        """
        Get the head of a topic's cached chain: the newest message the client has verified.

        This is the client's fork anchor. It survives restarts, and is kept
        even if older messages are deleted with ``delete_messages(before_timestamp=...)``.

        Returns:
            The head's hash and timestamp, or None if nothing is cached for the topic
        """
        with self._connection() as conn:
            return self._read_head(conn.cursor(), space_id, topic_id)

    def get_message(
        self, space_id: str, topic_id: str, message_hash: str
    ) -> Message | None:
        """
        Get a specific message by hash.

        Args:
            space_id: Space identifier
            topic_id: Topic identifier
            message_hash: Message hash to look up

        Returns:
            Message if found, None otherwise
        """
        with self._connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT message_hash, topic_id, type, prev_hash, state_head,
                       data, sender, signature, server_timestamp
                FROM messages
                WHERE space_id = ? AND topic_id = ? AND message_hash = ?
                """,
                (space_id, topic_id, message_hash),
            )
            row = cursor.fetchone()
            if not row:
                return None

            return Message(
                message_hash=row["message_hash"],
                topic_id=row["topic_id"],
                type=row["type"],
                prev_hash=row["prev_hash"],
                state_head=row["state_head"],
                data=row["data"],
                sender=row["sender"],
                signature=row["signature"],
                server_timestamp=row["server_timestamp"],
            )

    def get_messages(
        self,
        space_id: str,
        topic_id: str,
        from_timestamp: int | None = None,
        to_timestamp: int | None = None,
        limit: int = 100,
    ) -> list[Message]:
        """
        Get messages from a topic with optional time filtering.

        Args:
            space_id: Space identifier
            topic_id: Topic identifier
            from_timestamp: Optional start timestamp (inclusive, milliseconds)
            to_timestamp: Optional end timestamp (inclusive, milliseconds)
            limit: Maximum number of messages to return

        Returns:
            List of messages, ordered by timestamp.
            If from_timestamp > to_timestamp, returns in descending order.
        """
        # Determine sort order based on timestamp range
        reverse_order = (
            from_timestamp is not None
            and to_timestamp is not None
            and from_timestamp > to_timestamp
        )
        range_start = to_timestamp if reverse_order else from_timestamp
        range_end = from_timestamp if reverse_order else to_timestamp

        with self._connection() as conn:
            cursor = conn.cursor()

            query = """
                SELECT message_hash, topic_id, type, prev_hash, state_head,
                       data, sender, signature, server_timestamp
                FROM messages
                WHERE space_id = ? AND topic_id = ?
            """
            params: list = [space_id, topic_id]

            if range_start is not None:
                query += " AND server_timestamp >= ?"
                params.append(range_start)

            if range_end is not None:
                query += " AND server_timestamp <= ?"
                params.append(range_end)

            order = "DESC" if reverse_order else "ASC"
            query += f" ORDER BY server_timestamp {order} LIMIT ?"
            params.append(limit)

            cursor.execute(query, params)

            return [
                Message(
                    message_hash=row["message_hash"],
                    topic_id=row["topic_id"],
                    type=row["type"],
                    prev_hash=row["prev_hash"],
                    state_head=row["state_head"],
                    data=row["data"],
                    sender=row["sender"],
                    signature=row["signature"],
                    server_timestamp=row["server_timestamp"],
                )
                for row in cursor.fetchall()
            ]

    def get_latest_message(
        self, space_id: str, topic_id: str, msg_type: str | None = None
    ) -> Message | None:
        """
        Get the cached message with the latest timestamp in a topic.

        The client doesn't use this: its fork anchor is get_head, which isn't
        chosen by timestamp.

        Args:
            space_id: Space identifier
            topic_id: Topic identifier
            msg_type: Optional message type filter

        Returns:
            Most recent message, or None if topic is empty
        """
        with self._connection() as conn:
            cursor = conn.cursor()

            if msg_type is not None:
                cursor.execute(
                    """
                    SELECT message_hash, topic_id, type, prev_hash, state_head,
                           data, sender, signature, server_timestamp
                    FROM messages
                    WHERE space_id = ? AND topic_id = ? AND type = ?
                    ORDER BY server_timestamp DESC
                    LIMIT 1
                    """,
                    (space_id, topic_id, msg_type),
                )
            else:
                cursor.execute(
                    """
                    SELECT message_hash, topic_id, type, prev_hash, state_head,
                           data, sender, signature, server_timestamp
                    FROM messages
                    WHERE space_id = ? AND topic_id = ?
                    ORDER BY server_timestamp DESC
                    LIMIT 1
                    """,
                    (space_id, topic_id),
                )

            row = cursor.fetchone()
            if not row:
                return None

            return Message(
                message_hash=row["message_hash"],
                topic_id=row["topic_id"],
                type=row["type"],
                prev_hash=row["prev_hash"],
                state_head=row["state_head"],
                data=row["data"],
                sender=row["sender"],
                signature=row["signature"],
                server_timestamp=row["server_timestamp"],
            )

    def get_latest_timestamp(self, space_id: str, topic_id: str) -> int | None:
        """
        Get the latest timestamp among a topic's cached messages.

        Args:
            space_id: Space identifier
            topic_id: Topic identifier

        Returns:
            Timestamp in milliseconds, or None if no messages cached
        """
        with self._connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT MAX(server_timestamp) as max_ts
                FROM messages
                WHERE space_id = ? AND topic_id = ?
                """,
                (space_id, topic_id),
            )
            row = cursor.fetchone()
            return row["max_ts"] if row and row["max_ts"] is not None else None

    def delete_messages(
        self,
        space_id: str,
        topic_id: str | None = None,
        before_timestamp: int | None = None,
    ) -> int:
        """
        Delete cached messages.

        Deleting only older messages (``before_timestamp``) keeps each topic's
        head, so fork detection still works. Deleting without it discards the
        heads too.

        Args:
            space_id: Space identifier
            topic_id: Optional topic filter (delete all topics if None)
            before_timestamp: Optional timestamp filter (delete older messages)

        Returns:
            Number of messages deleted
        """
        with self._connection() as conn:
            cursor = conn.cursor()

            if before_timestamp is None:
                if topic_id is None:
                    cursor.execute("DELETE FROM heads WHERE space_id = ?", (space_id,))
                else:
                    cursor.execute("DELETE FROM heads WHERE space_id = ? AND topic_id = ?", (space_id, topic_id))

            query = "DELETE FROM messages WHERE space_id = ?"
            params: list = [space_id]

            if topic_id is not None:
                query += " AND topic_id = ?"
                params.append(topic_id)

            if before_timestamp is not None:
                query += " AND server_timestamp < ?"
                params.append(before_timestamp)

            cursor.execute(query, params)
            return cursor.rowcount

    def clear(self) -> None:
        """Delete all cached messages and heads."""
        with self._connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM messages")
            cursor.execute("DELETE FROM heads")

    def count_messages(self, space_id: str | None = None) -> int:
        """
        Count cached messages.

        Args:
            space_id: Optional space filter

        Returns:
            Number of messages in cache
        """
        with self._connection() as conn:
            cursor = conn.cursor()
            if space_id is not None:
                cursor.execute(
                    "SELECT COUNT(*) as cnt FROM messages WHERE space_id = ?",
                    (space_id,),
                )
            else:
                cursor.execute("SELECT COUNT(*) as cnt FROM messages")
            row = cursor.fetchone()
            return row["cnt"]
