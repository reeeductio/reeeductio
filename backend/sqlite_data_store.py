"""
SQLite implementation of DataStore

Stores space state in a SQLite database. All state data is stored
as base64-encoded strings; interpretation is context-dependent.
"""

import os
import sqlite3
from contextlib import contextmanager
from typing import Optional
from sql_data_store import SqlDataStore
from sqlite_message_store import SqliteMessageStore
from exceptions import StateHeadConflictError
from lru_cache import LRUCache


class SqliteDataStore(SqlDataStore):
    """Store space state in SQLite database"""

    # The mutable entry cache is coherent only when one process owns the file.
    # Conditional write locking does not make caches in other processes coherent.
    single_process = True

    def __init__(self, db_path: str, cache_size: int = 1000):
        """
        Initialize SQLite state storage

        Args:
            db_path: Path to SQLite database file
            cache_size: Maximum number of items to cache (default: 1000)
        """
        super().__init__()
        self.db_path = db_path

        # Entry cache: safe only because the file belongs to this process
        self._cache = LRUCache(max_size=cache_size)

        self._init_db()

    @contextmanager
    def get_connection(self):
        """Context manager for database connections"""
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

    @staticmethod
    def _require_file_backed(path) -> None:
        try:
            raw = os.fspath(path)
        except TypeError as exc:
            raise RuntimeError("Conditional data writes require file-backed SQLite databases") from exc
        lowered = raw.lower()
        if (
            not raw
            or raw == ":memory:"
            or lowered.startswith("file::memory:")
            or "mode=memory" in lowered
        ):
            raise RuntimeError("Conditional data writes require file-backed SQLite databases")

    @staticmethod
    def _same_file(first, second) -> bool:
        try:
            return os.path.samefile(first, second)
        except OSError:
            def normalized(path):
                return os.path.normcase(os.path.realpath(os.path.abspath(os.fspath(path))))
            return normalized(first) == normalized(second)

    def _require_message_pairing(self, message_store) -> None:
        if not isinstance(message_store, SqliteMessageStore):
            raise RuntimeError(
                "SqliteDataStore conditional writes require a paired SqliteMessageStore"
            )
        self._require_file_backed(self.db_path)
        self._require_file_backed(message_store.db_path)

    @staticmethod
    def _require_rollback_journal(cursor, schema: str) -> None:
        row = cursor.execute(f"PRAGMA {schema}.journal_mode").fetchone()
        mode = row[0].lower() if row else ""
        if mode == "wal":
            raise RuntimeError(
                "WAL journal mode is unsupported for conditional data writes; "
                "use the default rollback journal"
            )
        if mode not in ("delete", "truncate", "persist"):
            raise RuntimeError(
                "Conditional data writes require a file-backed rollback journal"
            )

    def _run_conditional(self, message_store, operation):
        """Run one messages.db -> data.db locked transaction."""
        same_file = self._same_file(self.db_path, message_store.db_path)
        conn = sqlite3.connect(message_store.db_path, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            cursor = conn.cursor()
            if not same_file:
                cursor.execute("ATTACH DATABASE ? AS data", (self.db_path,))
            self._require_rollback_journal(cursor, "main")
            if not same_file:
                self._require_rollback_journal(cursor, "data")

            # The message lock is acquired before either the head or KV read.
            cursor.execute("BEGIN IMMEDIATE")
            table = "main.kv_data" if same_file else "data.kv_data"
            result = operation(cursor, table)
            conn.commit()
            return result
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _revalidate_state_head(self, cursor, space_id: str, expected_head: Optional[str]) -> None:
        row = cursor.execute("""
            SELECT message_hash FROM main.messages
            WHERE space_id = ? AND topic_id = 'state'
            ORDER BY server_timestamp DESC LIMIT 1
        """, (space_id,)).fetchone()
        current_head = row["message_hash"] if row else None
        if current_head != expected_head:
            raise StateHeadConflictError(
                f"State head conflict: entry is anchored to {expected_head}, "
                f"current state head is {current_head}"
            )

    def set_data_if_state_head(
        self,
        space_id: str,
        path: str,
        data: str,
        signature: str,
        signed_by: str,
        signed_at: int,
        state_head: Optional[str],
        expected_operation: str,
        message_store,
    ) -> None:
        """Set only if the state head and KV row still match authorization."""
        self._require_message_pairing(message_store)
        path = self._validate_data_path(path)
        entry = {
            "path": path,
            "data": data,
            "signature": signature,
            "signed_by": signed_by,
            "signed_at": signed_at,
            "state_head": state_head,
        }
        if not self._verify_data_signature(space_id, entry):
            raise ValueError(f"Invalid signature on data for path {path}")

        def operation(cursor, table):
            self._revalidate_state_head(cursor, space_id, state_head)
            current = self._get_data_with_cursor(cursor, space_id, path, table)
            actual_operation = self._revalidate_conditional_set(
                path, current, data, signed_at, expected_operation
            )
            if actual_operation == "delete":
                self._delete_data_with_cursor(cursor, space_id, path, table)
            else:
                self._set_data_with_cursor(
                    cursor, space_id, path, data, signature,
                    signed_by, signed_at, state_head, table
                )

        self._run_conditional(message_store, operation)
        # Mutable cache entries are invalidated only after a successful commit.
        self._invalidate_cache(space_id, path)

    def delete_data_if_state_head(
        self,
        space_id: str,
        path: str,
        expected_head: Optional[str],
        message_store,
    ) -> bool:
        """Delete only if the captured state head is still current."""
        self._require_message_pairing(message_store)
        path = self._validate_data_path(path)

        def operation(cursor, table):
            self._revalidate_state_head(cursor, space_id, expected_head)
            current = self._get_data_with_cursor(cursor, space_id, path, table)
            self._validate_conditional_stored_path(path, current)
            return self._delete_data_with_cursor(cursor, space_id, path, table)

        deleted = self._run_conditional(message_store, operation)
        self._invalidate_cache(space_id, path)
        return deleted

    def _get_placeholder(self, position: int = 0) -> str:
        """SQLite uses ? for parameter placeholders"""
        return "?"
