"""
SQL-based implementation of DataStore

Provides a common base class for SQL database implementations (SQLite, PostgreSQL, MySQL)
with database-agnostic SQL queries. Concrete classes only need to implement connection
management and placeholder formatting.
"""

from abc import abstractmethod
from typing import Optional, List, Dict, Any, Union, ContextManager
from contextlib import contextmanager
from data_store import DataStore


class SqlDataStore(DataStore):
    """
    Abstract SQL-based data store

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
        """Initialize the SQL data store"""
        super().__init__()

    def _invalidate_cache(self, space_id: str, path: str) -> None:
        if self._cache is not None:
            self._cache.pop(f"kv_data:{space_id}:{path}", None)

    def _get_data_with_cursor(
        self, cursor, space_id: str, path: str, table: str = "kv_data"
    ) -> Optional[Dict[str, Any]]:
        """Read and map one row; ``table`` is an internal trusted qualifier."""
        ph = self._get_placeholder
        cursor.execute(f"""
            SELECT path, data, signature, signed_by, signed_at, state_head
            FROM {table}
            WHERE space_id = {ph(0)} AND path = {ph(1)}
        """, (space_id, path))
        row = cursor.fetchone()
        if not row:
            return None
        return {
            "path": row["path"],
            "data": row["data"],
            "signature": row["signature"],
            "signed_by": row["signed_by"],
            "signed_at": row["signed_at"],
            "state_head": row["state_head"]
        }

    def _set_data_with_cursor(
        self,
        cursor,
        space_id: str,
        path: str,
        data: str,
        signature: str,
        signed_by: str,
        signed_at: int,
        state_head: Optional[str],
        table: str = "kv_data",
    ) -> None:
        """Update or insert through the shared raw/conditional write helper."""
        ph = self._get_placeholder
        cursor.execute(f"""
            UPDATE {table}
            SET data = {ph(0)}, signature = {ph(1)}, signed_by = {ph(2)},
                signed_at = {ph(3)}, state_head = {ph(4)}
            WHERE space_id = {ph(5)} AND path = {ph(6)}
        """, (data, signature, signed_by, signed_at, state_head, space_id, path))
        if cursor.rowcount == 0:
            placeholders = ", ".join([ph(i) for i in range(7)])
            cursor.execute(f"""
                INSERT INTO {table}
                (space_id, path, data, signature, signed_by, signed_at, state_head)
                VALUES ({placeholders})
            """, (space_id, path, data, signature, signed_by, signed_at, state_head))

    def _delete_data_with_cursor(
        self, cursor, space_id: str, path: str, table: str = "kv_data"
    ) -> bool:
        """Delete through the shared raw/conditional write helper."""
        ph = self._get_placeholder
        cursor.execute(f"""
            DELETE FROM {table}
            WHERE space_id = {ph(0)} AND path = {ph(1)}
        """, (space_id, path))
        return cursor.rowcount > 0

    def _init_db(self):
        """Initialize database schema"""
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()

            # Key-value data table - stores space data (members, capabilities, metadata)
            # Data is always stored as base64 string; interpretation is context-dependent
            # Every entry must be cryptographically signed
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS kv_data (
                    space_id TEXT NOT NULL,
                    path TEXT NOT NULL,
                    data TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    signed_by TEXT NOT NULL,
                    signed_at INTEGER NOT NULL,
                    state_head TEXT,
                    PRIMARY KEY (space_id, path)
                )
            """)

            # Create index for faster data queries
            cursor.execute("""
                CREATE INDEX IF NOT EXISTS idx_kv_data_space
                ON kv_data(space_id)
            """)

            conn.commit()

        # Databases created before state_head existed: add the column
        try:
            with self.get_connection() as conn:
                conn.cursor().execute("SELECT state_head FROM kv_data LIMIT 0")
        except Exception:
            with self.get_connection() as conn:
                conn.cursor().execute("ALTER TABLE kv_data ADD COLUMN state_head TEXT")
                conn.commit()

    def get_data(
        self,
        space_id: str,
        path: str
    ) -> Optional[Dict[str, Any]]:
        """Get state value by path (data is always returned as base64 string)"""
        path = self._validate_data_path(path)

        # Check cache if present, including its stored path before trusting it.
        if self._cache is not None:
            cache_key = f"kv_data:{space_id}:{path}"
            cached = self._cache.get(cache_key)
            if cached is not None:
                self._validate_data_entry_path(cached, path)
                return cached

        with self.get_connection() as conn:
            result = self._get_data_with_cursor(conn.cursor(), space_id, path)
            if result is None:
                return None
            self._validate_data_entry_path(result, path)

            # Store in cache if present
            if self._cache is not None:
                cache_key = f"kv_data:{space_id}:{path}"
                self._cache.set(cache_key, result)

            return result

    def set_data(
        self,
        space_id: str,
        path: str,
        data: str,
        signature: str,
        signed_by: str,
        signed_at: int,
        state_head: Optional[str] = None
    ) -> None:
        """Unchecked set primitive; Space uses ``set_data_if_state_head``."""
        path = self._validate_data_path(path)
        entry = {
            'path': path,
            'data': data,
            'signature': signature,
            'signed_by': signed_by,
            'signed_at': signed_at,
            'state_head': state_head
        }
        if not self._verify_data_signature(space_id, entry):
            raise ValueError(f"Invalid signature on data for path {path}")

        with self.get_connection() as conn:
            self._set_data_with_cursor(
                conn.cursor(), space_id, path, data, signature,
                signed_by, signed_at, state_head
            )

        self._invalidate_cache(space_id, path)

    def delete_data(self, space_id: str, path: str) -> bool:
        """Unchecked delete primitive; Space uses conditional deletion."""
        path = self._validate_data_path(path)
        existing = self.get_data(space_id, path)
        if existing is not None:
            # Keep this check here as well as in get_data so alternate/mocked
            # reads cannot turn a delete into removal of a swapped record.
            self._validate_data_entry_path(existing, path)
        with self.get_connection() as conn:
            deleted = self._delete_data_with_cursor(
                conn.cursor(), space_id, path
            )

        self._invalidate_cache(space_id, path)
        return deleted

    def list_data(
        self,
        space_id: str,
        prefix: str
    ) -> List[Dict[str, Any]]:
        """List all state entries matching a prefix (data is always base64 string)"""
        prefix = self._validate_data_prefix(prefix)
        ph = self._get_placeholder

        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
                SELECT path, data, signature, signed_by, signed_at, state_head
                FROM kv_data
                WHERE space_id = {ph(0)} AND path LIKE {ph(1)}
                ORDER BY path
            """, (space_id, f"{prefix}%"))

            results = []
            for row in cursor.fetchall():
                # SQL LIKE treats '_' as a wildcard. Discard its over-matches
                # rather than allowing them to broaden a literal prefix.
                if not row["path"].startswith(prefix):
                    continue
                entry = {
                    "path": row["path"],
                    "data": row["data"],
                    "signature": row["signature"],
                    "signed_by": row["signed_by"],
                    "signed_at": row["signed_at"],
                    "state_head": row["state_head"]
                }
                self._validate_data_entry_prefix(entry, prefix)
                results.append(entry)

            return results
