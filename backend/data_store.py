"""
Key-value storage abstraction layer for E2EE messaging system

Provides a base DataStore interface and concrete implementations for
storing legacy space data in different backends (SQLite, LMDB, DynamoDB, etc.)

Note: This is the legacy data storage system. New state storage should use
the event-sourced StateStore which stores state as messages in the message chain.
"""

import base64
from abc import ABC, abstractmethod
from typing import Optional, List, Dict, Any, Union
from lru_cache import LRUCache
from crypto import CryptoUtils
import signatures
from identifiers import extract_public_key
from path_validation import PathValidationError, validate_data_path
from exceptions import ChainConflictError


class DataStore(ABC):
    """Abstract base class for legacy data storage backends"""

    #: True only for a store whose database is used by one server process at a
    #: time (the per-space SQLite files). Only such a store may cache entries,
    #: which change on write; a store shared between instances (Firestore)
    #: must not. See "Caching and multiple instances" in
    #: docs-internal/EVENT_SOURCED_STATE.md.
    single_process: bool = False

    def __init__(self):
        """
        Initialize the data store.

        Subclasses should call super().__init__(), and may set up self._cache
        only if single_process is True.
        """
        self._cache: Optional[LRUCache] = None
        self._crypto = CryptoUtils()

    @staticmethod
    def _validate_data_path(path: str) -> str:
        """Validate a canonical data path without changing its exact form."""
        validate_data_path(path)
        return path

    def _validate_data_prefix(self, prefix: str) -> str:
        """Validate a list prefix while preserving its exact query semantics."""
        if prefix == "":
            return ""
        validate_data_path(prefix, allow_trailing_slash=True)
        return prefix

    def _validate_data_entry_path(self, entry: Dict[str, Any], path: str) -> None:
        """Reject a record returned for a different path than the one requested."""
        stored_path = entry.get("path")
        if stored_path != path:
            raise ValueError(
                f"Data path mismatch: requested '{path}', stored '{stored_path}'"
            )

    def _validate_data_entry_prefix(self, entry: Dict[str, Any], prefix: str) -> None:
        """Reject invalid or out-of-prefix records returned by a list query."""
        stored_path = entry.get("path")
        try:
            self._validate_data_path(stored_path)
        except (AttributeError, TypeError, PathValidationError) as e:
            raise ValueError(f"Invalid stored data path in list result: {stored_path!r}") from e
        if not stored_path.startswith(prefix):
            raise ValueError(
                f"Data path mismatch in list result: prefix '{prefix}', stored '{stored_path}'"
            )

    def _verify_data_signature(
        self,
        space_id: str,
        entry: Dict[str, Any]
    ) -> bool:
        """Verify the Ed25519 signature on a data entry

        Signed over "reeeductio data v1|" + space_id|path|data|signed_at|state_head,
        where state_head is the state chain head the writer saw ("null" for an
        empty chain). See signatures.data_signing_input.
        """
        signing_input = signatures.data_signing_input(
            space_id, entry['path'], entry['data'], entry['signed_at'], entry.get('state_head')
        )
        signature_bytes = base64.b64decode(entry['signature'])
        public_key_bytes = extract_public_key(entry['signed_by'])
        return signatures.verify(signing_input, signature_bytes, public_key_bytes)

    def _validate_conditional_stored_path(
        self, path: str, current: Optional[Dict[str, Any]]
    ) -> None:
        """Revalidate a KV row inside a conditional write transaction."""
        if current is not None and current.get("path") != path:
            raise ChainConflictError(
                f"Data path conflict: requested '{path}', stored '{current.get('path')}'"
            )

    def _revalidate_conditional_set(
        self,
        path: str,
        current: Optional[Dict[str, Any]],
        data: str,
        signed_at: int,
        expected_operation: str,
    ) -> str:
        """Return the still-valid operation or raise a conditional conflict.

        These checks narrow KV races but do not revalidate must_be_owner or
        prove every ownership/operation ordering guarantee.
        """
        self._validate_conditional_stored_path(path, current)
        if current is not None:
            current_timestamp = current.get("signed_at")
            if current_timestamp is not None and current_timestamp > signed_at:
                raise ChainConflictError(
                    "Data replay conflict: signature is older than current data"
                )

        actual_operation = (
            "delete" if data == ""
            else "modify" if current is not None
            else "create"
        )
        if actual_operation != expected_operation:
            raise ChainConflictError(
                f"Data operation conflict: expected {expected_operation}, "
                f"actual operation is {actual_operation}"
            )
        return actual_operation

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
        """Conditionally write only with explicit transactional store support.

        Generic backends fail closed; they never fall back to raw ``set_data``.
        """
        raise NotImplementedError(
            "Conditional data writes are unsupported for this store pairing"
        )

    def delete_data_if_state_head(
        self,
        space_id: str,
        path: str,
        expected_head: Optional[str],
        message_store,
    ) -> bool:
        """Conditionally delete only with explicit transactional store support."""
        raise NotImplementedError(
            "Conditional data deletes are unsupported for this store pairing"
        )

    @abstractmethod
    def get_data(
        self,
        space_id: str,
        path: str
    ) -> Optional[Dict[str, Any]]:
        """
        Get data value by path

        Args:
            space_id: Space identifier
            path: Data path (e.g., "/members/alice")

        Returns:
            Dictionary containing:
                - path: The data path
                - data: The data value (base64-encoded string)
                - signature: Ed25519 signature over "reeeductio data v1|" + (space_id|path|data|signed_at|state_head)
                - signed_by: Public key of who signed this entry
                - signed_at: Unix timestamp in milliseconds when entry was signed
                - state_head: State chain head the writer saw (None if empty)
            None if entry doesn't exist
        """
        pass

    @abstractmethod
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
        """Unchecked create/update primitive; not used by Space.

        This method provides no state-head or KV-row race protection. Callers
        requiring those guarantees must use ``set_data_if_state_head``.

        Args:
            space_id: Space identifier
            path: Data path
            data: Data value (base64-encoded string)
            signature: Ed25519 signature over "reeeductio data v1|" + (space_id|path|data|signed_at|state_head)
            signed_by: Public key of who signed this entry
            signed_at: Unix timestamp in milliseconds when entry was signed
            state_head: Hash of the state chain head the writer saw (None if empty)
        """
        pass

    @abstractmethod
    def delete_data(self, space_id: str, path: str) -> bool:
        """Unchecked delete primitive; not used by Space.

        This method provides no state-head or stored-row race protection.
        Callers requiring those guarantees must use
        ``delete_data_if_state_head``.

        Args:
            space_id: Space identifier
            path: Data path

        Returns:
            True if data was deleted, False if it didn't exist
        """
        pass

    @abstractmethod
    def list_data(
        self,
        space_id: str,
        prefix: str
    ) -> List[Dict[str, Any]]:
        """
        List all data entries matching a prefix (must be ordered by path)

        Args:
            space_id: Space identifier
            prefix: Path prefix to match (e.g., "/members/")

        Returns:
            List of dictionaries, each containing:
                - path: Full data path
                - data: The data value (base64-encoded string)
                - signature: Ed25519 signature over "reeeductio data v1|" + (space_id|path|data|signed_at|state_head)
                - signed_by: Public key of who signed this entry
                - signed_at: Unix timestamp in milliseconds when entry was signed
                - state_head: State chain head the writer saw (None if empty)
            Results are ordered by path lexicographically
        """
        pass
