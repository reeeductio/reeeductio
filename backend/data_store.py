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
        """
        Set data value (create or update)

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
        """
        Delete data value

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
