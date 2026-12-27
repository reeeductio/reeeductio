"""
Firestore implementation of DataStore for E2EE messaging system

Uses Google Cloud Firestore for legacy data persistence.
Supports multi-instance deployments with automatic consistency.

Note: This is the data storage system. New state storage should use
the event-sourced StateStore which stores state as messages in the message chain.
"""

from typing import Optional, List, Dict, Any
from google.cloud import firestore
from google.cloud.firestore_v1.base_query import FieldFilter
from data_store import DataStore
from firestore_message_store import FirestoreMessageStore
from exceptions import StateHeadConflictError


class FirestoreDataStore(DataStore):
    """Firestore-based legacy data storage implementation"""

    def __init__(self, project_id: Optional[str] = None, database_id: str = "(default)"):
        """
        Initialize Firestore data store

        Args:
            project_id: GCP project ID (uses default credentials if None)
            database_id: Firestore database ID (default: "(default)")
        """
        super().__init__()
        self.database_id = database_id
        # No cache: other instances write to the same database
        self._cache = None

        if project_id:
            self.db = firestore.Client(project=project_id, database=database_id)
        else:
            self.db = firestore.Client(database=database_id)
        self.project_id = self.db.project

    @staticmethod
    def _encode_path(path: str) -> str:
        """
        Encode path for use as Firestore document ID

        Firestore document IDs cannot contain forward slashes,
        so we replace them with tildes.

        Args:
            path: Original data path (e.g., "members/alice")

        Returns:
            Encoded path suitable for document ID (e.g., "members~alice")
        """
        return path.replace('/', '~')

    @staticmethod
    def _decode_path(encoded: str) -> str:
        """
        Decode Firestore document ID back to original path

        Args:
            encoded: Encoded document ID (e.g., "members~alice")

        Returns:
            Original path (e.g., "members/alice")
        """
        return encoded.replace('~', '/')

    def get_data(
        self,
        space_id: str,
        path: str
    ) -> Optional[Dict[str, Any]]:
        """Get data value by path from Firestore"""
        path = self._validate_data_path(path)
        doc_id = self._encode_path(path)
        doc_ref = self.db.collection('spaces').document(space_id) \
                        .collection('kv_data').document(doc_id)

        doc = doc_ref.get()
        if not doc.exists:
            return None

        data = doc.to_dict()
        result = {
            'path': data.get('path'),
            'data': data['data'],
            'signature': data['signature'],
            'signed_by': data['signed_by'],
            'signed_at': data['signed_at'],
            'state_head': data.get('state_head')
        }
        # The document ID is not a safe substitute for checking the record's
        # own path: legacy/corrupt documents can contain a swapped path.
        self._validate_data_entry_path(result, path)

        VERIFY_SIGNATURE_ON_READ = False
        if VERIFY_SIGNATURE_ON_READ and not self._verify_data_signature(space_id, result):
            print(f"WARNING: Invalid signature on data at {path} in space {space_id}")
            return None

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

        doc_id = self._encode_path(path)
        doc_ref = self.db.collection('spaces').document(space_id) \
                        .collection('kv_data').document(doc_id)

        doc_ref.set({
            'path': path,  # Keep the exact requested path for querying and containment checks.
            'data': data,
            'signature': signature,
            'signed_by': signed_by,
            'signed_at': signed_at,
            'state_head': state_head
        })

    def delete_data(self, space_id: str, path: str) -> bool:
        """Unchecked delete primitive; Space uses conditional deletion."""
        path = self._validate_data_path(path)
        doc_id = self._encode_path(path)
        doc_ref = self.db.collection('spaces').document(space_id) \
                        .collection('kv_data').document(doc_id)

        doc = doc_ref.get()
        if doc.exists:
            # Do not delete a swapped record merely because its document ID
            # collides with the requested path's encoding.
            self._validate_data_entry_path(doc.to_dict(), path)
            doc_ref.delete()
            return True
        return False

    def _require_message_pairing(self, message_store) -> None:
        if not isinstance(message_store, FirestoreMessageStore):
            raise RuntimeError(
                "FirestoreDataStore conditional writes require a paired FirestoreMessageStore"
            )
        if (
            self.project_id != message_store.project_id
            or self.database_id != message_store.database_id
        ):
            raise RuntimeError(
                "Conditional data writes require the same Firestore project and database"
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
        """Set in one optimistic transaction that revalidates both documents."""
        self._require_message_pairing(message_store)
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

        doc_ref = self.db.collection('spaces').document(space_id) \
                        .collection('kv_data').document(self._encode_path(path))
        state_ref = self.db.collection('spaces').document(space_id) \
                          .collection('topics').document('state')

        @firestore.transactional
        def conditional_set(transaction):
            # Every attempt takes fresh snapshots; no first-attempt state is reused.
            topic_doc = state_ref.get(transaction=transaction)
            topic_data = message_store._check_topic_document(topic_doc)
            current_head = topic_data.get('chain_head')
            if current_head != state_head:
                raise StateHeadConflictError(
                    f"State head conflict: entry is anchored to {state_head}, "
                    f"current state head is {current_head}"
                )

            doc = doc_ref.get(transaction=transaction)
            current = doc.to_dict() if doc.exists else None
            actual_operation = self._revalidate_conditional_set(
                path, current, data, signed_at, expected_operation
            )
            if actual_operation == 'delete':
                transaction.delete(doc_ref)
            else:
                transaction.set(doc_ref, entry)

        conditional_set(self.db.transaction(max_attempts=50))

    def delete_data_if_state_head(
        self,
        space_id: str,
        path: str,
        expected_head: Optional[str],
        message_store,
    ) -> bool:
        """Delete in one optimistic transaction with fresh head/row reads."""
        self._require_message_pairing(message_store)
        path = self._validate_data_path(path)
        doc_ref = self.db.collection('spaces').document(space_id) \
                        .collection('kv_data').document(self._encode_path(path))
        state_ref = self.db.collection('spaces').document(space_id) \
                          .collection('topics').document('state')

        @firestore.transactional
        def conditional_delete(transaction):
            topic_doc = state_ref.get(transaction=transaction)
            topic_data = message_store._check_topic_document(topic_doc)
            current_head = topic_data.get('chain_head')
            if current_head != expected_head:
                raise StateHeadConflictError(
                    f"State head conflict: delete is anchored to {expected_head}, "
                    f"current state head is {current_head}"
                )

            doc = doc_ref.get(transaction=transaction)
            current = doc.to_dict() if doc.exists else None
            self._validate_conditional_stored_path(path, current)
            if not doc.exists:
                return False
            transaction.delete(doc_ref)
            return True

        return conditional_delete(self.db.transaction(max_attempts=50))

    def list_data(
        self,
        space_id: str,
        prefix: str
    ) -> List[Dict[str, Any]]:
        """
        List all data entries matching a prefix (ordered by path)

        Uses Firestore range queries on the 'path' field to efficiently
        filter by prefix and maintain lexicographic ordering.
        """
        prefix = self._validate_data_prefix(prefix)
        data_ref = self.db.collection('spaces').document(space_id) \
                          .collection('kv_data')

        if prefix:
            # Prefix query: path >= prefix AND path < prefix + '\uffff'
            # This works because Firestore uses lexicographic ordering
            query = data_ref.where(filter=FieldFilter('path', '>=', prefix)) \
                            .where(filter=FieldFilter('path', '<', prefix + '\uffff')) \
                            .order_by('path')
        else:
            # No prefix: just order by path
            query = data_ref.order_by('path')

        results = []
        for doc in query.stream():
            data = doc.to_dict()
            entry = {
                'path': data.get('path'),
                'data': data['data'],
                'signature': data['signature'],
                'signed_by': data['signed_by'],
                'signed_at': data['signed_at'],
                'state_head': data.get('state_head')
            }
            self._validate_data_entry_prefix(entry, prefix)
            results.append(entry)

        return results
