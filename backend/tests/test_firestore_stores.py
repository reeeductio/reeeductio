"""
Tests for Firestore storage implementations

These tests run against the Firestore emulator and use the generic test
functions from test_data_storage.py and test_message_storage.py.

Run tests:
    # Automatic mode (uses testcontainers if available)
    pytest backend/tests/test_firestore_stores.py

    # Use docker-compose emulator
    docker-compose up -d firestore-emulator
    pytest backend/tests/test_firestore_stores.py --firestore-emulator=external

    # Force testcontainers
    pytest backend/tests/test_firestore_stores.py --firestore-emulator=testcontainers
"""
import sys
import pytest
from google.cloud import firestore
from pathlib import Path

# Add tests directory to path to import conftest
sys.path.insert(0, str(Path(__file__).parent))

import conftest
sign_data_entry = conftest.sign_data_entry
sign_and_store_data = conftest.sign_and_store_data

# Import generic test functions
from .test_data_storage import (
    generic_data_set_and_get,
    generic_data_update,
    generic_data_delete,
    generic_data_list_by_prefix,
    generic_data_nonexistent,
    generic_data_multiple_spaces,
)
from .test_message_storage import (
    generic_message_add_and_get,
    generic_message_chain,
    generic_chain_head_tracking,
    generic_time_based_queries,
    generic_message_by_hash_lookup,
    generic_message_limit,
    generic_multiple_topics,
    generic_multiple_spaces,
)


# ============================================================================
# State Storage Tests
# ============================================================================

def test_data_set_and_get(firestore_data_store, unique_space_id, admin_keypair):
    """Test basic state set and get operations"""
    generic_data_set_and_get(firestore_data_store, unique_space_id, admin_keypair)


def test_data_update(firestore_data_store, unique_space_id, admin_keypair, user_keypair):
    """Test updating existing state"""
    generic_data_update(firestore_data_store, unique_space_id, admin_keypair, user_keypair)


def test_data_delete(firestore_data_store, unique_space_id, admin_keypair):
    """Test state deletion"""
    generic_data_delete(firestore_data_store, unique_space_id, admin_keypair)


def test_data_list_by_prefix(firestore_data_store, unique_space_id, admin_keypair):
    """Test listing state by prefix"""
    generic_data_list_by_prefix(firestore_data_store, unique_space_id, admin_keypair)


def test_data_nonexistent(firestore_data_store, unique_space_id):
    """Test getting nonexistent state returns None"""
    generic_data_nonexistent(firestore_data_store, unique_space_id)


def test_data_multiple_spaces(firestore_data_store, unique_space_id, admin_keypair):
    """Test state isolation between spaces"""
    generic_data_multiple_spaces(firestore_data_store, unique_space_id, admin_keypair)


# ============================================================================
# Message Storage Tests
# ============================================================================

def test_message_add_and_get(firestore_message_store, unique_space_id):
    """Test adding and retrieving messages"""
    generic_message_add_and_get(firestore_message_store, unique_space_id)


def test_message_chain(firestore_message_store, unique_space_id):
    """Test message chain building"""
    generic_message_chain(firestore_message_store, unique_space_id)


def test_chain_head_tracking(firestore_message_store, unique_space_id):
    """Test chain head tracking"""
    generic_chain_head_tracking(firestore_message_store, unique_space_id)


def test_time_based_queries(firestore_message_store, unique_space_id):
    """Test message queries with time filters"""
    generic_time_based_queries(firestore_message_store, unique_space_id)


def test_message_by_hash_lookup(firestore_message_store, unique_space_id):
    """Test direct message lookup by hash"""
    generic_message_by_hash_lookup(firestore_message_store, unique_space_id)


def test_message_limit(firestore_message_store, unique_space_id):
    """Test message retrieval with limit"""
    generic_message_limit(firestore_message_store, unique_space_id)


def test_multiple_topics(firestore_message_store, unique_space_id):
    """Test message isolation between topics"""
    generic_multiple_topics(firestore_message_store, unique_space_id)


def test_multiple_spaces(firestore_message_store, unique_space_id):
    """Test message isolation between spaces"""
    generic_multiple_spaces(firestore_message_store, unique_space_id)


def test_chain_conflict_detection(firestore_message_store, unique_space_id):
    """Test that concurrent writes are detected via chain conflict in Firestore"""
    from exceptions import ChainConflictError

    space_id = unique_space_id

    # Add first message
    firestore_message_store.add_message(
        space_id=space_id,
        topic_id="state-events",
        message_hash="hash_1",
        msg_type="/auth/users/U_alice",
        prev_hash=None,  # First message
        data="data_1",
        sender="U_admin",
        signature="sig_1",
        server_timestamp=1000
    )

    # Try to add another message claiming to be first (wrong prev_hash)
    with pytest.raises(ChainConflictError) as exc_info:
        firestore_message_store.add_message(
            space_id=space_id,
            topic_id="state-events",
            message_hash="hash_2",
            msg_type="/auth/users/U_bob",
            prev_hash=None,  # Wrong! Should be hash_1
            data="data_2",
            sender="U_admin",
            signature="sig_2",
            server_timestamp=2000
        )

    assert "Chain conflict" in str(exc_info.value)
    assert "expected prev_hash=hash_1" in str(exc_info.value)

    # Verify only first message was added
    events = firestore_message_store.get_messages(space_id, "state-events")
    assert len(events) == 1
    assert events[0]["message_hash"] == "hash_1"

    # Now add with correct prev_hash
    firestore_message_store.add_message(
        space_id=space_id,
        topic_id="state-events",
        message_hash="hash_2",
        msg_type="/auth/users/U_bob",
        prev_hash="hash_1",  # Correct!
        data="data_2",
        sender="U_admin",
        signature="sig_2",
        server_timestamp=2000
    )

    # Verify both messages are now present
    events = firestore_message_store.get_messages(space_id, "state-events")
    assert len(events) == 2
    assert events[0]["message_hash"] == "hash_1"
    assert events[1]["message_hash"] == "hash_2"


# ============================================================================
# AUDIT_2026_11 H5, H8, H9 on Firestore
# ============================================================================

from .test_audit_2026_11 import (
    generic_disable_seen_by_other_instance,
    generic_state_index_matches_replay,
    generic_use_limit_is_atomic,
    generic_removal_seen_by_other_instance,
    replay_state,
    two_instances,
)


def test_h5_state_index_matches_full_replay_randomized(firestore_message_store, unique_space_id):
    generic_state_index_matches_replay(firestore_message_store, unique_space_id, steps=120)


def test_h5_existing_firestore_state_is_backfilled(firestore_message_store, unique_space_id):
    """A state chain written before the index existed is indexed on first read."""
    from firestore_message_store import FirestoreMessageStore

    generic_state_index_matches_replay(firestore_message_store, unique_space_id, steps=40, seed=7)
    expected = replay_state(firestore_message_store, unique_space_id)

    # Make it look like a pre-index chain: no marker, no index documents
    db = firestore_message_store.db
    space_ref = db.collection('spaces').document(unique_space_id)
    for doc in space_ref.collection('state_current').stream():
        doc.reference.delete()
    space_ref.collection('topics').document('state').update({'state_index_version': firestore.DELETE_FIELD})

    fresh = FirestoreMessageStore(project_id='test-project')
    got = fresh.list_current_state(unique_space_id, "")
    assert got == [expected[p] for p in sorted(expected)]
    marker = space_ref.collection('topics').document('state').get().to_dict()
    assert marker['state_index_version'] == FirestoreMessageStore.STATE_INDEX_VERSION

    # Chain appends after the backfill keep it current
    head = firestore_message_store.get_chain_head(unique_space_id, "state")["message_hash"]
    fresh.add_message(unique_space_id, "state", "M_after", "a", head, "", "U_writer", "sig", 10**9)
    assert fresh.get_current_state(unique_space_id, "a") is None


def test_h9_create_if_absent(firestore_message_store, unique_space_id):
    store = firestore_message_store
    store.initialize_tool_usage(unique_space_id, "T1")
    assert store.try_consume_tool_use(unique_space_id, "T1", 10, 1)
    store.initialize_tool_usage(unique_space_id, "T1")
    assert store.get_tool_usage(unique_space_id, "T1")["use_count"] == 1
    store.release_tool_use(unique_space_id, "T1")
    store.release_tool_use(unique_space_id, "T1")
    assert store.get_tool_usage(unique_space_id, "T1")["use_count"] == 0


def test_h9_use_limit_is_atomic_under_concurrent_transactions(firestore_message_store, unique_space_id):
    generic_use_limit_is_atomic(firestore_message_store, unique_space_id, threads=12, limit=4)


def test_h8_removed_member_not_trusted_by_other_firestore_instance(firestore_emulator, unique_admin_keypair):
    """Two Space instances (as if two Cloud Run instances) on one Firestore database."""
    from firestore_message_store import FirestoreMessageStore
    from firestore_data_store import FirestoreDataStore

    space_a, space_b = two_instances(
        unique_admin_keypair["space_id"],
        [FirestoreMessageStore(project_id='test-project'), FirestoreMessageStore(project_id='test-project')],
        [FirestoreDataStore(project_id='test-project'), FirestoreDataStore(project_id='test-project')],
    )
    generic_removal_seen_by_other_instance(space_a, space_b, unique_admin_keypair)


def test_m9_disable_seen_by_other_firestore_instance(firestore_emulator, unique_admin_keypair):
    from firestore_message_store import FirestoreMessageStore
    from firestore_data_store import FirestoreDataStore

    space_a, space_b = two_instances(
        unique_admin_keypair["space_id"],
        [FirestoreMessageStore(project_id='test-project'), FirestoreMessageStore(project_id='test-project')],
        [FirestoreDataStore(project_id='test-project'), FirestoreDataStore(project_id='test-project')],
    )
    generic_disable_seen_by_other_instance(space_a, space_b, unique_admin_keypair)


@pytest.fixture
def firestore_space(firestore_emulator, unique_admin_keypair):
    """A Space on Firestore stores, with the admin's token."""
    from firestore_message_store import FirestoreMessageStore
    from firestore_data_store import FirestoreDataStore

    [space] = two_instances(
        unique_admin_keypair["space_id"],
        [FirestoreMessageStore(project_id='test-project')],
        [FirestoreDataStore(project_id='test-project')],
    )
    token = conftest.authenticate_with_challenge(
        space, unique_admin_keypair["user_id"], unique_admin_keypair["private"])
    return space, (unique_admin_keypair, token)


@pytest.mark.parametrize("name", [
    "test_h5_latest_per_path_after_delete",
    "test_h6_tool_of_removed_creator_cannot_grant",
    "test_h6_tool_registrations_need_a_user_sender",
    "test_h6_tool_registered_by_a_tool_has_no_rights",
    "test_h6_tool_of_creator_who_lost_a_right_or_role",
    "test_tool_cannot_launder_rights_its_creator_lacks",
    "test_unauthorized_tool_write_does_not_touch_usage_counter",
    "test_h9_unauthorized_create_does_not_reset_counter",
    "test_h9_recreating_a_tool_keeps_its_count",
    "test_h9_data_writes_are_counted",
    "test_h9_concurrent_tool_data_writes_never_exceed_limit",
    "test_l15_capability_grant_counts_the_grantors_roles",
    "test_l15_tool_grant_counts_the_creators_roles",
    "test_m9_invitation_cannot_re_admit_a_disabled_user",
    "test_m9_delete_then_re_create_is_still_allowed",
    "test_m9_disabled_tool_cannot_write_and_keeps_its_count",
    "test_m9_disabled_creator_makes_tool_powerless",
    "test_m9_registration_signed_by_a_disabled_member_is_not_trusted",
])
def test_audit_space_tests_on_firestore(firestore_space, name, monkeypatch):
    from . import test_audit_2026_11 as audit
    space, admin = firestore_space
    test = getattr(audit, name)
    if "monkeypatch" in test.__code__.co_varnames[:test.__code__.co_argcount]:
        test(space, admin, monkeypatch)
    else:
        test(space, admin)


def _h6_scenarios():
    from .test_h6_shared_scenarios import SCENARIOS
    return SCENARIOS


@pytest.mark.parametrize("scenario", _h6_scenarios(), ids=[s["name"] for s in _h6_scenarios()])
def test_h6_shared_scenarios_on_firestore(firestore_space, scenario, tmp_path):
    """The shared H6 scenarios (shared-test-fixtures/h6_tool_scenarios.json) on Firestore stores."""
    from filesystem_blob_store import FilesystemBlobStore
    from .test_h6_shared_scenarios import run_scenario
    space, admin = firestore_space
    run_scenario(space, admin, scenario, FilesystemBlobStore(str(tmp_path)))


def _m9_scenarios():
    from .test_m9_shared_scenarios import SCENARIOS
    return SCENARIOS


@pytest.mark.parametrize("scenario", _m9_scenarios(), ids=[s["name"] for s in _m9_scenarios()])
def test_m9_shared_scenarios_on_firestore(firestore_space, scenario, tmp_path):
    """The shared M9 scenarios (shared-test-fixtures/m9_enabled_scenarios.json) on Firestore stores."""
    from filesystem_blob_store import FilesystemBlobStore
    from .test_h6_shared_scenarios import run_scenario
    space, admin = firestore_space
    run_scenario(space, admin, scenario, FilesystemBlobStore(str(tmp_path)))
