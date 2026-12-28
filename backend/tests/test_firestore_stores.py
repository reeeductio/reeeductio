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
import threading
import time
import pytest
from google.api_core.exceptions import Aborted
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
from .test_m2_state_head import (
    _signed_message,
    generic_state_head_round_trip_and_current_reads,
    generic_stale_anchor_with_correct_destination_prev,
    generic_state_head_must_equal_prev,
    generic_concurrent_appends_preserve_dual_head_invariant,
    generic_revocation_interleaving_releases_tool_use,
)
from .test_conditional_data_writes import (
    _firestore_pair,
    _finish_thread,
    _json_data,
    _paused_method,
    _set_with_entry,
    _signed_entry,
    _start_thread,
    _tokens,
    generic_conditional_revalidation,
    generic_genesis_race,
    generic_revocation_wins_delete,
    generic_revocation_wins_set,
)
from exceptions import ChainConflictError, StateHeadConflictError


# ============================================================================
# State Storage Tests
# ============================================================================

def test_firestore_cleanup_is_emulator_wide_and_recursive(
    firestore_emulator, unique_space_id
):
    """Root documents, nested children, and orphaned parents are all removed."""
    db = firestore.Client(project="test-project")
    root = db.collection("cleanup_root").document(unique_space_id)
    references = [
        root,
        root.collection("nested").document("child"),
        db.collection("spaces").document(unique_space_id)
          .collection("topics").document("state")
          .collection("messages").document("message"),
        db.collection("spaces").document(unique_space_id)
          .collection("orphaned").document("child"),
    ]
    for reference in references:
        reference.set({"value": unique_space_id})
    assert all(reference.get().exists for reference in references)

    conftest._clear_firestore_data("test-project")
    assert all(not reference.get().exists for reference in references)
    assert list(db.collection("cleanup_root").stream()) == []

    # Cleanup is idempotent, which also makes consecutive suite runs safe.
    conftest._clear_firestore_data("test-project")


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


def test_m2_state_head_round_trip_and_current_reads(firestore_message_store, unique_space_id):
    generic_state_head_round_trip_and_current_reads(firestore_message_store, unique_space_id)


def test_m2_stale_anchor_with_correct_destination_prev(firestore_message_store, unique_space_id):
    generic_stale_anchor_with_correct_destination_prev(firestore_message_store, unique_space_id)


def test_m2_state_head_must_equal_prev(firestore_message_store, unique_space_id):
    generic_state_head_must_equal_prev(firestore_message_store, unique_space_id)


def test_m2_concurrent_appends_preserve_dual_head_invariant(firestore_message_store, unique_space_id):
    generic_concurrent_appends_preserve_dual_head_invariant(firestore_message_store, unique_space_id)


def test_m2_two_instance_revocation_interleaving(firestore_emulator, unique_admin_keypair):
    from firestore_message_store import FirestoreMessageStore
    from firestore_data_store import FirestoreDataStore

    space_a, space_b = two_instances(
        unique_admin_keypair["space_id"],
        [FirestoreMessageStore(project_id="test-project"), FirestoreMessageStore(project_id="test-project")],
        [FirestoreDataStore(project_id="test-project"), FirestoreDataStore(project_id="test-project")],
    )
    generic_revocation_interleaving_releases_tool_use(space_a, space_b, unique_admin_keypair)


def test_m2_append_retry_rereads_state_head_transactionally(
    firestore_emulator, unique_admin_keypair, monkeypatch
):
    """A retried append must take a fresh transactional state-topic snapshot."""
    space_a, space_b = _firestore_pair(unique_admin_keypair)
    token_a, token_b = _tokens(space_a, space_b, unique_admin_keypair)
    conftest.set_space_state(
        space_a, "profiles/initial", {"v": 0}, token_a, unique_admin_keypair
    )
    anchor = conftest.current_state_head(space_a.message_store, space_a.space_id)
    message = _signed_message(
        space_a, unique_admin_keypair, "chat", "chat.text", None,
        anchor, _json_data({"v": 1}),
    )

    transaction_attempts = []
    transactional_reads = []
    plain_reads = []
    commit_write_counts = []
    commit_read_heads = []
    competing_heads = []
    message_db = space_a.message_store.db
    state_path = message_db.collection("spaces").document(space_a.space_id) \
        .collection("topics").document("state").path
    original_begin = firestore.Transaction._begin
    original_get = firestore.DocumentReference.get
    original_commit = firestore.Transaction._commit

    def begin(transaction, *args, **kwargs):
        result = original_begin(transaction, *args, **kwargs)
        if transaction._client is message_db:
            transaction_attempts.append(transaction._id)
        return result

    def get(document_ref, *args, **kwargs):
        transaction = kwargs.get("transaction")
        snapshot = original_get(document_ref, *args, **kwargs)
        if document_ref.path == state_path and document_ref._client is message_db:
            data = snapshot.to_dict() if snapshot.exists else {}
            head = data.get("chain_head")
            if transaction is None:
                plain_reads.append(head)
            else:
                transactional_reads.append(head)
        return snapshot

    def commit(transaction):
        if transaction._client is not message_db:
            return original_commit(transaction)
        commit_write_counts.append(len(transaction._write_pbs))
        commit_read_heads.append(list(transactional_reads))
        if len(commit_write_counts) > 1:
            return original_commit(transaction)

        # Roll back A's staged append, commit B's real H -> H1 transition,
        # then make the real transaction driver retry A from fresh snapshots.
        transaction._rollback()
        conftest.set_space_state(
            space_b, "profiles/retry", {"v": 1}, token_b, unique_admin_keypair
        )
        competing_heads.append(
            conftest.current_state_head(space_b.message_store, space_b.space_id)
        )
        raise Aborted("deterministic competing state-head commit")

    def append():
        space_a.message_store.add_message(
            space_id=space_a.space_id,
            topic_id="chat",
            message_hash=message["message_hash"],
            msg_type=message["type"],
            prev_hash=message["prev_hash"],
            data=message["data"],
            sender=unique_admin_keypair["user_id"],
            signature=message["signature"],
            server_timestamp=1,
            state_head=anchor,
        )

    with monkeypatch.context() as hooks:
        hooks.setattr(firestore.Transaction, "_begin", begin)
        hooks.setattr(firestore.DocumentReference, "get", get)
        hooks.setattr(firestore.Transaction, "_commit", commit)
        thread, errors = _start_thread(append)
        _finish_thread(thread)

    assert len(competing_heads) == 1
    new_head = competing_heads[0]
    assert new_head != anchor
    assert len(errors) == 1 and isinstance(errors[0], StateHeadConflictError)
    assert "State head conflict" in str(errors[0])
    assert len(transaction_attempts) == 2, "the append transaction was not retried"
    assert transactional_reads == [anchor, new_head]
    assert plain_reads == [], "the append used a non-transactional state read"
    assert commit_write_counts == [2], "the retry wrote instead of conflicting"
    assert commit_read_heads == [[anchor]]
    assert space_a.message_store.get_messages(space_a.space_id, "chat") == []
    assert conftest.current_state_head(space_a.message_store, space_a.space_id) == new_head


def test_m2_legacy_firestore_documents_fail_fast(firestore_message_store, unique_space_id):
    db = firestore_message_store.db
    topic_ref = db.collection("spaces").document(unique_space_id) \
                  .collection("topics").document("state")
    topic_ref.set({
        "chain_head": "M_legacy",
        "message_schema_version": firestore_message_store.MESSAGE_SCHEMA_VERSION,
        "state_index_version": 1,
    })
    topic_ref.collection("messages").document("M_legacy").set({
        "message_hash": "M_legacy",
        "type": "profiles/alice",
        "prev_hash": None,
        "data": "data",
        "sender": "U_writer",
        "signature": "sig",
        "server_timestamp": 1,
        # Deliberately no state_head: null must not be fabricated.
    })

    with pytest.raises(RuntimeError, match="recreate the space"):
        firestore_message_store.get_message_by_hash(unique_space_id, "state", "M_legacy")
    with pytest.raises(RuntimeError, match="recreate the space"):
        firestore_message_store.get_messages(unique_space_id, "state")
    with pytest.raises(RuntimeError, match="recreate the space"):
        firestore_message_store.backfill_state_index(unique_space_id)
    assert list(db.collection("spaces").document(unique_space_id) \
                .collection("state_current").stream()) == []

    # A well-formed v2 message does not make a missing/legacy topic marker
    # safe: ordinary nonempty lists must still fail fast on the parent read.
    topic_ref.collection("messages").document("M_legacy").update({"state_head": None})
    topic_ref.update({"message_schema_version": firestore.DELETE_FIELD})
    with pytest.raises(RuntimeError, match="recreate the space"):
        firestore_message_store.get_messages(unique_space_id, "state")
    with pytest.raises(RuntimeError, match="recreate the space"):
        firestore_message_store.get_chain_head(unique_space_id, "state")


def test_chain_conflict_detection(firestore_message_store, unique_space_id):
    """Test that concurrent writes are detected via chain conflict in Firestore"""
    from exceptions import ChainConflictError

    space_id = unique_space_id

    # Add first message
    firestore_message_store.add_message(
        space_id=space_id,
        topic_id="state-events",
        message_hash="hash_1",
        msg_type="auth/users/U_alice",
        prev_hash=None,  # First message
        data="data_1",
        sender="U_admin",
        signature="sig_1",
        server_timestamp=1000, state_head=None
    )

    # Try to add another message claiming to be first (wrong prev_hash)
    with pytest.raises(ChainConflictError) as exc_info:
        firestore_message_store.add_message(
            space_id=space_id,
            topic_id="state-events",
            message_hash="hash_2",
            msg_type="auth/users/U_bob",
            prev_hash=None,  # Wrong! Should be hash_1
            data="data_2",
            sender="U_admin",
            signature="sig_2",
            server_timestamp=2000, state_head=None
        )

    assert type(exc_info.value) is ChainConflictError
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
        msg_type="auth/users/U_bob",
        prev_hash="hash_1",  # Correct!
        data="data_2",
        sender="U_admin",
        signature="sig_2",
        server_timestamp=2000, state_head=None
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
    fresh.add_message(unique_space_id, "state", "M_after", "a", head, "", "U_writer", "sig", 10**9, state_head=head)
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
    "test_m4c_current_expiry_and_exhausted_limit_on_any_store",
    "test_l15_capability_grant_counts_the_grantors_roles",
    "test_l15_tool_grant_counts_the_creators_roles",
    "test_m9_invitation_cannot_re_admit_a_disabled_user",
    "test_m9_delete_then_re_create_is_still_allowed",
    "test_m9_disabled_tool_cannot_write_and_keeps_its_count",
    "test_m9_disabled_creator_makes_tool_powerless",
    "test_m9_registration_signed_by_a_disabled_member_is_not_trusted",
    "test_m6_forged_user_right_is_ignored",
    "test_m6_forged_tool_right_is_ignored",
    "test_m6_forged_role_right_is_ignored",
    "test_m6_forged_role_grant_is_ignored",
    "test_m6_forged_role_grant_does_not_set_stream_expiry",
    "test_m6_signer_must_be_active_at_write_time_without_cascade",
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


# ============================================================================
# Conditional data writes
# ============================================================================


def test_conditional_firestore_revocation_wins_set(firestore_emulator, unique_admin_keypair):
    space_a, space_b = _firestore_pair(unique_admin_keypair)
    generic_revocation_wins_set(space_a, space_b, unique_admin_keypair)


def test_conditional_firestore_revocation_wins_delete(firestore_emulator, unique_admin_keypair):
    space_a, space_b = _firestore_pair(unique_admin_keypair)
    generic_revocation_wins_delete(space_a, space_b, unique_admin_keypair)


def test_conditional_firestore_genesis_race(firestore_emulator, unique_admin_keypair):
    space_a, space_b = _firestore_pair(unique_admin_keypair)
    generic_genesis_race(space_a, space_b, unique_admin_keypair)


def test_conditional_firestore_revalidation(firestore_space):
    space, (admin_kp, _) = firestore_space
    generic_conditional_revalidation(space, admin_kp)


def test_conditional_firestore_retry_rereads_state_head(
    firestore_emulator, unique_admin_keypair, monkeypatch
):
    space_a, space_b = _firestore_pair(unique_admin_keypair)
    token_a, token_b = _tokens(space_a, space_b, unique_admin_keypair)
    conftest.set_space_state(
        space_a, "profiles/initial", {"v": 0}, token_a, unique_admin_keypair
    )
    anchor = conftest.current_state_head(space_a.message_store, space_a.space_id)
    entry = _signed_entry(
        space_a, unique_admin_keypair, "notes/retry", _json_data({"v": 1}),
        int(time.time() * 1000), anchor,
    )

    initial_reads = []
    transaction_attempts = []
    transactional_reads = []
    commit_write_counts = []
    commit_read_heads = []
    competing_heads = []
    data_db = space_a.data_store.db
    message_db = space_a.message_store.db
    state_path = data_db.collection("spaces").document(space_a.space_id) \
        .collection("topics").document("state").path
    original_begin = firestore.Transaction._begin
    original_get = firestore.DocumentReference.get
    original_commit = firestore.Transaction._commit

    def begin(transaction, *args, **kwargs):
        result = original_begin(transaction, *args, **kwargs)
        if transaction._client is data_db:
            transaction_attempts.append(transaction._id)
        return result

    def get(document_ref, *args, **kwargs):
        transaction = kwargs.get("transaction")
        snapshot = original_get(document_ref, *args, **kwargs)
        if (
            document_ref.path == state_path
            and document_ref._client in (message_db, data_db)
        ):
            data = snapshot.to_dict() if snapshot.exists else {}
            head = data.get("chain_head")
            if transaction is None:
                initial_reads.append(head)
            elif transaction._client is data_db:
                transactional_reads.append(head)
        return snapshot

    def commit(transaction):
        if transaction._client is not data_db:
            return original_commit(transaction)
        commit_write_counts.append(len(transaction._write_pbs))
        commit_read_heads.append(list(transactional_reads))
        if len(commit_write_counts) > 1:
            return original_commit(transaction)

        # The emulator uses transaction locks and can time out B rather than A.
        # Discard A's staged KV write, commit B's real H -> H1 transition, then
        # inject the conflict at this boundary so the real transactional driver
        # performs the retry whose fresh read this test verifies.
        transaction._rollback()
        conftest.set_space_state(
            space_b, "profiles/retry", {"v": 1}, token_b, unique_admin_keypair
        )
        competing_heads.append(
            conftest.current_state_head(space_b.message_store, space_b.space_id)
        )
        raise Aborted("deterministic competing state-head commit")

    with monkeypatch.context() as hooks:
        hooks.setattr(firestore.Transaction, "_begin", begin)
        hooks.setattr(firestore.DocumentReference, "get", get)
        hooks.setattr(firestore.Transaction, "_commit", commit)
        thread, errors = _start_thread(lambda: _set_with_entry(space_a, entry, token_a))
        _finish_thread(thread)

    assert len(competing_heads) == 1
    new_head = competing_heads[0]
    assert new_head != anchor
    assert initial_reads and initial_reads[0] == anchor, (
        "Space's initial non-transactional head read was not observed"
    )
    assert len(errors) == 1 and isinstance(errors[0], StateHeadConflictError)
    assert "State head conflict" in str(errors[0])
    assert len(transaction_attempts) == 2, "the contended transaction was not retried once"
    assert transactional_reads == [anchor, new_head], (
        "the retry did not re-read the competing state head"
    )
    assert commit_write_counts == [1], "the retry wrote or committed instead of conflicting"
    assert commit_read_heads == [[anchor]], "attempt one did not commit from the old anchor"
    assert space_a.data_store.get_data(space_a.space_id, "notes/retry") is None
    assert conftest.current_state_head(space_a.message_store, space_a.space_id) == new_head
    assert space_a.data_store.project_id == space_a.message_store.project_id
    assert space_a.data_store.database_id == space_a.message_store.database_id


def test_conditional_firestore_stored_path_revalidation(firestore_emulator, unique_admin_keypair):
    space_a, _ = _firestore_pair(unique_admin_keypair)
    doc_ref = space_a.data_store.db.collection("spaces").document(space_a.space_id) \
        .collection("kv_data").document(space_a.data_store._encode_path("notes/a"))
    doc_ref.set({
        "path": "other/path",
        "data": "",
        "signature": "sig",
        "signed_by": "U_writer",
        "signed_at": 1,
        "state_head": None,
    })

    with pytest.raises(ChainConflictError, match="Data path conflict"):
        space_a.data_store.delete_data_if_state_head(
            space_a.space_id, "notes/a", None, space_a.message_store
        )
    assert doc_ref.get().exists
