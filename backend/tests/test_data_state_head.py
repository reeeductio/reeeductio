"""
Tests for anchoring data entries to the state chain.

Each data entry carries the state chain head its writer saw, covered by the
signature. The server requires it to be the current head, so it authorizes the
write against exactly the state that readers will check it against.
"""
import base64
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import conftest
from exceptions import ChainConflictError

set_space_state = conftest.set_space_state
sign_data_entry = conftest.sign_data_entry
authenticate_with_challenge = conftest.authenticate_with_challenge


@pytest.fixture
def admin(unique_space, unique_admin_keypair):
    token = authenticate_with_challenge(unique_space, unique_admin_keypair["user_id"], unique_admin_keypair["private"])
    return unique_admin_keypair, token


def current_head(space):
    head = space.message_store.get_chain_head(space.space_id, "state")
    return head["message_hash"] if head else None


def put(space, keypair, token, path, contents, state_head, signed_head=None):
    """Write a data entry anchored to state_head (signed over signed_head, if different)."""
    data_b64 = base64.b64encode(json.dumps(contents).encode()).decode()
    signed_at = int(time.time() * 1000)
    signature = sign_data_entry(
        space.space_id, path, data_b64, keypair["private"], keypair["user_id"], signed_at,
        state_head if signed_head is None else signed_head,
    )
    return space.set_data(path, data_b64, signature, keypair["user_id"], signed_at, state_head, token)


def test_write_anchored_to_empty_state(unique_space, admin):
    admin_kp, token = admin
    assert current_head(unique_space) is None
    put(unique_space, admin_kp, token, "notes/a", {"v": 1}, None)
    assert unique_space.data_store.get_data(unique_space.space_id, "notes/a")["state_head"] is None


def test_write_anchored_to_current_head_is_stored(unique_space, admin):
    admin_kp, token = admin
    set_space_state(unique_space, "profiles/alice", {"name": "alice"}, token, admin_kp)
    head = current_head(unique_space)
    put(unique_space, admin_kp, token, "notes/a", {"v": 1}, head)
    assert unique_space.data_store.get_data(unique_space.space_id, "notes/a")["state_head"] == head


def test_stale_head_is_a_conflict(unique_space, admin):
    admin_kp, token = admin
    set_space_state(unique_space, "profiles/alice", {"name": "alice"}, token, admin_kp)
    stale = current_head(unique_space)
    set_space_state(unique_space, "profiles/bob", {"name": "bob"}, token, admin_kp)

    with pytest.raises(ChainConflictError, match="conflict"):
        put(unique_space, admin_kp, token, "notes/a", {"v": 1}, stale)
    # Retrying with the new head succeeds
    put(unique_space, admin_kp, token, "notes/a", {"v": 1}, current_head(unique_space))


def test_missing_head_is_a_conflict_once_state_exists(unique_space, admin):
    admin_kp, token = admin
    set_space_state(unique_space, "profiles/alice", {"name": "alice"}, token, admin_kp)
    with pytest.raises(ChainConflictError, match="conflict"):
        put(unique_space, admin_kp, token, "notes/a", {"v": 1}, None)


def test_signature_must_cover_state_head(unique_space, admin):
    admin_kp, token = admin
    set_space_state(unique_space, "profiles/alice", {"name": "alice"}, token, admin_kp)
    head = current_head(unique_space)
    # Signed over an empty-chain anchor, but sent with the real head
    with pytest.raises(ValueError, match="(?i)signature"):
        put(unique_space, admin_kp, token, "notes/a", {"v": 1}, head, signed_head="null")
