"""
End-to-end check that the client's state replay agrees with the real backend.

Builds a space through realistic flows (delegated user management, roles, an
invitation tool that's later deleted, removals and revocations), then has a
fresh client replay the whole state chain and read messages and data. The
backend accepted every write, so the replay must accept every one too: any
rejection here means the client and server rules disagree.

Requires the e2e backend (docker-compose.e2e.yml).
"""

import os

import pytest

from reeeductio import AuthenticationError, Space, ValidationError
from reeeductio.crypto import generate_keypair

pytestmark = pytest.mark.e2e

CHAT_WRITE = {"op": "write", "path": "topics/chat/{...}"}
DATA_WRITE = {"op": "write", "path": "data/{...}"}


def connect(space_id, kp, root, base_url, tool=False):
    member_id = kp.to_tool_id() if tool else kp.to_user_id()
    return Space(space_id, member_id, kp.private_key, root, base_url)


def test_replay_agrees_with_backend(base_url):
    root = os.urandom(32)
    admin_kp = generate_keypair()
    sid = admin_kp.to_space_id()
    alice_kp, bob_kp, carol_kp, dave_kp = (generate_keypair() for _ in range(4))
    alice_id, bob_id, carol_id, dave_id = (k.to_user_id() for k in (alice_kp, bob_kp, carol_kp, dave_kp))

    with connect(sid, admin_kp, root, base_url) as admin:
        # A role every member gets
        admin.create_role("user")
        admin.grant_capability_to_role("user", "chat", CHAT_WRITE)
        admin.grant_capability_to_role("user", "data", DATA_WRITE)

        # Alice can manage users: add them, give them the user role, grant rights she holds
        admin.add_user(alice_id)
        admin.assign_role_to_user(alice_id, "user")
        admin.grant_capability_to_user(alice_id, "users", {"op": "write", "path": "state/auth/users/{...}"})
        admin.grant_capability_to_user(alice_id, "chat", CHAT_WRITE)

        with connect(sid, alice_kp, root, base_url) as alice:
            alice.add_user(bob_id)
            alice.assign_role_to_user(bob_id, "user")
            alice.grant_capability_to_user(bob_id, "chat", CHAT_WRITE)
            alice.post_encrypted_message("chat", "chat.text", b"hi from alice")
            alice.set_encrypted_data("notes/alice", b"alice's notes")

        # Carol joins with an invitation tool, which the admin deletes afterwards
        invite = admin.create_invitation("for carol")
        with connect(sid, invite, root, base_url, tool=True) as tool:
            tool.add_user(carol_id)
            tool.assign_role_to_user(carol_id, "user")
        admin.set_plaintext_state(f"auth/tools/{invite.to_tool_id()}", "")

        with connect(sid, carol_kp, root, base_url) as carol:
            carol.post_encrypted_message("chat", "chat.text", b"hi from carol")
            carol.set_plaintext_data("notes/carol", b"carol's notes")

        with connect(sid, bob_kp, root, base_url) as bob:
            bob.post_encrypted_message("chat", "chat.text", b"hi from bob")

        # Revoke Bob's direct right and his role, then remove Dave (added and removed)
        admin.set_plaintext_state(f"auth/users/{bob_id}/rights/chat", "")
        admin.set_plaintext_state(f"auth/users/{bob_id}/roles/user", "")
        admin.add_user(dave_id)
        admin.set_plaintext_state(f"auth/users/{dave_id}", "")

    # The backend enforces the revocations
    with connect(sid, bob_kp, root, base_url) as bob:
        with pytest.raises(ValidationError):
            bob.post_encrypted_message("chat", "chat.text", b"after revocation")
    with connect(sid, dave_kp, root, base_url) as dave:
        with pytest.raises(AuthenticationError):
            dave.authenticate()

    # A fresh client replays the whole chain and checks what it reads against it
    with connect(sid, carol_kp, root, base_url) as reader:
        replay = reader.sync_state()
        assert replay.get(f"auth/users/{carol_id}") is not None
        assert replay.get(f"auth/users/{dave_id}") is None
        assert replay.get(f"auth/tools/{invite.to_tool_id()}") is None

        texts = [reader.decrypt_message_data(m, "chat") for m in reader.get_messages("chat", use_cache=False)]
        assert texts == [b"hi from alice", b"hi from carol", b"hi from bob"]

        assert reader.get_encrypted_data("notes/alice") == b"alice's notes"
        assert reader.get_plaintext_data("notes/carol") == b"carol's notes"
        assert reader.get_plaintext_state(f"auth/users/{bob_id}")
