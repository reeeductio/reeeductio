"""
WebSocket streaming tests
"""
import pytest
import json
import base64
from unittest.mock import AsyncMock, MagicMock, patch
from fastapi import WebSocket, WebSocketDisconnect
from fastapi.testclient import TestClient

import sys
from pathlib import Path

# Add tests directory to path to import conftest
import signatures
sys.path.insert(0, str(Path(__file__).parent))

from main import app, authenticate_websocket, space_manager

import conftest
set_space_state = conftest.set_space_state
authenticate_with_challenge = conftest.authenticate_with_challenge


@pytest.fixture(autouse=True)
def allow_auto_create_spaces():
    """Allow the global space_manager to auto-create spaces for tests."""
    old_value = space_manager.auto_create_spaces
    space_manager.auto_create_spaces = True
    yield
    space_manager.auto_create_spaces = old_value


class TestWebSocketAuthentication:
    """Test WebSocket authentication"""

    @pytest.mark.asyncio
    async def test_authenticate_websocket_success(self, admin_keypair):
        """Test successful WebSocket authentication"""
        space_id = admin_keypair['space_id']
        space = space_manager.get_space(space_id)
        jwt_data = space.create_jwt(admin_keypair['user_id'])
        token = jwt_data['token']

        result = await authenticate_websocket(space_id, token)
        print("Got websocket result =", result)

        assert result['space_id'] == space_id
        assert result['id'] == admin_keypair['user_id']

    @pytest.mark.asyncio
    async def test_authenticate_websocket_no_token(self):
        """Test WebSocket authentication fails without token"""
        with pytest.raises(WebSocketDisconnect) as exc_info:
            await authenticate_websocket("test_space", None)

        assert exc_info.value.code == 1008
        assert "Authentication required" in exc_info.value.reason

    @pytest.mark.asyncio
    async def test_authenticate_websocket_invalid_token(self):
        """Test WebSocket authentication fails with invalid token"""
        with pytest.raises(WebSocketDisconnect) as exc_info:
            await authenticate_websocket("test_space", "invalid_token")

        assert exc_info.value.code == 1008

    @pytest.mark.asyncio
    async def test_authenticate_websocket_wrong_space(self, admin_keypair):
        """Test WebSocket authentication fails with wrong space"""
        space_id = admin_keypair['space_id']
        space = space_manager.get_space(space_id)
        jwt_data = space.create_jwt(admin_keypair['user_id'])
        token = jwt_data['token']

        with pytest.raises(WebSocketDisconnect) as exc_info:
            await authenticate_websocket("different_space", token)

        assert exc_info.value.code == 1008
        assert "Token space mismatch" in exc_info.value.reason


class TestWebSocketEndpoint:
    """Test WebSocket endpoint integration"""

    @pytest.fixture
    def client(self):
        """Create a test client"""
        return TestClient(app)

    def test_websocket_connect_without_token(self, client, admin_keypair):
        """Test WebSocket connection fails without token"""
        space_id = admin_keypair['space_id']

        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/spaces/{space_id}/stream"):
                pass

    def test_websocket_connect_with_invalid_token(self, client, admin_keypair):
        """Test WebSocket connection fails with invalid token"""
        space_id = admin_keypair['space_id']

        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(
                f"/spaces/{space_id}/stream?token=invalid_token"
            ):
                pass

    def test_websocket_connect_success(self, client, admin_keypair):
        """Test successful WebSocket connection"""
        space_id = admin_keypair['space_id']
        user_id = admin_keypair['user_id']
        admin_private = admin_keypair['private']

        # Get space
        space = space_manager.get_space(space_id)

        # Authenticate and add user as member
        admin_token = authenticate_with_challenge(space, user_id, admin_private)

        member_data = {
            "enabled": True,
            "user_id": user_id
        }
        set_space_state(
            space=space,
            path=f"auth/users/{user_id}",
            contents=member_data,
            token=admin_token,
            keypair=admin_keypair
        )

        # Create JWT token
        jwt_data = space.create_jwt(user_id)
        token = jwt_data['token']

        # Connect via WebSocket
        with client.websocket_connect(
            f"/spaces/{space_id}/stream?token={token}"
        ) as websocket:
            # Send ping
            websocket.send_text("ping")

            # Receive pong
            data = websocket.receive_text()
            assert data == "pong"

    def test_websocket_receives_broadcast(self, client, admin_keypair):
        """Test WebSocket receives broadcast messages"""
        space_id = admin_keypair['space_id']
        user_id = admin_keypair['user_id']
        admin_private = admin_keypair['private']

        # Get space
        space = space_manager.get_space(space_id)

        # Authenticate and add user as member
        admin_token = authenticate_with_challenge(space, user_id, admin_private)

        member_data = {
            "enabled": True,
            "user_id": user_id
        }
        set_space_state(
            space=space,
            path=f"auth/users/{user_id}",
            contents=member_data,
            token=admin_token,
            keypair=admin_keypair
        )

        # Create JWT token
        jwt_data = space.create_jwt(user_id)
        token = jwt_data['token']

        # Connect via WebSocket
        with client.websocket_connect(
            f"/spaces/{space_id}/stream?token={token}"
        ) as websocket:
            # Simulate a broadcast from the server
            import asyncio
            message = {
                "message_hash": "test_hash_123",
                "topic_id": "general",
                "prev_hash": None,
                "data": "test_payload",
                "sender": user_id,
                "signature": "test_signature",
                "server_timestamp": 12345000,
                "state_head": conftest.current_state_head(space.message_store, space_id)
            }

            # Broadcast message via space
            asyncio.run(space.broadcast_message(message))

            # Receive the broadcast
            data = websocket.receive_text()
            received = json.loads(data)

            assert received['message_hash'] == "test_hash_123"
            assert received['topic_id'] == "general"
            assert received['sender'] == user_id


class TestWebSocketMessageBroadcasting:
    """Test message broadcasting integration"""

    @pytest.mark.asyncio
    async def test_post_message_broadcasts_to_websockets(
        self, message_store, data_store, crypto, authz, admin_keypair
    ):
        """Test that posting a message broadcasts to WebSocket clients"""
        space_id = admin_keypair['space_id']
        admin_id = admin_keypair['user_id']
        admin_private = admin_keypair['private']

        # Create mock WebSocket connections
        ws1 = AsyncMock(spec=WebSocket)
        ws1.send_text = AsyncMock()
        ws2 = AsyncMock(spec=WebSocket)
        ws2.send_text = AsyncMock()

        # Get space and add connections directly to it
        space = space_manager.get_space(space_id)
        space.websockets = {ws1: admin_id, ws2: admin_id}

        # Post a message (this should trigger broadcast)
        topic_id = "general-chat"
        data = base64.b64encode(b"encrypted_content").decode()
        state_head = conftest.current_state_head(message_store, space_id)
        msg_hash = crypto.compute_message_hash(
            space_id, topic_id, "chat.text", None, data, admin_id, state_head=state_head
        )
        signature = crypto.base64_encode(
            admin_private.sign(signatures.message_signing_input(msg_hash))
        )

        message_store.add_message(
            space_id=space_id,
            topic_id=topic_id,
            message_hash=msg_hash,
            msg_type="chat.text",
            prev_hash=None,
            data=data,
            sender=admin_id,
            signature=signature,
            server_timestamp=12345000, state_head=state_head
        )

        # Simulate the broadcast that happens in post_message endpoint
        message_dict = {
            "message_hash": msg_hash,
            "topic_id": topic_id,
            "prev_hash": None,
            "data": data,
            "sender": admin_id,
            "signature": signature,
            "server_timestamp": 12345000,
            "state_head": state_head
        }
        await space.broadcast_message(message_dict)

        # Verify both connections received the message
        ws1.send_text.assert_called_once()
        ws2.send_text.assert_called_once()

        # Verify the message content
        call_arg = ws1.send_text.call_args[0][0]
        received_message = json.loads(call_arg)
        assert received_message['message_hash'] == msg_hash
        assert received_message['topic_id'] == topic_id
        assert received_message['sender'] == admin_id


# ============================================================================
# AUDIT_2026_11 H7: the stream only carries what the member may read
# ============================================================================

import asyncio
import time as _time

from crypto import CryptoUtils
from test_audit_2026_11 import (
    make_keypair, add_user, post_topic_message, two_instances, CHAT_WRITE,
)
from sqlite_message_store import SqliteMessageStore
from sqlite_data_store import SqliteDataStore

delete_space_state = conftest.delete_space_state
CHAT_READ = {"op": "read", "path": "topics/chat/{...}"}


def mock_socket():
    ws = AsyncMock(spec=WebSocket)
    ws.send_text = AsyncMock()
    ws.close = AsyncMock()
    ws.accept = AsyncMock()
    return ws


def connect(space, member_id):
    """Register a mock socket for member_id, as handle_websocket does after its checks."""
    ws = mock_socket()
    assert space.is_active_member(member_id)
    if isinstance(space.websockets, dict):
        space.websockets[ws] = member_id
    else:  # The pre-fix registry, so these tests can be run against it
        space.websockets.add(ws)
    return ws


def received(ws, topic_id=None):
    msgs = [json.loads(c.args[0]) for c in ws.send_text.call_args_list]
    return [m for m in msgs if topic_id is None or m.get("topic_id") == topic_id]


@pytest.fixture
def h7(unique_space, unique_admin_keypair):
    token = authenticate_with_challenge(unique_space, unique_admin_keypair["user_id"], unique_admin_keypair["private"])
    return unique_space, unique_admin_keypair, token


def test_h7_no_broadcast_to_member_without_read_right(h7):
    space, admin_kp, admin_token = h7
    alice, bob = make_keypair(), make_keypair()
    add_user(space, admin_kp, admin_token, alice, {"read": CHAT_READ})
    add_user(space, admin_kp, admin_token, bob, {})
    ws_admin, ws_alice, ws_bob = connect(space, admin_kp["user_id"]), connect(space, alice["id"]), connect(space, bob["id"])

    post_topic_message(space, "chat", "hello", admin_token, admin_kp)
    assert len(received(ws_admin, "chat")) == 1
    assert len(received(ws_alice, "chat")) == 1
    assert received(ws_bob, "chat") == []

    # Other topics need their own right
    post_topic_message(space, "secret", "psst", admin_token, admin_kp)
    assert received(ws_alice, "secret") == []
    assert len(received(ws_admin, "secret")) == 1

    # State follows the REST rule: any member may read it
    set_space_state(space, "profiles/x", {"x": 1}, admin_token, admin_kp)
    assert len(received(ws_alice, "state")) == 1
    assert len(received(ws_bob, "state")) == 1


def test_h7_no_broadcast_to_tools_without_the_right(h7):
    space, admin_kp, admin_token = h7
    bare, reader = make_keypair(tool=True), make_keypair(tool=True)
    for tool in (bare, reader):
        set_space_state(space, f"auth/tools/{tool['id']}", {"enabled": True, "tool_id": tool["id"]}, admin_token, admin_kp)
    set_space_state(space, f"auth/tools/{reader['id']}/rights/r", CHAT_READ, admin_token, admin_kp)
    ws_bare, ws_reader = connect(space, bare["id"]), connect(space, reader["id"])

    post_topic_message(space, "chat", "hello", admin_token, admin_kp)
    assert received(ws_bare, "chat") == []
    assert len(received(ws_reader, "chat")) == 1


def test_h6_tool_stream_follows_its_creator(h7, monkeypatch):
    """A tool's stream is bounded by its creator's rights, and cascades at once (H6)."""
    space, admin_kp, admin_token = h7
    alice = make_keypair()
    tool = make_keypair(tool=True)
    add_user(space, admin_kp, admin_token, alice, {"tools": {"op": "create", "path": "state/auth/tools/{...}"}})
    alice_token = authenticate_with_challenge(space, alice["id"], alice["private"])
    set_space_state(space, f"auth/tools/{tool['id']}", {"enabled": True, "tool_id": tool["id"]}, alice_token, alice)
    set_space_state(space, f"auth/tools/{tool['id']}/rights/r", CHAT_READ, admin_token, admin_kp)
    ws_tool = connect(space, tool["id"])

    # The tool holds the read right, its creator doesn't
    post_topic_message(space, "chat", "one", admin_token, admin_kp)
    assert received(ws_tool, "chat") == []

    # The creator gains it through a role
    set_space_state(space, "auth/roles/reader/rights/r", CHAT_READ, admin_token, admin_kp)
    expires_at = int(_time.time() * 1000) + 60_000
    set_space_state(space, f"auth/users/{alice['id']}/roles/reader",
                    {"user_id": alice["id"], "role_id": "reader", "expires_at": expires_at}, admin_token, admin_kp)
    post_topic_message(space, "chat", "two", admin_token, admin_kp)
    assert len(received(ws_tool, "chat")) == 1

    # The creator's role expires (same state head): the tool's stream stops
    msg = {"message_hash": "M1", "topic_id": "chat", "type": "chat.text", "prev_hash": None,
           "data": "", "sender": admin_kp["user_id"], "signature": "", "server_timestamp": 1,
           "state_head": conftest.current_state_head(space.message_store, space.space_id)}
    import space as space_module
    real_time = space_module.time.time
    monkeypatch.setattr(space_module.time, "time", lambda: (expires_at + 1) / 1000)
    asyncio.run(space.broadcast_message(msg))
    assert len(received(ws_tool, "chat")) == 1
    monkeypatch.setattr(space_module.time, "time", real_time)

    # Renewed without expiry, then the creator is removed: delivery stops at once
    set_space_state(space, f"auth/users/{alice['id']}/roles/reader",
                    {"user_id": alice["id"], "role_id": "reader"}, admin_token, admin_kp)
    post_topic_message(space, "chat", "three", admin_token, admin_kp)
    assert len(received(ws_tool, "chat")) == 2
    delete_space_state(space, f"auth/users/{alice['id']}", admin_token, admin_kp)
    post_topic_message(space, "chat", "four", admin_token, admin_kp)
    assert len(received(ws_tool, "chat")) == 2


def test_h7_removed_member_socket_closed_and_gets_nothing(h7):
    space, admin_kp, admin_token = h7
    alice = make_keypair()
    tool = make_keypair(tool=True)
    add_user(space, admin_kp, admin_token, alice, {"read": CHAT_READ})
    set_space_state(space, f"auth/tools/{tool['id']}", {"enabled": True, "tool_id": tool["id"]}, admin_token, admin_kp)
    set_space_state(space, f"auth/tools/{tool['id']}/rights/r", CHAT_READ, admin_token, admin_kp)
    ws_alice, ws_alice2, ws_tool = connect(space, alice["id"]), connect(space, alice["id"]), connect(space, tool["id"])

    delete_space_state(space, f"auth/users/{alice['id']}", admin_token, admin_kp)
    delete_space_state(space, f"auth/tools/{tool['id']}", admin_token, admin_kp)
    for ws in (ws_alice, ws_alice2, ws_tool):
        ws.close.assert_awaited()
        assert ws not in space.websockets
    before = [len(received(ws)) for ws in (ws_alice, ws_alice2, ws_tool)]

    post_topic_message(space, "chat", "after", admin_token, admin_kp)
    set_space_state(space, "profiles/y", {"y": 1}, admin_token, admin_kp)
    assert [len(received(ws)) for ws in (ws_alice, ws_alice2, ws_tool)] == before
    assert all(received(ws, "chat") == [] for ws in (ws_alice, ws_alice2, ws_tool))


def test_h7_revoked_right_stops_delivery(h7):
    space, admin_kp, admin_token = h7
    alice, bob = make_keypair(), make_keypair()
    add_user(space, admin_kp, admin_token, alice, {"read": CHAT_READ})
    add_user(space, admin_kp, admin_token, bob, {})
    set_space_state(space, "auth/roles/reader/rights/r", CHAT_READ, admin_token, admin_kp)
    set_space_state(space, f"auth/users/{bob['id']}/roles/reader",
                    {"user_id": bob["id"], "role_id": "reader"}, admin_token, admin_kp)
    ws_alice, ws_bob = connect(space, alice["id"]), connect(space, bob["id"])

    post_topic_message(space, "chat", "one", admin_token, admin_kp)
    assert len(received(ws_alice, "chat")) == 1 and len(received(ws_bob, "chat")) == 1

    # A revoked right, and a revoked role, take effect on the next broadcast
    delete_space_state(space, f"auth/users/{alice['id']}/rights/read", admin_token, admin_kp)
    delete_space_state(space, f"auth/users/{bob['id']}/roles/reader", admin_token, admin_kp)
    post_topic_message(space, "chat", "two", admin_token, admin_kp)
    assert len(received(ws_alice, "chat")) == 1 and len(received(ws_bob, "chat")) == 1
    # They're still members, so their sockets stay open
    assert ws_alice in space.websockets and ws_bob in space.websockets


def test_h7_expired_role_stops_delivery(h7, monkeypatch):
    space, admin_kp, admin_token = h7
    bob = make_keypair()
    add_user(space, admin_kp, admin_token, bob, {})
    set_space_state(space, "auth/roles/reader/rights/r", CHAT_READ, admin_token, admin_kp)
    expires_at = int(_time.time() * 1000) + 60_000
    set_space_state(space, f"auth/users/{bob['id']}/roles/reader",
                    {"user_id": bob["id"], "role_id": "reader", "expires_at": expires_at}, admin_token, admin_kp)
    ws_bob = connect(space, bob["id"])
    msg = {"message_hash": "M1", "topic_id": "chat", "type": "chat.text", "prev_hash": None,
           "data": "", "sender": admin_kp["user_id"], "signature": "", "server_timestamp": 1,
           "state_head": conftest.current_state_head(space.message_store, space.space_id)}

    asyncio.run(space.broadcast_message(msg))
    assert len(received(ws_bob, "chat")) == 1

    # Same state head, but the role has expired by the next broadcast
    import space as space_module
    monkeypatch.setattr(space_module.time, "time", lambda: (expires_at + 1) / 1000)
    asyncio.run(space.broadcast_message({**msg, "message_hash": "M2"}))
    assert len(received(ws_bob, "chat")) == 1


def test_h7_decisions_cached_until_state_changes(h7, monkeypatch):
    space, admin_kp, admin_token = h7
    alice = make_keypair()
    add_user(space, admin_kp, admin_token, alice, {"read": CHAT_READ})
    connect(space, alice["id"])
    calls = []
    real = space.check_permission
    monkeypatch.setattr(space, "check_permission",
                        lambda *a, **k: (a[1] == "read" and calls.append(a)) or real(*a, **k))
    msg = {"message_hash": "M", "topic_id": "chat", "type": "chat.text", "prev_hash": None,
           "data": "", "sender": admin_kp["user_id"], "signature": "", "server_timestamp": 1,
           "state_head": conftest.current_state_head(space.message_store, space.space_id)}

    for i in range(5):
        asyncio.run(space.broadcast_message({**msg, "message_hash": f"M{i}"}))
    assert len(calls) == 1
    set_space_state(space, "profiles/z", {"z": 1}, admin_token, admin_kp)  # Moves the state head
    asyncio.run(space.broadcast_message({**msg, "message_hash": "M9"}))
    assert len(calls) == 2


def test_m9_disabled_member_socket_closed_and_gets_nothing(h7):
    """Disabling ("enabled": false) closes sockets at once, like deleting (M9)."""
    space, admin_kp, admin_token = h7
    alice = make_keypair()
    tool = make_keypair(tool=True)
    add_user(space, admin_kp, admin_token, alice, {"read": CHAT_READ})
    set_space_state(space, f"auth/tools/{tool['id']}", {"enabled": True, "tool_id": tool["id"]}, admin_token, admin_kp)
    set_space_state(space, f"auth/tools/{tool['id']}/rights/r", CHAT_READ, admin_token, admin_kp)
    ws_alice, ws_tool = connect(space, alice["id"]), connect(space, tool["id"])

    set_space_state(space, f"auth/users/{alice['id']}", {"user_id": alice["id"], "enabled": False}, admin_token, admin_kp)
    set_space_state(space, f"auth/tools/{tool['id']}", {"tool_id": tool["id"]}, admin_token, admin_kp)  # missing: disabled
    for ws in (ws_alice, ws_tool):
        ws.close.assert_awaited()
        assert ws not in space.websockets
    post_topic_message(space, "chat", "after", admin_token, admin_kp)
    assert all(received(ws, "chat") == [] for ws in (ws_alice, ws_tool))

    # A disabled member's still-valid JWT can't reconnect
    ws = mock_socket()
    asyncio.run(space.handle_websocket(ws, alice["id"]))
    ws.close.assert_awaited()
    ws.accept.assert_not_awaited()


def test_m9_enabled_registration_write_keeps_socket_open(h7):
    space, admin_kp, admin_token = h7
    alice = make_keypair()
    add_user(space, admin_kp, admin_token, alice, {"read": CHAT_READ})
    ws = connect(space, alice["id"])
    set_space_state(space, f"auth/users/{alice['id']}",
                    {"user_id": alice["id"], "enabled": True, "description": "x"}, admin_token, admin_kp)
    assert ws in space.websockets
    post_topic_message(space, "chat", "hi", admin_token, admin_kp)
    assert len(received(ws, "chat")) == 1


def test_h7_membership_rechecked_on_connect(h7):
    space, admin_kp, admin_token = h7
    alice = make_keypair()
    add_user(space, admin_kp, admin_token, alice, {"read": CHAT_READ})
    delete_space_state(space, f"auth/users/{alice['id']}", admin_token, admin_kp)

    # Alice's JWT is still valid, but she's no longer a member
    ws = mock_socket()
    asyncio.run(space.handle_websocket(ws, alice["id"]))
    ws.close.assert_awaited()
    ws.accept.assert_not_awaited()
    assert ws not in space.websockets


def test_h7_removal_on_another_instance_closes_socket(temp_db_path, unique_admin_keypair):
    """Instance B removes a member whose socket is open on instance A."""
    space_a, space_b = two_instances(
        unique_admin_keypair["space_id"],
        [SqliteMessageStore(temp_db_path), SqliteMessageStore(temp_db_path)],
        [SqliteDataStore(temp_db_path + ".a"), SqliteDataStore(temp_db_path + ".b")],
    )
    admin_kp = unique_admin_keypair
    token_b = authenticate_with_challenge(space_b, admin_kp["user_id"], admin_kp["private"])
    token_a = authenticate_with_challenge(space_a, admin_kp["user_id"], admin_kp["private"])
    alice = make_keypair()
    add_user(space_b, admin_kp, token_b, alice, {"read": CHAT_READ})
    ws = connect(space_a, alice["id"])
    post_topic_message(space_a, "chat", "one", token_a, admin_kp)
    assert len(received(ws, "chat")) == 1

    delete_space_state(space_b, f"auth/users/{alice['id']}", token_b, admin_kp)
    post_topic_message(space_a, "chat", "two", token_a, admin_kp)
    ws.close.assert_awaited()
    assert len(received(ws, "chat")) == 1
    assert ws not in space_a.websockets


class TestWebSocketEndpointMembership:
    """The real endpoint refuses a removed member's still-valid JWT."""

    def test_removed_member_cannot_connect(self, admin_keypair):
        client = TestClient(app)
        space_id = admin_keypair['space_id']
        space = space_manager.get_space(space_id)
        admin_token = authenticate_with_challenge(space, admin_keypair['user_id'], admin_keypair['private'])
        alice = make_keypair()
        add_user(space, admin_keypair, admin_token, alice, {})
        alice_token = space.create_jwt(alice["id"])["token"]

        with client.websocket_connect(f"/spaces/{space_id}/stream?token={alice_token}") as ws:
            ws.send_text("ping")
            assert ws.receive_text() == "pong"

        delete_space_state(space, f"auth/users/{alice['id']}", admin_token, admin_keypair)
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(f"/spaces/{space_id}/stream?token={alice_token}") as ws:
                ws.receive_text()
