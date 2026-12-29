"""
End-to-end tests for basic API functionality.

Run with: pytest backend/tests/e2e/ --e2e
Requires: docker-compose -f docker-compose.e2e.yml up -d
"""
import pytest
import base64
import json
import time
import sys
import os
import httpx

# Add backend to path for imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from crypto import CryptoUtils
from identifiers import decode_identifier
import signatures


pytestmark = pytest.mark.e2e


class TestHealthCheck:
    """Test health check endpoint"""

    def test_health_returns_healthy(self, e2e_client):
        """Health endpoint should return healthy status"""
        response = e2e_client.get("/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "timestamp" in data


class TestAuthentication:
    """Test authentication flow"""

    def test_challenge_and_verify_flow(self, e2e_client, e2e_keypair):
        """Full authentication flow should work"""
        space_id = e2e_keypair['space_id']
        user_id = e2e_keypair['user_id']
        private_key = e2e_keypair['private']

        # Request challenge
        response = e2e_client.post(
            f"/spaces/{space_id}/auth/challenge",
            json={"public_key": user_id}
        )
        assert response.status_code == 200
        challenge_data = response.json()
        assert "challenge" in challenge_data
        assert "expires_at" in challenge_data

        # Sign challenge
        challenge = challenge_data['challenge']
        signature_bytes = private_key.sign(signatures.auth_signing_input(space_id, user_id, challenge))
        signature = base64.b64encode(signature_bytes).decode('utf-8')

        # Verify and get token
        response = e2e_client.post(
            f"/spaces/{space_id}/auth/verify",
            json={
                "public_key": user_id,
                "challenge": challenge,
                "signature": signature
            }
        )
        assert response.status_code == 200
        token_data = response.json()
        assert "token" in token_data
        assert "expires_at" in token_data

    def test_invalid_signature_rejected(self, e2e_client, e2e_keypair):
        """Invalid signature should be rejected"""
        space_id = e2e_keypair['space_id']
        user_id = e2e_keypair['user_id']

        # Request challenge
        response = e2e_client.post(
            f"/spaces/{space_id}/auth/challenge",
            json={"public_key": user_id}
        )
        assert response.status_code == 200
        challenge = response.json()['challenge']

        # Use invalid signature
        invalid_signature = base64.b64encode(b"invalid" * 8).decode('utf-8')

        response = e2e_client.post(
            f"/spaces/{space_id}/auth/verify",
            json={
                "public_key": user_id,
                "challenge": challenge,
                "signature": invalid_signature
            }
        )
        assert response.status_code == 401


class TestDataStore:
    """Test data (simple key-value) endpoints"""

    def test_put_and_get_data(self, e2e_client, e2e_auth_token, e2e_auth_headers):
        """Should be able to store and retrieve data"""
        space_id = e2e_auth_token['space_id']
        user_id = e2e_auth_token['user_id']
        keypair = e2e_auth_token['keypair']

        path = "test/data/item1"
        content = {"message": "Hello, e2e test!"}
        data_b64 = base64.b64encode(json.dumps(content).encode()).decode()
        signed_at = int(time.time() * 1000)

        # Create signature
        message = signatures.data_signing_input(space_id, path, data_b64, signed_at, None)
        signature_bytes = keypair['private'].sign(message)
        signature = base64.b64encode(signature_bytes).decode('utf-8')

        # Store data
        response = e2e_client.put(
            f"/spaces/{space_id}/data/{path}",
            headers=e2e_auth_headers,
            json={
                "data": data_b64,
                "signature": signature,
                "signed_by": user_id,
                "signed_at": signed_at
            }
        )
        assert response.status_code == 200, f"PUT failed: {response.text}"

        # Retrieve data
        response = e2e_client.get(
            f"/spaces/{space_id}/data/{path}",
            headers=e2e_auth_headers
        )
        assert response.status_code == 200, f"GET failed: {response.text}"

        data = response.json()
        assert data["data"] == data_b64
        assert data["signed_by"] == user_id

        # Verify content
        retrieved_content = json.loads(base64.b64decode(data["data"]))
        assert retrieved_content == content


class TestMessages:
    """Test message endpoints"""

    def test_post_and_get_message(self, e2e_client, e2e_auth_token, e2e_auth_headers):
        """Should be able to post and retrieve messages"""
        space_id = e2e_auth_token['space_id']
        user_id = e2e_auth_token['user_id']
        keypair = e2e_auth_token['keypair']

        topic_id = "test-topic"
        content = {"text": "Hello from e2e test!"}
        data_b64 = base64.b64encode(json.dumps(content).encode()).decode()

        crypto = CryptoUtils()

        # Compute message hash (first message, no prev_hash)
        message_hash = crypto.compute_message_hash(
            space_id,
            topic_id,
            "chat.text",  # msg_type
            None,  # prev_hash
            data_b64,
            user_id, state_head=None
        )

        # Sign the message hash
        message_tid = decode_identifier(message_hash)
        message_bytes = message_tid.to_bytes()
        signature_bytes = keypair['private'].sign(signatures.message_signing_input(message_bytes))
        signature = base64.b64encode(signature_bytes).decode('utf-8')

        # Post message
        response = e2e_client.post(
            f"/spaces/{space_id}/topics/{topic_id}/messages",
            headers=e2e_auth_headers,
            json={
                "type": "chat.text",
                "prev_hash": None,
                "data": data_b64,
                "message_hash": message_hash,
                "signature": signature,
                "state_head": None
            }
        )
        assert response.status_code == 201, f"POST failed: {response.text}"
        post_data = response.json()
        assert post_data["message_hash"] == message_hash

        # Get messages
        response = e2e_client.get(
            f"/spaces/{space_id}/topics/{topic_id}/messages",
            headers=e2e_auth_headers
        )
        assert response.status_code == 200, f"GET failed: {response.text}"

        data = response.json()
        assert "messages" in data
        assert len(data["messages"]) >= 1

        # Find our message
        our_message = next(
            (m for m in data["messages"] if m["message_hash"] == message_hash),
            None
        )
        assert our_message is not None
        assert our_message["data"] == data_b64
        assert our_message["sender"] == user_id


class TestState:
    """Test state (event-sourced) endpoints"""

    def test_put_and_get_state(self, e2e_client, e2e_auth_token, e2e_auth_headers):
        """Should be able to set and retrieve state"""
        space_id = e2e_auth_token['space_id']
        user_id = e2e_auth_token['user_id']
        keypair = e2e_auth_token['keypair']

        path = "settings/theme"
        content = {"theme": "dark", "language": "en"}
        data_b64 = base64.b64encode(json.dumps(content).encode()).decode()

        crypto = CryptoUtils()

        # Compute message hash for state (topic_id = "state")
        message_hash = crypto.compute_message_hash(
            space_id,
            "state",
            path,  # msg_type (for state messages, this is the path)
            None,  # prev_hash
            data_b64,
            user_id, state_head=None
        )

        # Sign the message hash
        message_tid = decode_identifier(message_hash)
        message_bytes = message_tid.to_bytes()
        signature_bytes = keypair['private'].sign(signatures.message_signing_input(message_bytes))
        signature = base64.b64encode(signature_bytes).decode('utf-8')

        # Set state
        response = e2e_client.put(
            f"/spaces/{space_id}/state/{path}",
            headers=e2e_auth_headers,
            json={
                "type": path,
                "prev_hash": None,
                "data": data_b64,
                "message_hash": message_hash,
                "signature": signature,
                "state_head": None
            }
        )
        assert response.status_code == 200, f"PUT state failed: {response.text}"

        # Get state
        response = e2e_client.get(
            f"/spaces/{space_id}/state/{path}",
            headers=e2e_auth_headers
        )
        assert response.status_code == 200, f"GET state failed: {response.text}"

        data = response.json()
        assert data["data"] == data_b64

        # Verify content
        retrieved_content = json.loads(base64.b64decode(data["data"]))
        assert retrieved_content == content


class TestBlobs:
    """Test direct and presigned-POST blob upload/download endpoints."""

    def test_upload_and_download_blob(self, e2e_backend_url, e2e_auth_token):
        space_id = e2e_auth_token['space_id']
        token = e2e_auth_token['token']
        blob_content = b"This is test blob content for e2e testing!"
        blob_id = CryptoUtils.compute_blob_id(blob_content)
        auth = {"Authorization": f"Bearer {token}"}

        with httpx.Client(base_url=e2e_backend_url, timeout=30.0, follow_redirects=False) as client:
            response = client.post(
                f"/spaces/{space_id}/blobs/{blob_id}/uploads",
                headers=auth,
            )
            if response.status_code == 409 and response.json().get("code") == "DIRECT_UPLOAD_REQUIRED":
                response = client.put(
                    f"/spaces/{space_id}/blobs/{blob_id}",
                    headers={**auth, "Content-Type": "application/octet-stream"},
                    content=blob_content,
                )
            assert response.status_code == 201, response.text
            upload = response.json()
            assert upload["blob_id"] == blob_id

            if "upload_url" in upload:
                # The configured public_endpoint_url is already reachable from
                # the host; do not rewrite a signed URL or its form fields.
                upload_response = httpx.post(
                    upload["upload_url"],
                    data=upload["upload_fields"],
                    files={"file": ("blob", blob_content, "application/octet-stream")},
                    trust_env=False,
                    follow_redirects=False,
                )
                assert upload_response.status_code == 201, upload_response.text
                completed = client.post(
                    f"/spaces/{space_id}/blobs/{blob_id}/uploads/{upload['upload_id']}/complete",
                    headers=auth,
                )
                assert completed.status_code == 200, completed.text
                assert completed.json() == {"blob_id": blob_id, "size": len(blob_content)}
            else:
                assert upload["size"] == len(blob_content)

            response = client.get(f"/spaces/{space_id}/blobs/{blob_id}", headers=auth)
            assert response.status_code == 200, response.text
            if "application/json" in response.headers.get("content-type", ""):
                download = response.json()
                assert download["blob_id"] == blob_id
                download_response = httpx.get(download["download_url"], trust_env=False)
                assert download_response.status_code == 200, download_response.text
                assert download_response.content == blob_content
            else:
                assert response.content == blob_content
