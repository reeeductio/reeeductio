"""
Unit tests for OPAQUE password change.

These run against an in-memory fake of the backend's OPAQUE registration and
/data endpoints (driven by a real opaque_snake OpaqueServer), so they need no
running containers. The fake enforces the agreed ownership rule: an existing
username may only be re-registered (and its record overwritten) by the user
whose signature is on the existing record; anyone else gets 409 / 403.
"""

import base64
import json
import os
import re

import httpx
import pytest
from opaque_snake import (
    AuthenticationError as OpaqueAuthenticationError,
    CredentialRequest,
    OpaqueClient,
    OpaqueServer,
    PasswordFile,
    RegistrationRequest,
    RegistrationUpload,
)

from reeeductio import opaque as opaque_mod
from reeeductio.client import AsyncSpace, Space
from reeeductio.crypto import generate_keypair
from reeeductio.exceptions import NotFoundError, ValidationError
from reeeductio.opaque import (
    OPAQUE_USER_CAP_ID,
    OPAQUE_USER_MODIFY_CAP_ID,
    OPAQUE_USER_MODIFY_CAPABILITY,
    OPAQUE_USER_ROLE_ID,
    opaque_change_password,
    opaque_change_password_async,
    opaque_register,
    opaque_register_async,
    unwrap_credentials,
)

BASE_URL = "http://fake-backend"
CALLER_HEADER = "X-Test-Caller"


class FakeOpaqueBackend:
    """Minimal fake of the backend's OPAQUE registration + /data storage."""

    def __init__(self):
        self.server = OpaqueServer()
        # username -> record plus signed data-write metadata
        self.records: dict[str, dict] = {}
        self.state = None
        self.requests: list[tuple[str, str]] = []

    def _owner_conflict(self, username: str, caller: str) -> bool:
        existing = self.records.get(username)
        return existing is not None and existing["signed_by"] != caller

    def handler(self, request: httpx.Request) -> httpx.Response:
        caller = request.headers.get(CALLER_HEADER, "")
        path = request.url.path
        self.requests.append((request.method, path))

        if request.method == "GET" and path.endswith("/topics/state/messages"):
            import dataclasses
            from .test_message_verification import select_messages

            msgs = select_messages(self.state.messages if self.state else [], request.url.params)
            return httpx.Response(
                200, json={"messages": [dataclasses.asdict(m) for m in msgs], "has_more": False}
            )

        if request.method == "POST" and path.endswith("/opaque/register/init"):
            body = json.loads(request.content)
            if self._owner_conflict(body["username"], caller):
                return httpx.Response(409, text="username taken")
            reg_request = RegistrationRequest.from_bytes(base64.b64decode(body["registration_request"]))
            response = self.server.create_registration_response(reg_request, body["username"])
            return httpx.Response(
                200, json={"registration_response": base64.b64encode(response.to_bytes()).decode("ascii")}
            )

        if request.method == "POST" and path.endswith("/opaque/register/finish"):
            body = json.loads(request.content)
            if self._owner_conflict(body["username"], caller):
                return httpx.Response(409, text="username taken")
            upload = RegistrationUpload.from_bytes(base64.b64decode(body["registration_record"]))
            password_file = self.server.finish_registration(upload)
            return httpx.Response(
                200, json={"password_file": base64.b64encode(password_file.to_bytes()).decode("ascii")}
            )

        match = re.search(r"/data/opaque/users/(?P<username>[^/]+)$", path)
        if request.method == "PUT" and match:
            username = match.group("username")
            body = json.loads(request.content)
            # Stands in for the must_be_owner modify capability check.
            if self._owner_conflict(username, body["signed_by"]):
                return httpx.Response(403, text="not owner")
            record = json.loads(base64.b64decode(body["data"]))
            self.records[username] = {
                "record": record,
                "signed_by": body["signed_by"],
                "state_head": body["state_head"],
                "signed_at": body["signed_at"],
                "signature": body["signature"],
            }
            return httpx.Response(200, json={"signed_at": body["signed_at"]})

        return httpx.Response(404, text=f"unexpected request {request.method} {path}")

    def sync_client(self, caller: str) -> httpx.Client:
        return httpx.Client(
            base_url=BASE_URL, transport=httpx.MockTransport(self.handler), headers={CALLER_HEADER: caller}
        )

    def async_client(self, caller: str) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=BASE_URL, transport=httpx.MockTransport(self.handler), headers={CALLER_HEADER: caller}
        )

    def login(self, username: str, password: str) -> tuple[bytes, bytes, bytes]:
        """Run the OPAQUE login exchange in-process and unwrap the stored credentials."""
        stored = self.records[username]["record"]
        password_file = PasswordFile.from_bytes(base64.b64decode(stored["password_file"]))
        client = OpaqueClient()
        cred_request, state = client.start_login(password)
        cred_request = CredentialRequest.from_bytes(cred_request.to_bytes())
        cred_response, _server_state = self.server.create_credential_response(cred_request, username, password_file)
        result = client.finish_login(cred_response, state, password)
        return unwrap_credentials(
            result.session_keys.export_key, base64.b64decode(stored["encrypted_credentials"])
        )


@pytest.fixture
def backend() -> FakeOpaqueBackend:
    return FakeOpaqueBackend()


@pytest.fixture
def alice():
    kp = generate_keypair()
    return {
        "keypair": kp,
        "user_id": kp.to_user_id(),
        "private_key": kp.private_key,
        "symmetric_root": os.urandom(32),
        "user_symmetric_key": os.urandom(32),
        "space_id": kp.to_space_id(),
    }


def _keys(user: dict, head_provider=None) -> dict:
    kwargs = {
        "user_id": user["user_id"],
        "private_key": user["private_key"],
        "symmetric_root": user["symmetric_root"],
        "user_symmetric_key": user["user_symmetric_key"],
    }
    if head_provider is not None:
        kwargs["head_provider"] = head_provider
    return kwargs


def _verified_provider(backend, user, *, asynchronous=False):
    """Initialize a real chain and return a freshly replaying head provider."""
    from reeeductio.replay import StateReplay
    from .test_message_verification import StateChain

    if backend.state is None:
        backend.state = StateChain(user["space_id"])
        backend.state.set_json("profiles/setup", {"ready": True}, user["keypair"])

    def provider():
        replay = StateReplay(user["space_id"])
        for msg in backend.state.messages:
            replay.apply(msg)
        return replay.head

    if asynchronous:
        async def async_provider():
            return provider()

        return async_provider
    return provider


def _expected(user: dict) -> tuple[bytes, bytes, bytes]:
    return (user["private_key"], user["symmetric_root"], user["user_symmetric_key"])


class TestChangePasswordFunctions:
    def test_change_password_replaces_password_and_keeps_keys(self, backend, alice):
        provider = _verified_provider(backend, alice)
        with backend.sync_client(alice["user_id"]) as client:
            opaque_register(client, alice["space_id"], "alice", "old-pass", **_keys(alice, provider))
            assert backend.login("alice", "old-pass") == _expected(alice)

            result = opaque_change_password(
                client, alice["space_id"], "alice", "new-pass", **_keys(alice, provider)
            )
            assert result == "alice"

        assert backend.records["alice"]["state_head"] == backend.state.messages[-1].message_hash
        assert backend.login("alice", "new-pass") == _expected(alice)
        with pytest.raises(OpaqueAuthenticationError):
            backend.login("alice", "old-pass")

    @pytest.mark.asyncio
    async def test_change_password_async(self, backend, alice):
        provider = _verified_provider(backend, alice, asynchronous=True)
        async with backend.async_client(alice["user_id"]) as client:
            await opaque_register_async(
                client, alice["space_id"], "alice", "old-pass", **_keys(alice, provider)
            )
            result = await opaque_change_password_async(
                client, alice["space_id"], "alice", "new-pass", **_keys(alice, provider)
            )
            assert result == "alice"

        assert backend.records["alice"]["state_head"] == backend.state.messages[-1].message_hash
        assert backend.login("alice", "new-pass") == _expected(alice)
        with pytest.raises(OpaqueAuthenticationError):
            backend.login("alice", "old-pass")

    def test_other_user_cannot_take_over_username(self, backend, alice):
        mallory_kp = generate_keypair()
        mallory = {
            "user_id": mallory_kp.to_user_id(),
            "private_key": mallory_kp.private_key,
            "symmetric_root": alice["symmetric_root"],
            "user_symmetric_key": os.urandom(32),
        }
        provider = _verified_provider(backend, alice)
        with backend.sync_client(alice["user_id"]) as client:
            opaque_register(client, alice["space_id"], "alice", "alice-pass", **_keys(alice, provider))

        with backend.sync_client(mallory["user_id"]) as client:
            with pytest.raises(ValidationError, match="already registered by another user"):
                opaque_change_password(client, alice["space_id"], "alice", "evil", **_keys(mallory, provider))
            with pytest.raises(ValidationError, match="already registered by another user"):
                opaque_register(client, alice["space_id"], "alice", "evil", **_keys(mallory, provider))

        # Alice's record is untouched.
        assert backend.records["alice"]["signed_by"] == alice["user_id"]
        assert backend.login("alice", "alice-pass") == _expected(alice)

    def test_head_spec_validation_precedes_opaque_io(self, backend, alice):
        with backend.sync_client(alice["user_id"]) as client:
            with pytest.raises(ValidationError, match="head_provider is required"):
                opaque_register(client, alice["space_id"], "alice", "old-pass", **_keys(alice))
            with pytest.raises(ValidationError, match="head_provider is required"):
                opaque_change_password(client, alice["space_id"], "alice", "new-pass", **_keys(alice))

            provider = _verified_provider(backend, alice)
            with pytest.raises(ValidationError, match="mutually exclusive"):
                opaque_register(
                    client, alice["space_id"], "alice", "old-pass",
                    state_head=None, head_provider=provider, **_keys(alice),
                )
        assert backend.requests == []

    @pytest.mark.asyncio
    async def test_async_head_spec_validation_precedes_opaque_io(self, backend, alice):
        async with backend.async_client(alice["user_id"]) as client:
            with pytest.raises(ValidationError, match="head_provider is required"):
                await opaque_register_async(client, alice["space_id"], "alice", "old-pass", **_keys(alice))
            with pytest.raises(ValidationError, match="head_provider is required"):
                await opaque_change_password_async(
                    client, alice["space_id"], "alice", "new-pass", **_keys(alice)
                )

            provider = _verified_provider(backend, alice, asynchronous=True)
            with pytest.raises(ValidationError, match="mutually exclusive"):
                await opaque_register_async(
                    client, alice["space_id"], "alice", "old-pass",
                    state_head=None, head_provider=provider, **_keys(alice),
                )
        assert backend.requests == []


def _space(alice, cls=Space, user_symmetric_key="default"):
    usk = alice["user_symmetric_key"] if user_symmetric_key == "default" else user_symmetric_key
    return cls(
        space_id=alice["space_id"],
        member_id=alice["user_id"],
        private_key=alice["private_key"],
        symmetric_root=alice["symmetric_root"],
        base_url=BASE_URL,
        user_symmetric_key=usk,
    )


class TestSpaceChangeOpaquePassword:
    def test_sync_uses_space_keys_and_client(self, backend, alice, monkeypatch):
        _verified_provider(backend, alice)
        client = backend.sync_client(alice["user_id"])
        monkeypatch.setattr(Space, "client", property(lambda self: client))
        space = _space(alice)
        space.opaque_register("alice", "old-pass")

        assert space.change_opaque_password("alice", "new-pass") == "alice"
        assert backend.records["alice"]["state_head"] == backend.state.messages[-1].message_hash
        assert backend.login("alice", "new-pass") == _expected(alice)
        with pytest.raises(OpaqueAuthenticationError):
            backend.login("alice", "old-pass")
        client.close()

    def test_sync_requires_user_symmetric_key(self, alice, monkeypatch):
        called = []
        monkeypatch.setattr(opaque_mod, "opaque_change_password", lambda **kw: called.append(kw))
        space = _space(alice, user_symmetric_key=None)
        with pytest.raises(ValueError, match="user_symmetric_key"):
            space.change_opaque_password("alice", "new-pass")
        assert called == []

    @pytest.mark.asyncio
    async def test_async_uses_space_keys_and_client(self, backend, alice, monkeypatch):
        _verified_provider(backend, alice, asynchronous=True)
        client = backend.async_client(alice["user_id"])

        async def get_client(self):
            return client

        monkeypatch.setattr(AsyncSpace, "get_client", get_client)
        space = _space(alice, cls=AsyncSpace)
        # Also covers async opaque_register forwarding user_symmetric_key.
        await space.opaque_register("alice", "old-pass")
        assert backend.login("alice", "old-pass") == _expected(alice)

        assert await space.change_opaque_password("alice", "new-pass") == "alice"
        assert backend.records["alice"]["state_head"] == backend.state.messages[-1].message_hash
        assert backend.login("alice", "new-pass") == _expected(alice)
        with pytest.raises(OpaqueAuthenticationError):
            backend.login("alice", "old-pass")
        await client.aclose()

    @pytest.mark.asyncio
    async def test_async_requires_user_symmetric_key(self, alice):
        space = _space(alice, cls=AsyncSpace, user_symmetric_key=None)
        with pytest.raises(ValueError, match="user_symmetric_key"):
            await space.change_opaque_password("alice", "new-pass")


class _FakeStore:
    """Records the state paths that exist, for enable_opaque tests."""

    def __init__(self, existing_state: set[str], data_exists: bool):
        self.existing_state = set(existing_state)
        self.data_exists = data_exists
        self.grants: list[tuple[str, str, dict]] = []
        self.roles: list[str] = []

    def get_data(self, path):
        if not self.data_exists:
            raise NotFoundError(path)
        return b"setup"

    def set_data(self, path, data):
        self.data_exists = True

    def get_state(self, path):
        if path not in self.existing_state:
            raise NotFoundError(path)
        return "{}"

    def create_role(self, role, description=None):
        self.roles.append(role)
        self.existing_state.add(f"auth/roles/{role}")

    def grant(self, role, cap_id, cap):
        self.grants.append((role, cap_id, cap))
        self.existing_state.add(f"auth/roles/{role}/rights/{cap_id}")


ROLE_PATH = f"auth/roles/{OPAQUE_USER_ROLE_ID}"
CREATE_CAP_PATH = f"{ROLE_PATH}/rights/{OPAQUE_USER_CAP_ID}"
MODIFY_CAP_PATH = f"{ROLE_PATH}/rights/{OPAQUE_USER_MODIFY_CAP_ID}"


def _patch_sync(space, store):
    space.get_plaintext_data = store.get_data
    space.set_plaintext_data = store.set_data
    space.get_plaintext_state = store.get_state
    space.create_role = store.create_role
    space.grant_capability_to_role = store.grant


def _patch_async(space, store):
    def wrap(fn):
        async def inner(*args, **kwargs):
            return fn(*args, **kwargs)

        return inner

    space.get_plaintext_data = wrap(store.get_data)
    space.set_plaintext_data = wrap(store.set_data)
    space.get_plaintext_state = wrap(store.get_state)
    space.create_role = wrap(store.create_role)
    space.grant_capability_to_role = wrap(store.grant)


class TestEnableOpaqueModifyCapability:
    def test_fresh_space_gets_both_capabilities(self, alice):
        store = _FakeStore(existing_state=set(), data_exists=False)
        space = _space(alice)
        _patch_sync(space, store)

        result = space.enable_opaque()

        assert result == {
            "server_setup_created": True,
            "role_created": True,
            "capability_created": True,
            "modify_capability_created": True,
        }
        assert (OPAQUE_USER_ROLE_ID, OPAQUE_USER_MODIFY_CAP_ID, OPAQUE_USER_MODIFY_CAPABILITY) in store.grants
        assert OPAQUE_USER_MODIFY_CAPABILITY == {
            "op": "modify",
            "path": "data/opaque/users/{any}",
            "must_be_owner": True,
        }

    def test_rerun_on_old_space_adds_only_modify_capability(self, alice):
        store = _FakeStore(existing_state={ROLE_PATH, CREATE_CAP_PATH}, data_exists=True)
        space = _space(alice)
        _patch_sync(space, store)

        result = space.enable_opaque()

        assert result == {
            "server_setup_created": False,
            "role_created": False,
            "capability_created": False,
            "modify_capability_created": True,
        }
        assert store.grants == [(OPAQUE_USER_ROLE_ID, OPAQUE_USER_MODIFY_CAP_ID, OPAQUE_USER_MODIFY_CAPABILITY)]

        # And it is idempotent afterwards.
        assert space.enable_opaque()["modify_capability_created"] is False
        assert len(store.grants) == 1

    @pytest.mark.asyncio
    async def test_async_rerun_on_old_space_adds_only_modify_capability(self, alice):
        store = _FakeStore(existing_state={ROLE_PATH, CREATE_CAP_PATH}, data_exists=True)
        space = _space(alice, cls=AsyncSpace)
        _patch_async(space, store)

        result = await space.enable_opaque()

        assert result["modify_capability_created"] is True
        assert result["capability_created"] is False
        assert store.grants == [(OPAQUE_USER_ROLE_ID, OPAQUE_USER_MODIFY_CAP_ID, OPAQUE_USER_MODIFY_CAPABILITY)]
        assert (await space.enable_opaque())["modify_capability_created"] is False
