"""
Regression tests for the November 2026 security audit (docs-internal/AUDIT_2026_11.md).

Each test asserts the *secure* behaviour and is marked xfail(strict=True)
because the bug is still present. When a fix lands, its test starts passing,
strict xfail turns that into a failure, and the marker should be removed so
the test guards the fix from then on.
"""

import base64
import dataclasses
import json

import httpx
import pytest

from reeeductio import ChainError, UnauthorizedWriteError
from reeeductio import blobs
from reeeductio.auth import AsyncAuthSession, AuthSession
from reeeductio.crypto import generate_keypair
from reeeductio.exceptions import ReeeductioError
from reeeductio.kvdata import _data_sig_input, verify_data_entry
from reeeductio.local_store import LocalMessageStore
from reeeductio.models import DataEntry

from .parity import both_classes, call
from .test_message_verification import (
    FakeServer,
    StateChain,
    _patch_clients,  # noqa: F401  (autouse fixture)
    chain,
    make_msg,
    make_space,
)


@pytest.fixture
def owner():
    return generate_keypair()


# --- C1: the login challenge must not work as a signing oracle -------------


def _evil_challenge_handler(challenge: str, captured: dict):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/auth/challenge"):
            return httpx.Response(200, json={"challenge": challenge, "expires_at": 0})
        captured["sig"] = json.loads(request.content)["signature"]
        return httpx.Response(200, json={"token": "t", "expires_at": 0})

    return handler


def _inject_transport(monkeypatch, client_cls, handler):
    original = client_cls.__init__

    def patched(self, *args, **kwargs):
        kwargs["transport"] = httpx.MockTransport(handler)
        original(self, *args, **kwargs)

    monkeypatch.setattr(client_cls, "__init__", patched)


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 C1: client signs any challenge the server sends")
@pytest.mark.parametrize("session_cls", [AuthSession, AsyncAuthSession], ids=["sync", "async"])
@pytest.mark.asyncio
async def test_login_challenge_cannot_produce_a_data_entry_signature(owner, monkeypatch, session_cls):
    space_id, user_id = owner.to_space_id(), owner.to_user_id()
    path, data_b64, signed_at = "config/payout", base64.b64encode(b'{"iban":"attacker"}').decode(), 1
    challenge = _data_sig_input(space_id, path, data_b64, signed_at, None).decode()

    captured: dict = {}
    handler = _evil_challenge_handler(challenge, captured)
    client_cls = httpx.AsyncClient if session_cls is AsyncAuthSession else httpx.Client
    _inject_transport(monkeypatch, client_cls, handler)

    try:
        await call(session_cls(space_id, user_id, owner.private_key, "http://evil").authenticate())
    except ReeeductioError:
        pass

    if "sig" in captured:
        entry = DataEntry(data=data_b64, signature=captured["sig"], signed_by=user_id,
                          signed_at=signed_at, state_head=None)
        with pytest.raises(ReeeductioError):
            verify_data_entry(space_id, path, entry)


# --- H1: the rights prefix must not admit rights-like paths ----------------


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 H1: rights prefix has no trailing slash")
@both_classes
async def test_rights_prefix_cannot_be_used_to_self_escalate(owner, cls):
    server = FakeServer()
    state = StateChain(owner.to_space_id())
    server.routes["topics/state/messages"] = state
    alice = generate_keypair()
    a = alice.to_user_id()
    # Alice may manage user entries, but holds no other rights.
    state.register(owner, alice, {"users": {"op": "write", "path": "state/auth/users/{...}"}})
    state.set_json(f"auth/users/{a}/rightsX/god", {"op": "write", "path": "{...}"}, alice)
    state.set_json("auth/roles/admin/rights/x", {"op": "write", "path": "{...}"}, alice)
    space = make_space(server, owner, cls=cls)
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


# --- H3: blob downloads and uploads must be checked against the hash --------


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 H3: blob downloads aren't hash-checked")
def test_blob_download_rejects_content_that_does_not_match_its_id():
    real = b"the real document"
    blob_id = blobs.compute_blob_id(real)
    client = httpx.Client(base_url="http://x", transport=httpx.MockTransport(
        lambda req: httpx.Response(200, content=b"attacker content",
                                   headers={"content-type": "application/octet-stream"})))
    with pytest.raises(ReeeductioError):
        blobs.download_blob(client, "S", blob_id)


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 H3: upload returns the server's blob_id")
def test_blob_upload_does_not_trust_the_server_blob_id():
    real = b"the real document"
    client = httpx.Client(base_url="http://x", transport=httpx.MockTransport(
        lambda req: httpx.Response(200, json={"blob_id": blobs.compute_blob_id(b"other"), "size": 1})))
    try:
        result = blobs.upload_blob(client, "S", real)
    except ReeeductioError:
        return
    assert result.blob_id == blobs.compute_blob_id(real)


# --- H4: cached state timestamps must not be rewritable ---------------------


class EvilServer(FakeServer):
    override = None

    def handler(self, request):
        if self.override:
            response = self.override(request)
            if response is not None:
                return response
        return super().handler(request)


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 H4: cache rows are overwritten and ordered by timestamp")
@both_classes
async def test_state_fork_detected_after_cached_timestamp_rewrite(owner, tmp_path, cls):
    server = EvilServer()
    space_id = owner.to_space_id()
    store_path = tmp_path / "local.db"
    honest = StateChain(space_id)
    honest.set_json("profiles/a", 1, owner)
    honest.set_json("profiles/b", 1, owner)
    honest.set_json("profiles/c", 1, owner)
    server.routes["topics/state/messages"] = honest
    space = make_space(server, owner, local_store=LocalMessageStore(store_path), cls=cls)
    await call(space.sync_state())

    # The server re-serves genesis with a future timestamp (not covered by hash or signature).
    genesis_future = dataclasses.replace(honest.messages[0], server_timestamp=10_000)

    def evil(request):
        if request.url.path.endswith("/topics/state/messages") and request.url.params.get("limit") == "100":
            return httpx.Response(200, json={"messages": [dataclasses.asdict(genesis_future)]})

    server.override = evil
    try:
        await call(space.get_messages("state", from_timestamp=5_000))
    except ReeeductioError:
        pass
    server.override = None

    # A restarted client is shown a fork from genesis: it must notice.
    fork = StateChain(space_id)
    fork.messages.append(honest.messages[0])
    fork.set_json("profiles/evil", 1, owner)
    server.routes["topics/state/messages"] = fork
    restarted = make_space(server, owner, local_store=LocalMessageStore(store_path), cls=cls)
    with pytest.raises(ChainError):
        await call(restarted.sync_state())


# --- M1: topic forks and cache poisoning ------------------------------------


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 M1: topic fork from genesis is merged")
@both_classes
async def test_topic_fork_from_genesis_rejected(owner, tmp_path, cls):
    server = FakeServer()
    space_id = owner.to_space_id()
    state = StateChain(space_id)
    state.set_json("profiles/a", 1, owner)
    server.routes["topics/state/messages"] = state
    honest = chain(space_id, "chat", owner, 3, start_ts=1000)
    server.routes["topics/chat/messages"] = honest
    space = make_space(server, owner, local_store=LocalMessageStore(tmp_path / "l.db"), cls=cls)
    assert len(await call(space.get_messages("chat"))) == 3

    # A brand-new history from genesis with newer timestamps.
    forked = chain(space_id, "chat", owner, 2, start_ts=2000, msg_type="chat.other")
    server.routes["topics/chat/messages"] = honest + forked
    with pytest.raises(ChainError):
        await call(space.get_messages("chat"))


@pytest.mark.xfail(strict=True, reason="AUDIT_2026_11 M1: messages are cached before authorization")
@both_classes
async def test_unauthorized_messages_are_not_cached(owner, tmp_path, cls):
    server = FakeServer()
    space_id = owner.to_space_id()
    state = StateChain(space_id)
    state.set_json("profiles/a", 1, owner)
    server.routes["topics/state/messages"] = state
    evil = generate_keypair()
    bogus = make_msg(space_id, "chat", "chat.text", None, b"x", evil, ts=9_999_999_999_000)
    server.routes["topics/chat/messages"] = [bogus]
    store = LocalMessageStore(tmp_path / "l.db")
    space = make_space(server, owner, local_store=store, cls=cls)
    with pytest.raises(UnauthorizedWriteError):
        await call(space.get_messages("chat"))
    assert store.get_latest_timestamp(space_id, "chat") is None
