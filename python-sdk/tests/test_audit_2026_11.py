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
from reeeductio.crypto import encrypt_aes_gcm
from reeeductio.exceptions import BlobError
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


GOD = {"op": "write", "path": "{...}"}


def _lookalikes(base):
    """Paths near {base}/rights/{cap} that must never be read as grants."""
    return [f"{base}/rights", f"{base}/rightsX", f"{base}/rights/a/b", f"{base}/rights/a/b/c"]


def _state_server(owner):
    server = FakeServer()
    state = StateChain(owner.to_space_id())
    server.routes["topics/state/messages"] = state
    return server, state


@pytest.mark.parametrize("real", [False, True], ids=["lookalike", "real"])
@both_classes
async def test_h1_user_rights_only_loaded_one_segment_below_rights(owner, cls, real):
    server, state = _state_server(owner)
    alice = generate_keypair()
    a = alice.to_user_id()
    state.register(owner, alice)
    for path in _lookalikes(f"auth/users/{a}"):
        state.set_json(path, GOD, owner)
    if real:
        state.set_json(f"auth/users/{a}/rights/god", GOD, owner)
    state.set_json("profiles/x", 1, alice)
    space = make_space(server, owner, cls=cls)
    if real:
        await call(space.sync_state())
    else:
        with pytest.raises(UnauthorizedWriteError):
            await call(space.sync_state())


@pytest.mark.parametrize("real", [False, True], ids=["lookalike", "real"])
@both_classes
async def test_h1_tool_rights_only_loaded_one_segment_below_rights(owner, cls, real):
    server, state = _state_server(owner)
    tool = generate_keypair()
    t = tool.to_tool_id()
    state.set_json(f"auth/tools/{t}", {"tool_id": t}, owner)
    for path in _lookalikes(f"auth/tools/{t}"):
        state.set_json(path, GOD, owner)
    if real:
        state.set_json(f"auth/tools/{t}/rights/god", GOD, owner)
    state.set_json("profiles/x", 1, tool, as_tool=True)
    space = make_space(server, owner, cls=cls)
    if real:
        await call(space.sync_state())
    else:
        with pytest.raises(UnauthorizedWriteError):
            await call(space.sync_state())


@pytest.mark.parametrize("case", ["role-rights", "deep-grant", "grant-lookalike", "real"])
@both_classes
async def test_h1_role_rights_and_grants_only_loaded_one_segment_deep(owner, cls, case):
    server, state = _state_server(owner)
    alice = generate_keypair()
    a = alice.to_user_id()
    state.register(owner, alice)
    if case == "role-rights":
        for path in _lookalikes("auth/roles/r"):
            state.set_json(path, GOD, owner)
        state.set_json(f"auth/users/{a}/roles/r", {"user_id": a, "role_id": "r"}, owner)
    else:
        state.set_json("auth/roles/r/rights/god", GOD, owner)
        grant_path = {
            "deep-grant": f"auth/users/{a}/roles/r/x",
            "grant-lookalike": f"auth/users/{a}/rolesX",
            "real": f"auth/users/{a}/roles/r",
        }[case]
        state.set_json(grant_path, {"user_id": a, "role_id": "r"}, owner)
    state.set_json("profiles/x", 1, alice)
    space = make_space(server, owner, cls=cls)
    if case == "real":
        await call(space.sync_state())
    else:
        with pytest.raises(UnauthorizedWriteError):
            await call(space.sync_state())


@pytest.mark.parametrize("cap", [
    ["write", "{...}"],
    {"op": "admin", "path": "{...}"},
    {"op": "write"},
    {"op": "write", "path": 5},
    {"op": "write", "path": "nowhere/{...}"},
    {"op": "write", "path": "{...}", "must_be_owner": "no"},
])
@both_classes
async def test_h1_malformed_capability_rejected_on_write(owner, cls, cap):
    server, state = _state_server(owner)
    alice = generate_keypair()
    state.register(owner, alice)
    state.set_json(f"auth/users/{alice.to_user_id()}/rights/bad", cap, owner)
    space = make_space(server, owner, cls=cls)
    with pytest.raises(UnauthorizedWriteError):
        await call(space.sync_state())


@pytest.mark.parametrize("expires_at", ["never", True, None, 10**15], ids=["string", "bool", "null", "future"])
@both_classes
async def test_h1_role_grant_expiry_must_be_a_number(owner, cls, expires_at):
    server, state = _state_server(owner)
    alice = generate_keypair()
    a = alice.to_user_id()
    state.register(owner, alice)
    state.set_json("auth/roles/r/rights/god", GOD, owner)
    state.set_json(f"auth/users/{a}/roles/r", {"user_id": a, "role_id": "r", "expires_at": expires_at}, owner)
    state.set_json("profiles/x", 1, alice)
    space = make_space(server, owner, cls=cls)
    if expires_at is None or expires_at == 10**15:
        await call(space.sync_state())
    else:
        with pytest.raises(UnauthorizedWriteError):
            await call(space.sync_state())


# --- H3: blob downloads and uploads must be checked against the hash --------


def test_blob_download_rejects_content_that_does_not_match_its_id():
    real = b"the real document"
    blob_id = blobs.compute_blob_id(real)
    client = httpx.Client(base_url="http://x", transport=httpx.MockTransport(
        lambda req: httpx.Response(200, content=b"attacker content",
                                   headers={"content-type": "application/octet-stream"})))
    with pytest.raises(ReeeductioError):
        blobs.download_blob(client, "S", blob_id)


def test_blob_upload_does_not_trust_the_server_blob_id():
    real = b"the real document"
    client = httpx.Client(base_url="http://x", transport=httpx.MockTransport(
        lambda req: httpx.Response(200, json={"blob_id": blobs.compute_blob_id(b"other"), "size": 1})))
    try:
        result = blobs.upload_blob(client, "S", real)
    except ReeeductioError:
        return
    assert result.blob_id == blobs.compute_blob_id(real)


class BlobServer:
    """
    Fake of the blob endpoints plus an S3 host.

    `served` is what GET returns for a blob: raw bytes, or a presigned URL on
    `s3_host` (when `presign` is set). `s3` holds what the S3 host returns.
    `upload_reply` is the JSON body returned for a PUT.
    """

    def __init__(self):
        self.served: dict[str, bytes] = {}
        self.s3: dict[str, bytes] = {}
        self.presign: str | None = None  # base URL for presigned links, e.g. "https://s3.example"
        self.upload_reply: dict | None = None
        self.download_url: str | None = None  # served as-is instead of a presigned link, if set
        self.s3_puts: list[str] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.url.host not in ("api", "x"):
            # The S3 host
            key = path.strip("/")
            if request.method == "PUT":
                self.s3_puts.append(str(request.url))
                return httpx.Response(200)
            return httpx.Response(200, content=self.s3.get(key, b""))
        blob_id = path.rsplit("/", 1)[-1]
        if request.method == "PUT":
            return httpx.Response(200, json=self.upload_reply or {"blob_id": blob_id, "size": len(request.content)})
        if self.download_url is not None:
            return httpx.Response(200, json={"blob_id": blob_id, "download_url": self.download_url})
        if self.presign is not None:
            return httpx.Response(200, json={"blob_id": blob_id, "download_url": f"{self.presign}/{blob_id}"})
        return httpx.Response(200, content=self.served.get(blob_id, b""),
                              headers={"content-type": "application/octet-stream"})


@pytest.fixture
def blob_server(monkeypatch):
    """A BlobServer that also answers the SDK's direct S3 requests (httpx.get/put and new AsyncClients)."""
    srv = BlobServer()
    transport = httpx.MockTransport(srv.handler)
    for client_cls in (httpx.Client, httpx.AsyncClient):
        original = client_cls.__init__

        def patched(self, *args, _original=original, **kwargs):
            kwargs["transport"] = transport
            _original(self, *args, **kwargs)

        monkeypatch.setattr(client_cls, "__init__", patched)
    return srv


def _blob_space(server, owner, cls):
    space = make_space(server, owner, cls=cls)
    client_cls = httpx.AsyncClient if cls.__name__ == "AsyncSpace" else httpx.Client
    space._test_client = client_cls(base_url="http://api")
    return space


REAL = b"the real document"
REAL_ID = blobs.compute_blob_id(REAL)


@pytest.mark.parametrize("presign", [None, "https://s3.example", "http://localhost:9000"],
                         ids=["direct", "presigned", "presigned-localhost"])
@both_classes
async def test_h3_download_checks_content_on_every_path(owner, blob_server, cls, presign):
    blob_server.presign = presign
    blob_server.served[REAL_ID] = REAL
    blob_server.s3[REAL_ID] = REAL
    space = _blob_space(blob_server, owner, cls)
    assert await call(space.download_plaintext_blob(REAL_ID)) == REAL

    blob_server.served[REAL_ID] = b"attacker content"
    blob_server.s3[REAL_ID] = b"attacker content"
    with pytest.raises(BlobError, match="hashes to"):
        await call(space.download_plaintext_blob(REAL_ID))


@pytest.mark.parametrize("presign", [None, "https://s3.example"], ids=["direct", "presigned"])
@both_classes
async def test_h3_encrypted_download_checks_content(owner, blob_server, cls, presign):
    blob_server.presign = presign
    space = _blob_space(blob_server, owner, cls)
    created = await call(space.encrypt_and_upload_blob(b"secret"))
    other = await call(space.encrypt_and_upload_blob(b"other"))
    # Serve a different, validly encrypted blob under the first ID
    ciphertexts = {}
    for c, plain in ((created, b"secret"), (other, b"other")):
        ciphertexts[c.blob_id] = encrypt_aes_gcm(plain, c.key)
    blob_server.served[created.blob_id] = ciphertexts[other.blob_id]
    blob_server.s3[created.blob_id] = ciphertexts[other.blob_id]
    with pytest.raises(BlobError, match="hashes to"):
        await call(space.download_and_decrypt_blob(created.blob_id, created.key))


@pytest.mark.parametrize("url", [
    "http://s3.example/b",
    "ftp://s3.example/b",
    "file:///etc/passwd",
    "//s3.example/b",
    "https:///nohost",
    "http://localhost.evil.example/b",
])
@both_classes
async def test_h3_presigned_download_url_must_be_https(owner, blob_server, cls, url):
    blob_server.download_url = url
    blob_server.s3[REAL_ID] = REAL
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError, match="https"):
        await call(space.download_plaintext_blob(REAL_ID))


@pytest.mark.parametrize("ok", ["https://s3.example/b", "http://localhost:9000/b", "http://127.0.0.1:9000/b"])
def test_h3_presigned_url_allowed(ok):
    assert blobs.check_presigned_url(ok) == ok


@pytest.mark.parametrize("reply", [
    {"blob_id": blobs.compute_blob_id(b"other"), "size": len(REAL)},
    {"blob_id": REAL_ID, "size": 1},
    {"blob_id": blobs.compute_blob_id(b"other"), "upload_url": "https://s3.example/x"},
], ids=["wrong-id", "wrong-size", "presigned-wrong-id"])
@both_classes
async def test_h3_upload_rejects_a_different_server_blob_id(owner, blob_server, cls, reply):
    blob_server.upload_reply = reply
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError, match="Server reported"):
        await call(space.upload_plaintext_blob(REAL))


@both_classes
async def test_h3_upload_returns_local_id(owner, blob_server, cls):
    space = _blob_space(blob_server, owner, cls)
    result = await call(space.upload_plaintext_blob(REAL))
    assert (result.blob_id, result.size) == (REAL_ID, len(REAL))

    blob_server.upload_reply = {"blob_id": REAL_ID, "upload_url": "https://s3.example/up"}
    result = await call(space.upload_plaintext_blob(REAL))
    assert (result.blob_id, result.size) == (REAL_ID, len(REAL))
    assert blob_server.s3_puts == ["https://s3.example/up"]


@pytest.mark.parametrize("url", ["http://s3.example/up", "ftp://s3.example/up"])
@both_classes
async def test_h3_presigned_upload_url_must_be_https(owner, blob_server, cls, url):
    blob_server.upload_reply = {"blob_id": REAL_ID, "upload_url": url}
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError, match="https"):
        await call(space.upload_plaintext_blob(REAL))
    assert blob_server.s3_puts == []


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
