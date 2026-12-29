"""
Regression tests for the November 2026 security audit (docs-internal/AUDIT_2026_11.md).

Each test asserts the *secure* behaviour and guards the corresponding fix
from regression. Fixed findings run without expected-failure markers.
"""

import base64
import dataclasses
from email.parser import BytesParser
import json
import time

import httpx
import pytest

from reeeductio import AsyncSpace, ChainError, UnauthorizedWriteError, authz
from reeeductio import blobs, topic_cache
from reeeductio.crypto import encrypt_aes_gcm
from reeeductio.exceptions import BlobError
from reeeductio.auth import AsyncAuthSession, AuthSession
from reeeductio.crypto import generate_keypair
from reeeductio.exceptions import ReeeductioError, ValidationError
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
    state.set_json(f"auth/tools/{t}", {"enabled": True, "tool_id": t}, owner)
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
    """Fake of the direct/presigned blob endpoints plus an S3 host."""

    def __init__(self):
        self.served: dict[str, bytes] = {}
        self.s3: dict[str, bytes] = {}
        self.presign: str | None = None  # base URL for presigned downloads
        self.upload_reply: object = None
        self.upload_status = 201
        self.direct_required: bool | None = None
        self.completion_reply: object = None
        self.completion_status = 200
        self.completion_response: httpx.Response | None = None
        self.s3_status = 201
        self.download_url: str | None = None  # served as-is instead of a presigned link, if set
        self.s3_puts: list[str] = []
        self.s3_posts: list[httpx.Request] = []
        self.initiations: list[httpx.Request] = []
        self.attempt_initiations: list[httpx.Request] = []
        self.completions: list[httpx.Request] = []
        self.s3_file_size: int | None = None
        self.s3_file_content: bytes | None = None

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.url.host not in ("api", "x"):
            # The S3 host. Parse the actual file part for completion size.
            key = path.strip("/")
            if request.method == "POST":
                self.s3_posts.append(request)
                message = BytesParser().parsebytes(
                    b"Content-Type: " + request.headers["content-type"].encode() + b"\r\n\r\n" + request.content
                )
                for part in message.walk():
                    if part.get_content_maintype() == "multipart":
                        continue
                    if part.get_param("name", header="content-disposition") == "file":
                        self.s3_file_content = part.get_payload(decode=True)
                        self.s3_file_size = len(self.s3_file_content)
                return httpx.Response(self.s3_status, text="S3 rejected upload" if self.s3_status != 201 else "")
            if request.method == "PUT":
                self.s3_puts.append(str(request.url))
                return httpx.Response(405)
            return httpx.Response(200, content=self.s3.get(key, b""))
        parts = path.strip("/").split("/")
        blob_id = parts[3]
        if request.method == "POST" and path.endswith("/uploads"):
            self.attempt_initiations.append(request)
            if self.upload_status != 201:
                return httpx.Response(self.upload_status, json=self.upload_reply)
            if self.direct_required is False:
                return httpx.Response(201, json=self.upload_reply or {})
            presigned = isinstance(self.upload_reply, dict) and any(
                key in self.upload_reply for key in ("upload_url", "upload_id", "upload_fields")
            )
            if self.direct_required or not presigned:
                return httpx.Response(409, json={"code": "DIRECT_UPLOAD_REQUIRED"})
            return httpx.Response(201, json=self.upload_reply)
        if request.method == "PUT":
            self.initiations.append(request)
            reply = self.upload_reply if self.upload_reply is not None else {
                "blob_id": blob_id,
                "size": len(request.content),
            }
            return httpx.Response(201, json=reply)
        if request.method == "POST" and path.endswith("/complete"):
            self.completions.append(request)
            if self.completion_response is not None:
                return self.completion_response
            reply = self.completion_reply if self.completion_reply is not None else {
                "blob_id": blob_id,
                "size": self.s3_file_size if self.s3_file_size is not None else 0,
            }
            return httpx.Response(self.completion_status, json=reply)
        if self.download_url is not None:
            return httpx.Response(200, json={"blob_id": blob_id, "download_url": self.download_url})
        if self.presign is not None:
            return httpx.Response(200, json={"blob_id": blob_id, "download_url": f"{self.presign}/{blob_id}"})
        return httpx.Response(200, content=self.served.get(blob_id, b""),
                              headers={"content-type": "application/octet-stream"})


@pytest.fixture
def blob_server(monkeypatch):
    """A BlobServer that also answers the SDK's direct S3 requests and clean AsyncClients."""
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
UPLOAD_ID = base64.urlsafe_b64encode(bytes(range(32))).decode("ascii").rstrip("=")


def _presigned_upload_reply(
    *,
    blob_id: str = REAL_ID,
    url: object = "https://s3.example/up",
    upload_id: object = UPLOAD_ID,
) -> dict:
    return {
        "blob_id": blob_id,
        "upload_url": url,
        "upload_id": upload_id,
        "upload_fields": {"key": f"staging/{UPLOAD_ID}/{blob_id}"},
    }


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
    _presigned_upload_reply(blob_id=blobs.compute_blob_id(b"other")),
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
    for _ in range(2):  # Direct backend uploads are idempotent with HTTP 201.
        result = await call(space.upload_plaintext_blob(REAL))
        assert (result.blob_id, result.size) == (REAL_ID, len(REAL))
    assert len(blob_server.initiations) == 2
    assert blob_server.s3_posts == []
    assert blob_server.completions == []


@both_classes
async def test_m8_presigned_post_then_authenticated_completion(owner, blob_server, cls):
    reply = _presigned_upload_reply()
    reply["upload_fields"] = {
        "key": "staging/key",
        "Success_Action_Status": "201",
        "x-amz-meta-purpose": "m8",
    }
    blob_server.upload_reply = reply
    space = _blob_space(blob_server, owner, cls)
    space._test_client.headers["Authorization"] = "Bearer backend-token"

    result = await call(space.upload_plaintext_blob(REAL))

    assert (result.blob_id, result.size) == (REAL_ID, len(REAL))
    assert len(blob_server.attempt_initiations) == 1
    assert blob_server.attempt_initiations[0].content == b""
    assert blob_server.s3_file_content == REAL
    assert blob_server.s3_file_size == len(REAL)
    assert blob_server.s3_puts == []
    assert len(blob_server.s3_posts) == 1
    assert len(blob_server.completions) == 1
    post = blob_server.s3_posts[0]
    assert post.method == "POST"
    assert str(post.url) == "https://s3.example/up"
    assert post.headers["content-type"].startswith("multipart/form-data; boundary=")
    assert "authorization" not in post.headers
    body = post.content
    assert b'name="key"' in body
    assert b'name="x-amz-meta-purpose"' in body
    assert b'name="Success_Action_Status"' not in body
    assert body.count(b'name="success_action_status"') == 1
    assert REAL in body
    last_part = body.rfind(b"Content-Disposition: form-data; name=")
    assert body[last_part:].startswith(b'Content-Disposition: form-data; name="file"')

    completion = blob_server.completions[0]
    assert completion.method == "POST"
    assert completion.url.path == f"/spaces/{space.space_id}/blobs/{REAL_ID}/uploads/{UPLOAD_ID}/complete"
    assert completion.headers["authorization"] == "Bearer backend-token"


@pytest.mark.parametrize("url", ["http://s3.example/up", "ftp://s3.example/up"])
@both_classes
async def test_h3_presigned_upload_url_must_be_https(owner, blob_server, cls, url):
    blob_server.upload_reply = _presigned_upload_reply(url=url)
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError, match="https"):
        await call(space.upload_plaintext_blob(REAL))
    assert blob_server.s3_puts == []
    assert blob_server.s3_posts == []
    assert blob_server.completions == []


@pytest.mark.parametrize("reply", [
    {"blob_id": REAL_ID, "upload_url": "https://s3.example/up", "upload_fields": {}},
    {"blob_id": REAL_ID, "upload_url": "https://s3.example/up", "upload_id": UPLOAD_ID},
    {"blob_id": REAL_ID, "upload_id": UPLOAD_ID, "upload_fields": {}},
    _presigned_upload_reply(upload_id=None),
    _presigned_upload_reply(upload_id=UPLOAD_ID[:-1]),
    _presigned_upload_reply(upload_id=UPLOAD_ID + "="),
    _presigned_upload_reply(upload_id=UPLOAD_ID[:-1] + "B"),
    _presigned_upload_reply(upload_id="+" * 43),
], ids=[
    "missing-id", "missing-fields", "missing-url", "null-id",
    "short-id", "padded-id", "noncanonical-id", "base64-id",
])
@both_classes
async def test_m8_presigned_upload_validates_initiation(owner, blob_server, cls, reply):
    blob_server.upload_reply = reply
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError):
        await call(space.upload_plaintext_blob(REAL))
    assert blob_server.s3_posts == []
    assert blob_server.completions == []


@pytest.mark.parametrize("fields", [
    None,
    [],
    {"file": "attacker-controlled"},
    {"FiLe": "attacker-controlled"},
    {"Success_Action_Redirect": "https://evil.example"},
    {"success_action_status": "200"},
    {"Success_Action_Status": 201},
    {"key": 42},
], ids=["null", "list", "file", "mixed-case-file", "redirect", "wrong-status", "nonstring-status", "nonstring-value"])
@both_classes
async def test_m8_presigned_upload_rejects_malformed_fields(owner, blob_server, cls, fields):
    reply = _presigned_upload_reply()
    reply["upload_fields"] = fields
    blob_server.upload_reply = reply
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError):
        await call(space.upload_plaintext_blob(REAL))
    assert blob_server.s3_posts == []
    assert blob_server.completions == []


@pytest.mark.parametrize("status", [200, 204, 400])
@both_classes
async def test_m8_s3_upload_must_return_201(owner, blob_server, cls, status):
    blob_server.upload_reply = _presigned_upload_reply()
    blob_server.s3_status = status
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError, match="expected HTTP 201"):
        await call(space.upload_plaintext_blob(REAL))
    assert len(blob_server.s3_posts) == 1
    assert blob_server.completions == []


@pytest.mark.parametrize("status", [409, 500])
@both_classes
async def test_m8_completion_errors_are_not_success(owner, blob_server, cls, status):
    blob_server.upload_reply = _presigned_upload_reply()
    blob_server.completion_status = status
    blob_server.completion_reply = {"detail": "completion failed"}
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError, match="Failed to complete"):
        await call(space.upload_plaintext_blob(REAL))
    assert len(blob_server.s3_posts) == 1
    assert len(blob_server.completions) == 1


@pytest.mark.parametrize("reply", [
    {"blob_id": blobs.compute_blob_id(b"other"), "size": len(REAL)},
    {"blob_id": REAL_ID, "size": 1},
    {"size": len(REAL)},
    {"blob_id": REAL_ID},
    {"blob_id": REAL_ID, "size": float(len(REAL))},
    {"blob_id": REAL_ID, "size": str(len(REAL))},
    {"blob_id": REAL_ID, "size": True},
    ["not", "an", "object"],
], ids=["wrong-id", "wrong-size", "missing-id", "missing-size", "float-size", "string-size", "bool-size", "non-object"])
@both_classes
async def test_m8_completion_validates_blob_id_and_size(owner, blob_server, cls, reply):
    blob_server.upload_reply = _presigned_upload_reply()
    blob_server.completion_reply = reply
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError):
        await call(space.upload_plaintext_blob(REAL))
    assert len(blob_server.completions) == 1


@both_classes
async def test_m8_completion_rejects_malformed_json(owner, blob_server, cls):
    blob_server.upload_reply = _presigned_upload_reply()
    blob_server.completion_response = httpx.Response(200, content=b"not json")
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError, match="Failed to complete"):
        await call(space.upload_plaintext_blob(REAL))


@pytest.mark.parametrize("reply", [{}, {"blob_id": REAL_ID, "size": len(REAL)}], ids=["empty", "matching-id-size-only"])
@both_classes
async def test_m8_initiation_without_attempt_cannot_report_success(owner, blob_server, cls, reply):
    blob_server.direct_required = False
    blob_server.upload_reply = reply
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError):
        await call(space.upload_plaintext_blob(REAL))
    assert len(blob_server.attempt_initiations) == 1
    assert blob_server.initiations == []  # no direct PUT occurred
    assert blob_server.s3_posts == [] and blob_server.completions == []


@both_classes
async def test_m8_initial_attempt_conflict_is_not_success(owner, blob_server, cls):
    blob_server.upload_status = 409
    blob_server.upload_reply = {"detail": "attempt conflict"}
    space = _blob_space(blob_server, owner, cls)
    with pytest.raises(BlobError, match="Failed to upload blob"):
        await call(space.upload_plaintext_blob(REAL))
    assert blob_server.s3_posts == []
    assert blob_server.completions == []


# --- H4: cached state timestamps must not be rewritable ---------------------


class EvilServer(FakeServer):
    override = None

    def handler(self, request):
        if self.override:
            response = self.override(request)
            if response is not None:
                return response
        return super().handler(request)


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


# --- H4 / M1: more cache-integrity tests ------------------------------------


def _owner_space(owner, tmp_path, cls, server=None, db="l.db"):
    """A space with one state message and a local store, plus its server."""
    server = server or EvilServer()
    state = StateChain(owner.to_space_id())
    state.set_json("profiles/a", 1, owner)
    server.routes["topics/state/messages"] = state
    store = LocalMessageStore(tmp_path / db)
    return server, state, store, make_space(server, owner, local_store=store, cls=cls)


def _hashes(msgs):
    return [m.message_hash for m in msgs]


def _serve_by_hash(server, topic, *msgs):
    for m in msgs:
        server.routes[f"topics/{topic}/messages/{m.message_hash}"] = m


def test_h4_store_never_overwrites_a_cached_row(owner, tmp_path):
    sid = owner.to_space_id()
    store = LocalMessageStore(tmp_path / "s.db")
    m0, m1 = chain(sid, "chat", owner, 2)
    store.put_messages(sid, [m0, m1])
    store.put_message(sid, dataclasses.replace(m0, server_timestamp=10_000))
    store.put_message(sid, dataclasses.replace(m1, server_timestamp=10_001))
    assert store.get_message(sid, "chat", m0.message_hash).server_timestamp == m0.server_timestamp
    assert store.get_message(sid, "chat", m1.message_hash).server_timestamp == m1.server_timestamp
    assert store.get_head(sid, "chat") == (m1.message_hash, m1.server_timestamp)


def test_h4_store_head_only_advances_along_the_chain(owner, tmp_path):
    sid = owner.to_space_id()
    store = LocalMessageStore(tmp_path / "s.db")
    m0, m1, m2 = chain(sid, "chat", owner, 3)
    other = make_msg(sid, "chat", "chat.text", None, b"other", owner, ts=99_999)
    store.put_messages(sid, [m0, m1])
    store.put_message(sid, other)  # newest by timestamp, but doesn't link to the head
    store.put_message(sid, dataclasses.replace(m2, server_timestamp=m1.server_timestamp))  # links, not later
    assert store.get_head(sid, "chat").message_hash == m1.message_hash


def test_h4_old_cache_files_are_discarded(owner, tmp_path):
    import sqlite3

    path = tmp_path / "old.db"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE messages (message_hash TEXT PRIMARY KEY, space_id TEXT NOT NULL, topic_id TEXT NOT NULL, "
        "type TEXT NOT NULL, prev_hash TEXT, data TEXT NOT NULL, sender TEXT NOT NULL, signature TEXT NOT NULL, "
        "server_timestamp INTEGER NOT NULL)"
    )
    conn.execute("INSERT INTO messages VALUES ('M', 'S', 'state', 'p', NULL, '', 'U', 'sig', 1)")
    conn.commit()
    conn.close()
    store = LocalMessageStore(path)
    assert store.count_messages() == 0
    # Reopening a current file keeps its rows
    store.put_messages("S", chain(owner.to_space_id(), "chat", owner, 1))
    assert LocalMessageStore(path).count_messages() == 1


@both_classes
async def test_h4_cached_timestamp_rewrite_through_topic_reads_is_rejected(owner, tmp_path, cls):
    """The server re-sends a cached message with another timestamp: the row stays, and the read fails."""
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    msgs = chain(sid, "chat", owner, 2)
    server.routes["topics/chat/messages"] = msgs
    await call(space.get_messages("chat"))
    server.routes["topics/chat/messages"] = [msgs[0], dataclasses.replace(msgs[1], server_timestamp=10_000)]
    with pytest.raises(ChainError):
        await call(space.get_messages("chat"))
    assert store.get_message(sid, "chat", msgs[1].message_hash).server_timestamp == msgs[1].server_timestamp


@both_classes
async def test_h4_state_head_anchor_survives_a_restart(owner, tmp_path, cls):
    server = FakeServer()
    sid = owner.to_space_id()
    state = StateChain(sid)
    for p in ("a", "b", "c"):
        state.set_json(f"profiles/{p}", 1, owner)
    server.routes["topics/state/messages"] = state
    path = tmp_path / "l.db"
    replay = await call(make_space(server, owner, local_store=LocalMessageStore(path), cls=cls).sync_state())
    assert LocalMessageStore(path).get_head(sid, "state") == (replay.head, replay.head_timestamp)

    # Honest restart: the cached chain seeds the replay
    restarted = make_space(server, owner, local_store=LocalMessageStore(path), cls=cls)
    assert (await call(restarted.sync_state())).head == state.messages[-1].message_hash

    # The server drops the last message, adding nothing: a restarted client still notices
    rolled_back = StateChain(sid)
    rolled_back.messages = state.messages[:-1]
    server.routes["topics/state/messages"] = rolled_back
    with pytest.raises(ChainError):
        await call(make_space(server, owner, local_store=LocalMessageStore(path), cls=cls).sync_state())


@both_classes
async def test_h4_rollback_detected_in_a_warm_replay(owner, cls):
    server = FakeServer()
    state = StateChain(owner.to_space_id())
    for p in ("a", "b"):
        state.set_json(f"profiles/{p}", 1, owner)
    server.routes["topics/state/messages"] = state
    space = make_space(server, owner, cls=cls)
    await call(space.sync_state())
    await call(space.sync_state())  # nothing new is fine
    state.messages.pop()
    with pytest.raises(ChainError, match="already verified"):
        await call(space.sync_state())


@both_classes
async def test_h4_cached_state_chain_rebuilt_by_prev_hash_when_timestamps_are_tampered(owner, tmp_path, cls):
    import sqlite3

    server = FakeServer()
    sid = owner.to_space_id()
    honest = StateChain(sid)
    for p in ("a", "b", "c"):
        honest.set_json(f"profiles/{p}", 1, owner)
    server.routes["topics/state/messages"] = honest
    path = tmp_path / "l.db"
    await call(make_space(server, owner, local_store=LocalMessageStore(path), cls=cls).sync_state())

    # Tamper with the file directly: genesis now sorts last
    conn = sqlite3.connect(path)
    conn.execute("UPDATE messages SET server_timestamp = 10000 WHERE message_hash = ?", (honest.messages[0].message_hash,))
    conn.commit()
    conn.close()

    store = LocalMessageStore(path)
    rebuilt = topic_cache.cached_chain(store, sid, "state")
    assert _hashes(rebuilt) == _hashes(honest.messages)

    # A fork from genesis is still caught after a restart
    fork = StateChain(sid)
    fork.messages.append(honest.messages[0])
    fork.set_json("profiles/evil", 1, owner)
    server.routes["topics/state/messages"] = fork
    with pytest.raises(ChainError):
        await call(make_space(server, owner, local_store=store, cls=cls).sync_state())


@both_classes
async def test_h4_state_reads_come_from_the_verified_replay(owner, tmp_path, cls):
    server, state, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    state.set_json("profiles/b", 1, owner)
    await call(space.sync_state())
    stray = make_msg(sid, "state", "profiles/x", None, b"1", owner, ts=50_000)

    def evil(request):
        if request.url.path.endswith("/topics/state/messages") and request.url.params.get("limit") == "100":
            return httpx.Response(200, json={"messages": [dataclasses.asdict(stray)]})
        if request.url.path.endswith(f"/topics/state/messages/{stray.message_hash}"):
            return httpx.Response(200, json=dataclasses.asdict(stray))

    server.override = evil
    assert _hashes(await call(space.get_messages("state"))) == _hashes(state.messages)
    assert _hashes(await call(space.get_messages("state", from_timestamp=101, to_timestamp=101))) == [
        state.messages[1].message_hash
    ]
    assert _hashes(await call(space.get_messages("state", from_timestamp=200, to_timestamp=0, limit=1))) == [
        state.messages[-1].message_hash
    ]
    first = await call(space.get_message("state", state.messages[0].message_hash))
    assert first == state.messages[0]
    with pytest.raises(ChainError):
        await call(space.get_message("state", stray.message_hash))
    assert store.get_message(sid, "state", stray.message_hash) is None
    assert store.get_head(sid, "state").message_hash == state.messages[-1].message_hash


@both_classes
async def test_h4_pruned_store_keeps_its_anchor(owner, tmp_path, cls):
    server = FakeServer()
    sid = owner.to_space_id()
    seen = StateChain(sid)
    for p in ("a", "b", "c"):
        seen.set_json(f"profiles/{p}", 1, owner)
    server.routes["topics/state/messages"] = seen
    store = LocalMessageStore(tmp_path / "l.db")
    await call(make_space(server, owner, local_store=store, cls=cls).sync_state())
    store.delete_messages(sid, "state", before_timestamp=seen.messages[1].server_timestamp)
    assert store.get_head(sid, "state").message_hash == seen.messages[-1].message_hash

    rewritten = StateChain(sid)
    rewritten.messages = seen.messages[:2]
    rewritten.add("profiles/other", b"1", owner)
    server.routes["topics/state/messages"] = rewritten
    with pytest.raises(ChainError, match="seen earlier"):
        await call(make_space(server, owner, local_store=store, cls=cls).sync_state())


@both_classes
async def test_m1_topic_fork_that_drops_the_cached_head_rejected(owner, tmp_path, cls):
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    honest = chain(sid, "chat", owner, 3, start_ts=1000)
    server.routes["topics/chat/messages"] = honest
    await call(space.get_messages("chat"))

    # Only a new chain from genesis, with later timestamps
    forked = chain(sid, "chat", owner, 2, start_ts=2000, msg_type="chat.other")
    server.routes["topics/chat/messages"] = forked
    with pytest.raises(ChainError):
        await call(space.get_messages("chat"))
    # A branch off an older cached message
    branch = make_msg(sid, "chat", "chat.text", honest[0].message_hash, b"branch", owner, ts=3000)
    server.routes["topics/chat/messages"] = honest + [branch]
    with pytest.raises(ChainError):
        await call(space.get_messages("chat"))
    # The topic rolled back to an older message, with nothing new
    server.routes["topics/chat/messages"] = honest[:2]
    with pytest.raises(ChainError, match="no longer has"):
        await call(space.get_messages("chat"))
    for m in forked + [branch]:
        assert store.get_message(sid, "chat", m.message_hash) is None
    assert store.get_head(sid, "chat").message_hash == honest[-1].message_hash


@both_classes
async def test_m1_genesis_reserved_mid_chain_rejected_in_a_gap_fill(owner, tmp_path, cls):
    """The new page links back through a gap that ends at a new genesis, not at the cached head."""
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    m0 = chain(sid, "chat", owner, 1)[0]
    server.routes["topics/chat/messages"] = [m0]
    await call(space.get_messages("chat"))
    g0 = make_msg(sid, "chat", "chat.text", None, b"g0", owner, ts=2000)
    g1 = make_msg(sid, "chat", "chat.text", g0.message_hash, b"g1", owner, ts=2001)
    _serve_by_hash(server, "chat", g0)
    server.routes["topics/chat/messages"] = [g1]  # doesn't echo the head either
    with pytest.raises(ChainError, match="new chain"):
        await call(space.get_messages("chat", from_timestamp=2001))
    assert store.get_message(sid, "chat", g1.message_hash) is None


@both_classes
async def test_m1_chain_checked_when_nothing_is_cached(owner, tmp_path, cls):
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    a = chain(sid, "chat", owner, 2, start_ts=1000)
    b = chain(sid, "chat", owner, 2, start_ts=2000, msg_type="other")
    server.routes["topics/chat/messages"] = a + b  # two chains spliced together
    with pytest.raises(ChainError):
        await call(space.get_messages("chat"))
    assert store.get_head(sid, "chat") is None
    with pytest.raises(ChainError):
        await call(space.get_messages("chat", use_cache=False))


@pytest.mark.parametrize("path", ["list", "gap", "get_message", "below_tail"])
@both_classes
async def test_m1_unauthorized_messages_are_never_cached(owner, tmp_path, cls, path):
    """A message signed by a key the server made up is rejected, and nothing from the read is cached."""
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    evil = generate_keypair()
    honest = chain(sid, "chat", owner, 2, start_ts=1000)
    if path == "below_tail":
        older = make_msg(sid, "chat", "chat.text", None, b"old", evil, ts=500)
        start = make_msg(sid, "chat", "chat.text", older.message_hash, b"s", owner, ts=1000)
        server.routes["topics/chat/messages"] = [older, start]
        await call(space.get_messages("chat", from_timestamp=1000))
        with pytest.raises(UnauthorizedWriteError):
            await call(space.get_messages("chat", from_timestamp=0, to_timestamp=600))
        assert store.get_message(sid, "chat", older.message_hash) is None
        return
    server.routes["topics/chat/messages"] = honest
    await call(space.get_messages("chat"))
    bad = make_msg(sid, "chat", "chat.text", honest[-1].message_hash, b"bad", evil, ts=2000)
    after = make_msg(sid, "chat", "chat.text", bad.message_hash, b"after", owner, ts=2001)
    if path == "list":
        server.routes["topics/chat/messages"] = honest + [bad, after]
    elif path == "gap":
        server.routes["topics/chat/messages"] = [after]
        _serve_by_hash(server, "chat", bad)
    else:
        _serve_by_hash(server, "chat", bad)
    with pytest.raises(UnauthorizedWriteError):
        if path == "get_message":
            await call(space.get_message("chat", bad.message_hash))
        else:
            await call(space.get_messages("chat", from_timestamp=2001 if path == "gap" else None))
    for m in (bad, after):
        assert store.get_message(sid, "chat", m.message_hash) is None
    assert store.get_head(sid, "chat").message_hash == honest[-1].message_hash


@pytest.mark.parametrize("where", ["uncached", "cached", "gap"])
@both_classes
async def test_m1_decreasing_timestamps_rejected(owner, tmp_path, cls, where):
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    m0 = make_msg(sid, "chat", "chat.text", None, b"0", owner, ts=1000)
    if where == "uncached":
        m1 = make_msg(sid, "chat", "chat.text", m0.message_hash, b"1", owner, ts=900)
        server.routes["topics/chat/messages"] = [m0, m1]
        with pytest.raises(ChainError):
            await call(space.get_messages("chat", use_cache=False))
        with pytest.raises(ChainError):
            await call(space.get_messages("chat"))
        return
    server.routes["topics/chat/messages"] = [m0]
    await call(space.get_messages("chat"))
    if where == "cached":
        m1 = make_msg(sid, "chat", "chat.text", m0.message_hash, b"1", owner, ts=999)
        # Served whatever the range: m1 links to the head but is earlier
        server.routes["topics/chat/messages"] = {"messages": [dataclasses.asdict(m) for m in (m0, m1)]}
        with pytest.raises(ChainError):
            await call(space.get_messages("chat"))
    else:
        m1 = make_msg(sid, "chat", "chat.text", m0.message_hash, b"1", owner, ts=3000)
        m2 = make_msg(sid, "chat", "chat.text", m1.message_hash, b"2", owner, ts=2000)
        server.routes["topics/chat/messages"] = [m2]
        _serve_by_hash(server, "chat", m1)
        with pytest.raises(ChainError, match="isn't later"):
            await call(space.get_messages("chat", from_timestamp=2000))
    assert store.get_head(sid, "chat").message_hash == m0.message_hash


@both_classes
async def test_m1_messages_outside_the_requested_range_rejected(owner, tmp_path, cls):
    server, _, _, space = _owner_space(owner, tmp_path, cls)
    msgs = chain(owner.to_space_id(), "chat", owner, 3, start_ts=1000)
    server.routes["topics/chat/messages"] = {"messages": [dataclasses.asdict(m) for m in msgs]}  # ignores the range
    with pytest.raises(ChainError, match="outside"):
        await call(space.get_messages("chat", from_timestamp=1001, use_cache=False))


@both_classes
async def test_m1_honest_reads_and_restarts_still_work(owner, tmp_path, cls):
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    msgs = chain(sid, "chat", owner, 6, start_ts=1000)
    server.routes["topics/chat/messages"] = msgs[:3]
    assert _hashes(await call(space.get_messages("chat"))) == _hashes(msgs[:3])
    assert _hashes(await call(space.get_messages("chat"))) == _hashes(msgs[:3])  # nothing new
    server.routes["topics/chat/messages"] = msgs[:4]
    assert _hashes(await call(space.get_messages("chat"))) == _hashes(msgs[:4])
    # Cached range: no server needed
    server.routes.pop("topics/chat/messages")
    assert _hashes(await call(space.get_messages("chat", from_timestamp=1001, to_timestamp=1002))) == _hashes(msgs[1:3])

    # Restart with the same store file; the server has two more, and the list skips one (filled by hash)
    server.routes["topics/chat/messages"] = [msgs[5]]
    _serve_by_hash(server, "chat", msgs[4])
    restarted = make_space(server, owner, local_store=LocalMessageStore(tmp_path / "l.db"), cls=cls)
    got = await call(restarted.get_messages("chat", from_timestamp=1005))
    assert _hashes(got) == [msgs[5].message_hash]
    assert store.get_head(sid, "chat").message_hash == msgs[5].message_hash
    assert store.get_message(sid, "chat", msgs[4].message_hash) is not None


@both_classes
async def test_m1_history_below_the_cache(owner, tmp_path, cls):
    """Older messages are cached only when they link to the oldest cached one."""
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    msgs = chain(sid, "chat", owner, 6, start_ts=1000)
    server.routes["topics/chat/messages"] = msgs
    _serve_by_hash(server, "chat", *msgs)
    await call(space.get_messages("chat", from_timestamp=1003))
    # Not linked to the oldest cached message (m2 is missing): returned, not cached
    assert _hashes(await call(space.get_messages("chat", from_timestamp=1000, to_timestamp=1001))) == _hashes(msgs[:2])
    assert store.get_message(sid, "chat", msgs[0].message_hash) is None
    # Linked: cached
    assert _hashes(await call(space.get_messages("chat", from_timestamp=1002, to_timestamp=1002))) == _hashes(msgs[2:3])
    assert store.get_message(sid, "chat", msgs[2].message_hash) is not None
    assert store.get_head(sid, "chat").message_hash == msgs[-1].message_hash
    # Inside the cached span there's nothing more to fetch
    server.routes.pop("topics/chat/messages")
    assert await call(space.get_messages("chat", from_timestamp=1004, to_timestamp=1004)) == [msgs[4]]


@both_classes
async def test_m1_get_message_proven_reads_anchor_space_without_durable_head(owner, tmp_path, cls):
    server, _, store, space = _owner_space(owner, tmp_path, cls)
    sid = owner.to_space_id()
    m0, m1, m2 = chain(sid, "chat", owner, 3)
    _serve_by_hash(server, "chat", m0, m1, m2)

    await call(space.get_message("chat", m1.message_hash))
    assert space._stream_state.heads["chat"].message_hash == m1.message_hash
    assert store.get_head(sid, "chat") is None
    await call(space.get_message("chat", m0.message_hash))
    assert space._stream_state.heads["chat"].message_hash == m1.message_hash
    await call(space.get_message("chat", m2.message_hash))
    assert space._stream_state.heads["chat"].message_hash == m2.message_hash
    await call(space.get_message("chat", m1.message_hash))

    # Older replays do not move back, and a Space-only anchor never invents a
    # durable head from an arbitrary midchain segment.
    assert space._stream_state.heads["chat"].message_hash == m2.message_hash
    assert store.get_head(sid, "chat") is None
    for msg in (m0, m1, m2):
        assert store.get_message(sid, "chat", msg.message_hash) is None


# --- streams ----------------------------------------------------------------


def _fake_stream(monkeypatch, msgs):
    from reeeductio.client import AsyncSpace

    async def fake_stream(self, include_pings=False):
        for m in msgs:
            yield dataclasses.asdict(m)

    monkeypatch.setattr(AsyncSpace, "stream", fake_stream)


async def _drain(space):
    got = []
    try:
        async for m in space.stream_messages():
            got.append(m.message_hash)
    except ReeeductioError as e:
        return got, e
    return got, None


@pytest.mark.parametrize("with_store", [True, False], ids=["store", "no-store"])
@pytest.mark.asyncio
async def test_m1_stream_rejects_genesis_mid_chain(owner, tmp_path, monkeypatch, with_store):
    from reeeductio.client import AsyncSpace

    server, _, store, space = _owner_space(owner, tmp_path, AsyncSpace)
    if not with_store:
        space = make_space(server, owner, cls=AsyncSpace)
    sid = owner.to_space_id()
    m0, m1 = chain(sid, "chat", owner, 2)
    fork = make_msg(sid, "chat", "chat.text", None, b"fork", owner, ts=5000)
    if with_store:
        server.routes["topics/chat/messages"] = [m0, m1]
        await space.get_messages("chat")
        _fake_stream(monkeypatch, [fork])
    else:
        _fake_stream(monkeypatch, [m0, m1, fork])
    got, err = await _drain(space)
    assert isinstance(err, ChainError)
    assert got == ([] if with_store else _hashes([m0, m1]))
    assert store.get_message(sid, "chat", fork.message_hash) is None


@pytest.mark.asyncio
async def test_m1_stream_rejects_decreasing_timestamps_and_unauthorized(owner, tmp_path, monkeypatch):
    from reeeductio.client import AsyncSpace

    server, _, store, space = _owner_space(owner, tmp_path, AsyncSpace)
    sid = owner.to_space_id()
    m0 = make_msg(sid, "chat", "chat.text", None, b"0", owner, ts=1000)
    server.routes["topics/chat/messages"] = [m0]
    await space.get_messages("chat")

    early = make_msg(sid, "chat", "chat.text", m0.message_hash, b"early", owner, ts=999)
    _fake_stream(monkeypatch, [early])
    got, err = await _drain(space)
    assert isinstance(err, ChainError) and got == []

    bad = make_msg(sid, "chat", "chat.text", m0.message_hash, b"bad", generate_keypair(), ts=2000)
    _fake_stream(monkeypatch, [bad])
    got, err = await _drain(space)
    assert isinstance(err, UnauthorizedWriteError) and got == []

    # A gap message from an unauthorized sender: nothing is cached
    after = make_msg(sid, "chat", "chat.text", bad.message_hash, b"after", owner, ts=2001)
    _serve_by_hash(server, "chat", bad)
    _fake_stream(monkeypatch, [after])
    got, err = await _drain(space)
    assert isinstance(err, UnauthorizedWriteError) and got == []
    for m in (early, bad, after):
        assert store.get_message(sid, "chat", m.message_hash) is None
    assert store.get_head(sid, "chat").message_hash == m0.message_hash


@pytest.mark.asyncio
async def test_m1_stream_fills_gaps_and_caches_honest_messages(owner, tmp_path, monkeypatch):
    from reeeductio.client import AsyncSpace

    server, state, store, space = _owner_space(owner, tmp_path, AsyncSpace)
    sid = owner.to_space_id()
    m0, m1, m2, m3 = chain(sid, "chat", owner, 4)
    server.routes["topics/chat/messages"] = [m0]
    await space.get_messages("chat")
    _serve_by_hash(server, "chat", m1)
    state.set_json("profiles/b", 1, owner)
    state.messages[-1].server_timestamp = 2000  # later than every live chat arrival
    _fake_stream(monkeypatch, [m2, m2, m3, state.messages[-1]])
    got, err = await _drain(space)
    assert err is None
    assert got == _hashes([m1, m2, m2, m3, state.messages[-1]])
    assert store.get_head(sid, "chat").message_hash == m3.message_hash
    # Streamed state is committed through the verified sync_state candidate/cache path.
    assert store.get_head(sid, "state").message_hash == state.messages[-1].message_hash


# ============================================================================
# L15: capability grants count the grantor's roles (and blobs need capabilities)
# ============================================================================

from reeeductio import authz  # noqa: E402

from .test_h6_shared_scenarios import Runner  # noqa: E402

_GRANT = {"op": "create", "path": "state/auth/users/{any}/rights/{...}"}
_CHAT = {"op": "write", "path": "topics/chat/{...}"}
_TOOLS = {"op": "create", "path": "state/auth/tools/{...}"}


def _role_granter(runner: Runner, user: str, expires_at: int | None = None) -> str:
    grant = {"user_id": f"<{user}>", "role_id": "granter"}
    if expires_at is not None:
        grant["expires_at"] = expires_at
    return runner.run_step(
        {"do": "state", "by": "owner", "path": f"auth/users/<{user}>/roles/granter", "value": grant}
    )


def _setup_l15(principals: dict[str, str]) -> Runner:
    runner = Runner(principals)
    for cap_id, cap in (("grant", _GRANT), ("chat", _CHAT), ("tools", _TOOLS)):
        assert runner.write("owner", f"auth/roles/granter/rights/{cap_id}", cap) == "accept"
    for name, kind in principals.items():
        if kind == "user":
            runner.run_step({"do": "user", "name": name, "rights": {}})
    return runner


def test_l15_capability_grant_counts_the_grantors_roles():
    r = _setup_l15({"alice": "user", "bob": "user"})
    bob = r.ids["bob"]
    assert r.write("alice", f"auth/users/{bob}/rights/chat", _CHAT) == "reject"
    assert _role_granter(r, "alice") == "accept"
    assert r.write("alice", f"auth/users/{bob}/rights/chat", _CHAT) == "accept"
    assert r.write("alice", f"auth/users/{bob}/rights/god", {"op": "write", "path": "{...}"}) == "reject"
    # Expiry is judged at the time of the grant (the message's server_timestamp)
    assert _role_granter(r, "alice", expires_at=r.ts + 3) == "accept"
    assert r.write("alice", f"auth/users/{bob}/rights/c2", _CHAT) == "accept"  # ts + 1
    r.ts += 5
    assert r.write("alice", f"auth/users/{bob}/rights/c3", _CHAT) == "reject"


def test_l15_tool_grant_counts_the_creators_roles():
    r = _setup_l15({"alice": "user", "bob": "user", "t": "tool"})
    assert _role_granter(r, "alice") == "accept"
    r.run_step({"do": "tool", "name": "t", "by": "alice", "rights": {"grant": _GRANT}})
    bob = r.ids["bob"]
    assert r.write("t", f"auth/users/{bob}/rights/chat", _CHAT) == "accept"
    assert r.write("t", f"auth/users/{bob}/rights/god", {"op": "write", "path": "{...}"}) == "reject"
    assert r.write("owner", f"auth/users/{r.ids['alice']}/roles/granter", None) == "accept"
    assert r.write("t", f"auth/users/{bob}/rights/c2", _CHAT) == "reject"


def test_blobs_need_a_capability_for_users_and_tools():
    """Client model of the blob rule: plain check_permission on blobs/{id}, E(T) for tools."""
    r = Runner({"alice": "user", "t": "tool"})
    r.run_step({"do": "user", "name": "alice", "rights": {"tools": _TOOLS}})
    r.run_step({"do": "tool", "name": "t", "by": "alice", "rights": {}})
    alice, t = r.ids["alice"], r.ids["t"]
    assert r.write("owner", f"auth/tools/{t}/rights/b", {"op": "create", "path": "blobs/{...}"}) == "accept"

    def can(who):
        return authz.check_permission(r.view, r.space_id, who, "create", "blobs/B1", r.ts)

    assert not can(alice) and not can(t)
    assert r.write("owner", "auth/roles/user/rights/blobs", {"op": "create", "path": "blobs/{any}"}) == "accept"
    assert r.write("owner", f"auth/users/{alice}/roles/user", {"user_id": alice, "role_id": "user"}) == "accept"
    assert can(alice) and can(t)


# --- M9: removal disables; only "enabled": true is active -------------------


@pytest.mark.parametrize(
    "record",
    [{"enabled": False}, {}, {"enabled": "true"}, {"enabled": 1}, {"enabled": None}],
    ids=["false", "missing", "string", "one", "null"],
)
@both_classes
async def test_m9_disabled_user_cannot_write(owner, cls, record):
    """The replay rejects any write by a user whose registration isn't "enabled": true."""
    server, state = _state_server(owner)
    alice = generate_keypair()
    a = alice.to_user_id()
    state.register(owner, alice, {"p": {"op": "write", "path": "state/profiles/{self}"}})
    state.set_json(f"profiles/{a}", 1, alice)
    state.set_json(f"auth/users/{a}", {"user_id": a, **record}, owner)
    await call(make_space(server, owner, cls=cls).sync_state())
    state.set_json(f"profiles/{a}", 2, alice)
    with pytest.raises(UnauthorizedWriteError, match="active member"):
        await call(make_space(server, owner, cls=cls).sync_state())


def _invitation(state, owner):
    inv = generate_keypair()
    t = inv.to_tool_id()
    state.set_json(f"auth/tools/{t}", {"tool_id": t, "enabled": True}, owner)
    state.set_json(f"auth/tools/{t}/rights/add", {"op": "create", "path": "state/auth/users/{any}"}, owner)
    state.set_json(f"auth/tools/{t}/rights/role", {"op": "create", "path": "state/auth/users/{any}/roles/user"}, owner)
    return inv


@both_classes
async def test_m9_invitation_cannot_re_enable_a_disabled_user(owner, cls):
    server, state = _state_server(owner)
    inv = _invitation(state, owner)
    bob = generate_keypair()
    b = bob.to_user_id()
    state.set_json(f"auth/users/{b}", {"user_id": b, "enabled": True}, inv, as_tool=True)
    state.set_json(f"auth/users/{b}", {"user_id": b, "enabled": False}, owner)
    await call(make_space(server, owner, cls=cls).sync_state())
    # Re-enabling is a modify, which the invitation (create only) can't do
    state.set_json(f"auth/users/{b}", {"user_id": b, "enabled": True}, inv, as_tool=True)
    with pytest.raises(UnauthorizedWriteError, match="no modify permission"):
        await call(make_space(server, owner, cls=cls).sync_state())


@both_classes
async def test_m9_delete_then_re_create_is_accepted(owner, cls):
    """The accepted risk: a deleted registration can be re-created with create rights."""
    server, state = _state_server(owner)
    inv = _invitation(state, owner)
    bob = generate_keypair()
    b = bob.to_user_id()
    state.set_json(f"auth/users/{b}", {"user_id": b, "enabled": True}, inv, as_tool=True)
    state.add(f"auth/users/{b}", b"", owner)
    state.set_json(f"auth/users/{b}", {"user_id": b, "enabled": True}, inv, as_tool=True)
    replay = await call(make_space(server, owner, cls=cls).sync_state())
    assert authz.is_active_member(replay.view(), owner.to_space_id(), b)


class _RecordingState:
    """Records the state writes an SDK helper makes, and serves a fixed state for sync_state."""

    def __init__(self, space, entries: dict[str, object]):
        from reeeductio.models import Message

        self.log: list[tuple] = []
        self.entries = {
            path: Message(message_hash=path, topic_id="state", type=path, prev_hash=None, state_head=None,
                          data=base64.b64encode(json.dumps(v).encode()).decode(), sender="U", signature="",
                          server_timestamp=1)
            for path, v in entries.items()
        }
        is_async = isinstance(space, AsyncSpace)
        recorder = self

        class _View:
            def list(self, prefix):
                return [recorder.entries[p] for p in sorted(recorder.entries) if p.startswith(prefix)]

        class _Replay:
            def view(self):
                return _View()

        def set_state(path, data, prev_hash=None):
            self.log.append(("set", path, json.loads(data) if data else ""))
            return "created"

        def sync():
            self.log.append(("sync",))
            return _Replay()

        if is_async:
            async def aset(path, data, prev_hash=None):
                return set_state(path, data, prev_hash)

            async def async_sync():
                return sync()

            space.set_plaintext_state, space.sync_state = aset, async_sync
        else:
            space.set_plaintext_state, space.sync_state = set_state, sync


@both_classes
async def test_m9_sdk_helpers_write_enabled_true(owner, cls):
    space = make_space(FakeServer(), owner, cls=cls)
    rec = _RecordingState(space, {})
    u, t = generate_keypair().to_user_id(), generate_keypair().to_tool_id()
    await call(space.add_user(u, description="d"))
    await call(space.create_tool(t))
    await call(space.create_invitation())
    registrations = [entry for entry in rec.log if entry[0] == "set" and entry[1].count("/") == 2]
    assert [r[1].split("/")[1] for r in registrations] == ["users", "tools", "tools"]
    assert all(r[2]["enabled"] is True for r in registrations)


@pytest.mark.parametrize("purge", [False, True], ids=["disable", "purge"])
@both_classes
async def test_m9_remove_user_disables_first_then_purges(owner, cls, purge):
    space = make_space(FakeServer(), owner, cls=cls)
    a = generate_keypair().to_user_id()
    rec = _RecordingState(space, {
        f"auth/users/{a}": {"user_id": a, "enabled": True},
        f"auth/users/{a}/rights/chat": {"op": "write", "path": "topics/chat/{...}"},
        f"auth/users/{a}/roles/user": {"user_id": a, "role_id": "user"},
        "auth/users/Uother/rights/chat": {"op": "write", "path": "topics/chat/{...}"},
    })
    assert await call(space.remove_user(a, purge=purge)) == "created"
    expected = [("set", f"auth/users/{a}", {"user_id": a, "enabled": False})]
    if purge:
        expected += [
            ("sync",),
            ("set", f"auth/users/{a}/rights/chat", ""),
            ("set", f"auth/users/{a}/roles/user", ""),
        ]
    assert rec.log == expected


@pytest.mark.parametrize("purge", [False, True], ids=["disable", "purge"])
@both_classes
async def test_m9_remove_tool_disables_first_then_purges(owner, cls, purge):
    space = make_space(FakeServer(), owner, cls=cls)
    t = generate_keypair().to_tool_id()
    rec = _RecordingState(space, {f"auth/tools/{t}/rights/add": {"op": "create", "path": "state/auth/users/{any}"}})
    await call(space.remove_tool(t, purge=purge))
    expected = [("set", f"auth/tools/{t}", {"tool_id": t, "enabled": False})]
    if purge:
        expected += [("sync",), ("set", f"auth/tools/{t}/rights/add", "")]
    assert rec.log == expected


@both_classes
async def test_m4_invitation_defaults_to_two_writes_and_24_hours(owner, cls):
    space = make_space(FakeServer(), owner, cls=cls)
    rec = _RecordingState(space, {})
    before = int(time.time() * 1000)

    invite = await call(space.create_invitation())

    after = int(time.time() * 1000)
    operation, path, tool = rec.log[0]
    assert operation == "set"
    assert path == f"auth/tools/{invite.to_tool_id()}"
    assert tool["use_limit"] == 2
    assert before + 86_400_000 <= tool["expires_at"] <= after + 86_400_000


@both_classes
async def test_m4_invitation_accepts_a_user_budget_and_absolute_expiry(owner, cls):
    space = make_space(FakeServer(), owner, cls=cls)
    rec = _RecordingState(space, {})

    await call(space.create_invitation(max_users=3, expires_at=1_800_000_000_000))

    assert rec.log[0][2]["use_limit"] == 6
    assert rec.log[0][2]["expires_at"] == 1_800_000_000_000


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_users": -1},
        {"max_users": 1.5},
        {"max_users": True},
        {"max_users": 2**52},
        {"max_users": 2**53},
        {"expires_at": float("nan")},
        {"expires_at": float("inf")},
        {"expires_at": True},
        {"expires_at": "tomorrow"},
    ],
)
@both_classes
async def test_m4_invitation_rejects_invalid_options_before_writing(owner, cls, kwargs):
    space = make_space(FakeServer(), owner, cls=cls)
    rec = _RecordingState(space, {})

    with pytest.raises(ValidationError):
        await call(space.create_invitation(**kwargs))
    assert rec.log == []


@both_classes
async def test_m4_create_tool_preserves_zero_limit_and_absolute_expiry(owner, cls):
    space = make_space(FakeServer(), owner, cls=cls)
    rec = _RecordingState(space, {})
    tool_id = generate_keypair().to_tool_id()

    await call(space.create_tool(tool_id, use_limit=0, expires_at=1_800_000_000_000))

    assert rec.log == [
        (
            "set",
            f"auth/tools/{tool_id}",
            {
                "tool_id": tool_id,
                "enabled": True,
                "use_limit": 0,
                "expires_at": 1_800_000_000_000,
            },
        )
    ]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"use_limit": -1},
        {"use_limit": True},
        {"expires_at": float("nan")},
        {"expires_at": 10**1000},
    ],
)
@both_classes
async def test_m4_create_tool_rejects_invalid_options_before_writing(owner, cls, kwargs):
    space = make_space(FakeServer(), owner, cls=cls)
    rec = _RecordingState(space, {})

    with pytest.raises(ValidationError):
        await call(space.create_tool(generate_keypair().to_tool_id(), **kwargs))
    assert rec.log == []
