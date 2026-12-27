"""Verified data-write head providers, explicit CAS, and omission regressions."""

import dataclasses
import json

import httpx
import pytest

from reeeductio import (
    APPEND,
    ChainConflictError,
    ChainError,
    StateHeadConflictError,
    ValidationError,
    kvdata,
)
from reeeductio.client import MAX_APPEND_ATTEMPTS, AsyncSpace
from reeeductio.crypto import generate_keypair
from reeeductio.messages import verify_message
from reeeductio.models import DataEntry, Message
from reeeductio.replay import authorize_data_entry, authorize_message

from .parity import both_classes, call
from .test_message_verification import (  # noqa: F401
    FakeServer,
    StateChain,
    _patch_clients,
    make_msg,
    make_space,
    select_messages,
)

NULL_HASH = "MNr1AUDEsZQXLg2-zL1rLUTmASkxo9jSLQfPhUte8zUY"
WRONG_ID_TYPE = "UAOhB7_zzhC-HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4"
MALFORMED_ANCHORS = ["", "not-a-id", 123, [], NULL_HASH + "=", WRONG_ID_TYPE]
BASE_URL = "http://fake-backend"


@pytest.fixture
def owner():
    return generate_keypair()


def client_for(cls, handler):
    client_cls = httpx.AsyncClient if cls is AsyncSpace else httpx.Client
    return client_cls(base_url=BASE_URL, transport=httpx.MockTransport(handler))


def write_for(client, owner, cls, **kwargs):
    function = kvdata.set_data_async if cls is AsyncSpace else kvdata.set_data
    return function(
        client=client,
        space_id=owner.to_space_id(),
        path="notes/a",
        data=b"hello",
        signed_by=owner.to_user_id(),
        private_key=owner.private_key,
        **kwargs,
    )


@both_classes
async def test_omission_and_conflicting_head_specs_fail_before_io(owner, cls):
    requests = []
    provider_calls = []

    def handler(request):
        requests.append(request)
        return httpx.Response(500)

    def provider():
        provider_calls.append(True)
        return None

    client = client_for(cls, handler)
    with pytest.raises(ValidationError, match="head_provider is required"):
        await call(write_for(client, owner, cls))
    with pytest.raises(ValidationError, match="canonical typed message identifier"):
        await call(write_for(client, owner, cls, state_head=123))
    with pytest.raises(ValidationError, match="mutually exclusive"):
        await call(write_for(client, owner, cls, state_head=None, head_provider=provider))
    with pytest.raises(ValidationError, match="mutually exclusive"):
        await call(write_for(client, owner, cls, state_head=NULL_HASH, head_provider=provider))
    with pytest.raises(ValidationError, match="callable"):
        await call(write_for(client, owner, cls, head_provider=object()))

    assert requests == []
    assert provider_calls == []


@both_classes
@pytest.mark.parametrize("anchor", MALFORMED_ANCHORS)
async def test_malformed_explicit_anchor_fails_before_signing_or_http(owner, monkeypatch, cls, anchor):
    requests = []
    signature_calls = []

    def handler(request):
        requests.append(request)
        return httpx.Response(500)

    def signature_spy(*args, **kwargs):
        signature_calls.append(True)
        return b"\x00" * 64

    monkeypatch.setattr(kvdata, "compute_data_signature", signature_spy)
    client = client_for(cls, handler)
    with pytest.raises(ValidationError, match="canonical typed message identifier"):
        await call(write_for(client, owner, cls, state_head=anchor))
    assert requests == []
    assert signature_calls == []


@both_classes
@pytest.mark.parametrize("anchor", MALFORMED_ANCHORS)
async def test_malformed_provider_result_fails_before_signing_or_http(owner, monkeypatch, cls, anchor):
    requests = []
    signature_calls = []
    provider_calls = []

    def handler(request):
        requests.append(request)
        return httpx.Response(500)

    def signature_spy(*args, **kwargs):
        signature_calls.append(True)
        return b"\x00" * 64

    if cls is AsyncSpace:
        async def provider():
            provider_calls.append(True)
            return anchor
    else:
        def provider():
            provider_calls.append(True)
            return anchor

    monkeypatch.setattr(kvdata, "compute_data_signature", signature_spy)
    client = client_for(cls, handler)
    with pytest.raises(ValidationError, match="canonical typed message identifier"):
        await call(write_for(client, owner, cls, head_provider=provider))
    assert provider_calls == [True]
    assert requests == []
    assert signature_calls == []


@both_classes
@pytest.mark.parametrize("anchor", [None, NULL_HASH], ids=["null", "hash"])
@pytest.mark.parametrize("status", [200, 409])
async def test_explicit_anchor_is_exactly_one_attempt_cas(owner, monkeypatch, cls, anchor, status):
    puts = []

    def handler(request):
        body = json.loads(request.content)
        puts.append(body)
        if status == 409:
            return httpx.Response(409, json={"detail": "State head conflict"})
        return httpx.Response(200, json={"signed_at": body["signed_at"]})

    def insecure_fetch(*args, **kwargs):
        raise AssertionError("server head fetch must not be used")

    monkeypatch.setattr(kvdata, "fetch_state_head", insecure_fetch)
    monkeypatch.setattr(kvdata, "fetch_state_head_async", insecure_fetch)
    client = client_for(cls, handler)
    if status == 409:
        with pytest.raises(StateHeadConflictError) as exc:
            await call(write_for(client, owner, cls, state_head=anchor))
        assert isinstance(exc.value, ChainConflictError)
    else:
        await call(write_for(client, owner, cls, state_head=anchor))

    assert len(puts) == 1
    assert puts[0]["state_head"] == anchor


@both_classes
@pytest.mark.parametrize("status,expected_attempts", [(409, 4), (500, 1)])
async def test_provider_retry_limit_and_non_conflict_errors(
    owner, monkeypatch, cls, status, expected_attempts
):
    puts = []
    provider_calls = []

    def handler(request):
        puts.append(json.loads(request.content))
        if status == 409:
            return httpx.Response(409, json={"detail": "State head conflict"})
        return httpx.Response(500, json={"detail": "no permission"})

    if cls is AsyncSpace:
        async def provider():
            provider_calls.append(True)
            return None
    else:
        def provider():
            provider_calls.append(True)
            return None

    monkeypatch.setattr(kvdata, "_head_backoff_seconds", lambda attempt: 0)
    client = client_for(cls, handler)
    expected_error = StateHeadConflictError if status == 409 else ValidationError
    with pytest.raises(expected_error):
        await call(write_for(client, owner, cls, head_provider=provider))

    assert len(puts) == expected_attempts
    assert len(provider_calls) == expected_attempts


@both_classes
@pytest.mark.parametrize("automatic", [True, False], ids=["automatic", "explicit-cas"])
@pytest.mark.parametrize(
    "detail,expected_type",
    [
        pytest.param("State head conflict", StateHeadConflictError, id="state-head"),
        pytest.param(
            "State head conflict: entry is anchored to old, current state head is new",
            StateHeadConflictError,
            id="state-head-detail",
        ),
        pytest.param("Data path conflict", ChainConflictError, id="data-path"),
        pytest.param("Data replay conflict", ChainConflictError, id="data-replay"),
        pytest.param("Data operation conflict", ChainConflictError, id="data-operation"),
        pytest.param(
            "Data path conflict: State head conflict was not the cause",
            ChainConflictError,
            id="misleading-nested-detail",
        ),
        pytest.param("State head conflictish", ChainConflictError, id="similar-prefix"),
    ],
)
async def test_data_409_detail_classification_and_attempts(
    owner, monkeypatch, cls, automatic, detail, expected_type
):
    puts = []
    provider_calls = []

    def handler(request):
        puts.append(json.loads(request.content))
        return httpx.Response(409, json={"detail": detail})

    if cls is AsyncSpace:
        async def provider():
            provider_calls.append(True)
            return None
    else:
        def provider():
            provider_calls.append(True)
            return None

    monkeypatch.setattr(kvdata, "_head_backoff_seconds", lambda attempt: 0)
    client = client_for(cls, handler)
    kwargs = {"head_provider": provider} if automatic else {"state_head": None}

    with pytest.raises(ChainConflictError) as exc:
        await call(write_for(client, owner, cls, **kwargs))

    assert type(exc.value) is expected_type
    expected_attempts = kvdata.MAX_STATE_HEAD_ATTEMPTS if automatic else 1
    assert len(puts) == expected_attempts
    assert len(provider_calls) == (expected_attempts if automatic else 0)


@both_classes
async def test_high_level_write_never_selects_malicious_forked_head(owner, monkeypatch, cls):
    sid = owner.to_space_id()
    fork = make_msg(
        sid, "state", "profiles/evil", NULL_HASH, b"evil", owner,
        ts=100, state_head=NULL_HASH,
    )
    puts = []

    def handler(request):
        if request.method == "PUT":
            puts.append(request)
            return httpx.Response(200, json={"signed_at": 1})
        return httpx.Response(
            200,
            json={"messages": [dataclasses.asdict(fork)], "has_more": False},
        )

    def insecure_fetch(*args, **kwargs):
        raise AssertionError("insecure server head fetch used")

    monkeypatch.setattr(kvdata, "fetch_state_head", insecure_fetch)
    monkeypatch.setattr(kvdata, "fetch_state_head_async", insecure_fetch)
    server = FakeServer()
    server.handler = handler
    space = make_space(server, owner, cls=cls)

    with pytest.raises(ChainError):
        await call(space.set_plaintext_data("notes/a", b"hello"))
    assert puts == []


@both_classes
@pytest.mark.parametrize("offered_kind", ["UNKNOWN", "FORKED", "HISTORICAL"])
async def test_high_level_write_ignores_validly_signed_reverse_head(
    owner, monkeypatch, cls, offered_kind
):
    sid = owner.to_space_id()
    state = StateChain(sid)
    first = state.set_json("profiles/a", 1, owner)
    honest = state.set_json("profiles/b", 2, owner)
    honest_head = honest.message_hash
    if offered_kind == "HISTORICAL":
        offered = first
    elif offered_kind == "UNKNOWN":
        offered = make_msg(
            sid, "state", "profiles/unknown", honest_head, b"unknown", owner,
            ts=honest.server_timestamp + 1000,
        )
    else:
        offered = make_msg(
            sid, "state", "profiles/fork", first.message_hash, b"fork", owner,
            ts=first.server_timestamp + 1,
        )
    verify_message(sid, offered, topic_id="state")

    puts = []
    stored = {}
    reverse_requests = 0
    sync_requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal reverse_requests, sync_requests
        parts = request.url.path.strip("/").split("/", 3)
        assert parts[0] == "spaces" and parts[1] == sid
        if request.method == "PUT":
            assert parts[2] == "data" and parts[3] == "notes/a"
            body = json.loads(request.content)
            puts.append(body)
            stored.update(body)
            return httpx.Response(200, json={"signed_at": body["signed_at"]})

        # Separate the removed reverse-head route from honest forward sync.
        assert request.method == "GET" and parts[2] == "topics" and parts[3] == "state/messages"
        from_timestamp = request.url.params.get("from")
        to_timestamp = request.url.params.get("to")
        if (
            from_timestamp is not None
            and to_timestamp is not None
            and int(from_timestamp) > int(to_timestamp)
        ):
            reverse_requests += 1
            return httpx.Response(
                200, json={"messages": [dataclasses.asdict(offered)], "has_more": False}
            )
        sync_requests += 1
        selected = select_messages(state.messages, request.url.params)
        return httpx.Response(
            200,
            json={"messages": [dataclasses.asdict(m) for m in selected], "has_more": False},
        )

    def insecure_fetch(*args, **kwargs):
        raise AssertionError("insecure server head fetch used")

    monkeypatch.setattr(kvdata, "fetch_state_head", insecure_fetch)
    monkeypatch.setattr(kvdata, "fetch_state_head_async", insecure_fetch)
    server = FakeServer()
    server.handler = handler
    space = make_space(server, owner, cls=cls)

    result = await call(space.set_plaintext_data("notes/a", b"hello"))

    assert result == stored["signed_at"]
    assert reverse_requests == 0
    assert sync_requests == 1
    assert len(puts) == 1
    assert stored["state_head"] == honest_head
    assert stored["state_head"] != offered.message_hash
    kvdata.verify_data_entry(sid, "notes/a", DataEntry(**stored))
    replay = await call(space.sync_state())
    assert replay.head == honest_head
    authorize_data_entry(
        replay, "notes/a", stored["signed_by"], stored["signed_at"], stored["state_head"]
    )


@both_classes
@pytest.mark.parametrize("offered_kind", ["UNKNOWN", "FORKED", "HISTORICAL"])
@pytest.mark.parametrize("append", [True, False], ids=["append", "explicit-cas"])
async def test_high_level_message_write_uses_only_verified_state_head(
    owner, monkeypatch, cls, offered_kind, append
):
    sid = owner.to_space_id()
    state = StateChain(sid)
    first = state.set_json("profiles/a", 1, owner)
    honest = state.set_json("profiles/b", 2, owner)
    honest_head = honest.message_hash
    if offered_kind == "HISTORICAL":
        offered = first
    elif offered_kind == "UNKNOWN":
        offered = make_msg(
            sid, "state", "profiles/unknown", honest_head, b"unknown", owner,
            ts=honest.server_timestamp + 1000,
        )
    else:
        offered = make_msg(
            sid, "state", "profiles/fork", first.message_hash, b"fork", owner,
            ts=first.server_timestamp + 1,
        )
    verify_message(sid, offered, topic_id="state")

    posts = []
    reverse_state_requests = 0
    sync_requests = 0
    topic_head_requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal reverse_state_requests, sync_requests, topic_head_requests
        parts = request.url.path.strip("/").split("/", 3)
        assert parts[0] == "spaces" and parts[1] == sid and parts[2] == "topics"
        route = parts[3]
        if request.method == "POST":
            assert route == "chat/messages"
            body = json.loads(request.content)
            posts.append(body)
            return httpx.Response(
                201, json={"message_hash": body["message_hash"], "server_timestamp": 999}
            )

        assert request.method == "GET"
        if route == "state/messages":
            from_timestamp = request.url.params.get("from")
            to_timestamp = request.url.params.get("to")
            if (
                from_timestamp is not None
                and to_timestamp is not None
                and int(from_timestamp) > int(to_timestamp)
            ):
                reverse_state_requests += 1
                selected = [offered]
            else:
                sync_requests += 1
                selected = select_messages(state.messages, request.url.params)
        else:
            assert route == "chat/messages"
            topic_head_requests += 1
            selected = []
        return httpx.Response(
            200,
            json={"messages": [dataclasses.asdict(m) for m in selected], "has_more": False},
        )

    def insecure_fetch(*args, **kwargs):
        raise AssertionError("insecure server head fetch used")

    monkeypatch.setattr(kvdata, "fetch_state_head", insecure_fetch)
    monkeypatch.setattr(kvdata, "fetch_state_head_async", insecure_fetch)
    server = FakeServer()
    server.handler = handler
    space = make_space(server, owner, cls=cls)

    result = await call(
        space.post_message("chat", "chat.text", b"hello", prev_hash=APPEND if append else None)
    )

    assert reverse_state_requests == 0
    assert sync_requests == 1
    assert topic_head_requests == (1 if append else 0)
    assert len(posts) == 1
    body = posts[0]
    assert body["prev_hash"] is None
    assert body["state_head"] == honest_head
    assert body["state_head"] != offered.message_hash
    assert result.message_hash == body["message_hash"]
    sent = Message(
        message_hash=body["message_hash"],
        topic_id="chat",
        type=body["type"],
        sender=owner.to_user_id(),
        signature=body["signature"],
        data=body["data"],
        prev_hash=body["prev_hash"],
        state_head=body["state_head"],
        server_timestamp=result.server_timestamp,
    )
    verify_message(sid, sent, topic_id="chat")
    replay = await call(space.sync_state())
    authorize_message(replay, sent)


@both_classes
async def test_state_append_rejects_unverified_reverse_head_with_retries(
    owner, monkeypatch, cls
):
    sid = owner.to_space_id()
    state = StateChain(sid)
    state.set_json("profiles/a", 1, owner)
    honest = state.set_json("profiles/b", 2, owner)
    offered = make_msg(
        sid, "state", "profiles/unknown", honest.message_hash, b"unknown", owner,
        ts=honest.server_timestamp + 1000,
    )
    verify_message(sid, offered, topic_id="state")
    posts = []
    reverse_state_requests = 0
    sync_requests = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal reverse_state_requests, sync_requests
        parts = request.url.path.strip("/").split("/", 3)
        assert parts[0] == "spaces" and parts[1] == sid and parts[2] == "topics"
        assert parts[3] == "state/messages"
        if request.method == "POST":
            posts.append(json.loads(request.content))
            body = posts[-1]
            return httpx.Response(
                201, json={"message_hash": body["message_hash"], "server_timestamp": 999}
            )

        assert request.method == "GET"
        from_timestamp = request.url.params.get("from")
        to_timestamp = request.url.params.get("to")
        if (
            from_timestamp is not None
            and to_timestamp is not None
            and int(from_timestamp) > int(to_timestamp)
        ):
            reverse_state_requests += 1
            selected = [offered]
        else:
            sync_requests += 1
            selected = select_messages(state.messages, request.url.params)
        return httpx.Response(
            200,
            json={"messages": [dataclasses.asdict(m) for m in selected], "has_more": False},
        )

    monkeypatch.setattr("reeeductio.client._append_backoff_seconds", lambda attempt: 0)
    server = FakeServer()
    server.handler = handler
    space = make_space(server, owner, cls=cls)

    with pytest.raises(StateHeadConflictError) as exc:
        await call(space.set_plaintext_state("profiles/c", "3"))

    assert isinstance(exc.value, ChainConflictError)
    assert reverse_state_requests == MAX_APPEND_ATTEMPTS
    assert sync_requests == MAX_APPEND_ATTEMPTS
    assert posts == []
    assert space._state_replay.head == honest.message_hash
