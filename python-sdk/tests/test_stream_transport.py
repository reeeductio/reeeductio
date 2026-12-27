"""Exercise the real sync WebSocket transport with only connect_sync mocked."""

import dataclasses
import json
from contextlib import contextmanager

import pytest
import websockets

import reeeductio.client as client_module
from reeeductio import Space, StreamError
from reeeductio.crypto import generate_keypair

from .test_message_verification import (  # noqa: F401
    FakeServer,
    StateChain,
    _patch_clients,
    make_msg,
    make_space,
)


class FakeWebSocket:
    def __init__(self, frames):
        self.frames = frames

    def __iter__(self):
        for frame in self.frames:
            if isinstance(frame, BaseException):
                raise frame
            yield frame


@pytest.fixture
def owner():
    return generate_keypair()


def transport_space(owner):
    server = FakeServer()
    space = make_space(server, owner, cls=Space)
    server.routes["topics/state/messages"] = StateChain(space.space_id)
    return space


def install_transport(monkeypatch, space, frames):
    monkeypatch.setattr(space.auth, "ensure_authenticated", lambda: "test-token")
    urls = []

    @contextmanager
    def fake_connect(url):
        urls.append(url)
        yield FakeWebSocket(frames)

    monkeypatch.setattr(client_module, "connect_sync", fake_connect)
    return urls


@pytest.mark.parametrize("include_pings", [False, True])
def test_sync_stream_executes_transport_messages_pings_and_malformed_frames(
    owner, monkeypatch, include_pings
):
    space = transport_space(owner)
    message = {
        "message_hash": "M-message",
        "topic_id": "chat",
        "type": "chat.text",
        "prev_hash": None,
        "state_head": "M-verified-state",
    }
    ping = {"type": "ping"}
    control = {"type": "control"}
    urls = install_transport(
        monkeypatch,
        space,
        [json.dumps(message), json.dumps(ping), "{not-json", b"\xff", json.dumps(control)],
    )

    got = list(space.stream(include_pings=include_pings))

    expected = [message, ping, control] if include_pings else [message, control]
    assert got == expected
    assert got[0]["prev_hash"] is None
    assert got[0]["state_head"] == "M-verified-state"
    assert urls == [f"{space._get_websocket_url()}?token=test-token"]


@pytest.mark.parametrize("frame", ["null", "[]", '"text"'])
def test_sync_stream_rejects_non_object_json_frames(owner, monkeypatch, frame):
    space = transport_space(owner)
    install_transport(monkeypatch, space, [frame])

    with pytest.raises(StreamError, match="JSON object"):
        list(space.stream())


def test_sync_stream_normal_closure_ends_iteration(owner, monkeypatch):
    space = transport_space(owner)
    install_transport(monkeypatch, space, [])
    assert list(space.stream()) == []


def test_sync_stream_abnormal_closure_is_stream_error_with_cause(owner, monkeypatch):
    space = transport_space(owner)
    closed = websockets.ConnectionClosedError(None, None)
    install_transport(monkeypatch, space, [closed])

    with pytest.raises(StreamError, match="connection closed") as exc:
        list(space.stream())
    assert exc.value.__cause__ is closed


def test_sync_stream_transport_failure_is_stream_error_with_cause(owner, monkeypatch):
    space = transport_space(owner)
    monkeypatch.setattr(space.auth, "ensure_authenticated", lambda: "test-token")
    failed = OSError("dial failed")

    def fail_connect(url):
        raise failed

    monkeypatch.setattr(client_module, "connect_sync", fail_connect)
    with pytest.raises(StreamError, match="WebSocket error") as exc:
        list(space.stream())
    assert exc.value.__cause__ is failed


def test_sync_stream_messages_executes_real_stream_transport(owner, monkeypatch):
    space = transport_space(owner)
    msg = make_msg(space.space_id, "chat", "chat.text", None, b"hello", owner, ts=1000)
    install_transport(
        monkeypatch,
        space,
        [json.dumps({"type": "ping"}), "not-json", json.dumps(dataclasses.asdict(msg))],
    )

    got = list(space.stream_messages())

    assert got == [msg]
    assert space._stream_state.watermark.maximum == 1000
    assert space._stream_state.heads["chat"].message_hash == msg.message_hash
