"""Validated reads advance Space anchors independently of durable cache writes."""

import pytest

import reeeductio.client as client_module
from reeeductio import ChainError
from reeeductio.crypto import generate_keypair
from reeeductio.local_store import ChainHead, LocalMessageStore

from .parity import both_classes, call
from .test_dual_anchor import anchors, serve_by_hash
from .test_m2_stream import drain, install_stream, live_space
from .test_message_verification import (  # noqa: F401
    FakeServer,
    _patch_clients,
    make_msg,
)
from .test_return_ancestry import spaced_chain


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def owner():
    return generate_keypair()


@both_classes
async def test_indirect_single_message_descendant_advances_before_conflicting_fork(
    server, owner, tmp_path, cls
):
    store = LocalMessageStore(tmp_path / "indirect-single.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    h, g, m = spaced_chain(sid, owner)
    f = make_msg(sid, "chat", "chat.text", h.message_hash, b"fork", owner, ts=1015)
    store.put_message(sid, h)
    serve_by_hash(server, "chat", h, g, m, f)

    assert await call(space.get_message("chat", m.message_hash)) == m
    with pytest.raises(ChainError):
        await call(space.get_message("chat", f.message_hash))

    # G and M were proof/return rows, not durable cache writes. The validated
    # Space anchor nevertheless advanced, and the older fork cannot replace it.
    assert anchors(space, store) == (
        ChainHead(h.message_hash, h.server_timestamp),
        ChainHead(m.message_hash, m.server_timestamp),
    )
    assert store.get_message(sid, "chat", g.message_hash) is None
    assert store.get_message(sid, "chat", m.message_hash) is None
    assert store.get_message(sid, "chat", f.message_hash) is None


@both_classes
async def test_space_only_list_extension_advances_before_conflicting_fork(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "space-only-extension.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    previous, h, g, m = spaced_chain(sid, owner, 4)
    f = make_msg(sid, "chat", "chat.text", h.message_hash, b"fork", owner, ts=1015)
    install_stream(monkeypatch, space, [[h]])
    got, err = await drain(space)
    assert err is None and got == [h]
    assert anchors(space, store)[0] is None
    server.routes["topics/chat/messages"] = [g, m]
    serve_by_hash(server, "chat", previous, h, g, m, f)

    extended = await call(
        space.get_messages("chat", from_timestamp=g.server_timestamp, to_timestamp=m.server_timestamp)
    )
    assert extended == [g, m]
    with pytest.raises(ChainError):
        await call(space.get_message("chat", f.message_hash))

    assert anchors(space, store) == (
        None,
        ChainHead(m.message_hash, m.server_timestamp),
    )
    assert store.count_messages(sid) == 0


@both_classes
async def test_initial_midchain_single_message_establishes_anchor_without_regression(
    server, owner, tmp_path, cls
):
    store = LocalMessageStore(tmp_path / "initial-midchain.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    h, m = spaced_chain(sid, owner, 2)
    f = make_msg(sid, "chat", "chat.text", h.message_hash, b"fork", owner, ts=1005)
    serve_by_hash(server, "chat", h, m, f)

    assert await call(space.get_message("chat", m.message_hash)) == m
    assert await call(space.get_message("chat", h.message_hash)) == h
    with pytest.raises(ChainError):
        await call(space.get_message("chat", f.message_hash))

    assert anchors(space, store) == (
        None,
        ChainHead(m.message_hash, m.server_timestamp),
    )
    assert store.count_messages(sid) == 0


@both_classes
async def test_stream_rejects_cached_non_head_fork_and_proves_cached_ancestor(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "stream-cached-ancestry.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    h, g, m = spaced_chain(sid, owner)
    fork = make_msg(sid, "chat", "chat.text", h.message_hash, b"fork", owner, ts=1005)
    server.routes["topics/chat/messages"] = [h, g, m]
    serve_by_hash(server, "chat", h, g, m, fork)
    assert await call(space.get_messages("chat")) == [h, g, m]
    store.put_message(sid, fork)  # non-head row; store membership is not proof
    install_stream(monkeypatch, space, [[fork], [h]])

    authorized = []
    original_authorize = client_module.authorize_message

    def recording_authorize(replay, msg):
        authorized.append(msg)
        return original_authorize(replay, msg)

    monkeypatch.setattr("reeeductio.client.authorize_message", recording_authorize)
    got, err = await drain(space)
    assert got == [] and isinstance(err, ChainError)
    assert anchors(space, store) == (
        ChainHead(m.message_hash, m.server_timestamp),
        ChainHead(m.message_hash, m.server_timestamp),
    )

    authorized.clear()
    got, err = await drain(space)
    assert err is None and got == [h]
    assert anchors(space, store) == (
        ChainHead(m.message_hash, m.server_timestamp),
        ChainHead(m.message_hash, m.server_timestamp),
    )
    # G and M were needed only for proof: authorized, but not yielded again.
    assert {msg.message_hash for msg in authorized} >= {
        h.message_hash, g.message_hash, m.message_hash
    }
    assert [msg.message_hash for msg in got] == [h.message_hash]
