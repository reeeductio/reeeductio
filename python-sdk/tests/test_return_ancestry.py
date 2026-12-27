"""Every returned cached-read row needs proof against the effective head."""

import pytest

from reeeductio import ChainError, UnauthorizedWriteError
from reeeductio.client import AsyncSpace
from reeeductio.crypto import generate_keypair
from reeeductio.local_store import ChainHead, LocalMessageStore
from reeeductio.topic_cache import MAX_GAP

from .parity import both_classes, call
from .test_m2_stream import drain, install_stream, live_space
from .test_message_verification import (  # noqa: F401
    FakeServer,
    _patch_clients,
    make_msg,
)
from .test_dual_anchor import anchors, serve_by_hash


@pytest.fixture
def server():
    return FakeServer()


@pytest.fixture
def owner():
    return generate_keypair()


def spaced_chain(space_id, owner, count=3):
    messages = []
    previous = None
    for index in range(count):
        msg = make_msg(
            space_id, "chat", "chat.text", previous, f"m{index}".encode(), owner,
            ts=1000 + index * 10,
        )
        messages.append(msg)
        previous = msg.message_hash
    return messages


@both_classes
async def test_space_only_head_rejects_older_fork_returned_without_caching(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "space-only-fork.db")
    space = live_space(server, owner, cls, store)
    m0, m1, m2 = spaced_chain(space.space_id, owner)
    fork = make_msg(
        space.space_id, "chat", "chat.text", m0.message_hash, b"fork", owner, ts=1005
    )
    install_stream(monkeypatch, space, [[m2]])
    got, err = await drain(space)
    assert err is None and got == [m2]
    before = anchors(space, store)

    server.routes["topics/chat/messages"] = [fork]
    serve_by_hash(server, "chat", m1, m2)
    with pytest.raises(ChainError):
        await call(space.get_messages("chat", from_timestamp=1005, to_timestamp=1005))

    assert anchors(space, store) == before
    assert store.get_message(space.space_id, "chat", fork.message_hash) is None


@both_classes
async def test_divergent_heads_reject_returned_row_outside_cache_segment(
    server, owner, tmp_path, cls
):
    store = LocalMessageStore(tmp_path / "outside-segment.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    m0, m1, m2 = spaced_chain(sid, owner)
    fork = make_msg(sid, "chat", "chat.text", m0.message_hash, b"fork", owner, ts=1005)
    store.put_messages(sid, [m0, m1])
    # Keep the fork as a non-head row: membership in the store is not ancestry
    # proof against the newer Space head.
    store.put_message(sid, fork)
    space._stream_state.heads["chat"] = ChainHead(m2.message_hash, m2.server_timestamp)
    serve_by_hash(server, "chat", m2)
    before = anchors(space, store)

    with pytest.raises(ChainError):
        await call(space.get_messages("chat", from_timestamp=1005, to_timestamp=1005))

    assert anchors(space, store) == before
    assert store.get_head(sid, "chat").message_hash == m1.message_hash


@both_classes
async def test_space_only_valid_ancestor_is_returned_and_proof_is_authorized(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "valid-ancestor.db")
    space = live_space(server, owner, cls, store)
    m0, m1, m2 = spaced_chain(space.space_id, owner)
    install_stream(monkeypatch, space, [[m2]])
    got, err = await drain(space)
    assert err is None and got == [m2]
    before = anchors(space, store)
    server.routes["topics/chat/messages"] = [m0]
    serve_by_hash(server, "chat", m1, m2)

    authorized = []
    original_authorize = space._authorize_messages_locked
    if cls is AsyncSpace:
        async def recording_authorize(msgs):
            authorized.extend(msgs)
            await original_authorize(msgs)
    else:
        def recording_authorize(msgs):
            authorized.extend(msgs)
            original_authorize(msgs)
    monkeypatch.setattr(space, "_authorize_messages_locked", recording_authorize)

    historical = await call(space.get_messages("chat", from_timestamp=1000, to_timestamp=1000))

    assert historical == [m0]
    assert anchors(space, store) == before
    assert store.get_message(space.space_id, "chat", m0.message_hash) is None
    # m1 and m2 are fetched only to prove m0's ancestry. They must be
    # authorized too, not used as unverified evidence.
    assert {m.message_hash for m in authorized} >= {
        m0.message_hash, m1.message_hash, m2.message_hash
    }


@both_classes
async def test_get_message_fork_cannot_bypass_ancestry_validation(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "single-space-only-fork.db")
    space = live_space(server, owner, cls, store)
    m0, m1, m2 = spaced_chain(space.space_id, owner)
    fork = make_msg(
        space.space_id, "chat", "chat.text", m0.message_hash, b"fork", owner, ts=1005
    )
    install_stream(monkeypatch, space, [[m2]])
    got, err = await drain(space)
    assert err is None and got == [m2]
    before = anchors(space, store)
    assert fork.prev_hash != m2.message_hash
    serve_by_hash(server, "chat", fork, m1, m2)

    with pytest.raises(ChainError):
        await call(space.get_message("chat", fork.message_hash))

    assert anchors(space, store) == before
    assert store.get_message(space.space_id, "chat", fork.message_hash) is None


@both_classes
async def test_space_only_paginated_ancestors_and_extensions_remain_valid(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "space-only-pages.db")
    space = live_space(server, owner, cls, store)
    messages = spaced_chain(space.space_id, owner, 7)
    head = messages[3]
    install_stream(monkeypatch, space, [[head]])
    got, err = await drain(space)
    assert err is None and got == [head]
    before = anchors(space, store)
    server.routes["topics/chat/messages"] = messages
    serve_by_hash(server, "chat", *messages)

    older = await call(
        space.get_messages(
            "chat", from_timestamp=messages[1].server_timestamp,
            to_timestamp=messages[2].server_timestamp, limit=2,
        )
    )
    assert older == messages[1:3]
    assert anchors(space, store) == before  # older ancestors never move it back

    newer = await call(
        space.get_messages(
            "chat", from_timestamp=messages[4].server_timestamp,
            to_timestamp=messages[5].server_timestamp, limit=2,
        )
    )
    assert newer == messages[4:6]
    assert anchors(space, store) == (
        None,
        ChainHead(messages[5].message_hash, messages[5].server_timestamp),
    )
    assert store.count_messages(space.space_id) == 0


@both_classes
async def test_space_only_proof_gap_overflow_fails_without_mutation(
    server, owner, tmp_path, monkeypatch, cls
):
    store = LocalMessageStore(tmp_path / "proof-gap-overflow.db")
    space = live_space(server, owner, cls, store)
    messages = spaced_chain(space.space_id, owner, MAX_GAP + 3)
    first, head = messages[0], messages[-1]
    install_stream(monkeypatch, space, [[head]])
    got, err = await drain(space)
    assert err is None and got == [head]
    before = anchors(space, store)
    server.routes["topics/chat/messages"] = [first]
    serve_by_hash(server, "chat", *messages[1:])

    with pytest.raises(ChainError, match=f"exceeds {MAX_GAP} missing links"):
        await call(
            space.get_messages(
                "chat", from_timestamp=first.server_timestamp, to_timestamp=first.server_timestamp
            )
        )

    assert anchors(space, store) == before
    assert store.count_messages(space.space_id) == 0


@both_classes
@pytest.mark.parametrize("method", ["list", "single"])
async def test_proof_only_ancestor_must_be_authorized(
    server, owner, tmp_path, monkeypatch, cls, method
):
    store = LocalMessageStore(tmp_path / f"unauthorized-proof-{method}.db")
    space = live_space(server, owner, cls, store)
    sid = space.space_id
    m0 = make_msg(sid, "chat", "chat.text", None, b"m0", owner, ts=1000)
    mallory = generate_keypair()
    m1 = make_msg(sid, "chat", "chat.text", m0.message_hash, b"m1", mallory, ts=1010)
    m2 = make_msg(sid, "chat", "chat.text", m1.message_hash, b"m2", owner, ts=1020)
    install_stream(monkeypatch, space, [[m2]])
    got, err = await drain(space)
    assert err is None and got == [m2]
    before = anchors(space, store)
    server.routes["topics/chat/messages"] = [m0]
    serve_by_hash(server, "chat", m0, m1, m2)

    with pytest.raises(UnauthorizedWriteError):
        if method == "list":
            await call(space.get_messages("chat", from_timestamp=1000, to_timestamp=1000))
        else:
            await call(space.get_message("chat", m0.message_hash))

    assert anchors(space, store) == before
    assert store.count_messages(sid) == 0
