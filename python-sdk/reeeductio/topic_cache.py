"""
Fork and rollback checks for topics, and what may go into the local store.

A client with a local store has already seen the head of each cached topic
(see LocalMessageStore.get_head). Anything the server sends later must extend
that head: new messages link to it, directly or through gap fills fetched by
hash. A message that starts a new chain (``prev_hash`` null), links somewhere
else, or isn't later than the one it links to, proves the server forked or
rewrote the topic, and raises ChainError. The same rules apply to streamed
messages. Timestamps must strictly increase along every chain.

Only messages that extend the cached chain are written to the store, and only
after the caller has authorized them, so each topic's cached rows stay one
contiguous, verified piece of its chain. The state topic is never cached here:
only sync_state writes it.

The logic is shared by Space and AsyncSpace. It does no I/O itself: each plan
is a generator that yields the requests it needs (ListRequest, GetRequest) and
is sent the replies, so the sync and async clients only differ in how they
answer.
"""

from __future__ import annotations

from collections.abc import Generator
from dataclasses import dataclass
from typing import TypeVar, Union

from .exceptions import ChainError
from .local_store import ChainHead, LocalMessageStore
from .models import Message

# How many messages a gap fill fetches by hash before giving up
MAX_GAP = 10

_ALL = 2**31 - 1


@dataclass(frozen=True)
class ListRequest:
    """Fetch a page of the topic from the server (verified, not yet authorized)."""

    from_timestamp: int | None
    to_timestamp: int | None
    limit: int


@dataclass(frozen=True)
class GetRequest:
    """Fetch one message of the topic by hash; the reply is None if the server has none."""

    message_hash: str


Request = Union[ListRequest, GetRequest]
Reply = Union[list[Message], Message, None]
_T = TypeVar("_T")
Plan = Generator[Request, Reply, _T]


@dataclass
class TopicRead:
    """Result of a cached read: what to return, and what may be cached once authorized."""

    messages: list[Message]
    to_cache: list[Message]


@dataclass
class StreamStep:
    """Messages to deliver for one streamed message (missed ones first), and whether to cache them."""

    messages: list[Message]
    cacheable: bool


def is_reverse(from_timestamp: int | None, to_timestamp: int | None) -> bool:
    return from_timestamp is not None and to_timestamp is not None and from_timestamp > to_timestamp


def _in_range(msg: Message, lo: int | None, hi: int | None) -> bool:
    return (lo is None or msg.server_timestamp >= lo) and (hi is None or msg.server_timestamp <= hi)


def check_chain(
    msgs: list[Message], topic_id: str, from_timestamp: int | None = None, to_timestamp: int | None = None
) -> list[Message]:
    """
    Order messages by timestamp, and require them to form one chain.

    Each message must link to the one before it with a strictly later
    timestamp, and every message must fall in the requested range.

    Returns:
        The messages, oldest first

    Raises:
        ChainError: If they don't
    """
    lo, hi = from_timestamp, to_timestamp
    if is_reverse(lo, hi):
        lo, hi = hi, lo
    ordered = sorted(msgs, key=lambda m: m.server_timestamp)
    for msg in ordered:
        if not _in_range(msg, lo, hi):
            raise ChainError(
                f"Message {msg.message_hash} in topic {topic_id!r} is outside the requested time range"
            )
    for prev, msg in zip(ordered, ordered[1:]):
        if msg.server_timestamp <= prev.server_timestamp:
            raise ChainError(f"Messages in topic {topic_id!r} share a timestamp ({msg.server_timestamp})")
        if msg.prev_hash != prev.message_hash:
            raise ChainError(
                f"Chain validation failed: message {msg.message_hash} in topic {topic_id!r} "
                f"links to {msg.prev_hash}, not to {prev.message_hash}"
            )
    return ordered


def link_to_head(head: ChainHead, first: Message, topic_id: str) -> Plan[list[Message]]:
    """
    Connect a new message to the cached head, filling any gap by hash.

    Walks back from ``first`` until a message links to the head. Every message
    on the way must be later than the head and earlier than the one after it.

    Returns:
        The gap-filling messages (not including ``first``), oldest first

    Raises:
        ChainError: If the walk reaches the start of a chain, a message the
            server doesn't have, or a timestamp at or before the head, or
            takes more than MAX_GAP fetches
    """
    gap: list[Message] = []
    current = first
    while True:
        if current.server_timestamp <= head.server_timestamp:
            raise ChainError(
                f"Message {current.message_hash} in topic {topic_id!r} isn't later than {head.message_hash}, "
                "which this client has already seen: the topic has forked or been rewritten"
            )
        prev = current.prev_hash
        if prev == head.message_hash:
            return gap
        if prev is None:
            raise ChainError(
                f"Message {current.message_hash} starts a new chain in topic {topic_id!r}, but this client "
                f"has already seen {head.message_hash} there: the topic has forked"
            )
        if len(gap) >= MAX_GAP:
            raise ChainError(
                f"New messages in topic {topic_id!r} don't link to {head.message_hash}, seen earlier, "
                f"within {MAX_GAP} messages"
            )
        msg = yield GetRequest(prev)
        if not isinstance(msg, Message):
            raise ChainError(
                f"New messages in topic {topic_id!r} don't link to the cached chain: "
                f"the server has no message {prev} to fill the gap"
            )
        if msg.server_timestamp >= current.server_timestamp:
            raise ChainError(
                f"Message {current.message_hash} in topic {topic_id!r} isn't later than the message it links to"
            )
        gap.insert(0, msg)
        current = msg


def oldest_cached(store: LocalMessageStore, space_id: str, topic_id: str) -> Message | None:
    """The oldest cached message of a topic (cached rows are one contiguous chain)."""
    rows = store.get_messages(space_id, topic_id, None, None, limit=1)
    return rows[0] if rows else None


def cached_chain(store: LocalMessageStore, space_id: str, topic_id: str) -> list[Message]:
    """
    The cached chain from its first message to the stored head, following prev_hash.

    Timestamps play no part. Returns [] if the cache doesn't reach back to the
    start of the chain (older messages deleted, or never fetched).
    """
    head = store.get_head(space_id, topic_id)
    if head is None:
        return []
    by_hash = {m.message_hash: m for m in store.get_messages(space_id, topic_id, None, None, limit=_ALL)}
    chain: list[Message] = []
    current: str | None = head.message_hash
    while current is not None:
        msg = by_hash.get(current)
        if msg is None:
            return []
        chain.append(msg)
        current = msg.prev_hash
    chain.reverse()
    return chain


def extends_cache(store: LocalMessageStore, space_id: str, msg: Message) -> bool:
    """
    Whether one verified message may be cached on its own.

    It must link to the cached head, or be the message just before the oldest
    cached one, or start the chain of a topic with nothing cached.
    """
    head = store.get_head(space_id, msg.topic_id)
    if head is None:
        return msg.prev_hash is None
    if msg.prev_hash == head.message_hash and msg.server_timestamp > head.server_timestamp:
        return True
    tail = oldest_cached(store, space_id, msg.topic_id)
    return tail is not None and tail.prev_hash == msg.message_hash and msg.server_timestamp < tail.server_timestamp


def read_cached(
    store: LocalMessageStore,
    space_id: str,
    topic_id: str,
    from_timestamp: int | None,
    to_timestamp: int | None,
    limit: int,
) -> Plan[TopicRead]:
    """
    Plan a read of a (non-state) topic through the local store, for a forward range.

    - Nothing cached: fetch the range; it must form one chain.
    - The range ends at or before the cached head: answer from the cache. If
      nothing there is cached, the server's messages must be older than the
      oldest cached one, and are cached only if they link to it.
    - Otherwise fetch from the head's timestamp. The server must send the head
      back (or link to it through a gap), and new messages must extend it.
      If the range starts after the head, the fetch starts there and the gap
      back to the head is filled by hash.
    """
    head = store.get_head(space_id, topic_id)
    if head is None:
        msgs = yield ListRequest(from_timestamp, to_timestamp, limit)
        assert isinstance(msgs, list)
        ordered = check_chain(msgs, topic_id, from_timestamp, to_timestamp)
        return TopicRead(ordered, ordered)

    cached = store.get_messages(space_id, topic_id, from_timestamp, to_timestamp, limit)

    if to_timestamp is not None and to_timestamp <= head.server_timestamp:
        if cached:
            return TopicRead(cached, [])
        tail = oldest_cached(store, space_id, topic_id)
        if tail is not None and from_timestamp is not None and from_timestamp >= tail.server_timestamp:
            # The cache holds every message between its oldest and the head
            return TopicRead([], [])
        msgs = yield ListRequest(from_timestamp, to_timestamp, limit)
        assert isinstance(msgs, list)
        ordered = check_chain(msgs, topic_id, from_timestamp, to_timestamp)
        bound = tail.server_timestamp if tail is not None else head.server_timestamp
        for msg in ordered:
            if msg.server_timestamp >= bound and msg.message_hash != head.message_hash:
                raise ChainError(
                    f"Message {msg.message_hash} in topic {topic_id!r} falls in the part of the chain this client "
                    "has cached, but isn't in it: the topic has forked"
                )
        linked = tail is not None and bool(ordered) and ordered[-1].message_hash == tail.prev_hash
        return TopicRead(ordered, ordered if linked else [])

    echo = from_timestamp is None or from_timestamp <= head.server_timestamp
    server_from = head.server_timestamp if echo else from_timestamp
    msgs = yield ListRequest(server_from, to_timestamp, limit)
    assert isinstance(msgs, list)
    new = check_chain(msgs, topic_id, server_from, to_timestamp)
    if echo:
        if not new:
            raise ChainError(
                f"The server no longer has message {head.message_hash}, seen earlier in topic {topic_id!r}: "
                "the topic has forked or been rolled back"
            )
        if new[0].message_hash == head.message_hash:
            if new[0].server_timestamp != head.server_timestamp:
                raise ChainError(f"The server changed the timestamp of message {head.message_hash}")
            new = new[1:]
    if new:
        gap = yield from link_to_head(head, new[0], topic_id)
        new = gap + new

    seen: set[str] = set()
    merged: list[Message] = []
    for msg in cached + new:
        if msg.message_hash not in seen and _in_range(msg, from_timestamp, to_timestamp):
            seen.add(msg.message_hash)
            merged.append(msg)
    merged.sort(key=lambda m: m.server_timestamp)
    return TopicRead(merged[:limit], new)


def stream_step(
    store: LocalMessageStore | None,
    space_id: str,
    session_heads: dict[str, ChainHead],
    msg: Message,
) -> Plan[StreamStep]:
    """
    Plan the checks for one streamed (non-state) message.

    The message must extend its topic's head: the cached head if there is
    one, otherwise the last message this stream delivered for the topic. A
    gap is filled by hash, and the missed messages are delivered first. A
    message already cached is delivered again but changes nothing. With no
    head at all the message is the first one seen, and is cached only if it
    starts its topic's chain.
    """
    topic_id = msg.topic_id
    head = store.get_head(space_id, topic_id) if store is not None else None
    cacheable = head is not None
    if head is None:
        head = session_heads.get(topic_id)
    if head is None:
        return StreamStep([msg], cacheable=msg.prev_hash is None)

    seen = store.get_message(space_id, topic_id, msg.message_hash) if store is not None else None
    if seen is None and msg.message_hash == head.message_hash:
        seen = msg
    if seen is not None:
        if seen.server_timestamp != msg.server_timestamp:
            raise ChainError(f"The server changed the timestamp of message {msg.message_hash}")
        return StreamStep([msg], cacheable=False)

    gap = yield from link_to_head(head, msg, topic_id)
    return StreamStep(gap + [msg], cacheable=cacheable)
