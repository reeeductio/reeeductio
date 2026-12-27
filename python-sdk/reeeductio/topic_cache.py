"""
Fork and rollback checks for topics, and what may go into the local store.

A client with a local store or a Space-lifetime topic head has already seen
that anchor. Anything the server sends later must extend the reconciled head:
new messages link to it, directly or through gap fills fetched by hash. When
durable and Space heads differ, their ancestry must be proven before commit.
A message that starts a new chain (``prev_hash`` null), links somewhere else,
or isn't later than the one it links to proves the server forked or rewrote
the topic, and raises ChainError. Timestamps must strictly increase along
every chain.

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
from .messages import require_valid_topic_id, validate_message_fields, validate_state_anchor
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
    """Returned/cached rows, their effective head, and all authorization inputs."""

    messages: list[Message]
    to_cache: list[Message]
    head: ChainHead | None = None
    authorization: list[Message] | None = None

    @property
    def authorization_messages(self) -> list[Message]:
        """Include proof-only fetches as well as returned and cached rows."""
        return self.messages + self.to_cache if self.authorization is None else self.authorization


@dataclass
class StreamStep:
    """Messages to deliver/cache, their validated head, and authorization inputs."""

    messages: list[Message]
    cacheable: bool
    head: ChainHead | None = None
    to_cache: list[Message] | None = None
    authorization: list[Message] | None = None

    @property
    def cache_messages(self) -> list[Message]:
        return self.messages if self.to_cache is None else self.to_cache

    @property
    def authorization_messages(self) -> list[Message]:
        """Include proof-only rows without necessarily yielding them."""
        return self.messages + self.cache_messages if self.authorization is None else self.authorization


@dataclass
class HeadReconciliation:
    """The effective head and the continuous segment proving divergent anchors agree."""

    head: ChainHead | None
    durable_head: ChainHead | None
    space_head: ChainHead | None
    messages: list[Message]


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
    require_valid_topic_id(topic_id)
    for msg in msgs:
        validate_message_fields(msg)
    lo, hi = from_timestamp, to_timestamp
    if is_reverse(lo, hi):
        lo, hi = hi, lo
    ordered = sorted(msgs, key=lambda m: m.server_timestamp)
    for msg in ordered:
        validate_state_anchor(msg.topic_id, msg.prev_hash, msg.state_head)
        if msg.topic_id != topic_id:
            raise ChainError(f"Message {msg.message_hash} is in topic {msg.topic_id!r}, expected {topic_id!r}")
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


def _message_head(msg: Message) -> ChainHead:
    return ChainHead(msg.message_hash, msg.server_timestamp)


def _merge_messages(*segments: list[Message]) -> list[Message]:
    """Deduplicate proven segments, rejecting ambiguous hashes and timestamps."""
    by_hash: dict[str, Message] = {}
    hashes_by_timestamp: dict[int, str] = {}
    for segment in segments:
        for msg in segment:
            validate_message_fields(msg)
            seen = by_hash.get(msg.message_hash)
            if seen is not None:
                if seen.server_timestamp != msg.server_timestamp:
                    raise ChainError(f"The server changed the timestamp of message {msg.message_hash}")
                continue
            other_hash = hashes_by_timestamp.get(msg.server_timestamp)
            if other_hash is not None and other_hash != msg.message_hash:
                raise ChainError(
                    f"Messages in a topic share timestamp {msg.server_timestamp} but have different hashes"
                )
            by_hash[msg.message_hash] = msg
            hashes_by_timestamp[msg.server_timestamp] = msg.message_hash
    return sorted(by_hash.values(), key=lambda m: m.server_timestamp)


def link_to_head(
    head: ChainHead,
    first: Message,
    topic_id: str,
    *,
    store: LocalMessageStore | None = None,
    space_id: str | None = None,
) -> Plan[list[Message]]:
    """
    Connect a new message to the cached head, filling any gap by hash.

    Walks back from ``first`` until a message links to the head. Every message
    on the way must be later than the head and earlier than the one after it.
    When a store is supplied, its verified rows answer gap requests before the
    server is consulted.

    Returns:
        The gap-filling messages (not including ``first``), oldest first

    Raises:
        ChainError: If the walk reaches the start of a chain, a message the
            server doesn't have, or a timestamp at or before the head, or
            takes more than MAX_GAP fetches
    """
    require_valid_topic_id(topic_id)
    gap: list[Message] = []
    current = first
    while True:
        validate_message_fields(current)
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
        msg = (
            store.get_message(space_id, topic_id, prev)
            if store is not None and space_id is not None
            else None
        )
        if msg is None:
            msg = yield GetRequest(prev)
        if not isinstance(msg, Message):
            raise ChainError(
                f"New messages in topic {topic_id!r} don't link to the cached chain: "
                f"the server has no message {prev} to fill the gap"
            )
        validate_message_fields(msg)
        if msg.message_hash != prev or msg.topic_id != topic_id:
            raise ChainError(f"Gap fill for {prev} returned a different message or topic")
        if msg.server_timestamp >= current.server_timestamp:
            raise ChainError(
                f"Message {current.message_hash} in topic {topic_id!r} isn't later than the message it links to"
            )
        gap.insert(0, msg)
        current = msg


def reconcile_heads(
    store: LocalMessageStore | None,
    space_id: str,
    session_heads: dict[str, ChainHead],
    topic_id: str,
) -> Plan[HeadReconciliation]:
    """Prove which of two different durable/Space anchors is newer.

    Timestamps only select the walk direction. The returned segment must prove
    the older anchor is an ancestor of the full newer message through
    ``link_to_head``; no cache or head is mutated by this planner.
    """
    require_valid_topic_id(topic_id)
    durable = store.get_head(space_id, topic_id) if store is not None else None
    space = session_heads.get(topic_id)
    if durable is not None and space is not None and durable.message_hash == space.message_hash:
        if durable.server_timestamp != space.server_timestamp:
            raise ChainError(f"The server changed the timestamp of message {durable.message_hash}")
        return HeadReconciliation(durable, durable, space, [])
    if durable is None or space is None:
        head = durable if durable is not None else space
        return HeadReconciliation(head, durable, space, [])
    if durable.server_timestamp == space.server_timestamp:
        raise ChainError(
            f"Topic {topic_id!r} has different heads with the same timestamp {durable.server_timestamp}"
        )

    older, newer = (
        (space, durable)
        if space.server_timestamp < durable.server_timestamp
        else (durable, space)
    )
    newer_msg = store.get_message(space_id, topic_id, newer.message_hash) if store is not None else None
    if newer_msg is None:
        newer_msg = yield GetRequest(newer.message_hash)
    if not isinstance(newer_msg, Message):
        raise ChainError(f"The server has no message {newer.message_hash} for the newer topic head")
    validate_message_fields(newer_msg)
    if newer_msg.message_hash != newer.message_hash or newer_msg.topic_id != topic_id:
        raise ChainError(f"The newer head {newer.message_hash} returned a different message or topic")
    if newer_msg.server_timestamp != newer.server_timestamp:
        raise ChainError(f"The server changed the timestamp of message {newer.message_hash}")
    gap = yield from link_to_head(older, newer_msg, topic_id, store=store, space_id=space_id)
    return HeadReconciliation(newer, durable, space, gap + [newer_msg])


def prove_rows_to_head(
    head: ChainHead,
    rows: list[Message],
    topic_id: str,
    *,
    store: LocalMessageStore | None = None,
    space_id: str | None = None,
    known_messages: list[Message] | None = None,
) -> Plan[list[Message]]:
    """Build one continuous segment containing ``head`` and every supplied row.

    The walk follows prev_hash links, never timestamp ordering as evidence.
    Supplied page rows do not consume the gap budget; additional store/server
    messages needed to connect them do. The returned segment includes proof-
    only messages so the caller can authorize them before returning or caching
    any row. No planner in this module mutates the store or Space heads.
    """
    require_valid_topic_id(topic_id)
    if not rows:
        return []

    known_list = _merge_messages(known_messages or [], rows)
    for msg in known_list:
        if msg.topic_id != topic_id:
            raise ChainError(f"Message {msg.message_hash} is in the wrong topic for ancestry proof")
    known = {msg.message_hash: msg for msg in known_list}

    head_msg = known.get(head.message_hash)
    if head_msg is None and store is not None and space_id is not None:
        head_msg = store.get_message(space_id, topic_id, head.message_hash)
    if head_msg is None:
        head_msg = yield GetRequest(head.message_hash)
    if not isinstance(head_msg, Message):
        raise ChainError(f"The server has no message {head.message_hash} for the effective topic head")
    validate_message_fields(head_msg)
    if (
        head_msg.message_hash != head.message_hash
        or head_msg.topic_id != topic_id
        or head_msg.server_timestamp != head.server_timestamp
    ):
        raise ChainError(f"The server changed the effective head message {head.message_hash}")

    known_list = _merge_messages(known_list, [head_msg])
    known = {msg.message_hash: msg for msg in known_list}
    endpoints = _merge_messages(rows, [head_msg])
    endpoint_hashes = {msg.message_hash for msg in endpoints}
    oldest, newest = endpoints[0], endpoints[-1]

    segment: list[Message] = []
    seen: set[str] = set()
    current = newest
    gap_count = 0
    while True:
        validate_message_fields(current)
        if current.topic_id != topic_id:
            raise ChainError(f"Message {current.message_hash} is in the wrong topic for ancestry proof")
        if current.message_hash in seen:
            raise ChainError(f"Ancestry proof for topic {topic_id!r} contains a hash-cycle")
        seen.add(current.message_hash)
        segment.append(current)

        if current.message_hash == oldest.message_hash:
            if current.server_timestamp != oldest.server_timestamp:
                raise ChainError(f"The server changed the timestamp of message {current.message_hash}")
            break
        if current.server_timestamp <= oldest.server_timestamp:
            raise ChainError(
                f"Message {current.message_hash} does not connect to {oldest.message_hash}: "
                "the topic has forked or timestamps were rewritten"
            )
        previous_hash = current.prev_hash
        if previous_hash is None:
            raise ChainError(
                f"Ancestry proof for {oldest.message_hash} reached a new chain before the effective head"
            )

        msg = known.get(previous_hash)
        if msg is None and store is not None and space_id is not None:
            msg = store.get_message(space_id, topic_id, previous_hash)
        if msg is None:
            if gap_count >= MAX_GAP:
                raise ChainError(
                    f"Ancestry proof in topic {topic_id!r} exceeds {MAX_GAP} missing links"
                )
            msg = yield GetRequest(previous_hash)
            gap_count += 1
        elif msg.message_hash not in endpoint_hashes:
            gap_count += 1
            if gap_count > MAX_GAP:
                raise ChainError(
                    f"Ancestry proof in topic {topic_id!r} exceeds {MAX_GAP} missing links"
                )
        if not isinstance(msg, Message):
            raise ChainError(f"The server has no message {previous_hash} for ancestry proof")
        validate_message_fields(msg)
        if msg.message_hash != previous_hash or msg.topic_id != topic_id:
            raise ChainError(f"Ancestry proof for {previous_hash} returned a different message or topic")
        if msg.server_timestamp >= current.server_timestamp:
            raise ChainError(
                f"Message {current.message_hash} isn't later than the message it links to"
            )
        known[msg.message_hash] = msg
        current = msg

    segment.reverse()
    proven = {msg.message_hash: msg for msg in segment}
    for required in endpoints:
        msg = proven.get(required.message_hash)
        if msg is None or msg.server_timestamp != required.server_timestamp:
            raise ChainError(
                f"Returned message {required.message_hash} isn't an ancestor or descendant "
                f"of effective head {head.message_hash}"
            )
    for previous, msg in zip(segment, segment[1:]):
        if msg.prev_hash != previous.message_hash or msg.server_timestamp <= previous.server_timestamp:
            raise ChainError(f"Ancestry proof for topic {topic_id!r} is not one continuous chain")
    return segment


def _seen_message(
    store: LocalMessageStore | None,
    space_id: str,
    reconciliation: HeadReconciliation,
    msg: Message,
    *,
    include_store: bool = True,
) -> Message | None:
    """Find a replay in the store, either anchor, or reconciliation segment."""
    seen = (
        store.get_message(space_id, msg.topic_id, msg.message_hash)
        if store is not None and include_store
        else None
    )
    if seen is None:
        for head in (reconciliation.durable_head, reconciliation.space_head, reconciliation.head):
            if head is not None and msg.message_hash == head.message_hash:
                if msg.server_timestamp != head.server_timestamp:
                    raise ChainError(f"The server changed the timestamp of message {msg.message_hash}")
                seen = msg
                break
    if seen is None:
        for candidate in reconciliation.messages:
            if candidate.message_hash == msg.message_hash:
                if candidate.server_timestamp != msg.server_timestamp:
                    raise ChainError(f"The server changed the timestamp of message {msg.message_hash}")
                seen = msg
                break
    if seen is not None:
        validate_message_fields(seen)
        if seen.server_timestamp != msg.server_timestamp:
            raise ChainError(f"The server changed the timestamp of message {msg.message_hash}")
    return seen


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


def _read_cached_at_head(
    store: LocalMessageStore,
    space_id: str,
    topic_id: str,
    from_timestamp: int | None,
    to_timestamp: int | None,
    limit: int,
    head: ChainHead | None,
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
    require_valid_topic_id(topic_id)
    if head is None:
        msgs = yield ListRequest(from_timestamp, to_timestamp, limit)
        assert isinstance(msgs, list)
        ordered = check_chain(msgs, topic_id, from_timestamp, to_timestamp)
        final_head = _message_head(ordered[-1]) if ordered else None
        return TopicRead(ordered, ordered, final_head)

    cached = store.get_messages(space_id, topic_id, from_timestamp, to_timestamp, limit)

    if to_timestamp is not None and to_timestamp <= head.server_timestamp:
        if cached:
            return TopicRead(cached, [], head)
        tail = oldest_cached(store, space_id, topic_id)
        if tail is not None and from_timestamp is not None and from_timestamp >= tail.server_timestamp:
            # The cache holds every message between its oldest and the head
            return TopicRead([], [], head)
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
        return TopicRead(ordered, ordered if linked else [], head)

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
    final_head = _message_head(new[-1]) if new else head
    return TopicRead(merged[:limit], new, final_head)


def _record_requests(
    plan: Plan[_T], list_rows: list[Message], get_rows: list[Message]
) -> Plan[_T]:
    """Record every server row used by a nested planning generator."""
    try:
        request = next(plan)
        while True:
            reply = yield request
            if isinstance(request, ListRequest):
                assert isinstance(reply, list)
                list_rows.extend(reply)
            elif isinstance(reply, Message):
                get_rows.append(reply)
            request = plan.send(reply)
    except StopIteration as done:
        return done.value


def read_cached(
    store: LocalMessageStore,
    space_id: str,
    topic_id: str,
    from_timestamp: int | None,
    to_timestamp: int | None,
    limit: int,
    session_heads: dict[str, ChainHead] | None = None,
) -> Plan[TopicRead]:
    """Plan a read and prove every returned/evidence row against the effective head.

    A Space-only head remains noncacheable, but valid ancestors and extensions
    are still returned after a continuous prev_hash proof. All proof-only rows
    are included in the authorization inputs.
    """
    reconciliation = yield from reconcile_heads(
        store, space_id, session_heads if session_heads is not None else {}, topic_id
    )
    list_rows: list[Message] = []
    get_rows: list[Message] = []
    read = yield from _record_requests(
        _read_cached_at_head(
            store, space_id, topic_id, from_timestamp, to_timestamp, limit, reconciliation.head
        ),
        list_rows,
        get_rows,
    )
    messages = _merge_messages(reconciliation.messages, read.messages)
    messages = [m for m in messages if _in_range(m, from_timestamp, to_timestamp)][:limit]
    to_cache = _merge_messages(reconciliation.messages, read.to_cache)
    if reconciliation.durable_head is None and reconciliation.head is not None:
        to_cache = []

    known = _merge_messages(
        reconciliation.messages, read.messages, read.to_cache, list_rows, get_rows
    )
    rows_to_prove = _merge_messages(messages, read.to_cache, list_rows, get_rows)
    proof: list[Message] = []
    if reconciliation.head is not None and rows_to_prove:
        proof = yield from prove_rows_to_head(
            reconciliation.head,
            rows_to_prove,
            topic_id,
            store=store,
            space_id=space_id,
            known_messages=known,
        )
    authorization = _merge_messages(known, proof, messages, to_cache)
    return TopicRead(messages, to_cache, read.head, authorization)


def stream_step(
    store: LocalMessageStore | None,
    space_id: str,
    session_heads: dict[str, ChainHead],
    msg: Message,
) -> Plan[StreamStep]:
    """Prove one live row before outgoing, cache, or Space-head commit.

    Only anchors and reconciliation rows are replay fast-paths. Store-only rows
    must prove ancestry too; proof-only rows are authorized but need not be
    yielded or cached. A Space-only head remains noncacheable.
    """
    validate_message_fields(msg)
    topic_id = msg.topic_id
    require_valid_topic_id(topic_id)
    reconciliation = yield from reconcile_heads(store, space_id, session_heads, topic_id)
    head = reconciliation.head
    store_seen = (
        store.get_message(space_id, topic_id, msg.message_hash)
        if store is not None
        else None
    )
    if store_seen is not None and store_seen.server_timestamp != msg.server_timestamp:
        raise ChainError(f"The server changed the timestamp of message {msg.message_hash}")
    if head is None:
        return StreamStep(
            [msg], cacheable=msg.prev_hash is None, head=_message_head(msg), to_cache=[msg]
        )

    proven_replay = _seen_message(
        store, space_id, reconciliation, msg, include_store=False
    )
    if proven_replay is not None:
        outgoing = list(reconciliation.messages)
        if all(candidate.message_hash != msg.message_hash for candidate in outgoing):
            outgoing.append(msg)
        to_cache = reconciliation.messages if reconciliation.durable_head is not None else []
        authorization = _merge_messages(
            reconciliation.messages, outgoing, to_cache, [store_seen] if store_seen else []
        )
        return StreamStep(
            outgoing,
            cacheable=bool(to_cache),
            head=head,
            to_cache=to_cache,
            authorization=authorization,
        )

    known = _merge_messages(reconciliation.messages, [msg], [store_seen] if store_seen else [])
    if store_seen is None and msg.server_timestamp > head.server_timestamp:
        # Ordinary fresh descendants keep the existing gap-fill path: a direct
        # prev_hash link needs no additional fetch of the full head message.
        gap = yield from link_to_head(head, msg, topic_id)
        normal = gap + [msg]
        proof = normal
        cache_segment = reconciliation.messages + normal
        final_head = _message_head(msg)
    else:
        # Store-only rows and older ancestors need a continuous proof in either
        # direction. Proof-only rows are authorized, not automatically yielded.
        proof = yield from prove_rows_to_head(
            head,
            [msg],
            topic_id,
            store=store,
            space_id=space_id,
            known_messages=known,
        )
        if msg.server_timestamp > head.server_timestamp:
            normal = proof[1:]
            cache_segment = reconciliation.messages + normal
        else:
            normal = [msg]
            cache_segment = reconciliation.messages
        final_head = _message_head(proof[-1])
    outgoing = reconciliation.messages + normal
    to_cache = cache_segment if reconciliation.durable_head is not None else []
    authorization = _merge_messages(known, proof, outgoing, to_cache)
    return StreamStep(
        outgoing,
        cacheable=bool(to_cache),
        head=final_head,
        to_cache=to_cache,
        authorization=authorization,
    )


def message_step(
    store: LocalMessageStore,
    space_id: str,
    session_heads: dict[str, ChainHead],
    msg: Message,
) -> Plan[TopicRead]:
    """Prove a single returned row while preserving no-gap-fill cache semantics."""
    validate_message_fields(msg)
    topic_id = msg.topic_id
    require_valid_topic_id(topic_id)
    reconciliation = yield from reconcile_heads(store, space_id, session_heads, topic_id)
    head = reconciliation.head
    if head is None:
        # One verified row is a continuous initial segment, even when its own
        # parent is not cached. Anchor it without making a midchain row durable.
        cacheable = msg.prev_hash is None
        return TopicRead([msg], [msg] if cacheable else [], _message_head(msg))

    store_seen = store.get_message(space_id, topic_id, msg.message_hash)
    if store_seen is not None and store_seen.server_timestamp != msg.server_timestamp:
        raise ChainError(f"The server changed the timestamp of message {msg.message_hash}")
    proven_replay = _seen_message(
        store, space_id, reconciliation, msg, include_store=False
    )
    proof: list[Message] = []
    if proven_replay is None:
        known = _merge_messages(reconciliation.messages, [msg], [store_seen] if store_seen else [])
        proof = yield from prove_rows_to_head(
            head,
            [msg],
            topic_id,
            store=store,
            space_id=space_id,
            known_messages=known,
        )
    else:
        known = _merge_messages(reconciliation.messages, [msg], [store_seen] if store_seen else [])

    if proven_replay is not None:
        to_cache = reconciliation.messages if reconciliation.durable_head is not None else []
        authorization = _merge_messages(known, [msg], to_cache)
        return TopicRead([msg], to_cache, head, authorization)

    direct_extension = msg.prev_hash == head.message_hash and msg.server_timestamp > head.server_timestamp
    tail = oldest_cached(store, space_id, topic_id)
    below_tail = (
        tail is not None
        and tail.prev_hash == msg.message_hash
        and msg.server_timestamp < tail.server_timestamp
    )
    to_cache = _merge_messages(
        reconciliation.messages, [msg] if direct_extension or below_tail else []
    )
    if reconciliation.durable_head is None:
        to_cache = []
    # The proof contains both the old effective head and msg. Its newest row is
    # therefore msg for direct or indirect descendants, and the old head for an
    # older ancestor. Cacheability does not control this validated advancement.
    final_head = _message_head(proof[-1])
    authorization = _merge_messages(known, proof, [msg], to_cache)
    return TopicRead([msg], to_cache, final_head, authorization)
