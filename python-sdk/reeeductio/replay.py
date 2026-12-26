"""
Verified state, replayed forward from the start of the state chain.

The client doesn't trust the server's answer to "what is the state now?".
Instead it fetches the state topic from its first message (prev_hash null)
and checks each message against the state just before it, using the same
rules the server applies on write (see authz.py). A message that fails is
proof the server misbehaved, and replay stops with an error.

Each message is checked once, in order, and never re-checked. Order comes
from the hash chain; server timestamps strictly increase along it, which the
replay also requires.

Fork detection: once a replay has seen a head, new messages must extend it.
A server that drops or rewrites the end of the chain is caught by any client
that saw the old end. A brand-new client can't tell.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field

from .authz import state_write_rejection
from .exceptions import ChainError, UnauthorizedWriteError
from .messages import verify_message
from .models import Message


@dataclass
class _View:
    """State as of one position in the chain (inclusive). Deleted paths are absent."""

    replay: StateReplay
    position: int  # Index of the last message included; -1 for the empty state

    def get(self, path: str) -> Message | None:
        history = self.replay._history.get(path)
        if not history:
            return None
        positions = self.replay._history_positions[path]
        i = bisect.bisect_right(positions, self.position) - 1
        if i < 0:
            return None
        return history[i]

    def list(self, prefix: str) -> list[Message]:
        result = []
        for path in sorted(p for p in self.replay._history if p.startswith(prefix)):
            msg = self.get(path)
            if msg is not None:
                result.append(msg)
        return result


@dataclass
class StateReplay:
    """The state chain of one space, verified message by message."""

    space_id: str
    messages: list[Message] = field(default_factory=list)
    _index: dict[str, int] = field(default_factory=dict)
    _timestamps: list[int] = field(default_factory=list)
    # path -> values in chain order (None for a delete), and their positions
    _history: dict[str, list[Message | None]] = field(default_factory=dict)
    _history_positions: dict[str, list[int]] = field(default_factory=dict)

    @property
    def head(self) -> str | None:
        """Hash of the newest verified state message, or None if the chain is empty."""
        return self.messages[-1].message_hash if self.messages else None

    @property
    def head_timestamp(self) -> int | None:
        return self.messages[-1].server_timestamp if self.messages else None

    def apply(self, msg: Message) -> None:
        """
        Verify the next state message and add it.

        Raises:
            ChainError: If the message doesn't extend the chain (a fork or
                rollback), its timestamp doesn't increase, or its hash is wrong
            SignatureError: If its signature is invalid
            UnauthorizedWriteError: If the state before it didn't allow it
        """
        verify_message(self.space_id, msg, topic_id="state")
        if msg.prev_hash != self.head:
            raise ChainError(
                f"State message {msg.message_hash} links to {msg.prev_hash}, but the verified head is {self.head}: "
                "the server's state chain has forked or been rolled back"
            )
        if self.messages and msg.server_timestamp <= self.messages[-1].server_timestamp:
            raise ChainError(f"State message {msg.message_hash} has a timestamp that doesn't increase")
        reason = state_write_rejection(self.view(), self.space_id, msg)
        if reason is not None:
            raise UnauthorizedWriteError(f"State message {msg.message_hash} wasn't allowed: {reason}")

        position = len(self.messages)
        self.messages.append(msg)
        self._index[msg.message_hash] = position
        self._timestamps.append(msg.server_timestamp)
        # verify_message has checked that data is a string; empty data is a delete
        self._history.setdefault(msg.type, []).append(None if msg.data == "" else msg)
        self._history_positions.setdefault(msg.type, []).append(position)

    def contains(self, message_hash: str) -> bool:
        return message_hash in self._index

    def get_message(self, message_hash: str) -> Message | None:
        """A verified state message by hash, or None if it isn't in the chain."""
        position = self._index.get(message_hash)
        return None if position is None else self.messages[position]

    def messages_in_range(self, from_timestamp: int | None, to_timestamp: int | None, limit: int) -> list[Message]:
        """
        Verified state messages in a time range, selected the way the server's list query does.

        Both bounds are inclusive. If from_timestamp > to_timestamp the range
        is read newest first.
        """
        if from_timestamp is not None and to_timestamp is not None and from_timestamp > to_timestamp:
            lo, hi = to_timestamp, from_timestamp
            selected = [m for m in reversed(self.messages) if lo <= m.server_timestamp <= hi]
        else:
            selected = [
                m
                for m in self.messages
                if (from_timestamp is None or m.server_timestamp >= from_timestamp)
                and (to_timestamp is None or m.server_timestamp <= to_timestamp)
            ]
        return selected[: max(limit, 0)]

    def view(self) -> _View:
        """Current verified state."""
        return _View(self, len(self.messages) - 1)

    def view_at_head(self, message_hash: str | None) -> _View | None:
        """State as of a given state message (None for the empty state), or None if it isn't in the chain."""
        if message_hash is None:
            return _View(self, -1)
        position = self._index.get(message_hash)
        return None if position is None else _View(self, position)

    def view_at_time(self, timestamp: int) -> _View:
        """State including every message with server_timestamp <= timestamp."""
        return _View(self, bisect.bisect_right(self._timestamps, timestamp) - 1)

    def get(self, path: str) -> Message | None:
        """Current verified value at path, or None if there is none (never set, or deleted)."""
        return self.view().get(path)


# How far after a message's timestamp a state change may still count for it.
# The server gives a message its timestamp before checking permission, so a
# grant committed while the post is in flight can have a later timestamp yet
# still have been in force for the check. A grant within this window of a
# message is accepted for it. Revocations aren't affected: a message after a
# removal isn't allowed by the state at or after the removal either.
MESSAGE_STATE_SLACK_MS = 5_000


def authorize_message(replay: StateReplay, msg: Message) -> None:
    """
    Check a verified message against verified state.

    A state message must be part of the verified chain. Any other message's
    sender must have been allowed to post to its topic as of its timestamp.

    Raises:
        ChainError: If a state message isn't in the verified chain
        UnauthorizedWriteError: If the sender wasn't allowed to post
    """
    if msg.topic_id == "state":
        if not replay.contains(msg.message_hash):
            raise ChainError(f"State message {msg.message_hash} isn't in the verified state chain")
        return
    from .authz import message_allowed

    ts = msg.server_timestamp
    if message_allowed(replay.view_at_time(ts), replay.space_id, msg) or message_allowed(
        replay.view_at_time(ts + MESSAGE_STATE_SLACK_MS), replay.space_id, msg
    ):
        return
    raise UnauthorizedWriteError(
        f"Message {msg.message_hash} from {msg.sender} wasn't allowed in topic {msg.topic_id!r}"
    )


def authorize_data_entry(replay: StateReplay, path: str, signed_by: str, signed_at: int, state_head: str | None) -> None:
    """
    Check a signature-verified data entry against verified state as of its state_head.

    Raises:
        UnauthorizedWriteError: If state_head isn't in the verified chain, or
            the writer couldn't write path as of it
    """
    from .authz import data_write_allowed

    view = replay.view_at_head(state_head)
    if view is None:
        raise UnauthorizedWriteError(
            f"Data at {path} is anchored to state {state_head}, which isn't in the verified state chain"
        )
    if not data_write_allowed(view, replay.space_id, path, signed_by, signed_at):
        raise UnauthorizedWriteError(f"Data at {path} was written by {signed_by}, who couldn't write it then")
