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

For tools, replay also enforces use_limit and expires_at at each STATE event.
Only accepted STATE writes made while a use_limit is in force are visible to
this usage count, matching the backend's limit-transition semantics. The backend
also counts limited topic, data and blob writes, so this remains a lower-bound
check, not full generic-tool verification. Expiry relies on honest server
timestamps and does not protect against a compromised server. Off-state
authorization neither consumes nor enforces this STATE-local usage budget.

Fork detection: once a replay has seen a head, new messages must extend it.
A server that drops or rewrites the end of the chain is caught by any client
that saw the old end. A brand-new client can't tell.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field

from .authz import state_write_rejection, tool_state_write_policy
from .exceptions import ChainError, UnauthorizedWriteError
from .messages import validate_message_fields, validate_state_anchor, verify_message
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
    # path -> values in chain order (None for a delete), and their positions
    _history: dict[str, list[Message | None]] = field(default_factory=dict)
    _history_positions: dict[str, list[int]] = field(default_factory=dict)
    # Accepted STATE positions per tool sender while a use_limit was in force.
    _tool_state_write_positions: dict[str, list[int]] = field(default_factory=dict)

    def copy(self) -> StateReplay:
        """Copy every mutable container, sharing only immutable verified messages.

        Message entries are never mutated after verification. Lists, dictionaries,
        and per-path history remain isolated so a candidate can be applied or
        rejected without changing the committed replay (or vice versa).
        """
        return StateReplay(
            space_id=self.space_id,
            messages=self.messages.copy(),
            _index=self._index.copy(),
            _history={path: values.copy() for path, values in self._history.items()},
            _history_positions={
                path: positions.copy() for path, positions in self._history_positions.items()
            },
            _tool_state_write_positions={
                tool: positions.copy() for tool, positions in self._tool_state_write_positions.items()
            },
        )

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
        validate_state_anchor(msg.topic_id, msg.prev_hash, msg.state_head)
        if msg.prev_hash != self.head:
            raise ChainError(
                f"State message {msg.message_hash} links to {msg.prev_hash}, but the verified head is {self.head}: "
                "the server's state chain has forked or been rolled back"
            )
        if self.messages and msg.server_timestamp <= self.messages[-1].server_timestamp:
            raise ChainError(f"State message {msg.message_hash} has a timestamp that doesn't increase")
        view = self.view()
        reason = state_write_rejection(view, self.space_id, msg)
        use_limit = None
        if reason is None:
            prior_writes = len(self._tool_state_write_positions.get(msg.sender, ()))
            reason, use_limit = tool_state_write_policy(view, msg, prior_writes)
        if reason is not None:
            raise UnauthorizedWriteError(f"State message {msg.message_hash} wasn't allowed: {reason}")

        position = len(self.messages)
        self.messages.append(msg)
        self._index[msg.message_hash] = position
        # verify_message has checked that data is a string; empty data is a delete
        self._history.setdefault(msg.type, []).append(None if msg.data == "" else msg)
        self._history_positions.setdefault(msg.type, []).append(position)
        if use_limit is not None:
            self._tool_state_write_positions.setdefault(msg.sender, []).append(position)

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

    def get(self, path: str) -> Message | None:
        """Current verified value at path, or None if there is none (never set, or deleted)."""
        return self.view().get(path)


def authorize_message(replay: StateReplay, msg: Message) -> None:
    """Authorize a verified message at its signed state anchor, never at its timestamp.

    Historical anchors remain valid. Null selects the verified empty state; any
    other anchor must identify a message in the verified state chain. Fields are
    revalidated here so cached/legacy rows fail closed instead of becoming null.
    """
    validate_message_fields(msg)
    verified = replay.get_message(msg.message_hash)
    if verified is not None:
        # Look up the verified entry before trusting the incoming topic: changing
        # topic_id or any other field must not bypass complete-entry comparison.
        if verified.server_timestamp != msg.server_timestamp:
            raise ChainError(f"The server changed the timestamp of state message {msg.message_hash}")
        if verified != msg:
            raise ChainError(
                f"State message {msg.message_hash} does not match the complete verified state chain entry"
            )
        validate_state_anchor(verified.topic_id, verified.prev_hash, verified.state_head)
        return

    validate_state_anchor(msg.topic_id, msg.prev_hash, msg.state_head)
    if msg.topic_id == "state":
        raise ChainError(f"State message {msg.message_hash} isn't in the verified state chain")
    from .authz import message_allowed

    view = replay.view_at_head(msg.state_head)
    if view is None:
        raise ChainError(
            f"Message {msg.message_hash} is anchored to state {msg.state_head}, "
            "which isn't in the verified state chain"
        )
    if message_allowed(view, replay.space_id, msg):
        return
    raise UnauthorizedWriteError(
        f"Message {msg.message_hash} from {msg.sender} wasn't allowed in topic {msg.topic_id!r} "
        f"at state head {msg.state_head}"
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
