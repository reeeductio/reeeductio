"""Client-lifetime topic anchors and connection-epoch live watermarks.

Topic heads are persistent fork anchors shared by all streams on one Space and
protected by one lock. Reconnect reset re-baselines only the high-water mark
after a successful verified sync; it never clears topic heads. Independent
logical streams require independent Space instances, which must not concurrently
share one mutable store (see LocalMessageStore's single-active-writer rule).
The mark is never consulted by REST history, gap fills, or replay.
"""

from __future__ import annotations

import asyncio
import threading

from .exceptions import ChainError
from .local_store import ChainHead
from .models import Message


class LiveWatermark:
    """Maximum timestamp of fully verified and accepted live messages."""

    def __init__(self) -> None:
        self._maximum: int | None = None

    @property
    def maximum(self) -> int | None:
        return self._maximum

    def check(self, msg: Message) -> None:
        """Reject an older live arrival without changing the mark."""
        timestamp = msg.server_timestamp
        if self._maximum is not None and timestamp < self._maximum:
            raise ChainError(
                f"Live message {msg.message_hash} has server_timestamp {timestamp}, "
                f"older than the connection high-water mark {self._maximum}"
            )

    def advance(self, msg: Message) -> None:
        """Advance only after the accepted message's cache/head commits finish."""
        if self._maximum is None or msg.server_timestamp > self._maximum:
            self._maximum = msg.server_timestamp

    def reset(self) -> None:
        self._maximum = None


class SyncStreamState:
    """Client-lifetime topic heads, watermark, and their single sync lock."""

    def __init__(self) -> None:
        self.heads: dict[str, ChainHead] = {}
        self.watermark = LiveWatermark()
        self.lock = threading.Lock()


class AsyncStreamState:
    """Client-lifetime topic heads, watermark, and their single async lock."""

    def __init__(self) -> None:
        self.heads: dict[str, ChainHead] = {}
        self.watermark = LiveWatermark()
        self.lock = asyncio.Lock()
