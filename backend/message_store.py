"""
Message storage abstraction layer for E2EE messaging system

Provides a base MessageStore interface and concrete implementations for
storing messages in different backends (SQLite, PostgreSQL, etc.)
"""

from abc import ABC, abstractmethod
from typing import Optional, List, Dict, Any
from lru_cache import LRUCache


class MessageStore(ABC):
    """Abstract base class for message storage backends"""

    #: True only for a store whose database is used by one server process at a
    #: time (the per-space SQLite files). Stores shared between instances, such
    #: as Firestore, must leave it False. Either way, a message store may only
    #: cache immutable facts (messages by hash); current state and chain heads
    #: are always read from the database. See "Caching and multiple instances"
    #: in docs-internal/EVENT_SOURCED_STATE.md.
    single_process: bool = False

    def __init__(self):
        """
        Initialize the message store.

        Subclasses should call super().__init__().
        """
        # Optional cache of messages by hash. Messages are content-addressed
        # and never change, so this is safe for any store.
        self._cache: Optional[LRUCache] = None

    @abstractmethod
    def add_message(
        self,
        space_id: str,
        topic_id: str,
        message_hash: str,
        msg_type: str,
        prev_hash: Optional[str],
        data: str,
        sender: str,
        signature: str,
        server_timestamp: int,
        state_head: Optional[str]
    ) -> None:
        """
        Add a new message to a topic.

        The append transaction compares both the destination chain head with
        prev_hash and the current state-topic head with state_head. A mismatch
        raises ChainConflictError; state-head mismatches are identified as such.

        Args:
            space_id: Space identifier
            topic_id: Topic identifier within the space
            message_hash: Content-addressed hash of the message
            msg_type: Message type (e.g., "chat.text") or state path (e.g., "/auth/users/U_alice/rights/cap_123")
            prev_hash: Hash of the previous message in the chain (None for first message)
            data: Message data (encrypted for chat, base64 state data for state events)
            sender: Public key of the sender
            signature: Cryptographic signature of the message
            server_timestamp: Unix timestamp when server received the message
            state_head: Required-nullable signed state anchor. The append must
                atomically verify it against the current state-topic head.
        """
        pass

    @abstractmethod
    def get_messages(
        self,
        space_id: str,
        topic_id: str,
        from_ts: Optional[int] = None,
        to_ts: Optional[int] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Query messages with time-based filtering.

        Ordering:
        - If from_ts and to_ts are both provided and from_ts > to_ts, return results
          in reverse-chronological order (newest first).
        - Otherwise return results in chronological order (oldest first).

        Args:
            space_id: Space identifier
            topic_id: Topic identifier within the space
            from_ts: Optional start timestamp (inclusive)
            to_ts: Optional end timestamp (inclusive)
            limit: Maximum number of messages to return

        Returns:
            List of message dictionaries in the requested order, each containing:
                - message_hash: Content-addressed hash of the message
                - topic_id: Topic identifier
                - type: Message type or state path
                - prev_hash: Hash of previous message in chain
                - data: Message data (encrypted for chat, base64 for state)
                - sender: Public key of sender
                - signature: Cryptographic signature
                - server_timestamp: Unix timestamp from server
                - state_head: Required-nullable signed state anchor
        """
        pass

    @abstractmethod
    def get_message_by_hash(
        self,
        space_id: str,
        topic_id: str,
        message_hash: str
    ) -> Optional[Dict[str, Any]]:
        """
        Get a specific message by its hash

        Args:
            space_id: Space identifier
            topic_id: Topic identifier within the space
            message_hash: Content-addressed hash of the message

        Returns:
            Dictionary containing:
                - message_hash: Content-addressed hash of the message
                - topic_id: Topic identifier
                - type: Message type or state path
                - prev_hash: Hash of previous message in chain
                - data: Message data (encrypted for chat, base64 for state)
                - sender: Public key of sender
                - signature: Cryptographic signature
                - server_timestamp: Unix timestamp from server
                - state_head: Required-nullable signed state anchor
            None if message doesn't exist
        """
        pass

    @abstractmethod
    def get_chain_head(
        self,
        space_id: str,
        topic_id: str
    ) -> Optional[Dict[str, Any]]:
        """
        Get the most recent message in a topic (chain head)

        Args:
            space_id: Space identifier
            topic_id: Topic identifier within the space

        Returns:
            Dictionary containing:
                - message_hash: Hash of the most recent message
            None if topic has no messages
        """
        pass

    @abstractmethod
    def get_most_recent_message(
        self,
        space_id: str,
        topic_id: str,
        type: str,
        at_or_before: Optional[int] = None
    ) -> Optional[Dict[str,Any]]:
        """
        Get the most recent message of a given type

        Args:
            space_id: Space identifier
            topic_id: Topic identifier within the space
            type: Message type within the topic
            at_or_before: If given, only consider messages whose server_timestamp
                is at or before this time (ms). Timestamps strictly increase along
                a topic's chain, so this is the value as of that point in the chain.

        Returns:
            Dictionary containing:
                - message_hash: Hash of the most recent message
                - topic_id: Topic identifier
                - type: Message type or state path
                - prev_hash: Hash of previous message in chain
                - data: Message data (encrypted for chat, base64 for state)
                - sender: Public key of sender
                - signature: Cryptographic signature
                - server_timestamp: Unix timestamp from server
                - state_head: Required-nullable signed state anchor
            None if topic has no messages
        """

    @abstractmethod
    def get_current_state(
        self,
        space_id: str,
        path: str
    ) -> Optional[Dict[str, Any]]:
        """
        Get the current state message at a path: the most recent message on the
        "state" topic with this type, or None if there is none or it's a delete.

        Read from the current-state index, which is updated in the same
        transaction as the chain append, so it always agrees with the chain.

        Returns:
            Message dictionary (same fields as get_most_recent_message), or None
        """
        pass

    @abstractmethod
    def list_current_state(
        self,
        space_id: str,
        prefix: str
    ) -> List[Dict[str, Any]]:
        """
        List the current state message of every path starting with prefix.

        Exactly what replaying the whole state topic gives: for each path its
        most recent message, leaving out paths whose most recent message is a
        delete (deletes don't cascade to paths below). No limit.

        Returns:
            Message dictionaries ordered by path
        """
        pass

    @abstractmethod
    def initialize_tool_usage(self, space_id: str, tool_id: str) -> None:
        """
        Create the usage record for a use-limited tool, with use_count=0, if
        there isn't one yet. Never resets an existing record.

        Called after an authorized create of auth/tools/{tool_id} has been
        committed. A tool that's deleted and created again keeps its count.

        Args:
            space_id: Space identifier
            tool_id: Tool identifier (T_*)
        """
        pass

    @abstractmethod
    def try_consume_tool_use(
        self,
        space_id: str,
        tool_id: str,
        use_limit: int,
        timestamp: int
    ) -> bool:
        """
        Atomically count one use of a tool if it has fewer than use_limit uses.

        One atomic "increment if below limit" step (a conditional UPDATE in
        SQL, a transaction in Firestore), so parallel requests, on any number of
        instances, never take the count past use_limit. A tool with no record
        yet counts as 0 uses (a record is created).

        This is operational metadata (NOT part of space state).

        Args:
            space_id: Space identifier
            tool_id: Tool identifier (T_*)
            use_limit: The tool's use_limit
            timestamp: Current timestamp in milliseconds

        Returns:
            True if the use was counted, False if the limit was already reached
        """
        pass

    @abstractmethod
    def release_tool_use(self, space_id: str, tool_id: str) -> None:
        """
        Give back a use counted by try_consume_tool_use, because the write it
        was reserved for failed. Never takes the count below 0.
        """
        pass

    @abstractmethod
    def get_tool_usage(self, space_id: str, tool_id: str) -> Optional[Dict[str, Any]]:
        """
        Get tool usage statistics.

        This is operational metadata (NOT part of space state).

        Args:
            space_id: Space identifier
            tool_id: Tool identifier (T_*)

        Returns:
            Dictionary with use_count and last_used_at, or None if tool has not been used
        """
        pass
