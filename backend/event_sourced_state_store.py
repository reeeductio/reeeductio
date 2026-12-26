from state_store import StateStore
from message_store import MessageStore

from typing import Any, Dict, List, Optional

def is_delete(msg: Dict[str, Any]) -> bool:
    """A state message with empty data deletes the value at its path."""
    return not msg.get("data")


class EventSourcedStateStore(StateStore):
    """
    State read from the "state" topic of a message store.

    Current state comes from the message store's current-state index, which is
    updated in the same transaction as each chain append, so it always matches
    a replay of the chain. Nothing is cached here: every read goes to the
    store, so no instance serves state another instance has changed (H8).
    Callers cache only facts keyed by message hash, which never change.
    """

    def __init__(self,
                 message_store: MessageStore
    ):
        super().__init__()
        self.message_store = message_store

    def get_state(
        self,
        space_id: str,
        path: str
    ) -> Optional[Dict[str, Any]]:
        """
        Get the current state message at a path, or None if there is none.

        A state message with empty data is a delete, effective from that point
        in the chain, so a path whose most recent message is a delete has no
        current state.
        """
        msg = self.message_store.get_current_state(space_id, path)
        if msg is None or is_delete(msg):
            return None
        return msg

    def get_state_at(
        self,
        space_id: str,
        path: str,
        at_or_before: int
    ) -> Optional[Dict[str, Any]]:
        """
        Get the state message at a path as of a timestamp, or None if there was
        no value then. History doesn't change, but this isn't cached here;
        callers cache what they derive from it.
        """
        msg = self.message_store.get_most_recent_message(
            space_id=space_id,
            topic_id="state",
            type=path,
            at_or_before=at_or_before
        )
        if msg is None or is_delete(msg):
            return None
        return msg

    def list_state(
        self,
        space_id: str,
        prefix: str
    ) -> List[Dict[str, Any]]:
        """
        List the current state of every path starting with prefix, by path.

        The most recent message for each path, leaving out paths whose most
        recent message is a delete, with no limit: the same result as replaying
        the whole chain.
        """
        return [
            msg for msg in self.message_store.list_current_state(space_id, prefix)
            if not is_delete(msg)
        ]
