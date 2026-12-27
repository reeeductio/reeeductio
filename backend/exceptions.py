"""
Custom exceptions for the messaging system
"""


class SpaceNotFoundError(Exception):
    """
    Raised when a space is requested but has not been registered in the admin space.

    Client should register the space in the admin space before attempting to use it.
    """
    pass


class ChainConflictError(Exception):
    """
    Base class for optimistic chain conflicts.

    This indicates a concurrent write conflict - another message was added
    to the destination or state topic between the client's read and append.
    State-anchor mismatches use StateHeadConflictError so callers can
    distinguish them from destination-topic and other chain conflicts.

    Client should:
    1. Get the new chain head
    2. Re-validate their operation against current state
    3. Retry with the new prev_hash
    """
    pass


class StateHeadConflictError(ChainConflictError):
    """Raised when a signed state_head is not the current state-chain head."""
    pass
