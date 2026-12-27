"""
Custom exceptions for reeeductio SDK.
"""


class ReeeductioError(Exception):
    """Base exception for all reeeductio SDK errors."""

    pass


class AuthenticationError(ReeeductioError):
    """Raised when authentication fails."""

    pass


class AuthorizationError(ReeeductioError):
    """Raised when user lacks permission for an operation."""

    pass


class ValidationError(ReeeductioError):
    """Raised when input validation fails."""

    pass


class SignatureError(ValidationError):
    """Raised when a signed entry from the server fails verification.

    For example, a data entry whose signature does not cover the requested
    space and path, or that was signed by someone other than the expected signer.
    """

    pass


class UnauthorizedWriteError(ReeeductioError):
    """Raised when the server presents a write its signer wasn't allowed to make.

    For example, a state change the state before it didn't allow, a message
    from someone without permission to post to its topic, or a data entry
    whose writer couldn't write that path as of its state head. An honest
    server rejects these, so this means the server misbehaved.
    """

    pass


class ChainError(ReeeductioError):
    """Raised for message hash chain problems: a conflicting write or a chain that fails validation."""

    pass


class ConflictError(ReeeductioError):
    """Raised when a write conflicts with the server's current state."""

    pass


class ChainConflictError(ChainError, ConflictError):
    """
    The server rejected a write because its prev_hash is not the topic's
    current chain head (HTTP 409): someone else wrote to the topic first.

    Writes that leave prev_hash to the SDK retry this automatically. Writes
    with an explicit prev_hash (compare-and-swap) raise it to the caller, who
    should re-read the topic and decide whether to try again.
    """

    pass


class StateHeadConflictError(ChainConflictError):
    """A write conflict (HTTP 409) caused by a stale or unverified state_head.

    This is a ChainConflictError so existing automatic retries and caller
    ``except ChainConflictError`` blocks continue to handle state-anchor races.
    Catch this subclass when the caller needs to distinguish a state-head race
    from an ordinary topic prev_hash conflict.
    """

    pass


class NotFoundError(ReeeductioError):
    """Raised when a requested resource is not found."""

    pass


class BlobError(ReeeductioError):
    """Raised for blob-related errors (hash mismatch, too large, etc.)."""

    pass


class NetworkError(ReeeductioError):
    """Raised for network/transport errors."""

    pass


class StreamError(ReeeductioError):
    """Raised for WebSocket streaming errors."""

    pass


class OpaqueError(ReeeductioError):
    """Raised for OPAQUE protocol errors."""

    pass


class OpaqueNotEnabledError(OpaqueError):
    """Raised when OPAQUE is not enabled for a space."""

    pass
