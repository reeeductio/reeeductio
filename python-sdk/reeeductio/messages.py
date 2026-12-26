"""
Message handling helpers for reeeductio.

Provides utilities for message encryption, chain validation, and posting.
"""

from __future__ import annotations

import base64

import httpx

from . import signatures
from .crypto import (
    Ed25519KeyPair,
    compute_hash,
    decode_base64,
    decrypt_aes_gcm,
    encode_base64,
    to_message_id,
)
from .exceptions import ChainConflictError, ChainError, NotFoundError, SignatureError, ValidationError
from .models import Message, MessageCreated


def compute_message_hash(
    space_id: str,
    topic_id: str,
    msg_type: str,
    prev_hash: str | None,
    data_b64: str,
    sender: str,
) -> str:
    """
    Compute message hash for chain validation.

    Hash is computed over: space_id|topic_id|msg_type|prev_hash|data_b64|sender

    Args:
        space_id: Typed space identifier
        topic_id: Topic identifier
        msg_type: Message type (or state path for state messages)
        prev_hash: Typed hash of previous message (None for first message)
        data_b64: Base64-encoded message data
        sender: Typed sender identifier

    Returns:
        Typed message hash (44-char base64)
    """
    prev_hash_str = prev_hash if prev_hash else "null"
    hash_input = f"{space_id}|{topic_id}|{msg_type}|{prev_hash_str}|{data_b64}|{sender}".encode()

    hash_bytes = compute_hash(hash_input)
    return to_message_id(hash_bytes)


def post_message(
    client: httpx.Client,
    space_id: str,
    topic_id: str,
    msg_type: str,
    data: bytes,
    prev_hash: str | None,
    sender_public_key_typed: str,
    sender_private_key: bytes,
) -> MessageCreated:
    """
    Post a message to a topic.

    Handles hash computation and signature creation.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        topic_id: Topic identifier
        msg_type: Message type/category (or state path for state messages)
        data: Encrypted message data
        prev_hash: Hash of previous message (None for first message)
        sender_public_key_typed: Typed sender public key
        sender_private_key: Sender's private key for signing

    Returns:
        MessageCreated with message_hash and server_timestamp

    Raises:
        ChainConflictError: If prev_hash is not the topic's current head (HTTP 409)
        ChainError: If message posting fails
    """
    # Base64-encode data for the request and hash computation
    data_b64 = encode_base64(data)

    # Compute message hash
    message_hash = compute_message_hash(
        space_id=space_id,
        topic_id=topic_id,
        msg_type=msg_type,
        prev_hash=prev_hash,
        data_b64=data_b64,
        sender=sender_public_key_typed,
    )

    # Sign "reeeductio message v1|" + the typed message hash bytes
    signature = signatures.sign(signatures.message_signing_input(message_hash), sender_private_key)

    # Create request body
    body = {
        "type": msg_type,
        "prev_hash": prev_hash,
        "data": data_b64,
        "message_hash": message_hash,
        "signature": encode_base64(signature),
    }

    # Post message
    try:
        response = client.post(
            f"/spaces/{space_id}/topics/{topic_id}/messages",
            json=body,
        )
        response.raise_for_status()
        result = response.json()
        return MessageCreated(
            message_hash=result["message_hash"],
            server_timestamp=result["server_timestamp"],
        )
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 409:
            raise ChainConflictError(f"Chain conflict posting message: {e.response.text}") from e
        raise ChainError(f"Failed to post message: {e.response.text}") from e
    except Exception as e:
        raise ChainError(f"Failed to post message: {e}") from e


async def post_message_async(
    client: httpx.AsyncClient,
    space_id: str,
    topic_id: str,
    msg_type: str,
    data: bytes,
    prev_hash: str | None,
    sender_public_key_typed: str,
    sender_private_key: bytes,
) -> MessageCreated:
    """
    Async version of post_message.

    Args:
        client: Authenticated async httpx client
        space_id: Typed space identifier
        topic_id: Topic identifier
        msg_type: Message type/category (or state path for state messages)
        data: Encrypted message data
        prev_hash: Hash of previous message (None for first message)
        sender_public_key_typed: Typed sender public key
        sender_private_key: Sender's private key for signing

    Returns:
        MessageCreated with message_hash and server_timestamp

    Raises:
        ChainConflictError: If prev_hash is not the topic's current head (HTTP 409)
        ChainError: If message posting fails
    """
    # Base64-encode data for the request and hash computation
    data_b64 = encode_base64(data)

    # Compute message hash
    message_hash = compute_message_hash(
        space_id=space_id,
        topic_id=topic_id,
        msg_type=msg_type,
        prev_hash=prev_hash,
        data_b64=data_b64,
        sender=sender_public_key_typed,
    )

    # Sign "reeeductio message v1|" + the typed message hash bytes
    signature = signatures.sign(signatures.message_signing_input(message_hash), sender_private_key)

    # Create request body
    body = {
        "type": msg_type,
        "prev_hash": prev_hash,
        "data": data_b64,
        "message_hash": message_hash,
        "signature": encode_base64(signature),
    }

    # Post message
    try:
        response = await client.post(
            f"/spaces/{space_id}/topics/{topic_id}/messages",
            json=body,
        )
        response.raise_for_status()
        result = response.json()
        return MessageCreated(
            message_hash=result["message_hash"],
            server_timestamp=result["server_timestamp"],
        )
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 409:
            raise ChainConflictError(f"Chain conflict posting message: {e.response.text}") from e
        raise ChainError(f"Failed to post message: {e.response.text}") from e
    except Exception as e:
        raise ChainError(f"Failed to post message: {e}") from e


def _list_params(from_timestamp: int | None, to_timestamp: int | None, limit: int) -> dict[str, int]:
    params: dict[str, int] = {"limit": limit}
    if from_timestamp is not None:
        params["from"] = from_timestamp
    if to_timestamp is not None:
        params["to"] = to_timestamp
    return params


def _messages_from_response(space_id: str, topic_id: str, response: httpx.Response) -> list[Message]:
    """Parse and verify a message-list response. Shared by get_messages and get_messages_async."""
    try:
        response.raise_for_status()
        data = response.json()
        messages = [Message(**msg) for msg in data.get("messages", [])]
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            return []
        raise ValidationError(f"Failed to get messages: {e.response.text}") from e
    except Exception as e:
        raise ValidationError(f"Failed to get messages: {e}") from e
    # Outside the try, so verification errors aren't rewrapped as ValidationError
    for msg in messages:
        verify_message(space_id, msg, topic_id=topic_id)
    return messages


def _message_from_response(
    space_id: str,
    topic_id: str,
    message_hash: str,
    response: httpx.Response,
    none_on_http_error: bool,
) -> Message | None:
    """Parse and verify a single-message response. Shared by get_message and get_message_async."""
    try:
        response.raise_for_status()
        msg = Message(**response.json())
    except httpx.HTTPStatusError as e:
        if none_on_http_error:
            return None
        if e.response.status_code == 404:
            raise NotFoundError(f"Message not found: {message_hash}") from e
        raise ValidationError(f"Failed to get message: {e.response.text}") from e
    except Exception as e:
        raise ValidationError(f"Failed to get message: {e}") from e
    # Outside the try, so verification errors aren't rewrapped as ValidationError
    verify_message(space_id, msg, topic_id=topic_id, message_hash=message_hash)
    return msg


def get_messages(
    client: httpx.Client,
    space_id: str,
    topic_id: str,
    from_timestamp: int | None = None,
    to_timestamp: int | None = None,
    limit: int = 100,
) -> list[Message]:
    """
    Get messages from a topic.

    Each message's hash, signature and topic are verified. Whether its
    sender was allowed to post it is not: that needs the verified state,
    which Space.get_messages checks.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        topic_id: Topic identifier
        from_timestamp: Optional start timestamp (milliseconds)
        to_timestamp: Optional end timestamp (milliseconds)
        limit: Maximum number of messages to return

    Returns:
        List of messages, each verified with verify_message (empty if the topic doesn't exist)

    Raises:
        ChainError: If a message's hash or topic doesn't match
        SignatureError: If a message's signature is invalid
        ValidationError: If request fails
    """
    try:
        response = client.get(
            f"/spaces/{space_id}/topics/{topic_id}/messages",
            params=_list_params(from_timestamp, to_timestamp, limit),
        )
    except Exception as e:
        raise ValidationError(f"Failed to get messages: {e}") from e
    return _messages_from_response(space_id, topic_id, response)


async def get_messages_async(
    client: httpx.AsyncClient,
    space_id: str,
    topic_id: str,
    from_timestamp: int | None = None,
    to_timestamp: int | None = None,
    limit: int = 100,
) -> list[Message]:
    """Async version of get_messages."""
    try:
        response = await client.get(
            f"/spaces/{space_id}/topics/{topic_id}/messages",
            params=_list_params(from_timestamp, to_timestamp, limit),
        )
    except Exception as e:
        raise ValidationError(f"Failed to get messages: {e}") from e
    return _messages_from_response(space_id, topic_id, response)


def get_message(
    client: httpx.Client,
    space_id: str,
    topic_id: str,
    message_hash: str,
    none_on_http_error: bool = False,
) -> Message | None:
    """
    Get one message by hash.

    The message's hash, signature and topic are verified, and it must be the
    message asked for. Whether its sender was allowed to post it is not: that
    needs the verified state, which Space.get_message checks.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        topic_id: Topic identifier
        message_hash: Typed message identifier
        none_on_http_error: Return None instead of raising on any HTTP error
            status (used when filling gaps, where a missing message ends the walk)

    Returns:
        The verified message, or None (only with none_on_http_error)

    Raises:
        NotFoundError: If the server has no such message (HTTP 404)
        ChainError: If the message isn't the one asked for, or its hash is wrong
        SignatureError: If the message's signature is invalid
        ValidationError: If the request fails
    """
    try:
        response = client.get(f"/spaces/{space_id}/topics/{topic_id}/messages/{message_hash}")
    except Exception as e:
        raise ValidationError(f"Failed to get message: {e}") from e
    return _message_from_response(space_id, topic_id, message_hash, response, none_on_http_error)


async def get_message_async(
    client: httpx.AsyncClient,
    space_id: str,
    topic_id: str,
    message_hash: str,
    none_on_http_error: bool = False,
) -> Message | None:
    """Async version of get_message."""
    try:
        response = await client.get(f"/spaces/{space_id}/topics/{topic_id}/messages/{message_hash}")
    except Exception as e:
        raise ValidationError(f"Failed to get message: {e}") from e
    return _message_from_response(space_id, topic_id, message_hash, response, none_on_http_error)


_MAX_SAFE_INTEGER = 2**53 - 1
_MESSAGE_STRING_FIELDS = ("message_hash", "topic_id", "type", "sender", "signature", "data")


def is_safe_integer(value: object) -> bool:
    """An int (not a bool) that JavaScript can represent exactly, as the TS SDK requires."""
    return isinstance(value, int) and not isinstance(value, bool) and -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER


def _message_field_problem(msg: Message) -> str | None:
    for field in _MESSAGE_STRING_FIELDS:
        if not isinstance(getattr(msg, field, None), str):
            return f"has a non-string {field}"
    if msg.prev_hash is not None and not isinstance(msg.prev_hash, str):
        return "has a prev_hash that is neither a string nor None"
    if not is_safe_integer(msg.server_timestamp):
        return "has a server_timestamp that is not a safe integer"
    return None


def validate_message_fields(msg: Message) -> None:
    """
    Check that a message from the server has the field types the protocol uses.

    Message is a plain dataclass, so Message(**json) accepts any JSON types.
    The hash input is built with string formatting, and timestamps are
    compared for ordering and expiry, so a value of the wrong type (a list,
    a bool or float timestamp) must be rejected before anything else. Mirrors
    validateMessageFields in the TS SDK.

    Raises:
        ValidationError: If any field has the wrong type
    """
    problem = _message_field_problem(msg)
    if problem is not None:
        hash_ = msg.message_hash if isinstance(getattr(msg, "message_hash", None), str) else "(unknown)"
        raise ValidationError(f"Message {hash_} from the server {problem}")


def verify_message_hash(space_id: str, msg: Message) -> bool:
    """
    Verify that a message's hash matches its content.

    Args:
        space_id: Typed space identifier
        msg: Message to verify

    Returns:
        True if hash is valid, False otherwise (including when data is missing
        or any field has the wrong type; see validate_message_fields)
    """
    if _message_field_problem(msg) is not None:
        return False

    expected_hash = compute_message_hash(
        space_id=space_id,
        topic_id=msg.topic_id,
        msg_type=msg.type,
        prev_hash=msg.prev_hash,
        data_b64=msg.data,
        sender=msg.sender,
    )

    return msg.message_hash == expected_hash


def verify_message(
    space_id: str,
    msg: Message,
    *,
    topic_id: str | None = None,
    msg_type: str | None = None,
    message_hash: str | None = None,
) -> None:
    """
    Verify a message received from the server.

    Checks that the message is the one that was asked for (topic, type and
    hash, when given), that its hash matches its content, and that it was
    signed by its sender. A missing data field is a failure. Empty data
    (a state delete) is hashed like any other value.

    This proves only that the sender's key signed the message, not that the
    sender is a member allowed to send it.

    Args:
        space_id: Typed space identifier the message was requested from
        msg: Message returned by the server
        topic_id: If given, the topic the message was requested from
        msg_type: If given, the required message type (the path, for state)
        message_hash: If given, the hash the message was requested by

    Raises:
        ValidationError: If a field has the wrong type
        ChainError: If the message doesn't match the request or its hash is wrong
        SignatureError: If the signature is missing, malformed or invalid
    """
    validate_message_fields(msg)
    if topic_id is not None and msg.topic_id != topic_id:
        raise ChainError(f"Message {msg.message_hash} is in topic {msg.topic_id!r}, expected {topic_id!r}")
    if msg_type is not None and msg.type != msg_type:
        raise ChainError(f"Message {msg.message_hash} has type {msg.type!r}, expected {msg_type!r}")
    if message_hash is not None and msg.message_hash != message_hash:
        raise ChainError(f"Server returned message {msg.message_hash} when asked for {message_hash}")
    if not verify_message_hash(space_id, msg):
        raise ChainError(f"Message hash verification failed for {msg.message_hash}")
    try:
        public_key = Ed25519KeyPair.from_typed_public_key(msg.sender)
        signature = decode_base64(msg.signature)
        signed_bytes = signatures.message_signing_input(msg.message_hash)
    except Exception as e:
        raise SignatureError(f"Message {msg.message_hash} has a malformed sender or signature: {e}") from e
    if not signatures.verify(signed_bytes, signature, public_key):
        raise SignatureError(f"Message {msg.message_hash} failed signature verification")


def validate_message_chain(space_id: str, messages: list[Message]) -> bool:
    """
    Validate that a list of messages forms a valid chain.

    Args:
        space_id: Typed space identifier
        messages: List of Message objects in chronological order

    Returns:
        True if chain is valid, False otherwise
    """
    prev_hash = None

    for msg in messages:
        # Check that prev_hash matches
        if msg.prev_hash != prev_hash:
            return False

        if not verify_message_hash(space_id, msg):
            return False

        prev_hash = msg.message_hash

    return True


def validate_message_chain_with_anchor(
    space_id: str,
    messages: list[Message],
    anchor_hash: str | None,
) -> bool:
    """
    Validate that a list of messages forms a valid chain starting from an anchor.

    Args:
        space_id: Typed space identifier
        messages: List of Message objects in chronological order
        anchor_hash: Expected prev_hash of the first message (None for topic start)

    Returns:
        True if chain is valid, False otherwise
    """
    if not messages:
        return True

    # First message must link to anchor
    if messages[0].prev_hash != anchor_hash:
        return False

    # Validate the chain starting from the anchor
    prev_hash = anchor_hash

    for msg in messages:
        # Check that prev_hash matches
        if msg.prev_hash != prev_hash:
            return False

        if not verify_message_hash(space_id, msg):
            return False

        prev_hash = msg.message_hash

    return True


def decrypt_message_data(msg: Message, key: bytes, associated_data: bytes) -> bytes:
    """
    Decrypt the data payload of an encrypted message.

    Decodes the base64 message data and decrypts it using AES-GCM-256
    with the provided topic key.

    Args:
        msg: Message whose data field contains base64-encoded ciphertext
        key: 32-byte AES-256 topic key (derived via derive_topic_key)
        associated_data: AAD the message was encrypted with (see crypto.message_aad)

    Returns:
        Decrypted plaintext bytes

    Raises:
        ValueError: If message has no data
        cryptography.exceptions.InvalidTag: If decryption fails (wrong key or corrupted data)
    """
    if not msg.data:
        raise ValueError(f"Message {msg.message_hash} has no data to decrypt")
    encrypted_bytes = base64.b64decode(msg.data)
    return decrypt_aes_gcm(encrypted_bytes, key, associated_data)


class MessageEncryption:
    """
    Helper class for encrypting/decrypting messages using space key.

    Note: This is a placeholder. Actual encryption implementation depends
    on your chosen symmetric encryption scheme (e.g., AES-GCM, ChaCha20-Poly1305).
    """

    def __init__(self, space_key: bytes):
        """
        Initialize message encryption.

        Args:
            space_key: Shared symmetric key for the space
        """
        self.space_key = space_key

    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt message content.

        Args:
            plaintext: Unencrypted message content

        Returns:
            Encrypted payload

        Note:
            This is a placeholder. Implement with actual encryption
            (e.g., using cryptography library for AES-GCM).
        """
        raise NotImplementedError(
            "Message encryption not yet implemented. Use a library like 'cryptography' to implement AES-GCM or similar."
        )

    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Decrypt message content.

        Args:
            ciphertext: Encrypted message payload

        Returns:
            Decrypted plaintext

        Note:
            This is a placeholder. Implement with actual decryption.
        """
        raise NotImplementedError(
            "Message decryption not yet implemented. Use a library like 'cryptography' to implement AES-GCM or similar."
        )
