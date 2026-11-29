"""
Simple key-value data store helpers for reeeductio.

Provides utilities for reading and writing signed data entries.
"""

from __future__ import annotations

import asyncio
import random
import time
from datetime import datetime, timezone
from typing import Final

import httpx

from . import signatures
from .crypto import Ed25519KeyPair, decode_base64, encode_base64
from .exceptions import ChainConflictError, NotFoundError, SignatureError, ValidationError
from .messages import is_safe_integer, verify_message
from .models import DataEntry, Message

# Pass as state_head to fetch the current state head (and retry if it moves)
CURRENT_HEAD: Final = object()

# Attempts at a data write whose state head moves on before it lands
MAX_STATE_HEAD_ATTEMPTS: Final = 4

# Newest-first query for the state chain head
_HEAD_PARAMS: Final = {"from": 9999999999999, "to": 0, "limit": 1}


def _head_backoff_seconds(attempt: int) -> float:
    return (10 * 2**attempt + random.random() * 20) / 1000


def _head_from_response(space_id: str, response: httpx.Response) -> str | None:
    if response.status_code == 404:
        return None  # Empty topic
    if response.is_error:
        raise ValidationError(f"Failed to get state head: {response.text}")
    msgs = [Message(**m) for m in response.json().get("messages", [])]
    if not msgs:
        return None
    verify_message(space_id, msgs[0], topic_id="state")
    return msgs[0].message_hash


def fetch_state_head(client: httpx.Client, space_id: str) -> str | None:
    """Fetch and verify the current head of the state chain (None if empty)."""
    return _head_from_response(space_id, client.get(f"/spaces/{space_id}/topics/state/messages", params=_HEAD_PARAMS))


async def fetch_state_head_async(client: httpx.AsyncClient, space_id: str) -> str | None:
    """Async version of fetch_state_head."""
    response = await client.get(f"/spaces/{space_id}/topics/state/messages", params=_HEAD_PARAMS)
    return _head_from_response(space_id, response)


def compute_data_signature(
    space_id: str,
    path: str,
    data: bytes,
    signed_at: int,
    private_key: bytes,
    state_head: str | None = None,
) -> bytes:
    """
    Compute signature for data entry.

    Signature is over: "reeeductio data v1|" + space_id|path|base64(data)|signed_at|state_head,
    with state_head "null" if the state chain was empty (see signatures.data_signing_input).

    Args:
        space_id: Typed space identifier
        path: Data path
        data: Data bytes
        signed_at: Unix timestamp in milliseconds
        private_key: Signer's Ed25519 private key
        state_head: State chain head the entry is anchored to

    Returns:
        64-byte signature
    """
    # The server verifies against the base64-encoded data string from the JSON body,
    # so we must sign over the same base64 representation.
    data_b64 = encode_base64(data)
    return signatures.sign(_data_sig_input(space_id, path, data_b64, signed_at, state_head), private_key)


def _data_sig_input(space_id: str, path: str, data_b64: str, signed_at: int, state_head: str | None) -> bytes:
    return signatures.data_signing_input(space_id, path, data_b64, signed_at, state_head)


def validate_data_entry_fields(path: str, entry: DataEntry) -> None:
    """
    Check that a data entry from the server has the field types the protocol uses.

    data, signature and signed_by must be strings, signed_at a safe integer,
    and state_head a string or None. Mirrors validateDataEntryFields in the TS SDK.

    Raises:
        ValidationError: If any field has the wrong type
    """
    for field in ("data", "signature", "signed_by"):
        if not isinstance(getattr(entry, field, None), str):
            raise ValidationError(f"Data entry at {path} from the server has a non-string {field}")
    if not is_safe_integer(entry.signed_at):
        raise ValidationError(f"Data entry at {path} from the server has a signed_at that is not a safe integer")
    if entry.state_head is not None and not isinstance(entry.state_head, str):
        raise ValidationError(f"Data entry at {path} from the server has a state_head that is neither a string nor None")


def verify_data_entry(
    space_id: str,
    path: str,
    entry: DataEntry,
    expected_signer: str | None = None,
) -> None:
    """
    Verify that a data entry was signed for this space and path.

    The signature is checked against the space and path the caller asked for,
    not anything the server reports, so the server cannot serve one path's
    value in place of another's.

    Args:
        space_id: Typed space identifier the entry was requested from
        path: Data path the entry was requested from
        entry: Entry returned by the server
        expected_signer: If given, the entry must be signed by this typed ID

    Raises:
        ValidationError: If a field has the wrong type
        SignatureError: If the signature is invalid or the signer is unexpected
    """
    validate_data_entry_fields(path, entry)
    if expected_signer is not None and entry.signed_by != expected_signer:
        raise SignatureError(
            f"Data at {path} was signed by {entry.signed_by}, expected {expected_signer}"
        )
    try:
        public_key = Ed25519KeyPair.from_typed_public_key(entry.signed_by)
        signature = decode_base64(entry.signature)
    except Exception as e:
        raise SignatureError(f"Data at {path} has a malformed signer or signature: {e}") from e
    # Sign input uses the base64 data string exactly as stored (see compute_data_signature)
    sig_input = _data_sig_input(space_id, path, entry.data, entry.signed_at, entry.state_head)
    if not signatures.verify(sig_input, signature, public_key):
        raise SignatureError(f"Data at {path} failed signature verification")


def get_data(
    client: httpx.Client,
    space_id: str,
    path: str,
    expected_signer: str | None = None,
) -> DataEntry:
    """
    Get data value at path.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        path: Data path (e.g., "profiles/alice", "settings/theme")
        expected_signer: If given, require the entry to be signed by this typed ID

    Returns:
        DataEntry with the stored data, its signature verified

    Raises:
        NotFoundError: If no data exists at this path
        SignatureError: If the entry's signature does not verify for this space and path
        ValidationError: If request fails
    """
    try:
        response = client.get(f"/spaces/{space_id}/data/{path}")
        response.raise_for_status()
        entry = DataEntry(**response.json())
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            raise NotFoundError(f"No data found at path: {path}") from e
        raise ValidationError(f"Failed to get data: {e.response.text}") from e
    except Exception as e:
        raise ValidationError(f"Failed to get data: {e}") from e
    verify_data_entry(space_id, path, entry, expected_signer)
    return entry


async def get_data_async(
    client: httpx.AsyncClient,
    space_id: str,
    path: str,
    expected_signer: str | None = None,
) -> DataEntry:
    """
    Async version of get_data.

    Args:
        client: Authenticated async httpx client
        space_id: Typed space identifier
        path: Data path
        expected_signer: If given, require the entry to be signed by this typed ID

    Returns:
        DataEntry with the stored data, its signature verified

    Raises:
        NotFoundError: If no data exists at this path
        SignatureError: If the entry's signature does not verify for this space and path
        ValidationError: If request fails
    """
    try:
        response = await client.get(f"/spaces/{space_id}/data/{path}")
        response.raise_for_status()
        entry = DataEntry(**response.json())
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            raise NotFoundError(f"No data found at path: {path}") from e
        raise ValidationError(f"Failed to get data: {e.response.text}") from e
    except Exception as e:
        raise ValidationError(f"Failed to get data: {e}") from e
    verify_data_entry(space_id, path, entry, expected_signer)
    return entry


def set_data(
    client: httpx.Client,
    space_id: str,
    path: str,
    data: bytes,
    signed_by: str,
    private_key: bytes,
    state_head: object = CURRENT_HEAD,
) -> int:
    """
    Set data value at path with cryptographic signature, anchored to a state head.

    By default the current state head is fetched and signed, and the write is
    retried with a fresh head if state moves on first. Pass state_head (a
    hash, or None for an empty chain) to make exactly one attempt with it.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        path: Data path
        data: Data to store
        signed_by: Typed user/tool identifier of signer
        private_key: Signer's Ed25519 private key
        state_head: CURRENT_HEAD (default), or an explicit state head

    Returns:
        Timestamp when the data was signed (milliseconds)

    Raises:
        ChainConflictError: If the state head moved (on every attempt)
        ValidationError: If request fails or signature is invalid
    """
    if state_head is not CURRENT_HEAD:
        return _put_data(client, space_id, path, data, signed_by, private_key, state_head)  # type: ignore[arg-type]
    for attempt in range(1, MAX_STATE_HEAD_ATTEMPTS + 1):
        try:
            head = fetch_state_head(client, space_id)
            return _put_data(client, space_id, path, data, signed_by, private_key, head)
        except ChainConflictError:
            if attempt == MAX_STATE_HEAD_ATTEMPTS:
                raise
            time.sleep(_head_backoff_seconds(attempt))
    raise AssertionError("unreachable")


def _put_data(
    client: httpx.Client,
    space_id: str,
    path: str,
    data: bytes,
    signed_by: str,
    private_key: bytes,
    state_head: str | None,
) -> int:
    """
    Send one data write anchored to state_head.

    Args:
        client: Authenticated httpx client
        space_id: Typed space identifier
        path: Data path
        data: Data to store
        signed_by: Typed user/tool identifier of signer
        private_key: Signer's Ed25519 private key
        state_head: Current state chain head (None if empty). The server
            requires the current head; readers check the writer's rights as
            of this point in state.

    Returns:
        Timestamp when the data was signed (milliseconds)

    Raises:
        ChainConflictError: If state_head is no longer the state chain head (HTTP 409)
        ValidationError: If request fails or signature is invalid
    """
    # Current timestamp in milliseconds
    signed_at = int(datetime.now(timezone.utc).timestamp() * 1000)

    # Compute signature
    signature = compute_data_signature(
        space_id=space_id,
        path=path,
        data=data,
        signed_at=signed_at,
        private_key=private_key,
        state_head=state_head,
    )

    # Create request body
    body = {
        "data": encode_base64(data),
        "signature": encode_base64(signature),
        "signed_by": signed_by,
        "signed_at": signed_at,
        "state_head": state_head,
    }

    try:
        response = client.put(f"/spaces/{space_id}/data/{path}", json=body)
        response.raise_for_status()
        result = response.json()
        return result["signed_at"]
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 409:
            raise ChainConflictError(f"State head moved while setting data: {e.response.text}") from e
        raise ValidationError(f"Failed to set data: {e.response.text}") from e
    except Exception as e:
        raise ValidationError(f"Failed to set data: {e}") from e


async def set_data_async(
    client: httpx.AsyncClient,
    space_id: str,
    path: str,
    data: bytes,
    signed_by: str,
    private_key: bytes,
    state_head: object = CURRENT_HEAD,
) -> int:
    """Async version of set_data (fetches the current state head by default)."""
    if state_head is not CURRENT_HEAD:
        return await _put_data_async(client, space_id, path, data, signed_by, private_key, state_head)  # type: ignore[arg-type]
    for attempt in range(1, MAX_STATE_HEAD_ATTEMPTS + 1):
        try:
            head = await fetch_state_head_async(client, space_id)
            return await _put_data_async(client, space_id, path, data, signed_by, private_key, head)
        except ChainConflictError:
            if attempt == MAX_STATE_HEAD_ATTEMPTS:
                raise
            await asyncio.sleep(_head_backoff_seconds(attempt))
    raise AssertionError("unreachable")


async def _put_data_async(
    client: httpx.AsyncClient,
    space_id: str,
    path: str,
    data: bytes,
    signed_by: str,
    private_key: bytes,
    state_head: str | None,
) -> int:
    """
    Send one data write anchored to state_head.

    Args:
        client: Authenticated async httpx client
        space_id: Typed space identifier
        path: Data path
        data: Data to store
        signed_by: Typed user/tool identifier of signer
        private_key: Signer's Ed25519 private key
        state_head: Current state chain head (None if empty). The server
            requires the current head; readers check the writer's rights as
            of this point in state.

    Returns:
        Timestamp when the data was signed (milliseconds)

    Raises:
        ChainConflictError: If state_head is no longer the state chain head (HTTP 409)
        ValidationError: If request fails or signature is invalid
    """
    # Current timestamp in milliseconds
    signed_at = int(datetime.now(timezone.utc).timestamp() * 1000)

    # Compute signature
    signature = compute_data_signature(
        space_id=space_id,
        path=path,
        data=data,
        signed_at=signed_at,
        private_key=private_key,
        state_head=state_head,
    )

    # Create request body
    body = {
        "data": encode_base64(data),
        "signature": encode_base64(signature),
        "signed_by": signed_by,
        "signed_at": signed_at,
        "state_head": state_head,
    }

    try:
        response = await client.put(f"/spaces/{space_id}/data/{path}", json=body)
        response.raise_for_status()
        result = response.json()
        return result["signed_at"]
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 409:
            raise ChainConflictError(f"State head moved while setting data: {e.response.text}") from e
        raise ValidationError(f"Failed to set data: {e.response.text}") from e
    except Exception as e:
        raise ValidationError(f"Failed to set data: {e}") from e
