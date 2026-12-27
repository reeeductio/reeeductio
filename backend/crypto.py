"""
Cryptographic utilities for E2EE messaging system

Provides hash computation and message signature verification.
All signature inputs are built in signatures.py.
Uses typed identifiers for all public keys and hashes.
"""

import hashlib
import base64
import json
from typing import Optional
import signatures
from identifiers import (
    TypedIdentifier,
    encode_space_id, encode_user_id, encode_message_id, encode_blob_id,
    extract_public_key, extract_hash,
    decode_canonical_message_id
)
from message_frame import encode_message_frame


class CryptoUtils:
    """Cryptographic operations for the messaging system"""
    
    @staticmethod
    def base64_encode(data: bytes) -> str:
        """Encode bytes to base64 string"""
        return base64.b64encode(data).decode('utf-8')
    
    @staticmethod
    def base64_decode(data: str) -> bytes:
        """Decode base64 string to bytes"""
        return base64.b64decode(data)
    
    @staticmethod
    def base64_encode_object(obj: object) -> str:
        """Encode JSON-compatible object to base64 string"""
        return CryptoUtils.base64_encode(json.dumps(obj).encode())

    def compute_message_hash(
        self,
        space_id: str,
        topic_id: str,
        msg_type: str,
        prev_hash: Optional[str],
        data: str,
        sender: str,
        state_head: Optional[str]
    ) -> str:
        """Hash the canonical binary frame as a typed message identifier."""
        frame = encode_message_frame(
            space_id, topic_id, msg_type, prev_hash, data, sender, state_head
        )
        return encode_message_id(hashlib.sha256(frame).digest())

    def verify_message_signature(
        self,
        message_hash: str,
        signature: bytes,
        sender_public_key: bytes
    ) -> bool:
        """
        Verify Ed25519 signature on a message hash

        Args:
            message_hash: Typed message identifier (44-char base64)
            signature: Signature bytes
            sender_public_key: Ed25519 public key bytes (32 bytes)

        Returns:
            True if signature is valid

        Raises:
            ValueError: If message_hash is not a MESSAGE type identifier
        """
        # The signature covers the labelled typed identifier (see signatures.py).
        tid = decode_canonical_message_id(message_hash)
        return signatures.verify(
            signatures.message_signing_input(tid.to_bytes()), signature, sender_public_key
        )

    @staticmethod
    def sha256_hash(data: bytes) -> bytes:
        """
        Compute SHA256 hash and return raw bytes

        Args:
            data: Raw bytes to hash

        Returns:
            32-byte SHA256 hash
        """
        return hashlib.sha256(data).digest()

    @staticmethod
    def sha256_hash_str(text: str) -> bytes:
        """
        Compute SHA256 hash of string and return raw bytes

        Args:
            text: String to hash

        Returns:
            32-byte SHA256 hash
        """
        return hashlib.sha256(text.encode('utf-8')).digest()

    @staticmethod
    def compute_blob_id(data: bytes) -> str:
        """
        Compute blob ID from data (SHA256 hash as typed identifier)

        Args:
            data: Raw blob data

        Returns:
            Typed blob identifier (44-char base64)
        """
        hash_bytes = CryptoUtils.sha256_hash(data)
        return encode_blob_id(hash_bytes)
