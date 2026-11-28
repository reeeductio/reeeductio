"""
Unit tests for OPAQUE credential wrapping, including cross-SDK test vectors.

The fixed inputs and blobs are shared with
typescript-sdk/src/__tests__/opaque.test.ts. AES-GCM uses a random IV, so each
blob was produced once by one SDK's wrap function and both SDKs must unwrap it.
"""

import base64

import pytest

from reeeductio.crypto import derive_key, encrypt_aes_gcm
from reeeductio.opaque import CREDENTIAL_WRAP_INFO, unwrap_credentials, wrap_credentials

EXPORT_KEY = bytes(range(64))
PRIVATE_KEY = b"\x11" * 32
SYMMETRIC_ROOT = b"\x22" * 32
USER_SYMMETRIC_KEY = b"\x33" * 32

# Wrapped by Python wrap_credentials (96-byte plaintext)
PYTHON_WRAPPED = (
    "Y+6u9BjLxIB5jx0pnAiMjzJHPnlj/iv2x7njIhM2npEhi+DkzpAHFokwR9ZerGCNwrVx5htGBpPZRbNwTLHc"
    "/y27M2yUzgEgSGjUmcsTU98i/LPndKenpb7sIBZ/SFIXmhuRX7DsJAGNgAAjMljc0jNe6kVKeunpTI36bw=="
)
# Wrapped by TypeScript wrapCredentials (96-byte plaintext)
TS_WRAPPED = (
    "bbjV0uc/8ufXv1/0v//Lsf++nwVzisfkb3GyPuCFxs7BlGH6n17JzlbdmG7ZHgmxx9uCXkwo+8ciGKVunYMp"
    "MyqTEoGXUKFFlJClyVSQYHYEeQrTgrdZYlSzuYZkLzpT/3L59vOZibb/dzGhHnYrJH96ZmNktS8wLj8pnw=="
)
# Legacy format from older TypeScript SDKs: private_key || symmetric_root (64 bytes)
LEGACY_TS_WRAPPED = (
    "ZAwRtXoWA+s+Ts0XzvsZqHIST+OJir7Vd/23dqmMQ6fRSnDn+Yyk0oKVbYy74a9uNi/B7GJvNpTv5CENTOMB"
    "AKsA+S8m+N+xPtn798FH7zjsSau8FG7KvuGvrow="
)


def test_round_trip():
    blob = wrap_credentials(EXPORT_KEY, PRIVATE_KEY, SYMMETRIC_ROOT, USER_SYMMETRIC_KEY)
    assert len(blob) == 12 + 96 + 16
    assert unwrap_credentials(EXPORT_KEY, blob) == (PRIVATE_KEY, SYMMETRIC_ROOT, USER_SYMMETRIC_KEY)


@pytest.mark.parametrize("blob_b64", [PYTHON_WRAPPED, TS_WRAPPED], ids=["python", "typescript"])
def test_unwraps_cross_sdk_vectors(blob_b64):
    blob = base64.b64decode(blob_b64)
    assert unwrap_credentials(EXPORT_KEY, blob) == (PRIVATE_KEY, SYMMETRIC_ROOT, USER_SYMMETRIC_KEY)


def test_unwraps_legacy_64_byte_blob_with_no_user_key():
    blob = base64.b64decode(LEGACY_TS_WRAPPED)
    assert unwrap_credentials(EXPORT_KEY, blob) == (PRIVATE_KEY, SYMMETRIC_ROOT, None)


@pytest.mark.parametrize("length", [0, 32, 63, 65, 95, 97, 128])
def test_rejects_other_lengths(length):
    blob = encrypt_aes_gcm(b"\x00" * length, derive_key(EXPORT_KEY, CREDENTIAL_WRAP_INFO))
    with pytest.raises(ValueError, match="Invalid credential length"):
        unwrap_credentials(EXPORT_KEY, blob)


def test_rejects_wrong_export_key():
    with pytest.raises(Exception):
        unwrap_credentials(b"\xff" * 64, base64.b64decode(TS_WRAPPED))
