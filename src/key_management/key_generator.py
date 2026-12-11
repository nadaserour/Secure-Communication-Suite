"""Cryptographic key generation (Member 1).

Only random bytes are generated here. The lifecycle of a key - storing it,
rotating it, revoking it - belongs to `key_storage.py`.
"""
from Crypto.Random import get_random_bytes

AES_SIZES = (16, 24, 32)
DEFAULT_AES_SIZE = 32          # AES-256


def generate_aes_key(size: int = DEFAULT_AES_SIZE) -> bytes:
    """Return a fresh random AES key.

    `size` is the key length in bytes: 16, 24 or 32 (AES-128/192/256).
    """
    if isinstance(size, bool) or not isinstance(size, int):
        raise TypeError("size must be an integer")
    if size not in AES_SIZES:
        raise ValueError(f"AES key size must be one of {AES_SIZES}")
    return get_random_bytes(size)
