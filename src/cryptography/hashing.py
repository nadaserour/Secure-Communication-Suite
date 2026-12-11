"""SHA-256 hashing and constant-time digest verification (Member 3).

The suite uses SHA-256 in three places: as the integrity digest hidden inside every
encrypted message, as the fingerprint of a public key, and as the one-way function
that session tokens are stored under.

Verification is constant-time so an attacker cannot learn a digest byte by byte
from the time the comparison takes.
"""
import hashlib
import hmac

DIGEST_SIZE = 32


def sha256_digest(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of `data`."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes")
    return hashlib.sha256(bytes(data)).digest()


def verify_digest(data: bytes, digest: bytes) -> bool:
    """True when `digest` is the SHA-256 digest of `data`.

    The comparison is constant-time. Malformed input returns False rather than
    raising, so a corrupt record can never crash the caller.
    """
    try:
        expected = sha256_digest(data)
    except TypeError:
        return False
    if not isinstance(digest, (bytes, bytearray, memoryview)):
        return False
    try:
        return hmac.compare_digest(expected, bytes(digest))
    except (TypeError, ValueError):
        return False


def sha256_hex(data: bytes) -> str:
    """The SHA-256 digest of `data` as lowercase hex."""
    return sha256_digest(data).hex()
