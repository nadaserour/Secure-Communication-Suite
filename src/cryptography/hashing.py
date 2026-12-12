"""SHA-256 hashing and message-integrity verification (Member 3).

A plain SHA-256 digest detects accidental or unauthorised changes only when the
digest itself is protected. Anyone who can replace both the data and its digest
passes the check, so the digest must travel inside an authenticated channel
(here: inside the AES-EAX ciphertext built by message_handler).

Do NOT use these functions for passwords: SHA-256 is fast, which makes guessing
cheap. Passwords go through src.authentication.password_manager.
"""
import hashlib
import hmac

DIGEST_SIZE = 32  # bytes

_BYTES_TYPES = (bytes, bytearray, memoryview)


def sha256_digest(data: bytes) -> bytes:
    """Return the 32-byte SHA-256 digest of `data`."""
    if not isinstance(data, _BYTES_TYPES):
        raise TypeError("data must be bytes")
    return hashlib.sha256(data).digest()


def verify_digest(data: bytes, digest: bytes) -> bool:
    """Return True if `digest` is the SHA-256 digest of `data`.

    The comparison takes constant time, so response timing does not reveal how
    many leading bytes of a forged digest were correct.
    """
    if not isinstance(digest, _BYTES_TYPES):
        raise TypeError("digest must be bytes")
    return hmac.compare_digest(sha256_digest(data), bytes(digest))
