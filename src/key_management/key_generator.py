"""
Generates secure random keys fo and attaches the minimal metadata needed for 
key lifecycle management (key id, creation time, expiry, status).

All randomness comes from the operating system CSPRNG (secrets / Crypto.Random).
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Optional

from Crypto.Random import get_random_bytes

# Valid AES key sizes in bytes
VALID_AES_KEY_SIZES = (16, 24, 32)
DEFAULT_AES_KEY_SIZE = 32  # AES-256

# Key lifecycle states.
STATUS_ACTIVE = "active"
STATUS_ROTATED = "rotated"
STATUS_REVOKED = "revoked"
STATUS_EXPIRED = "expired"

KEY_TYPE_AES = "AES"
KEY_TYPE_SESSION = "AES-SESSION"

DEFAULT_KEY_LIFETIME_SECONDS = 30 * 24 * 3600  # 30 days
DEFAULT_SESSION_KEY_LIFETIME_SECONDS = 3600  # 1 hour


class KeyGenerationError(ValueError):
    """Raised when key generation parameters are invalid."""

@dataclass
class KeyRecord:
    """
    A generated key plus lifecycle metadata.
    """

    key: bytes = field(repr=False)  # repr = False: never leak the key in logs
    key_id: str
    key_type: str
    size_bits: int
    created_at: float
    expires_at: Optional[float]
    status: str = STATUS_ACTIVE

    def is_expired(self, now: Optional[float] = None) -> bool:
        if self.expires_at is None:
            return False
        return (time.time() if now is None else now) >= self.expires_at

    def is_usable(self, now: Optional[float] = None) -> bool:
        """True only if the key is active and not expired."""
        return self.status == STATUS_ACTIVE and not self.is_expired(now)

    def to_metadata(self) -> dict:
        """
        Non-secret metadata.
        """
        return {
            "key_id": self.key_id,
            "key_type": self.key_type,
            "size_bits": self.size_bits,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "status": self.status,
        }

def _validate_key_size(key_size: int) -> None:
    if key_size not in VALID_AES_KEY_SIZES:
        raise KeyGenerationError(
            f"Invalid AES key size {key_size!r}; must be one of "
            f"{VALID_AES_KEY_SIZES} bytes"
        )

def generate_aes_key(key_size: int = DEFAULT_AES_KEY_SIZE) -> bytes:
    """Return secure random bytes.

    Args:
        key_size: 16, 24 or 32 bytes (AES-128/192/256). Default 32.
    """
    _validate_key_size(key_size)
    return get_random_bytes(key_size)

def generate_key_id() -> str:
    """Random, unguessable identifier (128-bit, hex) for a key."""
    return secrets.token_hex(16)

def generate_key_record(
    key_size: int = DEFAULT_AES_KEY_SIZE,
    key_type: str = KEY_TYPE_AES,
    lifetime_seconds: Optional[int] = DEFAULT_KEY_LIFETIME_SECONDS,
) -> KeyRecord:
    """Generate an AES key with lifecycle metadata.

    Args:
        key_size: AES key size in bytes (16/24/32).
        key_type: Label for the key's role.
        lifetime_seconds: Validity period, None = no expiry.
    """
    if lifetime_seconds is not None and lifetime_seconds <= 0:
        raise KeyGenerationError("lifetime_seconds must be positive or None")
    now = time.time()
    return KeyRecord(
        key=generate_aes_key(key_size),
        key_id=generate_key_id(),
        key_type=key_type,
        size_bits=key_size * 8,
        created_at=now,
        expires_at=None if lifetime_seconds is None else now + lifetime_seconds,
        status=STATUS_ACTIVE,
    )

# used in RSA
def generate_session_key(
    key_size: int = DEFAULT_AES_KEY_SIZE,
    lifetime_seconds: Optional[int] = DEFAULT_SESSION_KEY_LIFETIME_SECONDS,
) -> KeyRecord:
    """
    Generate a short-lived AES session key.
    """
    return generate_key_record(
        key_size=key_size,
        key_type=KEY_TYPE_SESSION,
        lifetime_seconds=lifetime_seconds,
    )

def generate_nonce(length: int = 16) -> bytes:
    """Random nonce"""
    if length < 8:
        raise KeyGenerationError("nonce length must be at least 8 bytes")
    return get_random_bytes(length)

# used in hashing
def generate_salt(length: int = 16) -> bytes:
    """Random salt helper"""
    if length < 16:
        raise KeyGenerationError("salt length must be at least 16 bytes")
    return get_random_bytes(length)