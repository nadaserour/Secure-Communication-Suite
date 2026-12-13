"""
Note: a NEW cipher object (and therefore a fresh random nonce) is
created for every message.

Public interface:

    encrypt(key, plaintext, associated_data=None) -> (nonce, ciphertext, tag)
    decrypt(key, nonce, ciphertext, tag, associated_data=None) -> bytes

    encrypt_to_bytes(key, plaintext, associated_data=None) -> bytes
    decrypt_from_bytes(key, blob, associated_data=None) -> bytes
    blob layout = nonce (16) || tag (16) || ciphertext

    encrypt_text / decrypt_text : str convenience wrappers (UTF-8)
"""

from __future__ import annotations
from typing import Optional, Tuple
from Crypto.Cipher import AES
from src.key_management.key_generator import generate_nonce


VALID_KEY_SIZES = (16, 24, 32)
NONCE_SIZE = 16  # bytes
TAG_SIZE = 16  # bytes

# Errors
class SymmetricError(ValueError):
    """Base class for symmetric-encryption errors.

    Derives from ValueError so that callers which catch ValueError - as the
    interface contract in INTERFACES.md specifies for decrypt() - also catch
    these. See the commit message for the full reasoning.
    """


class InvalidKeyError(SymmetricError):
    """Key is missing, wrong type, or has an invalid length."""


class InvalidInputError(SymmetricError):
    """Plaintext / ciphertext / nonce / tag has an invalid type or size."""


class DecryptionError(SymmetricError):
    """Authentication failed: tampered data, wrong key or wrong AAD."""



# Validation helpers
def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)):
        raise InvalidKeyError("key must be bytes")
    if len(key) not in VALID_KEY_SIZES:
        raise InvalidKeyError(
            f"AES key must be {VALID_KEY_SIZES} bytes long, got {len(key)}"
        )


def _check_bytes(name: str, value) -> None:
    if not isinstance(value, (bytes, bytearray)):
        raise InvalidInputError(f"{name} must be bytes")



# Core API (encrypt / decrypt)

def encrypt(
    key: bytes,
    plaintext: bytes,
    associated_data: Optional[bytes] = None,
) -> Tuple[bytes, bytes, bytes]:
    """Encrypt plaintext with AES-EAX.

    Args:
        key: 16/24/32-byte AES key.
        plaintext: data to encrypt (may be empty).
        associated_data: optional header authenticated but NOT encrypted.

    Returns:
        (nonce, ciphertext, tag)
    """
    _check_key(key)
    _check_bytes("plaintext", plaintext)
    if associated_data is not None:
        _check_bytes("associated_data", associated_data)

    nonce = generate_nonce(NONCE_SIZE)  # fresh nonce every call
    cipher = AES.new(bytes(key), AES.MODE_EAX, nonce=nonce, mac_len=TAG_SIZE)
    if associated_data:
        cipher.update(bytes(associated_data))
    ciphertext, tag = cipher.encrypt_and_digest(bytes(plaintext))
    return nonce, ciphertext, tag


def decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """
    Verify the tag and decrypt. Raises DecryptionError on any failure.
    """
    _check_key(key)
    _check_bytes("nonce", nonce)
    _check_bytes("ciphertext", ciphertext)
    _check_bytes("tag", tag)
    if associated_data is not None:
        _check_bytes("associated_data", associated_data)
    if len(nonce) < 8:
        raise InvalidInputError("nonce too short")
    if len(tag) != TAG_SIZE:
        raise InvalidInputError(f"tag must be {TAG_SIZE} bytes, got {len(tag)}")

    try:
        cipher = AES.new(
            bytes(key), AES.MODE_EAX, nonce=bytes(nonce), mac_len=TAG_SIZE
        )
        if associated_data:
            cipher.update(bytes(associated_data))
        return cipher.decrypt_and_verify(bytes(ciphertext), bytes(tag))
    except ValueError as exc:  # raised by PyCryptodome on MAC (TAG) check failure
        raise DecryptionError(
            "Decryption failed: data was tampered with or the key is wrong"
        ) from exc

# Single-blob format (convenient for sockets / files)
def pack(nonce: bytes, tag: bytes, ciphertext: bytes) -> bytes:
    """Serialize as nonce || tag || ciphertext."""
    if len(nonce) != NONCE_SIZE or len(tag) != TAG_SIZE:
        raise InvalidInputError("unexpected nonce/tag length")
    return bytes(nonce) + bytes(tag) + bytes(ciphertext)

def unpack(blob: bytes) -> Tuple[bytes, bytes, bytes]:
    """Inverse of function pack. Returns (nonce, ciphertext, tag)."""
    _check_bytes("blob", blob)
    if len(blob) < NONCE_SIZE + TAG_SIZE:
        raise InvalidInputError("ciphertext blob is too short")
    nonce = bytes(blob[:NONCE_SIZE])
    tag = bytes(blob[NONCE_SIZE : NONCE_SIZE + TAG_SIZE])
    ciphertext = bytes(blob[NONCE_SIZE + TAG_SIZE :])
    return nonce, ciphertext, tag

def encrypt_to_bytes(
    key: bytes, plaintext: bytes, associated_data: Optional[bytes] = None
) -> bytes:
    nonce, ciphertext, tag = encrypt(key, plaintext, associated_data)
    return pack(nonce, tag, ciphertext)

def decrypt_from_bytes(
    key: bytes, blob: bytes, associated_data: Optional[bytes] = None
) -> bytes:
    nonce, ciphertext, tag = unpack(blob)
    return decrypt(key, nonce, ciphertext, tag, associated_data)

# Text convenience wrappers
def encrypt_text(
    key: bytes, text: str, associated_data: Optional[bytes] = None
) -> bytes:
    if not isinstance(text, str):
        raise InvalidInputError("text must be str")
    return encrypt_to_bytes(key, text.encode("utf-8"), associated_data)

def decrypt_text(
    key: bytes, blob: bytes, associated_data: Optional[bytes] = None
) -> str:
    try:
        return decrypt_from_bytes(key, blob, associated_data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidInputError("decrypted data is not valid UTF-8") from exc

if __name__ == "__main__":
    from src.key_management.key_generator import generate_aes_key

    k = generate_aes_key()
    blob = encrypt_text(k, "Hello, Secure Communication Suite!")
    print("blob (hex):", blob.hex())
    print("decrypted :", decrypt_text(k, blob))
