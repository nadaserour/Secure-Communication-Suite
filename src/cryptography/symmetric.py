"""AES-EAX authenticated encryption (Member 1).

AES in EAX mode encrypts *and* authenticates in a single pass: it produces a
ciphertext and a 16-byte tag that covers both the ciphertext and any associated
data (AAD). The tag is what proves a message was not tampered with.

Two rules matter and are easy to get wrong:

1. **A fresh cipher object per call.** An EAX cipher object may encrypt only once;
   reusing it raises or silently produces nonsense.
2. **A fresh nonce per message.** The nonce is not secret, but it must never repeat
   under the same key. Repeating it destroys IND-CPA security, so it is generated
   with a cryptographic RNG every time.
"""
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

KEY_SIZES = (16, 24, 32)
NONCE_LEN = 16
TAG_LEN = 16


def _check_key(key: bytes) -> bytes:
    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("key must be bytes")
    key = bytes(key)
    if len(key) not in KEY_SIZES:
        raise ValueError(f"AES key must be {KEY_SIZES[0]}, {KEY_SIZES[1]} or {KEY_SIZES[2]} bytes")
    return key


def _check_aad(aad) -> bytes:
    if aad is None:
        return b""
    if not isinstance(aad, (bytes, bytearray)):
        raise TypeError("aad must be bytes")
    return bytes(aad)


def encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple:
    """Encrypt `plaintext` with AES-EAX.

    Returns ``(nonce, ciphertext, tag)``. The nonce must be stored alongside the
    ciphertext: it is needed to decrypt. `aad` is authenticated but not encrypted.
    """
    key = _check_key(key)
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")
    aad = _check_aad(aad)

    nonce = get_random_bytes(NONCE_LEN)
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)
    if aad:
        cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(bytes(plaintext))
    return nonce, ciphertext, tag


def decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes,
            aad: bytes = b"") -> bytes:
    """Decrypt and verify an AES-EAX message.

    Raises ``ValueError`` when the tag does not match, which means the ciphertext,
    the tag or the AAD was modified. The plaintext is never returned in that case.
    """
    key = _check_key(key)
    if not isinstance(nonce, (bytes, bytearray)):
        raise TypeError("nonce must be bytes")
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("ciphertext must be bytes")
    if not isinstance(tag, (bytes, bytearray)):
        raise TypeError("tag must be bytes")
    aad = _check_aad(aad)

    cipher = AES.new(key, AES.MODE_EAX, nonce=bytes(nonce))
    if aad:
        cipher.update(aad)
    return cipher.decrypt_and_verify(bytes(ciphertext), bytes(tag))
