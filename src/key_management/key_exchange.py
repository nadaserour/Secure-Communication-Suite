"""RSA key exchange: sealing a session key for a specific recipient (Member 2).

The hybrid workflow needs to send an AES session key to someone over a channel
where the attacker may be listening. RSA-OAEP does that: the sender seals the
session key with the recipient's public key, and only the recipient's private
key can open it.

OAEP is used rather than PKCS#1 v1.5 because it is secure against the padding
oracle attacks that broke the older scheme.
"""
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA


def wrap_key(aes_key: bytes, public_pem: bytes) -> bytes:
    """Seal `aes_key` under the recipient's RSA public key."""
    if not isinstance(aes_key, (bytes, bytearray)):
        raise TypeError("aes_key must be bytes")
    if not aes_key:
        raise ValueError("aes_key must not be empty")
    key = RSA.import_key(public_pem)
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    return cipher.encrypt(bytes(aes_key))


def unwrap_key(blob: bytes, private_pem: bytes) -> bytes:
    """Open a sealed key with the matching RSA private key.

    Raises ``ValueError`` when the blob cannot be decrypted - wrong key,
    corrupted blob, or a deliberate tampering attempt.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError("blob must be bytes")
    key = RSA.import_key(private_pem)
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    return cipher.decrypt(bytes(blob))
