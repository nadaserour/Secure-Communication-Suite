from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA


def _validate_aes_key(aes_key: bytes) -> None:
    if not isinstance(aes_key, bytes):
        raise TypeError("AES key must be bytes")
    if len(aes_key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes long")


def wrap_key(aes_key: bytes, public_pem: bytes) -> bytes:
    """Wrap an AES session key with the recipient's RSA public key."""
    _validate_aes_key(aes_key)
    if not isinstance(public_pem, bytes):
        raise TypeError("RSA public key must be bytes")
    key = RSA.import_key(public_pem)
    return PKCS1_OAEP.new(key, hashAlgo=SHA256).encrypt(aes_key)


def unwrap_key(blob: bytes, private_pem: bytes) -> bytes:
    """Recover the AES session key with the recipient's RSA private key."""
    try:
        key = RSA.import_key(private_pem)
        aes_key = PKCS1_OAEP.new(key, hashAlgo=SHA256).decrypt(blob)
        _validate_aes_key(aes_key)
    except (ValueError, TypeError, IndexError):
        raise ValueError("Could not unwrap AES key") from None
    return aes_key
