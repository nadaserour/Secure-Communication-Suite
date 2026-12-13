"""RSA key pairs, digital signatures and key wrapping (Member 2).

Asymmetric cryptography solves the key-distribution problem: a session key can be
sealed with a recipient's public key so that only the holder of the matching
private key can open it.

* **Key pairs** - RSA with 2048 bits, exported as PEM.
* **Signatures** - RSA-PSS with SHA-256. PSS is randomised, so signing the same
  data twice gives different signatures; both verify.
* **Key wrapping** - RSA-OAEP with SHA-256, implemented in `key_exchange.py`.
"""
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pss

DEFAULT_BITS = 2048
MIN_BITS = 1024


def generate_rsa_keypair(bits: int = DEFAULT_BITS) -> tuple:
    """Generate an RSA key pair. Returns ``(private_pem, public_pem)``."""
    if isinstance(bits, bool) or not isinstance(bits, int):
        raise TypeError("bits must be an integer")
    if bits < MIN_BITS:
        raise ValueError(f"RSA key size must be at least {MIN_BITS} bits")
    key = RSA.generate(bits)
    return key.export_key(), key.publickey().export_key()


def rsa_sign(private_pem: bytes, data: bytes) -> bytes:
    """Sign `data` with RSA-PSS/SHA-256 and return the signature bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    key = RSA.import_key(private_pem)
    digest = SHA256.new(bytes(data))
    return pss.new(key).sign(digest)


def rsa_verify(public_pem: bytes, data: bytes, signature: bytes) -> bool:
    """Check an RSA-PSS/SHA-256 signature.

    Never raises: a bad signature, a malformed key or garbage input all return
    False, so a caller cannot accidentally turn an error into an oracle.
    """
    try:
        if not isinstance(data, (bytes, bytearray)):
            return False
        if not isinstance(signature, (bytes, bytearray)):
            return False
        key = RSA.import_key(public_pem)
        digest = SHA256.new(bytes(data))
        pss.new(key).verify(digest, bytes(signature))
        return True
    except (ValueError, TypeError, IndexError):
        return False
