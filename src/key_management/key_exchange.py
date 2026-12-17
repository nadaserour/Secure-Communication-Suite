from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
import hmac


_SESSION_KEY_MAGIC = b"SCS-SESSION-KEY\x01"
SESSION_NONCE_BYTES = 32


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


def wrap_session_key(aes_key: bytes, server_nonce: bytes, public_pem: bytes) -> bytes:
    """Wrap an AES session key together with the server's fresh handshake nonce.

    Including the server nonce inside the RSA-OAEP plaintext prevents a captured
    key-exchange frame from being replayed on a later connection.
    """
    _validate_aes_key(aes_key)
    if not isinstance(server_nonce, bytes) or len(server_nonce) != SESSION_NONCE_BYTES:
        raise ValueError(f"server nonce must be {SESSION_NONCE_BYTES} bytes")
    if not isinstance(public_pem, bytes):
        raise TypeError("RSA public key must be bytes")
    key = RSA.import_key(public_pem)
    payload = _SESSION_KEY_MAGIC + server_nonce + aes_key
    return PKCS1_OAEP.new(key, hashAlgo=SHA256).encrypt(payload)


def unwrap_session_key(blob: bytes, server_nonce: bytes, private_pem: bytes) -> bytes:
    """Unwrap a session key only when its protected nonce matches this handshake."""
    try:
        if not isinstance(server_nonce, bytes) or len(server_nonce) != SESSION_NONCE_BYTES:
            raise ValueError
        key = RSA.import_key(private_pem)
        payload = PKCS1_OAEP.new(key, hashAlgo=SHA256).decrypt(blob)
        prefix_len = len(_SESSION_KEY_MAGIC)
        if (len(payload) not in (prefix_len + SESSION_NONCE_BYTES + n for n in (16, 24, 32))
                or not payload.startswith(_SESSION_KEY_MAGIC)):
            raise ValueError
        nonce = payload[prefix_len:prefix_len + SESSION_NONCE_BYTES]
        if not hmac.compare_digest(nonce, server_nonce):
            raise ValueError
        aes_key = payload[prefix_len + SESSION_NONCE_BYTES:]
        _validate_aes_key(aes_key)
        return aes_key
    except (ValueError, TypeError, IndexError):
        raise ValueError("Could not unwrap session key for this handshake") from None
