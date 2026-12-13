"""Hybrid-encryption message format.

Wire format (JSON): version, sender, counter, ts, wrapped_key, nonce, tag,
ciphertext, signature  (binary fields are base64).

Protection:
  * Confidentiality  - AES-EAX encrypts  SHA-256(plaintext) || plaintext.
    The digest travels INSIDE the ciphertext, so it leaks nothing about the text.
  * Integrity        - EAX tag, plus the explicit SHA-256 check after decryption.
  * Header binding   - version/sender/counter/ts are EAX associated data, so
    editing any of them breaks the tag.
  * Key distribution - hybrid mode: a fresh AES key per message, wrapped with the
    recipient's RSA public key. Session mode: a previously agreed session key.
  * Authenticity     - optional RSA-PSS signature over every field above.
  * Replay           - freshness window on `ts` and an optional exact `counter`.
"""
import time
from typing import NamedTuple, Optional

from config import settings
from src.cryptography import asymmetric, hashing, symmetric
from src.key_management import key_exchange, key_generator
from src.utils.serialization import b64d, b64e, dumps, loads

VERSION = 1
_FIELDS = ("v", "sender", "counter", "ts", "wrapped_key", "nonce", "tag", "ciphertext", "signature")


class MessageError(Exception):
    """Raised for ANY invalid message. Messages are deliberately generic (no oracle)."""


class Message(NamedTuple):
    plaintext: bytes
    sender: str
    counter: int
    timestamp: int


class EnvelopeHeader(NamedTuple):
    """Authenticated header fields of an envelope, readable without decryption.

    The sender/counter/timestamp are EAX associated data and—when the
    envelope is signed—covered by the RSA-PSS signature, so a relay that
    verifies the signature can trust these fields without being able to
    read the ciphertext. ``wrapped_key_len`` is 0 in session mode and
    non-zero in hybrid (recipient-key) mode.
    """

    sender: str
    counter: int
    timestamp: int
    wrapped_key_len: int
    has_signature: bool


def _aad(sender: str, counter: int, ts: int) -> bytes:
    return dumps({"v": VERSION, "sender": sender, "counter": counter, "ts": ts})


def _signed_bytes(*parts: bytes) -> bytes:
    """Length-prefix every part so field boundaries cannot be shifted."""
    return b"".join(len(p).to_bytes(4, "big") + p for p in parts)


def _parse_envelope(data: bytes):
    """Decode and structurally validate an envelope.

    Raises MessageError on any failure. Returns
    ``(sender, counter, ts, wrapped, nonce, tag, ciphertext, signature, aad)``.
    """
    try:
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("envelope must be bytes")
        if len(data) > settings.MAX_FRAME_BYTES:
            raise ValueError("too large")
        env = loads(bytes(data))
        if env.get("v") != VERSION or any(f not in env for f in _FIELDS):
            raise ValueError("bad envelope")
        sender, counter, ts = env["sender"], env["counter"], env["ts"]
        if not isinstance(sender, str) or type(counter) is not int or type(ts) is not int:
            raise ValueError("bad header")
        wrapped, nonce = b64d(env["wrapped_key"]), b64d(env["nonce"])
        tag, ciphertext, signature = b64d(env["tag"]), b64d(env["ciphertext"]), b64d(env["signature"])
    except (ValueError, TypeError) as exc:
        raise MessageError("invalid message") from exc
    return sender, counter, ts, wrapped, nonce, tag, ciphertext, signature, _aad(sender, counter, ts)


def inspect_envelope(data: bytes, *, sender_public_pem: Optional[bytes] = None) -> EnvelopeHeader:
    """Return the envelope header without decrypting it.

    If ``sender_public_pem`` is given, a valid RSA-PSS signature over the
    header and ciphertext fields is REQUIRED, so the returned header is
    authenticated. This is what lets a relay (the server) confirm *who*
    sent an end-to-end encrypted envelope—and that it was not tampered
    with or replayed under a different counter—without learning its
    plaintext. Raises MessageError on any failure.
    """
    sender, counter, ts, wrapped, nonce, tag, ciphertext, signature, aad = _parse_envelope(data)
    if sender_public_pem is not None:
        if not signature or not asymmetric.rsa_verify(
                sender_public_pem, _signed_bytes(aad, wrapped, nonce, tag, ciphertext), signature):
            raise MessageError("signature check failed")
    return EnvelopeHeader(sender, counter, ts, len(wrapped), bool(signature))


def build_message(plaintext: bytes, *, sender: str, counter: int = 0,
                  session_key: Optional[bytes] = None,
                  recipient_public_pem: Optional[bytes] = None,
                  sender_private_pem: Optional[bytes] = None,
                  now: Optional[float] = None) -> bytes:
    """Encrypt `plaintext`. Give either `session_key` or `recipient_public_pem`."""
    if (session_key is None) == (recipient_public_pem is None):
        raise ValueError("give exactly one of session_key or recipient_public_pem")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("plaintext must be bytes")

    if session_key is not None:
        aes_key, wrapped = session_key, b""
    else:
        aes_key = key_generator.generate_aes_key(settings.AES_KEY_BYTES)
        wrapped = key_exchange.wrap_key(aes_key, recipient_public_pem)

    ts = int(now if now is not None else time.time())
    aad = _aad(sender, counter, ts)
    digest = hashing.sha256_digest(bytes(plaintext))
    nonce, ciphertext, tag = symmetric.encrypt(aes_key, digest + bytes(plaintext), aad)
    signature = b""
    if sender_private_pem is not None:
        signature = asymmetric.rsa_sign(
            sender_private_pem, _signed_bytes(aad, wrapped, nonce, tag, ciphertext))

    return dumps({
        "v": VERSION, "sender": sender, "counter": counter, "ts": ts,
        "wrapped_key": b64e(wrapped), "nonce": b64e(nonce), "tag": b64e(tag),
        "ciphertext": b64e(ciphertext), "signature": b64e(signature),
    })


def open_message(data: bytes, *, expected_sender: Optional[str] = None,
                 session_key: Optional[bytes] = None,
                 recipient_private_pem: Optional[bytes] = None,
                 sender_public_pem: Optional[bytes] = None,
                 expected_counter: Optional[int] = None,
                 now: Optional[float] = None,
                 max_skew: float = settings.MAX_CLOCK_SKEW_S,
                 check_freshness: bool = True) -> Message:
    """Verify and decrypt. Raises MessageError on any failure.

    If `sender_public_pem` is given, a valid signature is REQUIRED (no downgrade).

    ``check_freshness=False`` disables the timestamp window. That is for
    stored-and-forwarded end-to-end messages, which may be retrieved long
    after they were sent; replay protection then comes from the caller
    tracking (sender, counter) pairs instead of the clock. Live channel
    traffic must keep the default True.
    """
    if (session_key is None) == (recipient_private_pem is None):
        raise ValueError("give exactly one of session_key or recipient_private_pem")
    (sender, counter, ts, wrapped, nonce, tag,
     ciphertext, signature, aad) = _parse_envelope(data)

    if expected_sender is not None and sender != expected_sender:
        raise MessageError("invalid message")
    current = now if now is not None else time.time()
    if check_freshness and abs(current - ts) > max_skew:
        raise MessageError("message expired or from the future")
    if expected_counter is not None and counter != expected_counter:
        raise MessageError("unexpected message counter (replay or loss)")

    if sender_public_pem is not None:
        if not signature or not asymmetric.rsa_verify(
                sender_public_pem, _signed_bytes(aad, wrapped, nonce, tag, ciphertext), signature):
            raise MessageError("signature check failed")

    try:
        if session_key is not None:
            aes_key = session_key
        else:
            aes_key = key_exchange.unwrap_key(wrapped, recipient_private_pem)
        inner = symmetric.decrypt(aes_key, nonce, ciphertext, tag, aad)
    except (ValueError, TypeError, KeyError) as exc:
        raise MessageError("decryption failed") from exc

    if len(inner) < 32 or not hashing.verify_digest(inner[32:], inner[:32]):
        raise MessageError("integrity check failed")
    return Message(inner[32:], sender, counter, ts)
