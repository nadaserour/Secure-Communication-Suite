"""End-to-end encrypted user messaging over the secure channel.

This module is the *inner* encryption layer. The TCP channel in
``secure_channel.py`` already encrypts everything between a client and
the server with a per-connection AES session key—but the server holds
that key, so it terminates the encryption and can read every request.

End-to-end messages add a second, independent envelope *inside* that
channel:

* Alice builds a hybrid envelope with a fresh AES key, wrapped with
  **Bob's** RSA public key, and signs it with **Alice's** RSA private
  key (``message_handler.build_message`` in hybrid mode).
* Alice sends the opaque envelope to the server in a ``send`` request.
  The server authenticates Alice from her session token, verifies the
  envelope's signature against Alice's registered public key, and
  stores the envelope in Bob's mailbox. It never possesses Bob's
  private key, so it cannot decrypt the content.
* Bob fetches the envelope from his inbox and opens it locally with
  his private key, verifying Alice's signature against her pinned
  public key.

Trust model (what this is and is not):

* The server is trusted for *routing and authentication*: it knows who
  is logged in, who messages whom, when, and roughly how large. That
  metadata is visible by design.
* The server is **not** trusted with message content. A curious or
  compromised server that dumps its mailbox learns ciphertext only.
* Public keys are fetched from the server for discovery, but clients
  must pin the expected fingerprint out-of-band (``PeerTrustStore``)
  and fail closed on mismatch. Without pinning, a malicious server
  could substitute its own key at fetch time and re-encrypt—a classic
  directory man-in-the-middle. Pinning closes that hole for keys
  exchanged through a trusted channel.

Scope of this focused implementation: identities, the server key
directory, and mailboxes are in memory; client send counters and
replay state are per-process. Persistence and key rotation are future
work (see README "Known limits").
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
from collections import deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Set, Tuple

from Crypto.PublicKey import RSA

from config import settings
from src.communication.message_handler import (
    MessageError,
    build_message,
    inspect_envelope,
    open_message,
)
from src.cryptography import asymmetric, hashing
from src.utils.serialization import b64e
from src.utils.validators import validate_text, validate_username


# --------------------------------------------------------------------------- errors
class MessagingError(Exception):
    """Base class for end-to-end messaging failures."""


class PeerKeyNotTrusted(MessagingError):
    """No fingerprint is pinned for this peer; refusing to use its key."""


class PeerKeyChanged(MessagingError):
    """A peer's key fingerprint differs from the pinned fingerprint."""


class DuplicateEnvelope(MessagingError):
    """This (sender, counter) / envelope hash was already seen (replay)."""


class InboxFull(MessagingError):
    """The recipient's mailbox already holds the maximum pending envelopes."""


# --------------------------------------------------------------------------- key helpers
def _normalize_username(username) -> str:
    validate_username(username)
    return username.lower()


def normalize_public_pem(public_pem) -> bytes:
    """Validate an RSA public key and return its canonical PEM encoding.

    Private keys are rejected: a public key is all a client should ever
    upload or fetch, and accepting a private key by mistake would risk
    leaking it. Raises ValueError on anything malformed.
    """
    if isinstance(public_pem, str):
        public_pem = public_pem.encode("utf-8")
    if not isinstance(public_pem, (bytes, bytearray)):
        raise ValueError("public key must be PEM bytes or text")
    try:
        key = RSA.import_key(bytes(public_pem))
    except (ValueError, TypeError, IndexError) as exc:
        raise ValueError("invalid RSA public key") from exc
    if key.has_private():
        raise ValueError("expected a public key, not a private key")
    return key.publickey().export_key()


def fingerprint_of(public_pem) -> str:
    """SHA-256 fingerprint (hex) of a canonical RSA public key."""
    return hashing.sha256_digest(normalize_public_pem(public_pem)).hex()


# --------------------------------------------------------------------------- identity
@dataclass(frozen=True)
class ClientIdentity:
    """A user's end-to-end RSA identity. The private key never leaves the client."""

    username: str
    private_pem: bytes
    public_pem: bytes

    def __post_init__(self):
        object.__setattr__(self, "username", _normalize_username(self.username))
        if isinstance(self.private_pem, str):
            object.__setattr__(self, "private_pem", self.private_pem.encode("utf-8"))
        if isinstance(self.public_pem, str):
            object.__setattr__(self, "public_pem", self.public_pem.encode("utf-8"))
        if not isinstance(self.private_pem, (bytes, bytearray)):
            raise ValueError("private key must be PEM bytes")
        # The public half stored here must be exactly the private key's
        # public half, or signatures/decryption would silently mismatch.
        try:
            derived = RSA.import_key(bytes(self.private_pem)).publickey().export_key()
        except (ValueError, TypeError, IndexError) as exc:
            raise ValueError("invalid RSA private key") from exc
        if derived != normalize_public_pem(bytes(self.public_pem)):
            raise ValueError("public key does not match the private key")
        object.__setattr__(self, "private_pem", bytes(self.private_pem))
        object.__setattr__(self, "public_pem", derived)

    @classmethod
    def generate(cls, username: str, bits: int = settings.RSA_BITS) -> "ClientIdentity":
        private_pem, public_pem = asymmetric.generate_rsa_keypair(bits)
        return cls(username, private_pem, public_pem)

    @classmethod
    def from_private_key(cls, username: str, private_pem) -> "ClientIdentity":
        if isinstance(private_pem, str):
            private_pem = private_pem.encode("utf-8")
        public_pem = RSA.import_key(bytes(private_pem)).publickey().export_key()
        return cls(username, private_pem, public_pem)

    @property
    def fingerprint(self) -> str:
        return fingerprint_of(self.public_pem)


# --------------------------------------------------------------------------- server directory
class PublicKeyDirectory:
    """Maps usernames to their registered RSA public keys (server side).

    Bindings are immutable for the lifetime of the server: a key can be
    published once per username and never silently replaced. That is
    what stops a compromised server (or a hijacked re-registration)
    from swapping a user's key after the fact.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._keys: Dict[str, bytes] = {}

    def publish(self, username: str, public_pem) -> str:
        """Bind `username` to `public_pem`. Returns the key fingerprint.

        Re-publishing the identical key is idempotent. Publishing a
        different key for the same username raises MessagingError.
        """
        user = _normalize_username(username)
        normalized = normalize_public_pem(public_pem)
        with self._lock:
            existing = self._keys.get(user)
            if existing is not None and existing != normalized:
                raise MessagingError("public key already registered for this user")
            self._keys[user] = normalized
            return fingerprint_of(normalized)

    def get(self, username) -> Optional[bytes]:
        if not isinstance(username, str):
            return None
        with self._lock:
            return self._keys.get(username.lower())

    def fingerprint(self, username) -> Optional[str]:
        pem = self.get(username)
        return fingerprint_of(pem) if pem is not None else None

    def __contains__(self, username) -> bool:
        return self.get(username) is not None


# --------------------------------------------------------------------------- client trust
class PeerTrustStore:
    """Locally pinned peer fingerprints. Verification fails closed.

    A peer key is usable only if its fingerprint was pinned here
    beforehand—either pre-pinned out-of-band (in person, by phone, pasted
    fingerprint) or confirmed by the user on first use after visually
    comparing the server-presented fingerprint with the peer's own
    client. There is no silent trust-on-first-use: without an explicit
    pin/confirmation a server that is not trusted with content must not
    be trusted to introduce keys.

    With `path`, pins persist as a small JSON file (fingerprints only,
    written atomically) and are reloaded on construction. A corrupt
    file raises MessagingError rather than silently dropping pins.
    """

    def __init__(self, path=None):
        self._lock = threading.RLock()
        self._path = os.fspath(path) if path is not None else None
        self._pins: Dict[str, str] = {}
        if self._path is not None:
            self._load()

    def _load(self) -> None:
        if not os.path.exists(self._path):
            return
        try:
            with open(self._path, "r", encoding="utf-8") as handle:
                raw = json.load(handle)
            if not isinstance(raw, dict):
                raise ValueError("pin file must contain a JSON object")
            self._pins = {
                _normalize_username(name): self._check_fingerprint(fp)
                for name, fp in raw.items()
            }
        except (OSError, ValueError, TypeError) as exc:
            raise MessagingError(
                f"could not read trusted peers file {self._path!r} "
                "(corrupt or unreadable); delete it to start over") from exc

    def _save(self, pins: Dict[str, str]) -> None:
        """Atomically persist `pins`; raises MessagingError on failure."""
        if self._path is None:
            return
        folder = os.path.dirname(self._path)
        try:
            if folder:
                os.makedirs(folder, mode=0o700, exist_ok=True)
                try:
                    os.chmod(folder, 0o700)
                except OSError:
                    pass
            tmp = self._path + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(pins, handle, indent=2, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, self._path)
        except OSError as exc:
            raise MessagingError(
                f"could not save trusted peers file {self._path!r}") from exc

    @staticmethod
    def _check_fingerprint(value) -> str:
        if not isinstance(value, str):
            raise ValueError("fingerprint must be hex text")
        value = value.strip().lower()
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("fingerprint must be 64 hex characters (SHA-256)")
        return value

    def pin(self, username: str, public_pem) -> str:
        """Pin a peer's public key. Returns its fingerprint."""
        return self.pin_fingerprint(username, fingerprint_of(public_pem))

    def pin_fingerprint(self, username: str, fingerprint: str) -> str:
        user = _normalize_username(username)
        expected = self._check_fingerprint(fingerprint)
        with self._lock:
            existing = self._pins.get(user)
            if existing is not None and existing != expected:
                raise PeerKeyChanged(f"pinned fingerprint for {user!r} changed")
            updated = dict(self._pins)
            updated[user] = expected
            self._save(updated)
            self._pins = updated
            return expected

    def remove(self, username) -> bool:
        """Forget a pin. Returns True if one existed. The peer's next key must be re-confirmed."""
        if not isinstance(username, str):
            return False
        user = username.lower()
        with self._lock:
            if user not in self._pins:
                return False
            updated = dict(self._pins)
            del updated[user]
            self._save(updated)
            self._pins = updated
            return True

    def expected_fingerprint(self, username) -> Optional[str]:
        if not isinstance(username, str):
            return None
        with self._lock:
            return self._pins.get(username.lower())

    def verify(self, username, public_pem) -> bool:
        expected = self.expected_fingerprint(username)
        if expected is None:
            return False
        try:
            actual = fingerprint_of(public_pem)
        except ValueError:
            return False
        return hmac.compare_digest(expected, actual)

    def require(self, username: str, public_pem) -> bytes:
        """Return the normalized key, or raise if unpinned/changed."""
        user = _normalize_username(username)
        normalized = normalize_public_pem(public_pem)
        expected = self.expected_fingerprint(user)
        if expected is None:
            raise PeerKeyNotTrusted(f"no pinned fingerprint for {user!r}")
        if not hmac.compare_digest(expected, fingerprint_of(normalized)):
            raise PeerKeyChanged(
                f"public key for {user!r} does not match its pinned fingerprint")
        return normalized


# --------------------------------------------------------------------------- mailbox
@dataclass(frozen=True)
class StoredEnvelope:
    """One opaque envelope in a recipient's mailbox (server side)."""

    message_id: str
    recipient: str
    sender: str
    counter: int
    timestamp: int
    envelope: bytes

    def to_wire(self) -> dict:
        return {
            "id": self.message_id,
            "sender": self.sender,
            "recipient": self.recipient,
            "counter": self.counter,
            "timestamp": self.timestamp,
            "envelope": b64e(self.envelope),
        }


class OpaqueInbox:
    """Thread-safe per-recipient queues of opaque E2EE envelopes.

    The server stores exactly what the sender built—signed header,
    wrapped key, ciphertext—and nothing else. Duplicate
    (sender, counter) pairs and byte-identical replays are rejected,
    including after the original has been drained, so a captured
    envelope cannot be re-injected.
    """

    def __init__(self, max_per_user: int = settings.MAX_INBOX_PER_USER):
        if int(max_per_user) <= 0:
            raise ValueError("max_per_user must be positive")
        self._max = int(max_per_user)
        self._lock = threading.Lock()
        self._boxes: Dict[str, deque] = {}
        self._seen_counters: Set[Tuple[str, int]] = set()
        self._seen_hashes: Set[str] = set()

    def append(self, recipient: str, envelope: bytes, *, sender: str,
               counter: int, timestamp: int) -> StoredEnvelope:
        user = _normalize_username(recipient)
        if not isinstance(envelope, (bytes, bytearray)) or not envelope:
            raise MessagingError("invalid envelope")
        if len(envelope) > settings.MAX_FRAME_BYTES:
            raise MessagingError("envelope too large")
        digest = hashlib.sha256(bytes(envelope)).hexdigest()
        addr = (sender, counter)
        with self._lock:
            if addr in self._seen_counters or digest in self._seen_hashes:
                raise DuplicateEnvelope("duplicate or replayed envelope")
            box = self._boxes.setdefault(user, deque())
            if len(box) >= self._max:
                raise InboxFull(f"mailbox for {user!r} is full")
            record = StoredEnvelope(
                message_id=secrets.token_hex(16), recipient=user, sender=sender,
                counter=counter, timestamp=timestamp, envelope=bytes(envelope))
            box.append(record)
            self._seen_counters.add(addr)
            self._seen_hashes.add(digest)
            return record

    def drain(self, recipient: str) -> List[StoredEnvelope]:
        """Remove and return everything queued for `recipient`, oldest first."""
        user = recipient.lower() if isinstance(recipient, str) else ""
        with self._lock:
            box = self._boxes.get(user)
            if not box:
                return []
            out = list(box)
            box.clear()
            return out

    def peek(self, recipient: str) -> List[StoredEnvelope]:
        """Return queued envelopes without removing them (demo/tests)."""
        user = recipient.lower() if isinstance(recipient, str) else ""
        with self._lock:
            return list(self._boxes.get(user, ()))

    def count(self, recipient: str) -> int:
        return len(self.peek(recipient))


# --------------------------------------------------------------------------- replay guard (client)
class ReplayGuard:
    """Remembers accepted (sender, counter) pairs and envelope hashes.

    Stored messages may be fetched hours after sending, so freshness
    cannot be the replay defense here—the monotonic per-sender counter
    and the exact envelope hash are.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._counters: Dict[str, Set[int]] = {}
        self._hashes: Set[str] = set()

    @staticmethod
    def _digest(envelope: bytes) -> str:
        return hashlib.sha256(bytes(envelope)).hexdigest()

    def _check_locked(self, sender: str, counter: int, envelope: bytes) -> None:
        if counter in self._counters.get(sender, ()):
            raise DuplicateEnvelope(f"counter {counter} from {sender!r} already seen")
        if self._digest(envelope) in self._hashes:
            raise DuplicateEnvelope("envelope already seen")

    def check(self, sender: str, counter: int, envelope: bytes) -> None:
        with self._lock:
            self._check_locked(sender, counter, envelope)

    def record(self, sender: str, counter: int, envelope: bytes) -> None:
        with self._lock:
            self._counters.setdefault(sender, set()).add(counter)
            self._hashes.add(self._digest(envelope))

    def check_and_record(self, sender: str, counter: int, envelope: bytes) -> None:
        with self._lock:
            self._check_locked(sender, counter, envelope)
            self.record(sender, counter, envelope)


# --------------------------------------------------------------------------- crypto helpers
@dataclass(frozen=True)
class ReceivedMessage:
    sender: str
    counter: int
    timestamp: int
    plaintext: bytes

    @property
    def text(self) -> str:
        return self.plaintext.decode("utf-8")


def build_e2ee_envelope(identity: ClientIdentity, recipient_public_pem,
                        plaintext, *, counter: int, now=None) -> bytes:
    """Build a signed hybrid envelope from `identity` to the recipient."""
    if not isinstance(identity, ClientIdentity):
        raise MessagingError("a ClientIdentity is required to send")
    if isinstance(plaintext, str):
        payload = validate_text(plaintext).encode("utf-8")
    elif isinstance(plaintext, (bytes, bytearray)):
        payload = bytes(plaintext)
    else:
        raise TypeError("plaintext must be str or bytes")
    return build_message(
        payload, sender=identity.username, counter=counter,
        recipient_public_pem=normalize_public_pem(recipient_public_pem),
        sender_private_pem=identity.private_pem, now=now)


def open_e2ee_envelope(data: bytes, *, recipient: ClientIdentity,
                       sender_public_pem, expected_sender: Optional[str] = None,
                       replay_guard: Optional[ReplayGuard] = None) -> ReceivedMessage:
    """Verify (against the pinned sender key) and decrypt one E2EE envelope.

    Freshness is not enforced: a stored message may legitimately be
    retrieved long after it was sent. Replay protection is the
    caller's ``replay_guard`` plus the sender's monotonic counter.
    """
    if not isinstance(recipient, ClientIdentity):
        raise MessagingError("a ClientIdentity is required to receive")
    header = inspect_envelope(data)
    if expected_sender is not None and header.sender != expected_sender:
        raise MessageError("invalid message")
    if replay_guard is not None:
        replay_guard.check(header.sender, header.counter, data)
    msg = open_message(
        data, expected_sender=header.sender,
        recipient_private_pem=recipient.private_pem,
        sender_public_pem=normalize_public_pem(sender_public_pem),
        check_freshness=False)
    if replay_guard is not None:
        replay_guard.record(header.sender, header.counter, data)
    try:
        msg.plaintext.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise MessageError("message is not valid text") from exc
    return ReceivedMessage(msg.sender, msg.counter, msg.timestamp, msg.plaintext)
