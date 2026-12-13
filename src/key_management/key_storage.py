"""Encrypted key storage, retrieval and lifecycle management (Member 5).

Key material never touches the disk in plaintext. Every secret key is sealed in an
AES-256-EAX container whose key comes from a passphrase (PBKDF2-HMAC-SHA256) or from a
master key the application already holds. Only the *metadata* index is stored in the
clear, because listing, rotating and revoking keys must work without a secret.

On-disk layout (default ``data/keys/``)::

    keystore.json          metadata index - no secret material
    <slug>.<digest>.v1.blob   encrypted key material, one file per (key_id, version)
    audit.log              append-only JSON lines

Design notes
------------
* **Derive once, encrypt many.** PBKDF2 is expensive, so it runs once per store (at
  construction) to produce a master key. Every blob then gets its own salt and its own
  AES key derived from that master with HKDF-Expand, which is microseconds. This is
  what lets the communication workers ask for a key *per message* without stalling.
* **Metadata is bound to the ciphertext.** The immutable identity of a key
  (``key_id``, ``owner``, ``key_type``, ``version``, ``created_at``) is fed to EAX as
  associated data, so editing the index breaks decryption of the blob.
* **Only immutable fields are bound.** ``status`` and ``expires_at`` must stay mutable,
  otherwise rotation and revocation could not work.
* **Atomic writes.** Index and blobs are written to a temporary file and then
  ``os.replace``d, so a crash can never leave a half-written file.
* **Revocation purges by default.** A revoked key's material is deleted; only the
  metadata tombstone remains for audit.

The module deliberately depends only on pycryptodome and the standard library, because
the crypto modules owned by the other members are still stubs. Test
``test_store_crypto_matches_symmetric`` pins this implementation to Member 1's
``symmetric.encrypt`` once that module is finished.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

try:                                     # base64 helpers shared with the rest of the suite
    from src.utils.serialization import b64d, b64e
except ImportError:                      # pragma: no cover - only if the package layout changes
    def b64e(data: bytes) -> str:
        return base64.b64encode(data).decode("ascii")

    def b64d(text: str) -> bytes:
        return base64.b64decode(text.encode("ascii"), validate=True)

try:                                     # optional: Member 3's passphrase verifier
    from src.authentication import password_manager as _password_manager
except Exception:                        # pragma: no cover - the module is a stub for now
    _password_manager = None

try:
    from config import settings
    DEFAULT_STORE_DIR = getattr(settings, "KEY_STORE_DIR", "data/keys")
except Exception:                        # pragma: no cover - config is optional for this module
    DEFAULT_STORE_DIR = "data/keys"


# --------------------------------------------------------------------------- constants
STORE_FORMAT_VERSION = 1
BLOB_MAGIC = b"SCSK1"
SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 16
KEY_LEN = 32                     # AES-256
DEFAULT_ITERATIONS = 600_000     # OWASP recommendation for PBKDF2-HMAC-SHA256
MAX_KEY_ID_LEN = 128

KEY_TYPE_AES = "AES"
KEY_TYPE_RSA_PUBLIC = "RSA_PUBLIC"
KEY_TYPE_RSA_PRIVATE = "RSA_PRIVATE"
KEY_TYPES = (KEY_TYPE_AES, KEY_TYPE_RSA_PUBLIC, KEY_TYPE_RSA_PRIVATE)

STATUS_ACTIVE = "ACTIVE"
STATUS_ROTATED = "ROTATED"
STATUS_REVOKED = "REVOKED"
STATUSES = (STATUS_ACTIVE, STATUS_ROTATED, STATUS_REVOKED)

# The key fields that are immutable for the lifetime of a key version. They are
# authenticated as EAX associated data, so tampering with them breaks decryption.
BOUND_FIELDS = ("key_id", "owner", "key_type", "version", "created_at")

_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]")

# Sentinel for "keep the current expiry" in rotate_key(); None means "clear the expiry".
_KEEP_EXPIRY = object()


# --------------------------------------------------------------------------- errors
class KeyStoreError(Exception):
    """Base class for every key-store failure."""


class KeyNotFoundError(KeyStoreError):
    """No such key, version, or the material has been purged."""


class KeyRevokedError(KeyStoreError):
    """The key was revoked and must not be used."""


class KeyExpiredError(KeyStoreError):
    """The key's expiry time has passed."""


class InvalidPassphraseError(KeyStoreError):
    """The passphrase is wrong, or the stored material has been tampered with."""


class IntegrityError(KeyStoreError):
    """The stored material does not match its metadata."""


class DuplicateKeyError(KeyStoreError):
    """An active version of this key id already exists; use rotate_key instead."""


# --------------------------------------------------------------------------- records
@dataclass(frozen=True)
class KeyRecord:
    """Metadata about one version of one key. Contains no secret material."""

    key_id: str
    version: int
    owner: Optional[str]
    key_type: str
    status: str
    created_at: float
    expires_at: Optional[float] = None
    rotated_at: Optional[float] = None
    revoked_at: Optional[float] = None
    revoke_reason: Optional[str] = None
    previous_version: Optional[int] = None
    fingerprint: str = ""
    blob: Optional[str] = None
    public_pem: Optional[str] = None
    meta: Optional[dict] = None


# --------------------------------------------------------------------------- helpers
def _canonical(obj: dict) -> bytes:
    """Deterministic JSON bytes. Sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hkdf_expand(prk: bytes, info: bytes, length: int = KEY_LEN) -> bytes:
    """HKDF-Expand (RFC 5869) with HMAC-SHA256."""
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _bound_aad(fields: dict) -> bytes:
    """Associated data covering a key's immutable identity."""
    return _canonical({name: fields.get(name) for name in BOUND_FIELDS})


def _fingerprint(material: bytes) -> str:
    return hashlib.sha256(material).hexdigest()


def _validate_key_id(key_id) -> str:
    if not isinstance(key_id, str) or not key_id:
        raise KeyStoreError("key_id must be a non-empty string")
    if len(key_id) > MAX_KEY_ID_LEN:
        raise KeyStoreError(f"key_id must be at most {MAX_KEY_ID_LEN} characters")
    if any(ch in key_id for ch in ("/", "\\", "\0")) or key_id in (".", ".."):
        raise KeyStoreError("key_id must not contain path separators")
    return key_id


def _slug_for(key_id: str) -> str:
    """A safe, collision-resistant file name stem for a key id."""
    slug = _SLUG_RE.sub("_", key_id)[:48].strip("._")
    if not slug:
        slug = "key"
    digest = hashlib.sha256(key_id.encode("utf-8")).hexdigest()[:12]
    return f"{slug}.{digest}"


def _atomic_write(path: str, data: bytes, mode: int = 0o600) -> None:
    """Write `data` to `path` atomically, with restrictive permissions."""
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def _parse_blob(blob: bytes):
    """Split a blob container into (salt, nonce, ciphertext, tag)."""
    if len(blob) < len(BLOB_MAGIC) + 1:
        raise IntegrityError("key blob is truncated")
    if blob[:len(BLOB_MAGIC)] != BLOB_MAGIC:
        raise IntegrityError("key blob has a bad magic header")
    offset = len(BLOB_MAGIC)
    salt_len = blob[offset]
    offset += 1
    if salt_len > 64:
        raise IntegrityError("key blob has an invalid salt length")
    salt = blob[offset:offset + salt_len]
    offset += salt_len
    if len(blob) < offset + NONCE_LEN + 4:
        raise IntegrityError("key blob is truncated")
    nonce = blob[offset:offset + NONCE_LEN]
    offset += NONCE_LEN
    (ct_len,) = struct.unpack(">I", blob[offset:offset + 4])
    offset += 4
    if len(blob) != offset + ct_len + TAG_LEN:
        raise IntegrityError("key blob has an inconsistent length")
    ciphertext = blob[offset:offset + ct_len]
    tag = blob[offset + ct_len:]
    return salt, nonce, ciphertext, tag


def _build_blob(salt: bytes, nonce: bytes, ciphertext: bytes, tag: bytes) -> bytes:
    return (BLOB_MAGIC + bytes([len(salt)]) + salt + nonce
            + struct.pack(">I", len(ciphertext)) + ciphertext + tag)


# --------------------------------------------------------------------------- protectors
class Protector:
    """Turns a secret into a 32-byte master key, then into per-blob containers.

    Subclasses only have to implement :meth:`master_key`; the container format and the
    per-blob key derivation are shared.
    """

    kind = "base"

    def master_key(self, store_salt: bytes) -> bytes:
        raise NotImplementedError

    def protect(self, master: bytes, plaintext: bytes, *,
                aad: bytes, info: bytes, blob_salt: bytes) -> bytes:
        """Seal `plaintext` into a self-describing blob container."""
        blob_key = _hkdf_expand(master, b"scs-keyblob-v1|" + info + b"|" + blob_salt)
        nonce = get_random_bytes(NONCE_LEN)
        cipher = AES.new(blob_key, AES.MODE_EAX, nonce=nonce)
        cipher.update(aad)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return _build_blob(blob_salt, nonce, ciphertext, tag)

    def unprotect(self, master: bytes, blob: bytes, *, aad: bytes, info: bytes) -> bytes:
        """Open a blob container. Raises on a wrong key or tampered data."""
        salt, nonce, ciphertext, tag = _parse_blob(blob)
        blob_key = _hkdf_expand(master, b"scs-keyblob-v1|" + info + b"|" + salt)
        cipher = AES.new(blob_key, AES.MODE_EAX, nonce=nonce)
        cipher.update(aad)
        try:
            return cipher.decrypt_and_verify(ciphertext, tag)
        except ValueError as exc:
            raise InvalidPassphraseError(
                "wrong passphrase, or the stored key material has been tampered with") from exc


class PassphraseProtector(Protector):
    """Derives the master key from a passphrase with PBKDF2-HMAC-SHA256."""

    kind = "passphrase"

    def __init__(self, passphrase: str, *, iterations: int = DEFAULT_ITERATIONS):
        if not isinstance(passphrase, str) or not passphrase:
            raise KeyStoreError("passphrase must be a non-empty string")
        if int(iterations) < 1000:
            raise KeyStoreError("PBKDF2 iterations must be at least 1000")
        self._passphrase = passphrase
        self._iterations = int(iterations)

    def master_key(self, store_salt: bytes) -> bytes:
        return hashlib.pbkdf2_hmac(
            "sha256", self._passphrase.encode("utf-8"), store_salt, self._iterations)


class MasterKeyProtector(Protector):
    """Uses a master key the application already holds (no KDF, no passphrase)."""

    kind = "master-key"

    def __init__(self, master_key: bytes):
        if not isinstance(master_key, (bytes, bytearray)) or len(master_key) != KEY_LEN:
            raise KeyStoreError(f"master key must be exactly {KEY_LEN} bytes")
        self._master = bytes(master_key)

    def master_key(self, store_salt: bytes) -> bytes:
        return self._master


# --------------------------------------------------------------------------- the store
class KeyStorage:
    """Persistent, encrypted key storage with rotation, revocation and expiry.

    The store keeps a plaintext metadata index and one encrypted blob per
    ``(key_id, version)``. It is safe to use from several threads at once.
    """

    def __init__(self, store_dir: str = DEFAULT_STORE_DIR, *,
                 protector: Optional[Protector] = None,
                 passphrase: Optional[str] = None,
                 cache_size: int = 32,
                 clock: Callable[[], float] = time.time):
        if protector is not None and passphrase is not None:
            raise KeyStoreError("give either a protector or a passphrase, not both")
        if passphrase is not None:
            protector = PassphraseProtector(passphrase)
        if protector is not None and not isinstance(protector, Protector):
            raise KeyStoreError("protector must be a Protector instance")

        self._dir = os.path.abspath(store_dir)
        self._protector = protector
        self._clock = clock
        self._cache_size = max(0, int(cache_size))
        self._cache: Dict[tuple, bytes] = {}
        self._master: Optional[bytes] = None
        self._lock = threading.RLock()

        os.makedirs(self._dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(self._dir, 0o700)
        except OSError:                        # pragma: no cover - platform dependent
            pass

        self._index_path = os.path.join(self._dir, "keystore.json")
        self._audit_path = os.path.join(self._dir, "audit.log")
        self._index = self._load_index()

    # ------------------------------------------------------------------ properties
    @property
    def store_dir(self) -> str:
        return self._dir

    @property
    def has_protector(self) -> bool:
        return self._protector is not None

    # ------------------------------------------------------------------ index handling
    def _load_index(self) -> dict:
        if not os.path.exists(self._index_path):
            return {
                "version": STORE_FORMAT_VERSION,
                "store_id": os.urandom(8).hex(),
                "store_salt": b64e(os.urandom(SALT_LEN)),
                "kdf": {"algo": "PBKDF2-HMAC-SHA256", "iterations": DEFAULT_ITERATIONS},
                "protector": self._protector.kind if self._protector else "none",
                "keys": {},
            }
        try:
            with open(self._index_path, "r", encoding="utf-8") as handle:
                index = json.load(handle)
        except (OSError, ValueError) as exc:
            raise KeyStoreError(f"key store index is unreadable: {exc}") from exc
        if not isinstance(index, dict):
            raise KeyStoreError("key store index is malformed")
        version = index.get("version")
        if version != STORE_FORMAT_VERSION:
            raise KeyStoreError(
                f"unsupported key store format version {version!r}; "
                f"expected {STORE_FORMAT_VERSION}")
        index.setdefault("keys", {})
        return index

    def _save_index(self) -> None:
        payload = json.dumps(self._index, indent=2, sort_keys=True).encode("utf-8")
        _atomic_write(self._index_path, payload, 0o600)

    def _store_salt(self) -> bytes:
        return b64d(self._index["store_salt"])

    def _master_key(self) -> bytes:
        """The store's master key, derived once and cached for the process."""
        if self._protector is None:
            raise KeyStoreError("this key store has no protector configured")
        if self._master is None:
            self._master = self._protector.master_key(self._store_salt())
        return self._master

    # ------------------------------------------------------------------ records
    @staticmethod
    def _to_record(raw: dict) -> KeyRecord:
        return KeyRecord(
            key_id=raw["key_id"],
            version=raw["version"],
            owner=raw.get("owner"),
            key_type=raw["key_type"],
            status=raw["status"],
            created_at=raw["created_at"],
            expires_at=raw.get("expires_at"),
            rotated_at=raw.get("rotated_at"),
            revoked_at=raw.get("revoked_at"),
            revoke_reason=raw.get("revoke_reason"),
            previous_version=raw.get("previous_version"),
            fingerprint=raw.get("fingerprint", ""),
            blob=raw.get("blob"),
            public_pem=raw.get("public_pem"),
            meta=raw.get("meta"),
        )

    def _versions(self, key_id: str) -> List[dict]:
        return self._index["keys"].get(key_id, [])

    def _find(self, key_id: str, version: Optional[int]) -> dict:
        versions = self._versions(key_id)
        if not versions:
            raise KeyNotFoundError(f"no key named {key_id!r}")
        if version is None:
            active = [v for v in versions if v["status"] == STATUS_ACTIVE]
            if active:
                return max(active, key=lambda v: v["version"])
            # no active version: fall back to the newest one so the caller can see why
            return max(versions, key=lambda v: v["version"])
        for item in versions:
            if item["version"] == version:
                return item
        raise KeyNotFoundError(f"no version {version} of key {key_id!r}")

    def _is_expired(self, record: dict) -> bool:
        expires_at = record.get("expires_at")
        return expires_at is not None and self._clock() >= expires_at

    # ------------------------------------------------------------------ blobs
    def _blob_path(self, name: str) -> str:
        return os.path.join(self._dir, name)

    def _write_blob(self, record: dict, material: bytes) -> str:
        info = f"{record['key_id']}|{record['version']}".encode("utf-8")
        aad = _bound_aad(record)
        blob_salt = os.urandom(SALT_LEN)
        blob = self._protector.protect(
            self._master_key(), material, aad=aad, info=info, blob_salt=blob_salt)
        name = f"{_slug_for(record['key_id'])}.v{record['version']}.blob"
        _atomic_write(self._blob_path(name), blob, 0o600)
        record["blob"] = name
        record["blob_salt"] = b64e(blob_salt)
        return name

    def _read_blob(self, record: dict) -> bytes:
        if self._protector is None:
            raise KeyStoreError("this key store has no protector configured")
        name = record.get("blob")
        if not name:
            raise KeyNotFoundError(
                f"the material for {record['key_id']!r} v{record['version']} has been purged")
        path = self._blob_path(name)
        if not os.path.exists(path):
            raise IntegrityError(f"key blob {name!r} is missing from the store")
        with open(path, "rb") as handle:
            blob = handle.read()
        salt, _, _, _ = _parse_blob(blob)
        declared = record.get("blob_salt")
        if declared and b64d(declared) != salt:
            raise IntegrityError(
                f"key blob {name!r} does not match the salt recorded in the index")
        info = f"{record['key_id']}|{record['version']}".encode("utf-8")
        material = self._protector.unprotect(
            self._master_key(), blob, aad=_bound_aad(record), info=info)
        expected = record.get("fingerprint")
        if expected and _fingerprint(material) != expected:
            raise IntegrityError(f"key blob {name!r} failed its fingerprint check")
        return material

    # ------------------------------------------------------------------ cache
    def _cache_get(self, key_id: str, version: int) -> Optional[bytes]:
        if self._cache_size <= 0:
            return None
        return self._cache.get((key_id, version))

    def _cache_put(self, key_id: str, version: int, material: bytes) -> None:
        if self._cache_size <= 0:
            return
        self._cache[(key_id, version)] = material
        while len(self._cache) > self._cache_size:
            self._cache.pop(next(iter(self._cache)))

    def _cache_drop(self, key_id: str, version: Optional[int] = None) -> None:
        for entry in [k for k in self._cache
                      if k[0] == key_id and (version is None or k[1] == version)]:
            self._cache.pop(entry, None)

    # ------------------------------------------------------------------ audit
    def _audit(self, event: str, key_id: str, version: Optional[int] = None, **extra) -> None:
        entry = {"ts": self._clock(), "event": event, "key_id": key_id, "version": version}
        entry.update(extra)
        try:
            with open(self._audit_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
            os.chmod(self._audit_path, 0o600)
        except OSError:                        # pragma: no cover - auditing must never break a write
            pass

    # ------------------------------------------------------------------ public API
    def save_key(self, key_id: str, key_bytes: bytes, key_type: str,
                 metadata: Optional[dict] = None, *,
                 owner: Optional[str] = None,
                 expires_at: Optional[float] = None) -> KeyRecord:
        """Store a new key. Fails if an active version of `key_id` already exists."""
        _validate_key_id(key_id)
        if key_type not in KEY_TYPES:
            raise KeyStoreError(f"key_type must be one of {KEY_TYPES}")
        if not isinstance(key_bytes, (bytes, bytearray)) or not key_bytes:
            raise KeyStoreError("key material must be non-empty bytes")

        metadata = dict(metadata or {})
        if owner is None:
            owner = metadata.pop("owner", None)
        else:
            metadata.pop("owner", None)
        if expires_at is None:
            expires_at = metadata.pop("expires_at", None)
        else:
            metadata.pop("expires_at", None)

        material = bytes(key_bytes)
        with self._lock:
            versions = self._versions(key_id)
            if versions:
                if any(v["status"] == STATUS_ACTIVE for v in versions):
                    raise DuplicateKeyError(
                        f"key {key_id!r} already has an active version; use rotate_key()")
                # A revoked or retired key id can never come back to life: re-keying
                # means choosing a new key id.
                raise DuplicateKeyError(
                    f"key {key_id!r} already exists and is not active; use a new key id")

            now = self._clock()
            version = max((v["version"] for v in versions), default=0) + 1
            record = {
                "key_id": key_id,
                "version": version,
                "owner": owner,
                "key_type": key_type,
                "status": STATUS_ACTIVE,
                "created_at": now,
                "expires_at": expires_at,
                "rotated_at": None,
                "revoked_at": None,
                "revoke_reason": None,
                "previous_version": None,
                "blob": None,
                "blob_salt": None,
                "public_pem": None,
                "fingerprint": _fingerprint(material),
                "meta": metadata or None,
            }

            if key_type == KEY_TYPE_RSA_PUBLIC:
                # A public key is public by definition and is needed for handshakes
                # and pinning without any secret, so it is kept in the clear.
                try:
                    record["public_pem"] = material.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise KeyStoreError("a public key must be PEM text") from exc
            else:
                if self._protector is None:
                    raise KeyStoreError("this key store has no protector configured")
                self._write_blob(record, material)

            versions.append(record)
            self._index["keys"][key_id] = versions
            self._save_index()
            self._audit("save", key_id, version, owner=owner, key_type=key_type)
            return self._to_record(record)

    def load_key(self, key_id: str, *,
                 version: Optional[int] = None,
                 allow_revoked: bool = False,
                 allow_rotated: bool = False) -> bytes:
        """Return the key material.

        Revoked and rotated keys are refused unless the matching override is given.
        """
        _validate_key_id(key_id)
        with self._lock:
            record = self._find(key_id, version)
            if record["status"] == STATUS_REVOKED and not allow_revoked:
                raise KeyRevokedError(
                    f"key {key_id!r} v{record['version']} was revoked"
                    + (f": {record['revoke_reason']}" if record.get("revoke_reason") else ""))
            if record["status"] == STATUS_ROTATED and not allow_rotated:
                raise KeyStoreError(
                    f"key {key_id!r} v{record['version']} has been rotated; "
                    "pass allow_rotated=True to decrypt historical messages with it")
            if self._is_expired(record):
                raise KeyExpiredError(
                    f"key {key_id!r} v{record['version']} expired at {record['expires_at']}")

            if record["key_type"] == KEY_TYPE_RSA_PUBLIC:
                return record["public_pem"].encode("utf-8")

            cached = self._cache_get(key_id, record["version"])
            if cached is not None:
                return cached

            material = self._read_blob(record)
            self._cache_put(key_id, record["version"], material)
            return material

    def list_keys(self, owner: Optional[str] = None, *,
                  active_only: bool = True,
                  key_type: Optional[str] = None) -> List[KeyRecord]:
        """List key records. `active_only` hides rotated, revoked and expired keys."""
        with self._lock:
            found = []
            for key_id, versions in self._index["keys"].items():
                for raw in versions:
                    record = self._to_record(raw)
                    if owner is not None and record.owner != owner:
                        continue
                    if key_type is not None and record.key_type != key_type:
                        continue
                    if active_only:
                        if record.status != STATUS_ACTIVE:
                            continue
                        if self._is_expired(raw):
                            continue
                    found.append(record)
            return sorted(found, key=lambda r: (r.key_id, r.version))

    def get_record(self, key_id: str, *, version: Optional[int] = None) -> KeyRecord:
        """Metadata for one key version, without touching the key material."""
        _validate_key_id(key_id)
        with self._lock:
            return self._to_record(self._find(key_id, version))

    def delete_key(self, key_id: str, *,
                   version: Optional[int] = None,
                   purge_material: bool = True) -> bool:
        """Delete one version, or every version when `version` is None."""
        _validate_key_id(key_id)
        with self._lock:
            versions = self._versions(key_id)
            if not versions:
                return False
            targets = [v for v in versions if version is None or v["version"] == version]
            if not targets:
                return False
            for record in targets:
                name = record.get("blob")
                if name and purge_material:
                    path = self._blob_path(name)
                    if os.path.exists(path):
                        os.unlink(path)
                self._cache_drop(key_id, record["version"])
            if version is None:
                self._index["keys"].pop(key_id, None)
            else:
                self._index["keys"][key_id] = [v for v in versions if v["version"] != version]
                if not self._index["keys"][key_id]:
                    self._index["keys"].pop(key_id, None)
            self._save_index()
            self._audit("delete", key_id, version)
            return True

    def rotate_key(self, key_id: str, new_key_bytes: bytes, *,
                   expires_at=_KEEP_EXPIRY,
                   metadata: Optional[dict] = None) -> KeyRecord:
        """Retire the active version and store a new active version.

        The old material is retained so historical messages can still be decrypted.
        `expires_at` defaults to the previous version's expiry; pass ``None`` to clear it.
        """
        _validate_key_id(key_id)
        if not isinstance(new_key_bytes, (bytes, bytearray)) or not new_key_bytes:
            raise KeyStoreError("key material must be non-empty bytes")

        material = bytes(new_key_bytes)
        with self._lock:
            current = self._find(key_id, None)
            if current["status"] != STATUS_ACTIVE:
                raise KeyStoreError(f"key {key_id!r} has no active version to rotate")

            now = self._clock()
            current["status"] = STATUS_ROTATED
            current["rotated_at"] = now

            version = current["version"] + 1
            record = {
                "key_id": key_id,
                "version": version,
                "owner": current.get("owner"),
                "key_type": current["key_type"],
                "status": STATUS_ACTIVE,
                "created_at": now,
                "expires_at": (current.get("expires_at") if expires_at is _KEEP_EXPIRY
                               else expires_at),
                "rotated_at": None,
                "revoked_at": None,
                "revoke_reason": None,
                "previous_version": current["version"],
                "blob": None,
                "blob_salt": None,
                "public_pem": None,
                "fingerprint": _fingerprint(material),
                "meta": metadata if metadata is not None else current.get("meta"),
            }
            if record["key_type"] == KEY_TYPE_RSA_PUBLIC:
                try:
                    record["public_pem"] = material.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise KeyStoreError("a public key must be PEM text") from exc
            else:
                if self._protector is None:
                    raise KeyStoreError("this key store has no protector configured")
                self._write_blob(record, material)

            self._versions(key_id).append(record)
            self._cache_drop(key_id, current["version"])
            self._save_index()
            self._audit("rotate", key_id, version, previous_version=current["version"])
            return self._to_record(record)

    def revoke_key(self, key_id: str, reason: str, *,
                   purge_material: bool = True,
                   version: Optional[int] = None) -> KeyRecord:
        """Revoke a key version. The material is deleted unless purge_material is False."""
        _validate_key_id(key_id)
        if not isinstance(reason, str) or not reason:
            raise KeyStoreError("a revocation reason is required")
        with self._lock:
            record = self._find(key_id, version)
            if record["status"] == STATUS_REVOKED:
                # idempotent: keep the original reason and timestamp
                return self._to_record(record)

            record["status"] = STATUS_REVOKED
            record["revoked_at"] = self._clock()
            record["revoke_reason"] = reason
            if purge_material:
                name = record.get("blob")
                if name:
                    path = self._blob_path(name)
                    if os.path.exists(path):
                        os.unlink(path)
                record["blob"] = None
                record["blob_salt"] = None
            self._cache_drop(key_id, record["version"])
            self._save_index()
            self._audit("revoke", key_id, record["version"], reason=reason)
            return self._to_record(record)

    def unexpire_key(self, key_id: str, expires_at: Optional[float] = None,
                     *, version: Optional[int] = None) -> KeyRecord:
        """Change (or clear) the expiry time of a key version."""
        _validate_key_id(key_id)
        with self._lock:
            record = self._find(key_id, version)
            record["expires_at"] = expires_at
            self._save_index()
            self._audit("unexpire", key_id, record["version"], expires_at=expires_at)
            return self._to_record(record)

    # ------------------------------------------------------------------ maintenance
    def prune_orphans(self) -> int:
        """Delete blob files that no index entry refers to. Returns how many."""
        with self._lock:
            referenced = {raw.get("blob")
                          for versions in self._index["keys"].values()
                          for raw in versions if raw.get("blob")}
            removed = 0
            for name in os.listdir(self._dir):
                if not name.endswith(".blob") or name in referenced:
                    continue
                path = self._blob_path(name)
                if os.path.isfile(path):
                    os.unlink(path)
                    removed += 1
            return removed

    def audit_log(self, limit: int = 50) -> List[dict]:
        """The most recent audit entries, oldest first."""
        if not os.path.exists(self._audit_path):
            return []
        entries = []
        with open(self._audit_path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except ValueError:
                    continue
        return entries[-limit:] if limit else entries


# --------------------------------------------------------------------------- wrappers
def save_private_key(name: str, private_pem: bytes, passphrase: str, *,
                     store_dir: str = DEFAULT_STORE_DIR,
                     owner: Optional[str] = None) -> None:
    """Store an RSA private key encrypted under `passphrase` (INTERFACES.md shape)."""
    store = KeyStorage(store_dir, passphrase=passphrase)
    store.save_key(name, private_pem, KEY_TYPE_RSA_PRIVATE, owner=owner)


def load_private_key(name: str, passphrase: str, *,
                     store_dir: str = DEFAULT_STORE_DIR) -> bytes:
    """Load an RSA private key. Raises if the passphrase is wrong."""
    store = KeyStorage(store_dir, passphrase=passphrase)
    return store.load_key(name)


def save_public_key(name: str, public_pem: bytes, *,
                    store_dir: str = DEFAULT_STORE_DIR,
                    owner: Optional[str] = None) -> None:
    """Store an RSA public key (kept in the clear - it is public by definition)."""
    store = KeyStorage(store_dir)
    store.save_key(name, public_pem, KEY_TYPE_RSA_PUBLIC, owner=owner)


def load_public_key(name: str, *, store_dir: str = DEFAULT_STORE_DIR) -> bytes:
    """Load an RSA public key. No passphrase needed."""
    store = KeyStorage(store_dir)
    return store.load_key(name)


def load_or_create_rsa_keypair(name: str, passphrase: str, *,
                               store_dir: str = DEFAULT_STORE_DIR,
                               bits: int = 2048,
                               owner: Optional[str] = None) -> tuple:
    """Return ``(private_pem, public_pem, created)`` for a long-lived RSA identity.

    `created` is True when a fresh pair was generated and stored by this call,
    False when an existing one was loaded.

    The private key is loaded from the store (decrypted under `passphrase`) if it
    already exists; otherwise a pair is generated once with Member 2's
    `asymmetric.generate_rsa_keypair`, the private key is persisted encrypted,
    and the pair is returned. Every later call with the same passphrase returns
    the *same* pair, which is what lets a server keep one identity - and one
    fingerprint - across restarts.

    Only the private key is stored. The public key is derived from it on load, so
    there is a single source of truth and no partial state (a crash between two
    saves) to repair.

    A wrong passphrase raises `InvalidPassphraseError` rather than silently
    minting a new identity: for a server key, quietly changing identity is
    exactly the failure this exists to prevent.
    """
    try:
        private_pem = load_private_key(name, passphrase, store_dir=store_dir)
    except KeyNotFoundError:
        from src.cryptography import asymmetric

        private_pem, public_pem = asymmetric.generate_rsa_keypair(bits)
        save_private_key(name, private_pem, passphrase,
                         store_dir=store_dir, owner=owner)
        return private_pem, public_pem, True

    from Crypto.PublicKey import RSA

    public_pem = RSA.import_key(private_pem).publickey().export_key()
    return private_pem, public_pem, False
