"""Local user identity keys for end-to-end direct messages."""
from dataclasses import dataclass, field
import hashlib
import hmac
import json
import os
import threading
from typing import Optional

from Crypto.PublicKey import RSA

from config import settings
from src.cryptography import asymmetric
from src.key_management import key_storage
from src.utils.validators import validate_username


@dataclass
class UserIdentity:
    username: str
    encryption_private_pem: bytes
    encryption_public_pem: bytes
    signing_private_pem: bytes
    signing_public_pem: bytes
    _store: key_storage.KeyStorage
    _counter_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def load_or_create(cls, username: str, passphrase: str, *,
                       legacy_passphrase: Optional[str] = None) -> "UserIdentity":
        normalized = validate_username(username).lower()
        store_dir = os.path.join(settings.USER_KEY_STORE_DIR, normalized)
        if (not os.path.exists(os.path.join(store_dir, "keystore.json")) and
                os.path.exists(os.path.join(settings.LEGACY_USER_KEY_STORE_DIR,
                                             normalized, "keystore.json"))):
            return cls._migrate_legacy(normalized, passphrase, legacy_passphrase)

        store = key_storage.KeyStorage(store_dir, passphrase=passphrase)
        private_keys = []
        for key_id in ("identity.encryption", "identity.signing"):
            try:
                private_pem = store.load_key(key_id)
            except key_storage.KeyNotFoundError:
                private_pem, _public_pem = asymmetric.generate_rsa_keypair(settings.RSA_BITS)
                store.save_key(key_id, private_pem, key_storage.KEY_TYPE_RSA_PRIVATE,
                               owner=normalized)
            private_keys.append(private_pem)
        enc_private, sign_private = private_keys
        return cls._from_private_keys(normalized, enc_private, sign_private, store)

    @classmethod
    def load(cls, username: str, passphrase: str, *,
             legacy_passphrase: Optional[str] = None) -> "UserIdentity":
        normalized = validate_username(username).lower()
        store_dir = os.path.join(settings.USER_KEY_STORE_DIR, normalized)
        if not os.path.exists(os.path.join(store_dir, "keystore.json")):
            legacy_dir = os.path.join(settings.LEGACY_USER_KEY_STORE_DIR, normalized)
            if os.path.exists(os.path.join(legacy_dir, "keystore.json")):
                return cls._migrate_legacy(normalized, passphrase, legacy_passphrase)
            raise key_storage.KeyNotFoundError("no local messaging identity is stored")
        store = key_storage.KeyStorage(store_dir, passphrase=passphrase)
        enc_private = store.load_key("identity.encryption")
        sign_private = store.load_key("identity.signing")
        return cls._from_private_keys(normalized, enc_private, sign_private, store)

    @classmethod
    def _from_private_keys(cls, username, enc_private, sign_private, store):
        enc_public = RSA.import_key(enc_private).publickey().export_key()
        sign_public = RSA.import_key(sign_private).publickey().export_key()
        return cls(username, enc_private, enc_public, sign_private, sign_public, store)

    @classmethod
    def _migrate_legacy(cls, username, passphrase, legacy_passphrase):
        if not legacy_passphrase:
            raise key_storage.KeyStoreError(
                "existing identity needs its previous account password for local migration")
        legacy_dir = os.path.join(settings.LEGACY_USER_KEY_STORE_DIR, username)
        old_store = key_storage.KeyStorage(legacy_dir, passphrase=legacy_passphrase)
        enc_private = old_store.load_key("identity.encryption")
        sign_private = old_store.load_key("identity.signing")
        new_dir = os.path.join(settings.USER_KEY_STORE_DIR, username)
        new_store = key_storage.KeyStorage(new_dir, passphrase=passphrase)
        new_store.save_key("identity.encryption", enc_private,
                           key_storage.KEY_TYPE_RSA_PRIVATE, owner=username)
        new_store.save_key("identity.signing", sign_private,
                           key_storage.KEY_TYPE_RSA_PRIVATE, owner=username)
        for record in old_store.list_keys(key_type=key_storage.KEY_TYPE_RSA_PUBLIC):
            if record.key_id.startswith("peer."):
                new_store.save_key(record.key_id, old_store.load_key(record.key_id),
                                   key_storage.KEY_TYPE_RSA_PUBLIC, owner=record.owner)
        old_trust = os.path.join(legacy_dir, "trusted_peers.json")
        if os.path.exists(old_trust):
            with open(old_trust, "r", encoding="utf-8") as handle:
                trusted = json.load(handle)
            temp_path = os.path.join(new_dir, "trusted_peers.json.tmp")
            with open(temp_path, "w", encoding="utf-8") as handle:
                json.dump(trusted, handle, sort_keys=True, indent=2)
            os.replace(temp_path, os.path.join(new_dir, "trusted_peers.json"))
        return cls._from_private_keys(username, enc_private, sign_private, new_store)

    def public_bundle(self) -> dict:
        return {
            "encryption_public_key": self.encryption_public_pem.decode("ascii"),
            "signing_public_key": self.signing_public_pem.decode("ascii"),
        }

    def pin_peer(self, username: str, encryption_public_pem: bytes,
                 signing_public_pem: bytes) -> None:
        """TOFU-pin a peer's keys locally and reject later substitutions."""
        peer = validate_username(username).lower()
        for suffix, public_pem in (("encryption", encryption_public_pem),
                                   ("signing", signing_public_pem)):
            key_id = f"peer.{peer}.{suffix}"
            try:
                saved = self._store.load_key(key_id)
            except key_storage.KeyNotFoundError:
                self._store.save_key(key_id, public_pem, key_storage.KEY_TYPE_RSA_PUBLIC,
                                     owner=peer)
            else:
                if saved != public_pem:
                    raise ValueError(f"{peer}'s {suffix} key changed; verify it out of band")

    def is_peer_trusted(self, username: str, fingerprint: str) -> bool:
        path = os.path.join(self._store.store_dir, "trusted_peers.json")
        if not os.path.exists(path):
            return False
        with open(path, "r", encoding="utf-8") as handle:
            trusted = json.load(handle)
        return trusted.get(validate_username(username).lower()) == fingerprint

    def trust_peer(self, username: str, encryption_public_pem: bytes,
                   signing_public_pem: bytes, expected_fingerprint: str) -> str:
        peer = validate_username(username).lower()
        self.pin_peer(peer, encryption_public_pem, signing_public_pem)
        actual = self.peer_fingerprint(peer, encryption_public_pem, signing_public_pem)
        supplied = "".join(expected_fingerprint.split()).lower() if isinstance(expected_fingerprint, str) else ""
        if not isinstance(expected_fingerprint, str) or not hmac.compare_digest(
                actual, supplied):
            raise ValueError("fingerprint does not match the peer's pinned keys")
        path = os.path.join(self._store.store_dir, "trusted_peers.json")
        trusted = {}
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as handle:
                trusted = json.load(handle)
        trusted[peer] = actual
        temp_path = path + ".tmp"
        with open(temp_path, "w", encoding="utf-8") as handle:
            json.dump(trusted, handle, sort_keys=True, indent=2)
        os.replace(temp_path, path)
        return actual

    def peer_fingerprint(self, username: str, encryption_public_pem: bytes,
                         signing_public_pem: bytes) -> str:
        return identity_fingerprint(username, encryption_public_pem, signing_public_pem)

    def identity_fingerprint(self) -> str:
        return identity_fingerprint(self.username, self.encryption_public_pem,
                                    self.signing_public_pem)

    @staticmethod
    def _counter_key(direction: str, peer: str) -> str:
        return f"dm.{direction}.{validate_username(peer).lower()}"

    def _advance_counter(self, key_id: str, value: int) -> None:
        # KeyStorage's AES record type requires an AES-sized payload.
        encoded = value.to_bytes(16, "big")
        try:
            current = self._store.get_record(key_id)
        except key_storage.KeyNotFoundError:
            self._store.save_key(key_id, encoded, key_storage.KEY_TYPE_AES,
                                 owner=self.username)
            return
        old_version = current.version
        self._store.rotate_key(key_id, encoded, expires_at=None)
        self._store.delete_key(key_id, version=old_version)

    def next_message_counter(self, peer: str) -> int:
        """Return and persist the next outgoing counter for one conversation."""
        key_id = self._counter_key("send", peer)
        with self._counter_lock:
            try:
                raw = self._store.load_key(key_id)
            except key_storage.KeyNotFoundError:
                self._advance_counter(key_id, 0)
                return 0
            if len(raw) != 16:
                raise key_storage.IntegrityError("invalid local message counter")
            value = int.from_bytes(raw, "big")
            if value >= 2**64 - 1:
                raise key_storage.KeyStoreError("message counter exhausted")
            self._advance_counter(key_id, value + 1)
            return value

    def accept_message_counter(self, peer: str, counter: int) -> bool:
        """Persist a received counter only when it advances past prior messages."""
        if type(counter) is not int or counter < 0 or counter >= 2**64:
            return False
        key_id = self._counter_key("receive", peer)
        with self._counter_lock:
            try:
                raw = self._store.load_key(key_id)
            except key_storage.KeyNotFoundError:
                self._advance_counter(key_id, counter)
                return True
            if len(raw) != 16:
                raise key_storage.IntegrityError("invalid local message counter")
            previous = int.from_bytes(raw, "big")
            if counter <= previous:
                return False
            self._advance_counter(key_id, counter)
            return True


def identity_fingerprint(username: str, encryption_public_pem: bytes,
                          signing_public_pem: bytes) -> str:
    material = (b"SCS-USER-IDENTITY\x01" + username.lower().encode("utf-8") + b"\0" +
                len(encryption_public_pem).to_bytes(4, "big") + encryption_public_pem +
                len(signing_public_pem).to_bytes(4, "big") + signing_public_pem)
    return hashlib.sha256(material).hexdigest()
