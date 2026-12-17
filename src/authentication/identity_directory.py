"""Public user-key directory for end-to-end direct messaging."""
import json
import os
import threading

from Crypto.PublicKey import RSA

from src.utils.validators import validate_username


class IdentityDirectoryError(ValueError):
    pass


class IdentityDirectory:
    """Stores public keys only; private identity keys never reach the server."""

    def __init__(self, store_path=None):
        self._path = store_path
        self._lock = threading.RLock()
        self._identities = {}
        if self._path and os.path.exists(self._path):
            try:
                with open(self._path, "r", encoding="utf-8") as handle:
                    raw = json.load(handle)
                if not isinstance(raw, dict):
                    raise ValueError("expected an object")
                self._identities = raw
            except (OSError, ValueError) as exc:
                raise IdentityDirectoryError(f"identity directory is unreadable: {exc}") from exc

    @staticmethod
    def _public_pem(value, label):
        if not isinstance(value, str) or len(value) > 8192:
            raise IdentityDirectoryError(f"invalid {label} public key")
        try:
            key = RSA.import_key(value.encode("ascii"))
            if key.has_private() or key.size_in_bits() < 2048:
                raise ValueError("not a sufficiently strong public key")
            return key.publickey().export_key().decode("ascii")
        except (ValueError, UnicodeEncodeError, IndexError) as exc:
            raise IdentityDirectoryError(f"invalid {label} public key") from exc

    @classmethod
    def validate_bundle(cls, encryption_public_key, signing_public_key):
        return {
            "encryption_public_key": cls._public_pem(encryption_public_key, "encryption"),
            "signing_public_key": cls._public_pem(signing_public_key, "signing"),
        }

    def _save(self):
        if not self._path:
            return
        folder = os.path.dirname(self._path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        temp_path = self._path + ".tmp"
        with open(temp_path, "w", encoding="utf-8") as handle:
            json.dump(self._identities, handle, sort_keys=True, indent=2)
        os.replace(temp_path, self._path)

    def get(self, username):
        key = validate_username(username).lower()
        with self._lock:
            entry = self._identities.get(key)
            return dict(entry) if entry else None

    def register(self, username, encryption_public_key, signing_public_key):
        key = validate_username(username).lower()
        bundle = self.validate_bundle(encryption_public_key, signing_public_key)
        with self._lock:
            existing = self._identities.get(key)
            if existing is not None and existing != bundle:
                raise IdentityDirectoryError("identity keys already registered")
            if existing is None:
                self._identities[key] = bundle
                self._save()
            return dict(self._identities[key])

    def publish_if_missing(self, username, encryption_public_key, signing_public_key):
        """Allow legacy accounts to publish keys once after authenticating."""
        return self.register(username, encryption_public_key, signing_public_key)
