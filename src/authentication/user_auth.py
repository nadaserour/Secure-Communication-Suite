"""User registration and login.

Password hashing is delegated to Member 3's password_manager. Only password
hashes are written to disk (data at rest). Failed logins are rate-limited by
a temporary lockout, and an unknown username costs the same time as a wrong
password so the system does not reveal which usernames exist.
"""
import json
import os
import threading
import time

from config import settings
from src.authentication import password_manager
from src.authentication.session_manager import SessionManager
from src.utils.validators import validate_password, validate_username


class AuthError(Exception):
    pass


class RegistrationError(AuthError):
    pass


class AccountLocked(AuthError):
    pass


class UserAuth:
    def __init__(self, sessions: SessionManager, store_path=None, clock=time.monotonic,
                 max_failures: int = settings.MAX_FAILED_LOGINS,
                 lockout_seconds: float = settings.LOCKOUT_SECONDS):
        self._sessions = sessions
        self._path = store_path
        self._clock = clock
        self._max_failures = max_failures
        self._lockout = lockout_seconds
        self._lock = threading.Lock()
        self._users = {}        # username (lowercase) -> stored password hash
        self._failures = {}     # username -> [count, locked_until]
        self._dummy_hash = password_manager.hash_password("dummy-Password-1")
        self._load()

    # ---- persistence ----
    def _load(self):
        if self._path and os.path.exists(self._path):
            with open(self._path, "r", encoding="utf-8") as f:
                self._users = dict(json.load(f).get("users", {}))

    def _save(self):
        if not self._path:
            return
        folder = os.path.dirname(self._path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        tmp = self._path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"users": self._users}, f, indent=2)
        os.replace(tmp, self._path)

    # ---- API ----
    def register(self, username, password) -> None:
        validate_username(username)
        validate_password(password, username)
        key = username.lower()
        hashed = password_manager.hash_password(password)
        with self._lock:
            if key in self._users:
                raise RegistrationError("username unavailable")
            self._users[key] = hashed
            self._save()

    def login(self, username, password) -> str:
        """Return a session token or raise AuthError / AccountLocked."""
        key = username.lower() if isinstance(username, str) else ""
        now = self._clock()
        with self._lock:
            entry = self._failures.get(key)
            if entry and entry[1] > now:
                raise AccountLocked("too many failed attempts; try again later")
            stored = self._users.get(key)

        # Verify outside the lock (slow). Unknown users are checked against a dummy hash.
        pw = password if isinstance(password, str) else ""
        ok = password_manager.verify_password(pw, stored or self._dummy_hash) and stored is not None

        with self._lock:
            if ok:
                self._failures.pop(key, None)
            else:
                entry = self._failures.setdefault(key, [0, 0.0])
                if entry[1] and entry[1] <= now:     # an old lockout has expired
                    entry[0], entry[1] = 0, 0.0
                entry[0] += 1
                if entry[0] >= self._max_failures:
                    entry[0], entry[1] = 0, now + self._lockout
                if len(self._failures) > 10_000:     # keep memory bounded
                    self._failures = {k: v for k, v in self._failures.items() if v[1] > now}
        if not ok:
            raise AuthError("invalid username or password")
        return self._sessions.create(key)

    def logout(self, token) -> bool:
        return self._sessions.invalidate(token)

    def has_user(self, username) -> bool:
        """True if `username` is registered. Never exposes the stored hash."""
        if not isinstance(username, str):
            return False
        with self._lock:
            return username.lower() in self._users

    def usernames(self) -> list:
        """Sorted registered usernames (no password hashes)."""
        with self._lock:
            return sorted(self._users)
