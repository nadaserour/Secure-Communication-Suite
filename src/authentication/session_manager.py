"""Session management.

Tokens are random 256-bit values. Only a SHA-256 hash of each token is kept,
so a leaked session table cannot be replayed. Sessions end after an idle
timeout or an absolute lifetime, whichever comes first.
"""
import secrets
import threading
import time
from typing import Optional

from config import settings
from src.cryptography import hashing


class SessionManager:
    def __init__(self, idle_timeout: float = settings.SESSION_IDLE_TIMEOUT_S,
                 max_lifetime: float = settings.SESSION_MAX_LIFETIME_S,
                 clock=time.monotonic):
        self._idle = idle_timeout
        self._max = max_lifetime
        self._clock = clock
        self._sessions = {}          # token_hash -> {"user", "created", "last_seen"}
        self._lock = threading.Lock()

    @staticmethod
    def _hash(token: str) -> str:
        return hashing.sha256_digest(token.encode("utf-8")).hex()

    def create(self, username: str) -> str:
        token = secrets.token_urlsafe(32)
        now = self._clock()
        with self._lock:
            self._sessions[self._hash(token)] = {"user": username, "created": now, "last_seen": now}
        return token

    def validate(self, token) -> Optional[str]:
        """Return the username for a live token (and refresh its idle timer), else None."""
        if not isinstance(token, str) or not token:
            return None
        key = self._hash(token)
        now = self._clock()
        with self._lock:
            s = self._sessions.get(key)
            if s is None:
                return None
            if now - s["last_seen"] > self._idle or now - s["created"] > self._max:
                del self._sessions[key]
                return None
            s["last_seen"] = now
            return s["user"]

    def invalidate(self, token) -> bool:
        if not isinstance(token, str):
            return False
        with self._lock:
            return self._sessions.pop(self._hash(token), None) is not None

    def invalidate_user(self, username: str) -> int:
        with self._lock:
            doomed = [k for k, s in self._sessions.items() if s["user"] == username]
            for k in doomed:
                del self._sessions[k]
            return len(doomed)

    def purge_expired(self) -> int:
        now = self._clock()
        with self._lock:
            doomed = [k for k, s in self._sessions.items()
                      if now - s["last_seen"] > self._idle or now - s["created"] > self._max]
            for k in doomed:
                del self._sessions[k]
            return len(doomed)

    def active_count(self) -> int:
        with self._lock:
            return len(self._sessions)
