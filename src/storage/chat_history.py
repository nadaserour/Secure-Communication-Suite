"""Local chat history storage - survives server mailbox clearing."""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

from config import settings
from Crypto.Cipher import AES
from Crypto.Hash import SHA1, SHA256
from Crypto.Protocol.KDF import PBKDF2


HISTORY_SALT_BYTES = 16
HISTORY_KEY_BYTES = 32
HISTORY_KDF_ITERATIONS = 600_000


class ChatHistoryError(Exception):
    """Raised when local encrypted history cannot be opened or saved."""


@dataclass
class StoredMessage:
    """A message stored in local history."""
    id: int
    mine: bool
    text: str
    ts: float
    status: str = "sent"  # sending | sent | failed
    error: str = ""
    server_id: Optional[str] = None  # UUID from server mailbox (for dedup)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "StoredMessage":
        return cls(
            id=data["id"],
            mine=data["mine"],
            text=data["text"],
            ts=data["ts"],
            status=data.get("status", "sent"),
            error=data.get("error", ""),
            server_id=data.get("server_id"),
        )


class ChatHistory:
    """Manages local chat history per user+peer.

    Files: data/chat_history/<username>/<peer>.json
    """

    def __init__(self, username: str, passphrase: str):
        if not isinstance(passphrase, str) or not passphrase:
            raise ValueError("a non-empty account password is required for chat history")
        self.username = username.lower()
        self.history_dir = Path(settings.DATA_DIR) / "chat_history" / self.username
        self.history_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._cache: dict[str, list[StoredMessage]] = {}
        salt_path = self.history_dir / ".history-salt"
        try:
            if salt_path.exists():
                salt = salt_path.read_bytes()
                if len(salt) != HISTORY_SALT_BYTES:
                    raise ChatHistoryError("invalid chat-history key metadata")
            else:
                salt = secrets.token_bytes(HISTORY_SALT_BYTES)
                try:
                    with salt_path.open("xb") as handle:
                        handle.write(salt)
                except FileExistsError:
                    salt = salt_path.read_bytes()
                    if len(salt) != HISTORY_SALT_BYTES:
                        raise ChatHistoryError("invalid chat-history key metadata")
            self._key = PBKDF2(passphrase.encode("utf-8"), salt,
                               dkLen=HISTORY_KEY_BYTES,
                               count=HISTORY_KDF_ITERATIONS,
                               hmac_hash_module=SHA256)
            self._passphrase = passphrase.encode("utf-8")
            self._salt = salt
            self._legacy_key = None
        except OSError as exc:
            raise ChatHistoryError("could not access chat-history key metadata") from exc

    def _peer_path(self, peer: str) -> Path:
        peer = peer.lower()
        safe_peer = "".join(c if c.isalnum() or c in "._-" else "_" for c in peer)
        return self.history_dir / f"{safe_peer}.json"

    def load(self, peer: str) -> list[StoredMessage]:
        """Load all messages for a peer."""
        peer = peer.lower()
        with self._lock:
            if peer in self._cache:
                return self._cache[peer]
            path = self._peer_path(peer)
            if not path.exists():
                self._cache[peer] = []
                return []
            try:
                upgrade_encryption = False
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                legacy_plaintext = isinstance(data, list)
                if isinstance(data, dict) and data.get("version") == 1:
                    nonce = bytes.fromhex(data["nonce"])
                    tag = bytes.fromhex(data["tag"])
                    ciphertext = bytes.fromhex(data["ciphertext"])
                    cipher = AES.new(self._key, AES.MODE_EAX, nonce=nonce)
                    cipher.update(self._aad(peer))
                    try:
                        plaintext = cipher.decrypt_and_verify(ciphertext, tag)
                    except ValueError:
                        plaintext = None
                    if plaintext is None:
                        if self._legacy_key is None:
                            self._legacy_key = PBKDF2(
                                self._passphrase, self._salt,
                                dkLen=HISTORY_KEY_BYTES,
                                count=HISTORY_KDF_ITERATIONS,
                                hmac_hash_module=SHA1)
                        cipher = AES.new(self._legacy_key, AES.MODE_EAX, nonce=nonce)
                        cipher.update(self._aad(peer))
                        try:
                            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
                            upgrade_encryption = True
                        except ValueError:
                            pass
                    if plaintext is None:
                        raise ChatHistoryError("chat history authentication failed")
                    data = json.loads(plaintext.decode("utf-8"))
                elif isinstance(data, list):
                    # Upgrade existing plaintext histories after loading them.
                    pass
                else:
                    raise ChatHistoryError("unsupported chat-history format")
                if not isinstance(data, list):
                    raise ChatHistoryError("invalid chat-history contents")
                msgs = [StoredMessage.from_dict(m) for m in data]
                self._cache[peer] = msgs
                if legacy_plaintext or upgrade_encryption:
                    self.save(peer, msgs)
                return msgs
            except ChatHistoryError:
                raise
            except (json.JSONDecodeError, OSError, KeyError, ValueError, TypeError) as exc:
                raise ChatHistoryError("could not decrypt or read chat history") from exc

    def _aad(self, peer: str) -> bytes:
        return f"secure-communication-suite:chat-history:v1:{self.username}:{peer}".encode("utf-8")

    def save(self, peer: str, messages: list[StoredMessage]) -> None:
        """Persist messages for a peer."""
        peer = peer.lower()
        path = self._peer_path(peer)
        with self._lock:
            payload = json.dumps([m.to_dict() for m in messages],
                                 separators=(",", ":")).encode("utf-8")
            cipher = AES.new(self._key, AES.MODE_EAX)
            cipher.update(self._aad(peer))
            ciphertext, tag = cipher.encrypt_and_digest(payload)
            envelope = {
                "version": 1,
                "nonce": cipher.nonce.hex(),
                "tag": tag.hex(),
                "ciphertext": ciphertext.hex(),
            }
            # Atomic write
            tmp = path.with_suffix(".tmp")
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(envelope, f, separators=(",", ":"))
                os.replace(tmp, path)
                self._cache[peer] = messages
            except OSError:
                if tmp.exists():
                    tmp.unlink()
                raise

    def append(self, peer: str, msg: StoredMessage) -> None:
        """Add a single message to history."""
        msgs = self.load(peer)
        msgs.append(msg)
        self.save(peer, msgs)

    def merge_server_messages(self, peer: str, server_messages: list[dict]) -> list[StoredMessage]:
        """Merge server messages with local history, deduplicating by server_id.

        Returns the merged message list (new messages appended to local).
        """
        local = self.load(peer)
        local_by_server_id = {m.server_id: i for i, m in enumerate(local) if m.server_id}

        new_local = list(local)
        for srv in server_messages:
            sid = srv.get("id")
            sender = srv.get("sender", "").lower()
            text = srv.get("text", "")
            # We only store messages we sent or received
            mine = sender == self.username
            if sid and sid in local_by_server_id:
                # Already have it - update status if needed
                idx = local_by_server_id[sid]
                if new_local[idx].status == "sending":
                    new_local[idx].status = "sent"
                    new_local[idx].error = ""
            else:
                # New message from server
                new_local.append(StoredMessage(
                    id=len(new_local) + 1,
                    mine=mine,
                    text=text,
                    ts=time.time(),
                    status="received",
                    server_id=sid,
                ))

        if len(new_local) != len(local):
            self.save(peer, new_local)
        return new_local

    def update_message_status(self, peer: str, local_id: int, status: str, error: str = "") -> None:
        """Update status of a locally-sent message."""
        msgs = self.load(peer)
        for m in msgs:
            if m.id == local_id:
                m.status = status
                m.error = error
                self.save(peer, msgs)
                break

    def list_peers(self) -> list[str]:
        """List all peers with history."""
        peers = []
        for path in self.history_dir.glob("*.json"):
            peer = path.stem
            # Reverse the safe encoding
            peers.append(peer)
        return peers

    def delete_peer(self, peer: str) -> bool:
        """Delete all history for a peer."""
        peer = peer.lower()
        path = self._peer_path(peer)
        with self._lock:
            if path.exists():
                path.unlink()
            self._cache.pop(peer, None)
            return True

    def get_stats(self) -> dict:
        """Get storage statistics."""
        total_msgs = 0
        total_bytes = 0
        peers = 0
        for peer in self.list_peers():
            path = self._peer_path(peer)
            peers += 1
            total_bytes += path.stat().st_size
            try:
                total_msgs += len(self.load(peer))
            except ChatHistoryError:
                pass
        return {
            "username": self.username,
            "peers": peers,
            "total_messages": total_msgs,
            "total_bytes": total_bytes,
            "directory": str(self.history_dir),
        }
