"""Local chat history storage - survives server mailbox clearing."""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Optional

from config import settings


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

    def __init__(self, username: str):
        self.username = username.lower()
        self.history_dir = Path(settings.DATA_DIR) / "chat_history" / self.username
        self.history_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._cache: dict[str, list[StoredMessage]] = {}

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
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if not isinstance(data, list):
                    self._cache[peer] = []
                    return []
                msgs = [StoredMessage.from_dict(m) for m in data]
                self._cache[peer] = msgs
                return msgs
            except (json.JSONDecodeError, OSError, KeyError, ValueError):
                self._cache[peer] = []
                return []

    def save(self, peer: str, messages: list[StoredMessage]) -> None:
        """Persist messages for a peer."""
        peer = peer.lower()
        path = self._peer_path(peer)
        with self._lock:
            # Atomic write
            tmp = path.with_suffix(".tmp")
            try:
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump([m.to_dict() for m in messages], f, separators=(",", ":"))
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
        for path in self.history_dir.glob("*.json"):
            peers += 1
            total_bytes += path.stat().st_size
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, list):
                    total_msgs += len(data)
            except Exception:
                pass
        return {
            "username": self.username,
            "peers": peers,
            "total_messages": total_msgs,
            "total_bytes": total_bytes,
            "directory": str(self.history_dir),
        }
