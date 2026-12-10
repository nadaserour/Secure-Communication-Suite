"""Base64, JSON and length-prefixed socket framing."""
import base64
import binascii
import json
import struct

from config import settings


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text) -> bytes:
    """Strict base64 decode; raises ValueError on anything malformed."""
    if not isinstance(text, str):
        raise ValueError("expected base64 text")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as exc:
        raise ValueError("invalid base64") from exc


def dumps(obj: dict) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode("utf-8")


def loads(data: bytes) -> dict:
    """Parse JSON bytes that must contain an object; raises ValueError otherwise."""
    try:
        obj = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("malformed JSON") from exc
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    return obj


def send_frame(sock, payload: bytes) -> None:
    if len(payload) > settings.MAX_FRAME_BYTES:
        raise ValueError("frame too large")
    sock.sendall(struct.pack(">I", len(payload)) + payload)


def _recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(sock) -> bytes:
    (length,) = struct.unpack(">I", _recv_exact(sock, 4))
    if length > settings.MAX_FRAME_BYTES:
        raise ValueError("frame too large")
    return _recv_exact(sock, length)
