"""Internet Services Security Module: a secure request/response service over TCP.

Handshake (all frames are length-prefixed):
  1. client -> server : {"type":"hello"}
  2. server -> client : {"type":"server_hello","public_key":<RSA PEM>}
       The client pins the key on first use (trust-on-first-use) and compares the
       SHA-256 fingerprint on later connections.
  3. client -> server : {"type":"key_exchange","wrapped_key":<AES session key, RSA-OAEP>}
  4. From here every frame is a message_handler envelope encrypted with the session key.
     Passwords therefore never cross the network in the clear. Each direction has its
     own strictly increasing counter, a fixed sender name, and the server signs replies.

Requests (inside the encrypted envelope): register, login, whoami, echo, logout.
Anything that fails verification just closes the connection (nothing is echoed back).
"""
import os
import socket
import socketserver
import threading
from typing import Optional

from config import settings
from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import AccountLocked, AuthError, RegistrationError, UserAuth
from src.communication.message_handler import MessageError, build_message, open_message
from src.cryptography import asymmetric, hashing
from src.key_management import key_exchange, key_generator
from src.utils.serialization import b64d, b64e, dumps, loads, recv_frame, send_frame
from src.utils.validators import ValidationError, validate_text, validate_username

CLIENT, SERVER = "client", "server"
MAX_PENDING_MESSAGES_PER_USER = 100


def fingerprint(public_pem: bytes) -> str:
    return hashing.sha256_digest(public_pem).hex()


# ======================================================================= server
class _Handler(socketserver.BaseRequestHandler):
    def handle(self):
        srv: "SecureServer" = self.server.owner
        sock = self.request
        sock.settimeout(settings.CONNECTION_TIMEOUT_S)
        try:
            if loads(recv_frame(sock)).get("type") != "hello":
                return
            send_frame(sock, dumps({"type": "server_hello", "public_key": srv.public_pem.decode()}))
            kx = loads(recv_frame(sock))
            if kx.get("type") != "key_exchange":
                return
            session_key = key_exchange.unwrap_key(b64d(kx.get("wrapped_key")), srv.private_pem)
            if len(session_key) != settings.AES_KEY_BYTES:
                return

            recv_counter = send_counter = 0
            token = None
            while True:
                msg = open_message(recv_frame(sock), expected_sender=CLIENT,
                                   session_key=session_key, expected_counter=recv_counter)
                recv_counter += 1
                try:
                    req = loads(msg.plaintext)
                except ValueError:
                    return
                resp, token = srv.dispatch(req, token)
                send_frame(sock, build_message(
                    dumps(resp), sender=SERVER, counter=send_counter,
                    session_key=session_key, sender_private_pem=srv.private_pem))
                send_counter += 1
                if resp.get("close"):
                    return
        except (MessageError, ConnectionError, ValueError, TypeError, OSError):
            return   # drop silently: never give an attacker an error oracle


class _TCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class SecureServer:
    def __init__(self, auth: UserAuth, sessions: SessionManager,
                 host: str = settings.DEFAULT_HOST, port: int = 0,
                 private_pem: Optional[bytes] = None, public_pem: Optional[bytes] = None):
        self.auth, self.sessions = auth, sessions
        self._mailboxes: dict[str, list[dict]] = {}
        self._mailbox_lock = threading.Lock()
        if private_pem is None:
            private_pem, public_pem = asymmetric.generate_rsa_keypair(settings.RSA_BITS)
        self.private_pem, self.public_pem = private_pem, public_pem
        self._srv = _TCPServer((host, port), _Handler)
        self._srv.owner = self
        self._thread = None

    @property
    def address(self):
        return self._srv.server_address

    def start(self):
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def serve_forever(self):
        self._srv.serve_forever()

    def stop(self):
        self._srv.shutdown()
        self._srv.server_close()

    def dispatch(self, req: dict, token):
        """Handle one decrypted request. Returns (response_dict, token_for_this_connection)."""
        action = req.get("action")
        try:
            if action == "register":
                self.auth.register(req.get("username"), req.get("password"))
                return {"ok": True}, token
            if action == "login":
                new_token = self.auth.login(req.get("username"), req.get("password"))
                return {"ok": True, "token": new_token}, new_token

            user = self.sessions.validate(req.get("token"))
            if user is None:
                return {"ok": False, "error": "session invalid or expired"}, token
            if action == "whoami":
                return {"ok": True, "user": user}, token
            if action == "echo":
                text = validate_text(req.get("text"))
                return {"ok": True, "echo": text,
                        "sha256": hashing.sha256_digest(text.encode()).hex()}, token
            if action == "send_message":
                recipient = validate_username(req.get("recipient")).lower()
                text = validate_text(req.get("text"))
                if not self.auth.user_exists(recipient):
                    return {"ok": False, "error": "recipient not found"}, token
                with self._mailbox_lock:
                    inbox = self._mailboxes.setdefault(recipient, [])
                    if len(inbox) >= MAX_PENDING_MESSAGES_PER_USER:
                        return {"ok": False, "error": "recipient inbox is full"}, token
                    inbox.append({"sender": user, "text": text})
                return {"ok": True, "recipient": recipient}, token
            if action == "receive_messages":
                with self._mailbox_lock:
                    messages = self._mailboxes.pop(user, [])
                return {"ok": True, "messages": messages}, token
            if action == "logout":
                self.sessions.invalidate(req.get("token"))
                return {"ok": True, "close": True}, None
            return {"ok": False, "error": "unknown action"}, token
        except (RegistrationError, AccountLocked, AuthError, ValidationError) as exc:
            return {"ok": False, "error": str(exc)}, token


# ======================================================================= client
class ChannelError(Exception):
    pass


class SecureClient:
    def __init__(self, host: str, port: int, pin_path: Optional[str] = None, timeout: float = 15):
        self.host, self.port, self.pin_path, self.timeout = host, port, pin_path, timeout
        self.token = None
        self._sock = None
        self._key = None
        self._server_pub = None
        self._send_counter = self._recv_counter = 0

    def connect(self) -> str:
        """Open the channel. Returns the server key fingerprint."""
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        send_frame(self._sock, dumps({"type": "hello"}))
        hello = loads(recv_frame(self._sock))
        if hello.get("type") != "server_hello" or not isinstance(hello.get("public_key"), str):
            raise ChannelError("bad server hello")
        self._server_pub = hello["public_key"].encode()
        self._check_pin(self._server_pub)
        self._key = key_generator.generate_aes_key(settings.AES_KEY_BYTES)
        send_frame(self._sock, dumps({
            "type": "key_exchange",
            "wrapped_key": b64e(key_exchange.wrap_key(self._key, self._server_pub))}))
        return fingerprint(self._server_pub)

    def _check_pin(self, pub: bytes):
        if not self.pin_path:
            return
        if os.path.exists(self.pin_path):
            with open(self.pin_path, "rb") as f:
                if f.read() != pub:
                    self.close()
                    raise ChannelError(
                        "SERVER KEY CHANGED - possible man-in-the-middle (or the server restarted "
                        f"with a new key). Delete {self.pin_path} only if you trust the new key.")
        else:
            os.makedirs(os.path.dirname(self.pin_path) or ".", exist_ok=True)
            with open(self.pin_path, "wb") as f:
                f.write(pub)

    def request(self, body: dict) -> dict:
        if self._sock is None:
            raise ChannelError("not connected")
        if self.token and "token" not in body:
            body = dict(body, token=self.token)
        send_frame(self._sock, build_message(
            dumps(body), sender=CLIENT, counter=self._send_counter, session_key=self._key))
        self._send_counter += 1
        try:
            msg = open_message(recv_frame(self._sock), expected_sender=SERVER,
                               session_key=self._key, sender_public_pem=self._server_pub,
                               expected_counter=self._recv_counter)
        except (MessageError, ConnectionError, ValueError, OSError) as exc:
            raise ChannelError(f"secure channel failure: {exc}") from exc
        self._recv_counter += 1
        return loads(msg.plaintext)

    # convenience wrappers -------------------------------------------------
    def register(self, username, password) -> dict:
        return self.request({"action": "register", "username": username, "password": password})

    def login(self, username, password) -> dict:
        resp = self.request({"action": "login", "username": username, "password": password})
        self.token = resp.get("token") if resp.get("ok") else None
        return resp

    def whoami(self) -> dict:
        return self.request({"action": "whoami"})

    def echo(self, text) -> dict:
        return self.request({"action": "echo", "text": text})

    def send_message(self, recipient, text) -> dict:
        """Queue a message for another registered account on this server."""
        return self.request({"action": "send_message", "recipient": recipient, "text": text})

    def receive_messages(self) -> dict:
        """Fetch and remove the messages waiting in this account's inbox."""
        return self.request({"action": "receive_messages"})

    def logout(self) -> dict:
        resp = self.request({"action": "logout"})
        self.token = None
        return resp

    def close(self):
        if self._sock:
            try:
                self._sock.close()
            finally:
                self._sock = None
