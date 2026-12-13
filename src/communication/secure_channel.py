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

End-to-end encrypted messaging adds a nested layer: a ``send`` request
carries an opaque hybrid envelope (see secure_messaging.py) that the
server authenticates and routes into the recipient's mailbox without
being able to decrypt it. ``echo`` remains the demonstration of the
server-readable transport channel; ``send``/``inbox``/``public_key``
demonstrate content the server cannot read.
"""
import os
import socket
import socketserver
import threading
import time
from typing import Callable, Optional

from config import settings
from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import AccountLocked, AuthError, RegistrationError, UserAuth
from src.communication.message_handler import MessageError, build_message, inspect_envelope, open_message
from src.communication.secure_messaging import (
    ClientIdentity,
    DuplicateEnvelope,
    InboxFull,
    MessagingError,
    OpaqueInbox,
    PeerTrustStore,
    PublicKeyDirectory,
    ReceivedMessage,
    ReplayGuard,
    fingerprint_of,
    normalize_public_pem,
)
from src.cryptography import asymmetric, hashing
from src.key_management import key_exchange, key_generator
from src.utils.serialization import b64d, b64e, dumps, loads, recv_frame, send_frame
from src.utils.validators import ValidationError, validate_text, validate_username

CLIENT, SERVER = "client", "server"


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
                 private_pem: Optional[bytes] = None, public_pem: Optional[bytes] = None,
                 directory: Optional[PublicKeyDirectory] = None,
                 inbox: Optional[OpaqueInbox] = None):
        self.auth, self.sessions = auth, sessions
        # End-to-end layer: public-key directory + opaque mailbox. Both
        # are in-memory for this focused demo; the server never holds a
        # user's private key, so it cannot read routed envelopes.
        self.directory = directory if directory is not None else PublicKeyDirectory()
        self.inbox = inbox if inbox is not None else OpaqueInbox()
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

    @staticmethod
    def _normalized_public_key(value):
        """Canonical PEM bytes for a client-supplied public key, or None if absent/invalid."""
        if value is None:
            return None
        try:
            return normalize_public_pem(value)
        except (ValueError, TypeError):
            return None

    def _bind_public_key(self, username, normalized) -> bool:
        """Bind a validated public key to a user. False if a different key is already bound."""
        if normalized is None:
            return True
        try:
            self.directory.publish(username, normalized)
        except (MessagingError, ValidationError, ValueError):
            return False
        return True

    def dispatch(self, req: dict, token):
        """Handle one decrypted request. Returns (response_dict, token_for_this_connection)."""
        action = req.get("action")
        try:
            if action == "register":
                supplied = req.get("public_key")
                normalized = self._normalized_public_key(supplied)
                if supplied is not None and normalized is None:
                    return {"ok": False, "error": "invalid public key"}, token
                username = req.get("username")
                if normalized is not None and isinstance(username, str):
                    existing = self.directory.get(username)
                    if existing is not None and existing != normalized:
                        return {"ok": False,
                                "error": "public key already registered for this user"}, token
                self.auth.register(username, req.get("password"))
                if normalized is not None and not self._bind_public_key(username, normalized):
                    return {"ok": False,
                            "error": "public key already registered for this user"}, token
                return {"ok": True}, token
            if action == "login":
                supplied = req.get("public_key")
                normalized = self._normalized_public_key(supplied)
                if supplied is not None and normalized is None:
                    return {"ok": False, "error": "invalid public key"}, token
                new_token = self.auth.login(req.get("username"), req.get("password"))
                if normalized is not None:
                    user = self.sessions.validate(new_token)
                    existing = self.directory.get(user) if user else None
                    if existing is not None and existing != normalized:
                        self.sessions.invalidate(new_token)
                        return {"ok": False,
                                "error": "public key does not match registered key"}, token
                    if not self._bind_public_key(user, normalized):
                        self.sessions.invalidate(new_token)
                        return {"ok": False,
                                "error": "public key does not match registered key"}, token
                return {"ok": True, "token": new_token}, new_token

            user = self.sessions.validate(req.get("token"))
            if user is None:
                return {"ok": False, "error": "session invalid or expired"}, token
            if action == "whoami":
                return {"ok": True, "user": user}, token
            if action == "users":
                entries = [{"username": name, "has_key": name in self.directory}
                           for name in self.auth.usernames()]
                return {"ok": True, "users": entries}, token
            if action == "public_key":
                target_raw = req.get("username")
                try:
                    target = validate_username(target_raw).lower()
                except ValidationError:
                    return {"ok": False, "error": "unknown recipient"}, token
                pem = self.directory.get(target)
                if pem is None:
                    return {"ok": False, "error": "unknown recipient"}, token
                return {"ok": True, "username": target,
                        "public_key": pem.decode("utf-8"),
                        "fingerprint": fingerprint_of(pem)}, token
            if action == "send":
                return self._dispatch_send(req, user), token
            if action == "inbox":
                messages = [record.to_wire() for record in self.inbox.drain(user)]
                return {"ok": True, "messages": messages}, token
            if action == "echo":
                text = validate_text(req.get("text"))
                return {"ok": True, "echo": text,
                        "sha256": hashing.sha256_digest(text.encode()).hex()}, token
            if action == "logout":
                self.sessions.invalidate(req.get("token"))
                return {"ok": True, "close": True}, None
            return {"ok": False, "error": "unknown action"}, token
        except (RegistrationError, AccountLocked, AuthError, ValidationError) as exc:
            return {"ok": False, "error": str(exc)}, token

    def _dispatch_send(self, req: dict, sender_user: str) -> dict:
        """Route one opaque E2EE envelope to its recipient's mailbox.

        The server authenticates the sender (session), verifies the
        envelope signature against the sender's registered public key,
        and checks freshness/replay—then stores ciphertext it cannot
        decrypt. The recipient's private key never reaches the server.
        """
        try:
            recipient = validate_username(req.get("to")).lower()
        except ValidationError:
            return {"ok": False, "error": "unknown recipient"}
        if not self.auth.has_user(recipient):
            return {"ok": False, "error": "unknown recipient"}
        sender_public = self.directory.get(sender_user)
        if sender_public is None:
            return {"ok": False, "error": "sender has no registered public key"}
        encoded = req.get("envelope")
        if not isinstance(encoded, str):
            return {"ok": False, "error": "invalid envelope"}
        try:
            envelope = b64d(encoded)
            header = inspect_envelope(envelope, sender_public_pem=sender_public)
        except (MessageError, ValueError, TypeError):
            return {"ok": False, "error": "invalid envelope"}
        if header.sender != sender_user:
            return {"ok": False, "error": "envelope sender does not match authenticated user"}
        if header.wrapped_key_len == 0:
            # Session-mode envelopes can be opened with the channel key,
            # which the server holds. E2EE requires recipient wrapping.
            return {"ok": False, "error": "invalid envelope"}
        if abs(time.time() - header.timestamp) > settings.MAX_CLOCK_SKEW_S:
            return {"ok": False, "error": "envelope expired"}
        try:
            record = self.inbox.append(
                recipient, envelope, sender=header.sender,
                counter=header.counter, timestamp=header.timestamp)
        except DuplicateEnvelope:
            return {"ok": False, "error": "duplicate or replayed envelope"}
        except InboxFull:
            return {"ok": False, "error": "recipient mailbox full"}
        except MessagingError:
            return {"ok": False, "error": "invalid envelope"}
        return {"ok": True, "message_id": record.message_id, "recipient": recipient}


# ======================================================================= client
class ChannelError(Exception):
    pass


class SecureClient:
    def __init__(self, host: str, port: int, pin_path: Optional[str] = None, timeout: float = 15,
                 trusted_peers_dir: Optional[str] = None):
        self.host, self.port, self.pin_path, self.timeout = host, port, pin_path, timeout
        self.token = None
        self.username = None
        self._sock = None
        self._key = None
        self._server_pub = None
        self._send_counter = self._recv_counter = 0
        # End-to-end layer (client-side only; the private key never
        # leaves this object): identity, pinned peer fingerprints,
        # a monotonic send counter, and replay state for received mail.
        # With trusted_peers_dir, pins persist per identity username.
        self._identity: Optional[ClientIdentity] = None
        self._trusted_peers_dir = trusted_peers_dir
        self._trust = PeerTrustStore()
        self._e2ee_send_counter = 0
        self._replay_guard = ReplayGuard()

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
    def _key_for_registration(self, username, public_key):
        """Pick the public key to publish: explicit argument wins, else this client's identity."""
        if public_key is not None:
            return public_key
        if (self._identity is not None and isinstance(username, str)
                and username.lower() == self._identity.username):
            return self._identity.public_pem
        return None

    @staticmethod
    def _encode_public_key(public_key) -> str:
        try:
            pem = normalize_public_pem(public_key)
        except (ValueError, TypeError) as exc:
            raise ChannelError("invalid public key") from exc
        return pem.decode("utf-8")

    def register(self, username, password, public_key=None) -> dict:
        body = {"action": "register", "username": username, "password": password}
        chosen = self._key_for_registration(username, public_key)
        if chosen is not None:
            body["public_key"] = self._encode_public_key(chosen)
        return self.request(body)

    def login(self, username, password, public_key=None) -> dict:
        body = {"action": "login", "username": username, "password": password}
        chosen = self._key_for_registration(username, public_key)
        if chosen is not None:
            body["public_key"] = self._encode_public_key(chosen)
        resp = self.request(body)
        self.token = resp.get("token") if resp.get("ok") else None
        self.username = username.lower() if (resp.get("ok") and isinstance(username, str)) else None
        return resp

    def whoami(self) -> dict:
        return self.request({"action": "whoami"})

    def list_users(self) -> list:
        """Registered users as [{username, has_key}, ...], sorted by username.

        Requires login. `has_key` says whether the user has a registered
        E2EE public key (only those can receive end-to-end messages).
        """
        resp = self.request({"action": "users"})
        if not resp.get("ok"):
            raise ChannelError(resp.get("error", "listing users failed"))
        return resp.get("users", [])

    def echo(self, text) -> dict:
        return self.request({"action": "echo", "text": text})

    # end-to-end encrypted messaging ---------------------------------------
    @property
    def identity(self) -> Optional[ClientIdentity]:
        return self._identity

    def set_identity(self, identity: ClientIdentity) -> None:
        """Attach the local E2EE identity. Its private key is never sent anywhere.

        With `trusted_peers_dir`, the persisted pins for this username are
        loaded; a corrupt pin file raises MessagingError (fail closed).
        """
        if not isinstance(identity, ClientIdentity):
            raise ChannelError("set_identity needs a ClientIdentity")
        self._identity = identity
        if self._trusted_peers_dir is not None:
            self._trust = PeerTrustStore(
                os.path.join(self._trusted_peers_dir, f"{identity.username}.json"))

    def trust_peer(self, username: str, public_pem) -> str:
        """Pin a peer's expected public key. Returns its fingerprint."""
        return self._trust.pin(username, public_pem)

    def trust_peer_fingerprint(self, username: str, fingerprint: str) -> str:
        return self._trust.pin_fingerprint(username, fingerprint)

    def forget_peer(self, username: str) -> bool:
        """Remove a pinned peer fingerprint. The next key from the server must be re-confirmed."""
        return self._trust.remove(username)

    def _require_e2ee_ready(self, action: str) -> ClientIdentity:
        if self._identity is None:
            raise ChannelError(f"set an identity before {action}")
        if self.token is None or self.username is None:
            raise ChannelError(f"log in before {action}")
        if self.username != self._identity.username:
            raise ChannelError("identity does not match the logged-in user")
        return self._identity

    def fetch_peer_key(self, username: str,
                       confirm: Optional[Callable[[str, str], bool]] = None) -> bytes:
        """Fetch a peer's public key from the server and verify it before use.

        Fails closed by default: with no pin, or a pin that no longer
        matches, the fetched key is refused, so the server cannot
        substitute its own key for a peer's.

        Confirm-on-first-use: with no pin, `confirm(username, fingerprint)`
        is consulted (e.g. the user visually compares the fingerprint
        with the one printed by the peer's own client). Only an explicit
        True pins the key; the server-supplied fingerprint label is also
        cross-checked against the PEM itself. Once pinned, later
        mismatches are rejected without consulting `confirm`.
        """
        try:
            target = validate_username(username).lower()
        except ValidationError as exc:
            raise ChannelError("invalid recipient") from exc
        resp = self.request({"action": "public_key", "username": target})
        if not resp.get("ok"):
            raise ChannelError(resp.get("error", "unknown recipient"))
        try:
            presented = normalize_public_pem(resp.get("public_key"))
        except (ValueError, TypeError) as exc:
            raise ChannelError("invalid public key from server") from exc
        actual = fingerprint_of(presented)
        claimed = resp.get("fingerprint")
        if claimed is not None and str(claimed).lower() != actual:
            raise ChannelError("server fingerprint does not match its public key")
        if self._trust.expected_fingerprint(target) is None and confirm is not None:
            if not confirm(target, actual):
                raise ChannelError(f"public key for {target!r} not trusted")
            self._trust.pin_fingerprint(target, actual)
            return presented
        try:
            return self._trust.require(target, presented)
        except MessagingError as exc:
            raise ChannelError(str(exc)) from exc

    def send_encrypted(self, recipient: str, text: str, *,
                       confirm: Optional[Callable[[str, str], bool]] = None) -> dict:
        """Send `text` end-to-end encrypted to `recipient`.

        The message is sealed with a fresh AES key wrapped to the
        recipient's pinned public key and signed with this client's
        private key, then handed to the server as opaque ciphertext.
        The server authenticates the sender but cannot read the text.
        `confirm` enables confirm-on-first-use for an unpinned recipient.
        """
        identity = self._require_e2ee_ready("sending")
        payload = validate_text(text)
        try:
            target = validate_username(recipient).lower()
        except ValidationError as exc:
            raise ChannelError("invalid recipient") from exc
        peer_public = self.fetch_peer_key(target, confirm=confirm)
        counter = self._e2ee_send_counter
        self._e2ee_send_counter += 1
        envelope = build_message(
            payload.encode("utf-8"), sender=identity.username, counter=counter,
            recipient_public_pem=peer_public, sender_private_pem=identity.private_pem)
        resp = self.request({"action": "send", "to": target, "envelope": b64e(envelope)})
        if not resp.get("ok"):
            raise ChannelError(resp.get("error", "send failed"))
        return resp

    def receive_encrypted(self, *,
                          confirm: Optional[Callable[[str, str], bool]] = None) -> list:
        """Fetch this user's mailbox and decrypt every envelope locally.

        Returns ``ReceivedMessage`` objects in mailbox (FIFO) order.
        Each sender's key is fetched and checked against its pin
        before use (with `confirm` enabling confirm-on-first-use for
        an unpinned sender), and replayed envelopes are rejected.
        """
        identity = self._require_e2ee_ready("receiving")
        resp = self.request({"action": "inbox"})
        if not resp.get("ok"):
            raise ChannelError(resp.get("error", "inbox fetch failed"))
        received = []
        for item in resp.get("messages", []):
            try:
                envelope = b64d(item.get("envelope"))
            except (ValueError, TypeError) as exc:
                raise ChannelError("invalid envelope from server") from exc
            try:
                header = inspect_envelope(envelope)
            except MessageError as exc:
                raise ChannelError(f"invalid envelope from server: {exc}") from exc
            claimed = item.get("sender")
            if claimed is not None and claimed != header.sender:
                raise ChannelError("server metadata does not match signed sender")
            if header.sender == identity.username:
                sender_public = identity.public_pem
            else:
                sender_public = self.fetch_peer_key(header.sender, confirm=confirm)
            self._replay_guard.check(header.sender, header.counter, envelope)
            try:
                msg = open_message(
                    envelope, expected_sender=header.sender,
                    recipient_private_pem=identity.private_pem,
                    sender_public_pem=sender_public, check_freshness=False)
            except MessageError as exc:
                raise ChannelError(f"secure channel failure: {exc}") from exc
            try:
                msg.plaintext.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ChannelError("message is not valid text") from exc
            self._replay_guard.record(header.sender, header.counter, envelope)
            received.append(ReceivedMessage(
                msg.sender, msg.counter, msg.timestamp, msg.plaintext))
        return received

    def logout(self) -> dict:
        resp = self.request({"action": "logout"})
        self.token = None
        self.username = None
        return resp

    def close(self):
        if self._sock:
            try:
                self._sock.close()
            finally:
                self._sock = None
