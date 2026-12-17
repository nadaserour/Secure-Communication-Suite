"""Internet Services Security Module: a secure request/response service over TCP.

Handshake (all frames are length-prefixed):
  1. client -> server : {"type":"hello"}
  2. server -> client : {"type":"server_hello","public_key":<RSA PEM>,"server_nonce":<base64>}
       The client pins the key on first use (trust-on-first-use) and compares the
       SHA-256 fingerprint on later connections.
  3. client -> server : {"type":"key_exchange","wrapped_key":<nonce || AES session key, RSA-OAEP>}
  4. From here every frame is a message_handler envelope encrypted with the session key.
     Passwords therefore never cross the network in the clear. Each direction has its
     own strictly increasing counter, a fixed sender name, and the server signs replies.
     The nonce is authenticated in each envelope to prevent cross-session replay.

Requests (inside the encrypted envelope): register, login, whoami, echo,
identity lookup/publication, direct-message relay/inbox acknowledgements, logout.
Anything that fails verification just closes the connection (nothing is echoed back).
"""
import os
import json
import secrets
import socket
import socketserver
import threading
import uuid
from typing import Optional

from config import settings
from src.authentication.identity_directory import IdentityDirectory, IdentityDirectoryError
from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import AccountLocked, AuthError, RegistrationError, UserAuth
from src.communication.message_handler import MessageError, build_message, open_message
from src.cryptography import asymmetric, hashing
from src.key_management import key_exchange, key_generator, key_storage, user_identity
from src.utils.serialization import b64d, b64e, dumps, loads, recv_frame, send_frame
from src.utils.validators import ValidationError, validate_password, validate_text, validate_username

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
            server_nonce = secrets.token_bytes(key_exchange.SESSION_NONCE_BYTES)
            send_frame(sock, dumps({"type": "server_hello", "public_key": srv.public_pem.decode(),
                                   "server_nonce": b64e(server_nonce)}))
            kx = loads(recv_frame(sock))
            if kx.get("type") != "key_exchange":
                return
            session_key = key_exchange.unwrap_session_key(
                b64d(kx.get("wrapped_key")), server_nonce, srv.private_pem)
            if len(session_key) != settings.AES_KEY_BYTES:
                return

            recv_counter = send_counter = 0
            token = None
            while True:
                msg = open_message(recv_frame(sock), expected_sender=CLIENT,
                                   session_key=session_key, expected_counter=recv_counter,
                                   session_context=server_nonce)
                recv_counter += 1
                try:
                    req = loads(msg.plaintext)
                except ValueError:
                    return
                resp, token = srv.dispatch(req, token)
                send_frame(sock, build_message(
                    dumps(resp), sender=SERVER, counter=send_counter,
                    session_key=session_key, sender_private_pem=srv.private_pem,
                    session_context=server_nonce))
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
                 identity_directory: Optional[IdentityDirectory] = None,
                 mailbox_path: Optional[str] = None):
        self.auth, self.sessions = auth, sessions
        self.identity_directory = identity_directory or IdentityDirectory()
        self._mailboxes: dict[str, list[dict]] = {}
        self._mailbox_lock = threading.Lock()
        self._mailbox_path = mailbox_path
        self._load_mailboxes()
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

    def _load_mailboxes(self):
        if not self._mailbox_path or not os.path.exists(self._mailbox_path):
            return
        with open(self._mailbox_path, "r", encoding="utf-8") as handle:
            mailboxes = json.load(handle)
        if not isinstance(mailboxes, dict):
            raise ValueError("mailbox file must contain an object")
        self._mailboxes = mailboxes

    def _save_mailboxes(self):
        if not self._mailbox_path:
            return
        folder = os.path.dirname(os.path.abspath(self._mailbox_path))
        os.makedirs(folder, exist_ok=True)
        temp_path = self._mailbox_path + ".tmp"
        with open(temp_path, "w", encoding="utf-8") as handle:
            json.dump(self._mailboxes, handle, sort_keys=True)
        os.replace(temp_path, self._mailbox_path)

    def dispatch(self, req: dict, token):
        """Handle one decrypted request. Returns (response_dict, token_for_this_connection)."""
        action = req.get("action")
        try:
            if action == "register":
                encryption_key = req.get("encryption_public_key")
                signing_key = req.get("signing_public_key")
                if encryption_key is not None or signing_key is not None:
                    IdentityDirectory.validate_bundle(encryption_key, signing_key)
                self.auth.register(req.get("username"), req.get("password"))
                if encryption_key is not None and signing_key is not None:
                    self.identity_directory.register(req.get("username"), encryption_key, signing_key)
                return {"ok": True}, token
            if action == "login":
                new_token = self.auth.login(req.get("username"), req.get("password"))
                return {"ok": True, "token": new_token,
                        "user": req.get("username", "").lower()}, new_token

            user = self.sessions.validate(req.get("token"))
            if user is None:
                return {"ok": False, "error": "session invalid or expired"}, token
            if action == "whoami":
                return {"ok": True, "user": user}, token
            if action == "echo":
                text = validate_text(req.get("text"))
                return {"ok": True, "echo": text,
                        "sha256": hashing.sha256_digest(text.encode()).hex()}, token
            if action == "get_identity":
                username = validate_username(req.get("username")).lower()
                identity = self.identity_directory.get(username)
                if identity is None:
                    return {"ok": False, "error": "user has no messaging identity"}, token
                return {"ok": True, "username": username, **identity}, token
            if action == "publish_identity":
                identity = self.identity_directory.publish_if_missing(
                    user, req.get("encryption_public_key"), req.get("signing_public_key"))
                return {"ok": True, **identity}, token
            if action == "send_message":
                recipient = validate_username(req.get("recipient")).lower()
                if not self.auth.user_exists(recipient):
                    return {"ok": False, "error": "recipient not found"}, token
                if self.identity_directory.get(user) is None:
                    return {"ok": False, "error": "sender has no messaging identity"}, token
                if self.identity_directory.get(recipient) is None:
                    return {"ok": False, "error": "recipient has no messaging identity"}, token
                envelope = req.get("envelope")
                if not isinstance(envelope, dict) or envelope.get("sender") != user:
                    return {"ok": False, "error": "invalid encrypted message envelope"}, token
                required = ("v", "sender", "recipient", "counter", "ts", "wrapped_key", "nonce",
                            "tag", "ciphertext", "signature")
                if (any(field not in envelope for field in required) or
                        envelope.get("recipient") != recipient):
                    return {"ok": False, "error": "invalid encrypted message envelope"}, token
                if (envelope.get("v") != 1 or type(envelope.get("counter")) is not int or
                        type(envelope.get("ts")) is not int or
                        any(not isinstance(envelope.get(field), str) or not envelope[field]
                            for field in ("recipient", "wrapped_key", "nonce", "tag", "ciphertext", "signature"))):
                    return {"ok": False, "error": "invalid encrypted message envelope"}, token
                if len(dumps(envelope)) > settings.MAX_FRAME_BYTES // 2:
                    return {"ok": False, "error": "encrypted message is too large"}, token
                with self._mailbox_lock:
                    inbox = self._mailboxes.setdefault(recipient, [])
                    if len(inbox) >= MAX_PENDING_MESSAGES_PER_USER:
                        return {"ok": False, "error": "recipient inbox is full"}, token
                    inbox.append({"id": uuid.uuid4().hex, "sender": user, "envelope": envelope})
                    try:
                        self._save_mailboxes()
                    except OSError:
                        inbox.pop()
                        return {"ok": False, "error": "message could not be stored"}, token
                return {"ok": True, "recipient": recipient}, token
            if action == "receive_messages":
                with self._mailbox_lock:
                    messages = list(self._mailboxes.get(user, []))
                return {"ok": True, "messages": messages}, token
            if action == "ack_messages":
                message_ids = req.get("message_ids")
                if (not isinstance(message_ids, list) or len(message_ids) > MAX_PENDING_MESSAGES_PER_USER or
                        any(not isinstance(item, str) or len(item) != 32 for item in message_ids)):
                    return {"ok": False, "error": "invalid message acknowledgement"}, token
                acknowledged = set(message_ids)
                with self._mailbox_lock:
                    inbox = self._mailboxes.get(user, [])
                    remaining = [item for item in inbox if item.get("id") not in acknowledged]
                    removed = len(inbox) - len(remaining)
                    if remaining:
                        self._mailboxes[user] = remaining
                    else:
                        self._mailboxes.pop(user, None)
                    self._save_mailboxes()
                return {"ok": True, "acknowledged": removed}, token
            if action == "logout":
                self.sessions.invalidate(req.get("token"))
                return {"ok": True, "close": True}, None
            return {"ok": False, "error": "unknown action"}, token
        except (RegistrationError, AccountLocked, AuthError, ValidationError,
                IdentityDirectoryError) as exc:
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
        self._session_context = None
        self._send_counter = self._recv_counter = 0
        self._request_lock = threading.RLock()
        self._direct_send_lock = threading.Lock()
        self.identity = None
        self.username = None
        self._peer_identities = {}

    def connect(self) -> str:
        """Open the channel. Returns the server key fingerprint."""
        self._sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        send_frame(self._sock, dumps({"type": "hello"}))
        hello = loads(recv_frame(self._sock))
        if (hello.get("type") != "server_hello" or not isinstance(hello.get("public_key"), str)
                or not isinstance(hello.get("server_nonce"), str)):
            raise ChannelError("bad server hello")
        self._server_pub = hello["public_key"].encode()
        try:
            self._session_context = b64d(hello["server_nonce"])
        except (ValueError, TypeError) as exc:
            raise ChannelError("bad server nonce") from exc
        if len(self._session_context) != key_exchange.SESSION_NONCE_BYTES:
            raise ChannelError("bad server nonce")
        self._check_pin(self._server_pub)
        self._key = key_generator.generate_aes_key(settings.AES_KEY_BYTES)
        send_frame(self._sock, dumps({
            "type": "key_exchange",
            "wrapped_key": b64e(key_exchange.wrap_session_key(
                self._key, self._session_context, self._server_pub))}))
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
        # Tk callbacks and inbox polling can use one client from multiple workers.
        # Hold the lock across both frame writes and the matching reply read.
        with self._request_lock:
            return self._request_unlocked(body)

    def _request_unlocked(self, body: dict) -> dict:
        if self._sock is None:
            raise ChannelError("not connected")
        if self.token and "token" not in body:
            body = dict(body, token=self.token)
        send_frame(self._sock, build_message(
            dumps(body), sender=CLIENT, counter=self._send_counter, session_key=self._key,
            session_context=self._session_context))
        self._send_counter += 1
        try:
            msg = open_message(recv_frame(self._sock), expected_sender=SERVER,
                               session_key=self._key, sender_public_pem=self._server_pub,
                               expected_counter=self._recv_counter,
                               session_context=self._session_context)
        except (MessageError, ConnectionError, ValueError, OSError) as exc:
            raise ChannelError(f"secure channel failure: {exc}") from exc
        self._recv_counter += 1
        return loads(msg.plaintext)

    # convenience wrappers -------------------------------------------------
    def register(self, username, password) -> dict:
        try:
            validate_username(username)
            validate_password(password, username)
        except ValidationError:
            return self.request({"action": "register", "username": username,
                                 "password": password})
        identity = user_identity.UserIdentity.load_or_create(
            username, password, legacy_passphrase=password)
        response = self.request({"action": "register", "username": username,
                                 "password": password, **identity.public_bundle()})
        if response.get("ok"):
            self.identity, self.username = identity, identity.username
        return response

    def login(self, username, password) -> dict:
        resp = self.request({"action": "login", "username": username, "password": password})
        self.token = resp.get("token") if resp.get("ok") else None
        if not resp.get("ok"):
            self.identity = None
            self.username = None
            return resp

        self.username = username.lower()
        self._peer_identities.clear()
        try:
            try:
                identity = user_identity.UserIdentity.load(
                    self.username, password, legacy_passphrase=password)
            except key_storage.KeyNotFoundError:
                identity = None

            remote = self.request({"action": "get_identity", "username": self.username})
            if remote.get("ok"):
                if remote.get("username") != self.username:
                    raise ChannelError("server returned identity keys for a different account")
                if identity is None:
                    raise ChannelError(
                        "this account's end-to-end private keys are not available on this device")
                if (remote.get("encryption_public_key") !=
                        identity.encryption_public_pem.decode("ascii") or
                        remote.get("signing_public_key") !=
                        identity.signing_public_pem.decode("ascii")):
                    raise ChannelError("local identity keys do not match the server's registered keys")
            else:
                if identity is None:
                    identity = user_identity.UserIdentity.load_or_create(
                        self.username, password, legacy_passphrase=password)
                published = self.request({"action": "publish_identity", **identity.public_bundle()})
                if not published.get("ok"):
                    raise ChannelError(published.get("error", "could not publish identity keys"))
            self.identity = identity
        except (key_storage.KeyStoreError, ValueError, IdentityDirectoryError) as exc:
            self.token = None
            self.identity = None
            raise ChannelError(
                "could not unlock or verify this user's local messaging keys with the account "
                "password. This key store may have been created by the earlier build using a "
                "separate local passphrase; preserve it and re-encrypt it with the account "
                "password before using this build.") from exc
        except ChannelError:
            self.token = None
            self.identity = None
            raise
        return resp

    def whoami(self) -> dict:
        return self.request({"action": "whoami"})

    def echo(self, text) -> dict:
        return self.request({"action": "echo", "text": text})

    def send_message(self, recipient, text) -> dict:
        """Encrypt and sign a direct message locally before the server relays it."""
        # Counter allocation and enqueueing must share an order. Otherwise two
        # concurrent sends can reach the relay as 1, 0 and the receiver drops 0.
        with self._direct_send_lock:
            return self._send_message_unlocked(recipient, text)

    def _send_message_unlocked(self, recipient, text) -> dict:
        if self.identity is None or self.username is None:
            raise ChannelError("log in before sending end-to-end encrypted messages")
        text = validate_text(text)
        recipient_name = validate_username(recipient).lower()
        peer = self._get_peer_identity(recipient_name)
        if not self.identity.is_peer_trusted(recipient_name, peer["fingerprint"]):
            raise ChannelError(f"{recipient_name}'s identity key is not trusted on this device")
        wire = build_message(
            text.encode("utf-8"), sender=self.username,
            counter=self.identity.next_message_counter(recipient_name),
            recipient_public_pem=peer["encryption_public_key"],
            recipient=recipient_name,
            sender_private_pem=self.identity.signing_private_pem)
        return self.request({"action": "send_message", "recipient": recipient_name,
                             "envelope": loads(wire)})

    def receive_messages(self) -> dict:
        """Fetch opaque envelopes and decrypt/verify them locally."""
        if self.identity is None or self.username is None:
            raise ChannelError("log in before receiving end-to-end encrypted messages")
        response = self.request({"action": "receive_messages"})
        if not response.get("ok"):
            return response
        clear_messages, acknowledged = [], []
        for queued in response.get("messages", []):
            sender = queued.get("sender", "")
            trusted = False
            try:
                peer = self._get_peer_identity(sender)
                trusted = self.identity.is_peer_trusted(sender, peer["fingerprint"])
                if not trusted:
                    continue
                envelope = queued.get("envelope")
                if not isinstance(envelope, dict):
                    raise MessageError("invalid envelope")
                opened = open_message(
                    dumps(envelope), expected_sender=sender,
                    expected_recipient=self.username, max_skew=None,
                    recipient_private_pem=self.identity.encryption_private_pem,
                    sender_public_pem=peer["signing_public_key"])
                text = opened.plaintext.decode("utf-8")
                if not self.identity.accept_message_counter(sender, opened.counter):
                    acknowledged.append(queued.get("id"))
                    continue
                clear_messages.append({"sender": sender, "text": text, "verified": True})
                acknowledged.append(queued.get("id"))
            except (MessageError, UnicodeDecodeError, ValueError, ChannelError):
                if trusted:
                    clear_messages.append({"sender": sender, "text": "[Encrypted message rejected]",
                                           "verified": False})
                    acknowledged.append(queued.get("id"))
        ids = [item for item in acknowledged if isinstance(item, str)]
        if ids:
            ack = self.request({"action": "ack_messages", "message_ids": ids})
            if not ack.get("ok"):
                raise ChannelError(ack.get("error", "could not acknowledge received messages"))
        return {**response, "messages": clear_messages}

    def _get_peer_identity(self, username):
        peer_name = validate_username(username).lower()
        cached = self._peer_identities.get(peer_name)
        if cached is not None:
            if not self.identity.is_peer_trusted(peer_name, cached["fingerprint"]):
                self.identity.trust_peer(peer_name, cached["encryption_public_key"],
                                          cached["signing_public_key"], cached["fingerprint"])
            return cached
        response = self.request({"action": "get_identity", "username": peer_name})
        if not response.get("ok"):
            raise ChannelError(response.get("error", "recipient has no messaging identity"))
        if response.get("username") != peer_name:
            raise ChannelError("server returned identity keys for a different account")
        try:
            encryption_public = response["encryption_public_key"].encode("ascii")
            signing_public = response["signing_public_key"].encode("ascii")
            self.identity.pin_peer(peer_name, encryption_public, signing_public)
        except (KeyError, UnicodeEncodeError, ValueError, key_storage.KeyStoreError) as exc:
            raise ChannelError(f"could not verify {peer_name}'s public keys: {exc}") from exc
        result = {"encryption_public_key": encryption_public,
                  "signing_public_key": signing_public}
        result["fingerprint"] = self.identity.peer_fingerprint(
            peer_name, encryption_public, signing_public)
        # Trust on first use: pin this key locally now, then reject substitutions
        # on later lookups through UserIdentity.pin_peer().
        self.identity.trust_peer(peer_name, encryption_public, signing_public,
                                 result["fingerprint"])
        self._peer_identities[peer_name] = result
        return result

    def peer_fingerprint(self, username) -> str:
        """Return the pinned identity fingerprint for comparison out of band."""
        return self._get_peer_identity(username)["fingerprint"]

    def trust_peer(self, username, expected_fingerprint: str) -> str:
        """Trust a peer only after the caller has compared its fingerprint out of band."""
        peer_name = validate_username(username).lower()
        peer = self._get_peer_identity(peer_name)
        try:
            return self.identity.trust_peer(
                peer_name, peer["encryption_public_key"], peer["signing_public_key"],
                expected_fingerprint)
        except (ValueError, key_storage.KeyStoreError) as exc:
            raise ChannelError(f"could not trust {peer_name}'s identity: {exc}") from exc

    def identity_fingerprint(self) -> str:
        """Return this account's public identity fingerprint for comparison."""
        if self.identity is None:
            raise ChannelError("log in before reading the messaging identity fingerprint")
        return self.identity.identity_fingerprint()

    def logout(self) -> dict:
        resp = self.request({"action": "logout"})
        self.token = None
        self.identity = None
        self.username = None
        self._peer_identities.clear()
        return resp

    def close(self):
        if self._sock:
            try:
                self._sock.close()
            finally:
                self._sock = None
