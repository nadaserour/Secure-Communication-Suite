"""End-to-end encrypted messaging: the server authenticates and routes,
but cannot decrypt message content sealed to the recipient's RSA key.
"""
import getpass
import io
import json
import queue
import re
import sys
import threading
import time
from types import SimpleNamespace

import pytest

import main as cli

from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import UserAuth
from src.communication.message_handler import MessageError, build_message, open_message
from src.communication.pipeline_client import ThreadedSecureClient
from src.communication.secure_channel import ChannelError, SecureClient, SecureServer
from src.communication.secure_messaging import (
    ClientIdentity,
    DuplicateEnvelope,
    InboxFull,
    MessagingError,
    OpaqueInbox,
    PeerKeyChanged,
    PeerKeyNotTrusted,
    PeerTrustStore,
    PublicKeyDirectory,
    ReplayGuard,
    build_e2ee_envelope,
    open_e2ee_envelope,
)
from src.utils.serialization import b64d, b64e, dumps, loads

PASSWORD = "Passw0rd123"


@pytest.fixture(scope="module")
def identities():
    return {
        "alice": ClientIdentity.generate("alice"),
        "bob": ClientIdentity.generate("bob"),
        "eve": ClientIdentity.generate("eve"),
    }


@pytest.fixture
def service(tmp_path):
    sessions = SessionManager()
    auth = UserAuth(sessions)
    server = SecureServer(auth, sessions).start()
    host, port = server.address
    yield server, host, port, str(tmp_path / "pin.pem")
    server.stop()


def _logged_client(host, port, pin, identity, peer_username, peer_public,
                   client_class=SecureClient):
    client = client_class(host, port, pin_path=pin)
    client.connect()
    client.set_identity(identity)
    if peer_public is not None:
        client.trust_peer(peer_username, peer_public)
    assert client.register(identity.username, PASSWORD)["ok"]
    assert client.login(identity.username, PASSWORD)["ok"]
    return client


def _logged_pair(service, identities, alice_class=SecureClient, bob_class=SecureClient,
                 alice_peer_public=None, bob_peer_public=None):
    _server, host, port, pin = service
    alice = _logged_client(host, port, pin, identities["alice"], "bob",
                           alice_peer_public or identities["bob"].public_pem, alice_class)
    bob = _logged_client(host, port, pin, identities["bob"], "alice",
                         bob_peer_public or identities["alice"].public_pem, bob_class)
    return alice, bob


def _close(*clients):
    for client in clients:
        try:
            if getattr(client, "token", None):
                client.logout()
        except Exception:
            pass
        finally:
            client.close()


def _submit_raw(client, recipient, envelope_bytes):
    return client.request({"action": "send", "to": recipient, "envelope": b64e(envelope_bytes)})


# ----------------------------- pure unit tests -----------------------------
def test_directory_binds_key_once_and_trust_fails_closed(identities):
    directory = PublicKeyDirectory()
    assert directory.publish("alice", identities["alice"].public_pem) == identities["alice"].fingerprint
    # Same key again: idempotent. Different key: refused.
    assert directory.publish("ALICE", identities["alice"].public_pem) == identities["alice"].fingerprint
    with pytest.raises(MessagingError):
        directory.publish("alice", identities["eve"].public_pem)
    assert "alice" in directory
    assert directory.get("mallory") is None

    trust = PeerTrustStore()
    assert trust.verify("bob", identities["bob"].public_pem) is False
    with pytest.raises(PeerKeyNotTrusted):
        trust.require("bob", identities["bob"].public_pem)
    trust.pin("bob", identities["eve"].public_pem)
    assert trust.verify("bob", identities["bob"].public_pem) is False
    with pytest.raises(PeerKeyChanged):
        trust.require("bob", identities["bob"].public_pem)
    with pytest.raises(PeerKeyChanged):
        trust.pin("bob", identities["bob"].public_pem)


def test_peer_trust_store_persists_removes_and_fails_closed_on_corruption(tmp_path, identities):
    path = tmp_path / "alice" / "pins.json"
    store = PeerTrustStore(path)
    assert store.pin("bob", identities["bob"].public_pem) == identities["bob"].fingerprint

    reloaded = PeerTrustStore(path)
    assert reloaded.verify("bob", identities["bob"].public_pem)
    assert reloaded.remove("bob") is True
    assert PeerTrustStore(path).verify("bob", identities["bob"].public_pem) is False
    assert reloaded.remove("bob") is False

    path.write_text("this is not json", encoding="utf-8")
    with pytest.raises(MessagingError, match="trusted peers file"):
        PeerTrustStore(path)

    # The threaded client forwards trusted_peers_dir and loads pins on set_identity.
    threaded = ThreadedSecureClient("127.0.0.1", 1, trusted_peers_dir=str(tmp_path / "tp"))
    threaded.set_identity(identities["alice"])
    threaded.trust_peer("bob", identities["bob"].public_pem)
    assert (tmp_path / "tp" / "alice.json").is_file()


def test_identity_requires_matching_keypair(identities):
    with pytest.raises(ValueError):
        ClientIdentity("alice", identities["alice"].private_pem, identities["bob"].public_pem)
    with pytest.raises(ValueError):
        ClientIdentity.generate("bad name!")


def test_opaque_inbox_bounds_duplicates_and_drain():
    inbox = OpaqueInbox(max_per_user=1)
    record = inbox.append("bob", b"one", sender="alice", counter=0, timestamp=1)
    assert record.recipient == "bob" and inbox.count("bob") == 1
    with pytest.raises(DuplicateEnvelope):
        inbox.append("bob", b"one", sender="alice", counter=0, timestamp=1)
    with pytest.raises(DuplicateEnvelope):
        inbox.append("bob", b"different-bytes", sender="alice", counter=0, timestamp=2)
    with pytest.raises(InboxFull):
        inbox.append("bob", b"two", sender="alice", counter=1, timestamp=3)
    assert inbox.drain("bob")[0].envelope == b"one"
    assert inbox.drain("bob") == []


def test_old_envelope_opens_after_delay_but_replay_is_rejected(identities):
    alice, bob = identities["alice"], identities["bob"]
    old = int(time.time()) - 100_000
    envelope = build_e2ee_envelope(alice, bob.public_pem, "old secret", counter=7, now=old)
    guard = ReplayGuard()
    message = open_e2ee_envelope(envelope, recipient=bob, sender_public_pem=alice.public_pem,
                                 replay_guard=guard)
    assert message.text == "old secret" and message.counter == 7
    with pytest.raises(DuplicateEnvelope):
        open_e2ee_envelope(envelope, recipient=bob, sender_public_pem=alice.public_pem,
                           replay_guard=guard)
    guard2 = ReplayGuard()
    guard2.check_and_record("alice", 1, b"x")
    with pytest.raises(DuplicateEnvelope):
        guard2.check_and_record("alice", 1, b"y")
    # Without the stored-message path, the live freshness window rejects it.
    with pytest.raises(MessageError):
        open_message(envelope, recipient_private_pem=bob.private_pem,
                     sender_public_pem=alice.public_pem)


# ----------------------------- integration tests -----------------------------
def test_e2ee_roundtrip_server_mailbox_has_no_plaintext_and_cannot_decrypt(service, identities):
    server, _host, _port, _pin = service
    alice, bob = _logged_pair(service, identities)
    try:
        resp = alice.send_encrypted("bob", "Meet at 10:00")
        assert resp["ok"] and resp["recipient"] == "bob" and resp["message_id"]

        stored = server.inbox.peek("bob")
        assert len(stored) == 1 and stored[0].sender == "alice"
        assert b"Meet at 10:00" not in stored[0].envelope
        # The server's own RSA key is not Bob's key: it cannot open the envelope.
        with pytest.raises(MessageError):
            open_message(stored[0].envelope, recipient_private_pem=server.private_pem,
                         sender_public_pem=identities["alice"].public_pem, check_freshness=False)

        received = bob.receive_encrypted()
        assert [m.text for m in received] == ["Meet at 10:00"]
        assert received[0].sender == "alice"
        assert bob.receive_encrypted() == []
    finally:
        _close(bob, alice)


def test_send_and_inbox_require_authentication(service, identities):
    _server, host, port, pin = service
    client = SecureClient(host, port, pin_path=pin)
    client.connect()
    client.set_identity(identities["alice"])
    try:
        assert client.request({"action": "send", "to": "bob", "envelope": "AA=="}) == {
            "ok": False, "error": "session invalid or expired"}
        assert client.request({"action": "inbox"}) == {
            "ok": False, "error": "session invalid or expired"}
        with pytest.raises(ChannelError):
            client.send_encrypted("bob", "hi")
        with pytest.raises(ChannelError):
            client.receive_encrypted()
    finally:
        client.close()


def test_inboxes_are_isolated_per_user(service, identities):
    server, *_ = service
    alice, bob = _logged_pair(service, identities)
    try:
        alice.send_encrypted("bob", "for bob only")
        assert server.inbox.count("alice") == 0
        assert alice.receive_encrypted() == []
        assert [m.text for m in bob.receive_encrypted()] == ["for bob only"]
    finally:
        _close(bob, alice)


def test_users_listing_requires_login_and_marks_e2ee_keys(service, identities):
    _server, host, port, pin = service
    alice, bob = _logged_pair(service, identities)
    carol_client = SecureClient(host, port, pin_path=pin)
    carol_client.connect()
    assert carol_client.register("carol", PASSWORD)["ok"]   # registered without an E2EE key
    unauthenticated = SecureClient(host, port, pin_path=pin)
    unauthenticated.connect()
    try:
        assert alice.list_users() == [
            {"username": "alice", "has_key": True},
            {"username": "bob", "has_key": True},
            {"username": "carol", "has_key": False},
        ]
        assert unauthenticated.request({"action": "users"}) == {
            "ok": False, "error": "session invalid or expired"}
    finally:
        unauthenticated.close()
        carol_client.close()
        _close(bob, alice)


def test_unknown_recipient_rejected(service, identities):
    server, *_ = service
    alice, bob = _logged_pair(service, identities)
    try:
        alice.trust_peer("mallory", identities["eve"].public_pem)
        with pytest.raises(ChannelError, match="unknown recipient"):
            alice.send_encrypted("mallory", "hi")
        assert _submit_raw(alice, "mallory", b"AA==")["ok"] is False
        assert server.inbox.count("mallory") == 0
    finally:
        _close(bob, alice)


def test_sender_spoofing_and_forged_signature_rejected(service, identities):
    server, *_ = service
    alice, bob = _logged_pair(service, identities)
    alice_id, bob_id, eve_id = identities["alice"], identities["bob"], identities["eve"]
    try:
        forged = build_message(b"fake", sender="alice", counter=0,
                               recipient_public_pem=bob_id.public_pem,
                               sender_private_pem=eve_id.private_pem)
        assert _submit_raw(alice, "bob", forged)["ok"] is False

        mismatched = build_message(b"fake", sender="bob", counter=0,
                                   recipient_public_pem=bob_id.public_pem,
                                   sender_private_pem=alice_id.private_pem)
        resp = _submit_raw(alice, "bob", mismatched)
        assert resp["ok"] is False and "sender" in resp["error"]
        assert server.inbox.peek("bob") == []
    finally:
        _close(bob, alice)


def test_replayed_envelope_rejected_by_server(service, identities):
    server, *_ = service
    alice, bob = _logged_pair(service, identities)
    try:
        alice.send_encrypted("bob", "once")
        envelope = server.inbox.peek("bob")[0].envelope
        resp = _submit_raw(alice, "bob", envelope)
        assert resp["ok"] is False and "replayed" in resp["error"]
        assert [m.text for m in bob.receive_encrypted()] == ["once"]
    finally:
        _close(bob, alice)


def test_tampered_inner_envelope_rejected_by_server(service, identities):
    server, *_ = service
    alice, bob = _logged_pair(service, identities)
    try:
        envelope = build_e2ee_envelope(identities["alice"], identities["bob"].public_pem,
                                       "secret", counter=0)
        env = loads(envelope)
        raw = bytearray(b64d(env["ciphertext"]))
        raw[0] ^= 0x01
        env["ciphertext"] = b64e(bytes(raw))
        assert _submit_raw(alice, "bob", dumps(env))["ok"] is False
        assert server.inbox.peek("bob") == []

        expired = build_e2ee_envelope(identities["alice"], identities["bob"].public_pem,
                                      "too old", counter=0, now=int(time.time()) - 10_000)
        assert _submit_raw(alice, "bob", expired)["error"] == "envelope expired"
        assert server.inbox.peek("bob") == []
    finally:
        _close(bob, alice)


def test_session_mode_inner_envelope_rejected_as_not_e2ee(service, identities):
    server, *_ = service
    alice, bob = _logged_pair(service, identities)
    try:
        # Sealed with the client<->server session key: the server could
        # open this, so it is not end-to-end encryption and is refused.
        envelope = build_message(b"server readable", sender="alice", counter=0,
                                 session_key=alice._key,
                                 sender_private_pem=identities["alice"].private_pem)
        assert _submit_raw(alice, "bob", envelope)["ok"] is False
        assert server.inbox.peek("bob") == []
    finally:
        _close(bob, alice)


def test_substituted_recipient_key_rejected_by_pin(service, identities):
    server, *_ = service
    alice, bob = _logged_pair(service, identities,
                              alice_peer_public=identities["eve"].public_pem)
    try:
        with pytest.raises(ChannelError):
            alice.send_encrypted("bob", "hi bob")
        assert server.inbox.peek("bob") == []
    finally:
        _close(bob, alice)


def test_substituted_sender_key_rejected_by_recipient_pin(service, identities):
    alice, bob = _logged_pair(service, identities,
                              bob_peer_public=identities["eve"].public_pem)
    try:
        alice.send_encrypted("bob", "hi bob")
        with pytest.raises(ChannelError):
            bob.receive_encrypted()
    finally:
        _close(bob, alice)


def test_confirm_on_first_use_decline_then_accept(service, identities):
    server, host, port, pin = service
    alice_id, bob_id = identities["alice"], identities["bob"]
    alice = _logged_client(host, port, pin, alice_id, "bob", None)   # no pre-pin
    bob = _logged_client(host, port, pin, bob_id, "alice", alice_id.public_pem)
    try:
        seen = []

        def decline(username, fingerprint):
            seen.append((username, fingerprint))
            return False

        with pytest.raises(ChannelError, match="not trusted"):
            alice.send_encrypted("bob", "hi", confirm=decline)
        assert seen == [("bob", bob_id.fingerprint)]
        assert server.inbox.count("bob") == 0
        assert alice._trust.expected_fingerprint("bob") is None

        # Default remains fail-closed without a confirm callback.
        with pytest.raises(ChannelError):
            alice.send_encrypted("bob", "hi")

        def accept(username, fingerprint):
            seen.append((username, fingerprint))
            return True

        assert alice.send_encrypted("bob", "first", confirm=accept)["ok"]

        def explode(username, fingerprint):  # pinned now: must never be consulted
            raise AssertionError("confirm consulted for an already-pinned peer")

        assert alice.send_encrypted("bob", "second", confirm=explode)["ok"]
        assert [m.text for m in bob.receive_encrypted()] == ["first", "second"]
    finally:
        _close(bob, alice)


def test_register_with_invalid_public_key_creates_no_user(service, identities):
    server, host, port, pin = service
    client = SecureClient(host, port, pin_path=pin)
    client.connect()
    try:
        resp = client.request({"action": "register", "username": "mallory",
                               "password": PASSWORD, "public_key": "not a pem"})
        assert resp == {"ok": False, "error": "invalid public key"}
        assert not server.auth.has_user("mallory")
        assert server.directory.get("mallory") is None
        assert client.login("mallory", PASSWORD)["ok"] is False
    finally:
        client.close()


def test_registered_key_cannot_be_replaced_at_login(service, identities):
    server, host, port, pin = service
    eve, _alice = None, None
    eve = _logged_client(host, port, pin, identities["eve"], "alice",
                         identities["alice"].public_pem)
    other = SecureClient(host, port, pin_path=pin)
    other.connect()
    try:
        assert server.directory.get("eve") == identities["eve"].public_pem
        resp = other.login("eve", PASSWORD, public_key=identities["alice"].public_pem)
        assert resp["ok"] is False and "public key" in resp["error"]
        assert other.token is None
        assert server.directory.get("eve") == identities["eve"].public_pem
    finally:
        other.close()
        _close(eve)


def test_threaded_client_e2ee_roundtrip(service, identities):
    alice, bob = _logged_pair(service, identities,
                              alice_class=ThreadedSecureClient,
                              bob_class=ThreadedSecureClient)
    try:
        alice.send_encrypted("bob", "threaded secret")
        assert [m.text for m in bob.receive_encrypted()] == ["threaded secret"]
    finally:
        _close(bob, alice)


# ----------------------------- interactive clients -----------------------------
class _Capture(io.TextIOBase):
    """Thread-safe stdout stand-in for driving two run_client threads."""

    def __init__(self):
        self._parts = []
        self._lock = threading.Lock()

    def write(self, text):
        with self._lock:
            self._parts.append(text)
        return len(text)

    def flush(self):
        pass

    def text(self):
        with self._lock:
            return "".join(self._parts)


def _wait_for(predicate, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_two_interactive_clients_exchange_e2ee_message(service, monkeypatch, tmp_path):
    """Drive two `main.py client` sessions: confirm-on-first-use, /send, /inbox."""
    server, host, port, pin = service
    monkeypatch.setattr(cli.settings, "SERVER_PIN_FILE", pin)
    monkeypatch.setattr(cli.settings, "TRUSTED_PEERS_DIR", str(tmp_path / "trusted"))

    capture = _Capture()
    monkeypatch.setattr(sys, "stdout", capture)
    queues = {"alice": queue.Queue(), "bob": queue.Queue()}

    def fake_input(prompt=""):
        return queues[threading.current_thread().name].get(timeout=20)

    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": PASSWORD)

    args = SimpleNamespace(host=host, port=port)
    threads = {}
    try:
        for name in ("bob", "alice"):          # bob first, so his fingerprint is known
            thread = threading.Thread(
                target=cli.run_client, args=(args,), name=name, daemon=True)
            thread.start()
            threads[name] = thread
            for line in ("r", name, "l", name):
                queues[name].put(line)
            expected = len(threads)
            assert _wait_for(
                lambda: len(re.findall(r"Your E2EE fingerprint: ([0-9a-f]{64})",
                                       capture.text())) >= expected), capture.text()

        assert _wait_for(
            lambda: len(re.findall(r"Your E2EE fingerprint: ([0-9a-f]{64})", capture.text())) >= 2)
        bob_fingerprint, alice_fingerprint = re.findall(
            r"Your E2EE fingerprint: ([0-9a-f]{64})", capture.text())[:2]

        # No manual /trust: Alice's first /send prompts with the fingerprint
        # the server presented; it must match Bob's own printed fingerprint.
        queues["alice"].put("/send bob hello via interactive clients")
        presented_bob = lambda: re.search(  # noqa: E731
            r"Server presented fingerprint for bob: ([0-9a-f]{64})", capture.text())
        assert _wait_for(lambda: presented_bob() is not None), capture.text()
        assert presented_bob().group(1) == bob_fingerprint
        queues["alice"].put("y")
        assert _wait_for(lambda: server.inbox.count("bob") == 1), capture.text()

        queues["bob"].put("/inbox")
        presented_alice = lambda: re.search(  # noqa: E731
            r"Server presented fingerprint for alice: ([0-9a-f]{64})", capture.text())
        assert _wait_for(lambda: presented_alice() is not None), capture.text()
        assert presented_alice().group(1) == alice_fingerprint
        queues["bob"].put("y")
        assert _wait_for(
            lambda: "[alice] hello via interactive clients" in capture.text()), capture.text()

        # Both keys are pinned now: a second message needs no confirmation.
        queues["alice"].put("/send bob second message")
        assert _wait_for(lambda: server.inbox.count("bob") == 1), capture.text()
        queues["bob"].put("/inbox")
        assert _wait_for(lambda: "[alice] second message" in capture.text()), capture.text()

        # Confirmed pins were persisted per user.
        assert json.loads((tmp_path / "trusted" / "alice.json").read_text()) == {
            "bob": bob_fingerprint}
        assert json.loads((tmp_path / "trusted" / "bob.json").read_text()) == {
            "alice": alice_fingerprint}

        queues["alice"].put("/users")
        assert _wait_for(
            lambda: "- alice" in capture.text() and "- bob" in capture.text()), capture.text()
    finally:
        for name, q in queues.items():
            q.put("/quit")
        for thread in threads.values():
            thread.join(timeout=10)

    assert all(not t.is_alive() for t in threads.values())
