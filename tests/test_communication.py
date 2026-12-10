import socket

import pytest

from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import UserAuth
from src.communication.message_handler import MessageError, build_message, open_message
from src.communication.secure_channel import ChannelError, SecureClient, SecureServer
from src.cryptography import asymmetric
from src.key_management import key_generator
from src.utils.serialization import b64d, b64e, dumps, loads, recv_frame, send_frame


@pytest.fixture(scope="module")
def keys():
    return {"alice": asymmetric.generate_rsa_keypair(), "bob": asymmetric.generate_rsa_keypair(),
            "eve": asymmetric.generate_rsa_keypair()}


def tamper(envelope: bytes, field: str, mutate) -> bytes:
    env = loads(envelope)
    if field in ("ciphertext", "tag", "nonce", "wrapped_key", "signature"):
        raw = bytearray(b64d(env[field]))
        mutate(raw)
        env[field] = b64e(bytes(raw))
    else:
        env[field] = mutate(env[field])
    return dumps(env)


# ---------------- hybrid mode ----------------
def test_hybrid_roundtrip_with_signature(keys):
    (a_priv, a_pub), (b_priv, _) = keys["alice"], keys["bob"]
    wire = build_message(b"hello bob", sender="alice", recipient_public_pem=keys["bob"][1],
                         sender_private_pem=a_priv)
    m = open_message(wire, recipient_private_pem=b_priv, sender_public_pem=a_pub,
                     expected_sender="alice")
    assert m.plaintext == b"hello bob" and m.sender == "alice"


def test_plaintext_not_visible_on_wire(keys):
    wire = build_message(b"TOP-SECRET-PHRASE", sender="a", recipient_public_pem=keys["bob"][1])
    assert b"TOP-SECRET-PHRASE" not in wire


def test_each_message_uses_fresh_key_and_nonce(keys):
    w1 = build_message(b"same", sender="a", recipient_public_pem=keys["bob"][1])
    w2 = build_message(b"same", sender="a", recipient_public_pem=keys["bob"][1])
    assert loads(w1)["ciphertext"] != loads(w2)["ciphertext"]
    assert loads(w1)["wrapped_key"] != loads(w2)["wrapped_key"]


def test_wrong_recipient_cannot_open(keys):
    wire = build_message(b"x", sender="a", recipient_public_pem=keys["bob"][1])
    with pytest.raises(MessageError):
        open_message(wire, recipient_private_pem=keys["eve"][0])


@pytest.mark.parametrize("field", ["ciphertext", "tag", "nonce", "wrapped_key"])
def test_any_flipped_bit_is_rejected(keys, field):
    wire = build_message(b"payload", sender="a", recipient_public_pem=keys["bob"][1])
    bad = tamper(wire, field, lambda raw: raw.__setitem__(0, raw[0] ^ 1))
    with pytest.raises(MessageError):
        open_message(bad, recipient_private_pem=keys["bob"][0])


@pytest.mark.parametrize("field,mutate", [
    ("counter", lambda v: v + 1), ("ts", lambda v: v + 1), ("sender", lambda v: "mallory")])
def test_header_is_authenticated(keys, field, mutate):
    """Header fields are EAX associated data, so editing them breaks the tag (no signature used)."""
    wire = build_message(b"payload", sender="a", recipient_public_pem=keys["bob"][1])
    with pytest.raises(MessageError):
        open_message(tamper(wire, field, mutate), recipient_private_pem=keys["bob"][0])


def test_forged_signature_rejected(keys):
    wire = build_message(b"x", sender="alice", recipient_public_pem=keys["bob"][1],
                         sender_private_pem=keys["eve"][0])
    with pytest.raises(MessageError):
        open_message(wire, recipient_private_pem=keys["bob"][0], sender_public_pem=keys["alice"][1])


def test_missing_signature_not_accepted_when_required(keys):
    wire = build_message(b"x", sender="alice", recipient_public_pem=keys["bob"][1])
    with pytest.raises(MessageError):
        open_message(wire, recipient_private_pem=keys["bob"][0], sender_public_pem=keys["alice"][1])


def test_stale_and_future_messages_rejected(keys):
    wire = build_message(b"x", sender="a", recipient_public_pem=keys["bob"][1], now=1_000_000)
    with pytest.raises(MessageError):
        open_message(wire, recipient_private_pem=keys["bob"][0], now=1_000_000 + 301)
    with pytest.raises(MessageError):
        open_message(wire, recipient_private_pem=keys["bob"][0], now=1_000_000 - 301)
    assert open_message(wire, recipient_private_pem=keys["bob"][0], now=1_000_100)


def test_expected_sender_blocks_reflection(keys):
    wire = build_message(b"x", sender="server", recipient_public_pem=keys["bob"][1])
    with pytest.raises(MessageError):
        open_message(wire, recipient_private_pem=keys["bob"][0], expected_sender="client")


@pytest.mark.parametrize("junk", [b"", b"not json", b"[]", b'{"v":1}', b'{"v":2}', b"\xff\xfe"])
def test_garbage_input_raises_message_error(keys, junk):
    with pytest.raises(MessageError):
        open_message(junk, recipient_private_pem=keys["bob"][0])


def test_build_requires_exactly_one_key_source(keys):
    with pytest.raises(ValueError):
        build_message(b"x", sender="a")
    with pytest.raises(ValueError):
        build_message(b"x", sender="a", session_key=b"k" * 32, recipient_public_pem=keys["bob"][1])


# ---------------- session mode ----------------
def test_session_mode_counter_enforced():
    key = key_generator.generate_aes_key()
    wire = build_message(b"one", sender="client", counter=0, session_key=key)
    assert open_message(wire, session_key=key, expected_counter=0).plaintext == b"one"
    with pytest.raises(MessageError):
        open_message(wire, session_key=key, expected_counter=1)      # replay of old frame


def test_wrong_session_key_rejected():
    wire = build_message(b"x", sender="client", session_key=b"a" * 32)
    with pytest.raises(MessageError):
        open_message(wire, session_key=b"b" * 32)


# ---------------- full channel over real sockets ----------------
@pytest.fixture
def service(tmp_path):
    sessions = SessionManager()
    auth = UserAuth(sessions)
    server = SecureServer(auth, sessions).start()
    host, port = server.address
    yield server, host, port, tmp_path / "pin.pem"
    server.stop()


def test_full_session_flow(service):
    server, host, port, pin = service
    c = SecureClient(host, port, pin_path=str(pin))
    c.connect()
    assert c.register("alice", "Passw0rd123")["ok"]
    assert c.login("alice", "Passw0rd123")["ok"]
    assert c.whoami()["user"] == "alice"
    r = c.echo("hello")
    assert r["ok"] and r["echo"] == "hello" and len(r["sha256"]) == 64
    assert c.logout()["ok"]
    c.close()


def test_requests_need_login(service):
    server, host, port, pin = service
    c = SecureClient(host, port, pin_path=str(pin))
    c.connect()
    assert c.echo("hi") == {"ok": False, "error": "session invalid or expired"}
    c.close()


def test_wrong_password_and_lockout_over_channel(service):
    server, host, port, pin = service
    c = SecureClient(host, port, pin_path=str(pin))
    c.connect()
    c.register("alice", "Passw0rd123")
    for _ in range(5):
        assert not c.login("alice", "WrongPass123")["ok"]
    resp = c.login("alice", "Passw0rd123")
    assert not resp["ok"] and "try again" in resp["error"]
    c.close()


def test_token_dead_after_logout_on_new_connection(service):
    server, host, port, pin = service
    c = SecureClient(host, port, pin_path=str(pin))
    c.connect(); c.register("alice", "Passw0rd123"); c.login("alice", "Passw0rd123")
    old = c.token
    c.logout(); c.close()
    c2 = SecureClient(host, port, pin_path=str(pin))
    c2.connect()
    assert not c2.request({"action": "whoami", "token": old})["ok"]
    c2.close()


def test_two_clients_at_once(service):
    server, host, port, pin = service
    a, b = SecureClient(host, port), SecureClient(host, port)
    a.connect(); b.connect()
    a.register("alice", "Passw0rd123"); a.login("alice", "Passw0rd123")
    b.register("bobby", "Passw0rd456"); b.login("bobby", "Passw0rd456")
    assert a.whoami()["user"] == "alice" and b.whoami()["user"] == "bobby"
    a.close(); b.close()


def test_pinned_key_change_detected(service, tmp_path):
    server, host, port, pin = service
    c = SecureClient(host, port, pin_path=str(pin))
    c.connect(); c.close()
    pin.write_bytes(b"some other key")            # simulate a different server key
    with pytest.raises(ChannelError):
        SecureClient(host, port, pin_path=str(pin)).connect()


def test_tampered_frame_drops_connection(service):
    server, host, port, pin = service
    s = socket.create_connection((host, port), timeout=5)
    send_frame(s, dumps({"type": "hello"}))
    hello = loads(recv_frame(s))
    from src.key_management import key_exchange
    key = key_generator.generate_aes_key()
    send_frame(s, dumps({"type": "key_exchange",
                         "wrapped_key": b64e(key_exchange.wrap_key(key, hello["public_key"].encode()))}))
    good = build_message(dumps({"action": "register", "username": "x" * 5, "password": "Passw0rd123"}),
                         sender="client", counter=0, session_key=key)
    bad = tamper(good, "ciphertext", lambda raw: raw.__setitem__(0, raw[0] ^ 1))
    send_frame(s, bad)
    with pytest.raises(ConnectionError):
        recv_frame(s)                              # server closed without replying
    s.close()


def test_replayed_request_frame_drops_connection(service):
    server, host, port, pin = service
    s = socket.create_connection((host, port), timeout=5)
    send_frame(s, dumps({"type": "hello"}))
    hello = loads(recv_frame(s))
    from src.key_management import key_exchange
    key = key_generator.generate_aes_key()
    send_frame(s, dumps({"type": "key_exchange",
                         "wrapped_key": b64e(key_exchange.wrap_key(key, hello["public_key"].encode()))}))
    frame = build_message(dumps({"action": "whoami"}), sender="client", counter=0, session_key=key)
    send_frame(s, frame)
    recv_frame(s)                                  # first use is answered
    send_frame(s, frame)                           # exact replay
    with pytest.raises(ConnectionError):
        recv_frame(s)
    s.close()


def test_oversized_frame_rejected(service):
    server, host, port, pin = service
    s = socket.create_connection((host, port), timeout=5)
    s.sendall((2**31).to_bytes(4, "big"))          # claims a 2 GB frame
    with pytest.raises(ConnectionError):
        recv_frame(s)
    s.close()
