import os
import queue
import secrets
import socket
import threading
import time

import pytest

from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import UserAuth
from src.communication.message_handler import MessageError, build_message, open_message
from src.communication.secure_channel import ChannelError, SecureClient, SecureServer
from src.communication.secure_receiver import DecryptionWorker, build_pipeline
from src.communication.secure_sender import (
    SHUTDOWN,
    Counter,
    EncryptionWorker,
    SecureSender,
    WorkerError,
    envelope_codec,
    raw_codec,
)
from src.cryptography import asymmetric, symmetric
from config import settings
from src.key_management import key_generator, key_storage
from src.utils.serialization import b64d, b64e, dumps, loads, recv_frame, send_frame


@pytest.fixture(scope="module")
def keys():
    return {"alice": asymmetric.generate_rsa_keypair(), "bob": asymmetric.generate_rsa_keypair(),
            "eve": asymmetric.generate_rsa_keypair()}


@pytest.fixture(autouse=True)
def isolate_client_identity_store(tmp_path, monkeypatch):
    """Keep each test's local identity files out of the real project data dir."""
    monkeypatch.setattr(settings, "USER_KEY_STORE_DIR", str(tmp_path / "client_identities"))
    monkeypatch.setattr(settings, "LEGACY_USER_KEY_STORE_DIR", str(tmp_path / "user_keys"))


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
    wire = build_message(b"hello bob", sender="alice", recipient="bob",
                         recipient_public_pem=keys["bob"][1],
                         sender_private_pem=a_priv)
    m = open_message(wire, recipient_private_pem=b_priv, sender_public_pem=a_pub,
                     expected_sender="alice", expected_recipient="bob")
    assert m.plaintext == b"hello bob" and m.sender == "alice"


def test_recipient_is_bound_to_header_and_signature(keys):
    wire = build_message(b"for bob", sender="alice", recipient="bob",
                         recipient_public_pem=keys["bob"][1],
                         sender_private_pem=keys["alice"][0])
    changed = tamper(wire, "recipient", lambda _value: "mallory")
    with pytest.raises(MessageError):
        open_message(changed, recipient_private_pem=keys["bob"][0],
                     sender_public_pem=keys["alice"][1])
    with pytest.raises(MessageError):
        open_message(wire, recipient_private_pem=keys["bob"][0],
                     sender_public_pem=keys["alice"][1], expected_recipient="mallory")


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


def test_direct_message_can_be_opened_after_five_minutes(keys):
    wire = build_message(b"offline delivery", sender="alice", recipient="bob",
                         recipient_public_pem=keys["bob"][1], now=1_000_000)
    opened = open_message(wire, recipient_private_pem=keys["bob"][0],
                          expected_recipient="bob", now=1_001_000, max_skew=None)
    assert opened.plaintext == b"offline delivery"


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
    server_nonce = b64d(hello["server_nonce"])
    key = key_generator.generate_aes_key()
    send_frame(s, dumps({"type": "key_exchange",
                         "wrapped_key": b64e(key_exchange.wrap_session_key(
                             key, server_nonce, hello["public_key"].encode()))}))
    good = build_message(dumps({"action": "register", "username": "x" * 5, "password": "Passw0rd123"}),
                         sender="client", counter=0, session_key=key, session_context=server_nonce)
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
    server_nonce = b64d(hello["server_nonce"])
    key = key_generator.generate_aes_key()
    send_frame(s, dumps({"type": "key_exchange",
                         "wrapped_key": b64e(key_exchange.wrap_session_key(
                             key, server_nonce, hello["public_key"].encode()))}))
    frame = build_message(dumps({"action": "whoami"}), sender="client", counter=0,
                          session_key=key, session_context=server_nonce)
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


# ======================================================================
# Member 5 - concurrent communication workers
#
# The pipeline moves a message through two threads:
#
#     producer -> plaintext_queue -> EncryptionWorker -> ciphertext_queue
#              -> DecryptionWorker -> decrypted_queue -> application
#
# Shutdown uses None as the sentinel; one sentinel ends the whole pipeline.
# ======================================================================

KEY = bytes(range(32))


@pytest.fixture
def raw_pipeline():
    """A sender and a receiver wired together over the raw AES-EAX path."""
    encrypt, decrypt = raw_codec(lambda: KEY)
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()
    sender.start()
    yield sender, receiver
    sender.stop(timeout=5)
    receiver.stop(timeout=5)


def test_worker_emits_nonce_ciphertext_tag():
    """The output shape is exactly (nonce, ciphertext, tag)."""
    encrypt, _decrypt = raw_codec(lambda: KEY)
    sender = SecureSender(encrypt=encrypt)
    sender.start()
    sender.send(b"payload")
    item = sender.ciphertext_queue.get(timeout=5)
    assert isinstance(item, tuple) and len(item) == 3
    nonce, ciphertext, tag = item
    assert len(nonce) == 16
    assert len(tag) == 16
    assert len(ciphertext) == len(b"payload")
    sender.stop(timeout=5)


def test_nonce_is_fresh_for_every_message():
    """A repeated nonce under one key would destroy IND-CPA security."""
    encrypt, _decrypt = raw_codec(lambda: KEY)
    sender = SecureSender(encrypt=encrypt)
    sender.start()
    sender.send(b"same message")
    sender.send(b"same message")
    first = sender.ciphertext_queue.get(timeout=5)
    second = sender.ciphertext_queue.get(timeout=5)
    assert first[0] != second[0]
    assert first[1] != second[1]
    sender.stop(timeout=5)


def test_raw_codec_matches_the_symmetric_module():
    """The worker's raw path must agree with Member 1's symmetric module."""
    encrypt, decrypt = raw_codec(lambda: KEY)
    nonce, ciphertext, tag = encrypt(b"payload")
    assert symmetric.decrypt(KEY, nonce, ciphertext, tag) == b"payload"
    assert decrypt((nonce, ciphertext, tag)) == b"payload"


def test_none_sentinel_terminates_the_worker():
    plaintext_queue = queue.Queue()
    ciphertext_queue = queue.Queue()
    encrypt, _decrypt = raw_codec(lambda: KEY)
    worker = EncryptionWorker(plaintext_queue, ciphertext_queue, encrypt=encrypt)
    worker.start()
    plaintext_queue.put(SHUTDOWN)
    worker.join(10)
    assert not worker.is_alive()
    assert worker.stopped
    plaintext_queue.join()          # must not hang


def test_shutdown_cascade_stops_both_workers(raw_pipeline):
    """One sentinel on the plaintext queue ends the whole pipeline."""
    sender, receiver = raw_pipeline
    sender.stop(timeout=5)                 # propagates the sentinel downstream
    receiver.worker.join(10)
    assert sender.worker.stopped
    assert receiver.worker.stopped


def test_graceful_stop_does_not_hang(raw_pipeline):
    sender, receiver = raw_pipeline
    sender.stop(timeout=5)
    receiver.stop(timeout=5)
    assert sender.worker.stopped
    assert receiver.worker.stopped


def test_stop_is_idempotent(raw_pipeline):
    sender, receiver = raw_pipeline
    sender.stop(timeout=5)
    sender.stop(timeout=5)
    receiver.stop(timeout=5)
    receiver.stop(timeout=5)


def test_task_done_is_balanced(raw_pipeline):
    """Every queued item must be acknowledged, or queue.join() hangs."""
    sender, receiver = raw_pipeline
    for i in range(20):
        sender.send(f"message-{i}")
    sender.plaintext_queue.join()      # everything encrypted
    sender.ciphertext_queue.join()     # everything decrypted
    assert len(receiver.drain()) == 20


def test_round_trip_through_the_pipeline(raw_pipeline):
    sender, receiver = raw_pipeline
    sender.send(b"Meet at 10:00")
    assert receiver.receive(timeout=10) == b"Meet at 10:00"


def test_text_is_encoded_before_encryption(raw_pipeline):
    sender, receiver = raw_pipeline
    sender.send("hello unicode: مـرحبا")
    assert receiver.receive(timeout=10).decode("utf-8") == "hello unicode: مـرحبا"


def test_ordering_is_preserved_for_one_producer(raw_pipeline):
    sender, receiver = raw_pipeline
    expected = [f"msg-{i}".encode() for i in range(50)]
    for message in expected:
        sender.send(message)
    received = [receiver.receive(timeout=10) for _ in expected]
    assert received == expected


def test_tampered_ciphertext_is_rejected_and_the_worker_survives():
    """One hostile frame must not be able to stop the pipeline."""
    encrypt, decrypt = raw_codec(lambda: KEY)
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()

    item = encrypt(b"first")
    broken = (item[0], bytes([item[1][0] ^ 0x01]) + item[1][1:], item[2])
    receiver.ciphertext_queue.put(broken)
    receiver.ciphertext_queue.put(encrypt(b"second"))

    assert receiver.receive(timeout=10) == b"second"     # the good one still arrives
    errors = receiver.errors()
    assert errors, "the tampered frame must be reported"
    assert isinstance(errors[0], WorkerError)

    receiver.stop(timeout=5)


def test_tampered_tag_is_rejected():
    encrypt, decrypt = raw_codec(lambda: KEY)
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()

    item = encrypt(b"first")
    broken = (item[0], item[1], bytes([item[2][0] ^ 0x01]) + item[2][1:])
    receiver.ciphertext_queue.put(broken)
    receiver.ciphertext_queue.put(encrypt(b"second"))

    assert receiver.receive(timeout=10) == b"second"
    assert receiver.errors()

    receiver.stop(timeout=5)


def test_malformed_item_is_rejected(raw_pipeline):
    sender, receiver = raw_pipeline
    sender.ciphertext_queue.put(b"not a tuple at all")
    sender.send(b"good")
    assert receiver.receive(timeout=10) == b"good"
    assert receiver.errors()


def test_wrong_key_is_rejected():
    """A message sealed under a different key must not be accepted."""
    encrypt, decrypt = raw_codec(lambda: KEY)
    foreign_encrypt, _foreign_decrypt = raw_codec(lambda: bytes(32))
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()

    receiver.ciphertext_queue.put(foreign_encrypt(b"foreign"))
    receiver.ciphertext_queue.put(encrypt(b"good"))

    assert receiver.receive(timeout=10) == b"good"
    assert receiver.errors()

    receiver.stop(timeout=5)


def test_encryptor_exception_does_not_kill_the_worker():
    """An exception inside the encrypt callable is reported, not fatal."""
    plaintext_queue = queue.Queue()
    ciphertext_queue = queue.Queue()
    errors = queue.Queue()

    def explode(_plaintext):
        raise RuntimeError("boom")

    worker = EncryptionWorker(plaintext_queue, ciphertext_queue,
                               encrypt=explode, error_queue=errors)
    worker.start()
    plaintext_queue.put(b"one")
    plaintext_queue.put(b"two")
    plaintext_queue.put(SHUTDOWN)
    worker.join(10)

    assert not worker.is_alive()
    assert errors.qsize() == 2
    report = errors.get_nowait()
    assert isinstance(report, WorkerError)
    assert report.kind == "RuntimeError"
    assert "boom" in report.message


def test_concurrent_producers_lose_nothing():
    """5 producers x 50 messages: every message arrives exactly once."""
    encrypt, decrypt = raw_codec(lambda: KEY)
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()
    sender.start()

    producers = 5
    per_producer = 50
    total = producers * per_producer

    def produce(index):
        for i in range(per_producer):
            sender.send(f"p{index}-m{i}")

    threads = [threading.Thread(target=produce, args=(n,)) for n in range(producers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)

    received = []
    while len(received) < total:
        received.append(receiver.receive(timeout=15))
    assert len(received) == total
    assert len(set(received)) == total          # no duplicates
    assert not receiver.errors()

    sender.stop(timeout=5)
    receiver.stop(timeout=5)


def test_stop_during_backpressure_still_returns():
    """A full downstream queue must not hold the shutdown hostage."""
    encrypt, _decrypt = raw_codec(lambda: KEY)
    sender = SecureSender(encrypt=encrypt, queue_size=2)
    sender.start()
    for i in range(30):
        try:
            sender.send(f"m{i}", timeout=0.05)
        except queue.Full:
            pass
    sender.stop(timeout=5)          # must return, not hang
    assert sender.worker.stopped


def test_send_rejects_an_unsupported_type(raw_pipeline):
    sender, _receiver = raw_pipeline
    with pytest.raises(TypeError):
        sender.send(12345)


def test_receive_timeout_raises_empty(raw_pipeline):
    _sender, receiver = raw_pipeline
    with pytest.raises(queue.Empty):
        receiver.receive(timeout=0.2)


# ---------------- envelope mode (Member 4's hybrid format) ----------------
def test_envelope_codec_round_trip():
    """The pipeline can carry the real hybrid wire format."""
    session_key = key_generator.generate_aes_key()
    encrypt, decrypt = envelope_codec("alice", lambda: session_key,
                                      expected_sender="alice")
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()
    sender.start()

    sender.send(b"hybrid payload")
    assert receiver.receive(timeout=10) == b"hybrid payload"
    assert not receiver.errors()

    sender.stop(timeout=5)
    receiver.stop(timeout=5)


def test_envelope_mode_signs_and_verifies():
    private_pem, public_pem = asymmetric.generate_rsa_keypair(2048)
    session_key = key_generator.generate_aes_key()
    encrypt, decrypt = envelope_codec("alice", lambda: session_key,
                                      sender_private_pem=private_pem,
                                      expected_sender="alice",
                                      sender_public_pem=public_pem)
    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()
    sender.start()

    sender.send(b"signed payload")
    assert receiver.receive(timeout=10) == b"signed payload"

    sender.stop(timeout=5)
    receiver.stop(timeout=5)


def test_envelope_mode_rejects_a_forged_sender():
    """A message signed by somebody else must not be accepted."""
    alice_private, alice_public = asymmetric.generate_rsa_keypair(2048)
    eve_private, _eve_public = asymmetric.generate_rsa_keypair(2048)
    session_key = key_generator.generate_aes_key()

    forged = build_message(b"forged", sender="alice", counter=0,
                           session_key=session_key, sender_private_pem=eve_private)
    encrypt, decrypt = envelope_codec("alice", lambda: session_key,
                                      expected_sender="alice",
                                      sender_public_pem=alice_public)

    ciphertext_queue = queue.Queue()
    decrypted_queue = queue.Queue()
    errors = queue.Queue()
    worker = DecryptionWorker(ciphertext_queue, decrypted_queue,
                               decrypt=decrypt, error_queue=errors)
    worker.start()
    ciphertext_queue.put(forged)
    ciphertext_queue.put(SHUTDOWN)
    worker.join(10)

    assert decrypted_queue.empty()
    assert errors.qsize() == 1


def test_strict_counter_rejects_a_replay():
    """The per-direction counter blocks a replayed frame."""
    session_key = key_generator.generate_aes_key()
    encrypt, decrypt = envelope_codec("alice", lambda: session_key,
                                      expected_sender="alice",
                                      enforce_counter=True)
    sender, receiver = build_pipeline(encrypt, decrypt)
    sender.start()                       # the receiver starts later, so the
    sender.send(b"first")                # frame can be captured before it is
    frame = sender.ciphertext_queue.get(timeout=5)      # consumed
    sender.ciphertext_queue.task_done()  # keep the unfinished count balanced
    sender.ciphertext_queue.put(frame)   # put it back for the receiver
    receiver.start()

    assert receiver.receive(timeout=10) == b"first"

    sender.ciphertext_queue.put(frame)   # exact replay of the same frame
    deadline = time.monotonic() + 5
    errors = receiver.errors()
    while not errors and time.monotonic() < deadline:
        time.sleep(0.05)
        errors = receiver.errors()
    assert errors, "a replayed frame must be rejected"

    sender.stop(timeout=5)
    receiver.stop(timeout=5)


# ---------------- counters ----------------
def test_counter_is_thread_safe():
    counter = Counter()
    seen = []

    def bump():
        for _ in range(100):
            seen.append(counter.next())

    threads = [threading.Thread(target=bump) for _ in range(10)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert sorted(seen) == list(range(1000))


def test_counter_does_not_advance_when_the_call_fails():
    counter = Counter()

    def fail(expected):
        raise ValueError("nope")

    with pytest.raises(ValueError):
        counter.take(fail)
    assert counter.value == 0


# ---------------- integration with the key store ----------------
def test_key_rotation_takes_effect_without_restarting_the_worker(tmp_path):
    """The key provider is called per message, so a rotation applies at once."""
    store = key_storage.KeyStorage(str(tmp_path / "keys"), passphrase="passphrase")
    store.save_key("alice.session", os.urandom(32), "AES")
    encrypt, decrypt = raw_codec(lambda: store.load_key("alice.session"))

    sender, receiver = build_pipeline(encrypt, decrypt)
    receiver.start()
    sender.start()

    sender.send(b"before rotation")
    assert receiver.receive(timeout=10) == b"before rotation"

    store.rotate_key("alice.session", os.urandom(32))

    sender.send(b"after rotation")
    assert receiver.receive(timeout=10) == b"after rotation"

    sender.stop(timeout=5)
    receiver.stop(timeout=5)


# ---------------- the pipeline wired into the live TCP channel ----------------
# ThreadedSecureClient runs the same pipeline (EncryptionWorker -> writer thread
# -> socket -> reader thread -> DecryptionWorker) against Member 4's server,
# reusing SecureClient's handshake and pinning unchanged.
from src.communication.pipeline_client import ThreadedSecureClient


def _threaded_client(service):
    _server, host, port, pin = service
    client = ThreadedSecureClient(host, port, pin_path=str(pin))
    client.connect()
    return client


def test_threaded_client_round_trip(service):
    """Register, login, whoami, echo and logout over the pipeline."""
    client = _threaded_client(service)
    assert client.register("alice", "Passw0rd123")["ok"]
    assert not client.login("alice", "wrong-pass1")["ok"]
    assert client.login("alice", "Passw0rd123")["ok"]
    assert client.whoami()["user"] == "alice"
    reply = client.echo("hello through the threaded pipeline")
    assert reply["ok"] and reply["echo"] == "hello through the threaded pipeline"
    assert not client.errors()
    assert client.logout()["ok"]
    client.close()


def test_threaded_client_concurrent_producers_lose_nothing(service):
    """Many threads share one pipeline; every message must come back exactly once.

    The threaded client serializes each request/reply pair despite the protocol
    having no request IDs. Every caller should therefore receive its own echo.
    """
    client = _threaded_client(service)
    client.register("alice", "Passw0rd123")
    client.login("alice", "Passw0rd123")

    producers, each = 8, 25
    replies, problems = [], []
    lock = threading.Lock()

    def produce(index):
        for n in range(each):
            try:
                reply = client.echo(f"producer-{index}-message-{n}")
                with lock:
                    replies.append(reply.get("echo"))
            except Exception as exc:                       # pragma: no cover - failure path
                with lock:
                    problems.append(f"p{index}-m{n}: {type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=produce, args=(i,)) for i in range(producers)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)

    assert all(not t.is_alive() for t in threads), "a producer thread hung"
    assert not problems
    sent = producers * each
    assert len(replies) == sent
    echoes = [r for r in replies if r is not None]
    expected = {f"producer-{i}-message-{n}" for i in range(producers) for n in range(each)}
    assert set(echoes) == expected
    assert len(echoes) == len(set(echoes)), "a message was duplicated"
    assert not client.errors()

    stats = client.pipeline_stats()
    assert stats["encryption_worker_alive"] and stats["decryption_worker_alive"]
    assert stats["writer_alive"] and stats["reader_alive"] and not stats["failed"]
    client.logout()
    client.close()


def test_threaded_client_close_stops_every_thread(service):
    """close() leaves no pipeline thread running, and the client refuses further use."""
    client = _threaded_client(service)
    client.register("alice", "Passw0rd123")
    client.login("alice", "Passw0rd123")
    assert client.echo("before close")["ok"]

    client.close()
    stats = client.pipeline_stats()
    for key in ("encryption_worker_alive", "decryption_worker_alive",
                "writer_alive", "reader_alive"):
        assert stats[key] is False, f"{key} still alive after close()"
    assert not client.connected
    with pytest.raises(ChannelError):
        client.echo("after close")
    client.close()                                         # closing twice is fine


def test_threaded_client_raises_on_a_garbage_frame():
    """A hostile server frame must surface as ChannelError, not a hang or a crash."""
    _private, public = asymmetric.generate_rsa_keypair(2048)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve_garbage():
        conn, _addr = listener.accept()
        try:
            if loads(recv_frame(conn)).get("type") != "hello":
                return
            from src.utils.serialization import b64e
            server_nonce = secrets.token_bytes(32)
            send_frame(conn, dumps({"type": "server_hello", "public_key": public.decode(),
                                    "server_nonce": b64e(server_nonce)}))
            if loads(recv_frame(conn)).get("type") != "key_exchange":
                return
            send_frame(conn, b"this is not an encrypted envelope at all")
            time.sleep(0.2)
        except Exception:
            pass
        finally:
            conn.close()
            listener.close()

    threading.Thread(target=serve_garbage, daemon=True).start()
    client = ThreadedSecureClient("127.0.0.1", port, timeout=5)
    client.connect()
    started = time.monotonic()
    with pytest.raises(ChannelError):
        client.request({"action": "whoami"})
    # The failure must surface promptly - from the decryption worker's error
    # report - rather than after the full request timeout.
    assert time.monotonic() - started < 5
    client.close()
    stats = client.pipeline_stats()
    assert not stats["writer_alive"] and not stats["reader_alive"]
    assert not stats["encryption_worker_alive"] and not stats["decryption_worker_alive"]


# ---------------- the server keeps its RSA identity across restarts ----------------
def test_server_key_survives_restart_and_the_pin_still_matches(tmp_path):
    """A server whose key is loaded from the key store keeps its fingerprint.

    This is the regression test for the old defect: the server generated a fresh
    RSA keypair on every start, so a client that had pinned the key reported
    'key changed' after every restart.
    """
    from src.communication.secure_channel import fingerprint

    store_dir = str(tmp_path / "keys")
    pin = str(tmp_path / "pin.pem")
    passphrase = "server-passphrase-1"
    sessions = SessionManager()
    auth = UserAuth(sessions)          # shared, so the account survives too

    def start():
        private_pem, public_pem, _created = key_storage.load_or_create_rsa_keypair(
            "server.rsa", passphrase, store_dir=store_dir, owner="server")
        server = SecureServer(auth, sessions,
                              private_pem=private_pem, public_pem=public_pem).start()
        return server, public_pem

    server1, public1 = start()
    host1, port1 = server1.address
    client1 = SecureClient(host1, port1, pin_path=pin)
    first_fingerprint = client1.connect()
    assert client1.register("alice", "Passw0rd123")["ok"]
    assert client1.login("alice", "Passw0rd123")["ok"]
    client1.close()
    server1.stop()

    server2, public2 = start()
    try:
        assert public2 == public1
        assert fingerprint(public2) == first_fingerprint
        host2, port2 = server2.address
        client2 = SecureClient(host2, port2, pin_path=pin)   # same pin file as before
        assert client2.connect() == first_fingerprint        # accepted: same key
        assert client2.login("alice", "Passw0rd123")["ok"]
        assert client2.echo("after restart")["ok"]
        client2.close()
    finally:
        server2.stop()


def test_a_fresh_server_key_is_still_rejected_by_the_pin(tmp_path):
    """Negative control: without persistence the key really does change, and the pin fires.

    Proves the test above is not vacuous - a restarted ephemeral server presents a
    different key and the pinned client refuses it.
    """
    pin = str(tmp_path / "pin.pem")

    def ephemeral_server():
        sessions = SessionManager()
        auth = UserAuth(sessions)
        return SecureServer(auth, sessions).start()      # fresh keypair every time

    first = ephemeral_server()
    host1, port1 = first.address
    client1 = SecureClient(host1, port1, pin_path=pin)
    client1.connect()
    client1.close()
    first.stop()

    second = ephemeral_server()
    try:
        host2, port2 = second.address
        with pytest.raises(ChannelError, match="KEY CHANGED"):
            SecureClient(host2, port2, pin_path=pin).connect()
    finally:
        second.stop()
