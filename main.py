"""Secure Communication Suite - entry point (Member 4).

  python main.py demo                      # self-contained walkthrough (best for presentations)
  python main.py server [--port 5050]      # run the secure service
  python main.py client [--port 5050]      # interactive client (synchronous)
  python main.py threaded [--port 5050]    # interactive client via Member 5's threaded pipeline
"""
import argparse
import getpass
import os
import sys
import tempfile
import threading
import time

from config import settings
from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import UserAuth
from src.communication.message_handler import MessageError, build_message, open_message
from src.communication.pipeline_client import ThreadedSecureClient
from src.communication.secure_channel import ChannelError, SecureClient, SecureServer, fingerprint
from src.communication.secure_messaging import ClientIdentity, MessagingError
from src.cryptography import asymmetric
from src.key_management import key_storage
from src.utils.serialization import b64d, b64e, loads, dumps


def _persistent_server_keypair():
    """Load the server's RSA identity from the encrypted key store, creating it once.

    The passphrase comes from SCS_KEY_STORE_PASSPHRASE if set, else a hidden
    prompt. Returns (private_pem, public_pem, created), or None if no passphrase
    was given. A wrong passphrase raises InvalidPassphraseError: the server must
    refuse to start rather than silently minting a new identity.
    """
    passphrase = os.environ.get("SCS_KEY_STORE_PASSPHRASE") or getpass.getpass(
        "Key-store passphrase (first run creates the server key): ")
    if not passphrase:
        print("No passphrase given; not starting. Use --ephemeral for a throwaway key.")
        return None
    return key_storage.load_or_create_rsa_keypair(
        "server.rsa", passphrase, store_dir=settings.KEY_STORE_DIR, owner="server")


def run_server(args):
    os.makedirs(settings.DATA_DIR, exist_ok=True)
    sessions = SessionManager()
    auth = UserAuth(sessions, store_path=settings.USER_DB_FILE)
    if args.ephemeral:
        server = SecureServer(auth, sessions, host=args.host, port=args.port)
        print("Ephemeral server key: generated fresh, NOT persisted (clients will")
        print("report 'key changed' after a restart unless they delete the pin).")
    else:
        try:
            keypair = _persistent_server_keypair()
        except key_storage.InvalidPassphraseError:
            print("Wrong key-store passphrase; refusing to start with a new key.")
            print("Set SCS_KEY_STORE_PASSPHRASE, or delete the key store to re-key.")
            return
        if keypair is None:
            return
        private_pem, public_pem, created = keypair
        server = SecureServer(auth, sessions, host=args.host, port=args.port,
                              private_pem=private_pem, public_pem=public_pem)
        if created:
            print(f"Server RSA key created and stored encrypted ({settings.KEY_STORE_DIR}).")
        else:
            print(f"Server RSA key loaded from the encrypted store ({settings.KEY_STORE_DIR}).")
    print(f"Secure server on {server.address[0]}:{server.address[1]}")
    print(f"Server key fingerprint (SHA-256): {fingerprint(server.public_pem)}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


def _ensure_client_identity(client, username):
    """Give this interactive client an E2EE identity for `username` (once).

    The identity is ephemeral to this process in this focused implementation:
    keep both clients open while messaging, and exchange fingerprints
    out-of-band (the `/trust` command) before sending.
    """
    identity = getattr(client, "identity", None)
    if identity is not None and isinstance(username, str) \
            and identity.username == username.lower():
        return identity
    identity = ClientIdentity.generate(username)
    client.set_identity(identity)
    return identity


def _confirm_peer_key(username: str, fingerprint: str) -> bool:
    """Confirm-on-first-use prompt for an unpinned peer key.

    The fingerprint came from the server, so it is only trustworthy if
    the user compares it with the fingerprint printed by the peer's own
    client (displayed on the peer's screen, never routed via the server).
    """
    print(f"Server presented fingerprint for {username}: {fingerprint}")
    print(f"Compare it with the fingerprint printed by {username}'s own client.")
    answer = input("Pin this key? [y/N] > ").strip().lower()
    return answer in ("y", "yes")


def run_client(args, client_class=SecureClient):
    client = client_class(args.host, args.port, pin_path=settings.SERVER_PIN_FILE,
                          trusted_peers_dir=settings.TRUSTED_PEERS_DIR)
    try:
        print("Server fingerprint:", client.connect())
        while True:
            choice = input("[r]egister, [l]ogin, [q]uit > ").strip().lower()
            if choice == "q":
                return
            if choice in ("r", "l"):
                user, pw = input("username: "), getpass.getpass("password: ")
                try:
                    _ensure_client_identity(client, user)
                    resp = client.register(user, pw) if choice == "r" else client.login(user, pw)
                except (ChannelError, MessagingError, ValueError) as exc:
                    print("Error:", exc)
                    continue
                print(resp)
                if choice == "l" and resp.get("ok"):
                    break
        print("Logged in. Commands:")
        print("  /send <username> <message>   end-to-end encrypted (server cannot read it)")
        print("  /inbox                       fetch and decrypt your E2EE mail")
        print("  /trust <username> <fingerprint>  pre-pin a peer's E2EE fingerprint")
        print("  /forget <username>           remove a pin (next key must be re-confirmed)")
        print("  /users                       list registered usernames")
        print("  /whoami, /fingerprint, /quit       plain text echoes via the server")
        print("First time you message a peer, the client shows the server-presented")
        print("fingerprint and asks to confirm — compare it with the peer's screen.")
        identity = getattr(client, "identity", None)
        if identity is not None:
            print("Your E2EE fingerprint:", identity.fingerprint)
            print("(identity lives only in this process — keep both clients open.)")
        while True:
            line = input("> ")
            command = line.strip()
            try:
                if command == "/quit":
                    print(client.logout())
                    return
                if command == "/whoami":
                    print(client.whoami())
                elif command == "/users":
                    entries = client.list_users()
                    if not entries:
                        print("No registered users.")
                    else:
                        print("Registered users:")
                        for entry in entries:
                            suffix = "" if entry.get("has_key") else " (no E2EE key)"
                            print(f"- {entry.get('username')}{suffix}")
                elif command == "/fingerprint":
                    current = getattr(client, "identity", None)
                    print(current.fingerprint if current is not None else "no E2EE identity")
                elif command.startswith("/trust"):
                    parts = command.split()
                    if len(parts) != 3:
                        print("Usage: /trust <username> <64-hex fingerprint>")
                    else:
                        pinned = client.trust_peer_fingerprint(parts[1], parts[2])
                        print(f"Trusted {parts[1].lower()}: {pinned}")
                elif command.startswith("/forget"):
                    parts = command.split()
                    if len(parts) != 2:
                        print("Usage: /forget <username>")
                    else:
                        answer = input(
                            f"Forget pinned key for {parts[1].lower()}? [y/N] > ").strip().lower()
                        if answer in ("y", "yes"):
                            print("Forgotten." if client.forget_peer(parts[1])
                                  else "No pin stored for that user.")
                        else:
                            print("Kept.")
                elif command.startswith("/send"):
                    parts = command.split(maxsplit=2)
                    if len(parts) != 3:
                        print("Usage: /send <username> <message>")
                    else:
                        resp = client.send_encrypted(parts[1], parts[2], confirm=_confirm_peer_key)
                        print(f"Sent to {parts[1].lower()} (message_id={resp.get('message_id')})")
                elif command == "/inbox":
                    messages = client.receive_encrypted(confirm=_confirm_peer_key)
                    if not messages:
                        print("No messages.")
                    for message in messages:
                        print(f"[{message.sender}] {message.text}")
                else:
                    print(client.echo(line))
            except (ChannelError, MessagingError, ValueError) as exc:
                print("Error:", exc)
    except (ChannelError, ConnectionError, OSError) as exc:
        print("Error:", exc)
    finally:
        client.close()


def run_threaded_client(args):
    """Same interactive client, but encryption/decryption run on worker threads.

    Requests go: application -> EncryptionWorker -> writer thread -> socket, and
    replies return the mirror way through ThreadedSecureClient (Member 5).
    """
    print("Threaded client: crypto runs on pipeline worker threads (Member 5).")
    run_client(args, ThreadedSecureClient)


def _flip_byte(envelope: bytes) -> bytes:
    env = loads(envelope)
    ct = bytearray(b64d(env["ciphertext"]))
    ct[0] ^= 0x01
    env["ciphertext"] = b64e(bytes(ct))
    return dumps(env)


def run_demo(_args=None):
    print("=== 1. Hybrid encryption: AES-256-EAX + RSA key wrapping + SHA-256 + RSA signature ===")
    a_priv, a_pub = asymmetric.generate_rsa_keypair()
    b_priv, b_pub = asymmetric.generate_rsa_keypair()
    wire = build_message(b"Meet at 10:00", sender="alice", recipient_public_pem=b_pub,
                         sender_private_pem=a_priv)
    print("On the wire:", wire[:110].decode(), "...")
    print("Plaintext visible on the wire?", b"Meet at 10:00" in wire)
    m = open_message(wire, recipient_private_pem=b_priv, sender_public_pem=a_pub,
                     expected_sender="alice")
    print("Bob decrypts + verifies:", m.plaintext.decode())

    print("\n=== 2. Attacks are rejected ===")
    for label, bad, kw in [
        ("flipped ciphertext bit", _flip_byte(wire), {}),
        ("replay after 10 minutes", wire, {"now": m.timestamp + 600}),
        ("wrong sender key (forgery)", wire, {"sender_public_pem": asymmetric.generate_rsa_keypair()[1]}),
    ]:
        args = dict(recipient_private_pem=b_priv, sender_public_pem=a_pub)
        args.update(kw)
        try:
            open_message(bad, **args)
            print(f"  {label}: ACCEPTED (BUG!)")
        except MessageError as exc:
            print(f"  {label}: rejected -> {exc}")

    print("\n=== 3. Secure TCP service: login, session, encrypted requests ===")
    sessions = SessionManager()
    auth = UserAuth(sessions)                      # in-memory store for the demo
    server = SecureServer(auth, sessions).start()
    host, port = server.address
    pin = os.path.join(tempfile.mkdtemp(), "pin.pem")
    c = SecureClient(host, port, pin_path=pin)
    print("Server fingerprint:", c.connect())
    print("register:", c.register("alice", "Passw0rd123"))
    print("bad login:", c.login("alice", "wrong-pass1"))
    print("login ok:", {k: v for k, v in c.login("alice", "Passw0rd123").items() if k != "token"})
    print("whoami:", c.whoami())
    print("echo:", c.echo("hello over an encrypted channel"))
    old_token = c.token
    print("logout:", c.logout())
    c.close()

    c2 = SecureClient(host, port, pin_path=pin)
    c2.connect()
    print("reuse old token on a new connection:", c2.request({"action": "whoami", "token": old_token}))
    c2.close()

    print("\n=== 4. Threaded pipeline over the live channel (Member 5) ===")
    print("Same encrypted channel, but requests are encrypted by an EncryptionWorker")
    print("thread, framed onto the socket by a writer thread, and replies decrypted")
    print("by a DecryptionWorker. Many producer threads share the one pipeline.")
    tc = ThreadedSecureClient(host, port, pin_path=pin)
    print("Server fingerprint:", tc.connect())
    print("register:", tc.register("carol", "Passw0rd123"))
    print("login ok:", {k: v for k, v in tc.login("carol", "Passw0rd123").items() if k != "token"})

    producers, each = 4, 25
    replies, lock = [], threading.Lock()

    def produce(index):
        for n in range(each):
            resp = tc.echo(f"producer-{index}-message-{n}")
            with lock:
                replies.append(resp.get("echo"))

    threads = [threading.Thread(target=produce, args=(i,)) for i in range(producers)]
    started = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = time.perf_counter() - started

    sent = producers * each
    expected = {f"producer-{i}-message-{n}" for i in range(producers) for n in range(each)}
    echoes = [r for r in replies if r is not None]
    print(f"  {sent} echoes sent concurrently -> {len(replies)} replies, "
          f"{len(echoes)} of them echoes, {len(set(echoes))} distinct values")
    print(f"  every message accounted for: {set(echoes) == expected} "
          f"({elapsed:.2f} s of request/response round trips over the channel)")
    print("  pipeline while connected:", tc.pipeline_stats())
    print("logout:", tc.logout())
    tc.close()
    after = tc.pipeline_stats()
    print("  pipeline threads after close:",
          {k: v for k, v in after.items() if k.endswith("_alive")},
          "(the server closed the connection after logout, as designed)")

    print("\n=== 5. End-to-end encrypted Alice -> Bob messaging ===")
    print("The server authenticates Alice and routes her message, but the message")
    print("itself is sealed to Bob's RSA key. The server can verify Alice's")
    print("signature; it cannot decrypt the content.")
    e2e_sessions = SessionManager()
    e2e_auth = UserAuth(e2e_sessions)               # fresh in-memory service for this section
    e2e_server = SecureServer(e2e_auth, e2e_sessions).start()
    e2e_host, e2e_port = e2e_server.address
    e2e_pin = os.path.join(tempfile.mkdtemp(), "pin.pem")

    alice_id = ClientIdentity.generate("alice")
    bob_id = ClientIdentity.generate("bob")
    alice = SecureClient(e2e_host, e2e_port, pin_path=e2e_pin)
    bob = SecureClient(e2e_host, e2e_port, pin_path=e2e_pin)
    try:
        alice.connect()
        bob.connect()
        alice.set_identity(alice_id)
        bob.set_identity(bob_id)
        # Fingerprints exchanged out-of-band (here: the demo harness knows
        # both identities) and pinned locally, so the server cannot
        # substitute a key at fetch time.
        alice.trust_peer("bob", bob_id.public_pem)
        bob.trust_peer("alice", alice_id.public_pem)
        print("register alice:", alice.register("alice", "Passw0rd123"))
        print("register bob:", bob.register("bob", "Passw0rd456"))
        print("login alice:", {k: v for k, v in alice.login("alice", "Passw0rd123").items() if k != "token"})
        print("login bob:", {k: v for k, v in bob.login("bob", "Passw0rd456").items() if k != "token"})

        sent = alice.send_encrypted("bob", "Meet at 10:00")
        print("alice sent:", {k: sent[k] for k in ("ok", "message_id", "recipient") if k in sent})
        print("server authenticated sender:", alice.whoami().get("user"))

        stored = e2e_server.inbox.peek("bob")
        mailbox_bytes = b" ".join(record.envelope for record in stored)
        print(f"server mailbox holds {len(stored)} opaque envelope(s)")
        print("plaintext visible in server mailbox:", b"Meet at 10:00" in mailbox_bytes)
        try:
            open_message(stored[0].envelope, recipient_private_pem=e2e_server.private_pem,
                         sender_public_pem=alice_id.public_pem, check_freshness=False)
            print("server-side decryption attempt: ACCEPTED (BUG!)")
        except MessageError as exc:
            print("server-side decryption attempt: rejected ->", exc)

        received = bob.receive_encrypted()
        for message in received:
            print(f"Bob decrypted from {message.sender}: {message.text}")
        print("Bob's inbox after reading:", bob.receive_encrypted())
        print("logout alice:", alice.logout())
    finally:
        alice.close()
        bob.close()
        e2e_server.stop()

    server.stop()
    print("\nDemo finished.")


def main():
    p = argparse.ArgumentParser(description="Secure Communication Suite")
    p.add_argument("mode", choices=["demo", "server", "client", "threaded"])
    p.add_argument("--host", default=settings.DEFAULT_HOST)
    p.add_argument("--port", type=int, default=settings.DEFAULT_PORT)
    p.add_argument("--ephemeral", action="store_true",
                   help="server only: generate a throwaway RSA key instead of loading "
                        "the persisted one from the encrypted key store")
    args = p.parse_args()
    {"demo": run_demo, "server": run_server, "client": run_client,
     "threaded": run_threaded_client}[args.mode](args)


if __name__ == "__main__":
    sys.exit(main())
