"""Secure Communication Suite - entry point (Member 4).

  python main.py demo                      # self-contained walkthrough (best for presentations)
  python main.py server [--port 5050]      # run the secure service
  python main.py client [--port 5050]      # interactive client (synchronous)
  python main.py threaded [--port 5050]    # interactive client via Member 5's threaded pipeline
  python main.py gui                       # graphical interface
"""
import argparse
import getpass
import os
import sys
import tempfile
import threading
import time

from config import settings
from src.authentication.identity_directory import IdentityDirectory
from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import UserAuth
from src.communication.message_handler import MessageError, build_message, open_message
from src.communication.pipeline_client import ThreadedSecureClient
from src.communication.secure_channel import ChannelError, SecureClient, SecureServer, fingerprint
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
        server = SecureServer(auth, sessions, host=args.host, port=args.port,
                              identity_directory=IdentityDirectory(settings.IDENTITY_DB_FILE),
                              mailbox_path=settings.MAILBOX_FILE)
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
                              private_pem=private_pem, public_pem=public_pem,
                              identity_directory=IdentityDirectory(settings.IDENTITY_DB_FILE),
                              mailbox_path=settings.MAILBOX_FILE)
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


def run_client(args, client_class=SecureClient):
    client = client_class(args.host, args.port, pin_path=settings.SERVER_PIN_FILE)
    try:
        print("Server fingerprint:", client.connect())
        while True:
            choice = input("[r]egister, [l]ogin, [q]uit > ").strip().lower()
            if choice == "q":
                return
            if choice in ("r", "l"):
                user, pw = input("username: "), getpass.getpass("password: ")
                resp = client.register(user, pw) if choice == "r" else client.login(user, pw)
                print(resp)
                if choice == "l" and resp.get("ok"):
                    break
        print("Logged in. Type text to echo securely, /whoami, or /quit.")
        print("Direct chat: /send <username> <message>, /inbox, /identity, /peer <username>.")
        print("Peer identity keys are automatically trusted on first use; later key changes are rejected.")
        while True:
            line = input("> ")
            if line == "/quit":
                print(client.logout())
                return
            if line == "/whoami":
                print(client.whoami())
            elif line == "/identity":
                print("Your messaging identity fingerprint:", client.identity_fingerprint())
            elif line.startswith("/peer "):
                print("Peer messaging identity fingerprint:",
                      client.peer_fingerprint(line.split(maxsplit=1)[1]))
            elif line == "/inbox":
                print(client.receive_messages())
            elif line.startswith("/send "):
                parts = line.split(maxsplit=2)
                if len(parts) != 3:
                    print("Usage: /send <username> <message>")
                else:
                    print(client.send_message(parts[1], parts[2]))
            else:
                print(client.echo(line))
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
    wire = build_message(b"Meet at 10:00", sender="alice", recipient="bob",
                         recipient_public_pem=b_pub,
                         sender_private_pem=a_priv)
    print("On the wire:", wire[:110].decode(), "...")
    print("Plaintext visible on the wire?", b"Meet at 10:00" in wire)
    m = open_message(wire, recipient_private_pem=b_priv, sender_public_pem=a_pub,
                     expected_sender="alice", expected_recipient="bob")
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

    server.stop()
    print("\nDemo finished.")


def main():
    p = argparse.ArgumentParser(description="Secure Communication Suite")
    p.add_argument("mode", choices=["demo", "server", "client", "threaded", "gui"])
    p.add_argument("--host", default=settings.DEFAULT_HOST)
    p.add_argument("--port", type=int, default=settings.DEFAULT_PORT)
    p.add_argument("--ephemeral", action="store_true",
                   help="server only: generate a throwaway RSA key instead of loading "
                        "the persisted one from the encrypted key store")
    args = p.parse_args()
    if args.mode == "gui":
        from gui import main as run_gui
        run_gui()
        return
    {"demo": run_demo, "server": run_server, "client": run_client,
     "threaded": run_threaded_client}[args.mode](args)


if __name__ == "__main__":
    sys.exit(main())
