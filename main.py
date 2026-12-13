"""Secure Communication Suite - entry point (Member 4).

  python main.py demo                      # self-contained walkthrough (best for presentations)
  python main.py server [--port 5050]      # run the secure service
  python main.py client [--port 5050]      # interactive client
"""
import argparse
import getpass
import os
import sys
import tempfile

from config import settings
from src.authentication.session_manager import SessionManager
from src.authentication.user_auth import UserAuth
from src.communication.message_handler import MessageError, build_message, open_message
from src.communication.secure_channel import ChannelError, SecureClient, SecureServer, fingerprint
from src.cryptography import asymmetric
from src.utils.serialization import b64d, b64e, loads, dumps


def run_server(args):
    os.makedirs(settings.DATA_DIR, exist_ok=True)
    sessions = SessionManager()
    auth = UserAuth(sessions, store_path=settings.USER_DB_FILE)
    server = SecureServer(auth, sessions, host=args.host, port=args.port)
    print(f"Secure server on {server.address[0]}:{server.address[1]}")
    print(f"Server key fingerprint (SHA-256): {fingerprint(server.public_pem)}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


def run_client(args):
    client = SecureClient(args.host, args.port, pin_path=settings.SERVER_PIN_FILE)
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
        while True:
            line = input("> ")
            if line == "/quit":
                print(client.logout())
                return
            print(client.whoami() if line == "/whoami" else client.echo(line))
    except (ChannelError, ConnectionError, OSError) as exc:
        print("Error:", exc)
    finally:
        client.close()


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
    server.stop()
    print("\nDemo finished.")


def main():
    p = argparse.ArgumentParser(description="Secure Communication Suite")
    p.add_argument("mode", choices=["demo", "server", "client"])
    p.add_argument("--host", default=settings.DEFAULT_HOST)
    p.add_argument("--port", type=int, default=settings.DEFAULT_PORT)
    args = p.parse_args()
    {"demo": run_demo, "server": run_server, "client": run_client}[args.mode](args)


if __name__ == "__main__":
    sys.exit(main())
