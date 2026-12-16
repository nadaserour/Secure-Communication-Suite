# Secure Communication Suite

A Python suite that secures communication with AES, RSA, SHA-256, password-based authentication and sessions, and demonstrates it with an encrypted TCP service.

## Status

| Area | Owner | Status |
|---|---|---|
| Message format (hybrid encryption), login, sessions | Member 4 | Done |
| Secure TCP service, `main.py`, validators, serialization, settings | Member 4 | Done |
| Interface contract (`INTERFACES.md`) | Member 4 | Done |
| AES module, key generation | Member 1 | Done |
| RSA, signing, key wrapping | Member 2 | Done |
| SHA-256, password hashing | Member 3 | Done |
| Key storage, threaded workers | Member 5 | Done, 102 tests |

**237 tests pass, with no skips.**

Every module is implemented by its owner against the signatures in
`INTERFACES.md`, and all four branches are merged into `main`.

## Requirements

**Python 3.14.** The version is pinned in `.python-version`, so `uv` and `pyenv`
pick it up automatically.

`pycryptodome` is pinned to 4.7.0 because that is the version every measured
figure in the report was taken on. It binds to OpenSSL through ctypes rather
than C extensions, which is why the numbers are what they are.

## Quick start

```bash
python3.14 -m venv .venv                  # or: uv venv --python 3.14
source .venv/bin/activate
pip install -r requirements.txt

python -m pytest -q          # run the tests
python main.py demo          # self-contained walkthrough
python main.py server        # terminal 1: run the service (key-store passphrase prompt)
export SCS_KEY_STORE_PASSPHRASE=...   # optional: skip the prompt
python main.py client        # terminal 2: register, log in, send encrypted text
python main.py threaded      # terminal 2: same client, crypto on worker threads
python main.py gui           # desktop GUI for messaging, crypto demos, and keys
python demo_member5.py       # concurrent messaging + key storage demo

#to test gui run only (each in a different terminal):
python main.py server       #when prompted, write password and enter
python main.py gui          #1 client, repeat in another terminal for more clients
```
Run commands from the project root.

## GUI guide

Start the GUI with `python main.py gui`. It opens the login screen and tries to
connect to the configured server. The status near the top tells you whether the
secure channel is ready. Use **Server settings** to change the host or port, start
a local test server, or inspect the server-key fingerprint.

### Sign in and open a chat

Choose **Log in** for an existing account or **Create account** to register one.
After registration, the GUI logs in and opens the chat screen. To start a
conversation, type the other registered user's username in the left search box and
press Enter. Select a conversation to view it; messages from that user arrive
automatically, and unread messages are marked in the chat list.

The server relays messages between users. Each client-server connection is encrypted
with the project's AES-EAX channel, but the server handles the message text; this is
encryption in transit, not end-to-end encryption between users. The regular server
keeps account records in `data/users.json` and pending messages in memory.

### Security Center

Open the shield icon from the chat screen. The Security Center has four tabs:

- **Overview** shows the server fingerprint and explains the protections used by
  the channel, including key exchange, encryption, integrity, signatures, replay
  checks, and password hashing.
- **Network inspector** shows the application frames sent and received by this
  client. Select a frame to inspect its fields and see whether a known password or
  message string appeared in it. Background inbox checks are hidden by default.
  This is an application-level view of this client's traffic, not a capture of all
  packets on the computer. Wireshark can be used separately on the loopback/network
  interface for a packet capture.
- **Self-test** runs ten checks against the message-protection code used by chat.
  It demonstrates valid decryption and checks that plaintext exposure, tampering,
  edited headers, replay, expired messages, wrong keys, and forged signatures are
  rejected. Green results mean the check passed; red results need investigation.
- **Key vault** generates an AES key, stores it encrypted using a passphrase, lists
  key metadata, and lets you revoke a selected key. The vault does not display the
  secret key bytes.

### Two GUI users messaging

Run one server and open two GUI clients. Both clients must connect to the same host
and port. Register or log in as two different users, then start a chat by searching
for the other user's username.

```powershell
# Terminal 1
python main.py server

# Terminal 2
python main.py gui

# Terminal 3
python main.py gui
```

On first server startup, choose a **key-store passphrase** when the server prompts
for one. It encrypts the server's private identity key; use the same passphrase on
later restarts. This is separate from each user's account password.

### Local demo notes (fill in for your group)

Use demo-only credentials here. Do not write a password that you reuse elsewhere,
especially if this README will be committed or shared.

Server key-store passphrase: `[write the passphrase chosen at first server startup here]`

Existing test accounts:

| Account | Username | Account password |
|---|---|---|
| User 1 | `[username]` | `[password]` |
| User 2 | `[username]` | `[password]` |

### Optional: the free-threaded build

The threaded pipeline is **2.2× faster** on Python 3.14's free-threaded build,
with the same code and the same ordering guarantees. This is optional — the
default build works everywhere and everything passes on it.

```bash
uv venv --python 3.14t .venv-ft       # note the 't' = free-threaded
source .venv-ft/bin/activate
pip install -r requirements.txt
python demo_member5.py                # ~7 300 msg/s instead of ~2 600
```

Verified on 3.14.6+freethreaded: all 237 tests pass under `-W error`, and both
demos work. See `docs/report-member5.md` §4.2 for the measurements.

## How it works

- **Messages:** AES-256-EAX encrypts `SHA-256(plaintext) || plaintext`. The key is wrapped with RSA-OAEP, or a session key is used instead. Header fields are authenticated, and an optional RSA-PSS signature covers the whole message.
- **Secure channel:** the client pins the server's RSA key and sends an AES session key wrapped with it. All later traffic, including passwords, is encrypted. Counters and timestamps block replays, and tampered frames are dropped silently. The server loads its persistent RSA key from the encrypted key store on startup, so its fingerprint survives restarts and pinned clients reconnect without complaint.
- **Concurrent pipeline:** plaintext moves through `plaintext_queue` → `EncryptionWorker` → `ciphertext_queue` → `DecryptionWorker` → `decrypted_queue`, so the cryptography runs on worker threads rather than the caller's thread, and a tampered frame is reported on an error queue instead of stopping the worker. `ThreadedSecureClient` (`python main.py threaded`, and section 4 of the demo) bridges those queues to Member 4's TCP channel with writer/reader threads, reusing its handshake and key pinning unchanged — so many threads can feed one encrypted connection, with every message delivered exactly once.
- **Key storage:** key material is sealed in AES-256-EAX containers under a key derived with PBKDF2-HMAC-SHA256 (600 000 iterations). Only the metadata index is stored in the clear, so keys can be listed and revoked without the secret. Keys rotate, revoke and expire, and a revoked key can never be returned to active.
- **Authentication:** salted password hashes only, a lockout after repeated failures, and identical errors for unknown users and wrong passwords.
- **Sessions:** random 256-bit tokens stored only as hashes, with an idle timeout, a maximum lifetime, and logout.

## Layout

```
main.py                         demo / server / client / threaded
demo_member5.py                 concurrent messaging + key storage demo
.python-version                 pinned interpreter (3.14)
config/settings.py              shared constants
src/communication/              message_handler.py, secure_channel.py,
                                secure_sender.py, secure_receiver.py,
                                pipeline_client.py
src/authentication/             user_auth.py, session_manager.py (+ password_manager)
src/utils/                      serialization.py, validators.py
src/cryptography/               symmetric, asymmetric, hashing
src/key_management/             key_generator, key_exchange, key_storage
tests/                          test_symmetric, test_asymmetric, test_hashing,
                                test_key_management, test_authentication,
                                test_communication
INTERFACES.md                   function signatures every member codes against
report/                         final report: report.tex (all five chapters) -> report.docx
docs/                           design documents, report drafts and slides
```

## Known limits

- The server loads its RSA key from the encrypted key store (`data/keys`), so its fingerprint is stable across restarts. `python main.py server --ephemeral` restores the old behaviour (a fresh key per start) for throwaway runs — a pinned client will then report "key changed" until its pin is deleted (`data/known_server.pem`). A wrong store passphrase makes the server refuse to start rather than silently adopt a new identity.
- The first connection trusts the server key on first use. The fingerprint is shown for manual checking.
- Client messages are authenticated by the session key and are not individually signed. Server replies are signed.
- Users are stored in `data/users.json` (hashes only), with no external database.
- The key store is tested against a local filesystem; atomic replacement via `os.replace` is POSIX behaviour, and the `0600` mode bits have no meaning on Windows.
- Throughput figures in the report are single-machine and use an in-process load, not real socket I/O.
