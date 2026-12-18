# Secure Communication Suite

A Python suite that secures communication with AES, RSA, SHA-256, password-based authentication and sessions, and demonstrates it with an encrypted TCP service and a desktop chat GUI.

## Features

| Area | Implementation |
|---|---|
| Block cipher | AES-256-EAX (authenticated encryption), fresh nonce per message |
| Public-key cryptography | RSA-2048: OAEP key wrapping, PSS signatures |
| Hashing | SHA-256 digests, constant-time comparison, server-key fingerprints |
| Key management | Key generation, passphrase-encrypted storage, rotation, expiry, revocation |
| Authentication | Salted PBKDF2-HMAC-SHA-256 passwords, login lockout, expiring sessions |
| Internet service security | Encrypted TCP client/server channel, end-to-end encrypted direct messages |
| Concurrency | Producer/consumer worker threads for encryption and decryption |
| Interface | Tkinter GUI with a Security Center (network inspector, self-test, key vault) |

## Testing status

`python -m pytest -q` passes: **249 tests, 0 failures** (Python 3.12.3, PyCryptodome 4.7.0). The project pins Python 3.14 (see below); re-run the suite there before relying on the result for that version.

The GUI self-test (Security Center) runs 10 message-protection checks, and all pass.

The pytest suite has no single integration test for the full two-user flow (offline delivery, tamper rejection, acknowledgement). That flow was checked with a separate scripted scenario instead.

## Requirements

**Python 3.14** is pinned in `.python-version`, so `uv` and `pyenv` pick it up automatically. The code was also run successfully on Python 3.12.

Dependencies are in `requirements.txt`: `pycryptodome==4.7.0` and `pytest`. PyCryptodome is pinned to 4.7.0 because the recorded benchmark figures were taken on that version. The GUI needs Tkinter, which ships with most Python installers (on Debian/Ubuntu: `sudo apt install python3-tk`).

## Quick start

```bash
python3.14 -m venv .venv                  # or: uv venv --python 3.14
source .venv/bin/activate                 # Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m pytest -q          # run the tests
python main.py demo          # self-contained walkthrough
python main.py server        # terminal 1: run the service (key-store passphrase prompt)
export SCS_KEY_STORE_PASSPHRASE=...   # optional: skip the prompt
python main.py client        # terminal 2: register, log in, send encrypted text
python main.py threaded      # terminal 2: same client, crypto on worker threads
python main.py gui           # desktop GUI for messaging, crypto demos, and keys
python demo_member5.py       # concurrent messaging + key storage demo
```

Run all commands from the project root.

To try the GUI with two users, use three terminals:

```bash
python main.py server    # terminal 1; choose a key-store passphrase when prompted
python main.py gui       # terminal 2: first client
python main.py gui       # terminal 3: second client
```

Both clients must connect to the same host and port (default `127.0.0.1:5050`).

The account password also unlocks that device's encrypted local messaging keys; there is no second passphrase. Changing the account password is not supported and would require re-encrypting the local keys.

## GUI guide

Start the GUI with `python main.py gui`. It opens the login screen and tries to connect to the configured server. The status near the top shows whether the secure channel is ready. Use **Server settings** to change the host or port, start a local test server, or inspect the server-key fingerprint.

### Sign in and open a chat

Choose **Log in** for an existing account or **Create account** to register one. After registration, the GUI logs in and opens the chat screen. To start a conversation, type the other registered user's username in the left search box and press Enter. Select a conversation to view it. Inbox polling fetches messages automatically, and unread messages are marked in the chat list.

Delivery is not confirmed to the sender: a success response means the server queued the message. Direct messages do not expire by timestamp, so a user who was offline still receives older queued messages. The five-minute freshness window applies only to client/server channel messages.

The server relays direct messages between users. Each client-server connection is encrypted with the AES-EAX channel, and direct messages are separately encrypted for the recipient before they reach the server. The server queues the encrypted envelope and cannot read the text.

Private identity keys are stored locally in `data/client_identities/<username>`, encrypted with the account password. The server stores public identity keys in `data/user_identities.json`. Local chat history is encrypted under the account password in `data/chat_history/<username>/`. The account password travels only inside the encrypted client-server channel.

On first contact, the client automatically pins and trusts the first key it sees for a peer (trust on first use). Later changes to that key are rejected. This needs no fingerprint exchange, but it cannot detect a key substitution on first contact.

Account records are in `data/users.json`. Ciphertext inboxes persist in `data/mailboxes.json` until the recipient acknowledges them. Each inbox holds up to 100 pending messages; when full, new messages are rejected until some are acknowledged.

### Security Center

Open the shield icon from the chat screen. It has four tabs:

- **Overview** shows the server fingerprint and explains the protections used by the channel: key exchange, encryption, integrity, signatures, replay checks, and password hashing.
- **Network inspector** shows the application frames this client sent and received. Select a frame to inspect its fields and see whether a known password or message string appears in it. Background inbox checks are hidden by default. This is an application-level view, not a capture of all packets on the computer; Wireshark can be used separately on the loopback interface.
- **Self-test** runs ten checks against the message-protection code used by chat: correct decryption, plaintext absence on the wire, ciphertext and header tampering, replay, expiry, wrong key, valid and forged signatures, and key freshness. Green means the check passed; red needs investigation.
- **Key vault** generates an AES key, stores it encrypted under a passphrase, lists key metadata, and lets you revoke a selected key. It never displays secret key bytes.

### Demo accounts

Create demo accounts in the GUI with throwaway credentials. Do not use a password you reuse elsewhere, and do not write passwords or the server key-store passphrase into this file.

### Optional: the free-threaded build

Python 3.14's free-threaded build can run the threaded pipeline faster with the same code. It is optional; the default build works everywhere.

```bash
uv venv --python 3.14t .venv-ft       # note the 't' = free-threaded
source .venv-ft/bin/activate
pip install -r requirements.txt
python demo_member5.py
```

Recorded throughput for the 8-producer, 2,000-message benchmark was about 2,600 msg/s on standard CPython and about 7,300 msg/s on the free-threaded build. A later run on standard CPython 3.12.3 gave a median of about 4,300 msg/s with no message lost or duplicated. These figures come from different, partly undocumented machines and measure in-process queue and cryptography work, not network throughput, so treat them as indicative only.

## How it works

- **Messages:** client-server traffic uses the AES-EAX session channel. Direct messages use a fresh AES key wrapped with the recipient's RSA-OAEP public key, and the envelope is signed with the sender's RSA-PSS signing key. The receiver verifies the signature and decrypts locally; the server only relays the envelope. The SHA-256 digest of the plaintext travels inside the encrypted payload and is checked after decryption.
- **Secure channel:** the client pins the server's RSA key and sends an AES session key wrapped with it. The server adds a fresh nonce to each handshake; the wrapped key and every encrypted frame are bound to that nonce, so captured key exchanges or frames cannot be replayed in a later connection. All later traffic, including passwords, is encrypted. Channel counters reject replayed frames, and server replies are signed. The server loads its persistent RSA key from the encrypted key store on startup, so its fingerprint survives restarts.
- **Concurrent pipeline:** plaintext moves through `plaintext_queue` → `EncryptionWorker` → `ciphertext_queue` → `DecryptionWorker` → `decrypted_queue`, so cryptography runs on worker threads rather than the caller's thread. A tampered frame is reported on an error queue instead of stopping the worker. `ThreadedSecureClient` (`python main.py threaded`) bridges those queues to the TCP channel with writer and reader threads. Concurrent `request()` calls are serialized over the full send-and-receive exchange so each caller gets its own reply.
- **Key storage:** key material is sealed in AES-256-EAX containers under a key derived with PBKDF2-HMAC-SHA-256 (600,000 iterations), with per-blob keys derived by HKDF. User messaging private keys are kept in per-user local stores; only public keys go to the server. Only the metadata index is stored in the clear, so keys can be listed and revoked without the secret. Keys can be rotated, revoked, and expired, and a revoked key can never become active again.
- **Authentication:** salted password hashes only, a 60-second lockout after 5 failed logins, and the same error for unknown users and wrong passwords.
- **Sessions:** random 256-bit tokens stored only as hashes, with a 15-minute idle timeout, a one-hour maximum lifetime, and logout.

The interactive client supports `/send <username> <message>`, `/inbox`, `/identity`, and `/peer <username>`.

## Layout

```
main.py                         demo / server / client / threaded / gui
gui.py                          Tkinter GUI and Security Center
demo_member5.py                 concurrent messaging + key storage demo
.python-version                 pinned interpreter (3.14)
config/settings.py              shared constants
src/cryptography/               symmetric, asymmetric, hashing
src/key_management/             key_generator, key_exchange, key_storage, user_identity
src/authentication/             user_auth, password_manager, session_manager, identity_directory
src/communication/              message_handler, secure_channel, secure_sender,
                                secure_receiver, pipeline_client
src/storage/                    chat_history
src/utils/                      serialization, validators
tests/                          test_symmetric, test_asymmetric, test_hashing,
                                test_key_management, test_authentication,
                                test_communication, test_chat_history
INTERFACES.md                   function signatures shared between modules
```

## Known limits

- The secure channel is a project-specific protocol over TCP, not TLS.
- The first connection trusts the server key on first use. The fingerprint is shown for manual checking. A later key change is refused.
- `python main.py server --ephemeral` generates a fresh server key per start; pinned clients then report "key changed" until their pin file (`data/known_server.pem`) is deleted. A wrong key-store passphrase makes the server refuse to start rather than silently create a new identity.
- The session key is wrapped with the server's long-term RSA key, so the channel has no forward secrecy. Direct messages use long-lived RSA identity keys and one-message AES keys, with no ratcheting.
- Client requests are authenticated by the session key and are not individually signed; server replies are signed. Direct messages are signed by the sender and verified by the recipient.
- Peer keys are trusted on first use, so a key substituted at first contact is not detected.
- A user's account password unlocks their local messaging private keys. A malicious server that captures a login password and later obtains that user's key-store files could unlock those keys.
- Users are stored in `data/users.json` (hashes only), with no external database. Routing, timing, and size metadata of queued messages are visible to the server.
- The key-store metadata index leaves lifecycle fields such as status and expiry unauthenticated, so local file tampering can alter them.
- The key store is tested against a local filesystem. Atomic replacement via `os.replace` is POSIX behaviour, and the `0600` file modes have no meaning on Windows.
- The threaded client serializes request/reply exchanges because the protocol has no request IDs.
- Throughput figures are single-machine, use an in-process load rather than real socket I/O, and should be reproduced before being compared across machines.
