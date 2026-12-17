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

**Latest test attempt:** `python -m pytest -q` could not collect tests in the
current environment (Python 3.12 instead of the project's 3.14 pin, missing
PyCryptodome, and access denied to existing `data/` key stores). This is not a
test failure count. Run it in the configured project environment before
submission. Unit tests cover direct-message recipient binding and offline
message age; the full two-account mailbox flow still needs an integration test.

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

The account password also unlocks that device's encrypted local messaging keys;
there is no second passphrase. Changing the account password is not supported
by this app and would require re-encrypting the local keys.

## GUI guide

Start the GUI with `python main.py gui`. It opens the login screen and tries to
connect to the configured server. The status near the top tells you whether the
secure channel is ready. Use **Server settings** to change the host or port, start
a local test server, or inspect the server-key fingerprint.

### Sign in and open a chat

Choose **Log in** for an existing account or **Create account** to register one.
After registration, the GUI logs in and opens the chat screen. To start a
conversation, type the other registered user's username in the left search box and
press Enter. Select a conversation to view it; inbox polling fetches available
messages automatically, and unread messages are marked in the chat list. Delivery
is not confirmed to the sender, and messages older than five minutes are rejected.

The server relays messages between users. Each client-server connection is encrypted
with the project's AES-EAX channel, and direct messages are separately encrypted for
the recipient before they reach the server. The server queues the encrypted envelope
and cannot read the message text. User private identity keys are stored locally in
`data/client_identities/<username>` encrypted using the account password; the
server stores public identity keys in `data/user_identities.json`.
The account password travels only inside the encrypted client-server channel. On first
contact, the client automatically pins and trusts the first peer key it sees
(trust on first use). Later changes to that key are rejected. This requires no
fingerprint exchange, but it cannot detect a key substitution on first contact.
This is a course-project design, not a
production messaging protocol. Account records remain
in `data/users.json`; ciphertext inboxes persist in `data/mailboxes.json` until
the client acknowledges processing them. Each inbox holds up to 100 messages.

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

Previously recorded baseline: 237 tests passed on 3.14.6+freethreaded under `-W error`.
The baseline predates the end-to-end delivery changes and does not validate that
path. See `docs/report-member5.md` for the measurements.

## How it works

- **Messages:** client-server traffic uses the AES-EAX session channel. Direct messages use a fresh AES key wrapped with the recipient's RSA-OAEP public key; the envelope is signed with the sender's RSA-PSS signing key. The receiver verifies the signature and decrypts locally, while the server only relays the envelope.
- **Secure channel:** the client pins the server's RSA key and sends an AES session key wrapped with it. The server adds a fresh nonce to each handshake; the wrapped key and every encrypted frame are bound to that nonce, preventing captured key exchanges or frames from being replayed in a later connection. All later traffic, including passwords, is encrypted. Channel counters reject replayed frames. The server loads its persistent RSA key from the encrypted key store on startup, so its fingerprint survives restarts and pinned clients reconnect without complaint.
- **Concurrent pipeline:** plaintext moves through `plaintext_queue` → `EncryptionWorker` → `ciphertext_queue` → `DecryptionWorker` → `decrypted_queue`, so the cryptography runs on worker threads rather than the caller's thread, and a tampered frame is reported on an error queue instead of stopping the worker. `ThreadedSecureClient` (`python main.py threaded`, and section 4 of the demo) bridges those queues to Member 4's TCP channel with writer/reader threads. Concurrent `request()` calls are serialized over the full send-and-receive exchange so each caller gets its own reply.
- **Key storage:** key material is sealed in AES-256-EAX containers under a key derived with PBKDF2-HMAC-SHA256 (600 000 iterations). User messaging private keys are kept in per-user local stores; only public keys go to the server. Only the metadata index is stored in the clear, so keys can be listed and revoked without the secret. Keys rotate, revoke and expire, and a revoked key can never be returned to active.
- **Authentication:** salted password hashes only, a lockout after repeated failures, and identical errors for unknown users and wrong passwords.
- **Sessions:** random 256-bit tokens stored only as hashes, with an idle timeout, a maximum lifetime, and logout.

The interactive client supports `/send <username> <message>`, `/inbox`,
`/identity`, and `/peer <username>`. Peer keys are pinned and trusted
automatically on first use; no manual fingerprint step is needed. The first key
may still have been substituted by an attacker.
The account password protects the local messaging private keys and is sent only
inside the encrypted client-server session. Legacy keys from the earlier
`data/user_keys` location are migrated on first use. If keys were created by the
intermediate build under a separate local passphrase, preserve that store and
re-encrypt it with the account password before switching to this build.
The server persists queued ciphertext in `data/mailboxes.json`; clients remove
messages only after processing them, and duplicate direct-message counters are
rejected across restarts. Direct messages do not expire by timestamp, so offline
recipients can receive older queued messages. The server inbox is limited to
100 pending messages per user. The sender sees success when the relay queues a
message; the application does not send a separate delivery receipt.

## Layout

```
main.py                         demo / server / client / threaded
demo_member5.py                 concurrent messaging + key storage demo
.python-version                 pinned interpreter (3.14)
config/settings.py              shared constants
src/communication/              message_handler.py, secure_channel.py,
                                secure_sender.py, secure_receiver.py,
                                pipeline_client.py
src/authentication/             user_auth.py, identity_directory.py, session_manager.py
src/utils/                      serialization.py, validators.py
src/cryptography/               symmetric, asymmetric, hashing
src/key_management/             key_generator, key_exchange, key_storage, user_identity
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
- Client/server requests are authenticated by the session key and are not individually signed; server replies are signed. Direct user messages are separately signed by the sender and verified by the recipient.
- A user's account password unlocks their local messaging private keys. A malicious server that captures a login password and later obtains that user's encrypted key-store files could unlock those keys; encryption of the local files does not protect against that combined compromise.
- Users are stored in `data/users.json` (hashes only), with no external database.
- The key store is tested against a local filesystem; atomic replacement via `os.replace` is POSIX behaviour, and the `0600` mode bits have no meaning on Windows.
- Throughput figures in the report are single-machine and use an in-process load, not real socket I/O.
