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

**258 tests pass, with no skips.**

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
python demo_member5.py       # concurrent messaging + key storage demo
```
Run commands from the project root.

**Two interactive end-to-end clients.** Start the server (terminal 1), then run
`python main.py client` in terminal 2 as `alice` and terminal 3 as `bob`
(`r` to register, then `l` to log in). Each client prints its own E2EE
fingerprint. No copy-pasting needed: the first time Alice sends, her client
fetches Bob's key from the server, shows its fingerprint, and asks her to
confirm it matches the fingerprint on Bob's screen (type `y`); Bob's first
`/inbox` does the same in reverse. Confirmed pins persist in
`data/trusted_peers/<username>.json`, and later key changes are rejected.

```text
# alice's terminal                 # bob's terminal
/send bob Meet at 10:00            /inbox
> compare fingerprints, type y     > compare fingerprints, type y
```

`bob` then sees `[alice] Meet at 10:00`. Type `/users` in either client to list
registered usernames (users without an E2EE key are marked). Manual pre-pinning with
`/trust <user> <fingerprint>` is still available, and `/forget <user>` removes
a pin. Plain text still goes through `echo` (server-readable); only `/send` is
end-to-end. Interactive identities live only in each client process, so keep
both terminals open while messaging.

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
- **End-to-end messaging (section 5 of the demo):** a second envelope is nested inside the channel. Alice seals her message with a fresh AES key wrapped to **Bob's** RSA public key and signs it with her own private key; the server authenticates her session, verifies that signature against her registered public key, and routes the opaque envelope into Bob's mailbox. The server never holds Bob's private key, so it cannot read the content—it sees only sender, recipient, timing, and size. Clients verify peer public keys against locally pinned fingerprints and fail closed if a fetched key changes, so the server cannot substitute a key after the first confirmed exchange (interactive clients confirm-on-first-use by comparing the server-presented fingerprint with the peer's own client; the library API defaults to pre-pinned keys only). `echo` remains the demonstration of the (server-readable) transport channel; `send`/`inbox` are the end-to-end ones.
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
                                pipeline_client.py, secure_messaging.py
src/authentication/             user_auth.py, session_manager.py (+ password_manager)
src/utils/                      serialization.py, validators.py
src/cryptography/               symmetric, asymmetric, hashing
src/key_management/             key_generator, key_exchange, key_storage
tests/                          test_symmetric, test_asymmetric, test_hashing,
                                test_key_management, test_authentication,
                                test_communication, test_e2ee_messaging
INTERFACES.md                   function signatures every member codes against
report/                         final report: report.tex (all five chapters) -> report.docx
docs/                           design documents, report drafts and slides
```

## Known limits

- The server loads its RSA key from the encrypted key store (`data/keys`), so its fingerprint is stable across restarts. `python main.py server --ephemeral` restores the old behaviour (a fresh key per start) for throwaway runs — a pinned client will then report "key changed" until its pin is deleted (`data/known_server.pem`). A wrong store passphrase makes the server refuse to start rather than silently adopt a new identity.
- The first connection trusts the server key on first use. The fingerprint is shown for manual checking.
- Ordinary channel requests (`echo`, `whoami`, …) are authenticated by the session key. `echo` is therefore readable by the server by design. End-to-end messages (`send`) are additionally sealed to the recipient and signed by the sender; the server verifies the signature but cannot decrypt them.
- The end-to-end demo is deliberately focused: client identities, the server public-key directory, mailboxes, send counters, and replay state are in memory, so they do not survive a restart, and there is no key rotation or revocation for user keys. Peer fingerprints are pinned locally (persisted only as fingerprints in `data/trusted_peers/`); the library fails closed without a pin, while interactive confirm-on-first-use is exactly as strong as the user's fingerprint comparison—pressing `y` without comparing re-opens first-fetch substitution. The demo provisions pins directly. Routing metadata (who sends to whom, when, how large) is visible to the server, a malicious server can still drop or delay mail, and stored messages have no forward secrecy.
- Users are stored in `data/users.json` (hashes only), with no external database.
- The key store is tested against a local filesystem; atomic replacement via `os.replace` is POSIX behaviour, and the `0600` mode bits have no meaning on Windows.
- Throughput figures in the report are single-machine and use an in-process load, not real socket I/O.
