# Secure Communication Suite

A Python suite that secures communication with AES, RSA, SHA-256, password-based authentication and sessions, and demonstrates it with an encrypted TCP service.

## Status

| Area | Owner | Status |
|---|---|---|
| Message format (hybrid encryption), login, sessions | Member 4 | Done |
| Secure TCP service, `main.py`, validators, serialization, settings | Member 4 | Done |
| Interface contract (`INTERFACES.md`) | Member 4 | Done |
| AES module, key generation | Member 1 | Implemented to `INTERFACES.md` — **awaiting owner review** |
| RSA, signing, key wrapping | Member 2 | Implemented to `INTERFACES.md` — **awaiting owner review** |
| SHA-256, password hashing | Member 3 | Implemented to `INTERFACES.md` — **awaiting owner review** |
| Key storage, threaded workers | Member 5 | Done, 93 tests |

**213 tests pass, with no skips.**

The six modules owned by Members 1 to 3 were written to the signatures in `INTERFACES.md` so the suite could be integrated and demonstrated end to end. They are provisional: their owners should review them and replace them with their own implementations.

## Quick start

```bash
pip install -r requirements.txt
python -m pytest -q          # run the tests
python main.py demo          # self-contained walkthrough
python main.py server        # terminal 1: run the service
python main.py client        # terminal 2: register, log in, send encrypted text
python demo_member5.py       # concurrent messaging + key storage demo
```
Run commands from the project root.

## How it works

- **Messages:** AES-256-EAX encrypts `SHA-256(plaintext) || plaintext`. The key is wrapped with RSA-OAEP, or a session key is used instead. Header fields are authenticated, and an optional RSA-PSS signature covers the whole message.
- **Secure channel:** the client pins the server's RSA key and sends an AES session key wrapped with it. All later traffic, including passwords, is encrypted. Counters and timestamps block replays, and tampered frames are dropped silently.
- **Concurrent pipeline:** plaintext moves through `plaintext_queue` → `EncryptionWorker` → `ciphertext_queue` → `DecryptionWorker` → `decrypted_queue`. The application never blocks on the cryptography, and a tampered frame is reported on an error queue instead of stopping the worker.
- **Key storage:** key material is sealed in AES-256-EAX containers under a key derived with PBKDF2-HMAC-SHA256 (600 000 iterations). Only the metadata index is stored in the clear, so keys can be listed and revoked without the secret. Keys rotate, revoke and expire, and a revoked key can never be returned to active.
- **Authentication:** salted password hashes only, a lockout after repeated failures, and identical errors for unknown users and wrong passwords.
- **Sessions:** random 256-bit tokens stored only as hashes, with an idle timeout, a maximum lifetime, and logout.

## Layout

```
main.py                         demo / server / client
demo_member5.py                 concurrent messaging + key storage demo
config/settings.py              shared constants
src/communication/              message_handler.py, secure_channel.py,
                                secure_sender.py, secure_receiver.py
src/authentication/             user_auth.py, session_manager.py (+ password_manager)
src/utils/                      serialization.py, validators.py
src/cryptography/               symmetric, asymmetric, hashing
src/key_management/             key_generator, key_exchange, key_storage
tests/                          test_symmetric, test_asymmetric, test_hashing,
                                test_key_management, test_authentication,
                                test_communication
INTERFACES.md                   function signatures every member codes against
docs/                           design documents and report sections (local only)
```

## Known limits

- The server RSA key is generated on each start, so a client that pinned the old key will report "key changed" after a restart (delete `data/known_server.pem`). The key store can persist it encrypted; wiring `SecureServer` to the store is the remaining step.
- The first connection trusts the server key on first use. The fingerprint is shown for manual checking.
- Client messages are authenticated by the session key and are not individually signed. Server replies are signed.
- Users are stored in `data/users.json` (hashes only), with no external database.
- The key store is tested against a local filesystem; atomic replacement via `os.replace` is POSIX behaviour, and the `0600` mode bits have no meaning on Windows.
- Throughput figures in the report are single-machine and use an in-process load, not real socket I/O.
