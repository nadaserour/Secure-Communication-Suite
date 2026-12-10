# Secure Communication Suite so far

A Python suite that secures communication with AES, RSA, SHA-256, password-based authentication and sessions, and demonstrates it with an encrypted TCP service.

## Status

| Area | Owner | Status |
|---|---|---|
| Message format (hybrid encryption), login, sessions | Member 4 | Done, 66 tests |
| Secure TCP service, `main.py`, validators, serialization, settings | Member 4 | Done |
| Interface contract (`INTERFACES.md`) | Member 4 | Done |
| AES module, key generation | Member 1 | Pending |
| RSA, signing, key wrapping | Member 2 | Pending |
| SHA-256, password hashing | Member 3 | Pending |
| Key storage, threaded workers | Member 5 | Pending |

Until Members 1 to 3 are merged, the six modules they own are temporary stubs marked `STUB` at the top. They match `INTERFACES.md` and are replaced by the owners' real files.

## Quick start

```bash
pip install -r requirements.txt
python -m pytest -q          # run the tests
python main.py demo          # self-contained walkthrough
python main.py server        # terminal 1: run the service
python main.py client        # terminal 2: register, log in, send encrypted text
```
Run commands from the project root.

## How it works

- **Messages:** AES-256-EAX encrypts `SHA-256(plaintext) || plaintext`. The key is wrapped with RSA-OAEP, or a session key is used instead. Header fields are authenticated, and an optional RSA-PSS signature covers the whole message.
- **Secure channel:** the client pins the server's RSA key and sends an AES session key wrapped with it. All later traffic, including passwords, is encrypted. Counters and timestamps block replays, and tampered frames are dropped silently.
- **Authentication:** salted password hashes only, a lockout after repeated failures, and identical errors for unknown users and wrong passwords.
- **Sessions:** random 256-bit tokens stored only as hashes, with an idle timeout, a maximum lifetime, and logout.

## Layout

```
main.py                         demo / server / client
config/settings.py              shared constants
src/communication/              message_handler.py, secure_channel.py
src/authentication/             user_auth.py, session_manager.py (+ password_manager)
src/utils/                      serialization.py, validators.py
src/cryptography/               symmetric, asymmetric, hashing (other members)
src/key_management/             key_generator, key_exchange (other members)
tests/                          test_authentication.py, test_communication.py
INTERFACES.md                   function signatures every member codes against
```

## Known limits

- The server RSA key is generated on each start, so a client that pinned the old key will report "key changed" after a restart (delete `data/known_server.pem`). Member 5's key storage will persist it encrypted.
- The first connection trusts the server key on first use. The fingerprint is shown for manual checking.
- Client messages are authenticated by the session key and are not individually signed. Server replies are signed.
- Users are stored in `data/users.json` (hashes only), with no external database.
