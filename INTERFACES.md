# Interface Contract (owner: Member 4)

Everyone codes against these signatures. 
All binary values are `bytes`; keys are PEM `bytes`. Run everything from the project root
(`python main.py demo`, `python -m pytest`).

## Member 1 - Block cipher + key generation
`src/cryptography/symmetric.py`
```python
encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes, bytes]   # (nonce, ciphertext, tag)
decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes  # ValueError if tag fails
```
`src/key_management/key_generator.py`
```python
generate_aes_key(size: int = 32) -> bytes        # 16, 24 or 32
```
Rules: a NEW cipher object per call (an EAX object can encrypt only once); `aad` is authenticated, not encrypted.

## Member 2 - RSA + key exchange
`src/cryptography/asymmetric.py`
```python
generate_rsa_keypair(bits: int = 2048) -> tuple[bytes, bytes]     # (private_pem, public_pem)
rsa_sign(private_pem: bytes, data: bytes) -> bytes                # RSA-PSS / SHA-256
rsa_verify(public_pem: bytes, data: bytes, signature: bytes) -> bool   # never raises on a bad signature
```
`src/key_management/key_exchange.py`
```python
wrap_key(aes_key: bytes, public_pem: bytes) -> bytes              # RSA-OAEP / SHA-256
unwrap_key(blob: bytes, private_pem: bytes) -> bytes              # ValueError if it cannot be decrypted
```

## Member 3 - Hashing + password hashing
`src/cryptography/hashing.py`
```python
sha256_digest(data: bytes) -> bytes                                # 32 bytes
verify_digest(data: bytes, digest: bytes) -> bool                  # constant-time compare
```
`src/authentication/password_manager.py`
```python
hash_password(password: str) -> str                                # salted, slow KDF (PBKDF2/bcrypt/scrypt/Argon2); self-describing string
verify_password(password: str, stored: str) -> bool                # never raises on malformed `stored`
```

## Member 5 - Key storage + workers
`EncryptionWorker` from the project skeleton must create a **fresh cipher per message** and put
`(nonce, ciphertext, tag)` on the output queue (the skeleton drops the nonce and reuses one
EAX object, so the second message fails and nothing can be decrypted).
`key_storage.py`: private keys must be stored encrypted (passphrase-derived key), never raw.
Suggested API: `save_private_key(name, private_pem, passphrase)` / `load_private_key(name, passphrase) -> bytes`.

## Member 4 - what the others can call
```python
# src/communication/message_handler.py
build_message(plaintext, *, sender, counter=0, session_key=None, recipient_public_pem=None,
              sender_private_pem=None) -> bytes
open_message(data, *, expected_sender=None, session_key=None, recipient_private_pem=None,
             sender_public_pem=None, expected_counter=None, check_freshness=True) -> Message(...)
             # raises MessageError for ANY failure; check_freshness=False is for stored E2EE mail
inspect_envelope(data, *, sender_public_pem=None) -> EnvelopeHeader(sender, counter, timestamp,
             wrapped_key_len, has_signature)   # header only, no decryption; signature required if key given
# src/authentication/user_auth.py
UserAuth(sessions, store_path=None).register(u, p) / .login(u, p) -> token / .logout(token) / .has_user(u)
# src/authentication/session_manager.py
SessionManager().create(u) -> token / .validate(token) -> username | None / .invalidate(token)
# src/communication/secure_channel.py
SecureServer(auth, sessions, host, port).start()      SecureClient(host, port, pin_path).connect()
SecureClient.register(u, p, public_key=None)          # publishes the E2EE public key if given / identity set
SecureClient.list_users() -> [{username, has_key}]    # authenticated directory listing
SecureClient.set_identity(ClientIdentity)             # local E2EE identity; private key never sent
SecureClient.trust_peer(username, public_pem)         # pin expected peer fingerprint (fails closed)
SecureClient.forget_peer(username) -> bool            # remove a pin; next key must be re-confirmed
SecureClient.fetch_peer_key(username, confirm=None)   # server key; confirm(u, fingerprint)->bool pins on first use
SecureClient.send_encrypted(recipient, text, confirm=None) -> dict  # inner hybrid envelope, opaque to the server
SecureClient.receive_encrypted(confirm=None) -> [ReceivedMessage]   # decrypts mailbox envelopes locally
# SecureClient(..., trusted_peers_dir=dir): pins persist per username as <dir>/<username>.json
# src/communication/secure_messaging.py
ClientIdentity.generate(username) / .from_private_key(username, pem)   # .username/.private_pem/.public_pem/.fingerprint
PublicKeyDirectory.publish(username, pem) / .get(username)             # server-side, immutable binding
PeerTrustStore(path=None).pin(...) / .require(...) / .remove(u)        # client fingerprint pins, optional JSON persistence
OpaqueInbox.append(...) / .drain(user) / .peek(user)                   # server mailbox of ciphertext only
build_e2ee_envelope(identity, recipient_pem, text, *, counter) / open_e2ee_envelope(...)
ReplayGuard.check/record(sender, counter, envelope)                    # stored-message replay defense
```

## Message envelope (JSON, binary fields base64)
`v, sender, counter, ts, wrapped_key, nonce, tag, ciphertext, signature`
* Encrypted payload = `SHA-256(plaintext) || plaintext` (digest hidden inside the ciphertext).
* EAX associated data = `{"v","sender","counter","ts"}` (canonical JSON) - tampering with the header breaks the tag.
* Signature (optional) = RSA-PSS over length-prefixed `aad, wrapped_key, nonce, tag, ciphertext`.
* Hybrid mode: new AES key per message, wrapped for the recipient. Session mode: `wrapped_key` is empty.

## Secure channel handshake
1. client -> `{"type":"hello"}`  2. server -> `{"type":"server_hello","public_key":PEM}` (client pins it, TOFU)
3. client -> `{"type":"key_exchange","wrapped_key":RSA-OAEP(AES session key)}`
4. every later frame is a session-mode envelope; client sender=`client`, server sender=`server` (signed);
   strict per-direction counters; requests: register, login, whoami, users, echo, logout.

## End-to-end encrypted messaging (nested inside the secure channel)
```
register (optional "public_key" PEM)  -> server binds it to the username, immutably; private key never sent
{"action":"public_key","username":u}  -> {"public_key":PEM,"fingerprint":hex}   (client verifies its local pin;
   if unpinned, confirm-on-first-use shows the fingerprint for visual comparison with the peer's own client)
{"action":"send","to":u,"envelope":base64(inner hybrid envelope)}
{"action":"inbox"}                    -> {"messages":[{id,sender,recipient,counter,timestamp,envelope}, ...]}
```
* The inner envelope is `build_message(..., sender=<username>, recipient_public_pem=<recipient>,
  sender_private_pem=<sender identity>)`: fresh AES key wrapped to the recipient, RSA-PSS signed.
* The server derives the sender from the session token, verifies the inner signature against the
  sender's registered public key, rejects session-mode (unwrapped) and replayed/expired envelopes,
  and stores only ciphertext. It cannot decrypt content: it does not hold the recipient private key.
* The recipient fetches its mailbox over its own session channel, verifies each envelope against the
  pinned sender key, unwraps/decrypts locally, and rejects counter/hash replays. Retrieval may be
  delayed, so freshness is checked at submission, not at retrieval.
* `echo` is *not* end-to-end: it demonstrates the server-readable transport channel.

## Files marked STUB 
`src/cryptography/symmetric.py`, `asymmetric.py`, `hashing.py`,
`src/key_management/key_generator.py`, `key_exchange.py`, `src/authentication/password_manager.py`
