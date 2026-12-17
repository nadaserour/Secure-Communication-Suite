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
wrap_session_key(aes_key: bytes, server_nonce: bytes, public_pem: bytes) -> bytes
unwrap_session_key(blob: bytes, server_nonce: bytes, private_pem: bytes) -> bytes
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
             sender_public_pem=None, expected_counter=None) -> Message(plaintext, sender, counter, timestamp)
             # raises MessageError for ANY failure
# src/authentication/user_auth.py
UserAuth(sessions, store_path=None).register(u, p) / .login(u, p) -> token / .logout(token)
# src/authentication/session_manager.py
SessionManager().create(u) -> token / .validate(token) -> username | None / .invalidate(token)
# src/communication/secure_channel.py
SecureServer(auth, sessions, host, port).start()      SecureClient(host, port, pin_path).connect()
SecureClient.register(username, account_password)
SecureClient.login(username, account_password)
SecureClient.send_message(recipient, text) -> encrypted and signed relay result
SecureClient.receive_messages() -> locally decrypted and verified messages
SecureClient.peer_fingerprint(username) / .identity_fingerprint() -> SHA-256 hex
SecureClient.identity_fingerprint() / .peer_fingerprint(username) -> SHA-256 hex
```

## Message envelope (JSON, binary fields base64)
`v, sender, counter, ts, wrapped_key, nonce, tag, ciphertext, signature`
* Encrypted payload = `SHA-256(plaintext) || plaintext` (digest hidden inside the ciphertext).
* EAX associated data = `{"v","sender","counter","ts"}` plus the session nonce for channel traffic (canonical JSON) - tampering with the header or using another session breaks the tag.
* Signature (optional) = RSA-PSS over length-prefixed `aad, wrapped_key, nonce, tag, ciphertext`.
* Hybrid mode: new AES key per message, wrapped for the recipient. Session mode: `wrapped_key` is empty.

## Secure channel handshake
1. client -> `{"type":"hello"}`  2. server -> `{"type":"server_hello","public_key":PEM,"server_nonce":base64}` (client pins the key, TOFU)
3. client -> `{"type":"key_exchange","wrapped_key":RSA-OAEP(server nonce || AES session key)}`; the server checks the nonce and every encrypted frame authenticates it.
4. every later frame is a session-mode envelope; client sender=`client`, server sender=`server` (signed);
   strict per-direction counters; requests: register, login, whoami, echo, get_identity,
   publish_identity, send_message, receive_messages, ack_messages, logout. Clients encrypt direct
   message envelopes for recipients and sign them; the server persists opaque
   envelopes in per-user inboxes until acknowledged. Private user identity keys are stored in
   the local encrypted key store under the account password, which is sent only over the
   encrypted client-server channel.
   Persistent per-peer counters reject direct-message replay across restarts. Peer
   keys are pinned and trusted automatically on first use (TOFU); later key changes
   are rejected. A substituted key on first contact cannot be detected by this flow.

## Files marked STUB 
`src/cryptography/symmetric.py`, `asymmetric.py`, `hashing.py`,
`src/key_management/key_generator.py`, `key_exchange.py`, `src/authentication/password_manager.py`
