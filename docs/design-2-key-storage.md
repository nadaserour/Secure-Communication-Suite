# Design 2 — Secure Key Storage & Lifecycle

**Owner:** Member 5 (Concurrent Communication & Key Storage)
**Project:** Secure Communication Suite (CSE461) — Ain Shams University
**File owned:** `src/key_management/key_storage.py`
**Tests owned:** `tests/test_key_management.py`
**Status:** Drafted for team sign-off — Phase 3 deliverable
**Companion design:** Design 1 — Concurrent Communication Architecture (`secure_sender.py`, `secure_receiver.py`)

---

## 1. Purpose & scope

A persistent, encrypted key store that keeps cryptographic key material safe **at rest**, tracks the
full lifecycle of every key (active → rotated → revoked → deleted), and stays correct when several
threads read and write it at the same time.

**In scope**
- On-disk format: plaintext metadata index + encrypted key blobs
- Passphrase-derived and master-key protection (PBKDF2-HMAC-SHA256 + AES-256-EAX)
- CRUD + retrieval: `save_key`, `load_key`, `list_keys`, `delete_key`
- Lifecycle: `rotate_key`, `revoke_key`, expiry
- Thread safety, atomic writes, in-memory cache, audit log
- Integration seams with Design 1, Members 1/2/4

**Out of scope**
- Key generation — Member 1 (`key_generator.py`)
- Key exchange / RSA wrapping — Member 2 (`key_exchange.py`)
- Password hashing — Member 3 (`password_manager.py`)
- The threaded pipeline itself — Design 1

---

## 2. Baseline: current repository state

Verified against `communication` (commit `305f2cc`) and `origin/feature/auth-and-comm` (commit `5333239`).

| Finding | Detail | Impact |
|---|---|---|
| `key_storage.py` is empty (0 bytes) | — | Greenfield |
| `tests/testing_key_management.py` exists (0 bytes) | Filename typo — missing `t_` | Rename to `tests/test_key_management.py` per `plan.md` §1 |
| Members 1–3 modules are `STUB` (0 bytes) | `symmetric.py`, `asymmetric.py`, `hashing.py`, `key_generator.py`, `key_exchange.py`, `password_manager.py` | `key_storage.py` must **not** hard-depend on them at import time; implement crypto directly with pycryptodome and add equivalence tests once they land |
| Member 4's `config/settings.py` is not my file | Adding `KEY_STORE_DIR` there means a cross-team edit | Read it defensively: `getattr(settings, "KEY_STORE_DIR", "data/keys")`; request the constant from Member 4 |
| Team conventions in `user_auth.py` | `tmp` file + `os.replace()` for atomic writes; `json.dump(..., indent=2)`; `data/` directory; `os.makedirs(..., exist_ok=True)` | Mirror all of these so the two stores look like one codebase |
| Team convention in `session_manager.py` / `user_auth.py` | `threading.Lock` | `plan.md` §Phase 3 explicitly requires `threading.RLock()` for key storage — justified in §11 |
| **Direct integration request from Member 4** | `README.md`: *"The server RSA key is generated on each start, so a client that pinned the old key will report 'key changed' after a restart … **Member 5's key storage will persist it encrypted.**"* | This is a named deliverable — see §14.3 |
| `.gitignore` contains `docs/*` (uncommitted) | Hides this document and `plan.md`/`requirements.md` from the team | **Accepted:** `docs/` is intentionally local-only (owner decision, 11 Dec 2026) — documents are shared manually |

### 2.1 Interfaces this design codes against

```python
# Member 1 — src/cryptography/symmetric.py
encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes, bytes]   # (nonce, ciphertext, tag)
decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes  # ValueError if tag fails

# Member 1 — src/key_management/key_generator.py
generate_aes_key(size: int = 32) -> bytes

# Member 2 — src/key_management/key_exchange.py
wrap_key(aes_key: bytes, public_pem: bytes) -> bytes
unwrap_key(blob: bytes, private_pem: bytes) -> bytes

# Member 3 — src/authentication/password_manager.py
hash_password(password: str) -> str      # salted, slow KDF; self-describing
verify_password(password: str, stored: str) -> bool

# Member 4 — src/communication/message_handler.py
build_message(...) / open_message(...)   # consumes the key material this store protects

# Member 4 — src/authentication/user_auth.py
UserAuth(sessions, store_path=None).register(u, p) / .login(u, p) -> token / .logout(token)
```

`INTERFACES.md` requirement: *"private keys must be stored encrypted (passphrase-derived key),
never raw. Suggested API: `save_private_key(name, private_pem, passphrase)` /
`load_private_key(name, passphrase) -> bytes`."*

---

## 3. Threat model & security goals

| Asset | Adversary | Requirement |
|---|---|---|
| Private keys, AES session keys | Stolen laptop / backup / disk image | Never written in plaintext; unreadable without the passphrase |
| Key metadata | Disk reader | Availability of `list_keys` without a secret; integrity of the fields that authorise use |
| Application memory | Local attacker | Out of scope — plaintext keys must exist in RAM to encrypt. Cache size is bounded and configurable |
| Availability | Crashes mid-write | No torn index, no half-written blob |

**Security goals**
1. **G1 — Confidentiality at rest.** Key material is encrypted with AES-256-EAX under a key derived
   from a passphrase (PBKDF2-HMAC-SHA256) or supplied as a master key.
2. **G2 — Integrity.** The EAX tag detects blob tampering; AAD binding detects metadata tampering.
3. **G3 — No plaintext secrets on disk.** A test greps the whole store directory for the raw key bytes.
4. **G4 — Lifecycle enforcement.** Revoked and expired keys cannot be used, even if explicitly requested
   without the corresponding override flag.
5. **G5 — Crash safety.** Index and blob updates are atomic (`tmp` + `os.replace`).

**Explicit non-goals.** Defending against an attacker who can already execute code as this user, or
who has the passphrase. Index-level authentication of *mutable* fields (status, expiry) is a
documented Phase 4 hardening option (§16), not a Phase 3 requirement.

---

## 4. On-disk layout

```mermaid
flowchart TB
    subgraph store ["data/keys/  (mode 0700)"]
        IDX["keystore.json<br/>metadata index — no secret material"]
        B1["alice.session.1.blob<br/>encrypted AES key (old version)"]
        B2["alice.session.2.blob<br/>encrypted AES key (ACTIVE)"]
        B3["server.rsa.1.blob<br/>encrypted RSA private key"]
        PUB["server.rsa.pub<br/>plaintext public key (public by definition)"]
        AUD["audit.log<br/>append-only JSON lines"]
    end

    IDX --> B1
    IDX --> B2
    IDX --> B3
    IDX --> PUB
```

**Why two file kinds**

- The **index** holds only metadata — `key_id`, `owner`, `key_type`, `status`, `version`, timestamps,
  KDF parameters, blob filename, fingerprint. No secret bytes. It can be read, listed and audited
  without the passphrase, which `list_keys()` and the revocation workflow both require.
- The **blobs** hold the encrypted key material. One file per `(key_id, version)` so an old version
  survives a rotation and can still decrypt historical traffic.

**File permissions.** Directory `0700`, blob files `0600`, index `0600`, audit log `0600`. Set with
`os.open(..., O_CREAT | O_WRONLY, 0o600)` and an explicit `os.chmod` after `os.replace`, because
`os.replace` inherits the temp file's mode and umask can otherwise widen it.

**Path safety.** `key_id` is attacker-influenced in principle, so it is never used verbatim as a
path. A sanitiser maps it to `[A-Za-z0-9._-]`, rejects `.`/`..` and path separators, and appends a
short SHA-256 digest of the original id to guarantee uniqueness. Blob names are
`<slug>.<digest>.v<version>.blob`. `save_key("../evil", …)` raises `KeyStoreError`.

---

## 5. Blob format (encrypted key material)

```
offset  size  field
------  ----  ----------------------------------------------------------
     0     5  magic          b"SCSK1"
     5     1  salt_len       uint8 (16 for PBKDF2, 0 for master-key mode)
     6   salt  salt          salt_len bytes
   ...    16  nonce          AES-EAX nonce (fresh per write)
   ...     n  ciphertext     ciphertext_len bytes
   ...    16  tag            EAX authentication tag
```

The container is **self-describing**: a blob can be parsed without the index, and the index can be
read without opening any blob.

**Encryption.** AES-256-EAX via pycryptodome (`Crypto.Cipher.AES`), the same primitive and mode the
whole project uses, so `key_storage.py` stays consistent with `symmetric.py` and the wire format.

> `key_storage.py` implements this directly rather than importing `symmetric.encrypt`, because
> Members 1–3 are still stubs and `from src.cryptography import symmetric` currently yields an empty
> module. Test #14 pins byte-level equivalence with `symmetric.encrypt` once M1 lands; in production
> there is still exactly one implementation per job.

---

## 6. Metadata index format

`data/keys/keystore.json`:

```json
{
  "version": 1,
  "store_id": "6f1c…",
  "keys": {
    "alice.session": [
      {
        "key_id": "alice.session",
        "version": 2,
        "owner": "alice",
        "key_type": "AES",
        "status": "ACTIVE",
        "created_at": 1764570000.0,
        "expires_at": null,
        "rotated_at": 1764571000.0,
        "revoked_at": null,
        "revoke_reason": null,
        "previous_version": 1,
        "blob": "alice.session.2.blob",
        "salt": "…base64…",
        "iterations": 600000,
        "ciphertext_len": 32,
        "fingerprint": "…sha256 hex…",
        "public_pem": null
      }
    ]
  }
}
```

`"keys"` maps a **logical key id** to the list of its **versions**, oldest first. `version` increases
on every rotation; the newest `ACTIVE` version is what `load_key(key_id)` returns by default.

`"version": 1` at the top level is the **format version**. An unknown future value raises
`KeyStoreError` rather than being guessed at.

---

## 7. AAD binding — how metadata tampering is detected

AES-EAX authenticates its associated data alongside the ciphertext. The blob's AAD is the canonical
JSON of the key's **immutable identity**:

```json
{"created_at":1764570000.0,"key_id":"alice.session","key_type":"AES","owner":"alice","version":2}
```

Serialised with `json.dumps(obj, sort_keys=True, separators=(",", ":"))` so the byte string is
identical on every machine and in every Python version. (Member 4's `serialization.dumps` does **not**
sort keys, so it is not safe for this purpose — a local helper is used instead.)

**Immutable fields (in AAD):** `key_id`, `owner`, `key_type`, `version`, `created_at`.
Editing any of them in `keystore.json` makes decryption fail with an authentication error, because
the tag was computed over the original values.

**Mutable fields (not in AAD):** `status`, `expires_at`, `revoked_at`, `revoke_reason`,
`rotated_at`, `previous_version`. These *must* be mutable — rotation and revocation change them by
design, and the old blob has to keep decrypting.

**Residual risk.** An attacker who can edit the index could flip `status` from `REVOKED` back to
`ACTIVE`. They cannot recover the key material, but they could resurrect a revoked key. Mitigation
options, in order of preference:

1. **Recommended for Phase 3:** an application-level check — `load_key` refuses `REVOKED` records
   regardless of the stored status, and a revoked key's blob is purged by default (§10.3), so there
   is nothing left to resurrect.
2. **Phase 4 hardening:** an index-level HMAC over the whole index, keyed by a store secret file
   (`data/keys/.index_secret`, mode `0600`). Detects any index edit, including status flips. Costs one
   extra secret to manage.

---

## 8. Protector abstraction

Key protection is a strategy, so the store works with a passphrase *or* with a master key the
application already holds. The store owns the salt; the protector turns that salt plus its secret
into a 32-byte master key.

```python
class Protector:
    kind: str
    def master_key(self, store_salt: bytes) -> bytes: ...
    def protect(self, master: bytes, plaintext: bytes, *,
                aad: bytes, info: bytes, blob_salt: bytes) -> bytes: ...
    def unprotect(self, master: bytes, blob: bytes, *,
                  aad: bytes, info: bytes) -> bytes: ...   # raises KeyStoreError
```

**`PassphraseProtector(passphrase, *, iterations=600_000)`**
- Derives a 32-byte master key with `hashlib.pbkdf2_hmac("sha256", passphrase, store_salt, iterations)`.
- 600 000 iterations follows the OWASP recommendation for PBKDF2-HMAC-SHA256.
- The store-level salt lives in the index (a salt is not secret).
- Wrong passphrase ⇒ EAX tag mismatch ⇒ `InvalidPassphraseError`.

**`MasterKeyProtector(master_key: bytes)`**
- Uses the supplied 32 bytes directly as the master key; no KDF, no passphrase.
- For callers that already hold a master key (environment variable, OS keyring, key file).

Both produce the same blob container, so a store can be opened with either if the operator migrates
deliberately.

**Per-blob key derivation.** The master key is never used directly to encrypt. Each blob gets its
own salt and its own AES key:

```
blob_salt  = os.urandom(16)                       # stored in the blob header
blob_key   = HKDF-Expand(master, "scs-keyblob-v1|" + info + "|" + blob_salt, 32)
ciphertext = AES-256-EAX(blob_key, aad)           # fresh nonce per blob
```

`info` is `key_id|version`, so a blob key is bound to exactly one key version. This gives three
properties at once: the expensive KDF runs once per store, every blob has an independent key and
salt, and a leaked blob key does not compromise any other blob.

**Optional passphrase verifier.** When Member 3's `password_manager` is importable, the index can
store `hash_password(passphrase)` so a wrong passphrase is reported as
`InvalidPassphraseError` *before* any decryption is attempted, instead of surfacing as a generic
integrity failure. The module is optional: a `try/except ImportError` degrades gracefully while
M3 is still a stub.

---

## 9. Public API

```python
# src/key_management/key_storage.py

class KeyStoreError(Exception): ...
class KeyNotFoundError(KeyStoreError): ...
class KeyRevokedError(KeyStoreError): ...
class KeyExpiredError(KeyStoreError): ...
class InvalidPassphraseError(KeyStoreError): ...
class IntegrityError(KeyStoreError): ...
class DuplicateKeyError(KeyStoreError): ...


@dataclass(frozen=True)
class KeyRecord:
    key_id: str
    version: int
    owner: Optional[str]
    key_type: str            # "AES" | "RSA_PUBLIC" | "RSA_PRIVATE"
    status: str              # "ACTIVE" | "ROTATED" | "REVOKED"
    created_at: float
    expires_at: Optional[float]
    rotated_at: Optional[float]
    revoked_at: Optional[float]
    revoke_reason: Optional[str]
    previous_version: Optional[int]
    fingerprint: str
    blob: Optional[str]
    public_pem: Optional[str]


class KeyStorage:
    def __init__(self, store_dir: str = DEFAULT_STORE_DIR, *,
                 protector: Optional[Protector] = None,
                 cache_size: int = 32,
                 clock: Callable[[], float] = time.time): ...

    # --- CRUD / retrieval -------------------------------------------------
    def save_key(self, key_id: str, key_bytes: bytes, key_type: str, *,
                 owner: Optional[str] = None,
                 expires_at: Optional[float] = None,
                 metadata: Optional[dict] = None) -> KeyRecord: ...
    def load_key(self, key_id: str, *,
                 version: Optional[int] = None,
                 allow_revoked: bool = False,
                 allow_rotated: bool = False) -> bytes: ...
    def list_keys(self, owner: Optional[str] = None, *,
                  active_only: bool = True,
                  key_type: Optional[str] = None) -> list[KeyRecord]: ...
    def get_record(self, key_id: str, *,
                   version: Optional[int] = None) -> KeyRecord: ...
    def delete_key(self, key_id: str, *,
                   version: Optional[int] = None,
                   purge_material: bool = True) -> bool: ...

    # --- lifecycle --------------------------------------------------------
    def rotate_key(self, key_id: str, new_key_bytes: bytes, *,
                   expires_at: Optional[float] = None) -> KeyRecord: ...
    def revoke_key(self, key_id: str, reason: str, *,
                   purge_material: bool = True) -> KeyRecord: ...
    def unexpire_key(self, key_id: str, expires_at: Optional[float]) -> KeyRecord: ...  # optional

    # --- maintenance ------------------------------------------------------
    def prune_orphans(self) -> int: ...   # delete blobs with no index entry
    def audit_log(self, limit: int = 50) -> list[dict]: ...
```

**Module-level convenience wrappers** — exactly the shape `INTERFACES.md` suggests:

```python
def save_private_key(name: str, private_pem: bytes, passphrase: str, *,
                     store_dir: str = DEFAULT_STORE_DIR,
                     owner: Optional[str] = None) -> None: ...
def load_private_key(name: str, passphrase: str, *,
                     store_dir: str = DEFAULT_STORE_DIR) -> bytes: ...
def save_public_key(name: str, public_pem: bytes, *,
                    store_dir: str = DEFAULT_STORE_DIR,
                    owner: Optional[str] = None) -> None: ...
def load_public_key(name: str, *,
                    store_dir: str = DEFAULT_STORE_DIR) -> bytes: ...
```

**Public keys are stored in plaintext** in the index (`public_pem`), because an RSA public key is
public by definition and is needed for handshakes and key pinning without any secret. Every other
key type is encrypted. This is the only intentional plaintext exception and it is labelled in the
record.

---

## 10. Lifecycle semantics

```mermaid
stateDiagram-v2
    [*] --> ACTIVE : save_key()
    ACTIVE --> ROTATED : rotate_key(new_key)
    ACTIVE --> REVOKED : revoke_key(reason)
    ROTATED --> REVOKED : revoke_key(reason)
    ROTATED --> [*] : delete_key()
    ACTIVE --> [*] : delete_key()
    REVOKED --> [*] : delete_key()
```

### 10.1 `save_key(key_id, key_bytes, key_type, ...)`

- Validates `key_bytes` is non-empty `bytes` and `key_type` is one of `AES`, `RSA_PUBLIC`,
  `RSA_PRIVATE`.
- If `key_id` already has **any** version — active, rotated or revoked → `DuplicateKeyError`.
  A retired key id can never return to `ACTIVE`; re-keying means choosing a new key id. Use
  `rotate_key` to replace the material of a live key.
- Version `1` for a fresh key id; the record is `ACTIVE`.
- `RSA_PUBLIC` → material stored as `public_pem` in the index, no blob file.
- Everything else → encrypted blob written first, then the index updated (see §12).

### 10.2 `rotate_key(key_id, new_key_bytes, ...)`

- The current `ACTIVE` version becomes `ROTATED`; its blob is **retained** so historical messages
  can still be decrypted.
- A new version (`old + 1`) is created with status `ACTIVE`, `previous_version = old`, and
  `rotated_at = now`.
- The new version's `expires_at` defaults to the old version's expiry; pass `expires_at=None`
  explicitly to clear it, since a rotation is the natural moment to reset it.
- The in-memory cache entry for the old version is evicted (§11.3).
- Returns the new `KeyRecord`.

### 10.3 `revoke_key(key_id, reason, *, purge_material=True)`

- The record becomes `REVOKED` with `revoked_at` and `revoke_reason`.
- **Default `purge_material=True`** → the encrypted blob is deleted, so the key material is gone and
  cannot be recovered even by someone with the passphrase. The metadata tombstone survives for audit.
- `purge_material=False` → the blob is retained for forensics, but `load_key` still refuses it unless
  `allow_revoked=True` is passed explicitly.
- A revoked key can never become `ACTIVE` again. Re-keying means saving a **new** key id.
- Revoking an already-revoked key is idempotent and does not overwrite the original reason/timestamp.

### 10.4 Expiry

- `expires_at` is epoch seconds. `load_key` raises `KeyExpiredError` when `now >= expires_at`.
- `list_keys(active_only=True)` treats an expired key as not active and hides it.
- Expired keys are **not** purged automatically — they are still needed to decrypt historical traffic.
  `prune_orphans()` does not remove them either.

### 10.5 `delete_key(key_id, *, version=None, purge_material=True)`

- With `version=None`, deletes **all** versions of the key id and their blobs.
- With an explicit `version`, deletes just that version.
- Removes the index entry and the blob file; writes an audit entry.

---

## 11. Thread safety

### 11.1 The lock

`self._lock = threading.RLock()` guards the index, every file operation and the cache.

**Why `RLock` and not `Lock`** — `plan.md` §Phase 3 specifies `RLock`, and there is a concrete
reason: `rotate_key` calls `save_key` internally while already holding the lock. A plain `Lock`
would deadlock on that re-entry. `RLock` also allows `load_key` to call the cache helper, which
re-acquires the same lock.

The team's `user_auth.py` and `session_manager.py` use a plain `Lock`; that is fine there because
they have no re-entrant call paths. This is a deliberate, explainable difference.

### 11.2 Lock granularity

The lock is held across file I/O. This serialises concurrent readers of the store, but key blobs are
tiny (32 bytes for AES, ~1.7 KB for an RSA PEM), so the critical section is microseconds. The
alternative — releasing the lock during I/O — would reintroduce torn-read races. Correctness wins.

### 11.3 The cache

- `OrderedDict` LRU, default `cache_size=32`, guarded by the same lock.
- Maps `(key_id, version)` → plaintext key bytes.
- `cache_size=0` disables it entirely.
- Evicted on `rotate_key` (old version), `revoke_key` (that version) and `delete_key`.
- **Security note:** the cache holds plaintext keys in process memory. That is unavoidable for
  encrypting, but the cache is bounded and can be disabled.

### 11.4 Why the cache exists

Design 1's `key_provider()` callable is invoked **per message**, so a rotation takes effect on the
next message without restarting a worker. Without a cache, every single message would run a
600 000-iteration PBKDF2 — roughly 0.3 s per message. The cache turns that into a dictionary lookup.
The passphrase is therefore derived **once per protector instance**, not once per key.

### 11.5 The passphrase is derived once

`PassphraseProtector` derives the store's 32-byte master key **once**, at construction time, from
the passphrase and the store-level salt. Every blob then derives its own AES key from that master
with HKDF-Expand (§8) — a microsecond operation — and seals itself with a fresh nonce.

> **Design decision:** one store-level derived key (derived once) rather than one PBKDF2
> derivation per key. This is what makes the per-message hot path viable (§11.4) and it keeps the
> design teachable: *derive once, encrypt many, authenticate each blob with its own nonce and AAD*.
> HKDF-Expand on top restores per-blob key independence, which a shared key would have thrown away.

---

## 12. Atomicity & crash safety

Both the index and every blob are written the same way, mirroring `user_auth.py`:

```python
tmp = path + ".tmp"
with open(tmp, "wb") as f:
    f.write(data)
    f.flush()
    os.fsync(f.fileno())      # durable before the rename
os.replace(tmp, path)         # atomic on POSIX and Windows
```

**Ordering for `save_key`:** write and fsync the **blob first**, then update the index. If the
process dies between the two, the index simply does not reference the blob — `prune_orphans()`
removes it. The reverse order would leave the index pointing at a missing blob.

**Index integrity checks on load**
- Top-level `"version"` must be `1` → otherwise `KeyStoreError`.
- Every referenced blob must exist → otherwise `IntegrityError`.
- Blob header salt must match the index record's declared salt → otherwise `IntegrityError`.
- Blob AAD must match the record's immutable fields → otherwise `IntegrityError`.
- The recovered material must match the record's SHA-256 fingerprint → otherwise `IntegrityError`.

**The index is held in memory.** `KeyStorage` loads `keystore.json` once and keeps it in memory,
so an external edit to the file is detected the next time the store is opened, not while it is
running. This is the right trade-off: re-reading the index on every `load_key` would serialise all
readers on disk I/O for no real gain, since the file is only writable by the same user anyway.

---

## 13. Audit log

`data/keys/audit.log`, append-only JSON lines:

```json
{"ts": 1764570000.0, "event": "save",    "key_id": "alice.session", "version": 1, "owner": "alice"}
{"ts": 1764571000.0, "event": "rotate",  "key_id": "alice.session", "version": 2, "owner": "alice"}
{"ts": 1764572000.0, "event": "revoke",  "key_id": "server.rsa",    "version": 1, "reason": "suspected compromise"}
{"ts": 1764572500.0, "event": "load_fail","key_id": "alice.session", "version": 1, "reason": "integrity"}
```

Events: `save`, `rotate`, `revoke`, `delete`, `load_fail`. `load_fail` is written for authentication
failures only (wrong passphrase or tampering) — it never records the attempted material.

The log is a demo and report asset: it makes the rotation and revocation story visible in the
presentation.

---

## 14. Integration points

### 14.1 With Design 1 (`secure_sender.py` / `secure_receiver.py`)

```python
store = KeyStorage(protector=PassphraseProtector(passphrase))
sender = SecureSender(encrypt=envelope_codec(
    sender="alice", counter=counter,
    key_provider=lambda: store.load_key("alice.session"),   # called per message
    recipient_public_pem=store.load_public_key("bob.rsa")))
```

Because `key_provider` is a callable evaluated per message, **rotation takes effect on the next
message with no worker restart**. The cache is invalidated by `rotate_key`, so the worker never uses
a stale key.

### 14.2 With Member 1 / Member 2

- `key_generator.generate_aes_key(32)` produces the material passed to `save_key(..., "AES")`.
- `key_exchange.wrap_key` consumes the public key loaded via `load_public_key`.
- Test #14 asserts the store's blob crypto is byte-compatible with `symmetric.encrypt`.

### 14.3 With Member 4 — resolving the "server key changed on restart" defect

Member 4's `README.md` lists this as a known limit and assigns it to Member 5:

> *"The server RSA key is generated on each start, so a client that pinned the old key will report
> 'key changed' after a restart (delete `data/known_server.pem`). Member 5's key storage will persist
> it encrypted."*

**Solution.** `secure_channel.SecureServer` asks the key store for its RSA keypair instead of
generating one per process:

```python
private_pem = store.load_key("server.rsa")          # KeyStorage, encrypted at rest
public_pem  = store.load_public_key("server.rsa")
```

If the key does not exist yet, it is generated once via `asymmetric.generate_rsa_keypair()` and
persisted with `save_key("server.rsa", private_pem, "RSA_PRIVATE")` plus
`save_public_key("server.rsa", public_pem)`. On every later start the same key is loaded, so the
client's pinned fingerprint still matches and the "key changed" warning disappears.

This needs one change in Member 4's `secure_channel.py` (accept an optional pre-loaded keypair),
which is a small, well-scoped cross-team request. It also gives the demo a visible before/after.

**Implemented.** `SecureServer` already accepted `private_pem`/`public_pem`, so no change to
Member 4's module was needed: `main.py server` now calls
`key_storage.load_or_create_rsa_keypair("server.rsa", passphrase, store_dir=settings.KEY_STORE_DIR)`,
which generates and encrypts the private key on first run and loads it thereafter. Two deliberate
refinements to the sketch above:

- **Only the private key is stored**; the public key is derived from it on load. That keeps a
  single source of truth and makes a partial state (one half saved, the other not) impossible.
- A wrong passphrase **refuses to start** (`InvalidPassphraseError`) rather than minting a new
  identity, and `--ephemeral` restores the old generate-per-start behaviour for throwaway runs.

Verified by `test_server_key_survives_restart_and_the_pin_still_matches` plus a negative control
(`test_a_fresh_server_key_is_still_rejected_by_the_pin`), and manually against the real
`main.py server`.

### 14.4 With Member 3

Optional passphrase verifier via `password_manager.hash_password` / `verify_password` (§8). The
module is optional and degrades gracefully while M3 is a stub.

### 14.5 With `config/settings.py`

Member 4 owns `settings.py`. Rather than editing it, `key_storage.py` reads the directory
defensively:

```python
DEFAULT_STORE_DIR = getattr(settings, "KEY_STORE_DIR", "data/keys")
```

**Request to Member 4:** add `KEY_STORE_DIR = "data/keys"` and `AUDIT_LOG_FILE = "data/keys/audit.log"`
to `config/settings.py` so the constant lives with the rest of the configuration.

**Implemented:** `KEY_STORE_DIR = "data/keys"` now lives in `config/settings.py`. The defensive
`getattr` fallback in `key_storage.py` is unchanged (and resolves to the same value), so nothing
depends on the order in which the two files are edited.

---

## 15. Test plan — `tests/test_key_management.py`

| # | Test | Asserts |
|---|---|---|
| 1 | `test_save_load_roundtrip` | `load_key` returns exactly the bytes that were saved |
| 2 | `test_wrong_passphrase_rejected` | `InvalidPassphraseError`, not a silent wrong result |
| 3 | `test_no_plaintext_key_on_disk` | The raw key bytes appear nowhere under the store directory |
| 4 | `test_blob_file_permissions` | Blob files are mode `0600`, directory `0700` |
| 5 | `test_persists_across_restart` | A new `KeyStorage` instance reads the same key |
| 6 | `test_rotate_marks_old_and_activates_new` | Old version `ROTATED` + blob retained; new version `ACTIVE`; `load_key` returns the new key |
| 7 | `test_old_version_loadable_for_history` | `load_key(key_id, version=1, allow_rotated=True)` still decrypts old traffic |
| 8 | `test_rotate_without_old_version_flag_fails` | The rotated version is refused by default |
| 9 | `test_revoke_blocks_use` | `load_key` raises `KeyRevokedError` |
| 10 | `test_revoke_purges_material_by_default` | The blob file is gone; the metadata tombstone and reason remain |
| 11 | `test_revoke_keeps_material_when_requested` | `purge_material=False` retains the blob; loading still needs `allow_revoked=True` |
| 12 | `test_revoke_is_idempotent` | The original reason and timestamp are not overwritten |
| 13 | `test_revoked_key_cannot_be_reactivated` | No API path returns a revoked key to `ACTIVE` |
| 14 | `test_store_crypto_matches_symmetric` | Blob crypto ≡ Member 1's `symmetric.encrypt` (skipped until M1 lands) |
| 15 | `test_list_keys_filters` | `owner=`, `active_only=`, `key_type=` filters behave as specified |
| 16 | `test_expired_key_rejected_and_hidden` | `KeyExpiredError` on load; hidden from the active list |
| 17 | `test_delete_key_removes_blob_and_record` | Both the file and the index entry disappear |
| 18 | `test_metadata_tamper_detected` | Editing `owner` in `keystore.json` → `IntegrityError` (AAD binding) |
| 19 | `test_blob_tamper_detected` | Flipping a byte in the blob → `IntegrityError` |
| 20 | `test_no_tmp_files_left_after_crash` | A simulated failure leaves no partial `.tmp` files |
| 21 | `test_concurrent_readers` | 10 threads × 100 `load_key` calls → no corruption, all succeed |
| 22 | `test_concurrent_rotate_and_load` | A rotation racing with readers raises nothing and never returns a stale key |
| 23 | `test_cache_invalidated_on_rotate` | A `load_key` after `rotate_key` returns the new key, not the cached one |
| 24 | `test_public_key_readable_without_passphrase` | `load_public_key` works with no protector |
| 25 | `test_path_traversal_rejected` | `save_key("../evil", …)` raises `KeyStoreError`; nothing is written outside the store |
| 26 | `test_audit_log_entries` | `save` / `rotate` / `revoke` / `delete` each append a line |
| 27 | `test_prune_orphans` | A blob with no index entry is removed |
| 28 | `test_unknown_index_version_rejected` | A future format version raises `KeyStoreError` |

Target from `plan.md` §Phase 3: *"Verify keys persist across restarts, cannot be read without the
storage master key, and properly enforce rotation/revocation states."* — covered by tests #1, #2, #5,
#6, #9.

---

## 16. Open questions

| # | Question | Default if unanswered | Owner |
|---|---|---|---|
| Q1 | Store-level derived key (derive once, §11.5) vs per-key PBKDF2 derivation? | Store-level, derived once — required for the per-message hot path to be viable | Member 5 |
| Q2 | Should `revoke_key` purge the material by default? | Yes — purging is the stronger guarantee; `purge_material=False` is available for forensics | Member 5 + team lead |
| Q3 | Should the index be authenticated end-to-end (index HMAC, §7 option 2)? | Defer to Phase 4; AAD binding + purge-on-revoke covers the Phase 3 requirement | Member 5 |
| Q4 | Accept the `KeyStorage` constructor shape, or should the passphrase be passed per call? | Constructor injection — a passphrase argument on every call is worse ergonomics and worse for thread safety | Member 5 + team lead |
| Q5 | Who renames `tests/testing_key_management.py` → `tests/test_key_management.py`? | Member 5, as part of this phase | Member 5 |
| Q6 | Is Member 4 happy for `secure_channel.SecureServer` to load its RSA keypair from the store? | Yes — it is already listed in their README as a Member 5 deliverable | Member 4 + Member 5 |

---

## 17. Risks & mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| 600 000 PBKDF2 iterations per message | Communication stalls | Derive once at protector construction (§11.5) + LRU cache (§11.3) |
| Members 1–3 still stubs at Phase 4 | Imports fail | `key_storage.py` imports only pycryptodome + stdlib; equivalence test deferred, not the implementation |
| `config/settings.py` is not my file | Cross-team edit friction | `getattr(settings, "KEY_STORE_DIR", "data/keys")`; request the constant (§14.5) |
| Index and blobs drift apart | Unreadable keys | Blob written first, atomic replace, `prune_orphans()`, integrity checks on load (§12) |
| A revoked key gets resurrected by editing the index | Lifecycle bypass | Purge material on revoke by default; `load_key` refuses revoked records; optional index HMAC (§7) |
| Passphrase derived with a fixed salt per store | Same passphrase across stores shares a derived key | Per-store salt stored in the index; per-blob nonce is always fresh |
| Cache holds plaintext keys in memory | Local attacker reads RAM | Bounded cache, `cache_size=0` option, documented in the report's threat model |
| `key_id` used as a path | Directory traversal outside the store | Sanitiser + SHA-256 suffix; test #25 |
| `docs/*` in `.gitignore` | Design docs never reach the team | **Accepted:** `docs/` is intentionally local-only (owner decision, 11 Dec 2026). Share the documents manually |

---

## 18. Phase 3 execution order

1. **Rename** `tests/testing_key_management.py` → `tests/test_key_management.py`.
2. **Implement** the error taxonomy, `KeyRecord`, and the `Protector` protocol with
   `PassphraseProtector` and `MasterKeyProtector`.
3. **Implement** the blob container (magic, salt, nonce, ciphertext, tag) and the canonical-AAD helper.
4. **Implement** the index: load, atomic save, `_save_record`, `_write_blob`, `_read_blob`,
   integrity checks.
5. **Implement** `save_key`, `load_key`, `list_keys`, `get_record`, `delete_key`.
6. **Implement** `rotate_key`, `revoke_key`, expiry handling.
7. **Add** the audit log and `prune_orphans`.
8. **Add** the module-level wrappers `save_private_key` / `load_private_key` /
   `save_public_key` / `load_public_key`.
9. **Write** tests #1–#13 and #15–#28 (all except the M1-dependent #14).
10. **Integrate** with Member 4: persist the server RSA keypair (§14.3) and resolve the
    `KEY_STORE_DIR` setting (§14.5).
11. **Verify** the Phase 3 gate: persistence across restarts, unreadability without the passphrase,
    and correct rotation/revocation enforcement.
12. **Document** the decisions (AAD binding, derive-once, purge-on-revoke) for the final report and
    the presentation demo.

---

## 19. As-built: deviations from this design

Recorded so the report describes the code that actually shipped. All of these were discovered while
implementing, and all of them are covered by tests.

| # | Design said | Built as | Why |
|---|---|---|---|
| 1 | One derived key encrypts every blob | Master key + **HKDF-Expand** gives every blob its own salt *and* its own AES key | A shared blob key means one broken blob compromises the rest. HKDF-Expand costs microseconds, so the "derive once" property (§11.5) survives. |
| 2 | `Protector.protect(plaintext, aad)` | `master_key(store_salt)` + `protect(master, plaintext, *, aad, info, blob_salt)` | The store owns the salt, so the protector must take it as input rather than own it — otherwise two stores opened with the same passphrase could disagree about the salt. |
| 3 | `save_key` blocked only an **ACTIVE** version | It blocks **any** existing version | §10.3 says a revoked key can never become `ACTIVE` again. Allowing `save_key` on a revoked id would have quietly resurrected it. |
| 4 | `rotate_key(expires_at=None)` meant "keep the old expiry" | `None` now **clears** the expiry; a sentinel means "keep" | `None` is the natural way to say "no expiry", and rotation is the natural moment to reset one. The old behaviour made the expiry impossible to clear. |
| 5 | Blob filename `<key_id>.<version>.blob` | `<slug>.<digest>.v<version>.blob` | Two different key ids can sanitise to the same slug; the digest keeps names unique. |
| 6 | Index checked for consistency on every operation | The index is held **in memory** and validated on open | Re-reading it per call would serialise every reader on disk I/O. External tampering is detected on the next open, which is the realistic attack window. |
| 7 | Optional passphrase verifier via Member 3 | Wired in but **inactive** | `password_manager.py` is still a stub, so the verifier would raise `AttributeError`. The code degrades gracefully and is switched on when M3 lands. |
| 8 | `KeyStorage(store_dir, protector=…)` | Also accepts `passphrase=…` | Convenience for the common case; `passphrase` and `protector` are mutually exclusive. |

### 19.1 Verified behaviour

```
saved. files on disk:
   alice.session.9261e446ae1a.v1.blob  (600)
   audit.log                            (600)
   keystore.json                        (600)
   server.rsa.6f9099b41f34.v1.blob      (600)

wrong passphrase  -> rejected: wrong passphrase, or the stored key material has been tampered with
restart           -> 32 bytes recovered
rotate            -> v1 -> v2, old status=ROTATED, old version still decryptable
revoke            -> status=REVOKED, load blocked, material purged
audit trail       -> save, save, rotate, revoke
```

Test results at the time of writing: **47 passed, 1 skipped** in
`tests/test_key_management.py` (the skip is the Member 1 interop test). The wider suite shows
**7 failed / 64 passed / 42 errors**, identical to the pre-existing baseline — every failure is a
Member 1–3 stub module, none is caused by this design.
