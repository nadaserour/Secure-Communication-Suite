# Member 5 — Implementation & Execution Plan

**Role:** Concurrent Communication & Key Storage  
**Project:** Secure Communication Suite (CSE461)  
**Timeline:** November 30, 2026 – December 18, 2026 (18 days)

---

## 1. Scope & File Ownership

### Primary Source Files
* `src/communication/secure_sender.py` — Threaded message encryption/sending pipeline using producer-consumer queues.
* `src/communication/secure_receiver.py` — Threaded message receiving/decryption pipeline with integrity verification.
* `src/key_management/key_storage.py` — Persistent, encrypted key storage, retrieval, rotation, and revocation.

### Test Files (Co-owned / Contributed)
* `tests/test_communication.py` — Concurrency, queue throughput, graceful shutdown, and end-to-end sender/receiver tests.
* `tests/test_key_management.py` — Key persistence, retrieval, rotation, and revocation tests.

---

## 2. Target Schedule (Nov 30 – Dec 18, 2026)

| Phase | Target Dates | Focus |
| :--- | :--- | :--- |
| **Phase 1: Design & Interfaces** | Nov 30 – Dec 2 | Architecture diagrams, queue/message contracts, key-storage schema, interface sign-off with team |
| **Phase 2: Concurrent Communication** | Dec 3 – Dec 7 | Build `secure_sender.py` and `secure_receiver.py` (expanding the `EncryptionWorker` skeleton) |
| **Phase 3: Key Storage & Lifecycle** | Dec 8 – Dec 12 | Build `key_storage.py` (encrypted persistence, retrieval, rotation, revocation) |
| **Phase 4: Integration, Testing & Demo** | Dec 13 – Dec 17 | Merge with Members 1–4, concurrency/stress tests, bug fixes, report & PPT sections |
| **Final Submission** | **Dec 18** | Final `.zip` code package + Word/PDF report submitted |

---

## 3. Phase-by-Phase Action Plan

### Phase 1: Design & Interface Alignment (Nov 30 – Dec 2)
**Goal:** Lock down all interfaces before writing implementation code so you can develop independently in Phases 2 and 3.

1. **Design the Threading & Queue Architecture:**
   * Map out how `plaintext_queue` and `ciphertext_queue` flow between `SecureSender` (`EncryptionWorker`) and `SecureReceiver` (`DecryptionWorker`).
   * Define the sentinel value (`None`) for clean thread shutdown and error-handling strategy (e.g., putting exceptions or error payloads into an error queue or logging them safely).
   * *Important fix over skeleton:* Ensure a **fresh AES-EAX nonce** is generated per message (not reusing a single `AES.new()` cipher object across multiple messages in the `while` loop).
2. **Design the Key Storage Schema:**
   * Decide on the on-disk format (e.g., JSON metadata + encrypted key blobs, or PEM/DER for RSA keys + encrypted JSON keystore for AES/session keys).
   * Define key metadata fields: `key_id`, `owner`, `key_type` (`AES` / `RSA_PUBLIC` / `RSA_PRIVATE`), `created_at`, `expires_at`, `status` (`ACTIVE`, `ROTATED`, `REVOKED`), and `version`.
3. **Agree on Team Interfaces:**
   * **With Member 1 (`symmetric.py`, `key_generator.py`):** Confirm AES-EAX encrypt/decrypt signatures (must accept/return `nonce`, `ciphertext`, `tag`) and key generation output format.
   * **With Member 4 (`message_handler.py`):** Confirm the exact serialized message payload format passed through `ciphertext_queue` so `SecureSender` and `SecureReceiver` wrap/unwrap messages seamlessly.
   * **With Member 2 (`key_exchange.py`):** Confirm how exchanged session keys and RSA key pairs are passed to `key_storage.py` for saving/loading.
4. **Phase 1 Documentation:**
   * Write your section of the design document covering threading architecture, queue lifecycle, and key-storage security design.

---

### Phase 2: Concurrent Communication (Dec 3 – Dec 7)
**Goal:** Deliver working, thread-safe concurrent encryption and decryption pipelines.

1. **Implement `src/communication/secure_sender.py`:**
   * Build `EncryptionWorker(threading.Thread)` starting from the project skeleton.
   * Accept `plaintext_queue`, `ciphertext_queue`, and a key/handler callback (allowing mock injection until Members 1 & 4 finish).
   * Use `queue.Queue` safely with `task_done()` so callers can use `queue.join()`.
   * Support clean shutdown via `None` sentinel and a `stop()` method.
   * Add a high-level `SecureSender` wrapper class to manage worker lifecycle (`start()`, `send(message)`, `stop()`).
2. **Implement `src/communication/secure_receiver.py`:**
   * Build `DecryptionWorker(threading.Thread)` that consumes encrypted payloads from `ciphertext_queue`, verifies integrity/auth tags, decrypts them, and places results into a `decrypted_queue`.
   * Gracefully handle tampered ciphertexts, invalid tags, or malformed packets without crashing the worker thread.
   * Add a high-level `SecureReceiver` wrapper class (`start()`, `receive()`, `stop()`).
3. **Phase 2 Verification:**
   * Write initial unit tests using mock encryption/message handlers to verify multi-message ordering, concurrent producers/consumers, and graceful thread termination.

---

### Phase 3: Secure Key Storage & Lifecycle (Dec 8 – Dec 12)
**Goal:** Deliver secure key persistence, retrieval, rotation, and revocation.

1. **Implement `src/key_management/key_storage.py`:**
   * **Secure Storage (At Rest):** Encrypt stored private/symmetric keys using a master key or password-derived key (e.g., PBKDF2/scrypt + AES-EAX) before writing to disk. Never store raw private/AES keys in plaintext.
   * **CRUD / Retrieval Operations:**
     * `save_key(key_id, key_bytes, key_type, metadata)`
     * `load_key(key_id)` (rejects revoked keys unless explicitly requested for audit)
     * `list_keys(owner=None, active_only=True)`
     * `delete_key(key_id)`
   * **Key Rotation:**
     * `rotate_key(key_id, new_key_bytes)` — marks the old key as `ROTATED` (retaining it if needed to decrypt historical messages) and stores the new version as `ACTIVE`.
   * **Key Revocation:**
     * `revoke_key(key_id, reason)` — marks the key as `REVOKED` with a timestamp so it can no longer be used for encryption or authentication.
   * **Thread Safety:** Protect file I/O and in-memory key caches with `threading.RLock()` so concurrent sender/receiver threads can safely retrieve keys.
2. **Phase 3 Verification:**
   * Verify keys persist across restarts, cannot be read without the storage master key, and properly enforce rotation/revocation states.

---

### Phase 4: Integration, Testing & Documentation (Dec 13 – Dec 17)
**Goal:** Integrate with the full team's modules, validate under concurrency, and finalize deliverables.

1. **Module Integration:**
   * Replace any Phase 2 mocks in `secure_sender.py` and `secure_receiver.py` with Member 1's `symmetric.py` and Member 4's `message_handler.py`.
   * Connect `key_storage.py` with Member 1's `key_generator.py`, Member 2's `key_exchange.py`, and Member 4's `user_auth.py` / `session_manager.py`.
2. **Testing (`tests/test_communication.py` & `tests/test_key_management.py`):**
   * **Concurrency Tests:** Send 100+ messages concurrently across multiple threads; verify zero dropped messages, zero race conditions, and clean thread exit.
   * **Tampering Tests:** Inject corrupted ciphertext/tag into `ciphertext_queue` and verify `SecureReceiver` rejects it safely.
   * **Key Storage Tests:** Test save/load round-trip, wrong master password rejection, key rotation versioning, and revoked key rejection.
3. **Code Reviews & Bug Fixing:**
   * Review PRs from Members 1–4 and address feedback on your own PRs.
4. **Report & Presentation Contributions:**
   * Document your implementation, design decisions (e.g., why per-message nonces and `RLock` were used), and concurrency/key-storage test results.
   * Prepare slides and demo scenarios for your modules (live concurrent messaging + key rotation/revocation demo).

---

## 4. Team Coordination & Dependencies

| Team Member | What You Need From Them | What They Need From You |
| :--- | :--- | :--- |
| **Member 1** | `symmetric.py` (AES-EAX) & `key_generator.py` interfaces | `key_storage.py` API to persist newly generated keys |
| **Member 2** | `key_exchange.py` session key & RSA key formats | `key_storage.py` API to store/retrieve RSA & session keys |
| **Member 3** | `hashing.py` / `password_manager.py` (optional KDF/hash helpers) | N/A (indirect via Member 4) |
| **Member 4** | `message_handler.py` hybrid payload format & `main.py` integration plan | `SecureSender`, `SecureReceiver`, and `KeyStorage` public APIs |

---

## 5. Member 5 Definition of Done

- [x] `src/communication/secure_sender.py` implemented, thread-safe, and uses per-message nonces.
- [x] `src/communication/secure_receiver.py` implemented, thread-safe, and safely handles tampered/invalid messages.
- [x] `src/key_management/key_storage.py` implemented with encrypted persistence, retrieval, rotation, and revocation.
- [x] All unit and concurrency tests in `tests/test_communication.py` and `tests/test_key_management.py` pass.
- [x] Fully integrated with `main.py` and Members 1–4's modules.
- [ ] Documentation sections (design decisions, architecture, test results) added to the final report and PPT *(markdown drafts complete in `docs/report-member5.md` and `docs/slides-member5.md`; the .docx/.pptx assembly is still pending)*.