# Design 1 — Concurrent Communication Architecture

**Owner:** Member 5 (Concurrent Communication & Key Storage)
**Project:** Secure Communication Suite (CSE461) — Ain Shams University
**Files owned:** `src/communication/secure_sender.py`, `src/communication/secure_receiver.py`
**Status:** Drafted for team sign-off — Phase 1 deliverable
**Companion design:** Design 2 — Key Storage & Lifecycle (`key_storage.py`)

---

## 1. Purpose & scope

A threaded producer–consumer pipeline that encrypts plaintext off the caller's thread, transports
ciphertext through a queue, decrypts and verifies it on another thread, and shuts down cleanly and
deterministically.

**In scope**
- `EncryptionWorker` (`threading.Thread`) and `SecureSender` facade
- `DecryptionWorker` (`threading.Thread`) and `SecureReceiver` facade
- Queue contracts, shutdown protocol, error propagation, thread-safety rules
- Integration seams with Member 1 (`symmetric.py`), Member 4 (`message_handler.py`) and
  Design 2 (`key_storage.py`)

**Out of scope**
- Crypto primitives — Member 1
- Key exchange — Member 2
- Envelope format, TCP transport, authentication/sessions — Member 4
- Key persistence, rotation, revocation — Design 2

---

## 2. Baseline: current repository state

Verified against the working tree on branch `communication` (commit `305f2cc`) and
`origin/feature/auth-and-comm` (commit `5333239`).

| Finding | Detail | Impact on this design |
|---|---|---|
| All `.py` files on `communication` are empty (0 bytes) | Including `symmetric.py`, `asymmetric.py`, `hashing.py`, `key_generator.py`, `key_exchange.py`, `password_manager.py`, `main.py`, `config/settings.py` and every test | Design must target **agreed signatures**, not working code |
| Member 4's work exists on `origin/feature/auth-and-comm` | `message_handler.py` (134 L), `secure_channel.py` (223 L), `user_auth.py`, `session_manager.py`, `serialization.py`, `validators.py`, `settings.py`, `main.py`, `tests/test_communication.py` (249 L), `tests/test_authentication.py`, `INTERFACES.md` | This branch is the source of truth for interfaces |
| Members 1–3 are still `STUB` | Confirmed by `INTERFACES.md` | Codec pluggability + mock injection is mandatory, not optional |
| Course `EncryptionWorker` skeleton is **not** in the repo | Exists only as a description in `INTERFACES.md`: *"the skeleton drops the nonce and reuses one EAX object, so the second message fails and nothing can be decrypted"* | Implement to the `INTERFACES.md` description unless the original handout is recovered |
| Test filename typo | Repo has `tests/testing_key_management.py`; plan requires `tests/test_key_management.py` | Rename/create during Design 2 |
| `.gitignore` contains `docs/*` (uncommitted) | Hides `plan.md` / `requirements.md` from the team | Should be removed or negated before the team works from this repo |
| Branch divergence | `communication` == `main`; neither contains Member 4's code | **Blocker** — this design's imports cannot resolve until `communication` is rebased onto or merged with `origin/feature/auth-and-comm` |

### 2.1 Interfaces this design codes against

From `INTERFACES.md` and `src/communication/message_handler.py` on `origin/feature/auth-and-comm`:

```python
# Member 1 — src/cryptography/symmetric.py
encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes, bytes]   # (nonce, ciphertext, tag)
decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes  # ValueError if tag fails

# Member 1 — src/key_management/key_generator.py
generate_aes_key(size: int = 32) -> bytes        # 16, 24 or 32

# Member 4 — src/communication/message_handler.py
build_message(plaintext: bytes, *, sender: str, counter: int = 0,
              session_key: bytes | None = None, recipient_public_pem: bytes | None = None,
              sender_private_pem: bytes | None = None, now: float | None = None) -> bytes
open_message(data: bytes, *, expected_sender: str | None = None,
             session_key: bytes | None = None, recipient_private_pem: bytes | None = None,
             sender_public_pem: bytes | None = None, expected_counter: int | None = None,
             now: float | None = None, max_skew: float = settings.MAX_CLOCK_SKEW_S) -> Message
             # raises MessageError for ANY failure
Message = NamedTuple("Message", plaintext: bytes, sender: str, counter: int, timestamp: int)
```

Wire envelope (`JSON`, binary fields base64):
`v, sender, counter, ts, wrapped_key, nonce, tag, ciphertext, signature`

Relevant `config/settings.py` constants: `AES_KEY_BYTES = 32`, `RSA_BITS = 2048`,
`MAX_FRAME_BYTES = 1_048_576`, `MAX_MESSAGE_CHARS = 4096`, `MAX_CLOCK_SKEW_S = 300`.

---

## 3. Component architecture

```mermaid
flowchart LR
    subgraph producers ["Producers (app threads)"]
        P1["Producer A"]
        P2["Producer B"]
    end

    PQ["plaintext_queue<br/>Queue[bytes | None]"]
    EW["EncryptionWorker<br/>threading.Thread"]
    CQ["ciphertext_queue<br/>Queue[EncryptedItem | None]"]
    DW["DecryptionWorker<br/>threading.Thread"]
    DQ["decrypted_queue<br/>Queue[bytes | None]"]
    C["Consumer<br/>(app thread)"]
    EQ["error_queue<br/>Queue[WorkerError]"]

    P1 --> PQ
    P2 --> PQ
    PQ --> EW
    EW --> CQ
    CQ --> DW
    DW --> DQ
    DQ --> C
    EW -.-> EQ
    DW -.-> EQ

    SS["SecureSender<br/>facade"] -.owns.-> EW
    SR["SecureReceiver<br/>facade"] -.owns.-> DW
```

**Facade pattern.** `SecureSender` / `SecureReceiver` own the worker threads and expose a clean API
(`start`, `send`, `receive`, `stop`). The workers remain usable standalone so the course-required
skeleton shape stays directly testable.

---

## 4. Queue contracts

| Queue | Producer | Consumer | Item type | `task_done()` called by |
|---|---|---|---|---|
| `plaintext_queue` | app threads | `EncryptionWorker` | `bytes` (or `str`, encoded) | `EncryptionWorker` |
| `ciphertext_queue` | `EncryptionWorker` | `DecryptionWorker` | `EncryptedItem` | `DecryptionWorker` |
| `decrypted_queue` | `DecryptionWorker` | app threads | `bytes` | app thread |
| `error_queue` | both workers | app thread | `WorkerError` | app thread |

**`EncryptedItem`** is one of:

- `tuple[bytes, bytes, bytes]` → `(nonce, ciphertext, tag)` — **raw mode** (default; matches the
  course skeleton and the `INTERFACES.md` requirement)
- `bytes` → a full Member 4 JSON envelope — **envelope mode** (production path)

This dual shape is the central design decision — see §7.

**`WorkerError`** = `NamedTuple(kind: str, message: str, original: BaseException | None)`.

**Sentinel.** `None` on any queue means *shutdown*, never data. `None` must never be confused with
an empty payload; `b""` is a valid (if useless) message.

**Backpressure.** `queue.Queue(maxsize=N)` is supported. A full queue blocks the producer — this is
the intended backpressure mechanism, not a defect.

---

## 5. Message lifecycle

```mermaid
sequenceDiagram
    participant App as App thread
    participant PQ as plaintext_queue
    participant EW as EncryptionWorker
    participant CQ as ciphertext_queue
    participant DW as DecryptionWorker
    participant DQ as decrypted_queue

    App->>PQ: put(b"Meet at 10:00")
    PQ->>EW: get(timeout)
    Note over EW: fresh nonce = get_random_bytes(16)<br/>fresh AES.new(key, MODE_EAX, nonce)<br/>encrypt_and_digest(plaintext)
    EW->>CQ: put((nonce, ciphertext, tag))
    CQ->>DW: get(timeout)
    Note over DW: AES.new(key, MODE_EAX, nonce)<br/>decrypt_and_verify(ciphertext, tag)<br/>raises ValueError if tag invalid
    DW->>DQ: put(b"Meet at 10:00")
    DQ->>App: receive() -> bytes
```

---

## 6. Cryptographic decisions (fixed)

1. **Fresh cipher and fresh nonce per message.**
   `nonce = Crypto.Random.get_random_bytes(16)`, then `AES.new(key, AES.MODE_EAX, nonce=nonce)`
   *inside* the loop. Never reuse an `AES` object — an EAX object may encrypt only once, and
   reusing the nonce destroys IND-CPA security. This is the specific defect `INTERFACES.md`
   identifies in the original skeleton.

2. **Default path uses pycryptodome directly** (`Crypto.Cipher.AES`, `Crypto.Random.get_random_bytes`)
   because requirement §4 names those APIs literally. A test asserts this path is byte-compatible
   with Member 1's `symmetric.encrypt(key, plaintext, aad) -> (nonce, ciphertext, tag)` once M1 lands,
   so production has exactly one crypto implementation and the raw path stays a faithful stand-in
   while Members 1 and 4 are stubs.

3. **AAD is optional.** Raw mode uses `aad=b""`; envelope mode binds the header via Member 4's
   `build_message`. The worker must not hard-code either.

4. **Tag failure is a normal rejection, not a crash.** `decrypt_and_verify` raises `ValueError`; the
   worker converts it to a `WorkerError` and *continues*. It must never terminate the thread.

---

## 7. Central decision: pluggable codec

`EncryptionWorker` is generic over an **encrypt callable**; `DecryptionWorker` over a **decrypt
callable**. Two codecs ship.

```python
# raw mode — default, skeleton-faithful
def raw_encrypt(key: bytes, plaintext: bytes) -> tuple[bytes, bytes, bytes]
def raw_decrypt(key: bytes, item: tuple[bytes, bytes, bytes]) -> bytes

# envelope mode — Member 4's wire format
def envelope_encrypt(sender, counter, session_key | recipient_public_pem, sender_private_pem)
def envelope_decrypt(expected_sender, session_key | recipient_private_pem, sender_public_pem, expected_counter)
```

The worker takes a **bound closure**, so all contextual state (`sender`, key material, counter) lives
in the codec rather than in the worker:

```python
EncryptionWorker(plaintext_queue, ciphertext_queue, encrypt=encrypt_fn, error_queue=...)
```

**Why this is the right trade-off**

| Requirement | How it is met |
|---|---|
| §4 — build on the `EncryptionWorker` skeleton | Raw path exists, is the default, and is directly testable |
| `INTERFACES.md` — worker emits `(nonce, ciphertext, tag)` | Exactly the raw-mode output shape |
| §4 — use `Crypto.Cipher.AES`, `Crypto.Random.get_random_bytes`, `encrypt_and_digest` | Implemented directly in the raw codec |
| Integration with Member 4's wire format | Envelope codec wraps `build_message` / `open_message` |
| Phase 2 development before M1/M4 land | Codecs are injectable → mock injection for unit tests |
| Non-duplicated crypto in production | Envelope mode delegates to Member 4/1; raw mode is the fallback and is proven equivalent by test |

**Counter handling in envelope mode.** A `threading.Lock`-guarded monotonic counter lives inside the
codec. Strict per-direction counters are enforced on the receive side only when `expected_sender` is
set (single-peer strict mode). In multi-sender / broadcast mode `expected_counter` must be **off**,
because arrival order across independent producers is not guaranteed.

---

## 8. Shutdown protocol

```
SecureSender.stop()                          SecureReceiver.stop()
  1. put(None) on plaintext_queue (bounded)   1. put(None) on ciphertext_queue
  2. join(grace)                             2. join(grace)
  3. if still alive -> abort + join(timeout)  3. if still alive -> abort + join(timeout)
  4. if still alive -> TimeoutError          4. if still alive -> TimeoutError
```

- **Polling `get(timeout=0.1)`** so `stop()` works even if the sentinel is lost or the queue is full.
  A pure blocking `get()` makes `stop()` deadlock-prone.
- **`task_done()` in a `finally`** around every successful `get()` — exactly once per item, or
  `queue.join()` hangs forever.
- **Blocking `put()` must also be interruptible**: use `put(item, timeout=0.1)` in a loop that
  re-checks `_stop_event`, otherwise a full downstream queue traps the worker. The check comes
  *before* each attempt, so a stopping worker gives up immediately instead of waiting out the
  timeout for every remaining item.
- **`stop()` is a two-phase shutdown.** It first asks the worker to finish by itself (bounded by a
  short grace period), and only then aborts it. This is what stops a full downstream queue from
  holding the shutdown hostage — the abort unblocks the worker's `put`.
- `stop()` is idempotent and callable from any thread.
- **Cascade.** The encryption worker forwards its `None` sentinel to the queue it writes to, which
  is the decryption worker's shutdown token — one `None` ends the whole pipeline.
- **Drain on stop.** Leftover items in `decrypted_queue` are returned by `receive()` until it is
  empty; afterwards `receive(timeout=...)` raises `queue.Empty`.

---

## 9. Error handling

| Situation | Behaviour |
|---|---|
| Tampered ciphertext / invalid tag | `ValueError` → `WorkerError(kind="integrity")` on `error_queue` → worker continues |
| Malformed envelope | `MessageError` → `WorkerError(kind="malformed")` → worker continues |
| Bad key length | `ValueError` → `WorkerError(kind="crypto")` → worker continues |
| Unknown exception | `WorkerError(kind="internal")` → worker continues |
| `KeyboardInterrupt` / `SystemExit` | **not** caught — thread exits |

Exceptions must never cross a thread boundary as exceptions (the producer cannot catch them).
The `error_queue` is the only channel for them.

---

## 10. Thread-safety rules

- `queue.Queue` is already thread-safe — no extra locking on queue operations.
- `threading.Lock` for the envelope-mode counter.
- `KeyStorage` access via a `key_provider()` **callable invoked per message**, never a key captured
  at construction time. A key rotation therefore takes effect on the next message with no worker
  restart — this is the join point with Design 2.
- No shared mutable state between sender and receiver beyond the queues.

---

## 11. Public API (as built)

```python
# src/communication/secure_sender.py
class WorkerError(NamedTuple):
    kind: str
    message: str
    original: Optional[BaseException] = None

class Counter:
    def __init__(self, start: int = 0): ...
    @property
    def value(self) -> int: ...
    def next(self) -> int: ...
    def take(self, fn): ...        # advance only if fn succeeds

class EncryptionWorker(threading.Thread):
    def __init__(self, plaintext_queue, ciphertext_queue, *,
                 encrypt: Callable[[bytes], EncryptedItem],
                 error_queue: Optional[Queue] = None,
                 poll_interval: float = 0.1,
                 name: str = "EncryptionWorker",
                 daemon: bool = True): ...
    def run(self) -> None: ...
    def stop(self, timeout: float = 5.0) -> None: ...
    @property
    def stopped(self) -> bool: ...

class SecureSender:
    def __init__(self, *, encrypt: Callable[[bytes], EncryptedItem],
                 queue_size: int = 0,
                 error_queue: Optional[Queue] = None,
                 ciphertext_queue: Optional[Queue] = None): ...
    def start(self) -> "SecureSender": ...
    def send(self, message: str | bytes, timeout: Optional[float] = None) -> None: ...
    def stop(self, timeout: float = 5.0) -> None: ...
    def errors(self) -> list[WorkerError]: ...
    def join(self, timeout: Optional[float] = None) -> None: ...
```

```python
# src/communication/secure_receiver.py
class DecryptionWorker(threading.Thread):
    def __init__(self, ciphertext_queue, decrypted_queue, *,
                 decrypt: Callable[[EncryptedItem], bytes],
                 error_queue: Optional[Queue] = None,
                 poll_interval: float = 0.1,
                 name: str = "DecryptionWorker",
                 daemon: bool = True): ...
    def run(self) -> None: ...
    def stop(self, timeout: float = 5.0) -> None: ...
    @property
    def stopped(self) -> bool: ...

class SecureReceiver:
    def __init__(self, *, decrypt: Callable[[EncryptedItem], bytes],
                 queue_size: int = 0,
                 error_queue: Optional[Queue] = None,
                 ciphertext_queue: Optional[Queue] = None): ...
    def start(self) -> "SecureReceiver": ...
    def receive(self, timeout: Optional[float] = None) -> bytes: ...
    def drain(self) -> list[bytes]: ...
    def stop(self, timeout: float = 5.0) -> None: ...
    def errors(self) -> list[WorkerError]: ...
    def join(self, timeout: Optional[float] = None) -> None: ...

def build_pipeline(encrypt, decrypt, *, queue_size=0, error_queue=None):
    """Return a (sender, receiver) pair wired together."""
```

Convenience factories so callers never build closures by hand:

```python
def raw_codec(key_provider: Callable[[], bytes]) -> tuple[EncryptFn, DecryptFn]
def envelope_codec(sender: str, counter: Counter, key_provider: Callable[[], bytes],
                   *, recipient_public_pem=None, sender_private_pem=None,
                   expected_sender=None, enforce_counter=False) -> tuple[EncryptFn, DecryptFn]
```

---

## 12. Integration points

| With | Contract |
|---|---|
| Member 1 (`symmetric.py`) | Raw codec must produce output identical to `symmetric.encrypt`; asserted by test #13 |
| Member 4 (`message_handler.py`) | Envelope codec wraps `build_message` / `open_message`; `MessageError` → `WorkerError` |
| Member 4 (`main.py`) | `SecureSender` / `SecureReceiver` instantiated with an envelope codec; `receive()` yields `Message.plaintext` |
| Design 2 (`key_storage.py`) | `key_provider()` callable → `KeyStorage.load_active_key(...)`; rotation takes effect live, no restart |

---

## 13. Test plan — `tests/test_communication.py`

| # | Test | Asserts |
|---|---|---|
| 1 | `test_nonce_is_fresh_per_message` | Two messages → different nonces and different ciphertexts for identical plaintext |
| 2 | `test_worker_emits_nonce_ciphertext_tag` | Exact tuple shape on `ciphertext_queue` |
| 3 | `test_none_sentinel_terminates_worker` | Thread exits; `queue.join()` returns |
| 4 | `test_tampered_ciphertext_rejected` | Flipped bit → `WorkerError`; worker still alive; next message decrypts correctly |
| 5 | `test_tampered_tag_rejected` | Same |
| 6 | `test_malformed_item_rejected` | Junk bytes → `WorkerError`, no crash |
| 7 | `test_concurrent_producers_no_drops` | 5 producers × 50 messages → exactly 250 received, zero duplicates |
| 8 | `test_ordering_preserved_single_producer` | FIFO for a single sender |
| 9 | `test_graceful_stop_no_hang` | `stop()` joins within the timeout |
| 10 | `test_task_done_balanced` | `plaintext_queue.join()` and `ciphertext_queue.join()` both return |
| 11 | `test_stop_during_backpressure` | Full downstream queue → `stop()` still returns |
| 12 | `test_envelope_codec_roundtrip` | Envelope mode: build → transport → open → plaintext equal |
| 13 | `test_raw_codec_matches_symmetric` | Raw path ≡ Member 1's `symmetric.encrypt` (skipped until M1 lands) |
| 14 | `test_replay_rejected_in_envelope_mode` | Strict counter mode rejects a replayed frame |

Concurrency target from `plan.md` §Phase 4: 100+ messages across multiple threads, zero drops, zero
race conditions, clean thread exit.

---

## 14. Open questions

| # | Question | Default if unanswered | Owner |
|---|---|---|---|
| Q1 | Do we have the original course `EncryptionWorker` skeleton handout? | Implement to the `INTERFACES.md` description; match its class/attribute names if the file is recovered | Member 5 |
| Q2 | Should `communication` be rebased onto `origin/feature/auth-and-comm` before implementation? | **Yes — required.** This design's imports cannot resolve otherwise | Member 5 + team lead |
| Q3 | Envelope-mode counter enforcement: strict per-direction or permissive? | Strict when `expected_sender` is set; permissive otherwise | Member 4 + Member 5 |
| Q4 | Is `tests/testing_key_management.py` renamed to `tests/test_key_management.py`? | Yes — rename, per `plan.md` §1 | Member 5 |
| Q5 | Should `.gitignore` keep `docs/*`? | **Decided 11 Dec 2026: keep it.** `docs/` is intentionally local-only; share the documents manually | Owner decision |

---

## 15. Risks & mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Member 1's `symmetric.encrypt` diverges from the raw codec | Two behaviours, confusing failures | Test #13 pins equivalence; in production only Member 4's envelope path is used |
| Branch divergence grows | Merge conflicts at Phase 4 | Resolve Q2 now; rebase on Member 4's branch before writing code |
| `queue.join()` hangs in a test | Test suite stalls | `task_done()` in `finally`; every test uses timeouts on `join()` |
| Counter race across producers | Replay-window false positives | Counter lives in the codec under a `Lock`; strict mode only for single-peer |
| Full downstream queue traps `stop()` | `stop()` hangs at demo time | Interruptible `put()` loop checking `_stop_event`; test #11 |
| Skeleton not available | Grader expects the skeleton's exact shape | Q1 — recover the handout or mirror the `INTERFACES.md` description |

---

## 16. As-built: deviations from this design

Recorded so the report describes the code that actually shipped. All of these were discovered while
implementing, and all of them are covered by tests.

| # | Design said | Built as | Why |
|---|---|---|---|
| 1 | `stop()` sets the stop event, then joins | **Two-phase stop**: ask the worker to finish, and only abort if it is stuck | Setting the abort flag first would discard messages that were already queued. The two phases give a clean drain when possible and a guaranteed exit when not. |
| 2 | A single `counter` for the envelope codec | **Separate send and receive counters** | The two directions are independent; one counter would make the strict replay check meaningless. |
| 3 | The worker stops on `None` | The encryption worker **forwards** `None` to the queue it writes to | This is what makes the one-sentinel-ends-the-pipeline cascade work. |
| 4 | Both workers behave symmetrically | The decryption worker puts **no** sentinel on `decrypted_queue` | That queue is read by the application; a `None` there would look like a stray message. `receiver.drain()` would return a bogus `None`. |
| 5 | (not mentioned) | `_discard_pending()` clears leftovers after a worker stops | A sentinel that was never consumed would leave `queue.join()` waiting forever. |
| 6 | `WorkerError` / `Counter` placement unspecified | Both live in `secure_sender.py`; `secure_receiver.py` imports them | The project layout allows no extra module under `src/communication/`, and one-directional imports keep it clean. |
| 7 | (not mentioned) | `build_pipeline()` helper | Wiring a sender to a receiver by hand means reaching into private queues. |
| 8 | Raw codec "proven equivalent" to `symmetric.encrypt` | Implemented directly with pycryptodome, as designed | Requirement §4 names `Crypto.Cipher.AES` and `encrypt_and_digest` literally. `test_raw_codec_matches_the_symmetric_module` pins the two together, so there is still one behaviour. |

### 16.1 Verified behaviour

> The figures below are a single historical run from the original development
> environment, kept here as a record of what was checked rather than as a
> performance claim. The current, repeated measurements — including the
> comparison against Python 3.14's free-threaded build, which delivers 2.8× the
> throughput with the same ordering guarantees — are in
> `docs/report-member5.md` §4.2.

```
Concurrent pipeline: 8 producers x 250 messages
  2000 messages, 2000 unique, 0 duplicates
  producers done in 7 ms, all delivered in 863 ms
  throughput: 2,318 messages/second

Tamper handling: a hostile frame does not stop the pipeline
  received after a tampered frame: b'genuine2'
  rejected and reported: ValueError - MAC check failed
  worker still alive: True

Live key rotation (key_storage -> key_provider)
  before rotation: b'before rotation'
  after rotation:  b'after rotation'
  no worker restart needed
```

Test results at the time of writing: **27 new tests** in the Member 5 section of
`tests/test_communication.py`. After all four members' branches were merged into
`main`, the whole suite is **232 passed**, with no skips.

### 16.2 Socket integration (added later)

`src/communication/pipeline_client.py` was added afterwards to bridge the queues
to Member 4's TCP channel: `ThreadedSecureClient` subclasses `SecureClient`
(reusing its handshake and pinning unchanged) and adds a writer thread
(ciphertext queue → socket) and a reader thread (socket → ciphertext queue)
around the two workers, using the envelope codec with strict counters.
`python main.py threaded` runs the interactive client through it, and section 4
of `python main.py demo` drives 100 concurrent echoes through it over a live
socket with every message accounted for. `secure_channel.py` was not modified.

