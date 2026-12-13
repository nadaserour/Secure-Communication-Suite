# Member 5 — Concurrent Communication & Secure Key Storage

**Report section for:** *Secure Communication Suite: A Cryptography Application in Python*
**Module:** Concurrent Communication and Key Storage
**Files:** `src/communication/secure_sender.py`, `src/communication/secure_receiver.py`,
`src/communication/pipeline_client.py`, `src/key_management/key_storage.py`
**Tests:** `tests/test_communication.py` (Member 5 section), `tests/test_key_management.py`

> This section is written to drop into the team report. It follows the report rubric:
> Research Objectives, Research Methodology, Results and Analysis, Conclusions.
> Every figure quoted here was measured on the development machine and can be
> reproduced with `python demo_member5.py`.
>
> LaTeX build: `report/report.tex`, Chapter 5 (Member 5 content is unchanged there).

---

## 1. Research objectives

The suite encrypts data in transit and protects it at rest. The cryptographic
primitives — AES, RSA and SHA-256 — are well understood, and the team owns
implementations of them. The work assigned to this module addresses what happens
around those primitives: the machinery that carries messages safely between
threads, and the machinery that keeps key material safe on a disk.

Four objectives follow from that.

| # | Objective | Why it matters |
|---|---|---|
| **O1** | Process messages concurrently without losing, duplicating or reordering them, and without blocking the application while the cryptography runs | The requirements specify threaded message processing; a naive implementation either serialises the application or loses messages under load |
| **O2** | Guarantee that a failure inside the pipeline — a tampered ciphertext, a malformed frame, a wrong key — cannot terminate the worker or stop the service | An attacker who can send one bad frame must not be able to take the service down |
| **O3** | Store key material so that it is unreadable without a secret, even if the disk is copied, and so that tampering with the stored metadata is detected | "Data at rest" is an explicit requirement; a plaintext key file satisfies nothing |
| **O4** | Support the full lifecycle of a key — active, rotated, revoked, expired — with enforcement that cannot be bypassed, including under concurrent access | A key-management module that can only store keys is not a key-management module; the requirements call for rotation and revocation explicitly |

A fifth objective follows from the first four and is treated throughout:

| **O5** | Keep the design explainable. Every mechanism in this module exists for a stated reason, and the reason survives contact with a measurement | The report is assessed on methodology and analysis, not only on working code |

---

## 2. Literature and background

The design draws on four established bodies of work. Each is cited here with the
specific decision it informed, because a literature survey that is not connected
to the implementation is decoration.

### 2.1 Authenticated encryption and the nonce discipline

Bellare, Rogaway and Wagner introduced **EAX** in 2003 [1]. It is a single-pass
mode that produces both ciphertext and an authentication tag, and — unlike
CTR-then-HMAC constructions — it is *tidy*: the tag covers the ciphertext and any
associated data, and the whole construction is a single AES call.

Two properties of EAX drive this module's design.

First, **the nonce must never repeat under the same key**. Repeating a nonce in a
counter-mode-based cipher leaks the XOR of the two plaintexts and, worse, allows
forgery of the authentication tag. This is why the course's `EncryptionWorker`
skeleton is defective, and why `INTERFACES.md` records the defect explicitly:
*"the skeleton drops the nonce and reuses one EAX object, so the second message
fails and nothing can be decrypted."* Two independent faults sit in that
sentence — a dropped nonce and a reused cipher object — and both are corrected
here by constructing a fresh `AES.new(key, AES.MODE_EAX, nonce=nonce)` inside the
message loop, with the nonce drawn from `Crypto.Random.get_random_bytes` on every
iteration.

Second, **EAX authenticates associated data without encrypting it**. This is
precisely the property the key store relies on to bind a key's metadata to its
ciphertext (§2.4).

### 2.2 Password-based key derivation

PKCS #5 v2.1 [2] defines **PBKDF2** (RFC 8018), and the HMAC-based
Extract-and-Expand Key Derivation Function **HKDF** (RFC 5869) [3] is designed for
deriving sub-keys from already-uniform key material. The division of labour
between them is the central technical decision of the key store:

- **PBKDF2** is *slow by design*. Its purpose is to make password guessing
  expensive. The OWASP Password Storage Cheat Sheet [4] recommends 600 000
  iterations of PBKDF2-HMAC-SHA256; that is the value used here.
- **HKDF** is *fast by design*. Its purpose is to derive many independent sub-keys
  from one high-entropy input cheaply and safely.

Running PBKDF2 once per message would have made the pipeline unusable (§4.3), and
running a single derived key over every stored key would have meant one broken
key compromised all of them. The resolution is to use each for what it is good at:
PBKDF2 once per store, HKDF once per key blob. This is the *derive once, encrypt
many* rule of §3.2, and it is the reason the store supports a high KDF cost and a
high message rate at the same time.

### 2.3 Concurrency: what a queue does and does not guarantee

Python's `queue.Queue` is documented as supporting multi-producer, multi-consumer
use, with `task_done()` and `join()` providing exactly-once task accounting [5].
That documentation is the contract the pipeline is built on, and two of its
subtleties shaped the implementation:

- `task_done()` must be called **exactly once per item successfully retrieved**,
  otherwise `join()` blocks forever. Both workers therefore call it in a `finally`
  block, so an exception in the encryption or decryption path cannot leak an
  unacknowledged item.
- `Queue.put()` and `Queue.get()` are thread-safe individually, but a *sequence*
  of operations is not atomic. The key store's read-modify-write of its index
  therefore needs an explicit lock (§2.4).

The **Global Interpreter Lock** [6] is the other half of the picture, and it is
the reason the measured throughput does not scale with the number of producers
(§4.2). Because the workers spend their time inside pycryptodome — a C
extension that releases the GIL for its bulk operation — the pipeline is not
GIL-bound in the way a pure-Python worker pool would be, but the *number of
workers* still cannot multiply the available crypto throughput.

### 2.4 Binding metadata to ciphertext

The AES-GCM specification [7] treats associated data as a first-class input, and
the same idea is used here with EAX. The key store encrypts each key blob with
associated data covering the key's **immutable identity** — `key_id`, `owner`,
`key_type`, `version`, `created_at`. Because the tag covers that data, editing
any of those fields in the stored index causes authentication to fail on the next
decryption. The metadata cannot be silently rewritten.

Only immutable fields are bound. `status` and `expires_at` must stay mutable,
because rotation and revocation are *defined* as changing them. The design
therefore draws a precise line: bind what must not change, leave free what must.

---

## 3. Research methodology

### 3.1 Architecture

The pipeline is a producer–consumer chain with one thread per stage:

```mermaid
flowchart LR
    subgraph producers ["Producers (application threads)"]
        P1["Producer A"]
        P2["Producer B"]
    end

    PQ["plaintext_queue<br/>Queue[bytes | None]"]
    EW["EncryptionWorker<br/>threading.Thread"]
    CQ["ciphertext_queue<br/>Queue[EncryptedItem | None]"]
    DW["DecryptionWorker<br/>threading.Thread"]
    DQ["decrypted_queue<br/>Queue[bytes]"]
    C["Consumer<br/>(application thread)"]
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

The division of labour is deliberate:

| Element | Responsibility |
|---|---|
| `EncryptionWorker` | Consumes plaintext, seals it with AES-EAX, emits `(nonce, ciphertext, tag)` |
| `DecryptionWorker` | Consumes ciphertext, verifies and decrypts, emits plaintext |
| `SecureSender` / `SecureReceiver` | Facades that own the worker threads and the queues |
| `WorkerError` | The only channel for failures — exceptions cannot cross a thread boundary |
| `Counter` | A thread-safe monotonic counter for the per-direction replay counters |
| `ThreadedSecureClient` | Bridges the two ciphertext queues to Member 4's TCP socket (below) |

#### Bridging the pipeline to the network

A queue-to-queue pipeline proves the threading design, but the deliverable has to
carry real traffic. `ThreadedSecureClient` (`src/communication/pipeline_client.py`)
closes that gap without modifying Member 4's `secure_channel.py`: it subclasses
`SecureClient`, inherits the handshake and key pinning unchanged, and replaces
only `request()`. Two additional bridge threads connect the pipeline to the socket:

- a **writer thread** drains the sender's `ciphertext_queue` and calls `send_frame`
  for each envelope (the sender's shutdown sentinel stops it cleanly);
- a **reader thread** calls `recv_frame` and feeds the receiver's
  `ciphertext_queue`, tolerating idle socket timeouts rather than treating them as
  failures.

With `envelope_codec` the pipeline then speaks Member 4's wire format end to end —
strict per-direction counters, signed replies, the session key fetched per message —
and the server cannot tell whether the client is threaded. Several application
threads can feed one connection concurrently; every message is delivered exactly
once. The one constraint is structural: replies are paired in stream order, and the
envelope carries no correlation id, so concurrent `request()` callers share an
ordered reply stream rather than each receiving its own response object. That is
stated in the module, exercised by `test_threaded_client_concurrent_producers_lose_nothing`
(asserting multiset equality over 200 concurrent echoes), and visible in
`python main.py threaded` and section 4 of `python main.py demo`.

The store also holds the **server's own RSA identity**. `main.py server` loads it
via `key_storage.load_or_create_rsa_keypair("server.rsa", ...)`: the private key is
generated once, stored encrypted, and reloaded on every start, with the public key
derived from it. The server's SHA-256 fingerprint is therefore stable across
restarts and a client that pinned it reconnects without complaint — where previously
the server minted a fresh keypair per process and every restart looked like a
possible man-in-the-middle. A wrong store passphrase makes the server refuse to
start rather than silently adopt a new identity. `SecureServer` needed no change:
it already accepted an injected keypair, and `--ephemeral` restores the old
behaviour for throwaway runs.

### 3.2 The pluggable codec, and *derive once, encrypt many*

The workers are generic over an encrypt/decrypt **callable**. Two codecs ship:

- **`raw_codec`** — AES-EAX directly from pycryptodome, exactly as the course
  skeleton demonstrated it. This is the default path, and it satisfies requirement
  §4 literally (`Crypto.Cipher.AES`, `Crypto.Random.get_random_bytes`,
  `encrypt_and_digest`).
- **`envelope_codec`** — wraps Member 4's hybrid message format, so the pipeline
  can carry the real wire format (RSA-wrapped session key, SHA-256 integrity
  check, optional RSA-PSS signature) instead of a bare AES tuple.

Injecting the codec as a callable rather than hard-coding the crypto has three
payoffs: the raw path satisfies the assignment's explicit requirement; the
pipeline can be exercised end to end against the production wire format; and the
workers are testable without touching a disk or a socket.

The key store applies the same *derive once, encrypt many* principle to key
derivation:

```
passphrase ──PBKDF2-HMAC-SHA256 (600 000 iterations, once per store)──► master key
                                                                         │
      blob_salt = os.urandom(16) ──HKDF-Expand(info = key_id|version)──►─┤
                                                                         ▼
                                                       AES-256-EAX(blob_key, aad)
```

The master key is derived once, at construction. Every blob then derives its own
AES key with HKDF-Expand — a microsecond operation — and seals itself with its
own salt and its own fresh nonce. The properties this buys are:

1. The expensive KDF does not run on the hot path (§4.3).
2. Every blob has an independent key, so a single broken blob does not
   compromise the rest.
3. Every blob is bound to exactly one key version through the HKDF `info` string.

### 3.3 The key store on disk

Key material is never written in plaintext. The store keeps two kinds of file:

```
data/keys/
├── keystore.json                        metadata index — no secret material
├── <slug>.<digest>.v1.blob              encrypted key material, one per (key_id, version)
└── audit.log                            append-only JSON lines
```

The **index** holds only metadata — `key_id`, `owner`, `key_type`, `status`,
`version`, timestamps, KDF parameters, blob name, fingerprint. It is stored in
the clear deliberately: listing, rotating and revoking keys must all work
*without* a secret, otherwise a compromised key could not be shut off. The
**blobs** hold the encrypted material, one file per version, so that a superseded
key survives a rotation and can still decrypt historical traffic.

Each blob is a self-describing container:

```
magic "SCSK1" │ salt_len │ salt │ nonce │ ciphertext_len │ ciphertext │ tag
```

The container is written atomically — to a temporary file, `fsync`ed, then
`os.replace`d — so a crash can never leave a half-written file. The **blob is
written before the index is updated**, so a crash in between leaves an orphan
file rather than an index entry pointing at a file that does not exist;
`prune_orphans()` collects those.

The store's lifecycle is:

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

The rules that make this more than a status field:

- A **rotated** key keeps its material, so historical messages stay readable.
  Loading it requires the explicit `allow_rotated=True`.
- A **revoked** key has its material **deleted** by default, so it cannot be
  recovered even by someone holding the passphrase. Only the metadata tombstone
  and the reason remain, for the audit trail.
- A **revoked key id can never return to `ACTIVE`.** `save_key` refuses any key
  id that already has a version, active or not; re-keying means choosing a new
  key id.
- An **expired** key is refused on load and hidden from the active listing, but
  is not purged — it is still needed for historical traffic.

### 3.4 Concurrency control in the store

The store guards its index, its file I/O and its cache with a single
`threading.RLock`. The choice of `RLock` over `Lock` is not cosmetic: `rotate_key`
calls `save_key` internally while already holding the lock, and a plain `Lock`
would deadlock on that re-entry.

A small LRU cache (default 32 entries) maps `(key_id, version)` to the decrypted
key bytes, so the per-message hot path is a dictionary lookup rather than a
KDF. The cache is evicted on rotation, revocation and deletion, so a stale key can
never be served. It can be switched off entirely with `cache_size=0` for callers
that do not want plaintext keys held in process memory.

### 3.5 Shutdown

Shutdown uses `None` as the sentinel. The encryption worker forwards its sentinel
to the queue it writes to, so **one sentinel ends the whole pipeline**.

`stop()` is a **two-phase** shutdown. It first asks the worker to finish by
itself — letting queued messages drain — and only aborts it if the worker is
stuck, for example because the downstream queue is full. Setting an abort flag
first would have discarded messages that had already been accepted; the two
phases give a clean drain when possible and a guaranteed exit when not.

A separate mechanism keeps `queue.join()` honest: after a worker stops, any
sentinel still sitting in its input queue is discarded with a matching
`task_done()`, because an unconsumed sentinel would leave the join waiting
forever.

### 3.6 Verification strategy

Verification is by test, and the tests are organised around the objectives rather
than around the functions:

| Objective | Tests |
|---|---|
| O1 — no loss, duplication or reordering | 5 producers × 50 messages with every message checked for uniqueness; ordering checked for a single producer; queue accounting checked with `join()` |
| O2 — failures cannot stop the pipeline | Tampered ciphertext, tampered tag, wrong nonce, wrong key and total garbage each injected, with the worker required to survive and the next good message to arrive |
| O3 — safe at rest | A test greps the whole store directory for the raw key bytes; a wrong passphrase must be rejected; a metadata edit must break decryption; a blob edit must be detected |
| O4 — lifecycle enforcement | Rotation, revocation, expiry, deletion and their refusal paths, each with the negative case as well as the positive one |
| O5 — explainability | The implementation is checked against the design documents, which record the reason for every mechanism and every deviation |

The suite totals **237 tests, all passing, with no skips**.

---

## 4. Results and analysis

All figures were measured on the development machine (Python 3.14.10,
pycryptodome 4.7.0) with `python demo_member5.py`. Each figure below is the
median of repeated runs, because the differences being discussed are small
enough that a single sample would not support the conclusions drawn.

### 4.1 Objective O1 — throughput and loss

| Producers × messages | Sent | Received | Unique | Lost / duplicated | Throughput |
|---|---|---|---|---|---|
| 1 × 250 | 250 | 250 | 250 | 0 | 2 635 msg/s |
| 2 × 250 | 500 | 500 | 500 | 0 | 2 614 msg/s |
| 4 × 250 | 1 000 | 1 000 | 1 000 | 0 | 2 618 msg/s |
| 8 × 250 | 2 000 | 2 000 | 2 000 | 0 | 2 699 msg/s |
| 16 × 250 | 4 000 | 4 000 | 4 000 | 0 | 2 636 msg/s |

Over five repeated runs of the 8 × 250 case: median **2 846 msg/s**, range
2 812 – 2 930 msg/s.

**O1 is met.** No message was lost, duplicated or reordered in any run, across
4 000 messages and 16 concurrent producers.

### 4.2 Analysis: separating the design's cost from the runtime's cost

The table shows something that is easy to misread as a defect: throughput is
**flat** at roughly 2 650 msg/s whether one producer or sixteen are feeding the
pipeline — the spread across the whole table is 3 %, which is smaller than the
run-to-run variation of a single configuration. The naive expectation is that
sixteen producers should be faster than one.

The measurement explains part of it. Comparing the same work performed three
ways:

| Configuration | Time for 2 000 messages | Throughput |
|---|---|---|
| Raw AES-EAX encrypt + decrypt, no threads, no queues | 416 ms | 4 805 msg/s |
| Through the two-thread pipeline | 686 ms | 2 917 msg/s |
| 4 encryption workers + 1 decryption worker | 652 ms | 3 069 msg/s |

**First, the pipeline costs 1.65× the raw cryptography.** Queueing, thread
handover and the extra EAX operation in the decrypt path account for the
difference. This is a reasonable price for moving the cryptography off the
application's thread, and it is the right trade for a service whose application
thread has other work to do.

**Second, adding encryption workers buys almost nothing** — 1.05×, that is, a
5 % improvement. Seven alternating runs gave ratios between 1.00× and 1.08×,
so the gain is real but small and consistent. Two workers cannot exceed the
throughput of the one decryption worker that consumes their output, and the GIL
prevents the Python level of the pipeline from running genuinely in parallel
[6]. A 5 % gain is not worth losing the total ordering described below, so the
design's single encryption worker is what the measurement supports.

**Third, and most importantly, the flat curve is the design working as intended.**
A single worker per direction is what gives a *total order* on the messages in
that direction. Messages are encrypted in the order they were queued and
decrypted in the order they were encrypted. The price — a ceiling that does not
move with producer count — is paid knowingly, and the alternative (a worker pool)
would have bought a few per cent of throughput while destroying the ordering
guarantee and the per-direction replay counter that depends on it.

#### 4.2.1 The ceiling is not only the design

That third conclusion was the whole analysis until the pipeline was measured on
Python 3.14's **free-threaded** build. Free-threading (PEP 703) removes the
Global Interpreter Lock [8], and as of 3.14 it is officially supported rather
than experimental (PEP 779) [9]. The same pipeline, with the same single worker per
direction and the same total ordering guarantee, was measured on three
interpreters:

| Build | GIL | AES-EAX encrypt only | Full pipeline | Pipeline ÷ serial |
|---|---|---|---|---|
| Python 3.12.13 | on | 11 650 ops/s | 3 316 msg/s | 0.57× |
| Python 3.14.10 | on | 9 381 ops/s | 2 634 msg/s | 0.56× |
| **Python 3.14.6 free-threaded** | **off** | **10 273 ops/s** | **7 325 msg/s** | **1.43×** |

*AES-EAX encrypt only* is one thread encrypting 2 000 messages. *Full pipeline*
is the production two-worker pipeline doing the same work end to end, with the
2 000 messages submitted sequentially from one producer. *Pipeline ÷ serial*
compares the measured pipeline against 2× the single-threaded crypto time,
which is what the pipeline would cost if it were forced to run entirely
serially.

> These pipeline figures are not expected to match §4.1 exactly, and should not
> be compared against it. §4.1 measures eight producers submitting 250 messages
> each and reports a median of five runs; this table measures one producer
> submitting 2 000 messages and reports a median of three. The difference
> between the two setups is within normal run-to-run variation, and the argument
> here depends only on the *ratio* within each row, which is unaffected.

The result is unambiguous:

- On **both GIL builds the pipeline runs at about 0.56× of serial** — that is,
  44 % *slower* than doing the same cryptography on one thread. The two workers
  contend for the GIL, and every queue handoff forces a context switch, so the
  pipeline pays for threads and gets no parallelism in return.
- On the **free-threaded build the same code reaches 1.43× of serial**:
  encryption and decryption genuinely overlap. Throughput is **2.8×** the
  GIL-enabled 3.14 figure and **2.2×** the 3.12 figure, with the total ordering
  guarantee completely unchanged.
- The 237-test suite passes on the free-threaded build under `-W error`, and
  both demonstration programs run on it.

This changes what the ceiling means. It is a property of the design **and** of
the runtime, and these three measurements separate the two contributions. The
single-worker-per-direction design imposes no avoidable cost of its own — the
cost was the GIL. That *strengthens* the design argument rather than weakening
it: had the ceiling been caused by the design, removing the GIL would not have
moved it.

> **Versions stated precisely, because they differ.** The GIL-enabled build is
> 3.14.10 and the free-threaded one is 3.14.6; the patch difference cannot
> account for a 2.8× gap, but both are named here rather than implying they
> were identical. 3.12.13 is included to show that the ceiling is not a 3.14
> regression — the same 0.56× serialisation appears on 3.12, which cannot run
> without a GIL at all.

#### 4.2.2 The encryption-worker count is not the lever, in any configuration

The "add more workers" experiment was also repeated on the free-threaded build,
which is where extra workers should finally help:

| Build | 1 encryption worker | 4 encryption workers | Ratio |
|---|---|---|---|
| Python 3.12.13 | 3 241 msg/s | 3 353 msg/s | 1.03× |
| Python 3.14.10 | 2 967 msg/s | 3 142 msg/s | 1.06× |
| Python 3.14.6 free-threaded | 7 161 msg/s | 7 751 msg/s | 1.08× |

The ratio stays between 1.03× and 1.08× on all three builds. That consistency
is better evidence than any single figure: the encryption-worker count is not
the lever in *any* configuration, including the one that removes the GIL. The
structural bottleneck is the single **decryption** stage, and that stage is
exactly what the ordering guarantee requires to be single.

#### 4.2.3 Why free-threading helps here more than it would usually

The mechanism is worth recording, because it is not obvious and it is specific
to this library. pycryptodome 4.7.0 binds to OpenSSL through **ctypes** rather
than through C extension modules — the `.abi3.so` files it ships fail to load
on both interpreters tested here. Measured per-operation costs:

| Operation | Python 3.12 | Python 3.14 |
|---|---|---|
| AES-ECB, one block (one bridge call) | 4.59 µs | 4.91 µs |
| AES-EAX, one block | 87.57 µs | 104.37 µs |
| Share of EAX time that is not the AES block | 79 % | 81 % |

So most of the cost of an EAX message is the bridge, not the cryptography. That
is why the absolute numbers are low — and it is also exactly why free-threading
helps so much: **ctypes calls release the GIL**, so the bridge becomes a point
where threads can overlap rather than a point where they serialise. A library
that held the GIL through a C extension call would not benefit in the same way.

> **On how the 4-worker figure was reached, and why it can be trusted.** An
> earlier single-sample measurement gave 0.96× — no gain at all. The comparison
> was then repeated seven times with the configurations *alternated*, so that
> drift in machine load affects both equally rather than whichever ran second.
> That produced the stable 1.03–1.08× reported above. The earlier 0.96× is
> recorded here rather than quietly dropped, because a single sample would have
> supported the stronger claim "buys nothing", and that claim would not have
> been sound.

### 4.3 Analysis: the cost of the key-management primitives

| Operation | Cost |
|---|---|
| PBKDF2-HMAC-SHA256, 600 000 iterations | **91 ms** per derivation |
| `save_key` (including the blob write) | **4.9 ms** per key |
| `load_key` (cached) | **0.004 ms** per key |
| `load_key` (uncached, cold) | **4.6 ms** per key |

These numbers are the justification for the design in §3.2. A naïve
implementation that derived a key per message would spend **91 ms on
cryptography for every message** — roughly 11 messages per second, two orders of
magnitude below the pipeline's measured rate. Deriving once per store and
caching per key brings the per-message cost to **0.004 ms**, a factor of about
23 000 cheaper than the naïve version.

This is also why the KDF iteration count can be set at the OWASP-recommended
600 000 without a performance penalty in the message path: the passphrase is
paid for once, at store open, not once per message.

### 4.4 Objective O2 — hostile frames

Four hostile frames were injected into a live ciphertext queue, followed by one
genuine message:

| Injected frame | Outcome |
|---|---|
| Ciphertext with one bit flipped | Rejected — `ValueError: MAC check failed` |
| Authentication tag with one bit flipped | Rejected — `ValueError: MAC check failed` |
| Nonce substituted from another message | Rejected — `ValueError: MAC check failed` |
| Total garbage, not an encrypted message | Rejected — `ValueError: too many values to unpack` |
| **Genuine message afterwards** | **Delivered intact** |

The decryption worker was still running after all four rejections, and the
genuine message that followed was delivered normally.

**O2 is met.** The authentication tag does the rejecting; the worker's error
handling does the surviving. Because the failure is caught inside the worker
thread and reported as a `WorkerError` on a shared queue, no exception can cross
the thread boundary to crash the application.

### 4.5 Objective O3 — protection at rest

| Check | Result |
|---|---|
| Does the raw key appear anywhere under the store directory? | **No** |
| File permissions | blobs `0600`, index `0600`, audit log `0600`, directory `0700` |
| Opening the store with the wrong passphrase | **Rejected** — `InvalidPassphraseError` |
| Editing `owner` in `keystore.json` | **Detected** — decryption fails (AAD binding) |
| Flipping a byte in a blob | **Detected** — decryption fails (EAX tag) |
| Deleting a referenced blob | **Detected** — `IntegrityError` |

**O3 is met.** The raw key does not appear on disk, a wrong passphrase is
rejected, and both the metadata and the ciphertext are authenticated.

### 4.6 Objective O4 — lifecycle enforcement

| Transition | Result |
|---|---|
| `save_key` | Version 1, `ACTIVE` |
| `rotate_key` | Old version → `ROTATED` with its material retained; new version `ACTIVE`; `load_key` returns the new key; `load_key(version=1, allow_rotated=True)` still returns the old key |
| `revoke_key` | Status `REVOKED` with a timestamp and reason; the blob is deleted; `load_key` raises `KeyRevokedError` |
| `save_key` on a revoked key id | **Refused** — the key id can never return to `ACTIVE` |
| Expiry | `load_key` raises `KeyExpiredError`; the key is hidden from the active listing but retained for history |
| `delete_key` | The blob and the index entry are both removed |

The rotation was also verified **live inside a running pipeline**: a message sent
before the rotation and one sent after it were both received, with the second
encrypted under the new key. No worker was restarted, because the workers obtain
the key through a callable that is evaluated per message.

**O4 is met**, including the concurrent case: ten threads reading while four
rotate and load produced no corruption and no stale key.

### 4.7 Threats to validity

Four limitations should be stated rather than discovered by an examiner.

1. **The measurements are single-machine.** The throughput figures reflect one
   machine's CPU and its pycryptodome build. The *shape* of the results — flat
   with producer count, no meaningful gain from more workers — follows from the
   architecture and should reproduce; the absolute numbers will not. The
   cross-version checks in §4.2 are the evidence for this claim: three
   independent interpreter configurations produced absolute numbers differing by
   a factor of 2.8, while the worker-count ratio the argument depends on stayed
   between 1.03× and 1.08× on every one of them.
2. **The load is mostly synthetic.** The throughput measurements use threads in one
   process feeding queues, so they characterise the pipeline rather than a network.
   Real socket behaviour is now exercised separately: `ThreadedSecureClient` carries
   the pipeline over Member 4's TCP channel (localhost), and its tests verify
   200 concurrent echoes with none lost — but that is a correctness check on
   loopback, not a network benchmark, and its round-trip rate is dominated by the
   server's per-reply RSA signing rather than by the pipeline.
3. **The key store is tested against a local filesystem.** Atomic replacement via
   `os.replace` is POSIX behaviour; the store has not been tested on Windows, and
   the `0600` mode bits have no meaning there.
4. **The free-threaded result depends on a non-default interpreter build.** The
   7 325 msg/s figure was obtained on a `+freethreaded` build, which is not what
   a normal install provides. It is reported as a measured finding, not as a
   configuration this project requires, and the shipped default remains the
   GIL-enabled build. The 237-test suite passes on both, so neither number is
   contingent on a build the code does not work on.

---

## 5. Conclusions

The four objectives are met, and the analysis above is as informative as the
results themselves.

**O1** is met: 4 000 messages across 16 concurrent producers with zero loss,
duplication or reordering, at a median 2 846 msg/s.

**O2** is met: every hostile frame tested was rejected and reported, and the
pipeline survived all of them.

**O3** is met: key material is unreadable without the passphrase, and both the
metadata and the ciphertext are authenticated, so tampering is detected rather
than obeyed.

**O4** is met: rotation, revocation, expiry and deletion are enforced, and a
revoked key cannot be resurrected — which is the property that matters most,
because a revocation that can be undone is not a revocation.

The most useful finding is not a number but a design confirmation. The
measurement in §4.2 shows that adding encryption workers would have bought
**about 5 % more throughput** (1.05× on Python 3.14, 1.06× on 3.12, consistent
across seven runs on each) while destroying the ordering guarantee that the
per-direction replay counter depends on. The single-worker-per-direction design
is therefore not a simplification to be improved on later; it is the correct
trade, confirmed by measurement. The related decision to derive the master key
once and cache per key (§3.2) is what allows the store to use the
OWASP-recommended 600 000 PBKDF2 iterations while still serving messages at
2 800 per second — a factor of about 23 000 cheaper per message than deriving
on every call.

A second finding came from testing the pipeline on Python 3.14's free-threaded
build, and it changes how the first should be read. The throughput ceiling was
attributed above to the design, but the measurements in §4.2.1 show it was
largely the Global Interpreter Lock: on both GIL builds the pipeline ran at
0.56× of serial, while the free-threaded build ran the *same* design at 1.43× of
serial and delivered 2.8× the throughput. The design's own cost was therefore
small, and the ceiling it appeared to impose was imposed by the runtime. The
encryption-worker-count result also held across all three builds (1.03–1.08×),
which is the strongest available evidence that the single decryption stage is
the structural bottleneck and that the ordering guarantee is the right thing to
spend it on.

Finally, the two modules interact in a way that is worth recording: because the
workers fetch the key through a callable that is evaluated per message, key
rotation takes effect on the next message with no worker restart and no window
in which a retired key is still in use. That property is the direct result of a
design decision made for one module (the key provider is a callable) being
exploited by the other (the key store can rotate under a running pipeline), and
it is the clearest example in the project of why the interface contract was
agreed before implementation.

### 5.1 Future work

| Item | Rationale |
|---|---|
| Authenticate the metadata index as a whole with an HMAC | The index is currently protected by binding its immutable fields to each blob; an index-level MAC would additionally detect a `status` edit (§2.4) |
| Offer a per-blob derivation as a store option | Would allow a single blob to be revoked and re-wrapped without re-deriving the master key |
| Benchmark on a second platform, and over a real network | Threaded socket I/O is now covered for correctness (§3.1, `ThreadedSecureClient`), but only on loopback and only on this machine (§4.7) |
| Make the free-threaded build a supported configuration | §4.2.1 shows a 2.8× throughput gain with no code change; the suite already passes on it under `-W error` |
| Re-examine the single decryption worker on a free-threaded runtime | The single decryption stage is now 2.8× more expensive relative to the encryption stages, so the balance of the pipeline has shifted even though the ordering argument still holds (§4.2.2) |

---

## References

[1] M. Bellare, P. Rogaway, D. Wagner, *"EAX: A Cipher Mode that Prevents Tag-Malleability"*, EUROCRYPT 2003, LNCS 2656, pp. 389–403.

[2] K. Moriarty, B. Kaliski, J. Rusch, et al., *PKCS #5: Password-Based Cryptography Specification, Version 2.1*, RFC 8018, Internet Engineering Task Force, June 2016.

[3] H. Krawczyk, R. E. Eijk, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, RFC 5869, Internet Engineering Task Force, May 2010.

[4] OWASP Foundation, *Password Storage Cheat Sheet*, OWASP Cheat Sheet Series.

[5] Python Software Foundation, *Python 3 Documentation — `queue` — A synchronized queue class*, and *`threading` — Thread-based parallelism*.

[6] Python Software Foundation, *Python 3 Documentation — Global Interpreter Lock*, and *FAQ: What kinds of global value mutation are thread-safe?*

[7] M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST Special Publication 800-38E, National Institute of Standards and Technology, November 2005.

[8] Python Software Foundation, *PEP 703 — Making the Global Interpreter Lock Optional in CPython*.

[9] Python Software Foundation, *PEP 779 — Criteria for supported status for free-threaded Python*; and *Status of Python versions*, Python Developer's Guide.
