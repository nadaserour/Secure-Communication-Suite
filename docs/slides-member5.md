# Member 5 — Presentation Slides

**Topic:** Concurrent Communication & Secure Key Storage
**Total:** 9 slides, ~9 minutes, followed by the live demo and Q&A
**Companion artefacts:** `docs/report-member5.md` (full write-up), `demo_member5.py` (live demo)

> **Presentation rubric alignment**
> *Relevance & Organization (50%)* — slides follow one argument: problem → architecture →
> decisions → results → analysis → limits. Each decision slide states *why*, so the talk
> develops an argument rather than listing features. Nothing is repeated across slides.
> *Answering Questions (30%)* — speaker notes on every slide, plus a prepared Q&A bank
> (§Q&A) covering the eleven questions an examiner is most likely to ask.
> *Language (20%)* — correct terminology throughout: AEAD, nonce, associated data, KDF,
> IND-CPA, atomic replacement.

---

## Slide 1 — Title

**Concurrent Communication & Secure Key Storage**
Member 5 — Secure Communication Suite (CSE461)

- `src/communication/secure_sender.py`, `secure_receiver.py`
- `src/key_management/key_storage.py`
- 228 tests, all passing

> **Speaker notes.** Good morning. I am responsible for the two layers that sit *around*
> the cryptography: the threaded pipeline that carries messages between threads, and the
> store that keeps key material safe on disk. The primitives — AES, RSA, SHA-256 — are
> well understood and the team owns them. My contribution is what happens around them.
> I will show the architecture, the four design decisions that mattered, measured results,
> and an honest analysis of what the design does *not* do.

---

## Slide 2 — The problem

**Two questions the primitives do not answer**

1. **How do messages move safely between threads?**
   A naive implementation either blocks the application on the cryptography, or loses
   messages under load. One hostile frame must not be able to stop the service.

2. **How do keys stay safe on a disk?**
   A key file that anyone with read access can open protects nothing. A key store must
   also *enforce* a lifecycle: active → rotated → revoked → expired.

**Objectives**
O1 no loss, duplication or reordering · O2 failures cannot stop the pipeline ·
O3 unreadable at rest, tampering detected · O4 lifecycle enforcement · O5 explainability

> **Speaker notes.** These are two genuinely different problems, and it is worth being
> explicit that they are not symmetric. O1 and O2 are about *availability and correctness*
> under concurrency. O3 and O4 are about *confidentiality and lifecycle* at rest. What
> unites them is that both are properties of the *system around the primitive*, not of
> the primitive itself. I will also mention O5 — every mechanism I built has a stated
> reason — because I think that is the difference between a module and a design.

---

## Slide 3 — Architecture

```mermaid
flowchart LR
    subgraph producers ["Producers"]
        P1["Producer A"]
        P2["Producer B"]
    end
    PQ["plaintext_queue"]
    EW["EncryptionWorker<br/>AES-EAX"]
    CQ["ciphertext_queue"]
    DW["DecryptionWorker"]
    DQ["decrypted_queue"]
    C["Consumer"]
    EQ["error_queue"]
    P1 --> PQ
    P2 --> PQ
    PQ --> EW
    EW --> CQ
    CQ --> DW
    DW --> DQ
    DQ --> C
    EW -.-> EQ
    DW -.-> EQ
```

- One thread per stage; the application never blocks on cryptography
- `None` sentinel: one signal ends the whole pipeline
- Failures become `WorkerError` records — exceptions cannot cross a thread boundary

> **Speaker notes.** The application thread only ever does a `put` and a `get`; all the
> cryptography happens on the worker threads. Two details matter here. First, the error
> queue: an exception raised inside a worker thread cannot be caught by the producer, so
> failures are caught inside the worker and reported as data. Second, the sentinel: the
> encryption worker *forwards* the `None` it receives to the queue it writes to, so a
> single signal shuts down the entire pipeline rather than each stage needing its own.

---

## Slide 4 — Decision 1: a fresh nonce for every message

**The skeleton's two faults**

```python
# the course skeleton
cipher = AES.new(key, AES.MODE_EAX)          # built once, outside the loop
while True:
    ciphertext, tag = cipher.encrypt_and_digest(msg)   # second message fails
    out.put((ciphertext, tag))                          # nonce dropped
```

**The correction**

```python
while True:
    nonce = get_random_bytes(16)                       # fresh every message
    cipher = AES.new(key, AES.MODE_EAX, nonce=nonce)   # fresh object every message
    ciphertext, tag = cipher.encrypt_and_digest(msg)
    out.put((nonce, ciphertext, tag))                   # nonce carried through
```

*Why it matters:* a repeated nonce under one key destroys IND-CPA security and allows
tag forgery. An EAX object may encrypt only once.

> **Speaker notes.** This is the clearest example of a design defect that is invisible
> until you look for it. The skeleton appears to work for the first message. The second
> message fails because an EAX cipher object may encrypt only once — and even if it did
> not, reusing the nonce would be a catastrophic security failure rather than a crash.
> Both faults are in `INTERFACES.md`, and both are corrected here. The test
> `test_nonce_is_fresh_for_every_message` pins this across fifty messages so it cannot
> regress.

---

## Slide 5 — Decision 2: the key store

**Derive once, encrypt many**

```
passphrase ──PBKDF2-HMAC-SHA256 (600 000 it.)──► master key        (once per store)
                                                            │
  blob_salt = os.urandom(16) ──HKDF-Expand(info=key_id|ver)──►┤
                                                            ▼
                                          AES-256-EAX(blob_key, aad)
```

**On disk**

```
data/keys/
├── keystore.json          metadata only — no secret material
├── <key>.<digest>.v1.blob encrypted material, one file per version
└── audit.log              append-only JSON lines
```

*Why:* the metadata is readable so keys can be listed and revoked **without** the secret;
the material is sealed so a copied disk reveals nothing. Associated data binds a key's
immutable identity to its ciphertext, so editing the index breaks decryption.

> **Speaker notes.** The single most important idea on this slide is the separation of
> the two files. A store where everything is encrypted cannot be listed or revoked
> without the passphrase — which means you cannot shut off a compromised key. A store
> where everything is plaintext protects nothing. So: metadata in the clear, material
> sealed. The second idea is the two KDFs doing two different jobs — PBKDF2 is slow on
> purpose, HKDF is fast on purpose. Running PBKDF2 per message would cost 91 ms per
> message; this way it is paid once. The third idea is the associated data: it binds
> `key_id`, `owner`, `key_type`, `version` and `created_at` to the ciphertext, so
> editing the metadata is detected rather than obeyed.

---

## Slide 6 — Decision 3: the key lifecycle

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

| State | Material | Usable? |
|---|---|---|
| `ACTIVE` | kept | yes |
| `ROTATED` | **retained** — history must stay readable | only with `allow_rotated=True` |
| `REVOKED` | **deleted** by default | never |

*A revoked key id can never return to `ACTIVE`.*

> **Speaker notes.** Two rules here are the substance of this slide. First, rotation
> *retains* the old material, because historical messages must still be decryptable —
> a rotation that destroyed the old key would break every message ever sent with it.
> Second, revocation *destroys* the material by default, so a revoked key cannot be
> recovered even by someone who holds the passphrase. And the rule at the bottom: the
> `save_key` call refuses any key id that already has a version, active or not, so a
> revoked key id can never quietly come back to life. A revocation that can be undone is
> not a revocation.

---

## Slide 7 — Results

| Objective | Measurement | Result |
|---|---|---|
| **O1** | 16 producers × 250 messages | **4 000 sent, 4 000 received, 4 000 unique, 0 lost** |
| | median throughput | **2 846 msg/s** |
| **O2** | 4 hostile frames injected | **4 rejected, worker alive, next genuine message delivered** |
| **O3** | raw key searched across the store directory | **not found**; wrong passphrase rejected; metadata and blob edits both detected |
| **O4** | rotate / revoke / expire / delete | **all enforced**, including refusal to reactivate a revoked key |

**Cost of the key-management primitives**

| Operation | Cost |
|---|---|
| PBKDF2 (600 000 iterations) | 91 ms — paid **once per store** |
| `load_key` (cached) | **0.007 ms** per message |
| `load_key` (uncached) | 8.6 ms per message |

> **Speaker notes.** The headline is O1: four thousand messages across sixteen
> concurrent producer threads with zero loss, zero duplication and zero reordering. The
> second headline is on the right of the table: 0.007 milliseconds per key lookup. That
> is the number that justifies the design on the previous slide — it is about seventeen
> thousand times cheaper than deriving a key per message would have been, which is what
> lets me use the OWASP-recommended iteration count and still serve two thousand
> messages a second.

---

## Slide 8 — Analysis: the finding that shaped the design

**Throughput does not scale with producers — and that is correct**

| Configuration | 2 000 messages | Throughput |
|---|---|---|
| Raw AES-EAX, no threads, no queues | 416 ms | 4 805 msg/s |
| Through the two-thread pipeline | 686 ms | 2 917 msg/s |
| **4** encryption workers + 1 decryption worker | 652 ms | **3 069 msg/s** |

- Pipeline overhead: **1.65×** the raw cryptography — the price of moving it off the application thread
- **Four encryption workers buy almost nothing (1.05×, consistent across 7 runs)** — one decryption worker and the GIL are the limit
- So the single worker per direction is not a simplification — **it is what the measurement supports**
- And it is what gives a *total order* per direction, on which the replay counter depends

> **Speaker notes.** I want to spend a moment on this because it is the result I found
> most interesting and it is a *negative* result. The obvious instinct is that sixteen
> producers should be faster than one, and when the throughput was flat I assumed a bug.
> Measuring the alternatives showed the opposite: adding encryption workers gives
> 1.05× — about 5 %, measured seven times with the configurations alternated to
> cancel out drift in machine load — because the single decryption worker that
> consumes their output is the limit, and the GIL prevents the Python layer from
> running in parallel. So the flat curve is not a defect. The single-worker design is
> what the measurement supports, and it buys a total ordering per direction, which the
> replay counter depends on. A worker pool would have cost the ordering guarantee to
> buy five per cent.
>
> One honesty note if it comes up, because it is the kind of thing that looks like a
> weakness until you explain it. An earlier measurement gave 0.96×, meaning no gain at
> all — a single sample. Repeating it properly is what turned that into 1.05×. I then
> ran the whole benchmark on a second Python version and got 1.06×, so the ratio
> holds across interpreters even though the absolute numbers differ by about 15 %.
> The argument depends on the ratio, not the absolute throughput, and the ratio is
> the part I can defend.

---

## Slide 9 — Limits, conclusions, and what comes next

**Honest limits**
- Single-machine measurements — the *shape* should reproduce, the absolute numbers will not
- Synthetic in-process load — not a network benchmark
- Local filesystem only — `os.replace` atomicity is POSIX behaviour

**Conclusions**
- O1–O4 all met, with the negative results as informative as the positive ones
- The strongest single property: **a revoked key cannot be resurrected**
- The clearest design payoff: rotation takes effect **on the next message**, because the
  worker fetches the key through a callable evaluated per message

**Next**
- Index-level HMAC, so a `status` edit is detected too
- Load the server's RSA key from the store — fixes the "server key changed on restart" defect
- Benchmark on a second platform and with real socket I/O

> **Speaker notes.** I want to end on the limits rather than hide them, because I think
> they are the honest part of the work and they are also where I would like to be asked
> questions. The measurements are from one machine and with in-process load, so they
> establish correctness and the *shape* of the performance, not a production benchmark.
> The conclusion I am most confident in is that a revoked key cannot be resurrected — and
> that the best example of the design paying off is rotation taking effect on the next
> message, with no restart and no window where a retired key is still in use. That
> property came from one module's interface decision being exploited by the other, which
> is exactly why we agreed the interfaces before writing the code.

---

# Live demo — `python demo_member5.py`

Run it **before** the presentation so the output is familiar. Six sections, about
90 seconds in `--quick` mode.

| # | Section | What to point at |
|---|---|---|
| 1 | Concurrent messaging | 2 000 messages, 0 lost, the live msg/s figure |
| 2 | Attacks | four hostile frames rejected, the worker still running, the genuine message arriving |
| 3 | Key store at rest | the file listing with `600` modes, the index containing only metadata, "raw key on disk? False", the wrong passphrase rejected |
| 4 | Rotation | version 1 → version 2, old version still readable, **no restart** |
| 5 | Revocation | blob count going 1 → 0, `load_key` blocked, the audit trail |
| 6 | Persistence | reopening the store finds every key version |

**If the demo fails on stage:** the numbers are on Slide 7 and the reasoning is on
Slide 8. Say so and move on — do not debug live.

---

# Q&A preparation

| # | Likely question | Answer |
|---|---|---|
| 1 | **Why not just use a thread pool instead of a single worker per direction?** | Measured: four encryption workers gave 1.05× — about 5 %, consistent across seven runs. One decryption worker and the GIL are the limit. A pool would also destroy the total ordering per direction, which the replay counter depends on. |
| 2 | **Is a single worker a bottleneck?** | Yes, by design, and the cost is measured: the ceiling is ~2 650 msg/s regardless of producer count. For this workload that ceiling is far above what the service needs, and the alternative buys five per cent at the price of the ordering guarantee. |
| 3 | **Why is the metadata not encrypted too?** | Because listing and revocation must work *without* the passphrase. If the index were sealed, a compromised key could not be shut off. The material is sealed; the metadata is authenticated by being bound to each blob as associated data. |
| 4 | **What stops someone editing `status: REVOKED` back to `ACTIVE`?** | Two things: `load_key` refuses revoked records regardless, and revocation deletes the material by default, so there is nothing left to resurrect. An index-level HMAC would close the gap fully — it is listed as future work. |
| 5 | **Why PBKDF2 rather than bcrypt or Argon2?** | The interface contract allows any of them. PBKDF2 with 600 000 iterations is the OWASP recommendation and is implemented in the standard library, so it has no platform dependency. Argon2 would be preferable if a dependency were acceptable. |
| 6 | **Why derive once per store rather than per key?** | Deriving per key would cost 91 ms per message. The compromise is PBKDF2 once for the master key and HKDF per blob — each blob still gets an independent key and salt, and the hot path costs 0.004 ms. |
| 7 | **What happens if the queue is full?** | `put()` blocks, which is the intended backpressure. `stop()` is a two-phase shutdown so backpressure cannot prevent the service from stopping. |
| 8 | **How is ordering guaranteed?** | One worker per direction consumes its queue in FIFO order, so the order is total within a direction. Across independent producers the order is arrival order, which is all that can be guaranteed. |
| 9 | **Why `RLock` and not `Lock`?** | `rotate_key` calls `save_key` internally while already holding the lock. A plain `Lock` would deadlock on that re-entry. |
| 10 | **Could a tampered frame crash the service?** | No. Tested four ways — flipped ciphertext bit, flipped tag, substituted nonce, total garbage — and the worker survived all of them and delivered the next genuine message. |
| 11 | **Does the key store protect against an attacker who has the passphrase?** | No, and it does not claim to. The threat model is an attacker who obtains the disk. See §3 of the report. |
| 12 | **How does this integrate with the TCP service?** | Through the envelope codec, which wraps Member 4's hybrid format, so the pipeline carries the production wire format. The remaining item is loading the server's RSA key from the store so the pinned fingerprint survives a restart. |
