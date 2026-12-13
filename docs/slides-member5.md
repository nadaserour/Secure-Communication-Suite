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

- `src/communication/secure_sender.py`, `secure_receiver.py`, `pipeline_client.py`
- `src/key_management/key_storage.py`
- 236 tests, all passing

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

- One thread per stage; the cryptography runs on worker threads, not the caller's
- `None` sentinel: one signal ends the whole pipeline
- Failures become `WorkerError` records — exceptions cannot cross a thread boundary
- `ThreadedSecureClient` bridges the queues to Member 4's live TCP channel (`python main.py threaded`) — the server cannot tell the difference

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
| | same pipeline, free-threaded build | **7 325 msg/s** — 2.8× |
| **O2** | 4 hostile frames injected | **4 rejected, worker alive, next genuine message delivered** |
| **O3** | raw key searched across the store directory | **not found**; wrong passphrase rejected; metadata and blob edits both detected |
| **O4** | rotate / revoke / expire / delete | **all enforced**, including refusal to reactivate a revoked key |

**Cost of the key-management primitives**

| Operation | Cost |
|---|---|
| PBKDF2 (600 000 iterations) | 91 ms — paid **once per store** |
| `load_key` (cached) | **0.004 ms** per message |
| `load_key` (uncached) | 4.6 ms per message |

> **Speaker notes.** The headline is O1: four thousand messages across sixteen
> concurrent producer threads with zero loss, zero duplication and zero reordering. The
> second headline is on the right of the table: 0.004 milliseconds per key lookup. That
> is the number that justifies the design on the previous slide — it is about
> twenty-three thousand times cheaper than deriving a key per message would have been,
> which is what lets me use the OWASP-recommended iteration count and still serve
> twenty-eight hundred messages a second.
>
> The third row is the one I want them to notice: the *same* pipeline on the
> free-threaded build does 7 325 messages a second. That is the subject of the next
> slide, and it is the reason I no longer believe the throughput ceiling was my design.

---

## Slide 8 — Analysis: the ceiling was the GIL, not the design

**The same design, 2.8× the throughput, once the GIL is gone**

| Build | GIL | AES-EAX (1 thread) | Full pipeline | Pipeline ÷ serial |
|---|---|---|---|---|
| Python 3.12.13 | on | 11 650 ops/s | 3 316 msg/s | 0.57× |
| Python 3.14.10 | on | 9 381 ops/s | 2 634 msg/s | 0.56× |
| **Python 3.14 free-threaded** | **off** | 10 273 ops/s | **7 325 msg/s** | **1.43×** |

- **On both GIL builds the pipeline runs at 0.56× of serial** — 44 % *slower* than doing the same crypto on one thread. The workers fight for the GIL and every queue handoff forces a context switch
- **On the free-threaded build the same code reaches 1.43× of serial** — encryption and decryption genuinely overlap
- The **ordering guarantee is unchanged** on all three — so the design imposes no avoidable cost of its own
- 4 encryption workers give **1.03×, 1.06×, 1.08×** on the three builds — the encryption-worker count is not the lever in any configuration; the single *decryption* stage is the structural bottleneck

> **Speaker notes.** This is the slide I would lead with, because it is the one where
> the analysis actually changed my own mind. The obvious instinct is that sixteen
> producers should be faster than one, and when throughput was flat I assumed a bug.
> Measuring the alternatives showed something more interesting than a bug.
>
> On both GIL builds the pipeline is *slower than doing the cryptography serially* —
> 0.56× of serial. That is not a design property, it is the GIL: the two workers
> contend for it and every queue handoff forces a context switch. Then I ran the same
> code, with the same single worker per direction and the same total ordering
> guarantee, on Python 3.14's free-threaded build, and it reached 1.43× of serial and
> 2.8× the throughput. Encryption and decryption genuinely overlapped.
>
> That is the argument. If the ceiling had been caused by my design, removing the
> GIL would not have moved it. It moved by a factor of 2.8. So the design imposes no
> avoidable cost of its own — the cost was the runtime.
>
> And the 4-worker result is the other half of the evidence. Adding encryption
> workers gives between 1.03× and 1.08× on all three builds, including the one that
> removes the GIL. The bottleneck is the single *decryption* stage, which is exactly
> the stage the ordering guarantee needs to be single. A worker pool would have
> destroyed the ordering guarantee to buy five per cent.
>
> One honesty note if it comes up. An earlier single-sample measurement gave 0.96×,
> meaning no gain at all. Repeating the comparison seven times with the
> configurations alternated to cancel out drift in machine load is what turned that
> into the stable 1.03–1.08× above. I would rather report the number I can defend
> than the stronger one I cannot.
>
> The free-threaded build is not the default, and the versions differ slightly —
> 3.14.10 GIL-enabled against 3.14.6 free-threaded. A patch difference cannot explain
> a factor of 2.8, but I would rather state both versions than imply they were
> identical. The suite passes on both under `-W error`.

---

## Slide 9 — Limits, conclusions, and what comes next

**Honest limits**
- Single-machine measurements — the *shape* should reproduce, the absolute numbers will not
- Synthetic in-process load — not a network benchmark
- Local filesystem only — `os.replace` atomicity is POSIX behaviour
- The free-threaded result needs a non-default interpreter build — measured finding, not a requirement

**Conclusions**
- O1–O4 all met, with the negative results as informative as the positive ones
- The strongest single property: **a revoked key cannot be resurrected**
- The clearest design payoff: rotation takes effect **on the next message**, because the
  worker fetches the key through a callable evaluated per message
- The most useful correction: **the throughput ceiling was the GIL, not the design** — same code, 2.8× once it is gone
- The server now keeps **one RSA identity across restarts**, loaded from the encrypted store — its pinned fingerprint no longer breaks on every restart

**Next**
- Index-level HMAC, so a `status` edit is detected too
- Make the free-threaded build a supported configuration — 2.8× with no code change, and the suite already passes on it
- Benchmark on a second platform and over a real network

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
| 1 | **Why not just use a thread pool instead of a single worker per direction?** | Measured on three interpreters: four encryption workers gave 1.03×, 1.06× and 1.08×. The bottleneck is the single *decryption* stage, not the encryption workers, and that stage is single precisely because the ordering guarantee needs it. A pool would destroy the total ordering per direction to buy five per cent. |
| 2 | **Is a single worker a bottleneck?** | Yes, and the cost is measured — but the ceiling is not only the design. On both GIL builds the pipeline ran at 0.56× of serial; on the free-threaded build the same code ran at 1.43× of serial and 2.8× the throughput. Most of the ceiling was the GIL. |
| 3 | **Why is the metadata not encrypted too?** | Because listing and revocation must work *without* the passphrase. If the index were sealed, a compromised key could not be shut off. The material is sealed; the metadata is authenticated by being bound to each blob as associated data. |
| 4 | **What stops someone editing `status: REVOKED` back to `ACTIVE`?** | Two things: `load_key` refuses revoked records regardless, and revocation deletes the material by default, so there is nothing left to resurrect. An index-level HMAC would close the gap fully — it is listed as future work. |
| 5 | **Why PBKDF2 rather than bcrypt or Argon2?** | The interface contract allows any of them. PBKDF2 with 600 000 iterations is the OWASP recommendation and is implemented in the standard library, so it has no platform dependency. Argon2 would be preferable if a dependency were acceptable. |
| 6 | **Why derive once per store rather than per key?** | Deriving per key would cost 91 ms per message. The compromise is PBKDF2 once for the master key and HKDF per blob — each blob still gets an independent key and salt, and the hot path costs 0.004 ms. |
| 7 | **What happens if the queue is full?** | `put()` blocks, which is the intended backpressure. `stop()` is a two-phase shutdown so backpressure cannot prevent the service from stopping. |
| 8 | **How is ordering guaranteed?** | One worker per direction consumes its queue in FIFO order, so the order is total within a direction. Across independent producers the order is arrival order, which is all that can be guaranteed. |
| 9 | **Why `RLock` and not `Lock`?** | `rotate_key` calls `save_key` internally while already holding the lock. A plain `Lock` would deadlock on that re-entry. |
| 10 | **Could a tampered frame crash the service?** | No. Tested four ways — flipped ciphertext bit, flipped tag, substituted nonce, total garbage — and the worker survived all of them and delivered the next genuine message. |
| 11 | **Does the key store protect against an attacker who has the passphrase?** | No, and it does not claim to. The threat model is an attacker who obtains the disk. See §3 of the report. |
| 12 | **How does this integrate with the TCP service?** | Two ways. The envelope codec wraps Member 4's hybrid format, so the pipeline carries the production wire format; `ThreadedSecureClient` bridges the queues to the live socket for `python main.py threaded`. And the server's RSA keypair is loaded from the encrypted store at startup, so its pinned fingerprint survives restarts — verified by a restart test and a negative control with an ephemeral key. |
| 13 | **Isn't the throughput ceiling a design flaw?** | No, and the free-threaded measurement is what proves it. If the ceiling were caused by the design, removing the GIL would not have moved it. It moved by 2.8× with the same code and the same ordering guarantee, so the ceiling was the runtime's. The design's own cost is small. |
| 14 | **Should we ship on the free-threaded build then?** | It works — 236 tests pass under `-W error` and both demos run on it — but I would not make it the project default. It is a separate install rather than a normal `python3.14`, and a teammate's setup failing on presentation day costs more than 2.8× of a number nobody grades. Keep the default GIL-enabled and report the free-threaded figure as a measured finding. |
| 15 | **Why is pycryptodome pinned to exactly 4.7.0?** | Because every measured figure in the report was taken on that version. It binds to OpenSSL through ctypes rather than C extensions, which is why the absolute throughput is what it is — 79–81 % of an EAX message is the bridge, not the AES block. Pinning stops a teammate installing a build whose bridge behaves differently. |
| 16 | **You said the ceiling was the design earlier in the talk, then the GIL. Which is it?** | Both, and the measurements separate them. The *shape* — flat with producer count, one decryption stage as the bottleneck — is the design, and it is deliberate. The *absolute* ceiling was mostly the GIL. The three-interpreter table is how I tell them apart rather than guessing. |
