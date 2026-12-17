"""Concurrent encryption pipeline (Member 5).

`EncryptionWorker` is the threaded half of the communication pipeline: it takes
plaintext off a queue, encrypts it with AES-EAX, and puts the result on an output
queue. The caller never blocks on the cryptography, so a burst of messages is
processed in the background while the application keeps working.

The class builds on the course's `EncryptionWorker` skeleton and fixes the two
defects the skeleton had:

1. **A fresh AES-EAX cipher object per message.** An EAX object may encrypt only
   once; reusing it makes the second message fail.
2. **The nonce is carried through.** The skeleton dropped it, so nothing could be
   decrypted afterwards. Here every message is `(nonce, ciphertext, tag)`.

Two codecs are provided:

* `raw_codec`      - AES-EAX straight from pycryptodome, exactly as the skeleton
  demonstrated it. This is the default path.
* `envelope_codec` - Member 4's hybrid message format, so the pipeline can carry
  the real wire format (RSA-wrapped session key, SHA-256 integrity check,
  optional RSA-PSS signature) instead of a bare AES tuple.

Both codecs are plain callables, so a test can inject a mock and the workers can
be exercised without touching the disk or the network.

Shutdown uses `None` as the sentinel. A worker that receives `None` stops and
propagates `None` to the queue it writes to, so one sentinel ends the whole
pipeline.
"""
import logging
import queue
import threading
import time
from typing import Callable, NamedTuple, Optional, Union

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

LOGGER = logging.getLogger(__name__)

NONCE_LEN = 16
TAG_LEN = 16
SHUTDOWN = None                 # the sentinel that ends a queue
_STOP_GRACE_S = 1.0             # how long a worker may take to stop on its own

#: What travels on the ciphertext queue: a raw AES-EAX tuple or a full envelope.
EncryptedItem = Union[tuple, bytes]


class WorkerError(NamedTuple):
    """A failure that happened inside a worker thread.

    Exceptions cannot cross a thread boundary, so a worker catches them and
    reports them as one of these on the shared error queue.
    """

    kind: str
    message: str
    original: Optional[BaseException] = None


class Counter:
    """A monotonic counter that is safe to share between threads."""

    def __init__(self, start: int = 0):
        self._lock = threading.Lock()
        self._value = int(start)

    @property
    def value(self) -> int:
        with self._lock:
            return self._value

    def next(self) -> int:
        """Return the current value and advance."""
        with self._lock:
            value = self._value
            self._value += 1
            return value

    def take(self, fn):
        """Call `fn(expected)` under the lock and advance only if it succeeds.

        Used by the receive side: a rejected message must not advance the
        expected counter, otherwise one bad frame would desynchronise the stream.
        """
        with self._lock:
            expected = self._value
            result = fn(expected)
            self._value = expected + 1
            return result


def _discard_pending(target: queue.Queue) -> None:
    """Remove items left in a queue after its worker stopped.

    Keeps `queue.join()` balanced. A shutdown sentinel that was never consumed
    would otherwise leave the join waiting forever.
    """
    while True:
        try:
            target.get_nowait()
        except queue.Empty:
            return
        target.task_done()


class EncryptionWorker(threading.Thread):
    """Encrypts plaintext from `plaintext_queue` onto `ciphertext_queue`."""

    def __init__(self, plaintext_queue: queue.Queue, ciphertext_queue: queue.Queue, *,
                 encrypt: Callable[[bytes], EncryptedItem],
                 error_queue: Optional[queue.Queue] = None,
                 poll_interval: float = 0.1,
                 name: str = "EncryptionWorker",
                 daemon: bool = True):
        super().__init__(name=name, daemon=daemon)
        self._plaintext_queue = plaintext_queue
        self._ciphertext_queue = ciphertext_queue
        self._encrypt = encrypt
        self._error_queue = error_queue
        self._poll_interval = poll_interval
        self._stop_event = threading.Event()
        self._stopped = threading.Event()

    # ------------------------------------------------------------------ state
    @property
    def stopped(self) -> bool:
        """True once the worker has finished and shut down."""
        return self._stopped.is_set()

    @property
    def error_queue(self) -> Optional[queue.Queue]:
        return self._error_queue

    # ------------------------------------------------------------------ main loop
    def run(self) -> None:
        try:
            while True:
                try:
                    item = self._plaintext_queue.get(timeout=self._poll_interval)
                except queue.Empty:
                    if self._stop_event.is_set():
                        break
                    continue
                try:
                    if item is SHUTDOWN:
                        break
                    payload = self._coerce(item)
                    self._put(self._encrypt(payload))
                except Exception as exc:                # never kill the thread
                    self._report(exc)
                finally:
                    self._plaintext_queue.task_done()
        finally:
            # Exactly one sentinel reaches the next stage, whichever way we exit.
            self._propagate_shutdown()
            self._stopped.set()

    @staticmethod
    def _coerce(item) -> bytes:
        """Accept bytes or text; anything else is a programming error."""
        if isinstance(item, str):
            return item.encode("utf-8")
        if isinstance(item, (bytes, bytearray)):
            return bytes(item)
        raise TypeError(f"plaintext must be bytes or str, not {type(item).__name__}")

    def _put(self, item: EncryptedItem) -> None:
        """Put on the output queue, staying responsive to a stop request."""
        while True:
            # Check first, so a stopping worker gives up immediately instead of
            # waiting out the timeout for every remaining item.
            if self._stop_event.is_set():
                LOGGER.warning("dropping a message: the output queue is full and "
                               "the worker is stopping")
                return
            try:
                self._ciphertext_queue.put(item, timeout=self._poll_interval)
                return
            except queue.Full:
                continue

    def _propagate_shutdown(self) -> None:
        """Forward the shutdown sentinel so the next stage stops as well."""
        deadline = time.monotonic() + _STOP_GRACE_S
        while True:
            try:
                self._ciphertext_queue.put(SHUTDOWN, timeout=self._poll_interval)
                return
            except queue.Full:
                if self._stop_event.is_set():
                    # A forced stop must not be held hostage by a full queue.
                    LOGGER.warning("could not deliver the shutdown sentinel downstream")
                    return
                if time.monotonic() >= deadline:
                    LOGGER.warning("could not deliver the shutdown sentinel downstream")
                    return

    def _report(self, exc: BaseException) -> None:
        """Record a failure instead of raising it across the thread boundary."""
        kind = type(exc).__name__
        LOGGER.warning("%s failed: %s", self.name, exc)
        if self._error_queue is not None:
            self._error_queue.put(WorkerError(kind=kind, message=str(exc), original=exc))

    # ------------------------------------------------------------------ shutdown
    def stop(self, timeout: float = 5.0) -> None:
        """Ask the worker to finish and wait for it.

        Raises ``TimeoutError`` if the thread is still running afterwards.
        """
        if self._stopped.is_set():
            return
        deadline = time.monotonic() + timeout
        # Push the sentinel, but do not spend the whole budget on it: the join
        # below still needs time.
        push_budget = min(max(0.0, deadline - time.monotonic()), _STOP_GRACE_S)
        try:
            self._plaintext_queue.put(SHUTDOWN, timeout=push_budget)
        except queue.Full:
            pass                      # the stop event below is the fallback
        # Give the worker a moment to finish by itself, then allow an abort, so a
        # blocked output queue cannot hold the shutdown hostage.
        self.join(min(max(0.0, deadline - time.monotonic()), _STOP_GRACE_S))
        if self.is_alive():
            self._stop_event.set()
            self.join(max(0.0, deadline - time.monotonic()))
        if self.is_alive():
            raise TimeoutError(f"{self.name} did not stop within {timeout} seconds")
        _discard_pending(self._plaintext_queue)


class SecureSender:
    """High-level facade over :class:`EncryptionWorker`.

    Owns the worker thread and the two queues, so an application only has to
    call ``send()`` and ``stop()``.
    """

    def __init__(self, *, encrypt: Callable[[bytes], EncryptedItem],
                 queue_size: int = 0,
                 error_queue: Optional[queue.Queue] = None,
                 ciphertext_queue: Optional[queue.Queue] = None):
        self._plaintext_queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._ciphertext_queue: queue.Queue = ciphertext_queue or queue.Queue(maxsize=queue_size)
        self._error_queue: queue.Queue = error_queue if error_queue is not None else queue.Queue()
        self._worker = EncryptionWorker(self._plaintext_queue, self._ciphertext_queue,
                                        encrypt=encrypt, error_queue=self._error_queue)
        self._started = False

    # ------------------------------------------------------------------ access
    @property
    def plaintext_queue(self) -> queue.Queue:
        return self._plaintext_queue

    @property
    def ciphertext_queue(self) -> queue.Queue:
        return self._ciphertext_queue

    @property
    def error_queue(self) -> queue.Queue:
        return self._error_queue

    @property
    def worker(self) -> EncryptionWorker:
        return self._worker

    @property
    def started(self) -> bool:
        return self._started

    # ------------------------------------------------------------------ api
    def start(self) -> "SecureSender":
        """Start the worker thread. Returns self, so calls can be chained."""
        if not self._started:
            self._worker.start()
            self._started = True
        return self

    def send(self, message: Union[str, bytes], timeout: Optional[float] = None) -> None:
        """Queue a message for encryption.

        Returns as soon as the message is queued; the encryption happens on the
        worker thread. A full queue blocks, which is the backpressure mechanism.
        """
        if isinstance(message, str):
            message = message.encode("utf-8")
        if not isinstance(message, (bytes, bytearray)):
            raise TypeError(f"message must be bytes or str, not {type(message).__name__}")
        self._plaintext_queue.put(bytes(message), timeout=timeout)

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the worker. The shutdown sentinel continues to the output queue."""
        if not self._started:
            return
        self._worker.stop(timeout)

    def errors(self) -> list:
        """Drain and return the failures reported so far."""
        found = []
        while True:
            try:
                found.append(self._error_queue.get_nowait())
            except queue.Empty:
                return found

    def join(self, timeout: Optional[float] = None) -> None:
        """Wait until every queued message has been processed."""
        self._plaintext_queue.join()


# --------------------------------------------------------------------------- codecs
def raw_encryptor(key_provider: Callable[[], bytes]) -> Callable[[bytes], tuple]:
    """Build an encryptor that seals plaintext with AES-EAX.

    Uses pycryptodome directly, as the course skeleton did: a fresh cipher
    object and a fresh nonce for every message.
    """
    def encrypt(plaintext: bytes) -> tuple:
        key = key_provider()
        if not isinstance(key, (bytes, bytearray)) or len(key) not in (16, 24, 32):
            raise ValueError("the key provider must return a 16, 24 or 32 byte key")
        nonce = get_random_bytes(NONCE_LEN)
        cipher = AES.new(bytes(key), AES.MODE_EAX, nonce=nonce)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext)
        return nonce, ciphertext, tag
    return encrypt


def raw_decryptor(key_provider: Callable[[], bytes]) -> Callable[[tuple], bytes]:
    """Build a decryptor for the tuples produced by :func:`raw_encryptor`."""
    def decrypt(item: EncryptedItem) -> bytes:
        nonce, ciphertext, tag = item
        key = key_provider()
        cipher = AES.new(bytes(key), AES.MODE_EAX, nonce=nonce)
        # raises ValueError when the tag does not match
        return cipher.decrypt_and_verify(ciphertext, tag)
    return decrypt


def raw_codec(key_provider: Callable[[], bytes]):
    """Return ``(encrypt, decrypt)`` for the raw AES-EAX path.

    Both sides use the same key, so this suits a shared session key.
    """
    return raw_encryptor(key_provider), raw_decryptor(key_provider)


def envelope_encryptor(sender: str, counter: Counter, key_provider: Callable[[], bytes], *,
                        recipient_public_pem: Optional[bytes] = None,
                        sender_private_pem: Optional[bytes] = None,
                        session_context: bytes = b""):
    """Build an encryptor for Member 4's hybrid message format.

    Give `recipient_public_pem` for the hybrid mode (a fresh AES key per message,
    wrapped for the recipient) or omit it to use the session key from
    `key_provider`.
    """
    from src.communication.message_handler import build_message

    def encrypt(plaintext: bytes) -> bytes:
        options = {"sender": sender, "counter": counter.next()}
        if recipient_public_pem is not None:
            options["recipient_public_pem"] = recipient_public_pem
        else:
            options["session_key"] = key_provider()
        if sender_private_pem is not None:
            options["sender_private_pem"] = sender_private_pem
        options["session_context"] = session_context
        return build_message(plaintext, **options)
    return encrypt


def envelope_decryptor(key_provider: Callable[[], bytes], *,
                        expected_sender: Optional[str] = None,
                        recipient_private_pem: Optional[bytes] = None,
                        sender_public_pem: Optional[bytes] = None,
                        enforce_counter: bool = False,
                        counter: Optional[Counter] = None,
                        session_context: bytes = b""):
    """Build a decryptor for Member 4's hybrid message format.

    `enforce_counter` turns on the strict per-direction counter. It is only safe
    when there is a single sender and the frames arrive in order, because a
    message from another producer would never match the expected counter.
    """
    from src.communication.message_handler import open_message

    def decrypt(item: EncryptedItem) -> bytes:
        options = {}
        if recipient_private_pem is not None:
            options["recipient_private_pem"] = recipient_private_pem
        else:
            options["session_key"] = key_provider()
        if expected_sender is not None:
            options["expected_sender"] = expected_sender
        if sender_public_pem is not None:
            options["sender_public_pem"] = sender_public_pem
        options["session_context"] = session_context

        if enforce_counter:
            if counter is None:
                raise ValueError("enforce_counter needs a counter")
            message = counter.take(lambda expected: open_message(
                item, expected_counter=expected, **options))
        else:
            message = open_message(item, **options)
        return message.plaintext
    return decrypt


def envelope_codec(sender: str, key_provider: Callable[[], bytes], *,
                   recipient_public_pem: Optional[bytes] = None,
                   sender_private_pem: Optional[bytes] = None,
                   expected_sender: Optional[str] = None,
                   recipient_private_pem: Optional[bytes] = None,
                   sender_public_pem: Optional[bytes] = None,
                   enforce_counter: bool = False,
                   session_context: bytes = b""):
    """Return ``(encrypt, decrypt)`` for Member 4's hybrid message format.

    The two directions get separate counters: one for the messages going out and
    one for the messages coming in.
    """
    send_counter = Counter()
    receive_counter = Counter()
    encrypt = envelope_encryptor(sender, send_counter, key_provider,
                                  recipient_public_pem=recipient_public_pem,
                                  sender_private_pem=sender_private_pem,
                                  session_context=session_context)
    decrypt = envelope_decryptor(key_provider,
                                  expected_sender=expected_sender,
                                  recipient_private_pem=recipient_private_pem,
                                  sender_public_pem=sender_public_pem,
                                  enforce_counter=enforce_counter,
                                  counter=receive_counter,
                                  session_context=session_context)
    return encrypt, decrypt
