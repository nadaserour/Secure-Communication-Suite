"""Concurrent decryption pipeline (Member 5).

`DecryptionWorker` is the receiving half of the communication pipeline: it takes
encrypted items off a queue, verifies and decrypts them, and puts the plaintext on
an output queue.

The worker treats a rejected message as a normal outcome, not a failure of the
thread. A tampered ciphertext, a broken authentication tag or a malformed packet
is reported on the error queue and the worker carries on with the next message.
That matters for a long-running service: one hostile frame must not be able to
stop the pipeline.

The output item is always `bytes`. The receive side has no envelope-specific
knowledge, so the same worker serves both the raw AES-EAX path and Member 4's
hybrid message format.
"""
import logging
import queue
import threading
import time
from typing import Callable, Optional

from src.communication.secure_sender import (
    SHUTDOWN,
    _STOP_GRACE_S,
    EncryptedItem,
    WorkerError,
    _discard_pending,
)

LOGGER = logging.getLogger(__name__)


class DecryptionWorker(threading.Thread):
    """Decrypts items from `ciphertext_queue` onto `decrypted_queue`."""

    def __init__(self, ciphertext_queue: queue.Queue, decrypted_queue: queue.Queue, *,
                 decrypt: Callable[[EncryptedItem], bytes],
                 error_queue: Optional[queue.Queue] = None,
                 poll_interval: float = 0.1,
                 name: str = "DecryptionWorker",
                 daemon: bool = True):
        super().__init__(name=name, daemon=daemon)
        self._ciphertext_queue = ciphertext_queue
        self._decrypted_queue = decrypted_queue
        self._decrypt = decrypt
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
                    item = self._ciphertext_queue.get(timeout=self._poll_interval)
                except queue.Empty:
                    if self._stop_event.is_set():
                        break
                    continue
                try:
                    if item is SHUTDOWN:
                        break
                    plaintext = self._decrypt(item)
                    if not isinstance(plaintext, (bytes, bytearray)):
                        raise TypeError("the decryptor must return bytes")
                    self._put(bytes(plaintext))
                except Exception as exc:                # never kill the thread
                    self._report(exc)
                finally:
                    self._ciphertext_queue.task_done()
        finally:
            # No sentinel is put on the decrypted queue: that queue is read by the
            # application, and a None there would look like a stray message.
            self._stopped.set()

    def _put(self, item: bytes) -> None:
        """Put on the output queue, staying responsive to a stop request."""
        while True:
            # Check first, so a stopping worker gives up immediately instead of
            # waiting out the timeout for every remaining item.
            if self._stop_event.is_set():
                LOGGER.warning("dropping a plaintext: the output queue is full "
                               "and the worker is stopping")
                return
            try:
                self._decrypted_queue.put(item, timeout=self._poll_interval)
                return
            except queue.Full:
                continue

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
            self._ciphertext_queue.put(SHUTDOWN, timeout=push_budget)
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
        _discard_pending(self._ciphertext_queue)


class SecureReceiver:
    """High-level facade over :class:`DecryptionWorker`."""

    def __init__(self, *, decrypt: Callable[[EncryptedItem], bytes],
                 queue_size: int = 0,
                 error_queue: Optional[queue.Queue] = None,
                 ciphertext_queue: Optional[queue.Queue] = None):
        self._ciphertext_queue: queue.Queue = ciphertext_queue or queue.Queue(maxsize=queue_size)
        self._decrypted_queue: queue.Queue = queue.Queue(maxsize=queue_size)
        self._error_queue: queue.Queue = error_queue if error_queue is not None else queue.Queue()
        self._worker = DecryptionWorker(self._ciphertext_queue, self._decrypted_queue,
                                        decrypt=decrypt, error_queue=self._error_queue)
        self._started = False

    # ------------------------------------------------------------------ access
    @property
    def ciphertext_queue(self) -> queue.Queue:
        return self._ciphertext_queue

    @property
    def decrypted_queue(self) -> queue.Queue:
        return self._decrypted_queue

    @property
    def error_queue(self) -> queue.Queue:
        return self._error_queue

    @property
    def worker(self) -> DecryptionWorker:
        return self._worker

    @property
    def started(self) -> bool:
        return self._started

    # ------------------------------------------------------------------ api
    def start(self) -> "SecureReceiver":
        """Start the worker thread. Returns self, so calls can be chained."""
        if not self._started:
            self._worker.start()
            self._started = True
        return self

    def receive(self, timeout: Optional[float] = None) -> bytes:
        """Return the next decrypted message.

        Blocks until a message arrives. Raises ``queue.Empty`` if `timeout`
        expires first.
        """
        return self._decrypted_queue.get(timeout=timeout)

    def drain(self) -> list:
        """Return every message that is already waiting, without blocking."""
        found = []
        while True:
            try:
                found.append(self._decrypted_queue.get_nowait())
            except queue.Empty:
                return found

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
        """Wait until every queued item has been processed."""
        self._ciphertext_queue.join()


def build_pipeline(encrypt: Callable[[bytes], EncryptedItem],
                   decrypt: Callable[[EncryptedItem], bytes], *,
                   queue_size: int = 0,
                   error_queue: Optional[queue.Queue] = None):
    """Create a sender and a receiver wired together.

    The receiver reads from the sender's output queue, so a message sent with
    ``sender.send(...)`` comes back out of ``receiver.receive()``.
    """
    from src.communication.secure_sender import SecureSender

    sender = SecureSender(encrypt=encrypt, queue_size=queue_size, error_queue=error_queue)
    receiver = SecureReceiver(decrypt=decrypt, queue_size=queue_size, error_queue=error_queue,
                              ciphertext_queue=sender.ciphertext_queue)
    return sender, receiver
