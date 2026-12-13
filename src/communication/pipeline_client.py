"""Member 5 integration: the threaded pipeline wired into Member 4's TCP channel.

    application threads
          │  send(plaintext)                ▲ receive(plaintext)
          ▼                                 │
      plaintext_queue                       │
          ▼                                 │
      EncryptionWorker ──► ciphertext_queue ──► writer thread ──► socket
      (envelope_codec)                        (send_frame)
                                                        ▲
      socket ──► reader thread ──► ciphertext_queue ──► DecryptionWorker
      (recv_frame)                                       (envelope_codec)
                                                           │
                                                           ▼
                                                  decrypted_queue ──► application

`ThreadedSecureClient` subclasses Member 4's `SecureClient` and reuses its
handshake and key pinning unchanged; only `request()` is replaced. The
handshake, session key, sender names and per-direction counters are exactly
Member 4's, so the server cannot tell the difference.

Pairing note (read this before using it concurrently): replies are matched to
requests strictly in stream order, which is how the server answers. A single
thread calling `request()` gets its own reply. Several threads calling
`request()` concurrently all succeed and nothing is lost or duplicated, but a
thread may receive another thread's reply, because replies are a FIFO stream
and the wire format carries no correlation id. Use it for streaming /
fire-and-forget traffic, or treat the replies as one ordered stream. The
ordering inside the stream is total and the counters are strictly enforced.
For the same reason, confirm-on-first-use key prompts (inherited
`send_encrypted`/`receive_encrypted`) are for sequential, single-threaded
use of this client; pre-pin peers before concurrent use.

Run it with:  python main.py threaded   (or section 4 of: python main.py demo)
"""
import queue
import socket
import threading
import time
from typing import Optional

from src.communication.secure_channel import CLIENT, SERVER, ChannelError, SecureClient
from src.communication.secure_receiver import SecureReceiver
from src.communication.secure_sender import SecureSender, envelope_codec
from src.utils.serialization import dumps, loads, recv_frame, send_frame


class ThreadedSecureClient(SecureClient):
    """A `SecureClient` whose crypto runs on worker threads over a real socket."""

    def __init__(self, host: str, port: int, pin_path: Optional[str] = None,
                 timeout: float = 15, trusted_peers_dir: Optional[str] = None):
        super().__init__(host, port, pin_path=pin_path, timeout=timeout,
                         trusted_peers_dir=trusted_peers_dir)
        self._sender: Optional[SecureSender] = None
        self._receiver: Optional[SecureReceiver] = None
        self._writer: Optional[threading.Thread] = None
        self._reader: Optional[threading.Thread] = None
        self._errors: queue.Queue = queue.Queue()
        self._closing = threading.Event()
        self._failed = threading.Event()
        self._failure: Optional[str] = None
        self._close_lock = threading.Lock()
        self._closed = False

    # ------------------------------------------------------------------ connect
    def connect(self) -> str:
        """Run Member 4's handshake, then start the pipeline. Returns the fingerprint."""
        if self._sock is not None:
            raise ChannelError("already connected")
        fingerprint = super().connect()          # pin check + session-key wrap, unchanged
        self._closing.clear()
        self._failed.clear()
        self._failure = None
        self._closed = False

        encrypt, decrypt = envelope_codec(
            CLIENT, lambda: self._key,            # session key, fetched per message
            expected_sender=SERVER,
            sender_public_pem=self._server_pub,   # server signs every reply
            enforce_counter=True)                 # strict per-direction counters
        self._sender = SecureSender(encrypt=encrypt, error_queue=self._errors)
        self._receiver = SecureReceiver(decrypt=decrypt, error_queue=self._errors)
        self._sender.start()
        self._receiver.start()

        self._writer = threading.Thread(target=self._writer_loop,
                                        name="pipeline-writer", daemon=True)
        self._reader = threading.Thread(target=self._reader_loop,
                                        name="pipeline-reader", daemon=True)
        self._writer.start()
        self._reader.start()
        return fingerprint

    # ------------------------------------------------------------------ bridges
    def _writer_loop(self) -> None:
        """Move encrypted frames from the sender's queue onto the socket."""
        out = self._sender.ciphertext_queue
        while not self._closing.is_set():
            try:
                item = out.get(timeout=0.1)
            except queue.Empty:
                continue
            try:
                if item is None:               # the sender's shutdown sentinel
                    break
                send_frame(self._sock, item)
            except Exception as exc:           # socket gone, frame too large, ...
                if not self._closing.is_set():
                    self._fail(f"send failed: {type(exc).__name__}: {exc}")
                break
            finally:
                out.task_done()

    def _reader_loop(self) -> None:
        """Move frames off the socket into the decryption worker's queue."""
        incoming = self._receiver.ciphertext_queue
        while not self._closing.is_set():
            try:
                frame = recv_frame(self._sock)
            except (socket.timeout, TimeoutError):
                continue                       # idle is not a failure; keep reading
            except Exception as exc:           # EOF, reset, oversized frame, ...
                if not self._closing.is_set():
                    self._fail(f"connection lost: {type(exc).__name__}: {exc}")
                break
            incoming.put(frame)

    def _fail(self, message: str) -> None:
        if self._failure is None:
            self._failure = message
        self._failed.set()

    # ------------------------------------------------------------------ request
    def request(self, body: dict) -> dict:
        """Send one request through the pipeline and return the next reply.

        Raises `ChannelError` on any failure - a tampered frame, a lost
        connection, a timeout - rather than hanging or leaking a worker's
        exception. Replies are paired strictly in stream order; see the module
        docstring before calling this concurrently from several threads.
        """
        if self._sender is None or self._closing.is_set():
            raise ChannelError("not connected")
        if self.token and "token" not in body:
            body = dict(body, token=self.token)
        self._sender.send(dumps(body))

        deadline = time.monotonic() + self.timeout
        while True:
            try:
                plain = self._receiver.receive(timeout=0.05)
            except queue.Empty:
                for err in self._drain_errors():
                    raise ChannelError(
                        f"secure channel failure ({err.kind}): {err.message}") from err.original
                if self._failed.is_set():
                    raise ChannelError(f"secure channel failure: {self._failure}")
                if time.monotonic() >= deadline:
                    raise ChannelError("timed out waiting for the server's reply")
                continue
            try:
                return loads(plain)
            except ValueError as exc:
                raise ChannelError("invalid reply from the server") from exc

    def _drain_errors(self) -> list:
        found = []
        while True:
            try:
                found.append(self._errors.get_nowait())
            except queue.Empty:
                return found

    def errors(self) -> list:
        """Drain and return pipeline failures reported so far (WorkerError records)."""
        return self._drain_errors()

    # ------------------------------------------------------------------ status
    @property
    def connected(self) -> bool:
        return self._sock is not None and not self._closing.is_set()

    def pipeline_stats(self) -> dict:
        """Thread liveness and queue depths - for demos, diagnostics and tests."""
        def alive(thread) -> bool:
            return bool(thread is not None and thread.is_alive())

        stats = {"failed": self._failed.is_set(),
                 "failure": self._failure,
                 "errors_pending": self._errors.qsize(),
                 "writer_alive": alive(self._writer),
                 "reader_alive": alive(self._reader)}
        if self._sender is not None:
            stats["encryption_worker_alive"] = alive(self._sender.worker)
            stats["queued_to_encrypt"] = self._sender.plaintext_queue.qsize()
            stats["queued_to_send"] = self._sender.ciphertext_queue.qsize()
        if self._receiver is not None:
            stats["decryption_worker_alive"] = alive(self._receiver.worker)
            stats["queued_to_decrypt"] = self._receiver.ciphertext_queue.qsize()
            stats["queued_decrypted"] = self._receiver.decrypted_queue.qsize()
        return stats

    # ------------------------------------------------------------------ close
    def close(self) -> None:
        """Stop every pipeline thread, then release the socket. Safe to call twice."""
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self._closing.set()

        if self._sock is not None:              # wake the reader thread immediately
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        for stage in (self._sender, self._receiver):
            if stage is not None:
                try:
                    stage.stop(timeout=5)
                except Exception:               # closing must never raise
                    pass
        for thread in (self._writer, self._reader):
            if thread is not None:
                thread.join(timeout=5)
        super().close()                          # closes the socket, clears _sock
