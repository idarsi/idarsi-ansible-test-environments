"""V2 early stop flags and optional bounded output; no V1 signal changes."""

import base64
import os
import queue
import selectors
import signal
import threading

from . import lifecycle_contract as c
from .startup_requests import protected
from .state import RunError
from .lifecycle_store import cancellation

MAX_BYTES = 1024 * 1024
QUANTUM = 8192
TRUNCATION = b"\n[lifecycle output truncated]\n"


class EarlyStop:
    """Install BEFORE preparation. Handlers set a flag only, including repeats."""

    def __init__(self):
        self.reason = None

    def handler(self, signum, frame):
        del signum, frame
        if self.reason is None:
            self.reason = "cancelled"

    def __enter__(self):
        self.previous = {
            sig: signal.signal(sig, self.handler)
            for sig in (signal.SIGINT, signal.SIGTERM)
        }
        return self

    def __exit__(self, *exc):
        for sig, previous in self.previous.items():
            signal.signal(sig, previous)


class OutputDrain:
    """Fair nonblocking producer drain, bounded prefix spool, optional storage.

    A blocked/full/broken optional writer cannot block the drain or settlement.
    No worker lock or control fd is passed. Caller supplies stdout/stderr read
    descriptors only. No unbounded join is required on any telemetry thread.
    """

    def __init__(self, streams, spool_fd=None):
        self.streams = tuple(streams)
        if not 1 <= len(self.streams) <= 16:
            raise ValueError("Invalid output stream count")
        self.spool = os.dup(spool_fd) if spool_fd is not None else None
        if self.spool is not None:
            protected(self.spool)
            os.set_inheritable(self.spool, False)
        self.queue = queue.Queue(maxsize=16)
        self.truncated = False
        self.done = threading.Event()
        self.stopping = threading.Event()
        self.budget = MAX_BYTES - len(TRUNCATION)

    def start(self):
        self.writer = threading.Thread(target=self._write, daemon=True)
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.writer.start()
        self.reader.start()
        return self

    def _read(self):
        try:
            with selectors.DefaultSelector() as selector:
                for fd in self.streams:
                    os.set_inheritable(fd, False)
                    os.set_blocking(fd, False)
                    selector.register(fd, selectors.EVENT_READ)
                while selector.get_map() and not self.stopping.is_set():
                    for key, _ in selector.select(0.05):
                        try:
                            content = os.read(key.fd, QUANTUM)
                        except BlockingIOError:
                            continue
                        except OSError:
                            selector.unregister(key.fd)
                            continue
                        if not content:
                            selector.unregister(key.fd)
                            continue
                        if self.spool is None or self.truncated:
                            continue
                        accepted = content[: self.budget]
                        self.budget -= len(accepted)
                        if len(accepted) != len(content):
                            self.truncated = True
                        try:
                            self.queue.put_nowait(accepted)
                        except queue.Full:
                            self.truncated = True
                if selector.get_map():
                    self.truncated = True
        except (OSError, ValueError):
            self.truncated = True
        finally:
            self.done.set()

    def _write(self):
        try:
            while True:
                try:
                    content = self.queue.get(timeout=0.05)
                except queue.Empty:
                    if self.done.is_set() or self.stopping.is_set():
                        break
                    continue
                if self.spool is not None:
                    self._all(content)
            if self.spool is not None and self.truncated:
                self._all(TRUNCATION)
        except OSError:
            self.truncated = True
        finally:
            if self.spool is not None:
                os.close(self.spool)

    def _all(self, content):
        while content:
            written = os.write(self.spool, content)
            if written <= 0:
                raise OSError("Optional output unavailable")
            content = content[written:]

    def close(self):
        self.stopping.set()
        self.reader.join(timeout=0.2)
        # Never join a possibly blocked optional filesystem writer.


def client_lost(read_fd: int) -> bool:
    """Only EOF, never a PID guess. All writers must be held by the client."""
    os.set_inheritable(read_fd, False)
    os.set_blocking(read_fd, False)
    try:
        content = os.read(read_fd, 1)
    except BlockingIOError:
        return False
    if content:
        # Dedicated liveness is write-held/no-data, not a command channel.
        c.fail("context_changed")
    return True


def supervise(
    actor, child, client_fd: int, stop: EarlyStop, drain: OutputDrain
) -> dict:
    """Synthetic/canonical adapter hook, not enabled by any V1 command.

    EarlyStop must already be installed before declaration preparation.
    child belongs to the adapter's protected worker journal; adapters must
    positively quiesce it. This function never blindly signals/kills a PID.
    """
    try:
        with selectors.DefaultSelector() as selector:
            os.set_inheritable(client_fd, False)
            os.set_blocking(client_fd, False)
            selector.register(client_fd, selectors.EVENT_READ)
            while child.poll() is None:
                try:
                    durable_cancel = cancellation(actor.fd, actor.declared)
                except c.LifecycleError:
                    # A required inbox publication may be incomplete. Stop
                    # normal work conservatively; settlement still must verify
                    # its authority, and an unreadable journal cannot release.
                    durable_cancel = "cancelled"
                if stop.reason or durable_cancel:
                    if not durable_cancel:
                        actor.slots.request_cancel(
                            actor.nonce, actor.expected, stop.reason
                        )
                    return actor.settle("cancelled")
                if selector.select(0.05) and client_lost(client_fd):
                    actor.slots.request_cancel(
                        actor.nonce, actor.expected, "client_lost"
                    )
                    return actor.settle("cancelled")
            return actor.settle("passed" if child.returncode == 0 else "failed")
    finally:
        try:
            drain.close()
        except Exception:
            pass  # Optional telemetry cannot invalidate authoritative settlement.


def output_chunk(fd: int, cursor: int, limit=QUANTUM) -> dict:
    """Private read-only prefix cursor. Bytes are base64 to avoid decoder loss."""
    if (
        type(cursor) is not int
        or cursor < 0
        or type(limit) is not int
        or not 1 <= limit <= 65536
    ):
        c.fail()
    try:
        before = protected(fd)
    except RunError as exc:
        raise c.LifecycleError("journal_uncertain") from exc
    if before.st_size > MAX_BYTES or cursor > before.st_size:
        c.fail()
    content = os.pread(fd, limit, cursor)
    return {
        "schema": "idarsi.lifecycle-output/v2",
        "cursor": cursor + len(content),
        "data_base64": base64.b64encode(content).decode("ascii"),
        "eof": cursor + len(content) == before.st_size,
    }
