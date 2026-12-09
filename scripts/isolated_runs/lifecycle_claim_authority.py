"""Original-process shared claim authority; serialized bindings are NOT permits.

No native authority, worker closure, reconstruction, expiry, GC or global campaign
lock. Registry critical sections only lookup/create references. Per-binding
RLocks serialize the original owner's positive work and negative decisions.
"""

import contextlib
import contextvars
from copy import deepcopy
import json
import functools
import os
import re
import threading
import uuid
from enum import Enum

from . import lifecycle_contract as c

OWNER = "idarsi.lifecycle-original-owner/v1"
_registry = {}
_registry_lock = threading.Lock()
_process_capability = object()
_current = contextvars.ContextVar("lifecycle_claim_permit", default=None)
_fd_mutex = threading.RLock()
_allocator_fds = set()


class Resolution(Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    UNKNOWN = "unknown"


class AllocatorFD:
    """Component-owned FD lifetime; never unlock an inherited open description."""

    def __init__(self, directory):
        self._open(directory, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)

    @classmethod
    def create_exclusive(cls, directory):
        """Track the original factory FD, never reopen or adopt a lock inode."""
        lifetime = cls.__new__(cls)
        lifetime._open(
            directory,
            os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW,
        )
        return lifetime

    def _open(self, directory, flags):
        self.pid = os.getpid()
        self.capability = _process_capability
        # Separate FD mutex, NOT the authority registry mutex. Serialize the
        # bounded nonblocking open/register and close with the at-fork snapshot.
        with _fd_mutex:
            self.fd = os.open(
                ".allocator.lock",
                flags,
                0o600,
                dir_fd=directory,
            )
            _allocator_fds.add(self)

    def require(self):
        if (
            self.fd is None
            or self.pid != os.getpid()
            or self.capability is not _process_capability
        ):
            c.fail("allocator_unsettled")
        return self.fd

    def close(self):
        # A child hook invalidates the lifetime before closing its inherited FD.
        # Never close the old integer again: it may now name an unrelated FD.
        if self.pid != os.getpid() or self.capability is not _process_capability:
            return
        with _fd_mutex:
            if self.fd is not None:
                fd, self.fd = self.fd, None
                _allocator_fds.discard(self)
                os.close(fd)


def _before_fork():
    _fd_mutex.acquire()


def _parent_fork():
    _fd_mutex.release()


def _after_fork():
    # Never acquire inherited locks: their owning threads may no longer exist.
    global \
        _registry, \
        _registry_lock, \
        _process_capability, \
        _current, \
        _fd_mutex, \
        _allocator_fds
    inherited, _allocator_fds = _allocator_fds, set()
    _fd_mutex = threading.RLock()  # never acquire an orphan inherited mutex
    for lifetime in inherited:
        fd, lifetime.fd = lifetime.fd, None
        if fd is not None:
            try:
                os.close(fd)  # CLOSE ONLY: LOCK_UN would unlock the parent's same OFD
            except OSError:
                pass  # invalidated regardless; never retry a possibly reused integer
    _registry = {}
    _registry_lock = threading.Lock()
    _process_capability = object()
    _current = contextvars.ContextVar("lifecycle_claim_permit", default=None)


os.register_at_fork(
    before=_before_fork, after_in_parent=_parent_fork, after_in_child=_after_fork
)


def process_identity():
    from .processes import boot_id, process

    identity = process(os.getpid())
    if identity is None or identity["zombie"]:
        c.fail("allocator_unsettled")
    return {"pid": os.getpid(), "start": identity["start"], "boot": boot_id()}


def validate_owner(value):
    c.exact(value, {"schema", "process", "session"})
    if value["schema"] != OWNER:
        c.fail("ownership_unproved")
    c.identifier(value["session"])
    c.exact(value["process"], {"pid", "start", "boot"})
    c.integer(value["process"]["pid"], minimum=2)
    if (
        type(value["process"]["start"]) is not str
        or re.fullmatch(r"[0-9]{1,20}", value["process"]["start"]) is None
    ):
        c.fail("ownership_unproved")
    c.identifier(value["process"]["boot"])
    return value


def binding_key(authority, locator, declared, allocator):
    return c.canonical(
        {
            "allocator": json.loads(authority._binding),
            "slot": locator,
            "declaration_digest": c.digest(declared),
            "resource_identity": allocator,
            "generation": declared["generation"],
        }
    )


def commit_read_allowed(authority, lease):
    """Nonlocking local veto only; never acquires another claim gate."""
    key = c.canonical(
        {
            "allocator": json.loads(authority._binding),
            "slot": lease["slot"],
            "declaration_digest": lease["declaration_digest"],
            "resource_identity": lease["resource_identity"],
            "generation": lease["generation"],
        }
    )
    gate = _lookup(key)
    if gate is None:
        return True  # only complete independently verified evidence, not a permit
    return (
        not gate._terminal
        and gate.matches(lease)
        and gate.state
        not in (
            "denied",
            "uncertain",
            "prospective",
        )
    )


def _lookup(key):
    with _registry_lock:
        return _registry.get(key)


class _Gate:
    def __init__(self, key):
        self.key = key
        self.owner = process_identity()
        self.session = str(uuid.uuid4())
        self._process_capability = _process_capability
        self._session_capability = object()  # never serialized or reconstructed
        self._mutex = threading.RLock()
        self.state = "prospective"
        self._pending = None
        self._started = False
        self._claim = None
        self._lease = None
        self._allocator_fd = None
        self._terminal = False
        self._terminal_directory = None
        self._queued_negative = False  # bounded coalescing event, never a permit

    def __reduce__(self):
        raise TypeError("Live claim authority cannot be serialized")

    def owner_binding(self):
        return {
            "schema": OWNER,
            "process": deepcopy(self.owner),
            "session": self.session,
        }

    def _owner(self, *, registered=True):
        # Check before touching a possibly inherited, orphaned RLock.
        if (
            os.getpid() != self.owner["pid"]
            or self._process_capability is not _process_capability
            or process_identity() != self.owner
        ):
            c.fail("allocator_unsettled")
        if registered and _lookup(self.key) is not self:
            c.fail("allocator_unsettled")

    @contextlib.contextmanager
    def owned(self):
        self._owner()
        current = _current.get()
        if current is not None and current[0] is not self:
            c.fail("allocator_unsettled")  # never nest another claim's gate
        with self._mutex:
            self._owner()
            yield self

    def require(self, *, terminal=False):
        self._owner()
        if self._terminal and not terminal:
            c.fail("allocator_unsettled")  # no positive reentrancy during publication
        if self.state not in ("prospective", "claimed") or (
            self.state == "prospective" and self._started
        ):
            c.fail("allocator_unsettled")

    def mark_uncertain(self):
        """External uncertainty revokes initial publication, not just its state.

        publishing() alone creates the one live token for expected initial
        uncertainty. A caught reentrant error must not leave that token usable
        by the suspended publisher's checkpoint or bind.
        """
        self._owner()
        self._pending = None
        if self.state != "denied":
            self.state = "uncertain"

    @contextlib.contextmanager
    def positive(self):
        with self.owned():
            self.require()
            token = _current.set((self, self._session_capability, None))
            try:
                yield self
            except BaseException:
                raise
            else:
                if self.state != "completed":
                    self.require()
            finally:
                _current.reset(token)

    @contextlib.contextmanager
    def allocator(self, authority):
        # Caller holds this gate. Reentrant denial/completion callbacks reuse
        # ONLY its already pinned ALLOC descriptor, not another gate/RES.
        self._owner()
        if self._allocator_fd is not None:
            yield self._allocator_fd
            return
        with authority.allocator_lock() as fd:
            self._allocator_fd = fd
            try:
                yield fd
            finally:
                self._allocator_fd = None

    @contextlib.contextmanager
    def publishing(self):
        self.require()
        if self.state != "prospective" or self._started:
            c.fail("allocator_unsettled")
        pending = object()
        self._pending = pending
        # Install once, BEFORE entering expected publication uncertainty. An
        # external transition can now revoke it; nothing below mints a replacement.
        self.state = "uncertain"
        self._started = True
        token = _current.set((self, self._session_capability, pending))
        try:
            checkpoint(required=True)
            yield
            if self.state != "claimed":
                c.fail("allocator_unsettled")
        except BaseException:
            self.mark_uncertain()
            raise
        finally:
            self._pending = None
            _current.reset(token)

    def _require_publication(self, pending):
        self._owner()
        if (
            self.state != "uncertain"
            or pending is None
            or self._pending is not pending
            or _current.get() != (self, self._session_capability, pending)
        ):
            c.fail("allocator_unsettled")

    def bind(self, lease):
        pending = self._pending
        self._require_publication(pending)
        if lease["owner_binding"] != self.owner_binding():
            c.fail("allocator_unsettled")
        claim = (c.digest(lease), deepcopy(lease["reservation_claim"]))
        bound = deepcopy(lease)
        self._require_publication(pending)  # recheck immediately before promotion
        self._claim, self._lease = claim, bound
        self.state = "claimed"

    def matches(self, lease):
        return (
            self._claim == (c.digest(lease), lease["reservation_claim"])
            and lease["owner_binding"] == self.owner_binding()
        )

    def deny(self):
        self._owner()
        if self.state == "prospective" and not self._started:
            return False
        self._pending = None
        self.state = "denied"
        return True

    def queue_negative(self):
        self._owner()
        if not self._terminal:
            return False
        self._queued_negative = True
        return True

    def start_terminal(self, lease, directory):
        self.require()
        if self.state != "claimed" or not self.matches(lease):
            c.fail("allocator_unsettled")
        self._queued_negative = False
        self._terminal_directory = directory
        self._terminal = True

    def start_acknowledgment(self, lease):
        """Only fixed complete-proof recovery may enter this non-writing scope."""
        self._owner()
        if (
            self._terminal
            or self.state not in ("claimed", "uncertain")
            or not self.matches(lease)
        ):
            c.fail("allocator_unsettled")
        self._queued_negative = False
        self._terminal = True

    def finish_terminal(self, lease, outcome):
        """Only fixed independent disk proof resolves an in-flight decision."""
        self._owner()
        if not self._terminal:
            c.fail("allocator_unsettled")
        try:
            if outcome is Resolution.COMPLETE:
                self.complete(lease, True)
            elif outcome is Resolution.UNKNOWN:
                self.mark_uncertain()
            elif outcome is Resolution.INCOMPLETE and self._queued_negative:
                self.state = "denied"
            elif outcome is not Resolution.INCOMPLETE:
                c.fail("allocator_unsettled")
        finally:
            self._terminal = False
            self._terminal_directory = None
            self._queued_negative = False

    def complete(self, lease, proof):
        self._owner()
        if (
            self.state not in ("claimed", "uncertain", "completed")
            or not self.matches(lease)
            or not proof
        ):
            c.fail("allocator_unsettled")
        self.state = "completed"


def join(key, authority, generation, *, pristine):
    """Only a genuinely new binding may create a prospective local capability."""
    existing = _lookup(key)
    if existing is not None:
        existing._owner()
        return existing
    candidate = _Gate(key)
    other = None
    with candidate._mutex, authority.allocator_lock():
        with authority.snapshot() as snapshot:
            present = any(
                row["lease_payload"]["generation"] == generation
                for row in snapshot.records
            )
        if present or not pristine:
            return None  # inspection only: never adopt serialized owner/session data
        with _registry_lock:
            other = _registry.get(key)
            if other is None:
                _registry[key] = candidate
    if other is not None:
        other._owner()
        return other
    return candidate


def checkpoint(*, required=False, declaration_digest=None, publication=None):
    current = _current.get()
    if current is None:
        if required:
            c.fail("allocator_unsettled")
        return
    gate, capability, pending = current
    gate._owner()
    if capability is not gate._session_capability:
        c.fail("allocator_unsettled")
    if (
        declaration_digest is not None
        and json.loads(gate.key)["declaration_digest"] != declaration_digest
    ):
        c.fail("ownership_unproved")
    if gate.state == "uncertain" and pending is not None:
        gate._require_publication(pending)
        return  # uninterrupted original publication only; stale tokens refuse
    if gate._terminal:
        if (
            publication is None
            or publication[0] != gate._terminal_directory
            or publication[1]
            not in ("commit.json", ".pending-commit.json", ".write-commit.json")
        ):
            c.fail("allocator_unsettled")
    gate.require(terminal=publication is not None and gate._terminal)


def guarded_backend(method):
    @functools.wraps(method)
    def guarded(self, *args, **kwargs):
        with adapter_positive(self.adapter):
            return method(self, *args, **kwargs)

    return guarded


def guarded_dispatch(method):
    @functools.wraps(method)
    def guarded(self, *args, **kwargs):
        with optional_positive(self.actor.adapter):
            try:
                return method(self, *args, **kwargs)
            except BaseException:
                gate = getattr(self.actor.adapter, "_claim_gate", None)
                operation = args[0] if args else kwargs.get("operation")
                if (
                    gate is not None
                    and getattr(operation, "action", None) == "allocate"
                    and gate._started
                    and gate.state not in ("denied", "completed")
                ):
                    gate.mark_uncertain()
                raise

    return guarded


def guarded_actor(method):
    @functools.wraps(method)
    def guarded(self, *args, **kwargs):
        with optional_positive(self.adapter):
            return method(self, *args, **kwargs)

    return guarded


def guarded_receipt(method):
    @functools.wraps(method)
    def guarded(self, fd, declared, epoch, disposition, *args, **kwargs):
        if disposition != "cleaned":
            return method(self, fd, declared, epoch, disposition, *args, **kwargs)
        with slot_positive(self, fd, declared):
            return method(self, fd, declared, epoch, disposition, *args, **kwargs)

    return guarded


@contextlib.contextmanager
def optional_positive(adapter):
    if not hasattr(adapter, "_claim_gate"):
        yield
    else:
        with adapter_positive(adapter):
            yield


@contextlib.contextmanager
def adapter_positive(adapter):
    gate = adapter._claim_gate
    if gate is None:
        c.fail("allocator_unsettled")
    with gate.positive():
        yield gate


def slot_key(slots, fd, declared):
    from pathlib import Path
    from .lifecycle_lease_commit import _directory
    from .lifecycle_kvm_plan import validate_plan
    from .lifecycle_reservations import ReservationAuthority
    from .lifecycle_store import read

    plan = validate_plan(read(fd, "plan.json"), declared)
    resource = next(
        row for row in plan["resources"] if row["identity"] == plan["allocator"]
    )
    authority = ReservationAuthority.open_existing(Path(resource["properties"]["root"]))
    with slots.directory() as root:
        locator = {
            "root": str(slots.root),
            "root_identity": _directory(root),
            "slot_identity": _directory(fd),
            "nonce": declared["nonce"],
        }
    return binding_key(authority, locator, declared, resource["identity"])


@contextlib.contextmanager
def slot_positive(slots, fd, declared):
    from .lifecycle_store import names

    if "plan.json" not in names(fd):
        yield  # generic non-allocator codec fixtures; cannot commit an allocator
        return
    gate = _lookup(slot_key(slots, fd, declared))
    if gate is None:
        c.fail("allocator_unsettled")
    with gate.positive():
        yield gate


def negative_publish(fd, declaration_digest):
    """Fixed negative-only publisher. Never uses the positive publication path."""
    from .startup_requests import protected

    name = c.NATIVE_REFUSAL
    value = {
        "schema": "idarsi.lifecycle-native-refusal/v1",
        "declaration_digest": declaration_digest,
    }
    for leaf, content in (
        (".pending-" + name, c.canonical({"target": name, "digest": c.digest(value)})),
        (".write-" + name, c.canonical(value)),
    ):
        opened = os.open(
            leaf,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
            0o600,
            dir_fd=fd,
        )
        try:
            protected(opened)
            if os.write(opened, content) != len(content):
                c.fail("journal_uncertain")
            os.fsync(opened)
        finally:
            os.close(opened)
        os.fsync(fd)
    os.link(".write-" + name, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
    os.unlink(".write-" + name, dir_fd=fd)
    os.fsync(fd)
    os.unlink(".pending-" + name, dir_fd=fd)
    os.fsync(fd)
