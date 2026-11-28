"""Prospective startup receipts, never resource/admission cleanup authority."""

import contextlib
from contextvars import ContextVar
import errno
import fcntl
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import uuid

from .state import RunError

CAPABILITY = "startup_requests:v1"
SCHEMA = "idarsi.startup-request/v1"
LIMIT = 65536
STATES = {"starting", "allocation_commit_started", "allocated", "failed_no_allocation"}
_current = ContextVar("startup_request", default=None)


def current():
    return _current.get()


def nonce(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{32}", value) is None:
        raise RunError("startup_request_invalid_nonce")
    return value


def binding(role, backend, scenario):
    from .backends import REPO

    if backend not in ("kvm", "podman") or type(scenario) is not str or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", scenario,
    ):
        raise RunError("startup_request_invalid_binding")
    return {"uid": os.getuid(), "repository": str(REPO.resolve(strict=True)),
            "helper": str((REPO / "scripts/test-run").resolve(strict=True)),
            "controller_prefix": str(Path(sys.prefix).resolve(strict=True)),
            "role": str(Path(role).resolve(strict=True)), "backend": backend, "scenario": scenario}


def protected(fd, *, directory=False):
    info = os.fstat(fd)
    if (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            or (not directory and info.st_nlink != 1)):
        raise RunError("startup_request_unsafe_entry")
    return info


@contextlib.contextmanager
def root_directory(path):
    """Pin absolute protected ancestry without any creation or path reopening."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise RunError("startup_request_unsafe_root")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with contextlib.ExitStack() as stack:
        fd = os.open("/", flags)
        stack.callback(os.close, fd)
        for index, part in enumerate(path.parts):
            if index:
                fd = os.open(part, flags, dir_fd=fd)
                stack.callback(os.close, fd)
            info = os.fstat(fd)
            sticky = index < len(path.parts) - 1 and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            if info.st_uid not in (0, os.getuid()) or (info.st_mode & 0o022 and not sticky):
                raise RunError("startup_request_unsafe_root")
        protected(fd, directory=True)
        yield fd


@contextlib.contextmanager
def child_directory(parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    try:
        protected(fd, directory=True)
        yield fd
    finally:
        os.close(fd)


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def invalid_constant(value):
    raise ValueError("nonfinite JSON")


def finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("nonfinite JSON")
    return result


def read_json(parent, name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
    try:
        before = protected(fd)
        content = bytearray()
        while len(content) <= LIMIT:
            block = os.read(fd, min(8192, LIMIT + 1 - len(content)))
            if not block:
                break
            content.extend(block)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_uid", "st_gid", "st_mode")
        if (len(content) > LIMIT or after.st_nlink not in (0, 1)
                or any(getattr(before, key) != getattr(after, key) for key in fields)):
            raise RunError("startup_request_unstable_or_oversized")
        # Atomic replacement may unlink this already authenticated old descriptor.
        return json.loads(content.decode("utf-8"), object_pairs_hook=no_duplicates,
                          parse_constant=invalid_constant, parse_float=finite_float)
    finally:
        os.close(fd)


def write_json(directory, value, *, name="request.json"):
    """Exclusive temporary inode, file fsync, replace and containing-directory fsync."""
    if name not in ("request.json", "debug.json"):
        raise ValueError("unsupported startup document")
    content = json.dumps(value, sort_keys=True, allow_nan=False, ensure_ascii=name != "debug.json").encode("utf-8")
    if name == "debug.json" and len(content) >= LIMIT:
        raise ValueError("startup diagnostic exceeds output budget")
    temporary = ".write-" + uuid.uuid4().hex
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        protected(stream.fileno())
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    # Interrupted temporary files are retained; never reused as authority.
    os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)


def terminal_receipt(directory, value):
    """Created only AFTER terminal request publication's directory fsync succeeds."""
    fd = os.open("terminal.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    with os.fdopen(fd, "wb") as stream:
        protected(stream.fileno())
        stream.write(json.dumps(value, sort_keys=True, allow_nan=False).encode())
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(directory)


def validate_request(value, expected_nonce):
    if (type(value) is not dict
            or set(value) != {"schema", "nonce", "binding", "generation", "state", "reason"}
            or value["schema"] != SCHEMA or value["nonce"] != expected_nonce
            or type(value["state"]) is not str or value["state"] not in STATES
            or value["reason"] != ("startup_failed" if value["state"] == "failed_no_allocation" else None)
            or type(value["generation"]) is not str
            or str(uuid.UUID(value["generation"])) != value["generation"]):
        raise RunError("startup_request_invalid_record")
    identity = value["binding"]
    if (type(identity) is not dict
            or set(identity) != {"uid", "repository", "helper", "controller_prefix", "role", "backend", "scenario"}
            or type(identity["uid"]) is not int or type(identity["role"]) is not str
            or identity != binding(identity["role"], identity["backend"], identity["scenario"])):
        raise RunError("startup_request_binding_mismatch")
    return value


def generation_state(root, request):
    """Only exact-generation ENOENT proves directory absence; no adjacent lookup."""
    identity = request["generation"]
    try:
        info = os.stat(identity, dir_fd=root, follow_symlinks=False)
    except FileNotFoundError as error:
        if error.errno != errno.ENOENT:
            raise
        return "absent"
    if not stat.S_ISDIR(info.st_mode):
        raise RunError("startup_request_unsafe_generation")
    with child_directory(root, identity) as directory:
        if request["state"] == "failed_no_allocation":
            raise RunError("startup_request_terminal_contradiction")
        try:
            manifest = read_json(directory, "manifest.json")
        except FileNotFoundError as error:
            if error.errno != errno.ENOENT:
                raise
            return "uncommitted"
    expected = {"version": 1, "id": identity, "uid": request["binding"]["uid"],
                **{key: request["binding"][key] for key in ("role", "backend", "scenario")}}
    required = set(expected) | {"context", "subnet", "status", "network", "guests", "workers", "config"}
    if (type(manifest) is not dict or not required <= set(manifest)
            or any(manifest.get(key) != value for key, value in expected.items())
            or type(manifest.get("uid")) is not int or type(manifest.get("version")) is not int
            or type(manifest.get("context")) is not dict or type(manifest.get("status")) is not str
            or not manifest["status"] or type(manifest.get("subnet")) is not str
            or type(manifest.get("guests")) is not list or type(manifest.get("workers")) is not list
            or not (manifest.get("config") is None or type(manifest["config"]) is dict)
            or not (manifest.get("network") is None or type(manifest["network"]) is dict)
            or ipaddress.ip_network(manifest["subnet"]).version != 4):
        raise RunError("startup_request_manifest_mismatch")
    return "generation"


def inspect(store, value):
    """Read-only, lock-free inspection. Errors/contradictions grant no authority."""
    nonce(value)
    try:
        with root_directory(store.root) as root, child_directory(root, ".startup-requests") as parent, \
                child_directory(parent, value) as directory:
            lock_fd = os.open(".lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                              dir_fd=directory)
            try:
                protected(lock_fd)
                request = validate_request(read_json(directory, "request.json"), value)
                if request["state"] == "failed_no_allocation":
                    if read_json(directory, "terminal.json") != request:
                        raise RunError("startup_request_terminal_receipt_mismatch")
                state = generation_state(root, request)
                for pinned in (root, parent, directory):
                    protected(pinned, directory=True)
            finally:
                os.close(lock_fd)
        if request["state"] == "failed_no_allocation":
            if state != "absent":
                raise RunError("startup_request_terminal_contradiction")
            outcome = "no_allocation"
        elif state == "generation":
            outcome = "generation"
        elif request["state"] == "allocated":
            raise RunError("startup_request_allocated_manifest_missing")
        else:
            outcome = "pending"
        return {**request, "schema": "idarsi.startup-inspection/v1", "outcome": outcome,
                "generation_absent": outcome == "no_allocation"}
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise RunError("startup_inspection_unavailable") from None


class Entry:
    """Exclusive nonce, immutable binding/UUID and entry -> allocator lock order."""

    def __init__(self, store, value, identity):
        self.store = store
        self.nonce = nonce(value)
        self.request = {"schema": SCHEMA, "nonce": self.nonce, "binding": identity,
                        "generation": str(uuid.uuid4()), "state": "starting", "reason": None}
        self.generation = self.request["generation"]
        self.commit_attempted = False

    def __enter__(self):
        self.stack = contextlib.ExitStack()
        try:
            self.root = self.stack.enter_context(root_directory(self.store.root))
            try:
                os.mkdir(".startup-requests", 0o700, dir_fd=self.root)
            except FileExistsError:
                pass
            os.fsync(self.root)  # Also complete any earlier visible-but-uncertain mkdir.
            parent = self.stack.enter_context(child_directory(self.root, ".startup-requests"))
            os.mkdir(self.nonce, 0o700, dir_fd=parent)  # Never open/reuse an existing nonce.
            os.fsync(parent)
            self.directory = self.stack.enter_context(child_directory(parent, self.nonce))
            fd = os.open(".lock", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=self.directory)
            self.stack.callback(os.close, fd)
            protected(fd)
            self.lock_fd = fd
            os.set_inheritable(fd, False)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.fsync(fd)
            os.fsync(self.directory)
            write_json(self.directory, self.request)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def check_lock(self):
        original = protected(self.lock_fd)
        current = os.stat(".lock", dir_fd=self.directory, follow_symlinks=False)
        if (original.st_dev, original.st_ino) != (current.st_dev, current.st_ino):
            raise RunError("startup_request_lock_replaced")
        protected(self.directory, directory=True)
        if read_json(self.directory, "request.json") != self.request:
            raise RunError("startup_request_record_changed")

    def before_commit(self, store, backend, role, scenario):
        from .state import startup_diagnostics
        trace = startup_diagnostics()

        self.check_lock()
        if (store.root != self.store.root
                or self.request["binding"] != binding(role, backend, scenario)
                or self.commit_attempted or self.request["state"] != "starting"):
            raise RunError("startup_request_commit_binding_mismatch")
        try:
            os.stat(self.generation, dir_fd=self.root, follow_symlinks=False)
        except FileNotFoundError as error:
            if error.errno != errno.ENOENT:
                raise
            pass
        else:
            raise RunError("startup_request_generation_already_exists")
        self.commit_attempted = True  # BEFORE even attempting the durable marker.
        trace.emit("allocation_commit_attempted")
        self.request = {**self.request, "state": "allocation_commit_started"}
        try:
            write_json(self.directory, self.request)
        except Exception as error:
            trace.receipt_failed(error)
            raise

    def allocated(self):
        from .state import startup_diagnostics
        trace = startup_diagnostics()

        self.check_lock()
        if not self.commit_attempted or self.request["state"] != "allocation_commit_started":
            raise RunError("startup_request_commit_uncertain")
        self.request = {**self.request, "state": "allocated"}
        try:
            write_json(self.directory, self.request)
        except Exception as error:
            trace.receipt_failed(error)
            raise

    def failed(self):
        from .state import startup_diagnostics
        trace = startup_diagnostics()

        self.check_lock()
        if self.commit_attempted or self.request["state"] != "starting":
            raise RunError("startup_request_commit_uncertain")
        if generation_state(self.root, self.request) != "absent":
            raise RunError("startup_request_generation_not_absent")
        self.request = {**self.request, "state": "failed_no_allocation", "reason": "startup_failed"}
        write_json(self.directory, self.request)
        terminal_receipt(self.directory, self.request)
        trace.emit("no_allocation_published")


def run(args, store, function):
    """Wrap OUTSIDE decorated run; synchronous failure attribution only."""
    from .state import startup_diagnostics
    trace = startup_diagnostics()

    identity = binding(args.role, args.backend, args.scenario)
    with Entry(store, args.startup_request, identity) as entry, trace.recording(entry.request, entry.directory):
        token = _current.set(entry)
        try:
            try:
                result = function(args, store)
            except Exception as error:
                trace.failed(error)
                if not entry.commit_attempted:
                    try:
                        entry.failed()
                    except Exception as publication_error:
                        trace.receipt_failed(publication_error)
                        raise
                raise
            if result:
                trace.failed(RuntimeError())  # Explicit nonzero return, never exception text.
                if not entry.commit_attempted:
                    try:
                        entry.failed()
                    except Exception as publication_error:
                        trace.receipt_failed(publication_error)
                        raise
            return result
        finally:
            _current.reset(token)
