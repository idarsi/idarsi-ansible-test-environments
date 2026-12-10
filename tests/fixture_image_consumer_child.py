"""Fixed concurrent fixture containment, not a sandbox or approval manifest.

The trusted checkout and parent sysconfig paths are consistency inputs. The
caller must exclusively reap this child: competing waitpid(-1) invalidates PID
ownership, and direct-PID signals do not protect against that contract breach.
Parent crash/default SIGTERM/SIGKILL does not guarantee child/envelope cleanup.
"""

import _thread
import contextlib
import gc
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import sysconfig
import tempfile
import threading
import time
import unittest
import warnings
from importlib.machinery import PathFinder
from pathlib import Path

DRAIN_SECONDS = 15
CHILD_SECONDS = 60
TERMINATE_SECONDS = KILL_SECONDS = 2
RECORD_LIMIT = 65536
REPORT_LIMIT = 1024
PUBLIC_TEST = "test_two_consumers_serialize_to_one_publication_without_builder"
OWNED_UNREAPED, REAPED, UNCERTAIN = "OWNED_UNREAPED", "REAPED", "UNCERTAIN"
STATUSES = ("passed", "assertion-failed", "exception", "drain-exhausted")
MODES = ("import-only", "functional")
COUNTERS = ("warnings", "unraisables", "denials", "thread_attempts", "thread_started")
CAPTURE_FIELDS = (*COUNTERS, "thread_alive", "capture_complete")
SIGNALS = {signal.SIGINT, signal.SIGTERM, signal.SIGCHLD}
_RETAINED_HANDLES = []  # Destructors never confer closure/cleanup authority.
_ACTIVE_CAPTURE = None  # Child-only; never installed by parent/module import.

# Fixed transitive project closure, including lazy imports. No caller-supplied
# module, script, command or unittest selector is admitted by the child.
PROJECT_MODULES = (
    "__init__",
    "admission",
    "backends",
    "base_cache",
    "base_cache_security",
    "cli",
    "context",
    "cooperative_stop",
    "copied_label",
    "diagnostics",
    "direct_network_tail",
    "direct_network_tail_plan",
    "direct_network_tail_runtime",
    "direct_network_tail_source",
    "direct_network_tail_standard",
    "discovery",
    "existing_config",
    "guest_control",
    "guest_refusal",
    "guest_validation",
    "image_import",
    "lifecycle_api",
    "lifecycle_authorization_floor",
    "lifecycle_boot_media",
    "lifecycle_claim_authority",
    "lifecycle_combined_workers",
    "lifecycle_configuration",
    "lifecycle_contract",
    "lifecycle_control",
    "lifecycle_identity",
    "lifecycle_kvm",
    "lifecycle_kvm_media",
    "lifecycle_kvm_plan",
    "lifecycle_lease_commit",
    "lifecycle_molecule_metadata",
    "lifecycle_molecule_workers",
    "lifecycle_preparation",
    "lifecycle_reservations",
    "lifecycle_resources",
    "lifecycle_runtime",
    "lifecycle_scratch",
    "lifecycle_source",
    "lifecycle_store",
    "lifecycle_transport",
    "lifecycle_worker_inventory",
    "lifecycle_workers",
    "managed_owned",
    "network_recovery",
    "network_references",
    "processes",
    "progress_bridge",
    "readonly",
    "recovery",
    "recovery_commands",
    "recovery_host",
    "recovery_routes",
    "recovery_system",
    "rhsm",
    "rhsm_guest",
    "rhsm_provider",
    "startup_requests",
    "startup_trace",
    "state",
    "storage",
    "storage_references",
)
PROJECT_FILES = tuple(
    "scripts/isolated_runs/" + name + ".py" for name in PROJECT_MODULES
) + (
    "tests/fixture_data.py",
    "tests/fixture_umask.py",
    "tests/fixture_image_consumer_child.py",
    "tests/test_isolated_image_import.py",
)


def _identity(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode]


def _same_identity(value, actual):
    return (
        type(value) is list
        and len(value) == 5
        and all(type(item) is int for item in value)
        and value == actual
    )


def _directory(path, mode=None):
    info = path.lstat()
    if (
        not path.is_absolute()
        or path.resolve(strict=True) != path
        or not stat.S_ISDIR(info.st_mode)
        or info.st_uid not in (0, os.geteuid())
        or info.st_mode & 0o022
        or (
            mode is not None
            and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != mode)
        )
    ):
        raise ValueError("Unqualified fixture directory")
    return _identity(info)


def _source_manifest():
    repo = Path(__file__).resolve(strict=True).parents[1]
    _directory(repo)
    _directory(repo / "tests")
    _directory(repo / "scripts")
    _directory(repo / "scripts/isolated_runs")
    result = {}
    for name in PROJECT_FILES:
        path = repo / name
        info = path.lstat()
        if (
            path.resolve(strict=True) != path
            or not stat.S_ISREG(info.st_mode)
            or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o022
        ):
            raise ValueError("Unqualified fixture source")
        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def _dependency_roots():
    roots, identities = [], set()
    for key in ("purelib", "platlib"):
        root = Path(sysconfig.get_path(key)).resolve(strict=True)
        info = _directory(root)
        identity = tuple(info[:2])
        if identity not in identities:
            identities.add(identity)
            roots.append({"path": str(root), "identity": info})
    return roots


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _write_record(root, name, value, limit):
    raw = _encoded(value)
    if len(raw) > limit:
        raise ValueError("Fixture record exceeds bound")
    fd = os.open(
        root / (name + ".new"),
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(root / (name + ".new"), root / name)


def _read_record(root, name, limit):
    fd = os.open(
        root / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    )
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_uid != os.geteuid()
            or info.st_nlink != 1
            or not 0 < info.st_size <= limit
        ):
            raise ValueError("Unqualified fixture record")
        raw = stream.read(limit + 1)
        if len(raw) != info.st_size or len(raw) > limit:
            raise ValueError("Fixture record size changed")
    value = json.loads(raw)
    if _encoded(value) != raw:
        raise ValueError("Noncanonical fixture record")
    return value


def _write_report(root, token, mode, status, capture):
    if mode not in MODES or status not in STATUSES:
        raise ValueError("Unknown fixture status")
    record = {"version": 2, "token": token, "mode": mode, "status": status}
    record.update({name: capture[name] for name in CAPTURE_FIELDS})
    _write_record(root, "result.json", record, REPORT_LIMIT)


def _good_capture(mode, value):
    return (
        mode in MODES
        and value["capture_complete"] is True
        and all(
            type(value[name]) is int and value[name] >= 0
            for name in (*COUNTERS, "thread_alive")
        )
        and not any(
            value[name]
            for name in ("warnings", "unraisables", "denials", "thread_alive")
        )
        and (value["thread_attempts"], value["thread_started"])
        == ((0, 0) if mode == "import-only" else (2, 2))
    )


def _read_report(root, token, mode):
    value = _read_record(root, "result.json", REPORT_LIMIT)
    if (
        type(value) is not dict
        or set(value) != {"version", "token", "mode", "status", *CAPTURE_FIELDS}
        or type(value["version"]) is not int
        or value["version"] != 2
        or value["token"] != token
        or value["mode"] != mode
        or mode not in MODES
        or value["status"] != "passed"
        or not _good_capture(mode, value)
    ):
        raise ValueError("Unqualified fixture report schema/capture/counters")
    return "passed"


class _Capture:
    """Fixed child counters, not a sandbox or independent second observer.

    The cutpoint ends before report publication/interpreter shutdown. Trusted
    code must not replace and restore hooks invisibly between checkpoints.
    No warning text, path, exception object or unraisable payload is retained.
    """

    def __init__(self, mode):
        self.mode = mode
        self.counts = dict.fromkeys(COUNTERS, 0)
        self.failed = False
        self.thread_unknown = False
        self.phase = "imports"
        self.case = None
        self.workers = None
        self.alive = None
        self.probes = 0
        self.lock = threading.Lock()
        self.starting = None
        self.low_used = False
        self.attempted = set()
        self.hooks = []

    def increment(self, name):
        try:
            with self.lock:
                value = self.counts[name]
                if type(value) is not int or value < 0:
                    raise ValueError("Invalid observer counter")
                self.counts[name] = value + 1
        except BaseException:  # noqa: BLE001 -- failed capture is sticky, never a zero-success observation
            self.failed = True

    def warning(self, *args, **kwargs):
        try:
            self.increment("warnings")
        except BaseException:  # noqa: BLE001 -- hook failure must remain sticky even if its caller recovers
            self.failed = True

    def unraisable(self, ignored):
        try:
            self.increment("unraisables")
        except BaseException:  # noqa: BLE001 -- never emit an unraisable payload from this hook
            self.failed = True

    def deny(self):
        try:
            self.increment("denials")
        except BaseException:  # noqa: BLE001 -- failed counting cannot turn a caught denial into success
            self.failed = True
        raise AssertionError("Consumer fixture launch/thread policy denied")

    def audit(self, event, args):
        if event == "idarsi.fixture.capture" and args == (self,):
            self.probes += 1
        elif event in {
            "subprocess.Popen",
            "os.system",
            "os.exec",
            "os.posix_spawn",
            "os.fork",
            "os.forkpty",
            "socket.__new__",
            "socket.connect",
        }:
            self.deny()

    def install(self):
        self.thread_type = threading.Thread
        original_start = self.thread_type.start

        def start(thread, *args, **kwargs):
            return self.start(original_start, thread, args, kwargs)

        def low_wrapper(original):
            def low(*args, **kwargs):
                return self.low(original, args, kwargs)

            return low

        self.hooks = [
            (warnings, "showwarning", self.warning, False),
            (sys, "unraisablehook", self.unraisable, False),
            (self.thread_type, "start", start, True),
            (_thread, "start_new_thread", low_wrapper(_thread.start_new_thread), True),
        ]
        if hasattr(threading, "_start_new_thread"):
            self.hooks.append(
                (
                    threading,
                    "_start_new_thread",
                    low_wrapper(threading._start_new_thread),
                    True,
                )
            )
        for owner, name, hook, _ in self.hooks:
            setattr(owner, name, hook)
        warnings.simplefilter("always")
        self.filter_list = warnings.filters
        self.filters = tuple(warnings.filters)
        self.warning_impl = warnings._showwarnmsg_impl
        sys.addaudithook(self.audit)
        self.check()
        if self.failed:
            raise AssertionError("Fixture observation installation failed")

    def check(self):
        try:
            before = self.probes
            sys.audit("idarsi.fixture.capture", self)
            if self.probes != before + 1:
                self.failed = True
            if threading.Thread is not self.thread_type:
                self.thread_unknown = self.failed = True
            for owner, name, hook, thread_hook in self.hooks:
                if getattr(owner, name) is not hook:
                    self.failed = True
                    if thread_hook:
                        self.thread_unknown = True
            if (
                warnings.filters is not self.filter_list
                or tuple(warnings.filters) != self.filters
                or warnings._showwarnmsg_impl is not self.warning_impl
            ):
                self.failed = True
        except BaseException:  # noqa: BLE001 -- inability to verify hooks makes capture/closure unknown
            self.failed = True
            self.thread_unknown = True

    def register(self, case):
        method = getattr(
            case._exercise_two_consumers, "__func__", case._exercise_two_consumers
        )
        workers = case._consumer_threads
        if (
            self.mode != "functional"
            or self.phase != "setup"
            or case is not self.case
            or self.workers is not None
            or sys._getframe(2).f_code is not method.__code__
            or type(workers) is not list
            or len(workers) != 2
            or workers[0] is workers[1]
            or any(
                not isinstance(worker, self.thread_type) or worker.ident is not None
                for worker in workers
            )
        ):
            self.deny()
        self.method_code = method.__code__
        self.workers = tuple(workers)
        self.phase = "functional"

    def start(self, original, thread, args, kwargs):
        self.increment("thread_attempts")
        if (
            self.mode != "functional"
            or self.phase != "functional"
            or self.workers is None
            or not any(thread is worker for worker in self.workers)
            or id(thread) in self.attempted
            or self.starting is not None
            or sys._getframe(2).f_code is not self.method_code
        ):
            self.deny()
        self.attempted.add(id(thread))
        self.starting = (thread, threading.get_ident())
        self.low_used = False
        try:
            return original(thread, *args, **kwargs)
        finally:
            self.starting = None

    def low(self, original, args, kwargs):
        if (
            self.starting is None
            or self.starting[1] != threading.get_ident()
            or self.low_used
        ):
            self.increment("thread_attempts")
            self.deny()
        self.low_used = True
        result = original(*args, **kwargs)
        self.increment("thread_started")
        return result

    def closed(self, threads):
        self.check()
        workers = self.workers or ()
        if (
            self.thread_unknown
            or tuple(threads) != workers
            or (
                self.workers is not None
                and tuple(self.case._consumer_threads) != workers
            )
        ):
            self.thread_unknown = self.failed = True
            self.alive = None
            raise AssertionError("Unknown registered worker closure")
        try:
            alive = [worker.is_alive() for worker in workers]
            if any(type(value) is not bool for value in alive) or any(alive):
                raise AssertionError("Registered workers not positively stopped")
            self.alive = 0
            self.phase = "closed"
        except BaseException:
            self.alive = None
            self.failed = True
            raise

    def snapshot(self, *, complete=False):
        capture = {}
        for name in COUNTERS:
            try:
                value = self.counts[name]
            except BaseException:  # noqa: BLE001 -- malformed counters must produce incomplete capture
                self.failed = True
                value = None
            if type(value) is not int or value < 0:
                self.failed = True
                value = None
            capture[name] = value
        capture["thread_alive"] = self.alive
        capture["capture_complete"] = complete and not self.failed
        return capture

    def finish(self):
        self.check()
        try:
            gc.collect()
        except BaseException:  # noqa: BLE001 -- final GC failure is explicit incomplete capture
            self.failed = True
        self.check()
        try:
            self.closed(self.workers or ())
        except BaseException:  # noqa: BLE001 -- liveness uncertainty cannot become zero
            self.failed = True
        return self.snapshot(complete=True)


def _register_consumers(case):
    if _ACTIVE_CAPTURE is None:
        raise AssertionError("Consumer fixture capture is not active")
    _ACTIVE_CAPTURE.register(case)


def _park(root, token):
    with contextlib.suppress(BaseException):
        capture = _ACTIVE_CAPTURE
        if capture is not None:
            _write_report(
                root, token, capture.mode, "drain-exhausted", capture.snapshot()
            )
    while True:
        with contextlib.suppress(BaseException):
            time.sleep(3600)


def drain_or_park(threads, root, token):
    """One shared cleanup budget; late completion never repairs assertions."""
    try:
        deadline = time.monotonic() + DRAIN_SECONDS
        for thread in threads:
            if thread.ident is not None:
                thread.join(timeout=max(0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            _park(root, token)
        if _ACTIVE_CAPTURE is not None:
            _ACTIVE_CAPTURE.closed(threads)
    except BaseException:
        _park(root, token)
        raise  # Defensive only: production parking cannot return.


def _preconditions():
    if (
        sys.platform != "linux"
        or threading.current_thread() is not threading.main_thread()
        or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL
        or signal.getsignal(signal.SIGINT) is not signal.default_int_handler
        or SIGNALS & signal.pthread_sigmask(signal.SIG_BLOCK, set())
        or not shutil.rmtree.avoids_symlink_attacks
    ):
        raise RuntimeError("Exclusive Linux main-thread fixture prerequisites unmet")


def _block_sigint():
    """Pin the entry mask independently; a changing call may apply then raise."""
    cancellation = None
    while True:
        try:
            previous = set(signal.pthread_sigmask(signal.SIG_BLOCK, set()))
            break
        except BaseException as error:
            if isinstance(error, Exception):
                raise
            if cancellation is None:
                cancellation = error
    while True:
        try:
            # Never use this return value: an interrupted prior attempt may
            # already have blocked SIGINT, including inside a nested close.
            signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
            return previous, cancellation
        except BaseException as error:
            if isinstance(error, Exception):
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)
                raise
            if cancellation is None:
                cancellation = error


class _OwnedChild:
    """Only an actual owned waitpid status transitions to REAPED."""

    def __init__(self, handle):
        self.handle = handle
        self.pid = handle.pid
        self.state = OWNED_UNREAPED
        self.raw_status = None
        self.cancel = None
        self.signals = []
        if type(self.pid) is not int or self.pid <= 0:
            self.state = UNCERTAIN

    def remember(self, error):
        if not isinstance(error, Exception) and self.cancel is None:
            self.cancel = error

    def wait_until(self, deadline, *, closing=False):
        while self.state == OWNED_UNREAPED:
            try:
                if time.monotonic() >= deadline:
                    break
                previous, acquisition_cancel = _block_sigint()
                try:
                    if acquisition_cancel is not None:
                        self.remember(acquisition_cancel)
                    try:
                        pid, raw = os.waitpid(self.pid, os.WNOHANG)
                    except InterruptedError:
                        pid, raw = 0, 0
                    except Exception:  # noqa: BLE001 -- unknown wait errors invalidate ownership
                        self.state = UNCERTAIN
                        break
                    if type(pid) is not int or type(raw) is not int or raw < 0:
                        self.state = UNCERTAIN
                    elif pid == self.pid and (os.WIFEXITED(raw) or os.WIFSIGNALED(raw)):
                        self.raw_status = raw
                        self.handle.returncode = os.waitstatus_to_exitcode(raw)
                        self.state = REAPED
                    elif (pid, raw) != (0, 0):
                        self.state = UNCERTAIN
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous)
                if acquisition_cancel is not None and not closing:
                    raise acquisition_cancel
                if self.state != OWNED_UNREAPED:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(0.01, remaining))
            except BaseException as error:
                self.remember(error)
                if not closing:
                    raise
                if isinstance(error, Exception):
                    self.state = UNCERTAIN
                    break
                if time.monotonic() >= deadline:
                    break
        return self.state == REAPED

    def send(self, signum):
        if self.state != OWNED_UNREAPED:
            return
        previous, acquisition_cancel = _block_sigint()
        try:
            if acquisition_cancel is not None:
                self.remember(acquisition_cancel)
            self.signals.append(signum)  # Attempt recorded even on ESRCH/error.
            try:
                os.kill(self.pid, signum)
            except ProcessLookupError:
                pass  # ESRCH is not closure: only a later positive wait can prove it.
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)

    def close(self):
        # Defer real SIGINT throughout phase initialization/transitions as well
        # as each raw wait/signal operation. Inner mask restores must retain
        # this outer block; pending cancellation cannot escape before both
        # bounded phases (or actual reaping) finish.
        previous, acquisition_cancel = _block_sigint()
        try:
            if acquisition_cancel is not None:
                self.remember(acquisition_cancel)
            for signum, seconds in (
                (signal.SIGTERM, TERMINATE_SECONDS),
                (signal.SIGKILL, KILL_SECONDS),
            ):
                if self.state != OWNED_UNREAPED:
                    break
                deadline = None
                while deadline is None:
                    try:
                        deadline = time.monotonic() + seconds
                    except BaseException as error:
                        self.remember(error)
                        if isinstance(error, Exception):
                            raise
                try:
                    self.send(signum)
                except BaseException as error:  # noqa: BLE001 -- only a raw wait proves closure
                    self.remember(error)
                while True:
                    try:
                        self.wait_until(deadline, closing=True)
                        break
                    except BaseException as error:
                        self.remember(error)
                        if isinstance(error, Exception):
                            raise
                        # The signal attempt and established deadline survive
                        # interruption, including just before phase advancement.
        finally:
            try:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            except BaseException as error:
                self.remember(error)
                if isinstance(error, Exception):
                    raise


def _private_envelope(case):
    parent = Path(tempfile.gettempdir()).resolve(strict=True)
    parent_identity = _identity(parent.lstat())
    root = Path(tempfile.mkdtemp(dir=parent, prefix="image-consumer-private-"))
    identity = None

    def cleanup():
        if (
            parent.resolve(strict=True) != parent
            or _identity(parent.lstat()) != parent_identity
            or _directory(root, 0o700) != identity
        ):
            raise RuntimeError("Private fixture envelope replaced; cleanup refused")
        fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if (
                _identity(os.fstat(fd)) != identity
                or _directory(root, 0o700) != identity
            ):
                raise RuntimeError("Private fixture envelope changed; cleanup refused")
            shutil.rmtree(root)  # 3.9-compatible; only after positively owned closure.
        finally:
            os.close(fd)

    case.addCleanup(cleanup)
    identity = _directory(root, 0o700)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if _identity(os.fstat(fd)) != identity or _directory(root, 0o700) != identity:
            raise ValueError("Private fixture envelope changed")
    finally:
        os.close(fd)
    for name in ("home", "config", "cache", "data", "runtime", "tmp", "state"):
        (root / name).mkdir(mode=0o700)
    return root


def _environment(private, data):
    return {
        "HOME": str(private / "home"),
        "XDG_CONFIG_HOME": str(private / "config"),
        "XDG_CACHE_HOME": str(private / "cache"),
        "XDG_DATA_HOME": str(private / "data"),
        "XDG_RUNTIME_DIR": str(private / "runtime"),
        "XDG_STATE_HOME": str(private / "state"),
        "TMPDIR": str(private / "tmp"),
        "TESTTMPDIR": str(private / "tmp"),
        "TEST_DATA_PARENT": str(data),
        "PATH": "/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def _run_fixture(expected_helper_sha, *, import_only=False):
    _preconditions()  # No allocation under unsupported signals/reaping context.
    helper = Path(__file__).resolve(strict=True)
    manifest = _source_manifest()
    if manifest["tests/fixture_image_consumer_child.py"] != expected_helper_sha:
        raise AssertionError("Consumer fixture helper source changed")
    from fixture_data import dummy_data_directory

    cleanups = unittest.TestCase()
    owned = None
    failure = None
    acquisition_cancel = None
    try:
        private = _private_envelope(cleanups)
        data = dummy_data_directory(cleanups)
        token = secrets.token_hex(16)
        record = {
            "version": 1,
            "private": _directory(private, 0o700),
            "data": _directory(data, 0o755),
            "sources": manifest,
            "dependencies": _dependency_roots(),
            "token": token,
            "mode": "import-only" if import_only else "functional",
        }
        _write_record(private, "launch.json", record, RECORD_LIMIT)
        previous, acquisition_cancel = _block_sigint()
        try:
            if acquisition_cancel is not None:
                raise acquisition_cancel  # No child exists; abort before Popen.
            handle = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    str(helper),
                    "--fixture-envelopes",
                    str(private),
                    str(data),
                ],
                cwd=private,
                env=_environment(private, data),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
            )
            owned = _OwnedChild(handle)
            deadline = time.monotonic() + CHILD_SECONDS
        finally:
            # The enclosing cleanup boundary already owns the handle/PID/state.
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
        if not owned.wait_until(deadline):
            raise AssertionError("Consumer fixture deadline/closure failure")
        status = _read_report(private, token, record["mode"])
        if owned.handle.returncode != 0 or status != "passed":
            raise AssertionError("Consumer fixture functional failure")
    except BaseException as error:  # noqa: BLE001 -- cleanup must retain pending cancellation
        failure = acquisition_cancel if acquisition_cancel is not None else error
    finally:
        if owned is not None:
            try:
                owned.close()
            except BaseException as error:  # noqa: BLE001 -- retain authority/evidence on broken closure
                owned.remember(error)
                if owned.state != REAPED:
                    owned.state = UNCERTAIN
                if failure is None:
                    failure = error
            if owned.state != REAPED:
                _RETAINED_HANDLES.append(owned.handle)
                uncertain = AssertionError(
                    "Consumer fixture closure uncertain; both envelopes retained"
                )
                cancellation = owned.cancel or (
                    failure
                    if failure is not None and not isinstance(failure, Exception)
                    else None
                )
                if cancellation is not None:
                    raise cancellation from uncertain
                raise uncertain from failure
        cleaned = cleanups.doCleanups()
        cancellation = (owned.cancel if owned is not None else None) or (
            failure
            if failure is not None and not isinstance(failure, Exception)
            else None
        )
        if not cleaned:
            cleanup_error = AssertionError(
                "Consumer fixture identity-qualified cleanup failed"
            )
            if cancellation is not None:
                raise cancellation from cleanup_error
            raise cleanup_error from failure
        if cancellation is not None:
            raise cancellation
    if failure is not None:
        raise failure


def run_owned_fixture(expected_helper_sha):
    """The only public functional launch: fixed sibling helper and fixed case."""
    _run_fixture(expected_helper_sha)


def run_import_only_fixture(expected_helper_sha):
    """Tester-only fixed import admission; no TestCase or worker construction."""
    _run_fixture(expected_helper_sha, import_only=True)


def _bootstrap(record):
    if (
        type(record) is not dict
        or set(record)
        != {
            "version",
            "private",
            "data",
            "sources",
            "dependencies",
            "token",
            "mode",
        }
        or type(record["version"]) is not int
        or record["version"] != 1
        or record["sources"] != _source_manifest()
        or type(record["token"]) is not str
        or re.fullmatch(r"[0-9a-f]{32}", record["token"]) is None
        or record["mode"] not in MODES
        or type(record["dependencies"]) is not list
        or not 1 <= len(record["dependencies"]) <= 2
    ):
        raise ValueError("Unqualified fixed fixture launch record")
    for name in sys.modules:
        if (
            name == "isolated_runs"
            or name.startswith("isolated_runs.")
            or name
            in {
                "fixture_data",
                "fixture_umask",
                "fixture_allocator",
                "test_isolated_image_import",
            }
        ):
            raise ValueError("Conflicting cached fixture/project module")
    roots, identities = [], set()
    for item in record["dependencies"]:
        if type(item) is not dict or set(item) != {"path", "identity"}:
            raise ValueError("Unqualified dependency root")
        path = Path(item["path"])
        if str(path) != item["path"]:
            raise ValueError("Noncanonical dependency root spelling")
        info = _directory(path)
        identity = tuple(info[:2])
        if not _same_identity(item["identity"], info) or identity in identities:
            raise ValueError("Changed or duplicate dependency root")
        identities.add(identity)
        roots.append(str(path))
    repo = Path(__file__).resolve(strict=True).parents[1]
    alias = sys.modules.get("fixture_image_consumer_child")
    if alias is not None and alias is not sys.modules[__name__]:
        raise ValueError("Conflicting cached child helper")
    # Resolve each fixed source without importing it. In particular, do not
    # execute a shadowing extension/package and only then notice its origin.
    for relative in PROJECT_FILES:
        expected = repo / relative
        if relative == "scripts/isolated_runs/__init__.py":
            name, directory = "isolated_runs", repo / "scripts"
        elif relative.startswith("scripts/"):
            name, directory = "isolated_runs." + expected.stem, expected.parent
        else:
            name, directory = expected.stem, expected.parent
        spec = PathFinder.find_spec(name, [str(directory)])
        if spec is None or spec.origin != str(expected):
            raise ValueError("Unexpected preimport project module origin")
    sys.modules["fixture_image_consumer_child"] = sys.modules[__name__]
    sys.path[:0] = [str(repo / "scripts"), str(repo / "tests"), *roots]
    from test_isolated_image_import import ImportCopyTests

    for name, module in tuple(sys.modules.items()):
        if name == "isolated_runs":
            relative = "scripts/isolated_runs/__init__.py"
        elif name.startswith("isolated_runs."):
            relative = "scripts/" + name.replace(".", "/") + ".py"
        elif name in {
            "fixture_data",
            "fixture_umask",
            "fixture_image_consumer_child",
            "test_isolated_image_import",
        }:
            relative = "tests/" + name + ".py"
        else:
            continue
        if (
            relative not in record["sources"]
            or Path(module.__file__).resolve(strict=True) != repo / relative
        ):
            raise ValueError("Unexpected imported project module origin")
    return ImportCopyTests


def _child_main():
    global _ACTIVE_CAPTURE
    if len(sys.argv) != 4 or sys.argv[1] != "--fixture-envelopes":
        return 2
    private, data = map(Path, sys.argv[2:])
    record = _read_record(private, "launch.json", RECORD_LIMIT)
    if (
        str(private) != sys.argv[2]
        or str(data) != sys.argv[3]
        or not private.name.startswith("image-consumer-private-")
        or not data.name.startswith("idarsi-synthetic-data-")
        or not _same_identity(record.get("private"), _directory(private, 0o700))
        or not _same_identity(record.get("data"), _directory(data, 0o755))
        or private == data
        or private in data.parents
        or data in private.parents
        or Path.cwd() != private
        or dict(os.environ) != _environment(private, data)
        or not sys.flags.isolated
        or not sys.flags.no_site
        or not sys.dont_write_bytecode
    ):
        raise ValueError("Unqualified fixed child envelopes/environment")
    # -B forbids writes, not stale-cache reads. A new private cache namespace
    # makes the checked project sources authoritative without editing checkout
    # caches or invoking site/.pth processing (supported since Python 3.8).
    sys.pycache_prefix = str(private / "bytecode-cache")
    for signum, handler in (
        (signal.SIGINT, signal.SIG_IGN),
        (signal.SIGTERM, signal.SIG_DFL),
        (signal.SIGCHLD, signal.SIG_DFL),
    ):
        signal.signal(signum, handler)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, SIGNALS)
    capture = _ACTIVE_CAPTURE = _Capture(record["mode"])
    capture.install()
    case_class = _bootstrap(record)
    token = record["token"]
    capture.check()
    if capture.thread_unknown:
        _park(private, token)
    if record["mode"] == "import-only":
        observed = capture.finish()
        status = "passed" if _good_capture(capture.mode, observed) else "exception"
        _write_report(private, token, capture.mode, status, observed)
        return 0 if status == "passed" else 1
    case = case_class(PUBLIC_TEST)
    capture.case, capture.phase = case, "setup"
    case._consumer_report_root = private
    case._consumer_token = token
    status = "exception"
    try:
        case.setUp()
        case._exercise_two_consumers()
        status = "passed"
    except AssertionError:
        status = "assertion-failed"
    except BaseException:  # noqa: BLE001 -- fixed sanitized boundary; never release live workers
        status = "exception"
    finally:
        drain_or_park(getattr(case, "_consumer_threads", ()), private, token)
        if not case.doCleanups():
            status = "exception"
    observed = capture.finish()
    if not _good_capture(capture.mode, observed):
        status = "exception"
    _write_report(private, token, capture.mode, status, observed)
    return 0 if status == "passed" else 1


if __name__ == "__main__":
    sys.exit(_child_main())
