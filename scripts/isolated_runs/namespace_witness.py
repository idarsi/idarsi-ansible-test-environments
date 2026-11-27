"""Opt-in live sudo observer channel; no receipt files, replay or installation."""

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import selectors
import stat
import subprocess
import time
import uuid

from . import recovery
from .state import RunError

PROTOCOL = "idarsi.namespace-witness/v1"
HELPER = Path("/usr/local/libexec/idarsi-test-environments/namespace-witness.py")
SUDO = Path("/usr/bin/sudo")
PYTHON = Path("/usr/bin/python3")
# Candidate source pin: installation and use require the root/security review.
EXPECTED_SHA256 = "01b68bd9198705924514868c01bf57d6a2b6a42cddffffba426451c7f687c1a0"
MAX_RESPONSE = 4096
TIMEOUT = 8
TYPES = {"net": 0x40000000, "mnt": 0x00020000, "pid": 0x20000000, "user": 0x10000000}
ENVIRONMENT = {"PATH": "/usr/bin:/usr/sbin", "HOME": "/", "LC_ALL": "C", "LANG": "C"}


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _protected(path, *, links, depth=0):
    if not path.is_absolute() or ".." in path.parts or depth > 16:
        raise RunError("namespace_witness_tool_untrusted")
    current = Path("/")
    for index, part in enumerate(("", *path.parts[1:])):
        if part:
            current /= part
        info = current.lstat()
        if info.st_uid != 0:
            raise RunError("namespace_witness_tool_untrusted")
        if stat.S_ISLNK(info.st_mode):
            if not links:
                raise RunError("namespace_witness_helper_untrusted")
            target = current.readlink()
            target = target if target.is_absolute() else current.parent / target
            target = Path(os.path.normpath(target.joinpath(*path.parts[index + 1:])))
            return _protected(target, links=True, depth=depth + 1)
        if info.st_mode & 0o022 or os.access(current, os.W_OK, effective_ids=True):
            raise RunError("namespace_witness_tool_untrusted")
        if index < len(path.parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise RunError("namespace_witness_tool_untrusted")
    if not stat.S_ISREG(info.st_mode):
        raise RunError("namespace_witness_tool_untrusted")
    return current, _identity(info)


def installation():
    """Authenticate fixed sudo/system interpreter and exact installed helper."""
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise RunError("namespace_witness_unprivileged_required")
    try:
        sudo, sudo_identity = _protected(SUDO, links=True)
        python, python_identity = _protected(PYTHON, links=True)
        for path in (sudo, python):
            if not os.access(path, os.X_OK, effective_ids=True):
                raise RunError("namespace_witness_tool_untrusted")
        if python_identity[3] & (stat.S_ISUID | stat.S_ISGID):
            raise RunError("namespace_witness_tool_untrusted")
        helper, helper_identity = _protected(HELPER, links=False)
        if helper_identity[4] != 1 or stat.S_IMODE(helper_identity[3]) != 0o644:
            raise RunError("namespace_witness_helper_untrusted")
        fd = os.open(helper, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            before = _identity(os.fstat(fd))
            data = bytearray()
            while block := os.read(fd, 65536):
                data.extend(block)
                if len(data) > 128 * 1024:
                    raise RunError("namespace_witness_helper_untrusted")
            if before != helper_identity or before != _identity(os.fstat(fd)) or before != _identity(helper.lstat()):
                raise RunError("namespace_witness_helper_changed")
        finally:
            os.close(fd)
        if hashlib.sha256(data).hexdigest() != EXPECTED_SHA256:
            raise RunError("namespace_witness_helper_digest_mismatch")
        return {"sudo": sudo_identity, "python": python_identity, "helper": helper_identity, "sha256": EXPECTED_SHA256}
    except FileNotFoundError as error:
        raise RunError("namespace_witness_install_required") from error
    except OSError as error:
        raise RunError("namespace_witness_tool_untrusted") from error


def _boot():
    value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    if str(uuid.UUID(value)) != value:
        raise RunError("namespace_witness_boot_unproven")
    return value


def _requester():
    pid = os.getpid()
    raw = Path("/proc/self/stat").read_text()
    left, right = raw.rsplit(")", 1)
    values = right.split()
    if int(left.split("(", 1)[0]) != pid or len(values) < 20 or values[0] == "Z":
        raise RunError("namespace_witness_requester_changed")
    uid = os.getuid()
    fields = {}
    for line in Path("/proc/self/status").read_text().splitlines():
        key, _, value = line.partition(":")
        if key in ("Uid", "Gid"):
            if key in fields:
                raise RunError("namespace_witness_requester_changed")
            fields[key] = [int(part) for part in value.split()]
    if fields.get("Uid") != [uid] * 4 or len(fields.get("Gid", [])) != 4 or not _decimal(values[19]):
        raise RunError("namespace_witness_requester_changed")
    return {"pid": pid, "start_ticks": values[19], "uid": uid, "gids": fields["Gid"]}


def _decimal(value, minimum=1):
    return type(value) is str and value.isascii() and value.isdecimal() and str(int(value)) == value and int(value) >= minimum


def _namespace(fd, kind):
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_ino <= 0 or fcntl.ioctl(fd, 0xB703) != TYPES[kind]:
        raise RunError("namespace_witness_requester_changed")
    return {"device": info.st_dev, "inode": info.st_ino}


def _open_namespaces(stack):
    result = {}
    for kind in TYPES:
        fd = os.open("/proc/self/ns/" + kind, os.O_RDONLY | os.O_CLOEXEC)
        stack.callback(os.close, fd)
        result[kind] = {"fd": fd, "identity": _namespace(fd, kind)}
    return result


def _stop_child(child):
    # Only this invocation, never a process group/root command. Timeout is not
    # a cancellation proof: any privileged readonly observer that outlives it
    # cannot authorize anything, and its late receipt is discarded.
    try:
        child.kill()
    except (OSError, ProcessLookupError):
        pass
    try:
        child.wait(timeout=0.1)
    except (subprocess.TimeoutExpired, OSError):
        pass


def _invoke(payload):
    """Bound stdin/stdout and elapsed time; no inherited caller environment."""
    child = subprocess.Popen(
        [str(SUDO), "-n", "--", str(PYTHON), "-I", str(HELPER)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        env=dict(ENVIRONMENT), cwd="/", close_fds=True,
    )
    deadline, output = time.monotonic() + TIMEOUT, bytearray()
    try:
        child.stdin.write(payload)
        child.stdin.close()
        with selectors.DefaultSelector() as selected:
            selected.register(child.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selected.select(remaining):
                    raise RunError("namespace_witness_timeout")
                block = os.read(child.stdout.fileno(), MAX_RESPONSE + 1 - len(output))
                if not block:
                    break
                output.extend(block)
                if len(output) > MAX_RESPONSE:
                    raise RunError("namespace_witness_response_oversized")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise RunError("namespace_witness_timeout")
        try:
            status = child.wait(timeout=remaining)
        except subprocess.TimeoutExpired as error:
            raise RunError("namespace_witness_timeout") from error
        if status != 0:
            raise RunError("namespace_witness_prerequisite")
        return bytes(output)
    except OSError as error:
        _stop_child(child)
        raise RunError("namespace_witness_prerequisite") from error
    except BaseException:
        _stop_child(child)
        raise
    finally:
        for stream in (child.stdin, child.stdout):
            try:
                stream.close()
            except OSError:
                pass


def _decode(raw, request, own, namespaces):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise RunError("namespace_witness_response_invalid")
            value[key] = item
        return value
    try:
        if len(raw) > MAX_RESPONSE:
            raise ValueError
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if (
            type(value) is not dict
            or set(value) != {"protocol", "nonce", "boot_id", "requester", "observer", "pid1", "namespaces", "result"}
            or any(value[key] != request[key] for key in ("protocol", "nonce", "boot_id"))
            or value["requester"] != {**request["requester"], "uid": own["uid"]}
            or type(value["requester"]) is not dict
            or any(type(value["requester"][key]) is not int for key in ("pid", "uid"))
            or value["observer"] != {"uid": 0, "euid": 0}
            or any(type(value["observer"][key]) is not int for key in ("uid", "euid"))
            or type(value["pid1"]) is not dict or set(value["pid1"]) != {"pid", "start_ticks"}
            or type(value["pid1"]["pid"]) is not int or value["pid1"]["pid"] != 1
            or not _decimal(value["pid1"]["start_ticks"], minimum=0)
            or type(value["namespaces"]) is not dict or set(value["namespaces"]) != set(TYPES)
            or value["result"] not in ("equal", "mismatch")
        ):
            raise ValueError
        equal = True
        for kind, expected_type in TYPES.items():
            entry = value["namespaces"][kind]
            if type(entry) is not dict or set(entry) != {"type", "requester", "pid1"} or type(entry["type"]) is not int or entry["type"] != expected_type:
                raise ValueError
            for name in ("requester", "pid1"):
                identity = entry[name]
                if (
                    type(identity) is not dict or set(identity) != {"device", "inode"}
                    or any(type(identity[key]) is not int or not 0 <= identity[key] < 2**64 for key in identity)
                    or identity["inode"] == 0
                ):
                    raise ValueError
            if entry["requester"] != namespaces[kind]["identity"]:
                raise ValueError
            equal = equal and entry["requester"] == entry["pid1"]
        if (value["result"] == "equal") != equal:
            raise ValueError
        if not equal:
            raise RunError("unsupported_controller_namespace")
        return value
    except (ValueError, KeyError, TypeError, UnicodeError, AttributeError) as error:
        raise RunError("namespace_witness_response_invalid") from error


def observe():
    """A new nonce-bound direct invocation; accepts no receipt/path/PID arguments."""
    before = installation()
    own, boot = _requester(), _boot()
    request = {
        "protocol": PROTOCOL, "nonce": secrets.token_hex(32), "boot_id": boot,
        "requester": {"pid": own["pid"], "start_ticks": own["start_ticks"]},
    }
    with contextlib.ExitStack() as stack:
        namespaces = _open_namespaces(stack)
        payload = json.dumps(request, sort_keys=True).encode("ascii")
        if len(payload) > 1024:
            raise RunError("namespace_witness_request_invalid")
        raw = _invoke(payload)
        if installation() != before:
            raise RunError("namespace_witness_helper_changed")
        if _requester() != own or _boot() != boot:
            raise RunError("namespace_witness_requester_changed")
        with contextlib.ExitStack() as again:
            current = _open_namespaces(again)
            for kind in TYPES:
                if _namespace(namespaces[kind]["fd"], kind) != namespaces[kind]["identity"] or current[kind]["identity"] != namespaces[kind]["identity"]:
                    raise RunError("namespace_witness_requester_changed")
        return _decode(raw, request, own, namespaces)


def require_context():
    """Explicit opt-in replaces only unavailable observation, never mismatch."""
    try:
        recovery.namespace_context()
        return
    except RunError as error:
        if error.args != ("controller_namespace_unproven",):
            raise
    observe()  # Fresh checked receipt is used once in memory, never persisted.


def policy(enabled):
    return {
        "mode": "witness-if-unavailable" if enabled else "direct",
        "protocol": PROTOCOL if enabled else None,
        "observer_sha256": EXPECTED_SHA256 if enabled else None,
    }
