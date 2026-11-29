"""Fixed-install, read-only namespace observer. Run only with system Python -I.

No repository imports, subprocesses, installation, signals or namespace changes.
Root-owned installation and the validated sudo channel are the trust anchor;
PID-1 equality is NOT an attestation about an arbitrary container's host.
"""

import sys

sys.dont_write_bytecode = True

import contextlib
import ctypes
import fcntl
import json
import os
import select
import stat
import time
import uuid

PROTOCOL = "idarsi.namespace-witness/v1"
HELPER = "/usr/local/libexec/idarsi-test-environments/namespace-witness.py"
SUDO = "/usr/bin/sudo"
MAX_REQUEST = 1024
MAX_RESPONSE = 4096
TYPES = {"net": 0x40000000, "mnt": 0x00020000, "pid": 0x20000000, "user": 0x10000000}
NS_GET_NSTYPE = 0xB703
PROC_MAGIC = 0x9FA0
NSFS_MAGIC = 0x6E736673


class Refused(Exception):
    """Only fixed observer-owned codes, never OS or request exception text."""


def integer(value, minimum=1):
    return type(value) is int and minimum <= value <= 2**64 - 1


def decimal(value, minimum=1):
    return type(value) is str and value.isascii() and value.isdecimal() and str(int(value)) == value and int(value) >= minimum


def boot_id():
    value = bounded_file("/proc/sys/kernel/random/boot_id", 64).decode("ascii").strip()
    if str(uuid.UUID(value)) != value:
        raise Refused("boot_invalid")
    return value


def decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise Refused("request_invalid")
            result[key] = value
        return result
    if len(raw) > MAX_REQUEST:
        raise Refused("request_invalid")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=lambda _: (_ for _ in ()).throw(Refused("request_invalid")))
    if (
        type(value) is not dict or set(value) != {"protocol", "nonce", "boot_id", "requester"}
        or value["protocol"] != PROTOCOL or type(value["nonce"]) is not str
        or len(value["nonce"]) != 64 or any(c not in "0123456789abcdef" for c in value["nonce"])
        or type(value["boot_id"]) is not str or str(uuid.UUID(value["boot_id"])) != value["boot_id"]
        or type(value["requester"]) is not dict or set(value["requester"]) != {"pid", "start_ticks"}
        or not integer(value["requester"]["pid"], 2) or value["requester"]["pid"] > 2**31 - 1
        or not decimal(value["requester"]["start_ticks"])
    ):
        raise Refused("request_invalid")
    return value


def bounded_file(path, limit, *, dir_fd=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        result = bytearray()
        while block := os.read(fd, min(65536, limit + 1 - len(result))):
            result.extend(block)
            if len(result) > limit:
                raise Refused("proc_invalid")
        return bytes(result)
    finally:
        os.close(fd)


def fs_type(fd):
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.fstatfs
    call.argtypes = (ctypes.c_int, ctypes.c_void_p)
    call.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(256)
    if call(fd, ctypes.byref(buffer)) != 0:
        raise Refused("filesystem_unproven")
    return ctypes.c_long.from_buffer(buffer).value


def proc_contract(fd):
    info = os.fstat(fd)
    if (
        not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
        or fs_type(fd) != PROC_MAGIC
    ):
        raise Refused("proc_untrusted")
    text = bounded_file("self/mountinfo", 1024 * 1024, dir_fd=fd).decode("ascii")
    matches = []
    for line in text.splitlines():
        before, after = line.split(" - ", 1)
        fields, tail = before.split(), after.split()
        if len(fields) < 6 or len(tail) != 3:
            raise Refused("proc_untrusted")
        if fields[4] == "/proc":
            if fields[3] != "/" or tail[0] != "proc" or fields[2] != f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}":
                raise Refused("proc_untrusted")
            options = fields[5].split(",") + tail[2].split(",")
            if any(option.startswith("subset=") or option.startswith("hidepid=") and option != "hidepid=0" for option in options):
                raise Refused("proc_untrusted")
            matches.append([info.st_dev, info.st_ino, fields, tail])
    if len(matches) != 1:
        raise Refused("proc_untrusted")
    return matches[0]


def protected(path, *, links=False, depth=0):
    """Root-owned protected path components; helper itself allows no symlinks."""
    if not path.startswith("/") or ".." in path.split("/") or depth > 16:
        raise Refused("installation_untrusted")
    root = os.lstat("/")
    if root.st_uid != 0 or not stat.S_ISDIR(root.st_mode) or root.st_mode & 0o022:
        raise Refused("installation_untrusted")
    current = "/"
    components = path.split("/")[1:]
    for index, component in enumerate(components):
        current = os.path.join(current, component)
        info = os.lstat(current)
        if info.st_uid != 0:
            raise Refused("installation_untrusted")
        if stat.S_ISLNK(info.st_mode):
            if not links:
                raise Refused("installation_untrusted")
            target = os.readlink(current)
            target = target if target.startswith("/") else os.path.join(os.path.dirname(current), target)
            return protected(os.path.normpath(os.path.join(target, *components[index + 1:])), links=True, depth=depth + 1)
        if info.st_mode & 0o022 or index < len(components) - 1 and not stat.S_ISDIR(info.st_mode):
            raise Refused("installation_untrusted")
    if not stat.S_ISREG(info.st_mode):
        raise Refused("installation_untrusted")
    return info.st_dev, info.st_ino


def installation():
    if (
        os.getuid() != 0 or os.geteuid() != 0 or not sys.flags.isolated
        or sys.argv != [HELPER] or os.path.abspath(__file__) != HELPER
        or sys.executable != "/usr/bin/python3"
    ):
        raise Refused("installation_untrusted")
    protected(HELPER)
    info = os.lstat(HELPER)
    if info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o644:
        raise Refused("installation_untrusted")
    protected("/usr/bin/python3", links=True)
    return protected(SUDO, links=True)


def process(proc_fd, pid, directory_fd=None):
    owned = directory_fd is None
    fd = os.open(str(pid), os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=proc_fd) if owned else directory_fd
    try:
        raw = bounded_file("stat", 8192, dir_fd=fd).decode("ascii")
        left, right = raw.rsplit(")", 1)
        fields = right.split()
        if int(left.split("(", 1)[0]) != pid or len(fields) < 20 or fields[0] == "Z":
            raise Refused("process_changed")
        status = {}
        for line in bounded_file("status", 65536, dir_fd=fd).decode("ascii").splitlines():
            key, _, value = line.partition(":")
            if key in ("Uid", "Gid", "Pid", "Tgid"):
                if key in status:
                    raise Refused("process_changed")
                status[key] = tuple(int(item) for item in value.split())
        if (
            set(status) != {"Uid", "Gid", "Pid", "Tgid"} or status["Pid"] != (pid,)
            or status["Tgid"] != (pid,) or len(status["Uid"]) != 4 or len(status["Gid"]) != 4
            or not decimal(fields[19], minimum=0)
        ):
            raise Refused("process_changed")
        return {"pid": pid, "parent": int(fields[1]), "start_ticks": fields[19], "uids": status["Uid"], "gids": status["Gid"]}
    finally:
        if owned:
            os.close(fd)


def live(pidfd):
    poller = select.poll()
    poller.register(pidfd, select.POLLIN | select.POLLHUP | select.POLLERR)
    if poller.poll(0):
        raise Refused("process_changed")


def pin_process(proc_fd, pid, stack):
    pidfd = os.pidfd_open(pid, 0)
    stack.callback(os.close, pidfd)
    live(pidfd)
    fd = os.open(str(pid), os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=proc_fd)
    stack.callback(os.close, fd)
    value = process(proc_fd, pid, fd)
    live(pidfd)
    return {"pidfd": pidfd, "directory": fd, "value": value}


def exe_identity(proc_fd, pid):
    fd = os.open(str(pid) + "/exe", os.O_PATH | os.O_CLOEXEC, dir_fd=proc_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Refused("ancestry_unproven")
        return info.st_dev, info.st_ino
    finally:
        os.close(fd)


def ancestry(proc_fd, request, target_uid, sudo_identity, stack):
    """Only the real requester ancestor, through zero to two known sudo monitors."""
    current = process(proc_fd, os.getpid())
    if current["uids"] != (0, 0, 0, 0):
        raise Refused("identity_untrusted")
    handles = []
    parent = current["parent"]
    for count in range(3):
        if parent <= 1 or parent == os.getpid():
            raise Refused("ancestry_unproven")
        pinned = pin_process(proc_fd, parent, stack)
        value = pinned["value"]
        handles.append(pinned)
        if parent == request["requester"]["pid"]:
            if value["start_ticks"] != request["requester"]["start_ticks"] or value["uids"] != (target_uid,) * 4:
                raise Refused("requester_changed")
            return handles
        if count == 2 or value["uids"][0] not in (0, target_uid) or value["uids"][1:] != (0, 0, 0):
            raise Refused("ancestry_unproven")
        if exe_identity(proc_fd, parent) != sudo_identity:
            raise Refused("ancestry_unproven")
        parent = value["parent"]
    raise Refused("ancestry_unproven")


def namespace_identity(fd, kind):
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode) or info.st_ino <= 0 or fs_type(fd) != NSFS_MAGIC
        or fcntl.ioctl(fd, NS_GET_NSTYPE) != TYPES[kind]
    ):
        raise Refused("namespace_unproven")
    return {"device": info.st_dev, "inode": info.st_ino}


def pin_namespace(handle, kind, stack):
    fd = os.open("ns/" + kind, os.O_RDONLY | os.O_CLOEXEC, dir_fd=handle["directory"])
    stack.callback(os.close, fd)
    return {"fd": fd, "identity": namespace_identity(fd, kind)}


def check_process(proc_fd, handle):
    live(handle["pidfd"])
    value = handle["value"]
    if process(proc_fd, value["pid"], handle["directory"]) != value or process(proc_fd, value["pid"]) != value:
        raise Refused("process_changed")
    live(handle["pidfd"])


def check_namespace(handle, kind, pinned):
    if namespace_identity(pinned["fd"], kind) != pinned["identity"]:
        raise Refused("namespace_changed")
    with contextlib.ExitStack() as stack:
        again = pin_namespace(handle, kind, stack)
        if again["identity"] != pinned["identity"]:
            raise Refused("namespace_changed")


class Observation:
    def __init__(self, request, stack):
        self.request = request
        self.deadline = time.monotonic() + 5
        self.sudo_identity = installation()
        sudo_uid = os.environ.get("SUDO_UID", "")
        if not decimal(sudo_uid):
            raise Refused("sudo_identity_invalid")
        self.uid = int(sudo_uid)
        if request["boot_id"] != boot_id():
            raise Refused("boot_changed")
        self.proc = os.open("/proc", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, self.proc)
        self.mount = proc_contract(self.proc)
        self.chain = ancestry(self.proc, request, self.uid, self.sudo_identity, stack)
        self.requester = self.chain[-1]
        self.init = pin_process(self.proc, 1, stack)
        if self.init["value"]["uids"] != (0, 0, 0, 0):
            raise Refused("pid1_unproven")
        self.namespaces = {
            name: {
                "requester": pin_namespace(self.requester, name, stack),
                "pid1": pin_namespace(self.init, name, stack),
            } for name in TYPES
        }
        self.recheck()

    def recheck(self):
        if time.monotonic() >= self.deadline or boot_id() != self.request["boot_id"]:
            raise Refused("observation_expired")
        if installation() != self.sudo_identity or proc_contract(self.proc) != self.mount:
            raise Refused("observation_changed")
        for handle in [*self.chain, self.init]:
            check_process(self.proc, handle)
        for handle in self.chain[:-1]:
            if exe_identity(self.proc, handle["value"]["pid"]) != self.sudo_identity:
                raise Refused("ancestry_unproven")
        for kind, values in self.namespaces.items():
            check_namespace(self.requester, kind, values["requester"])
            check_namespace(self.init, kind, values["pid1"])

    def response(self):
        self.recheck()
        values = {
            kind: {"type": TYPES[kind], **{name: pin["identity"] for name, pin in pins.items()}}
            for kind, pins in self.namespaces.items()
        }
        equal = all(value["requester"] == value["pid1"] for value in values.values())
        return {
            "protocol": PROTOCOL, "nonce": self.request["nonce"], "boot_id": self.request["boot_id"],
            "requester": {**self.request["requester"], "uid": self.uid},
            "observer": {"uid": 0, "euid": 0},
            "pid1": {"pid": 1, "start_ticks": self.init["value"]["start_ticks"]},
            "namespaces": values, "result": "equal" if equal else "mismatch",
        }


def read_request():
    if not stat.S_ISFIFO(os.fstat(0).st_mode) or not stat.S_ISFIFO(os.fstat(1).st_mode):
        raise Refused("channel_invalid")
    # Readiness is not a reservation: another pipe reader can drain input
    # between select and read. Never let that race bypass the deadline.
    os.set_blocking(0, False)
    data, deadline = bytearray(), time.monotonic() + 3
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([0], [], [], remaining)[0]:
            raise Refused("request_timeout")
        try:
            block = os.read(0, MAX_REQUEST + 1 - len(data))
        except (BlockingIOError, InterruptedError):
            continue
        if not block:
            return decode(bytes(data))
        data.extend(block)
        if len(data) > MAX_REQUEST:
            raise Refused("request_invalid")


def main():
    try:
        installation()
        request = read_request()
        with contextlib.ExitStack() as stack:
            observation = Observation(request, stack)
            payload = (json.dumps(observation.response(), sort_keys=True) + "\n").encode("ascii")
            if len(payload) > MAX_RESPONSE:
                raise Refused("response_invalid")
            observation.recheck()
            os.set_blocking(1, False)
            remaining = memoryview(payload)
            while remaining:
                timeout = observation.deadline - time.monotonic()
                if timeout <= 0 or not select.select([], [1], [], timeout)[1]:
                    raise Refused("response_timeout")
                remaining = remaining[os.write(1, remaining):]
            observation.recheck()  # FDs remain pinned through output and exit status.
        return 0
    except Exception:
        # The client never treats a nonzero exit or partial receipt as authority.
        # No error-channel write: a direct invoker can supply a full, unread
        # stderr pipe. Refusal itself must not retain a privileged observer.
        return 1


if __name__ == "__main__":
    sys.exit(main())
