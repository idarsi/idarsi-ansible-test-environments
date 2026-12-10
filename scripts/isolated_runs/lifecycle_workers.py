"""V2 dedicated Linux subreaper guardians and protected completion witnesses.

No SID/PID-absence cleanup proof, host PID enumeration or process-group kill.
Only fixed, authorized native commands run here. Molecule worker admission is
a separate integration: this registry does not fabricate its live authority.
"""

from __future__ import annotations

import base64
import contextlib
import ctypes
from dataclasses import dataclass, field
import errno
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import re
import struct
import subprocess
import sys
import time
import uuid

from . import lifecycle_contract as c
from . import lifecycle_identity
from .lifecycle_resources import _ResourceJournal
from .lifecycle_store import child_directory, names, publish, read
from .lifecycle_transport import RuntimeApproval, ToolBinding
from .startup_requests import root_directory

PR_SET_CHILD_SUBREAPER = 36
PR_GET_CHILD_SUBREAPER = 37
MAX_FRAME = 16384
MAX_STDERR = 65536
QUIESCE_SECONDS = 10
READY = "idarsi.lifecycle-guardian-ready/v2"
WITNESS = "idarsi.lifecycle-guardian-witness/v2"
JOB = "idarsi.lifecycle-worker/v2"
PROCESS = "idarsi.lifecycle-worker-process/v2"
EXIT = "idarsi.lifecycle-worker-exit/v2"

# This stdlib-only launcher comes from the already approved actor's memory. It
# verifies the independently selected complete source inventory BEFORE imports.
# stdin is a private actor-generated specification, never frontend request JSON.
_BOOTSTRAP = r"""
import hashlib,importlib.machinery,json,os,stat,sys
from pathlib import Path
def fail(): raise SystemExit(126)
def pairs(items):
    value={}
    for k,v in items:
        if k in value: fail()
        value[k]=v
    return value
raw=sys.stdin.buffer.read(1048577)
if len(raw)>1048576: fail()
s=json.loads(raw,object_pairs_hook=pairs)
root=Path(s["installation"])
if not root.is_absolute() or str(root.resolve(strict=True))!=str(root): fail()
if str((Path(sys.prefix)/"bin").resolve(strict=True))!=s["controller"]["environment_bin"]: fail()
for parent in (root,*root.parents):
    i=parent.lstat()
    sticky=parent!=root and i.st_uid==0 and i.st_mode&stat.S_ISVTX
    if not stat.S_ISDIR(i.st_mode) or i.st_uid not in (0,os.getuid()) or i.st_mode&0o022 and not sticky: fail()
for name in ("scripts","scripts/isolated_runs","molecule","molecule/managed"):
    i=(root/name).lstat()
    if not stat.S_ISDIR(i.st_mode) or i.st_uid!=os.getuid() or i.st_mode&0o022: fail()
manifest=s["manifest"]
actual={"scripts/test-run","scripts/scenario-context"}
actual.update(str(p.relative_to(root)) for p in (root/"scripts").iterdir() if p.is_file())
actual.update(str(p.relative_to(root)) for p in (root/"scripts/isolated_runs").glob("*.py"))
actual.update(str(p.relative_to(root)) for p in (root/"molecule/managed").glob("*.yml"))
if len(actual)>256 or actual!=set(manifest): fail()
for name,digest in manifest.items():
    parts=Path(name).parts
    if Path(name).is_absolute() or ".." in parts: fail()
    fd=os.open("/",os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC)
    try:
        for part in (root/ name).parts[1:-1]:
            child=os.open(part,os.O_PATH|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            os.close(fd); fd=child
        child=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
        os.close(fd); fd=child
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid!=os.getuid() or before.st_mode&0o022 or before.st_nlink!=1 or before.st_size>2097152: fail()
        h=hashlib.sha256(); count=0
        while True:
            block=os.read(fd,65536)
            if not block: break
            count+=len(block)
            if count>2097152: fail()
            h.update(block)
        fields=("st_dev","st_ino","st_size","st_mtime_ns","st_ctime_ns","st_mode","st_uid","st_nlink")
        if h.hexdigest()!=digest or any(getattr(before,k)!=getattr(os.fstat(fd),k) for k in fields): fail()
    finally: os.close(fd)
sys.path.insert(0,str(root/"scripts"))
# Approved source bytes, never a pre-existing timestamp-based .pyc cache.
def source_code(loader,fullname):
    return loader.source_to_code(loader.get_data(loader.path),loader.path)
importlib.machinery.SourceFileLoader.get_code=source_code
from isolated_runs.lifecycle_workers import guardian_main
raise SystemExit(guardian_main(s,int(sys.argv[1])))
"""


def mount_id(fd):
    """Own pinned descriptor's mount identity, including same-device bind mounts."""
    opened = os.open("/proc/self/fdinfo/" + str(fd), os.O_RDONLY | os.O_CLOEXEC)
    try:
        content = os.read(opened, 8193)
    finally:
        os.close(opened)
    if len(content) > 8192:
        c.fail("ownership_unproved")
    values = [
        line.split()[1] for line in content.splitlines() if line.startswith(b"mnt_id:")
    ]
    if len(values) != 1 or not values[0].isdigit():
        c.fail("ownership_unproved")
    return int(values[0])


def directory_facts(fd):
    info = os.fstat(fd)
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "uid": info.st_uid,
        "mount": mount_id(fd),
    }


def tool_profile(approval):
    return c.digest(
        {
            "schema": "idarsi.lifecycle-fixed-tools/v2",
            "tools": [
                {
                    "name": name,
                    "path": item.path,
                    "sha256": item.sha256,
                    "identity": list(item._identity),
                }
                for name, item in approval.tools
            ],
            "guestfs": "direct-no-network-subreaper/v2",
        }
    )


def _subreaper():
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    prctl.restype = ctypes.c_int
    value = ctypes.c_int()
    if prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        c.fail("worker_scope_uncertain")
    if (
        prctl(PR_GET_CHILD_SUBREAPER, ctypes.addressof(value), 0, 0, 0) != 0
        or value.value != 1
    ):
        c.fail("worker_scope_uncertain")


def _stable_process(value):
    return {
        key: value[key]
        for key in ("pid", "session", "start", "uid", "boot", "namespaces")
    }


def _command_record(command):
    return {
        "operation_digest": command.operation_digest,
        "tool": command.tool,
        "argv": list(command.argv),
        "environment": dict(command.environment),
        "stdin_sha256": hashlib.sha256(command.stdin).hexdigest(),
        "timeout": command.timeout,
        "maximum_stdout": command.maximum_stdout,
        "scope": command.scope,
    }


def _validate_profile(command, approval, intent):
    """Additional closed command profile, not an arbitrary argv executor."""
    if command.operation_digest != c.digest(intent) or command.argv[0] != approval.tool(
        command.tool
    ):
        c.fail("ownership_unproved")
    env = dict(command.environment)
    common = {"PATH", "LANG", "LC_ALL", "HOME", "TMPDIR"}
    appliance = {
        "XDG_RUNTIME_DIR",
        "LIBGUESTFS_BACKEND",
        "LIBGUESTFS_HV",
        "LIBGUESTFS_TMPDIR",
        "LIBGUESTFS_CACHEDIR",
    }
    if set(env) != (common | appliance if command.scope == "appliance" else common):
        c.fail("worker_scope_uncertain")
    expected_path = "/usr/bin:/usr/sbin"
    if command.scope == "appliance":
        supermin = Path(approval.tool("supermin"))
        if supermin.name != "supermin":
            c.fail("worker_scope_uncertain")
        expected_path = str(supermin.parent) + ":/usr/bin:/usr/sbin"
    if (
        env.get("PATH") != expected_path
        or env.get("LANG") != "C.UTF-8"
        or env.get("LC_ALL") != "C.UTF-8"
    ):
        c.fail("worker_scope_uncertain")
    argv = command.argv[1:]
    action, parameters = intent["action"], intent["parameters"]
    if command.scope == "appliance":
        if (
            action != "modify_owned_overlay"
            or env.get("LIBGUESTFS_BACKEND") != "direct"
            or env.get("LIBGUESTFS_HV") != approval.tool("qemu")
            or command.tool not in ("virt-customize", "virt-sysprep")
            or argv[:4] != ("--no-network", "--format", "qcow2", "-a")
            or len(argv) < 6
            or not Path(argv[4]).is_absolute()
            or argv.count("--no-network") != 1
        ):
            c.fail("worker_scope_uncertain")
        mode = parameters.get("mode")
        tail = argv[5:]
        if mode == "sysprep":
            valid = command.tool == "virt-sysprep" and tail == (
                "--operations",
                "defaults",
            )
        elif mode == "customize":
            valid = (
                command.tool == "virt-customize"
                and len(tail) == 11
                and tail[::2]
                == (
                    "--hostname",
                    "--ssh-inject",
                    "--upload",
                    "--chown",
                    "--chmod",
                    "--selinux-relabel",
                )
                and tail[7]
                == "0:0:/etc/NetworkManager/system-connections/99-idarsi-test.nmconnection"
                and tail[9]
                == "0600:/etc/NetworkManager/system-connections/99-idarsi-test.nmconnection"
                and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,62}", tail[1]) is not None
                and re.fullmatch(
                    r"[a-z_][a-z0-9_-]{0,30}:file:/[^:\n]+/kvm_ed25519\.pub", tail[3]
                )
                is not None
                and tail[5].endswith(
                    ":/etc/NetworkManager/system-connections/99-idarsi-test.nmconnection"
                )
            )
        elif mode == "seal":
            valid = (
                command.tool == "virt-customize"
                and len(tail) == 13
                and tail[::2]
                == (
                    "--delete",
                    "--delete",
                    "--delete",
                    "--delete",
                    "--delete",
                    "--truncate",
                    "--selinux-relabel",
                )
                and tail[3:12:2]
                == (
                    "/root/.ssh",
                    "/etc/NetworkManager/system-connections/*",
                    "/etc/sysconfig/network-scripts/ifcfg-*",
                    "/var/lib/dbus/machine-id",
                    "/etc/machine-id",
                )
                and re.fullmatch(r"/home/[a-z_][a-z0-9_-]{0,30}/\.ssh", tail[1])
                is not None
            )
        else:
            valid = False
        if not valid:
            c.fail("worker_scope_uncertain")
    elif command.scope == "client":
        if command.tool == "virsh":
            mapping = {
                "create_network": "net-create",
                "remove_owned_network": "net-destroy",
                "create_domain": "define",
                "define_domain": "define",
                "start_domain": "start",
                "guest_start": "start",
                "guest_stop": "destroy",
                "stop_owned_domain": "destroy",
                "shutdown_domain": "shutdown",
                "remove_owned_domain": "undefine",
            }
            if argv != (
                "--connect",
                "qemu:///system",
                mapping.get(action),
                (
                    "/dev/stdin"
                    if action in ("create_network", "create_domain", "define_domain")
                    else intent["target"]
                ),
            ):
                c.fail("ownership_unproved")
        elif command.tool == "qemu-img":
            if (
                action != "create_overlay"
                or argv[:3] != ("create", "-f", "qcow2")
                or len(argv) not in (5, 8)
            ):
                c.fail("ownership_unproved")
        elif command.tool == "ssh-keygen":
            if (
                action != "materialize_artifact"
                or parameters != {"operation": "keypair"}
                or len(argv) != 7
                or argv[:6] != ("-q", "-t", "ed25519", "-N", "", "-f")
                or not Path(argv[6]).is_absolute()
            ):
                c.fail("ownership_unproved")
        elif command.tool == "isoinfo":
            from .lifecycle_kvm_media import (
                KERNEL_MEMBER,
                INITRD_MEMBER,
                MAX_KERNEL,
                MAX_INITRD,
            )

            limits = {KERNEL_MEMBER: MAX_KERNEL, INITRD_MEMBER: MAX_INITRD}
            stage = {KERNEL_MEMBER: "extract-kernel", INITRD_MEMBER: "extract-initrd"}
            if (
                action != "materialize_artifact"
                or len(argv) != 5
                or argv[:2] != ("-R", "-i")
                or not Path(argv[2]).is_absolute()
                or argv[3] != "-x"
                or argv[4] not in limits
                or command.stdin
                or command.maximum_stdout != limits[argv[4]]
                or parameters != {"operation": stage[argv[4]]}
            ):
                c.fail("ownership_unproved")
        else:
            c.fail("ownership_unproved")
    else:
        c.fail("worker_scope_uncertain")


@dataclass
class _Live:
    child: object
    pidfd: int
    worker: str
    intent: dict
    command: object
    process: dict
    gate: int
    boundary: object = None
    started: bool = False
    buffer: bytearray = field(default_factory=bytearray)
    output: bytearray = field(default_factory=bytearray)
    errors: int = 0
    stdout_count: int = 0
    stdout_hash: object = field(default_factory=hashlib.sha256)
    stderr_hash: object = field(default_factory=hashlib.sha256)
    ready: bool = False
    completion: dict | None = None
    uncertain: bool = False
    protocol_bad: bool = False
    eof: bool = False
    streamed: bool = False
    sink: object = None


class WorkerRegistry:
    """Production fixed-tool registry. Constructor is existing-only/read-only."""

    def __init__(
        self, *, slots, nonce, expected, approval, owner, liveness=None, inventory=None
    ):
        if type(approval) is not RuntimeApproval:
            c.fail("source_changed")
        self.slots, self.nonce, self.expected = (
            slots,
            nonce,
            json.loads(c.canonical(expected)),
        )
        self.approval, self.owner, self.liveness = approval, owner, liveness
        self.inventory = inventory
        if inventory is not None:
            from .lifecycle_worker_inventory import WorkerInventory

            if type(inventory) is not WorkerInventory:
                c.fail("source_changed")
            inventory.matches(slots, nonce, expected, approval=approval)
        self._live, self._unidentified, self._probed = {}, {}, False
        self._control_failure = None
        with slots.open(nonce) as fd:
            self.declared = slots.declared(fd, nonce, expected)

    def require_scope(self, scope):
        if self is not None:
            self.owner._refuse_native_actor(None)
        c.refuse_native()
        self._check_control()
        if scope not in ("client", "appliance"):
            c.fail("worker_scope_uncertain")
        if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
            # Ignored/externally reaped children cannot supply exact exit codes.
            c.fail("worker_scope_uncertain")
        if not self._probed:
            # Process-local probe only: never sets subreaper on actor/TUI.
            program = (
                "import ctypes,sys; p=ctypes.CDLL(None).prctl; v=ctypes.c_int(); "
                "p.argtypes=[ctypes.c_int,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong,ctypes.c_ulong]; "
                "sys.exit(0 if p(36,1,0,0,0)==0 and p(37,ctypes.addressof(v),0,0,0)==0 and v.value==1 else 2)"
            )
            result = subprocess.run(
                [sys.executable, "-I", "-B", "-c", program],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                timeout=5,
                env={"PATH": "/usr/bin:/usr/sbin", "LANG": "C.UTF-8"},
            )
            if result.returncode:
                c.fail("worker_scope_uncertain")
            self._probed = True

    @contextlib.contextmanager
    def _job(self, worker):
        c.identifier(worker)
        with (
            self.slots.open(self.nonce) as fd,
            child_directory(fd, "workers") as workers,
        ):
            with child_directory(workers, worker) as directory:
                yield directory

    def _namespace(self, boundary):
        from .lifecycle_kvm_plan import validate_plan

        plan = validate_plan(read(boundary.actor.fd, "plan.json"), self.declared)
        resource = next(
            item for item in plan["resources"] if item["identity"] == plan["artifacts"]
        )
        with child_directory(boundary.actor.fd, "resources") as resources:
            chain = _ResourceJournal(resources, self.declared, resource).read()
        entries = [
            item
            for item in chain
            if item["state"] == "directory_journalled"
            and "namespace" in item["observation"]
        ]
        if len(entries) != 1:
            c.fail("ownership_unproved")
        binding = entries[0]["observation"]["namespace"]
        c.exact(
            binding,
            {
                "schema",
                "root",
                "identity",
                "parent",
                "mode",
                "empty",
                "generation",
                "declaration_digest",
                "profile_digest",
            },
        )
        if (
            binding["profile_digest"] != tool_profile(self.approval)
            or binding["declaration_digest"] != c.digest(self.declared)
            or binding["generation"] != self.declared["generation"]
            or binding["empty"] is not True
            or binding["mode"] != 0o700
            or binding["schema"] != "idarsi.lifecycle-tool-namespace/v2"
        ):
            c.fail("ownership_unproved")
        with (
            root_directory(Path(binding["root"])) as root,
            root_directory(Path(binding["root"]).parent) as parent,
        ):
            if (
                directory_facts(root) != binding["identity"]
                or directory_facts(parent) != binding["parent"]
            ):
                c.fail("ownership_unproved")
        return binding

    def _environment_namespace(self, command, namespace):
        root = namespace["root"]
        expected = {"HOME": root + "/home", "TMPDIR": root + "/tool-tmp"}
        if command.scope == "appliance":
            expected.update(
                {
                    "XDG_RUNTIME_DIR": root + "/runtime",
                    "LIBGUESTFS_TMPDIR": root + "/guestfs-tmp",
                    "LIBGUESTFS_CACHEDIR": root + "/guestfs-cache",
                }
            )
        if any(
            dict(command.environment).get(key) != value
            for key, value in expected.items()
        ):
            c.fail("worker_scope_uncertain")

    def _verify_boundary(self, command, boundary, intent):
        from .lifecycle_kvm import KvmCommand
        from .lifecycle_runtime import _MutationBoundary, epochs, mutations

        self._check_control()
        if (
            type(command) is not KvmCommand
            or type(boundary) is not _MutationBoundary
            or not boundary._active
            or boundary.actor.adapter is not self.owner
            or boundary.actor.declared != self.declared
            or boundary._pid != os.getpid()
        ):
            c.fail("ownership_unproved")
        self.approval.verify(self.declared)
        pending = [
            item["intent"]
            for item in mutations(
                boundary.actor.fd,
                self.declared,
                epochs(boundary.actor.fd, self.declared),
            )
            if item["authorized"] and not item["settled"]
        ]
        if pending != [intent]:
            c.fail("backend_request_unsettled")
        _validate_profile(command, self.approval, intent)
        if self.inventory is not None:
            self.inventory.scan(boundary.actor.fd, self.declared)
        self.owner.verify_command_sources(command, boundary, intent)

    def run_command(self, command, boundary, intent, *, stdout_sink=None):
        if self is not None:
            self.owner._refuse_native_actor(None)
        c.refuse_native()
        if command.tool == "isoinfo" and stdout_sink is None:
            c.fail("ownership_unproved")
        if stdout_sink is not None:
            from .lifecycle_kvm_media import _ExtractionSink

            if (
                type(stdout_sink) is not _ExtractionSink
                or command.tool != "isoinfo"
                or stdout_sink.maximum != command.maximum_stdout
            ):
                c.fail("ownership_unproved")
        self._verify_boundary(command, boundary, intent)
        self.require_scope(command.scope)
        namespace = self._namespace(boundary)
        self._environment_namespace(command, namespace)
        worker = str(uuid.uuid5(uuid.UUID(intent["operation"]), command.digest))
        job = {
            "schema": JOB,
            "worker": worker,
            "declaration_digest": c.digest(self.declared),
            "actor_epoch": intent["actor_epoch"],
            "operation_digest": c.digest(intent),
            "command_digest": command.digest,
            "command": _command_record(command),
            "namespace": namespace,
            "source": self.declared["source"],
            "controller": self.declared["controller"],
        }
        with child_directory(boundary.actor.fd, "workers") as workers:
            os.mkdir(worker, 0o700, dir_fd=workers)
            os.fsync(workers)
            with child_directory(workers, worker) as directory:
                publish(directory, "intent.json", job)
        read_gate, write_gate = os.pipe2(os.O_CLOEXEC)
        live, child = None, None
        try:
            spec = {
                "installation": self.approval.installation,
                "manifest": json.loads(self.approval.manifest_json),
                "controller": self.declared["controller"],
                "slots": str(self.slots.root),
                "nonce": self.nonce,
                "expected": self.expected,
                "job": job,
                "intent": intent,
                "stdin": base64.b64encode(command.stdin).decode("ascii"),
                "tools": [
                    {
                        "name": name,
                        "path": value.path,
                        "sha256": value.sha256,
                        "identity": list(value._identity),
                    }
                    for name, value in self.approval.tools
                ],
            }
            c.refuse_native()
            child = subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", _BOOTSTRAP, str(read_gate)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                pass_fds=(read_gate,),
                close_fds=True,
                start_new_session=True,
                env={
                    "PATH": "/usr/bin:/usr/sbin",
                    "LANG": "C.UTF-8",
                    "LC_ALL": "C.UTF-8",
                },
                cwd=namespace["root"],
            )
            os.close(read_gate)
            read_gate = -1
            child.stdin.write(c.canonical(spec))
            child.stdin.close()
            pidfd = os.pidfd_open(child.pid)
            try:
                process = lifecycle_identity.observe(child.pid, self.declared)
                if process["parent"] != os.getpid() or process["session"] != child.pid:
                    c.fail("worker_scope_uncertain")
            except BaseException:
                os.close(pidfd)
                raise
            live = _Live(
                child, pidfd, worker, intent, command, process, write_gate, boundary
            )
            live.streamed, live.sink = stdout_sink is not None, stdout_sink
            self._live[worker] = live
            with self._job(worker) as directory:
                publish(
                    directory,
                    "process.json",
                    {
                        "schema": PROCESS,
                        "job_digest": c.digest(job),
                        "process": process,
                    },
                )
            self._pump(live, time.monotonic() + command.timeout)
            witness = self._finalize(live)
            return self._completion(live, witness)
        except (OSError, subprocess.SubprocessError) as exc:
            raise c.LifecycleError("worker_scope_uncertain") from exc
        finally:
            if live is not None and live.streamed:
                # Sink writes are inside the actor's live RES boundary only.
                # A timed-out/failed dispatch must not leave a borrowed FD or
                # mutating callback usable by later quiescence outside RES.
                live.sink = None
            if read_gate >= 0:
                os.close(read_gate)
            if live is None or live.gate >= 0:
                try:
                    os.close(write_gate)
                except OSError:
                    pass
                if live is not None:
                    live.gate = -1
            if live is None and child is not None:
                # Gate is closed; do not signal an unbound identity. Even a
                # successful wait here is NOT a durable completion witness.
                for stream in (child.stdin, child.stdout, child.stderr):
                    if stream is not None and not stream.closed:
                        try:
                            stream.close()
                        except OSError:
                            pass
                try:
                    child.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    self._unidentified[worker] = child

    def _check_control(self):
        if self._control_failure is not None:
            raise c.LifecycleError("worker_scope_uncertain") from self._control_failure

    def _poll_control(self):
        if self.liveness is not None and self._control_failure is None:
            try:
                self.liveness.poll()
            except Exception as exc:
                # This callback is a control/persistence boundary, NOT the
                # native-operation drain. Retain the first failure, disable
                # further calls, block all new dispatch/GO and successful
                # settlement, but keep consuming already-authorized output.
                # Until finalize durably records control_failed, the existing
                # authorized/unsettled mutation and missing exit record retain
                # authority across a crash; failure is never erased by retry.
                self._control_failure = exc

    def poll_control(self):
        """Normal-flow pulse for an authorized bounded POSIX storage operation.

        Persist ordinary EOF/cancel but finish the current storage barrier.
        Call require_scope afterwards: sticky failure then prevents settlement
        or a subsequent command; cancellation gates the next typed operation.
        """
        self._poll_control()

    def _frames(self, live):
        while len(live.buffer) >= 5:
            kind, length = live.buffer[:1], struct.unpack("!I", live.buffer[1:5])[0]
            if length > MAX_FRAME:
                c.fail("worker_scope_uncertain")
            if len(live.buffer) < 5 + length:
                return
            data = bytes(live.buffer[5 : 5 + length])
            del live.buffer[: 5 + length]
            if kind == b"R":
                if live.ready or json.loads(data) != {
                    "schema": READY,
                    "subreaper": True,
                }:
                    c.fail("worker_scope_uncertain")
                live.ready = True
                self._check_control()
                self._verify_boundary(live.command, live.boundary, live.intent)
                live.boundary.actor.check(
                    cleanup=live.intent["action"] in c.CLEANUP,
                    allow_unsettled=True,
                )
                if (
                    lifecycle_identity.observe(live.child.pid, self.declared)
                    != live.process
                ):
                    c.fail("worker_scope_uncertain")
                os.write(live.gate, b"G")
                os.close(live.gate)
                live.gate, live.started = -1, True
            elif kind in (b"O", b"E"):
                if not live.started or live.completion is not None:
                    c.fail("worker_scope_uncertain")
                if kind == b"O":
                    live.stdout_count += len(data)
                    live.stdout_hash.update(data)
                    if live.streamed:
                        if live.stdout_count > live.command.maximum_stdout:
                            live.uncertain, live.sink = True, None
                        elif live.sink is not None:
                            try:
                                live.sink.write(data)
                            except Exception:
                                # Preserve failure, drain/reap independently of
                                # the storage sink just like broken control I/O.
                                live.uncertain, live.sink = True, None
                        else:
                            live.uncertain = True
                    elif live.stdout_count <= live.command.maximum_stdout:
                        live.output.extend(data)
                    else:
                        live.uncertain = True
                else:
                    live.errors += len(data)
                    live.stderr_hash.update(data)
                    if live.errors > MAX_STDERR:
                        live.uncertain = True
            elif kind == b"C":
                if not live.started or live.completion is not None:
                    c.fail("worker_scope_uncertain")
                live.completion = json.loads(data)
            else:
                c.fail("worker_scope_uncertain")

    def _pump(self, live, deadline):
        with selectors.DefaultSelector() as selector:
            for stream, label in (
                (live.child.stdout, "stdout"),
                (live.child.stderr, "stderr"),
            ):
                if not stream.closed:
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, selectors.EVENT_READ, label)
            while selector.get_map():
                self._poll_control()  # ordinary EOF/cancel records intent; NEVER kill an authorized tool
                if time.monotonic() >= deadline:
                    c.fail("backend_request_unsettled")
                for key, _ in selector.select(0.02):
                    content = os.read(key.fileobj.fileno(), 8192)
                    if not content:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    if key.data == "stdout":
                        if not live.protocol_bad:
                            live.buffer.extend(content)
                            try:
                                self._frames(live)
                            except (
                                c.LifecycleError,
                                OSError,
                                ValueError,
                                TypeError,
                                KeyError,
                            ):
                                live.protocol_bad, live.uncertain = True, True
                                live.buffer.clear()
                                if live.gate >= 0:
                                    os.close(live.gate)
                                    live.gate = -1
                    else:
                        live.uncertain = True
            live.eof = True
        live.child.wait(timeout=max(0.001, deadline - time.monotonic()))

    def _finalize(self, live):
        if (
            live.child.returncode != 0
            or not live.eof
            or live.buffer
            or live.completion is None
            or live.protocol_bad
        ):
            c.fail("worker_scope_uncertain")
        with self._job(live.worker) as directory:
            job, process = (
                read(directory, "intent.json"),
                read(directory, "process.json"),
            )
            witness = _validate_witness(read(directory, "witness.json"), job, process)
            if (
                live.completion != witness
                or witness["stdout_count"] != live.stdout_count
                or witness["stderr_count"] != live.errors
                or witness["stdout_sha256"] != live.stdout_hash.hexdigest()
                or witness["stderr_sha256"] != live.stderr_hash.hexdigest()
            ):
                c.fail("worker_scope_uncertain")
            exit_record = {
                "schema": EXIT,
                "job_digest": c.digest(job),
                "witness_digest": c.digest(witness),
                "guardian_returncode": 0,
                "control_failed": self._control_failure is not None,
            }
            if "exit.json" not in names(directory):
                publish(directory, "exit.json", exit_record)
            elif read(directory, "exit.json") != exit_record:
                c.fail("worker_scope_uncertain")
        os.close(live.pidfd)
        del self._live[live.worker]
        return witness

    def _completion(self, live, witness):
        from .lifecycle_kvm import KvmCompletion

        if (
            live.uncertain
            or self._control_failure is not None
            or not witness["stdin_complete"]
        ):
            c.fail("backend_request_unsettled")
        return KvmCompletion(
            live.command.digest,
            c.digest(witness),
            witness["tool_returncode"],
            bytes(live.output),
        )

    def _signal_before_go(self, live, sig):
        """Only known pre-exec children; never an appliance cancellation barrier."""
        if live.started or sig not in (signal.SIGTERM, signal.SIGKILL):
            c.fail("worker_scope_uncertain")
        if lifecycle_identity.observe(live.child.pid, self.declared) != live.process:
            c.fail("worker_scope_uncertain")
        signal.pidfd_send_signal(live.pidfd, sig)

    def quiesce(self, declared):
        if declared != self.declared:
            c.fail("context_changed")
        errors = []
        for worker, child in list(self._unidentified.items()):
            try:
                child.wait(timeout=1)
                del self._unidentified[worker]
            except subprocess.TimeoutExpired:
                pass
            errors.append(worker)  # absence/wait cannot repair missing identity
        # Drain known jobs even if another authority record is incomplete.
        for live in list(self._live.values()):
            try:
                self._pump(live, time.monotonic() + QUIESCE_SECONDS)
                self._finalize(live)
            except (c.LifecycleError, OSError, subprocess.SubprocessError):
                errors.append(live.worker)
        if errors:
            c.fail("worker_scope_uncertain")
        self._check_control()
        self.terminal(declared)

    def terminal(self, declared):
        if declared != self.declared:
            c.fail("context_changed")
        self._check_control()
        self.approval.verify(declared)
        result = []
        with (
            self.slots.open(self.nonce) as fd,
            child_directory(fd, "workers") as workers,
        ):
            entries = (
                names(workers)
                if self.inventory is None
                else self.inventory.scan(fd, declared).family("native")
            )
            for worker in sorted(entries):
                c.identifier(worker)
                with child_directory(workers, worker) as directory:
                    if names(directory) != {
                        "intent.json",
                        "process.json",
                        "witness.json",
                        "exit.json",
                    }:
                        c.fail("worker_scope_uncertain")
                    job, process = (
                        read(directory, "intent.json"),
                        read(directory, "process.json"),
                    )
                    if (
                        job["worker"] != worker
                        or job["declaration_digest"] != c.digest(declared)
                        or job["source"] != declared["source"]
                        or job["controller"] != declared["controller"]
                    ):
                        c.fail("worker_scope_uncertain")
                    lifecycle_identity.validate(process["process"], declared)
                    witness = _validate_witness(
                        read(directory, "witness.json"), job, process
                    )
                    if read(directory, "exit.json") != {
                        "schema": EXIT,
                        "job_digest": c.digest(job),
                        "witness_digest": c.digest(witness),
                        "guardian_returncode": 0,
                        "control_failed": False,
                    }:
                        c.fail("worker_scope_uncertain")
                    result.append(
                        {
                            "worker": worker,
                            "job_digest": c.digest(job),
                            "witness_digest": c.digest(witness),
                        }
                    )
        return {
            "schema": "idarsi.lifecycle-worker-closure/v2",
            "declaration_digest": c.digest(declared),
            "jobs": result,
        }

    def namespace_proof(self, declared, binding):
        """Positive writer closure, only after the permanent start fence."""
        from .lifecycle_runtime import epochs, mutations

        closure = self.terminal(declared)
        with self.slots.open(self.nonce) as fd:
            if "closed.json" not in names(fd):
                c.fail("worker_scope_uncertain")
            operations = mutations(fd, declared, epochs(fd, declared))
            settled = {
                c.digest(item["intent"]) for item in operations if item["settled"]
            }
        jobs = []
        for item in closure["jobs"]:
            with self._job(item["worker"]) as directory:
                job, witness = (
                    read(directory, "intent.json"),
                    read(directory, "witness.json"),
                )
            if (
                job["namespace"] != binding
                or job["operation_digest"] not in settled
                or witness["tool_returncode"] != 0
                or not witness["stdin_complete"]
            ):
                c.fail("backend_request_unsettled")
            jobs.append(item)
        return {
            "schema": "idarsi.lifecycle-namespace-closure/v2",
            "binding_digest": c.digest(binding),
            "jobs": jobs,
        }

    def verify_worker(self, fd, declared, grant, worker):
        """This native registry never supplies ordinary Molecule admission.

        A backend-mutator guardian record is never an ordinary worker grant.
        Native commands run only under the owning actor's live typed boundary.
        Only an explicitly selected composite may route an ordinary grant.
        """
        c.fail("adapter_unavailable")


def _validate_witness(witness, job, process):
    c.exact(
        job,
        {
            "schema",
            "worker",
            "declaration_digest",
            "actor_epoch",
            "operation_digest",
            "command_digest",
            "command",
            "namespace",
            "source",
            "controller",
        },
    )
    c.exact(process, {"schema", "job_digest", "process"})
    if (
        job["schema"] != JOB
        or process["schema"] != PROCESS
        or process["job_digest"] != c.digest(job)
    ):
        c.fail("worker_scope_uncertain")
    if job["command_digest"] != c.digest(job["command"]):
        c.fail("worker_scope_uncertain")
    c.exact(
        witness,
        {
            "schema",
            "job_digest",
            "process_digest",
            "command_digest",
            "tool_returncode",
            "subreaper",
            "waitpid_echild",
            "start_gates_closed",
            "adopted_reaped",
            "adopted_statuses",
            "profile_complete",
            "interruption_requested",
            "stdin_complete",
            "stdout_count",
            "stderr_count",
            "stdout_sha256",
            "stderr_sha256",
        },
    )
    if (
        witness["schema"] != WITNESS
        or witness["job_digest"] != c.digest(job)
        or witness["process_digest"] != c.digest(process)
        or witness["command_digest"] != job["command_digest"]
        or witness["subreaper"] is not True
        or witness["waitpid_echild"] is not True
        or witness["start_gates_closed"] is not True
        or witness["profile_complete"] is not True
    ):
        c.fail("worker_scope_uncertain")
    if (
        type(witness["interruption_requested"]) is not bool
        or type(witness["stdin_complete"]) is not bool
    ):
        c.fail("worker_scope_uncertain")
    for key in ("adopted_reaped", "stdout_count", "stderr_count"):
        c.integer(witness[key])
    if (
        witness["tool_returncode"] is not None
        and type(witness["tool_returncode"]) is not int
    ):
        c.fail("worker_scope_uncertain")
    c.hexadecimal(witness["stdout_sha256"])
    c.hexadecimal(witness["stderr_sha256"])
    if (
        type(witness["adopted_statuses"]) is not list
        or len(witness["adopted_statuses"]) != witness["adopted_reaped"]
        or len(witness["adopted_statuses"]) > 256
        or any(
            type(status) is not int or not 0 <= status <= 65535
            for status in witness["adopted_statuses"]
        )
    ):
        c.fail("worker_scope_uncertain")
    return witness


def guardian_main(spec, gate):
    """Dedicated process ONLY: positively reap the entire trusted native tree."""
    c.refuse_native()
    from .lifecycle_kvm import KvmCommand
    from .lifecycle_store import Slots
    from .lifecycle_transport import InstallationApproval

    connected = True
    cancelled = [False]

    def stop(signum, frame):
        cancelled[0] = True  # no filesystem I/O, signalling or settlement in handlers

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    def emit(kind, content):
        nonlocal connected
        if connected:
            try:
                view = memoryview(kind + struct.pack("!I", len(content)) + content)
                while view:
                    view = view[os.write(1, view) :]
            except BrokenPipeError:
                connected = False  # continue draining/reaping even if actor dies

    try:
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_SETMASK, [])
        _subreaper()
        job = spec["job"]
        declared_digest = job["declaration_digest"]
        command = job["command"]
        tools = tuple(
            (
                item["name"],
                ToolBinding(item["path"], item["sha256"], tuple(item["identity"])),
            )
            for item in spec["tools"]
        )
        approval = InstallationApproval(
            spec["installation"],
            c.canonical(spec["manifest"]),
            c.canonical(spec["controller"]),
            tools,
        )
        approval.verify()
        instance = KvmCommand(
            command["operation_digest"],
            command["tool"],
            tuple(command["argv"]),
            tuple(sorted(command["environment"].items())),
            base64.b64decode(spec["stdin"], validate=True),
            command["timeout"],
            command["maximum_stdout"],
            command["scope"],
        )
        if (
            instance.digest != job["command_digest"]
            or _command_record(instance) != command
        ):
            c.fail("worker_scope_uncertain")
        _validate_profile(instance, approval, spec["intent"])
        slots = Slots(Path(spec["slots"]))
        emit(b"R", c.canonical({"schema": READY, "subreaper": True}))
        if os.read(gate, 2) != b"G" or os.read(gate, 1) != b"":
            return 125
        os.close(gate)
        with slots.open(spec["nonce"]) as fd:
            declared = slots.declared(fd, spec["nonce"], spec["expected"])
            if c.digest(declared) != declared_digest:
                c.fail("worker_scope_uncertain")
            with (
                child_directory(fd, "workers") as workers,
                child_directory(workers, job["worker"]) as directory,
            ):
                if read(directory, "intent.json") != job:
                    c.fail("worker_scope_uncertain")
                process = read(directory, "process.json")
        if (
            process["schema"] != PROCESS
            or process["job_digest"] != c.digest(job)
            or _stable_process(lifecycle_identity.current(declared))
            != _stable_process(process["process"])
        ):
            c.fail("worker_scope_uncertain")
        namespace = job["namespace"]
        with (
            root_directory(Path(namespace["root"])) as root,
            root_directory(Path(namespace["root"]).parent) as parent,
        ):
            if (
                directory_facts(root) != namespace["identity"]
                or directory_facts(parent) != namespace["parent"]
            ):
                c.fail("ownership_unproved")
        approval.verify()
        # No authority/lock/liveness FD is passed to the actual tool.
        c.refuse_native()
        child = subprocess.Popen(
            instance.argv,
            env=dict(instance.environment),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
            cwd=namespace["root"],
        )
        output_hash, error_hash = hashlib.sha256(), hashlib.sha256()
        output_count, error_count, adopted, statuses = 0, 0, 0, []
        with selectors.DefaultSelector() as selector:
            for stream, label in ((child.stdout, "stdout"), (child.stderr, "stderr")):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, label)
            pending = memoryview(instance.stdin)
            if pending:
                os.set_blocking(child.stdin.fileno(), False)
                selector.register(child.stdin, selectors.EVENT_WRITE, "stdin")
            else:
                child.stdin.close()
            while selector.get_map():
                for key, _ in selector.select(0.02):
                    if key.data == "stdin":
                        try:
                            count = os.write(child.stdin.fileno(), pending[:8192])
                        except BrokenPipeError:
                            # The tool can close stdin before finishing (and
                            # leave detached helpers). This is an input failure,
                            # never permission to abandon its live scope.
                            selector.unregister(child.stdin)
                            child.stdin.close()
                        else:
                            pending = pending[count:]
                            if not pending:
                                selector.unregister(child.stdin)
                                child.stdin.close()
                        continue
                    content = os.read(key.fileobj.fileno(), 8192)
                    if not content:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                    elif key.data == "stdout":
                        output_count += len(content)
                        output_hash.update(content)
                        emit(b"O", content)
                    else:
                        error_count += len(content)
                        error_hash.update(content)
                        emit(b"E", content)
        tool_code = child.wait()
        while True:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break  # positive ECHILD WHILE guardian remains alive
            except OSError as exc:
                if exc.errno == errno.ECHILD:
                    break
                if exc.errno == errno.EINTR:
                    continue
                raise
            if pid:
                adopted += 1
                if len(statuses) < 257:
                    statuses.append(status)
            else:
                time.sleep(0.01)
        witness = {
            "schema": WITNESS,
            "job_digest": c.digest(job),
            "process_digest": c.digest(process),
            "command_digest": instance.digest,
            "tool_returncode": tool_code,
            "subreaper": True,
            "waitpid_echild": True,
            "start_gates_closed": True,
            "adopted_reaped": adopted,
            "stdout_count": output_count,
            "stderr_count": error_count,
            # Recovery helpers can be intentionally signalled by the successful
            # root tool. Their exact statuses are recorded, not confused with
            # lost closure. ECHILD and the root return remain independent facts.
            "adopted_statuses": statuses,
            "profile_complete": adopted <= 256,
            "interruption_requested": cancelled[0],
            "stdin_complete": not pending,
            "stdout_sha256": output_hash.hexdigest(),
            "stderr_sha256": error_hash.hexdigest(),
        }
        with slots.open(spec["nonce"]) as fd, child_directory(fd, "workers") as workers:
            with child_directory(workers, job["worker"]) as directory:
                publish(directory, "witness.json", witness)
        emit(b"C", c.canonical(witness))
        return 0
    except Exception:
        # No guessed terminal state or negative-RPC completion on any exception.
        return 2
