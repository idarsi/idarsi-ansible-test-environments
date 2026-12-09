"""Purpose-limited V2 read-only transport and independently approved tools.

No old managed_owned scope or replacement supervisor identity is installed.
Mutation execution belongs to the typed KVM adapter and requires a live
resources boundary; this module exposes no generic mutating command endpoint.
"""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import selectors
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

from . import lifecycle_contract as c
from . import lifecycle_source
from .base_cache import source_file

MAX_STDOUT = 1024 * 1024
MAX_STDERR = 65536
READ_SECONDS = 20
TOOLS = frozenset(
    {
        "virsh",
        "qemu-img",
        "virt-customize",
        "virt-sysprep",
        "ssh-keygen",
        "ssh",
        "isoinfo",
        "cpio",
        "gzip",
        "qemu",
        "supermin",
        "ip",
    }
)
READ_VERBS = frozenset(
    {
        "capabilities",
        "domcapabilities",
        "list",
        "dumpxml",
        "dominfo",
        "domstate",
        "net-list",
        "net-dumpxml",
        "net-info",
        "net-port-list",
    }
)
_checked_tools = set()


@dataclass(frozen=True)
class ToolBinding:
    path: str
    sha256: str
    _identity: tuple

    @classmethod
    def observe_for_explicit_approval(cls, path: str):
        """Metadata/bytes only. Observation is NOT implicit frontend approval."""
        c.path(path)
        if str(Path(path).resolve(strict=True)) != path:
            c.fail("source_changed")
        with source_file(Path(path)) as fd:
            before = os.fstat(fd)
            if (
                before.st_uid not in (0, os.getuid())
                or before.st_mode & 0o022
                or not before.st_mode & 0o111
            ):
                c.fail("source_changed")
            value = hashlib.sha256()
            count = 0
            while block := os.read(fd, 65536):
                count += len(block)
                if count > 256 * 1024 * 1024:
                    c.fail("source_changed")
                value.update(block)
            if _identity(os.fstat(fd)) != _identity(before):
                c.fail("source_changed")
            return cls(path, value.hexdigest(), _identity(before))

    def verify(self):
        c.hexadecimal(self.sha256)
        with source_file(Path(self.path)) as fd:
            info = os.fstat(fd)
            if _identity(info) != self._identity or info.st_size > 256 * 1024 * 1024:
                c.fail("source_changed")
            key = (self.path, self.sha256, self._identity)
            if key not in _checked_tools:
                digest = hashlib.sha256()
                count = 0
                while content := os.read(fd, 65536):
                    count += len(content)
                    if count > info.st_size:
                        c.fail("source_changed")
                    digest.update(content)
                if (
                    digest.hexdigest() != self.sha256
                    or _identity(os.fstat(fd)) != self._identity
                ):
                    c.fail("source_changed")
                if len(_checked_tools) >= 128:
                    _checked_tools.clear()
                _checked_tools.add(key)


def _identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_uid,
        info.st_gid,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


@dataclass(frozen=True)
class InstallationApproval:
    """Bootstrap-approved read-only installation/controller, without a workload."""

    installation: str
    manifest_json: bytes
    controller_json: bytes
    tools: tuple

    def __post_init__(self):
        c.path(self.installation)
        if (
            type(self.manifest_json) is not bytes
            or type(self.controller_json) is not bytes
            or type(self.tools) is not tuple
        ):
            c.fail("source_changed")

    def verify(self, declared=None):
        if declared is not None:
            c.fail("source_changed")
        source = lifecycle_source.verify(
            Path(self.installation), json.loads(self.manifest_json)
        )
        controller = json.loads(self.controller_json)
        c.exact(controller, {"profile", "environment_bin", "environment_digest"})
        c.path(controller["environment_bin"])
        c.hexadecimal(controller["environment_digest"])
        if (
            str((Path(sys.prefix) / "bin").resolve(strict=True))
            != controller["environment_bin"]
        ):
            c.fail("context_changed")
        identifiers = [name for name, binding in self.tools]
        if len(identifiers) != len(set(identifiers)) or not set(identifiers) <= TOOLS:
            c.fail("source_changed")
        for _, binding in self.tools:
            if type(binding) is not ToolBinding:
                c.fail("source_changed")
            binding.verify()
        return source

    def tool(self, name):
        result = [binding for key, binding in self.tools if key == name]
        if name not in TOOLS or len(result) != 1:
            c.fail("adapter_unavailable")
        result[0].verify()
        return result[0].path

    def bind(self, workload):
        """Bind validated qualification output; caller selection remains trusted."""
        c.exact(workload, {"source_digest", "configuration_digest"})
        for value in workload.values():
            c.hexadecimal(value)
        self.verify()
        return RuntimeApproval(
            self.installation,
            self.manifest_json,
            self.controller_json,
            c.canonical(workload),
            self.tools,
        )


@dataclass(frozen=True)
class RuntimeApproval:
    """Data from the trusted bootstrap, never constructed from a request/slot.

    Tool hashes must come from the separate explicit approval record. Capturing
    changed binaries at normal launch is not approval. Package ownership is
    not package signature verification or malicious-same-UID authentication.
    """

    installation: str
    manifest_json: bytes
    controller_json: bytes
    workload_json: bytes
    tools: tuple

    def __post_init__(self):
        c.path(self.installation)
        if (
            type(self.manifest_json) is not bytes
            or type(self.controller_json) is not bytes
            or type(self.workload_json) is not bytes
            or type(self.tools) is not tuple
        ):
            c.fail("source_changed")

    def verify(self, declared=None):
        source = lifecycle_source.verify(
            Path(self.installation), json.loads(self.manifest_json)
        )
        controller, workload = (
            json.loads(self.controller_json),
            json.loads(self.workload_json),
        )
        c.exact(controller, {"profile", "environment_bin", "environment_digest"})
        if (
            str((Path(sys.prefix) / "bin").resolve(strict=True))
            != controller["environment_bin"]
        ):
            c.fail("context_changed")
        identifiers = [name for name, binding in self.tools]
        if len(identifiers) != len(set(identifiers)) or not set(identifiers) <= TOOLS:
            c.fail("source_changed")
        for name, binding in self.tools:
            if type(binding) is not ToolBinding:
                c.fail("source_changed")
            binding.verify()
        if declared is not None and (
            source != declared["source"]
            or controller != declared["controller"]
            or workload != declared["workload"]
        ):
            c.fail("source_changed")
        return source

    def tool(self, name):
        result = [binding for key, binding in self.tools if key == name]
        if name not in TOOLS or len(result) != 1:
            c.fail("adapter_unavailable")
        result[0].verify()
        return result[0].path

    def guestfs_environment(self, private_workspace: str) -> dict:
        """Direct backend footprint is private subprocess state, never global."""
        c.path(private_workspace)
        root = Path(private_workspace)
        self.tool("supermin")
        # The fixed adapter separately proves these planned directory inodes.
        return {
            "PATH": str(Path(self.tool("supermin")).parent) + ":/usr/bin:/usr/sbin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "HOME": str(root / "home"),
            "XDG_RUNTIME_DIR": str(root / "runtime"),
            "TMPDIR": str(root / "tool-tmp"),
            "LIBGUESTFS_BACKEND": "direct",
            "LIBGUESTFS_HV": self.tool("qemu"),
            "LIBGUESTFS_TMPDIR": str(root / "guestfs-tmp"),
            "LIBGUESTFS_CACHEDIR": str(root / "guestfs-cache"),
        }


def _run_readonly(
    argv: tuple, *, maximum=MAX_STDOUT, environment=None, cwd=None
) -> bytes:
    """Fixed readonly clients only; drain both pipes fairly with hard budgets."""
    c.refuse_native()
    child = subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
        env=environment
        if environment is not None
        else {
            "PATH": "/usr/sbin:/usr/bin",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        },
        cwd=cwd,
    )
    output, errors = bytearray(), bytearray()
    deadline = time.monotonic() + READ_SECONDS
    try:
        with selectors.DefaultSelector() as selector:
            for stream, label in ((child.stdout, "stdout"), (child.stderr, "stderr")):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, label)
            while selector.get_map():
                if time.monotonic() >= deadline:
                    c.fail("context_changed")
                for key, _ in selector.select(0.05):
                    content = os.read(key.fileobj.fileno(), 8192)
                    if not content:
                        selector.unregister(key.fileobj)
                        continue
                    target, limit = (
                        (output, maximum)
                        if key.data == "stdout"
                        else (errors, MAX_STDERR)
                    )
                    if len(target) + len(content) > limit:
                        c.fail("context_changed")
                    target.extend(content)
        code = child.wait(timeout=max(0.001, deadline - time.monotonic()))
        if code != 0:
            c.fail("context_changed")
        return bytes(output)
    except (OSError, subprocess.SubprocessError) as exc:
        raise c.LifecycleError("context_changed") from exc
    finally:
        # These are exclusively read-only clients, not an uncertain mutation
        # cancellation barrier. Own Popen identity is retained until wait().
        try:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=1)
        except (OSError, subprocess.SubprocessError) as exc:
            raise c.LifecycleError("context_changed") from exc
        finally:
            child.stdout.close()
            child.stderr.close()


def _observe(scope):
    from .managed_owned import socket_binding, self_view, capability_uuid
    from .storage import Storage

    socket = socket_binding()
    view = self_view(Storage())
    capabilities = ET.fromstring(scope._probe(("capabilities",)))

    def pair(value):
        if type(value) is not list or len(value) != 2:
            c.fail("context_changed")
        result = {"device": value[0], "inode": value[1]}
        c.pair(result)
        return result

    result = {
        "backend": "kvm",
        "endpoint": "qemu:///system",
        "daemon_uuid": capability_uuid(capabilities),
        "socket": {"path": socket["socket_path"], "identity": pair(socket["socket"])},
        "boot": view["boot"],
        "namespaces": {name: pair(value) for name, value in view["namespaces"].items()},
        "storage": {
            "root": view["storage"]["path"],
            "identity": pair(view["storage"]["identity"]),
        },
    }
    c.context(result)
    return result


class ReadOnlyScope:
    """Fresh independently approved source/controller and current host context."""

    def __init__(self, approval: RuntimeApproval, declared=None):
        if type(approval) not in (RuntimeApproval, InstallationApproval) or (
            declared is not None and type(approval) is not RuntimeApproval
        ):
            c.fail("source_changed")
        approval.verify(declared)
        self.approval, self.declared = approval, declared
        self._owner = None  # standalone inspection has no allocator authority to infer
        # Component construction is private-file-only. Native observation is
        # deliberately unavailable, including "read-only" process launches.
        self.context = None if declared is None else declared["context"]

    def _probe(self, arguments):
        if self._owner is not None:
            self._owner._refuse_native_actor(None)
        c.refuse_native()
        from .managed_owned import URI

        return _run_readonly(
            (self.approval.tool("virsh"), "--connect", URI, "--readonly", *arguments)
        )

    def _check(self):
        if self is not None and self._owner is not None:
            self._owner._refuse_native_actor(None)
        c.refuse_native()
        self.approval.verify(self.declared)
        if _observe(self) != self.context:
            c.fail("context_changed")

    def virsh(self, verb: str, *arguments: str) -> bytes:
        if verb not in READ_VERBS:
            c.fail("ownership_unproved")
        if verb in ("capabilities",):
            if arguments:
                c.fail()
        elif verb == "domcapabilities":
            if arguments != ("--virttype", "kvm"):
                c.fail()
        elif verb in ("list", "net-list"):
            if any(
                value
                not in ("--all", "--uuid", "--name", "--persistent", "--transient")
                for value in arguments
            ):
                c.fail()
        else:
            if not arguments:
                c.fail()
            c.identifier(arguments[0])
            allowed = (
                ((), ("--uuid",))
                if verb == "net-port-list"
                else ((), ("--inactive",))
                if verb in ("dumpxml", "net-dumpxml")
                else ((),)
            )
            if arguments[1:] not in allowed:
                c.fail()
        self._check()
        result = self._probe((verb, *arguments))
        self._check()
        return result

    def image_check(self, path: str) -> bytes:
        c.path(path)
        self._check()
        result = _run_readonly(
            (self.approval.tool("qemu-img"), "check", "-f", "qcow2", "--", path)
        )
        self._check()
        return result

    def iso_description(self, path: str) -> bytes:
        c.path(path)
        self._check()
        result = _run_readonly((self.approval.tool("isoinfo"), "-d", "-i", path))
        self._check()
        return result

    def iso_members(self, path: str) -> bytes:
        """Bounded fixed read-only listing, never installer preparation."""
        c.path(path)
        self._check()
        result = _run_readonly((self.approval.tool("isoinfo"), "-R", "-f", "-i", path))
        self._check()
        return result

    def host_networks(self) -> tuple:
        self._check()
        program = self.approval.tool("ip")
        addresses = _run_readonly((program, "-j", "address", "show"))
        routes = _run_readonly((program, "-j", "route", "show", "table", "all"))
        self._check()
        return json.loads(addresses), json.loads(routes)

    def image_info(self, path: str, *, backing_chain=False) -> bytes:
        c.path(path)
        self._check()
        args = (self.approval.tool("qemu-img"), "info", "--output=json")
        if backing_chain:
            args += ("--backing-chain",)
        result = _run_readonly((*args, "--", path))
        self._check()
        return result
