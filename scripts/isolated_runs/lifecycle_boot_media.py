"""Narrow Rocky 9 public-installer profile and creation-bound media publication.

Only the selected KVM adapter may invoke this private storage helper inside its
typed audited boundary. JSON cannot select an approval, executable or pathname.
No ISO mounts, source relabel/chown, recursive extraction or policy repair.
"""

import base64
import contextlib
import ctypes
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import stat

from . import lifecycle_contract as c
from . import lifecycle_kvm_media as media
from .base_cache import source_file, content_fingerprint
from .lifecycle_workers import directory_facts, mount_id
from .state import RunError

PROFILE = "rocky9-locked-public-ssh-local-iso/v2"
STAGES = (
    "initialize-media",
    "copy-iso",
    "extract-kernel",
    "extract-initrd",
    "assemble-media",
    "publish-media",
)
TEMPLATE_SHA256 = "d27ae268cd77d6a15a57e40af3c2a18183e6875366cdc580ce1408254513dc37"
VOLUME_PATTERN = r"Rocky-9-[0-9]{1,2}-x86_64-dvd"
MAX_ISO = 32 * 1024**3
RESERVE = 64 * 1024**2
READONLY_LABEL = "system_u:object_r:virt_content_t:s0"
BLOCKERS = frozenset(
    {
        "media_access_unapproved",
        "storage_access_unverified",
        "security_drivers_unverified",
        "selinux_enforcing_unverified",
        "backing_store_input_unverified",
        "media_profile_unsupported",
        "source_unverified",
        "media_space_unavailable",
        "media_tools_unavailable",
        "warm_cache_present",
        "cache_namespace_unverified",
    }
)


class MediaPreflightError(c.LifecycleError):
    """Finite component diagnostic; existing wire reason remains unchanged."""

    def __init__(self, blocker):
        if blocker not in BLOCKERS:
            raise ValueError("Invalid media blocker")
        self.blocker = blocker
        super().__init__("adapter_unavailable")


def _block(code):
    raise MediaPreflightError(code)


@dataclass(frozen=True)
class BootMediaApproval:
    """Independently selected storage/principal, never constructed from a slot.

    Approval is not observed evidence: preflight still checks actual same-context
    daemon security models, enforcing state, root/mount/ancestry and disk space.
    No host-specific principal is hard-coded or learned from journal JSON.
    """

    storage_json: bytes
    driver_uid: int
    driver_gid: int

    def __post_init__(self):
        if type(self.storage_json) is not bytes:
            c.fail("adapter_unavailable")
        c.integer(self.driver_uid, minimum=1)
        c.integer(self.driver_gid, minimum=1)
        value = json.loads(self.storage_json)
        c.exact(value, {"device", "inode", "uid", "mount"})
        for item in value.values():
            c.integer(item)
        if c.canonical(value) != self.storage_json:
            c.fail("adapter_unavailable")

    @property
    def digest(self):
        return c.digest(
            {
                "profile": PROFILE,
                "storage": json.loads(self.storage_json),
                "driver_uid": self.driver_uid,
                "driver_gid": self.driver_gid,
            }
        )


def _acl(fd, leaf=None):
    values = (
        os.listxattr(fd)
        if leaf is None
        else os.listxattr(
            "/proc/self/fd/" + str(fd) + "/" + leaf,
            follow_symlinks=False,
        )
    )
    if any(value.startswith("system.posix_acl_") for value in values):
        c.fail("ownership_unproved")


def _label(fd, leaf=None):
    value = (
        os.getxattr(fd, "security.selinux")
        if leaf is None
        else os.getxattr(
            "/proc/self/fd/" + str(fd) + "/" + leaf,
            "security.selinux",
            follow_symlinks=False,
        )
    )
    return value.rstrip(b"\0").decode("ascii")


def _image_label(value):
    return (
        re.fullmatch(r"(?:system_u|unconfined_u):object_r:virt_image_t:s0", value)
        is not None
    )


def _dac_label(value, approval):
    return (
        type(value) is str
        and re.fullmatch(
            r"\+?" + str(approval.driver_uid) + r":\+?" + str(approval.driver_gid),
            value,
        )
        is not None
    )


def _parent_metadata(fd):
    info = os.fstat(fd)
    return {
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mode": stat.S_IMODE(info.st_mode),
        "selinux": _label(fd),
    }


def _ancestry(path):
    for parent in (Path(path), *Path(path).parents):
        info = parent.lstat()
        sticky = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (0, os.getuid())
            or info.st_mode & 0o022
            and not sticky
            or info.st_mode & 0o111 != 0o111
        ):
            _block("storage_access_unverified")
        if any(
            value.startswith("system.posix_acl_")
            for value in os.listxattr(parent, follow_symlinks=False)
        ):
            _block("storage_access_unverified")


def _btrfs(fd):
    buffer = ctypes.create_string_buffer(256)
    if ctypes.CDLL(None, use_errno=True).fstatfs(fd, buffer) != 0:
        return False
    return ctypes.c_ulong.from_buffer(buffer).value & 0xFFFFFFFF == 0x9123683E


@contextlib.contextmanager
def _storage(backend):
    approval = backend.adapter.boot_media_approval
    if type(approval) is not BootMediaApproval:
        _block("media_access_unapproved")
    if not _enforcing():
        _block("selinux_enforcing_unverified")
    path = backend.adapter.storage.root
    _ancestry(path)
    with backend.adapter.storage.directory() as directory:
        info = os.fstat(directory)
        original_label = _label(directory)
        if (
            directory_facts(directory) != json.loads(approval.storage_json)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) not in (0o755, 0o711)
            or not _image_label(original_label)
            or not _btrfs(directory)
        ):
            _block("storage_access_unverified")
        _acl(directory)
        yield directory
        with backend.adapter.storage.directory() as current:
            if (
                directory_facts(current) != json.loads(approval.storage_json)
                or os.fstat(current).st_mode != info.st_mode
                or os.fstat(current).st_gid != info.st_gid
            ):
                c.fail("ownership_unproved")
            _acl(current)
            if _label(current) != original_label:
                c.fail("ownership_unproved")


def _enforcing():
    try:
        fd = os.open(
            "/sys/fs/selinux/enforce", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        try:
            return os.read(fd, 3) in (b"1", b"1\n")
        finally:
            os.close(fd)
    except OSError:
        return False


def validate_profile(platform):
    """Exact source profile, not a PRIVATE KEY substring heuristic."""
    binding = platform["_base_binding"]
    if (
        binding["recipe"]["arch"] != "x86_64"
        or platform.get("_base_image_mode") != "auto"
        or re.fullmatch(r"[a-z][a-z0-9-]{0,62}", platform["name"]) is None
        or re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", platform["ssh_user"]) is None
        or platform["ssh_user"] == "root"
        or binding["sources"]["kickstart"]["sha256"] != TEMPLATE_SHA256
    ):
        _block("media_profile_unsupported")
    try:
        with source_file(Path(binding["sources"]["kickstart"]["path"])) as fd:
            before = os.fstat(fd)
            _acl(fd)
            if before.st_uid not in (0, os.getuid()) or before.st_mode & 0o022:
                _block("source_unverified")
            content = os.read(fd, media.MAX_KICKSTART + 1)
            after = os.fstat(fd)
            if (
                len(content) > media.MAX_KICKSTART
                or hashlib.sha256(content).hexdigest() != TEMPLATE_SHA256
                or (
                    before.st_dev,
                    before.st_ino,
                    before.st_size,
                    before.st_mtime_ns,
                    before.st_ctime_ns,
                )
                != (
                    after.st_dev,
                    after.st_ino,
                    after.st_size,
                    after.st_mtime_ns,
                    after.st_ctime_ns,
                )
            ):
                _block("source_unverified")
    except MediaPreflightError:
        raise
    except (RunError, OSError):
        _block("source_unverified")
    return content


def public_key(content):
    """Validate bounded RFC4253 public Ed25519/RSA structures, never private keys."""
    if type(content) is not bytes or len(content) > 16384:
        _block("media_profile_unsupported")
    try:
        fields = content.decode("ascii").strip().split()
        if len(fields) not in (2, 3) or fields[0] not in ("ssh-ed25519", "ssh-rsa"):
            raise ValueError
        if (
            len(fields) == 3
            and re.fullmatch(r"[A-Za-z0-9@._+-]{1,128}", fields[2]) is None
        ):
            raise ValueError
        blob = base64.b64decode(fields[1], validate=True)
        if base64.b64encode(blob).decode("ascii") != fields[1]:
            raise ValueError
        offset = 0

        def part():
            nonlocal offset
            if offset + 4 > len(blob):
                raise ValueError
            size = int.from_bytes(blob[offset : offset + 4], "big")
            offset += 4
            if not 1 <= size <= 1025 or offset + size > len(blob):
                raise ValueError
            result = blob[offset : offset + size]
            offset += size
            return result

        if part().decode("ascii") != fields[0]:
            raise ValueError
        if fields[0] == "ssh-ed25519":
            if len(part()) != 32:
                raise ValueError
        else:
            exponent, modulus = part(), part()
            for value in (exponent, modulus):
                if value[0] & 0x80 or (
                    value[0] == 0 and (len(value) == 1 or not value[1] & 0x80)
                ):
                    raise ValueError
            exp, mod = int.from_bytes(exponent, "big"), int.from_bytes(modulus, "big")
            if (
                not 3 <= exp <= 2**32 - 1
                or exp % 2 != 1
                or not 2048 <= mod.bit_length() <= 8192
                or mod % 2 != 1
            ):
                raise ValueError
        if offset != len(blob):
            raise ValueError
        return fields[0] + " " + fields[1]  # comments never become installer data
    except (ValueError, UnicodeError):
        _block("media_profile_unsupported")


def render(platform, key, subnet):
    template = validate_profile(platform).decode("ascii")
    network = ipaddress.ip_network(subnet)
    if network.version != 4 or network.prefixlen != 24:
        c.fail("ownership_unproved")
    replacement = (
        "network --bootproto=static --ip="
        + str(network[10])
        + " --netmask=255.255.255.0"
        + " --gateway="
        + str(network[1])
        + " --nameserver="
        + str(network[1])
        + " --device=link --activate --hostname="
        + platform["name"]
    )
    return (
        template.replace("@@SSH_USER@@", platform["ssh_user"])
        .replace(
            "@@SSH_PUBLIC_KEY@@",
            public_key(key),
        )
        .replace("@@NETWORK_CONFIGURATION@@", replacement)
        .encode("ascii")
    )


def _source(fd):
    info = os.fstat(fd)
    _acl(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid not in (0, os.getuid())
        or info.st_mode & 0o022
        or not 0 < info.st_size <= MAX_ISO
    ):
        _block("source_unverified")
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mode": info.st_mode,
        "links": info.st_nlink,
        "size": info.st_size,
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
        "selinux": _label(fd),
    }  # atime is deliberately not asserted immutable after ordinary reads


def preflight(backend):
    """Fixed native refusal; an already bound claim receives a negative fence."""
    backend.adapter._refuse_native_actor(None)
    c.refuse_native()
    from xml.etree import ElementTree as ET

    if len(backend.adapter.plan["builders"]) != 1:
        _block("media_profile_unsupported")
    builder = backend.adapter.plan["builders"][0]
    platform = backend.adapter.plan["configuration"]["platforms"][
        builder["platform_index"]
    ]
    validate_profile(platform)
    if os.path.lexists(Path(builder["media"]["iso"]).parent):
        _block("media_profile_unsupported")
    try:
        warm = backend.adapter.cache.lookup(
            platform["_base_binding"], advance_label=False
        )
    except (RunError, OSError):
        _block("cache_namespace_unverified")
    if warm is not None:
        _block("warm_cache_present")
    try:
        for tool in (
            "isoinfo",
            "ssh-keygen",
            "virsh",
            "qemu-img",
            "qemu",
            "supermin",
            "virt-customize",
            "virt-sysprep",
            "ip",
            "ssh",
        ):
            backend.adapter.approval.tool(tool)
        backend.adapter.workers.require_scope("client")
        backend.adapter.workers.require_scope("appliance")
        if (
            Path(backend.adapter.approval.tool("qemu")).name
            not in ("qemu-system-x86_64", "qemu-kvm")
            or Path(backend.adapter.approval.tool("supermin")).name != "supermin"
        ):
            _block("media_tools_unavailable")
        backend.adapter.approval.guestfs_environment(backend._private())
    except MediaPreflightError:
        raise
    except (RunError, OSError):
        _block("media_tools_unavailable")
    approval = backend.adapter.boot_media_approval
    if type(approval) is not BootMediaApproval:
        _block("media_access_unapproved")
    if not _enforcing():
        _block("selinux_enforcing_unverified")
    try:
        caps = ET.fromstring(
            backend.adapter.scope.virsh("domcapabilities", "--virttype", "kvm")
        )
        nodes = caps.findall("./features/backingStoreInput")
        if (
            len(nodes) != 1
            or nodes[0].get("supported") != "yes"
            or caps.findtext("arch") != "x86_64"
            or caps.findtext("domain") != "kvm"
        ):
            _block("backing_store_input_unverified")
    except (c.LifecycleError, OSError, ET.ParseError):
        _block("backing_store_input_unverified")
    try:
        caps = ET.fromstring(backend.adapter.scope.virsh("capabilities"))
        models = caps.findall("./host/secmodel")
        dac = [item for item in models if item.findtext("model") == "dac"]
        selinux = [item for item in models if item.findtext("model") == "selinux"]
        principals = (
            [
                node.text
                for node in dac[0].findall("baselabel")
                if node.get("type") == "kvm"
            ]
            if len(dac) == 1
            else []
        )
        if (
            len(dac) != 1
            or len(selinux) != 1
            or len(principals) != 1
            or not _dac_label(principals[0], approval)
            or [
                node.text
                for node in selinux[0].findall("baselabel")
                if node.get("type") == "kvm"
            ]
            != ["system_u:system_r:svirt_t:s0"]
        ):
            _block("security_drivers_unverified")
    except (c.LifecycleError, OSError, ET.ParseError):
        _block("security_drivers_unverified")
    binding = platform["_base_binding"]["sources"]["install_source"]
    try:
        with source_file(Path(binding["path"])) as source:
            snapshot = _source(source)
        if content_fingerprint(Path(binding["path"])) != binding:
            _block("source_unverified")
        with source_file(Path(binding["path"])) as source:
            if _source(source) != snapshot:
                _block("source_unverified")
        label = media.volume_label(
            backend.adapter.scope.iso_description(binding["path"])
        )
        if re.fullmatch(VOLUME_PATTERN, label) is None:
            _block("media_profile_unsupported")
        listing = backend.adapter.scope.iso_members(binding["path"])
        if len(listing) > 1024 * 1024:
            _block("media_profile_unsupported")
        members = listing.decode("ascii").splitlines()
        if (
            members.count(media.KERNEL_MEMBER) != 1
            or members.count(media.INITRD_MEMBER) != 1
        ):
            _block("media_profile_unsupported")
        with source_file(Path(binding["path"])) as source:
            if _source(source) != snapshot:
                _block("source_unverified")
    except MediaPreflightError:
        raise
    except (RunError, OSError, ValueError):
        _block("source_unverified")
    budget = (
        snapshot["size"]
        + 2 * media.MAX_INITRD
        + media.MAX_KERNEL
        + 4 * media.MAX_KICKSTART
        + RESERVE
    )
    try:
        with _storage(backend) as directory:
            space = os.fstatvfs(directory)
            if space.f_bavail * space.f_frsize < budget:
                _block("media_space_unavailable")
    except MediaPreflightError:
        raise
    except (RunError, OSError):
        _block("storage_access_unverified")
    return {
        "profile": PROFILE,
        "template_sha256": TEMPLATE_SHA256,
        "source": snapshot,
        "source_sha256": binding["sha256"],
        "volume_label": label,
        "space_budget": budget,
        "approval_digest": approval.digest,
    }


def _file(fd, leaf):
    opened = os.open(leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        info = os.fstat(opened)
        _acl(fd, leaf)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            c.fail("ownership_unproved")
        return {
            "device": info.st_dev,
            "inode": info.st_ino,
            "mount": mount_id(opened),
            "uid": info.st_uid,
            "gid": info.st_gid,
            "mode": 0o600,
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
            "selinux": _label(fd, leaf),
        }
    finally:
        os.close(opened)


def _write(fd, blocks, pulse):
    count = 0
    digest = hashlib.sha256()
    for block in blocks:
        pulse()
        view = memoryview(block)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                c.fail("backend_request_unsettled")
            view = view[written:]
        count += len(block)
        digest.update(block)
    os.fsync(fd)
    return count, digest.hexdigest()


class _MediaPublication:
    """Private fixed backend helper, never an independent deletion capability."""

    def __init__(self, backend, fd, resource):
        self.backend, self.fd, self.resource = backend, fd, resource
        self.path = Path(resource["properties"]["root"])

    def chain(self):
        return self.backend.chain(self.fd, self.resource)

    def append(self, intent, state, observation):
        return self.backend._append(self.fd, self.resource, intent, state, observation)

    @contextlib.contextmanager
    def pin(self, *, removing=False):
        records = [
            row["observation"]["media_namespace"]
            for row in self.chain()
            if row["state"] == "directory_journalled"
            and "media_namespace" in row["observation"]
        ]
        if len(records) != 1:
            c.fail("ownership_unproved")
        original = records[0]
        published = [
            row["observation"]
            for row in self.chain()
            if row["state"] == "access_published"
        ]
        wanted_mode = 0o711 if published else 0o700
        if (
            original["declaration_digest"] != c.digest(self.backend.adapter.declared)
            or original["generation"] != self.backend.adapter.declared["generation"]
            or original["approval_digest"]
            != self.backend.adapter.boot_media_approval.digest
            or original["empty"] is not True
        ):
            c.fail("ownership_unproved")
        with _storage(self.backend) as parent:
            opened = os.open(
                self.path.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent,
            )
            try:
                info = os.fstat(opened)
                if (
                    directory_facts(opened) != original["identity"]
                    or directory_facts(parent) != original["parent"]
                    or _parent_metadata(parent) != original["parent_metadata"]
                    or info.st_gid != original["gid"]
                    or stat.S_IMODE(info.st_mode) != wanted_mode
                    or _label(opened) != original["selinux"]
                ):
                    c.fail("ownership_unproved")
                _acl(opened)
                yield parent, opened
                if removing and os.fstat(opened).st_nlink == 0:
                    try:
                        os.stat(self.path.name, dir_fd=parent, follow_symlinks=False)
                    except FileNotFoundError:
                        return
                    c.fail("backend_request_unsettled")
                current = os.open(
                    self.path.name,
                    os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=parent,
                )
                try:
                    if directory_facts(current) != original["identity"]:
                        c.fail("ownership_unproved")
                finally:
                    os.close(current)
            finally:
                os.close(opened)

    def names(self, directory):
        result = set()
        allowed = set(self.resource["properties"]["files"])
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name not in allowed or len(result) >= len(allowed):
                    c.fail("ownership_unproved")
                result.add(entry.name)
        return result

    def create(self, intent, prepared):
        with _storage(self.backend) as parent:
            self.append(intent, "intent", {"path": str(self.path), "profile": PROFILE})
            os.mkdir(self.path.name, 0o700, dir_fd=parent)
            os.fsync(parent)
            opened = os.open(
                self.path.name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent,
            )
            try:
                if (
                    self.names(opened)
                    or not _image_label(_label(opened))
                    or mount_id(opened) != mount_id(parent)
                    or os.fstat(opened).st_dev != os.fstat(parent).st_dev
                ):
                    c.fail("ownership_unproved")
                _acl(opened)
                self.append(
                    intent,
                    "directory_journalled",
                    {
                        "media_namespace": {
                            "identity": directory_facts(opened),
                            "parent": directory_facts(parent),
                            "empty": True,
                            "gid": os.fstat(opened).st_gid,
                            "parent_metadata": _parent_metadata(parent),
                            "generation": self.backend.adapter.declared["generation"],
                            "declaration_digest": c.digest(
                                self.backend.adapter.declared
                            ),
                            "approval_digest": prepared["approval_digest"],
                            "selinux": _label(opened),
                        },
                        "prepared": prepared,
                    },
                )
            finally:
                os.close(opened)

    def atomic(self, intent, member, blocks, *, source_snapshot=None):
        if member not in self.resource["properties"]["files"]:
            c.fail("ownership_unproved")
        with self.pin() as (_, directory):
            opened = os.open(
                ".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=directory
            )
            try:
                info = os.fstat(opened)
                if (
                    info.st_nlink != 0
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_uid != os.getuid()
                ):
                    c.fail("ownership_unproved")
                self.append(
                    intent,
                    "file_journalled",
                    {
                        "member": member,
                        "anonymous_inode": {
                            "device": info.st_dev,
                            "inode": info.st_ino,
                            "mount": mount_id(opened),
                        },
                    },
                )
                count, digest = _write(
                    opened, blocks, self.backend.adapter.workers.poll_control
                )
                # The current POSIX write/fsync barrier has completed. Control
                # persistence failure is sticky and must not become a settled
                # operation; ordinary cancellation gates only the next stage.
                self.backend.adapter.workers.require_scope("client")
                if source_snapshot is not None and count != source_snapshot["size"]:
                    c.fail("source_changed")
                os.link(
                    "/proc/self/fd/" + str(opened),
                    member,
                    dst_dir_fd=directory,
                    follow_symlinks=True,
                )
                os.fsync(directory)
                facts = _file(directory, member)
                if (
                    not _image_label(facts["selinux"])
                    or facts["uid"] != os.getuid()
                    or facts["gid"] != os.getegid()
                ):
                    c.fail("ownership_unproved")
                observation = {"member": member, "media_file": facts, "sha256": digest}
                if source_snapshot is not None:
                    observation["original_iso"] = source_snapshot
                self.append(intent, "file_published", observation)
                return observation
            finally:
                os.close(opened)

    def extract(self, intent, boundary, call):
        builder = self.backend.adapter.plan["builders"][0]
        expected = {
            media.KERNEL_MEMBER: (builder["media"]["kernel"], media.MAX_KERNEL),
            media.INITRD_MEMBER: (
                builder["media"]["original_initrd"],
                media.MAX_INITRD,
            ),
        }
        source_member = call["arguments"][-1]
        if (
            source_member not in expected
            or (call["output"], call["maximum_bytes"]) != expected[source_member]
            or call["arguments"]
            != ("-R", "-i", builder["media"]["iso"], "-x", source_member)
        ):
            c.fail("ownership_unproved")
        member = Path(call["output"]).name
        with self.pin() as (_, directory):
            opened = os.open(
                member,
                os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=directory,
            )
            try:
                os.fsync(opened)
                os.fsync(directory)
                initial = _file(directory, member)
                if (
                    initial["uid"] != os.getuid()
                    or initial["gid"] != os.getegid()
                    or not _image_label(initial["selinux"])
                ):
                    c.fail("ownership_unproved")
                self.append(
                    intent, "file_journalled", {"member": member, "media_file": initial}
                )
                sink = media._ExtractionSink(opened, call["maximum_bytes"])
                self.backend._run(
                    "isoinfo",
                    call["arguments"],
                    boundary,
                    intent,
                    maximum=call["maximum_bytes"],
                    stdout_sink=sink,
                )
                evidence = sink.finish(0, stderr_drained=True)
                if call["maximum_bytes"] == media.MAX_KERNEL:
                    media.validate_kernel(opened)
                elif not (
                    os.pread(opened, 6, 0).startswith(b"\x1f\x8b")
                    or os.pread(opened, 6, 0) == b"\xfd7zXZ\0"
                    or os.pread(opened, 4, 0) == b"(\xb5/\xfd"
                ):
                    c.fail("adapter_unavailable")
                actual = _file(directory, member)
                if any(
                    actual[key] != initial[key]
                    for key in (
                        "device",
                        "inode",
                        "mount",
                        "uid",
                        "gid",
                        "mode",
                        "selinux",
                    )
                ):
                    c.fail("ownership_unproved")
                self.append(
                    intent,
                    "file_published",
                    {
                        "member": member,
                        "media_file": actual,
                        "sha256": evidence["sha256"],
                    },
                )
            finally:
                os.close(opened)

    def profile(self):
        rows = [
            row["observation"]["prepared"]
            for row in self.chain()
            if "media_namespace" in row["observation"]
            and "prepared" in row["observation"]
        ]
        if len(rows) != 1:
            c.fail("ownership_unproved")
        return rows[0]

    def expect(self, stage):
        if stage not in STAGES or any(
            row["state"].startswith("retirement_") for row in self.chain()
        ):
            c.fail("ownership_unproved")
        completed = [
            row["observation"]["media_stage"]
            for row in self.chain()
            if "media_stage" in row["observation"]
        ]
        if completed != list(STAGES[: STAGES.index(stage)]):
            c.fail("ownership_unproved")

    def stage(self, boundary, intent, stage):
        self.expect(stage)
        if stage == "initialize-media":
            self.create(intent, preflight(self.backend))
        elif stage == "copy-iso":
            self.copy_iso(intent)
        elif stage in ("extract-kernel", "extract-initrd"):
            prepared = self.profile()
            recipe = media.InstallerRecipe(
                prepared["source_sha256"], prepared["volume_label"]
            )
            calls = media.extraction_calls(
                self.backend.adapter.plan, self.backend.adapter.declared, recipe
            )
            self.extract(intent, boundary, calls[0 if stage == "extract-kernel" else 1])
        elif stage == "assemble-media":
            self.assemble(intent)
        elif stage == "publish-media":
            self.publish_access(intent)
        return {"media_stage": stage}

    def copy_iso(self, intent):
        prepared = self.profile()
        builder = self.backend.adapter.plan["builders"][0]
        platform = self.backend.adapter.plan["configuration"]["platforms"][
            builder["platform_index"]
        ]
        paths = builder["media"]
        bound_source = platform["_base_binding"]["sources"]["install_source"]
        with source_file(Path(bound_source["path"])) as source:
            if _source(source) != prepared["source"]:
                c.fail("source_changed")

            def blocks():
                count = 0
                while block := os.read(source, 1024 * 1024):
                    count += len(block)
                    if count > prepared["source"]["size"]:
                        c.fail("source_changed")
                    yield block

            copied = self.atomic(
                intent,
                Path(paths["iso"]).name,
                blocks(),
                source_snapshot=prepared["source"],
            )
            if (
                copied["sha256"] != bound_source["sha256"]
                or _source(source) != prepared["source"]
                or (copied["media_file"]["device"], copied["media_file"]["inode"])
                == (prepared["source"]["device"], prepared["source"]["inode"])
            ):
                c.fail("source_changed")
        with source_file(Path(bound_source["path"])) as source:
            if _source(source) != prepared["source"]:
                c.fail("source_changed")

    def assemble(self, intent):
        builder = self.backend.adapter.plan["builders"][0]
        platform = self.backend.adapter.plan["configuration"]["platforms"][
            builder["platform_index"]
        ]
        paths = builder["media"]
        key_path = Path(self.backend._private()) / "kvm_ed25519.pub"
        self.backend._artifact_file(self.fd, key_path)
        with source_file(key_path) as key:
            rendered = render(
                platform, os.read(key, 16385), self.backend.subnet(self.fd)
            )
        archive, compressed = (
            media.kickstart_archive(rendered),
            media.injection_stream(rendered),
        )
        for name, data in (
            ("kickstart", rendered),
            ("inject_cpio", archive),
            ("inject_gzip", compressed),
        ):
            self.atomic(intent, Path(paths[name]).name, (data,))
        with source_file(Path(paths["original_initrd"])) as source:
            size = os.fstat(source).st_size

            def initrd_blocks():
                count = 0
                while block := os.read(source, 1024 * 1024):
                    count += len(block)
                    if count > size:
                        c.fail("ownership_unproved")
                    yield block
                if count != size:
                    c.fail("ownership_unproved")
                yield compressed

            self.atomic(intent, Path(paths["initrd"]).name, initrd_blocks())

    def publish_access(self, intent):
        prepared = self.profile()
        ready = {
            "profile": prepared,
            "recipe": {
                "iso_sha256": prepared["source_sha256"],
                "volume_label": prepared["volume_label"],
            },
            "template_sha256": TEMPLATE_SHA256,
        }
        with self.pin() as (_, directory):
            originals = self.files()
            if self.names(directory) != set(
                self.resource["properties"]["files"]
            ) or set(originals) != set(self.resource["properties"]["files"]):
                c.fail("ownership_unproved")
            for leaf, observation in originals.items():
                if _file(directory, leaf) != observation["media_file"]:
                    c.fail("ownership_unproved")
            # A durable intent precedes chmod; loss of either witness is unknown,
            # never inferred from seeing 0711 on a later invocation.
            self.append(intent, "access_prepared", ready)
            os.fchmod(directory, 0o711)
            os.fsync(directory)
            self.append(
                intent, "access_published", dict(ready, from_mode=0o700, to_mode=0o711)
            )

    def files(self):
        return {
            row["observation"]["member"]: row["observation"]
            for row in self.chain()
            if row["state"] == "file_published" and "media_file" in row["observation"]
        }

    def ready(self):
        rows = [
            row["observation"]
            for row in self.chain()
            if row["state"] == "access_published"
        ]
        if len(rows) != 1:
            c.fail("ownership_unproved")
        value = rows[0]
        if (
            value["from_mode"] != 0o700
            or value["to_mode"] != 0o711
            or value["template_sha256"] != TEMPLATE_SHA256
        ):
            c.fail("ownership_unproved")
        return value

    def _planned_attachment_binding(self, domain_uuid):
        builders = [
            item
            for item in self.backend.adapter.plan["builders"]
            if item["domain"] == domain_uuid
        ]
        if len(builders) != 1:
            c.fail("ownership_unproved")
        paths = builders[0]["media"]
        return {key: paths[key] for key in ("kernel", "initrd", "iso")}

    def attachment_binding(self, domain):
        """Exact planned install consumers only; never derive authority by alias."""
        from .lifecycle_kvm import _projection

        domain_uuid = domain.findtext("uuid")
        planned = self._planned_attachment_binding(domain_uuid)
        # Validate a closed consumer grammar even for own XML: the older owned
        # projection intentionally omits some provider-generated fields.
        paths = set(self.backend._media_xml_paths(domain, False, disk_graph=False))
        os_nodes = domain.findall("os")
        if len(os_nodes) != 1 or any(
            node.tag
            not in (
                "type",
                "kernel",
                "initrd",
                "cmdline",
                "boot",
                "bootmenu",
                "smbios",
            )
            for node in os_nodes[0]
        ):
            c.fail("ownership_unproved")
        for disk in domain.findall("./devices/disk"):
            if list(disk.findall("source")) and len(disk.findall("source")) != 1:
                c.fail("ownership_unproved")
            backings = disk.findall("backingStore")
            if len(backings) > 1 or any(
                node.attrib or list(node) or (node.text or "").strip()
                for node in backings
            ):
                c.fail("ownership_unproved")
        # PTY auto-allocation is not authority for an arbitrary host log/source.
        for node in domain.findall("./devices/serial") + domain.findall(
            "./devices/console"
        ):
            if node.findall("log"):
                c.fail("ownership_unproved")
            for source in node.findall("source"):
                if (
                    set(source.attrib) != {"path"}
                    or re.fullmatch(r"/dev/pts/[0-9]+", source.get("path", "")) is None
                ):
                    c.fail("ownership_unproved")
            if (
                node.get("tty") is not None
                and re.fullmatch(r"/dev/pts/[0-9]+", node.get("tty")) is None
            ):
                c.fail("ownership_unproved")
        install = bool(
            domain.findall("./os/kernel")
            or domain.findall("./os/initrd")
            or domain.findall("./devices/disk[@device='cdrom']")
        )
        phase = "install" if install else "final"
        recipe = media.InstallerRecipe(**self.ready()["recipe"]) if install else None
        expected = media.domain_xml(
            self.backend.adapter.plan,
            self.backend.adapter.declared,
            domain_uuid,
            phase=phase,
            emulator=self.backend.adapter.approval.tool("qemu"),
            recipe=recipe,
        )
        from xml.etree import ElementTree as ET

        if _projection(domain) != _projection(ET.fromstring(expected)):
            c.fail("ownership_unproved")
        binding = planned if install else {}
        media_paths = {
            str(self.path / leaf) for leaf in self.resource["properties"]["files"]
        }
        if paths & media_paths != set(binding.values()):
            c.fail("ownership_unproved")
        return binding

    def _observed_files(self, observation):
        c.exact(
            observation,
            {"resource_digest", "domain_uuid", "attachment_binding", "files"},
        )
        if observation["resource_digest"] != c.digest(self.resource):
            c.fail("ownership_unproved")
        planned = self._planned_attachment_binding(observation["domain_uuid"])
        binding = observation["attachment_binding"]
        if binding not in ({}, planned):
            c.fail("ownership_unproved")
        originals = self.files()
        if set(observation["files"]) != set(originals):
            c.fail("ownership_unproved")
        attached = {
            leaf for leaf in originals if str(self.path / leaf) in binding.values()
        }
        for leaf, original in originals.items():
            if (
                leaf not in attached
                and observation["files"][leaf] != original["media_file"]
            ):
                c.fail("ownership_unproved")
        return observation["files"]

    @contextlib.contextmanager
    def provider_guard(self, domain, observations):
        """Pre-RPC authority, never a prediction of future driver metadata.

        Keep the original root and every file pinned through dispatch. The
        native GO gate separately repeats verify against the same prior legal
        observations; no permission is inferred from inode/session absence.
        """
        self.ready()
        self.attachment_binding(domain)
        self.verify(observations, require_ready=True)
        with self.pin() as (_, directory), contextlib.ExitStack() as stack:
            for leaf, original in self.files().items():
                fd = os.open(
                    leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory
                )
                stack.callback(os.close, fd)
                info = os.fstat(fd)
                wanted = original["media_file"]
                if (info.st_dev, info.st_ino, mount_id(fd)) != (
                    wanted["device"],
                    wanted["inode"],
                    wanted["mount"],
                ):
                    c.fail("ownership_unproved")
            self.verify(observations, require_ready=True)
            yield

    def observe(self, domain):
        """Only after a positive typed domain operation and verified own XML."""
        self.ready()
        policy = self.backend.adapter.boot_media_approval
        binding = self.attachment_binding(domain)
        attached = {
            leaf for leaf in self.files() if str(self.path / leaf) in binding.values()
        }
        labels, dac = set(), False
        for node in domain.findall("seclabel"):
            if node.get("type") != "dynamic":
                c.fail("ownership_unproved")
            if node.get("model") == "selinux":
                label = node.findtext("imagelabel") or ""
                if (
                    re.fullmatch(
                        r"system_u:object_r:svirt_image_t:s0(?::c[0-9]{1,4}(?:,c[0-9]{1,4})?)?",
                        label,
                    )
                    is None
                ):
                    c.fail("ownership_unproved")
                if any(int(item) > 1023 for item in re.findall(r"c([0-9]+)", label)):
                    c.fail("ownership_unproved")
                labels.add(label)
                labels.add(READONLY_LABEL)
            if node.get("model") == "dac" and not _dac_label(
                node.findtext("imagelabel"), policy
            ):
                c.fail("ownership_unproved")
            if node.get("model") == "dac":
                dac = True
        result = {}
        with self.pin() as (_, directory):
            for leaf, original in self.files().items():
                actual = _file(directory, leaf)
                wanted = original["media_file"]
                if leaf not in attached:
                    if actual != wanted:
                        c.fail("ownership_unproved")
                    result[leaf] = actual
                    continue
                if any(
                    actual[key] != wanted[key]
                    for key in ("device", "inode", "mount", "mode", "size", "mtime_ns")
                ):
                    c.fail("ownership_unproved")
                owners = {(wanted["uid"], wanted["gid"])}
                if dac:
                    owners.add((policy.driver_uid, policy.driver_gid))
                if (actual["uid"], actual["gid"]) not in owners or actual[
                    "selinux"
                ] not in labels | {wanted["selinux"]}:
                    c.fail("ownership_unproved")
                result[leaf] = actual
        return {
            "resource_digest": c.digest(self.resource),
            "domain_uuid": domain.findtext("uuid"),
            "attachment_binding": binding,
            "files": result,
        }

    def verify(self, observations=(), *, require_ready=False):
        published = any(row["state"] == "access_published" for row in self.chain())
        if published or require_ready:
            self.ready()
        originals = self.files()
        planned = set(self.resource["properties"]["files"])
        if not set(originals) <= planned or published and set(originals) != planned:
            c.fail("ownership_unproved")
        observed = [self._observed_files(observation) for observation in observations]
        with self.pin() as (_, directory):
            if self.names(directory) != set(originals):
                c.fail("ownership_unproved")
            for leaf, original in originals.items():
                actual = _file(directory, leaf)
                allowed = [original["media_file"]]
                allowed.extend(files[leaf] for files in observed)
                if actual not in allowed:
                    c.fail("ownership_unproved")

    def remove(self, intent, observations):
        self.verify(observations)
        # All inventory is checked before any unlink; one fixed audited batch.
        self.append(
            intent,
            "retirement_planned",
            {
                "media_files": self.files(),
                "driver_observation_digests": [c.digest(row) for row in observations],
            },
        )
        originals = self.files()
        remaining = set(originals)
        with self.pin(removing=True) as (parent, directory):
            for leaf in sorted(originals):
                with self.pin() as (_, current):
                    if self.names(current) != remaining:
                        c.fail("ownership_unproved")
                    for member in remaining:
                        allowed = [originals[member]["media_file"]]
                        allowed.extend(
                            self._observed_files(item)[member] for item in observations
                        )
                        if _file(current, member) not in allowed:
                            c.fail("ownership_unproved")
                pinned = os.open(
                    leaf, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory
                )
                try:
                    info = os.fstat(pinned)
                    original = originals[leaf]["media_file"]
                    if (info.st_dev, info.st_ino, mount_id(pinned)) != (
                        original["device"],
                        original["inode"],
                        original["mount"],
                    ):
                        c.fail("ownership_unproved")
                    os.unlink(leaf, dir_fd=directory)
                    if os.fstat(pinned).st_nlink != 0:
                        c.fail("backend_request_unsettled")
                finally:
                    os.close(pinned)
                os.fsync(directory)
                remaining.remove(leaf)
            if self.names(directory):
                c.fail("backend_request_unsettled")
            os.rmdir(self.path.name, dir_fd=parent)
            if os.fstat(directory).st_nlink != 0:
                c.fail("backend_request_unsettled")
            os.fsync(parent)
        self.append(intent, "retirement_completed", {})
