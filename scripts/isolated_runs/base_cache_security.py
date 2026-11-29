"""Shared read-only backing policy; never relabel a running guest's resources."""

import contextlib
import os
import re
import stat
import xml.etree.ElementTree as ET

from .discovery import command, VIRSH
from .state import RunError

PREREQUISITE = (
    "Managed base cache requires administrator preparation with "
    "scripts/prepare-managed-kvm-base-cache --owner <publisher>; "
    "persistent virt_content_t:s0 policy and exact publisher ownership are required. "
    "Do not repair/relabel live cache contents."
)


def require_label(fd):
    """Require the actual shared-read-only type/range, not assumed inheritance."""
    try:
        context = os.getxattr(fd, "security.selinux").rstrip(b"\0").decode("ascii")
    except (OSError, UnicodeError) as error:
        raise RunError(PREREQUISITE) from error
    fields = context.split(":", 3)
    if len(fields) != 4 or fields[2:] != ["virt_content_t", "s0"]:
        raise RunError(PREREQUISITE)


def require_capability():
    root = ET.fromstring(command(VIRSH + ["domcapabilities", "--virttype", "kvm"]))
    entries = root.findall("./features/backingStoreInput")
    if len(entries) != 1 or entries[0].get("supported") != "yes":
        raise RunError("Managed cache requires libvirt backingStoreInput capability")


def validate_xml(root, overlay, base):
    """Only the bound backing source opts out; domain and overlays stay dynamic."""
    for node in root.findall("seclabel"):
        if node.get("type") not in (None, "dynamic") or node.get("relabel") == "no":
            raise RunError("Managed domain security must remain dynamic")
    disks = [
        node for node in root.findall("./devices/disk[@device='disk']")
        if node.find("source") is not None and node.find("source").get("file") == overlay
    ]
    if len(disks) != 1:
        raise RunError("Managed backing requires one exact root overlay")
    disk = disks[0]
    if disk.find("readonly") is not None or disk.find("shareable") is not None:
        raise RunError("Managed root overlay must remain private and writable")
    for node in disk.findall("seclabel") + disk.findall("./source/seclabel"):
        if node.get("relabel") == "no" or node.get("type") in ("none", "static"):
            raise RunError("Managed overlay security must remain dynamic")
    backings = disk.findall("backingStore")
    if len(backings) != 1:
        raise RunError("Missing managed read-only backing source")
    backing = backings[0]
    if (
        backing.get("type") != "file"
        or set(backing.attrib) - {"type", "index"}
        or len(backing.findall("format")) != 1
        or backing.find("format").attrib != {"type": "qcow2"}
        or len(backing.findall("source")) != 1
        or set(backing.find("source").attrib) - {"file", "index"}
        or backing.find("source").get("file") != base
        or len(backing.findall("backingStore")) != 1
        or backing.find("backingStore").attrib or list(backing.find("backingStore"))
        or {node.tag for node in backing} != {"format", "source", "backingStore"}
    ):
        raise RunError("Managed backing chain differs from verified standalone base")
    labels = backing.find("source").findall("seclabel")
    if (
        len(labels) != 2 or {node.get("model") for node in labels} != {"dac", "selinux"}
        or any(node.attrib != {"model": node.get("model"), "relabel": "no"} or list(node) for node in labels)
        or any(node.tag != "seclabel" for node in backing.find("source"))
    ):
        raise RunError("Managed backing source requires DAC and SELinux relabel=no")


def bind_xml(root, overlay, base):
    """Patch only a generated root disk, refusing a contradictory existing chain."""
    disks = [
        node for node in root.findall("./devices/disk[@device='disk']")
        if node.find("source") is not None and node.find("source").get("file") == overlay
    ]
    if len(disks) != 1:
        raise RunError("Generated XML does not have the exact managed root overlay")
    disk = disks[0]
    existing = disk.findall("backingStore")
    if len(existing) > 1:
        raise RunError("Ambiguous generated backing chain")
    for node in existing:
        if list(node) or node.attrib:
            # virt-install normally omits backing input; never overwrite another
            # supplied chain or source security policy.
            raise RunError("Unexpected generated backing input")
        disk.remove(node)
    backing = ET.SubElement(disk, "backingStore", type="file")
    ET.SubElement(backing, "format", type="qcow2")
    source = ET.SubElement(backing, "source", file=base)
    for model in ("dac", "selinux"):
        ET.SubElement(source, "seclabel", model=model, relabel="no")
    ET.SubElement(backing, "backingStore")
    validate_xml(root, overlay, base)


@contextlib.contextmanager
def _admin_storage_directory(path, publisher_uid):
    """Pin the admin target using explicit publisher authority, never root groups.

    This is deliberately separate from Storage.directory's runtime caller-UID
    policy. Only root and the explicitly selected publisher may own components;
    group/world writers are refused (except root-owned sticky ancestors).
    The final prepared parent is always non-group/world-writable.
    """
    if not path.is_absolute() or ".." in path.parts or path == path.parent:
        raise RunError("Invalid administrator storage path")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags)
    try:
        for index, component in enumerate(path.parts[1:], 1):
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid not in (0, publisher_uid):
                raise RunError("Untrusted administrator storage directory owner")
            sticky_ancestor = (
                index < len(path.parts) - 1
                and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
            )
            if info.st_mode & 0o022 and not sticky_ancestor:
                raise RunError("Administrator storage path permits untrusted writers")
        readable = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        os.close(fd)
        fd = readable
        yield fd
    finally:
        os.close(fd)


def prepare(storage, publisher_uid):
    """Admin-only persistent policy setup; existing contents are never repaired."""
    if os.geteuid() != 0:
        raise RunError("Managed cache preparation is administrator-only")
    if os.environ.get("IDARSI_RUN_ID") or os.environ.get("IDARSI_HANDOFF"):
        raise RunError("Prepare managed cache outside active managed runs")
    if type(publisher_uid) is not int or publisher_uid < 0:
        raise RunError("Preparation requires a validated explicit publisher UID")
    cache_name = "managed-base-cache"
    path = storage.root / cache_name
    expression = re.escape(str(path)).replace(r"\-", "-") + "(/.*)?"
    with _admin_storage_directory(storage.root, publisher_uid) as parent:
        info = os.fstat(parent)
        if info.st_uid not in (0, publisher_uid) or info.st_mode & 0o022:
            raise RunError("Untrusted managed cache parent")
        # Use the complete active policy, not only local overrides. Never -m an
        # existing rule or silently override an exact conflicting expression.
        policy = command(["semanage", "fcontext", "-l"])
        matches = [line.split()[-1] for line in policy.splitlines() if line.split()[:1] == [expression]]
        if matches and (len(matches) != 1 or matches[0].split(":", 3)[-2:] != ["virt_content_t", "s0"]):
            raise RunError("Conflicting managed cache fcontext rule; deliberate maintenance required")
        if not matches:
            command(["semanage", "fcontext", "-a", "-t", "virt_content_t", "-r", "s0", expression])
        created = False
        try:
            os.mkdir(cache_name, 0o700, dir_fd=parent)
            created = True
        except FileExistsError:
            pass
        fd = os.open(cache_name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if created:
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
                    raise RunError("Unsafe newly created managed cache root")
                os.fchown(fd, publisher_uid, -1)
                os.fchmod(fd, 0o755)
                os.fsync(fd)
                os.fsync(parent)
            elif info.st_uid != publisher_uid or stat.S_IMODE(info.st_mode) != 0o755:
                raise RunError("Existing cache owner/mode mismatch; deliberate maintenance required")
            # Only this pinned root, never descendants or live overlays.
            command(["restorecon", str(path)])
            require_label(fd)
            os.fsync(fd)
            os.fsync(parent)
        finally:
            os.close(fd)
