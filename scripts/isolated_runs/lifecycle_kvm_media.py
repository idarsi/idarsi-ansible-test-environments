"""Fixed local-ISO media recipes and pure INSTALL/FINAL XML construction.

No virt-install invocation, recursive extraction, mount, upload or host label
repair is used. Linux/native approval of dynamic boot-artifact access remains a
separate activation gate. These helpers alone do not authorize any mutation.
"""

from dataclasses import dataclass
import gzip
import hashlib
import os
from pathlib import PurePosixPath
import re
import xml.etree.ElementTree as ET

from . import lifecycle_contract as c
from .base_cache_security import bind_xml
from .lifecycle_kvm_plan import validate_plan
from .lifecycle_resources import file_facts

KERNEL_MEMBER = "/images/pxeboot/vmlinuz"
INITRD_MEMBER = "/images/pxeboot/initrd.img"
MAX_KERNEL = 128 * 1024 * 1024
MAX_INITRD = 512 * 1024 * 1024
MAX_KICKSTART = 1024 * 1024


@dataclass(frozen=True)
class InstallerRecipe:
    iso_sha256: str
    volume_label: str
    kernel_member: str = KERNEL_MEMBER
    initrd_member: str = INITRD_MEMBER
    architecture: str = "x86_64"

    def __post_init__(self):
        c.hexadecimal(self.iso_sha256)
        if (
            type(self.volume_label) is not str
            or re.fullmatch(r"[A-Za-z0-9._ -]{1,32}", self.volume_label) is None
            or self.kernel_member != KERNEL_MEMBER
            or self.initrd_member != INITRD_MEMBER
            or self.architecture != "x86_64"
        ):
            c.fail("adapter_unavailable")

    @property
    def cmdline(self):
        label = self.volume_label.replace(" ", r"\x20")
        return (
            "inst.ks=file:/ks.cfg inst.stage2=hd:LABEL="
            + label
            + " console=ttyS0,115200n8"
        )


def volume_label(stdout: bytes) -> str:
    if len(stdout) > 1024 * 1024:
        c.fail("adapter_unavailable")
    try:
        text = stdout.decode("ascii")
    except UnicodeError:
        c.fail("adapter_unavailable")
    matches = re.findall(r"^Volume id: ([A-Za-z0-9._ -]{1,32})\r?$", text, re.MULTILINE)
    if len(matches) != 1:
        c.fail("adapter_unavailable")
    return matches[0]


def extraction_calls(
    plan: dict, declared: dict, recipe: InstallerRecipe, builder_index=0
) -> tuple:
    validate_plan(plan, declared)
    builder = plan["builders"][builder_index]
    platform = plan["configuration"]["platforms"][builder["platform_index"]]
    if (
        recipe.iso_sha256
        != platform["_base_binding"]["sources"]["install_source"]["sha256"]
    ):
        c.fail("source_changed")
    return tuple(
        {
            "program": "/usr/bin/isoinfo",
            "arguments": ("-R", "-i", builder["media"]["iso"], "-x", member),
            "output": builder["media"][key],
            "maximum_bytes": maximum,
        }
        for member, key, maximum in (
            (KERNEL_MEMBER, "kernel", MAX_KERNEL),
            (INITRD_MEMBER, "original_initrd", MAX_INITRD),
        )
    )


def kickstart_archive(content: bytes) -> bytes:
    """Tiny deterministic newc: exactly ks.cfg and TRAILER!!!, no key files."""
    if (
        type(content) is not bytes
        or not 1 <= len(content) <= MAX_KICKSTART
        or b"PRIVATE KEY" in content
    ):
        c.fail("adapter_unavailable")

    def entry(name, data, inode, mode):
        name = name.encode("ascii") + b"\0"
        fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0)
        header = b"070701" + b"".join(
            f"{value:08x}".encode("ascii") for value in fields
        )
        prefix = header + name
        prefix += b"\0" * (-len(prefix) % 4)
        return prefix + data + b"\0" * (-len(data) % 4)

    archive = entry("ks.cfg", content, 1, 0o100600) + entry("TRAILER!!!", b"", 2, 0)
    return archive + b"\0" * (-len(archive) % 512)


def injection_stream(content: bytes) -> bytes:
    return gzip.compress(kickstart_archive(content), mtime=0)


def validate_kernel(fd: int) -> None:
    facts = file_facts(fd)
    if not 0x206 <= facts["size"] <= MAX_KERNEL or os.pread(fd, 4, 0x202) != b"HdrS":
        c.fail("adapter_unavailable")


class _ExtractionSink:
    """Fed by a concurrent stdout/stderr drain, never a blocking communicate()."""

    def __init__(self, fd: int, maximum: int):
        facts = file_facts(fd)
        if (
            facts["uid"] != os.getuid()
            or facts["size"] != 0
            or os.lseek(fd, 0, os.SEEK_CUR) != 0
            or maximum not in (MAX_KERNEL, MAX_INITRD)
        ):
            c.fail("ownership_unproved")
        self.fd, self.maximum, self.count = fd, maximum, 0
        self.initial, self.hash = facts, hashlib.sha256()

    def write(self, content: bytes):
        if type(content) is not bytes or self.count + len(content) > self.maximum:
            c.fail("adapter_unavailable")
        view = memoryview(content)
        while view:
            count = os.write(self.fd, view)
            if count <= 0:
                c.fail("journal_uncertain")
            view = view[count:]
        self.hash.update(content)
        self.count += len(content)

    def finish(self, returncode: int, *, stderr_drained: bool) -> dict:
        if (
            type(returncode) is not int
            or returncode != 0
            or stderr_drained is not True
            or self.count == 0
        ):
            c.fail("adapter_unavailable")
        actual = file_facts(self.fd)
        if (actual["device"], actual["inode"]) != (
            self.initial["device"],
            self.initial["inode"],
        ) or actual["size"] != self.count:
            c.fail("ownership_unproved")
        os.fsync(self.fd)
        return {"file": actual, "sha256": self.hash.hexdigest()}


def domain_xml(
    plan: dict,
    declared: dict,
    domain_id: str,
    *,
    phase: str,
    emulator: str,
    recipe: InstallerRecipe = None,
) -> str:
    validate_plan(plan, declared)
    if phase not in ("install", "final"):
        c.fail()
    c.path(emulator)
    if PurePosixPath(emulator).name not in ("qemu-system-x86_64", "qemu-kvm"):
        c.fail("adapter_unavailable")
    records = {record["identity"]: record for record in plan["resources"]}
    resource = records.get(domain_id)
    if resource is None or resource["kind"] != "domain":
        c.fail("ownership_unproved")
    builder = next(
        (item for item in plan["builders"] if item["domain"] == domain_id), None
    )
    guest = next((item for item in plan["guests"] if item["domain"] == domain_id), None)
    if builder is None and guest is None:
        c.fail()
    if phase == "install" and (builder is None or recipe is None):
        c.fail("adapter_unavailable")
    index = (
        builder["platform_index"]
        if builder
        else resource["properties"]["platform_index"]
    )
    platform = plan["configuration"]["platforms"][index]
    if platform["_base_binding"]["recipe"]["arch"] != "x86_64":
        c.fail("adapter_unavailable")
    root = ET.Element("domain", type="kvm")
    ET.SubElement(root, "name").text = resource["properties"]["name"]
    ET.SubElement(root, "uuid").text = domain_id
    ET.SubElement(root, "description").text = "idarsi-run:" + declared["generation"]
    ET.SubElement(root, "memory", unit="KiB").text = str(platform["memory_mb"] * 1024)
    ET.SubElement(root, "vcpu").text = str(platform["vcpus"])
    os_node = ET.SubElement(root, "os")
    ET.SubElement(os_node, "type", arch="x86_64", machine="q35").text = "hvm"
    if phase == "install":
        if (
            recipe.iso_sha256
            != platform["_base_binding"]["sources"]["install_source"]["sha256"]
        ):
            c.fail("source_changed")
        ET.SubElement(os_node, "kernel").text = builder["media"]["kernel"]
        ET.SubElement(os_node, "initrd").text = builder["media"]["initrd"]
        ET.SubElement(os_node, "cmdline").text = recipe.cmdline
    else:
        ET.SubElement(os_node, "boot", dev="hd")
    ET.SubElement(root, "on_reboot").text = (
        "destroy" if phase == "install" else "restart"
    )
    devices = ET.SubElement(root, "devices")
    ET.SubElement(devices, "emulator").text = emulator
    disk_ids = [builder["disk"]] if builder else guest["disks"]
    for number, identity in enumerate(disk_ids):
        record = records[identity]["properties"]
        disk = ET.SubElement(devices, "disk", type="file", device="disk")
        ET.SubElement(disk, "driver", name="qemu", type="qcow2")
        ET.SubElement(disk, "source", file=record["path"])
        ET.SubElement(disk, "target", dev="vd" + chr(ord("a") + number), bus="virtio")
        ET.SubElement(disk, "serial").text = record["serial"]
        ET.SubElement(disk, "backingStore")
    if guest:
        entry = records[
            next(
                item["entry"]
                for item in plan["builders"]
                if item["recipe"] == guest["recipe"]
            )
        ]
        bind_xml(
            root,
            records[disk_ids[0]]["properties"]["path"],
            str(PurePosixPath(entry["properties"]["path"]) / "base.qcow2"),
        )
    if phase == "install":
        cdrom = ET.SubElement(devices, "disk", type="file", device="cdrom")
        ET.SubElement(cdrom, "driver", name="qemu", type="raw")
        ET.SubElement(cdrom, "source", file=builder["media"]["iso"])
        ET.SubElement(cdrom, "target", dev="sda", bus="sata")
        ET.SubElement(cdrom, "readonly")
    interface = ET.SubElement(devices, "interface", type="network")
    ET.SubElement(
        interface, "source", network=records[plan["network"]]["properties"]["name"]
    )
    ET.SubElement(interface, "model", type="virtio")
    tail = domain_id.replace("-", "")[-6:]
    ET.SubElement(
        interface,
        "mac",
        address="52:54:00:" + ":".join(tail[i : i + 2] for i in range(0, 6, 2)),
    )
    ET.SubElement(ET.SubElement(devices, "serial", type="pty"), "target", port="0")
    ET.SubElement(
        ET.SubElement(devices, "console", type="pty"), "target", type="serial", port="0"
    )
    return ET.tostring(root, encoding="unicode")
