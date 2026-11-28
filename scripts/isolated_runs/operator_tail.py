"""One operator-authorized current-object settlement; NOT historical recovery.

No capability adoption, historical execution attestation, supervisor revival,
generic orphan cleanup, retry or original-operation completion is provided.
Run with ``python -m isolated_runs.operator_tail plan`` then, after review,
``apply --plan SHA256 --accept-profile PROFILE``. Targets are not CLI inputs.
"""

import argparse
import base64
import contextlib
import hashlib
import json
from contextvars import ContextVar
from dataclasses import dataclass
import os
from pathlib import Path
import re
import select
import stat
import subprocess
import sys
import uuid
import xml.etree.ElementTree as ET

from . import admission, managed_owned as owned, processes, recovery_system
from . import storage_references as refs
from .discovery import VIRSH, command
from .network_recovery import expected_network
from .direct_network_tail_standard import normalized_xml
from .readonly import read_file, strict_json
from .state import RunError, Store, atomic_json, existing_lock
from .storage import Storage, STORAGE

PROFILE = "operator-current-private-tail-v1"
# Opaque approval for the separately reviewed private scope, NOT a caller
# supplied digest/target or historical execution attestation.
APPROVED_PROFILE_SHA256 = "98b6b3dbaf1ee6035e813355b77543b22c4b9f7a88bc9b8b9ecee10b7b06438b"
AUTHORIZATION = ".operator-tail-authorization.json"
PORTAL_EXECUTABLE = "/usr/libexec/xdg-document-portal"
_authorization = ContextVar("operator_tail_authorization", default=None)


@dataclass(frozen=True)
class Scope:
    run: str
    create: str
    destroy: str
    boot: str
    uid: int
    domain: str
    domain_name: str
    network: str
    network_name: str
    disk: str
    device: int
    inode: int


def scope():
    value = _authorization.get()
    if value is None:
        raise RunError("operator_tail_private_authorization_required")
    return value


def load_authorization(store):
    """Fixed private location + pinned approval, before any target path use."""
    value = strict_json(read_file(store.root / AUTHORIZATION, 16384))
    if type(value) is not dict or digest(value) != APPROVED_PROFILE_SHA256:
        raise RunError("operator_tail_private_profile_not_approved")
    if set(value) != {"version", "profile", *Scope.__dataclass_fields__} or (
        type(value["version"]) is not int or value["version"] != 1 or value["profile"] != PROFILE
    ):
        raise RunError("operator_tail_private_profile_malformed")
    for key in ("run", "create", "destroy", "boot", "domain", "network"):
        if type(value[key]) is not str or str(uuid.UUID(value[key])) != value[key]:
            raise RunError("operator_tail_private_profile_identity_invalid")
    if (
        type(value["uid"]) is not int or value["uid"] != os.getuid() or value["uid"] <= 0
        or type(value["device"]) is not int or value["device"] < 0
        or type(value["inode"]) is not int or value["inode"] <= 0
        or type(value["domain_name"]) is not str
        or not re.fullmatch(r"itr-[a-f0-9]{32}", value["domain_name"])
        or value["network_name"] != "itr-" + value["network"].replace("-", "")[:24]
        or type(value["disk"]) is not str or "\0" in value["disk"]
        or Path(value["disk"]).parent != STORAGE
        or not re.fullmatch(r"itr-[a-f0-9]{32}\.qcow2", Path(value["disk"]).name)
        or str(Path(value["disk"])) != value["disk"] or ".." in Path(value["disk"]).parts
    ):
        raise RunError("operator_tail_private_profile_target_invalid")
    return Scope(**{key: value[key] for key in Scope.__dataclass_fields__})
PLAN = "operator-tail-plan.json"
INTENT = "operator-tail-intent.json"
PROGRESS = "operator-tail-progress.json"
RECEIPT = "operator-tail-receipt.json"
ASSUMPTIONS = [
    "operator authorizes only these current objects on this trusted native host",
    "owning UID and endpoint daemon are cooperative; no adversarial same-UID writer",
    "managed workers and their tools do not detach/escape recorded sessions",
    "private inode is non-exported; explicit endpoint views are authoritative",
    "scope is current self namespaces and fixed endpoint, not global host absence",
    "old DESTROY remains unsealed; Git/logs are not execution attestation",
    "preexisting portal exception is cooperative nonrun provenance, not child executable authentication",
]


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def controller_sources():
    """Bind the local helper package, a conservative transitive-code superset.

    This includes comparison helpers reached through imported functions, not
    just direct imports. It measures current source, never historical execution.
    """
    root = Path(__file__).parent
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*.py"))
    }


def journal(store):
    s = scope()
    RUN, UID, CREATE, DESTROY = s.run, s.uid, s.create, s.destroy
    DOMAIN, DOMAIN_NAME, DISK, DISK_ID = s.domain, s.domain_name, s.disk, (s.device, s.inode)
    NETWORK, NETWORK_NAME, BOOT = s.network, s.network_name, s.boot
    raw = read_file(store.directory(RUN) / "manifest.json", 4 * 1024 * 1024)
    data = strict_json(raw)
    if store.load(RUN) != data:  # Ownership/schema, and detect a read race.
        raise RunError("operator_tail_original_journal_changed")
    ops = data.get("operations", [])
    if (
        data.get("id") != RUN or data.get("uid") != UID or os.getuid() != UID
        or data.get("backend") != "kvm" or data.get("mode") != "supervised"
        or data.get("status") != "cleaning" or owned.KEY in data
        or data.get("mutation_protocol") != "sealed-v1"
        or data.get("admission_protocol") != admission.PROTOCOL
        or data.get("context", {}).get("libvirt") != "qemu:///system"
        or len(ops) != 2 or ops[0].get("action") != "create"
        or ops[0].get("id") != CREATE or ops[0].get("completion") != CREATE
        or ops[1].get("action") != "destroy" or ops[1].get("id") != DESTROY
        or "completion" in ops[1] or len(data.get("workers", [])) != 5
        or len(data.get("guests", [])) != 1
    ):
        raise RunError("operator_tail_original_shape_changed")
    guest = data["guests"][0]
    disks = guest.get("disks", [])
    if (
        guest.get("id") != DOMAIN or guest.get("name") != DOMAIN_NAME
        or guest.get("disk") is not None or len(disks) != 1
        or disks[0].get("path") != DISK
        or (disks[0].get("device"), disks[0].get("inode")) != DISK_ID
        or data.get("network", {}).get("id") != NETWORK
        or data["network"].get("name") != NETWORK_NAME
    ):
        raise RunError("operator_tail_targets_changed")
    workers = data["workers"]
    seen = set()
    for worker in workers:
        if (
            set(worker) != {"pid", "start", "boot"} or worker["boot"] != BOOT
            or type(worker["pid"]) is not int or worker["pid"] <= 1
            or not isinstance(worker["start"], str) or not worker["start"].isdigit()
            or (worker["pid"], worker["start"]) in seen
        ):
            raise RunError("operator_tail_worker_record_invalid")
        seen.add((worker["pid"], worker["start"]))
    if any(op.get("worker") not in workers for op in ops):
        raise RunError("operator_tail_operation_worker_changed")
    return data, hashlib.sha256(raw).hexdigest()


def gate_closed(store):
    RUN = scope().run
    gate = strict_json(read_file(store.directory(RUN) / "admission.json", 4096))
    if admission.validate_gate(gate, RUN)["state"] != "closed":
        raise RunError("operator_tail_admission_not_closed")


def portal_executable(proc_fd):
    """Verify the parent's readable protected executable, never the child's."""
    expected = PORTAL_EXECUTABLE
    if os.readlink("exe", dir_fd=proc_fd) != expected:
        raise RunError("operator_tail_portal_parent_executable_unknown")
    with contextlib.ExitStack() as stack:
        actual = os.open("exe", os.O_RDONLY | os.O_CLOEXEC, dir_fd=proc_fd)
        stack.callback(os.close, actual)
        directory = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, directory)
        for part in ("", *Path(expected).parent.parts[1:]):
            if part:
                directory = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
                stack.callback(os.close, directory)
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RunError("operator_tail_portal_parent_executable_unprotected")
        named = os.open(Path(expected).name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=directory)
        stack.callback(os.close, named)
        info = os.fstat(actual)
        after = os.fstat(named)
        def identity(value):
            return [value.st_dev, value.st_ino, value.st_uid, value.st_mode,
                    value.st_size, value.st_mtime_ns, value.st_ctime_ns]
        if (
            identity(info) != identity(after) or not stat.S_ISREG(info.st_mode)
            or info.st_uid != 0 or info.st_mode & 0o022 or not info.st_mode & 0o111
            or info.st_mode & 0o6000 or os.readlink("exe", dir_fd=proc_fd) != expected
        ):
            raise RunError("operator_tail_portal_parent_executable_changed")
        return {"path": expected, "identity": identity(info)}


def proc_item(pid, *, require_absent=False, inspect_executable=False):
    """Pin /proc directory; re-read birth/session/UID around cmdline reads."""
    UID = scope().uid
    try:
        fd = os.open("/proc/" + str(pid), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        # A recorded leader must be absent regardless of its current UID,
        # credentials, birth, zombie state or readable cmdline. Do not let the
        # general owning-UID filter turn foreign-UID PID reuse into absence.
        if require_absent:
            raise RunError("operator_tail_old_worker_present_or_pid_reused")
        def read(name):
            child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
            with os.fdopen(child, "rb") as stream:
                value = stream.read(1024 * 1024 + 1)
            if len(value) > 1024 * 1024:
                raise RunError("operator_tail_proc_oversized")
            return value
        before = os.fstat(fd)
        status_before = read("status")
        uid_lines = [line.split()[1:] for line in status_before.splitlines() if line.startswith(b"Uid:")]
        if (
            len(uid_lines) != 1 or len(uid_lines[0]) != 4
            or any(not value.isdigit() for value in uid_lines[0])
        ):
            raise RunError("operator_tail_proc_uid_unavailable")
        uids = [int(value) for value in uid_lines[0]]
        if uids == [UID] * 4 and before.st_uid != UID:
            raise RunError("operator_tail_proc_uid_or_visibility_ambiguous")
        first = read("stat")
        cmd = read("cmdline") if UID in uids else b""
        executable = None
        if inspect_executable:
            if uids != [UID] * 4 or before.st_uid != UID:
                raise RunError("operator_tail_portal_parent_credentials_unknown")
            executable = portal_executable(fd)
        second = read("stat")
        if UID in uids and read("cmdline") != cmd:
            raise RunError("operator_tail_proc_command_changed")
        status_after = read("status")
        if uid_lines != [line.split()[1:] for line in status_after.splitlines() if line.startswith(b"Uid:")]:
            raise RunError("operator_tail_proc_uid_changed")
        after = os.fstat(fd)
        entry = os.stat("/proc/" + str(pid), follow_symlinks=False)
        def parse(raw):
            text = raw.decode()
            head, fields = text.rsplit(")", 1)
            if int(head.split("(", 1)[0]) != pid:
                raise RunError("operator_tail_proc_pid_mismatch")
            fields = fields.split()
            if (
                not fields[19].isdigit() or int(fields[19]) < 0
                or any(int(fields[index]) < 0 for index in (1, 2, 3))
                or (UID in uids and (int(fields[19]) == 0 or int(fields[3]) == 0))
            ):
                raise RunError("operator_tail_proc_birth_or_session_invalid")
            return {"pid": pid, "uid": before.st_uid, "start": fields[19],
                    "parent": int(fields[1]), "group": int(fields[2]),
                    "session": int(fields[3]), "zombie": fields[0] == "Z"}
        item = parse(first)
        if (
            item != parse(second) or owned.pair(before) != owned.pair(entry)
            or owned.pair(before) != owned.pair(after)
            or before.st_uid != after.st_uid or before.st_uid != entry.st_uid
        ):
            raise RunError("operator_tail_proc_race")
        if cmd:
            if not cmd.endswith(b"\0"):
                raise RunError("operator_tail_proc_command_missing_terminator")
            # Remove the framing NUL only. Further NULs represent genuine
            # empty arguments and must survive splitting/relevance checks.
            item["argv"] = cmd[:-1].decode(errors="strict").split("\0")
        else:
            item["argv"] = []
        item["uids"] = uids
        item["proc_identity"] = [*owned.pair(before), before.st_uid]
        if executable is not None:
            item["executable"] = executable
        if UID in uids and not item["zombie"] and not any(item["argv"]):
            raise RunError("operator_tail_own_uid_process_unclassifiable")
        return item
    except (PermissionError, ValueError, IndexError, UnicodeError) as exc:
        raise RunError("operator_tail_proc_visibility_or_format") from exc
    finally:
        os.close(fd)


def worker_association(item, workers):
    return any(item.get(key) in workers for key in ("pid", "parent", "group", "session"))


def classify_portal(item, data):
    """Bounded preexisting non-run provenance, NOT child-executable attestation."""
    UID, BOOT = scope().uid, scope().boot
    workers = {worker["pid"] for worker in data["workers"]}
    earliest = min(int(worker["start"]) for worker in data["workers"])
    argv = item["argv"]
    options = {"rw", "nosuid", "nodev", "fsname=portal", "auto_unmount", "subtype=portal"}
    if (
        processes.boot_id() != BOOT or item.get("uids") != [UID, 0, 0, 0] or item["uid"] != 0
        or item["zombie"] or not 0 < int(item["start"]) < earliest
        or worker_association(item, workers)
        or item.get("group") != item["pid"] or item["session"] != item["pid"]
        or item.get("parent", 0) <= 1 or item["parent"] == item["pid"]
        or len(argv) != 5 or argv[0] not in ("fusermount3", "/usr/bin/fusermount3", "/bin/fusermount3")
        or argv[1] != "-o" or set(argv[2].split(",")) != options
        or len(argv[2].split(",")) != len(options)
        or argv[3:] != ["--", "/run/user/" + str(UID) + "/doc"]
        or relevant_client(argv)
    ):
        raise RunError("operator_tail_mixed_uid_not_preexisting_portal")
    parent = proc_item(item["parent"], inspect_executable=True)
    if (
        not parent or parent.get("uids") != [UID] * 4 or parent["uid"] != UID or parent["zombie"]
        or not 0 < int(parent["start"]) <= int(item["start"])
        or worker_association(parent, workers) or relevant_client(parent["argv"])
        or parent.get("executable", {}).get("path") != PORTAL_EXECUTABLE
    ):
        raise RunError("operator_tail_portal_parent_changed_or_unknown")
    if (
        proc_item(item["pid"]) != item
        or proc_item(item["parent"], inspect_executable=True) != parent
        or processes.boot_id() != BOOT
    ):
        raise RunError("operator_tail_portal_relationship_changed")
    return {
        "classification": "preexisting-document-portal-helper-v1", "boot": BOOT,
        "child": item, "parent": parent,
        "child_executable_authenticated": False,
        "scope": "cooperative-preexisting-nonrun-provenance-only",
    }


def quiescent(data, allowed=()):
    """Native complete owning-UID view, not a claim about escaped sessions."""
    BOOT = scope().boot
    recovery_system.complete_proc_view()
    if processes.boot_id() != BOOT:
        raise RunError("operator_tail_boot_changed")
    status = Path("/proc/self/status").read_text()
    nspid = [line.split()[1:] for line in status.splitlines() if line.startswith("NSpid:")]
    if nspid != [[str(os.getpid())]] or os.readlink("/proc/self") != str(os.getpid()):
        raise RunError("operator_tail_native_self_proc_view_required")
    own = proc_item(os.getpid())
    if not own or own["session"] != os.getsid(0) or own["uid"] != os.getuid():
        raise RunError("operator_tail_self_pid_view_changed")
    allowed = {(item["pid"], item["start"]) for item in allowed}
    allowed.add((own["pid"], own["start"]))
    workers = {worker["pid"]: worker["start"] for worker in data["workers"]}
    portals = []
    for pid in workers:
        proc_item(pid, require_absent=True)
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        item = proc_item(int(entry.name))
        if item is None:
            continue
        if item["pid"] in workers:
            raise RunError("operator_tail_old_worker_present_or_pid_reused")
        if worker_association(item, workers):
            raise RunError("operator_tail_leaderless_session_present")
        uids = item["uids"]
        if scope().uid not in uids:
            continue  # Relationships were checked before ANY credential filter.
        if uids != [scope().uid] * 4:
            portals.append(classify_portal(item, data))
            continue
        if (item["pid"], item["start"]) in allowed or item["zombie"]:
            continue
        if relevant_client(item["argv"]):
            raise RunError("operator_tail_relevant_own_uid_client_present:" + str(item["pid"]))
    for pid in workers:
        proc_item(pid, require_absent=True)
    if processes.boot_id() != BOOT:
        raise RunError("operator_tail_boot_changed")
    return sorted(portals, key=lambda value: value["child"]["pid"])


def relevant_client(argv):
    """Conservative recognizable clients/targets, not universal consumer proof."""
    s = scope()
    RUN, DISK, NETWORK, NETWORK_NAME = s.run, s.disk, s.network, s.network_name
    DOMAIN, DOMAIN_NAME = s.domain, s.domain_name
    executables = {
        "virsh", "virt-install", "virt-customize", "virt-resize", "virt-sparsify",
        "virt-sysprep", "guestfish", "guestmount", "nbdkit",
        "qemu", "qemu-kvm", "qemu-storage-daemon", "qemu-img", "qemu-io", "qemu-nbd", "kvm", "kvm-spice",
        "scenario-context", "isolated-test-run",
    }
    targets = (RUN, DISK, NETWORK, NETWORK_NAME, DOMAIN, DOMAIN_NAME)
    return any(
        # Substrings intentionally cover file=/path,..., JSON filenames,
        # --disk=path=..., libvirt UUID/name options and URI forms. False
        # positives refuse; no claim is made about opaque/unrecognizable users.
        any(target in arg for target in targets)
        or Path(arg).name in executables or Path(arg).name.startswith("qemu-system-")
        or "isolated_runs" in arg
        for arg in argv if arg
    )


class Endpoint:
    """Explicit local transport independent of the dead-supervisor capability."""

    def __init__(self, storage):
        self.storage = storage
        self.binding = {"socket": owned.socket_binding(), "view": owned.self_view(storage, pin=True)}
        self.host = owned.capability_uuid(ET.fromstring(self.raw(VIRSH + ["capabilities"])))

    def check(self):
        if self.binding != {"socket": owned.socket_binding(), "view": owned.self_view(self.storage)}:
            raise RunError("operator_tail_endpoint_namespace_storage_changed")

    def raw(self, argv):
        self.check()
        if argv[:3] != VIRSH:
            raise RunError("operator_tail_unbound_query")
        return command([*argv[:1], "--connect", owned.URI, *argv[3:]],
                       timeout=30, stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})

    def query(self, argv, *, env=None):
        # Shared scanners request LC_ALL=C; raw() always enforces that locale
        # and the explicit local URI, regardless of a caller's environment.
        if owned.capability_uuid(ET.fromstring(self.raw(VIRSH + ["capabilities"]))) != self.host:
            raise RunError("operator_tail_daemon_identity_changed")
        result = self.raw(argv)
        self.check()
        if owned.capability_uuid(ET.fromstring(self.raw(VIRSH + ["capabilities"]))) != self.host:
            raise RunError("operator_tail_daemon_identity_changed")
        return result


def pending(store, data, disk):
    RUN = scope().run
    for claim in refs.private_pending_claims(store, data["context"], RUN):
        if claim["path"] == disk["path"] or (claim["device"], claim["inode"]) == (disk["device"], disk["inode"]):
            raise RunError("operator_tail_pending_overlap")


def observe(store, data, endpoint, *, absent=False):
    """Two stable complete endpoint views, explicit storage refs, exact network."""
    s = scope()
    DOMAIN, DOMAIN_NAME, NETWORK, NETWORK_NAME = s.domain, s.domain_name, s.network, s.network_name
    disk = data["guests"][0]["disks"][0]
    pending(store, data, disk)
    def snapshot():
        observations = owned.endpoint_observations(
            None if absent else data["network"], None if absent else data["subnet"], query=endpoint.query,
        )
        target = []
        for item in observations:
            if item[0] not in ("domain", "network"):
                continue
            kind, identity, inactive, xml = item
            root = ET.fromstring(xml)
            if kind == "domain":
                if identity == DOMAIN or root.findtext("name") == DOMAIN_NAME:
                    raise RunError("operator_tail_domain_still_present")
                bridge = expected_network(data).find("bridge").get("name")
                if any(
                    node.get(key) in (NETWORK, NETWORK_NAME, bridge)
                    for node in root.findall("./devices/interface/source")
                    for key in ("network", "bridge", "dev")
                ):
                    raise RunError("operator_tail_network_still_referenced")
                # xml_evidence/source_paths can otherwise issue volume lookup
                # RPCs through their legacy implicit transport. This narrow
                # current-object profile accepts local file sources only and
                # must reject unsupported forms BEFORE entering that resolver,
                # including sources buried in backingStore definitions.
                if any(
                    key in node.attrib
                    for node in root.findall(".//source")
                    for key in ("pool", "volume", "protocol", "dev")
                ):
                    raise RunError("operator_tail_unsupported_storage_source")
                for entry in refs.xml_evidence(root, not inactive):
                    refs.reject_reference(entry["refs"], disk)
                    if any(member["format"] not in ("raw", "qcow2") for member in entry["chain"]):
                        raise RunError("operator_tail_unsupported_storage")
            elif identity == NETWORK or root.findtext("name") == NETWORK_NAME:
                if absent or identity != NETWORK or root.findtext("name") != NETWORK_NAME:
                    raise RunError("operator_tail_network_identity_or_presence_changed")
                target.append(root)
        if not absent and (len(target) != 1 or normalized_xml(target[0]) != normalized_xml(expected_network(data))):
            raise RunError("operator_tail_network_xml_changed")
        return observations
    first = snapshot()
    if first != snapshot():
        raise RunError("operator_tail_dependency_views_changed")
    return digest(first)


def original_unchanged(store, sha):
    if load_authorization(store) != scope():
        raise RunError("operator_tail_private_authorization_changed")
    RUN = scope().run
    data, current = journal(store)
    if current != sha:
        raise RunError("operator_tail_original_journal_changed")
    gate_closed(store)
    return data


def qualify(store, data, sha, endpoint, storage, *, allowed=()):
    s = scope()
    RUN, DOMAIN, DESTROY, UID = s.run, s.domain, s.destroy, s.uid
    original_unchanged(store, sha)
    portals = quiescent(data, allowed)
    disk = data["guests"][0]["disks"][0]
    if not refs.eligible_private_disk(store, data["context"], RUN, DOMAIN, disk, storage.root):
        raise RunError("operator_tail_original_private_provenance_missing")
    chain = refs.image_chain(Path(disk["path"]), before_start=True)
    if chain["members"] != refs.validated_chain(disk["image_chain"]):
        raise RunError("operator_tail_current_chain_changed")
    with storage.directory() as fd:
        info = storage.verify(disk, fd)
        if info is None or info.st_uid != UID or stat.S_IMODE(info.st_mode) != 0o600:
            raise RunError("operator_tail_current_disk_changed")
        os.fsync(fd)  # Qualify directory durability BEFORE any intent/mutation.
        file_identity = [info.st_dev, info.st_ino, info.st_uid, info.st_nlink,
                         info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    observations = observe(store, data, endpoint)
    original_unchanged(store, sha)
    if quiescent(data, allowed) != portals:
        raise RunError("operator_tail_portal_classification_changed")
    raw = read_file(store.directory(RUN) / "manifest.json", 4 * 1024 * 1024)
    if hashlib.sha256(raw).hexdigest() != sha:
        raise RunError("operator_tail_original_journal_changed")
    return {
        "profile": PROFILE, "generation": RUN, "destroy": DESTROY,
        "private_authorization_sha256": APPROVED_PROFILE_SHA256,
        "current_controller_source_sha256": controller_sources(),
        "original_manifest_sha256": sha, "operations_sha256": digest(data["operations"]),
        "original_manifest_base64": base64.b64encode(raw).decode("ascii"),
        "endpoint": endpoint.binding, "daemon_host_uuid": endpoint.host,
        "disk": disk, "file_identity": file_identity, "chain": chain,
        "network": data["network"], "subnet": data["subnet"],
        "dependencies_sha256": observations, "assumptions": ASSUMPTIONS,
        "preexisting_portal_helpers": portals,
    }


def verify_quiescence(data, plan, allowed=()):
    if quiescent(data, allowed) != plan["preexisting_portal_helpers"]:
        raise RunError("operator_tail_portal_classification_changed")


def mutate(store, data, sha, plan, endpoint, storage, allowed):
    """Child only, inherited locks and namespace pins; any failure is terminally uncertain."""
    s = scope()
    RUN, UID, NETWORK = s.run, s.uid, s.network
    if qualify(store, data, sha, endpoint, storage, allowed=allowed) != plan:
        raise RunError("operator_tail_plan_changed")
    directory = store.directory(RUN)
    disk = data["guests"][0]["disks"][0]
    atomic_json(directory / PROGRESS, {"phase": "disk-removing", "plan": digest(plan)})
    with storage.directory() as fd:
        file_fd = os.open(storage.basename(disk), os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        try:
            info = storage.verify(disk, fd)
            if (
                info is None or owned.pair(os.fstat(file_fd)) != owned.pair(info) or info.st_uid != UID
                or [info.st_dev, info.st_ino, info.st_uid, info.st_nlink,
                    info.st_size, info.st_mtime_ns, info.st_ctime_ns] != plan["file_identity"]
            ):
                raise RunError("operator_tail_unlink_entry_changed")
            endpoint.check()
            original_unchanged(store, sha)
            # Cooperative exclusive writers are essential: Linux has no
            # inode-conditional unlink. Recheck immediately before relative unlink.
            if storage.verify(disk, fd) != info:
                raise RunError("operator_tail_unlink_entry_changed")
            os.unlink(storage.basename(disk), dir_fd=fd)
            os.fsync(fd)
        finally:
            os.close(file_fd)
    atomic_json(directory / PROGRESS, {"phase": "disk-removed", "plan": digest(plan)})
    original_unchanged(store, sha)
    verify_quiescence(data, plan, allowed)
    observe(store, data, endpoint)  # Renew every network dependency after unlink.
    atomic_json(directory / PROGRESS, {"phase": "network-removing", "plan": digest(plan)})
    endpoint.query(VIRSH + ["net-destroy", NETWORK])
    atomic_json(directory / PROGRESS, {"phase": "network-removed", "plan": digest(plan)})


def gated_worker(store, data, sha, plan, endpoint, storage):
    """Parent journals exact child birth before gate; inherited flock FDs survive parent loss."""
    RUN, BOOT = scope().run, scope().boot
    gate_r, gate_w = os.pipe()
    ready_r, ready_w = os.pipe()
    parent = processes.process(os.getpid())
    child = os.fork()
    if child == 0:
        try:
            os.close(gate_w)
            os.close(ready_r)
            os.setsid()
            identity = processes.process(os.getpid())
            os.write(ready_w, (json.dumps(identity) + "\n").encode())
            os.close(ready_w)
            if os.read(gate_r, 1) != b"G":
                os._exit(125)
            os.close(gate_r)
            mutate(store, data, sha, plan, endpoint, storage, [parent, identity])
        except BaseException as exc:
            print("operator-tail worker stopped; intent retained: " + str(exc), file=sys.stderr, flush=True)
            os._exit(1)
        os._exit(0)
    os.close(gate_r)
    os.close(ready_w)
    try:
        with os.fdopen(ready_r, "rb") as stream:
            identity = strict_json(stream.readline(4096))
        actual = processes.process(child)
        if not actual or identity != actual or identity["session"] != child:
            raise RunError("operator_tail_child_birth_changed")
        atomic_json(store.directory(RUN) / INTENT, {
            "profile": PROFILE, "plan_sha256": digest(plan), "original_manifest_sha256": sha,
            "worker": {"pid": child, "start": identity["start"], "boot": BOOT},
            "parent": parent, "original_destroy_completed": False,
        })
        os.write(gate_w, b"G")
    finally:
        os.close(gate_w)
        _, status = os.waitpid(child, 0)
    if status != 0:
        raise RunError("operator_tail_worker_failed_or_uncertain_no_retry")
    worker = {"pid": child, "start": identity["start"], "boot": BOOT}
    if processes.members(worker) or processes.process(child) is not None:
        raise RunError("operator_tail_worker_session_not_gone")
    return worker


def settle(store, data, sha, plan, endpoint, storage):
    RUN, DESTROY = scope().run, scope().destroy
    worker = gated_worker(store, data, sha, plan, endpoint, storage)
    # Include the new, now-reaped worker in the race-checked full proc scan.
    # processes.members() alone is not a complete visibility/birth proof.
    retired = {**data, "workers": [*data["workers"], worker]}
    original_unchanged(store, sha)
    verify_quiescence(retired, plan)
    with storage.directory() as fd:
        if storage.verify(data["guests"][0]["disks"][0], fd) is not None:
            raise RunError("operator_tail_postcheck_disk_present")
        os.fsync(fd)
    observe(store, data, endpoint, absent=True)
    receipt = {
        "profile": PROFILE, "generation": RUN, "plan_sha256": digest(plan),
        "original_manifest_sha256": sha, "original_operations_sha256": digest(data["operations"]),
        "original_destroy": DESTROY, "original_destroy_completed": False,
        "current_objects_removed": True, "scope": "current-self-view-and-explicit-local-endpoint-only",
        "authority": "explicit-operator-consent", "worker_exited": worker,
        "preexisting_portal_helpers": plan["preexisting_portal_helpers"],
        "lease_release": "subsequent-allocator-locked-terminal-publication",
    }
    atomic_json(store.directory(RUN) / RECEIPT, receipt)
    # Manifest IS the allocator lease. No publication may precede durable
    # parent receipt and independent checks. A publication fsync error is
    # visible ambiguity, not a claim that the old lease was rolled back.
    with existing_lock(store.root / ".allocator.lock"):
        current = original_unchanged(store, sha)
        verify_quiescence(retired, plan)
        endpoint.check()
        observe(store, data, endpoint, absent=True)
        with storage.directory() as fd:
            if storage.verify(data["guests"][0]["disks"][0], fd) is not None:
                raise RunError("operator_tail_prepublication_disk_present")
        current.update(status="cleaned", guests=[], network=None)
        current["operator_tail_settlement"] = receipt
        if current["operations"] != data["operations"]:
            raise RunError("operator_tail_original_operations_changed")
        store.save(current)


@owned.generation
def run(action, *, plan_sha=None, accept_profile=None):
    store = Store.open_existing()
    token = _authorization.set(load_authorization(store))
    try:
        return _run(store, action, plan_sha=plan_sha, accept_profile=accept_profile)
    finally:
        _authorization.reset(token)


def _run(store, action, *, plan_sha=None, accept_profile=None):
    RUN = scope().run
    directory = store.directory(RUN)
    storage = Storage()
    with existing_lock(directory / ".supervisor.lock"), existing_lock(directory / ".resources.lock"), existing_lock(
        store.root / ".storage-graph.lock",
    ), storage.directory() as storage_fd:
        if any((directory / name).exists() or (directory / name).is_symlink() for name in (INTENT, PROGRESS, RECEIPT)):
            raise RunError("operator_tail_prior_attempt_requires_separate_inspection_no_retry")
        data, sha = journal(store)
        gate_closed(store)
        if not hasattr(os, "fork") or not hasattr(os, "pidfd_open"):
            raise RunError("operator_tail_native_linux_primitives_required")
        pin = os.pidfd_open(os.getpid())
        try:
            if select.select([pin], [], [], 0)[0]:
                raise RunError("operator_tail_self_pidfd_invalid")
        finally:
            os.close(pin)
        endpoint = Endpoint(storage)
        socket_fd = os.open(owned.SOCKET, os.O_PATH | os.O_NOFOLLOW)
        try:
            if owned.pair(os.fstat(socket_fd)) != endpoint.binding["socket"]["socket"]:
                raise RunError("operator_tail_socket_replaced")
            if owned.pair(os.fstat(storage_fd)) != endpoint.binding["view"]["storage"]["identity"]:
                raise RunError("operator_tail_storage_replaced")
            plan = qualify(store, data, sha, endpoint, storage)
            if action == "plan":
                atomic_json(directory / PLAN, plan)
                return digest(plan)
            if accept_profile != PROFILE or plan_sha != digest(plan):
                raise RunError("operator_tail_exact_plan_and_profile_consent_required")
            saved = strict_json(read_file(directory / PLAN, 4 * 1024 * 1024))
            if saved != plan:
                raise RunError("operator_tail_saved_plan_changed")
            settle(store, data, sha, plan, endpoint, storage)
            return "current objects settled; original DESTROY remains unsealed"
        finally:
            os.close(socket_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("plan")
    apply = commands.add_parser("apply")
    apply.add_argument("--plan", required=True)
    apply.add_argument("--accept-profile", required=True, choices=[PROFILE])
    args = parser.parse_args()
    try:
        print(run(args.action, plan_sha=getattr(args, "plan", None),
                  accept_profile=getattr(args, "accept_profile", None)))
    except (RunError, OSError, ValueError, KeyError, TypeError, ET.ParseError) as exc:
        print("operator-tail refused/uncertain; retain resources and lease: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
