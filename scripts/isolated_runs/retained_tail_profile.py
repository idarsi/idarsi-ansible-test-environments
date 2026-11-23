"""Narrow packaged Fedora teardown policy, not running-image attestation."""

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid

from . import processes, recovery_commands
from .state import RunError

PROFILE = "exact-uuid-destroy-v1"
PACKAGE = "libvirt-daemon-driver-network"
BUILD = "12.0.0-3.fc44"
SOURCE_RPM = "libvirt-12.0.0-3.fc44.src.rpm"
DAEMON = "/usr/bin/virtnetworkd"
DRIVER = "/usr/lib64/libvirt/connection-driver/libvirt_driver_network.so"
PROPERTIES = (
    "ActiveState", "SubState", "MainPID", "ExecStart", "PrivateNetwork",
    "PrivateUsers", "PrivateMounts", "NetworkNamespacePath", "RootDirectory",
    "RootImage", "JoinsNamespaceOf",
)
ASSUMPTIONS = {
    "provenance": "operator-accepted-profile-contract",
    "host_namespaces": (
        "Normal packaged Fedora/libvirt host; runtime and controller share the "
        "same host network namespace. Unreadable namespace links are not measurements."
    ),
    "historical_runtime": (
        "Packaged running daemon/driver and audited helper userspace paths are trusted; "
        "no current or historical custom network hooks or external automation can "
        "create later resources, reuse the target UUID, or perform name-based bridge cleanup."
    ),
}


def query(argv: list) -> str:
    """Only fixed package/service/version queries; never invoke a shell or virsh."""
    allowed = [
        [DAEMON, "--version"],
        ["/usr/bin/rpm", "-q", "--qf", "%{NAME}|%{VERSION}-%{RELEASE}|%{SOURCERPM}|%{FILEDIGESTALGO}", PACKAGE],
        ["/usr/bin/rpm", "-q", "--qf", "[%{FILENAMES}|%{FILEDIGESTS}\\n]", PACKAGE],
        ["/usr/bin/systemctl", "show", "virtnetworkd.service",
         "--property=" + ",".join(PROPERTIES)],
        ["/usr/sbin/ip", "-j", "link", "show"],
    ]
    virsh_read = False
    if argv[:4] == ["/usr/bin/virsh", "--readonly", "--connect", "qemu:///system"]:
        arguments = argv[4:]
        virsh_read = arguments in [
            ["net-list", "--all", "--uuid"], ["net-list", "--uuid"],
            ["net-list", "--all", "--persistent", "--uuid"],
            ["list", "--all", "--uuid"], ["list", "--uuid"],
            ["list", "--all", "--persistent", "--uuid"],
        ]
        if len(arguments) in (2, 3) and arguments[0] in ("net-dumpxml", "dumpxml", "domstate"):
            try:
                canonical = str(uuid.UUID(arguments[1])) == arguments[1]
            except ValueError:
                canonical = False
            virsh_read = canonical and arguments[0] in ("net-dumpxml", "dumpxml", "domstate") and (
                len(arguments) == 2
                or arguments[0] in ("net-dumpxml", "dumpxml") and arguments[2] == "--inactive"
            )
    if (argv not in allowed and not virsh_read) or os.geteuid() == 0:
        raise RunError("unsupported_profile_query")
    executable = recovery_commands.root_path(Path(argv[0]))
    mode = executable.stat().st_mode
    if (
        not stat.S_ISREG(mode) or mode & (stat.S_ISUID | stat.S_ISGID)
        or not os.access(executable, os.X_OK, effective_ids=True)
    ):
        raise RunError("profile_tool_untrusted")
    try:
        result = subprocess.run(
            argv, executable=str(executable), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, cwd="/",
            env=dict(recovery_commands.ENVIRONMENT), timeout=20, check=False,
        )
        if result.returncode or len(result.stdout) > 8 * 1024 * 1024:
            raise RunError("profile_query_failed")
        return result.stdout.decode("utf-8", errors="strict").strip()
    except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
        raise RunError("profile_query_failed") from exc


def read_query(argv: list, **kwargs) -> str:
    """Guard-2 adapter: no caller environment/config survives a read query."""
    if set(kwargs) - {"env"}:
        raise RunError("unsupported_profile_query")
    if argv[:3] == ["virsh", "--connect", "qemu:///system"]:
        return query(["/usr/bin/virsh", "--readonly", *argv[1:]])
    if argv == ["ip", "-j", "link", "show"]:
        return query(["/usr/sbin/ip", *argv[1:]])
    raise RunError("unsupported_profile_query")


def hooks() -> str:
    """Visible hooks contradict the assertion; denied access is NOT absence."""
    directory = Path("/etc/libvirt/hooks")
    try:
        recovery_commands.root_path(directory)
        entries = list(directory.iterdir())
    except PermissionError:
        return "unreadable-operator-assertion"
    except FileNotFoundError:
        return "currently-absent-historical-policy-asserted"
    # Refuse *any* visible content, even non-executable hooks or include trees.
    if entries:
        raise RunError("visible_hook_policy_contradiction")
    return "currently-empty-historical-policy-asserted"


def qualify() -> dict:
    """Measure supported current facts and label the two accepted assumptions."""
    path = recovery_commands.root_path(Path("/etc/os-release"))
    release = dict(
        line.split("=", 1) for line in path.read_text().splitlines()
        if line and not line.startswith("#") and "=" in line
    )
    if release.get("ID", "").strip('"') != "fedora" or release.get("VERSION_ID", "").strip('"') != "44":
        raise RunError("unsupported_teardown_platform")
    metadata = query([
        "/usr/bin/rpm", "-q", "--qf",
        "%{NAME}|%{VERSION}-%{RELEASE}|%{SOURCERPM}|%{FILEDIGESTALGO}", PACKAGE,
    ])
    if metadata != f"{PACKAGE}|{BUILD}|{SOURCE_RPM}|8":
        raise RunError("unsupported_teardown_build")
    files = {}
    for line in query([
        "/usr/bin/rpm", "-q", "--qf", "[%{FILENAMES}|%{FILEDIGESTS}\\n]", PACKAGE,
    ]).splitlines():
        filename, checksum = line.split("|", 1)
        if filename in files:
            raise RunError("profile_package_metadata_invalid")
        files[filename] = checksum
    measured = {}
    for filename in (DAEMON, DRIVER):
        target = recovery_commands.root_path(Path(filename))
        expected = files.get(filename, "")
        if (
            not re.fullmatch(r"[0-9a-f]{64}", expected)
            or not stat.S_ISREG(target.stat().st_mode)
            or hashlib.sha256(target.read_bytes()).hexdigest() != expected
        ):
            raise RunError("profile_package_digest_mismatch")
        measured[filename] = expected
    if query([DAEMON, "--version"]) not in (
        "virtnetworkd (libvirt) 12.0.0",
        "/usr/bin/virtnetworkd (libvirt) 12.0.0",
    ):
        raise RunError("unsupported_teardown_version")
    service = {}
    for line in query([
        "/usr/bin/systemctl", "show", "virtnetworkd.service",
        "--property=" + ",".join(PROPERTIES),
    ]).splitlines():
        key, value = line.split("=", 1)
        if key in service:
            raise RunError("profile_service_invalid")
        service[key] = value
    if (
        set(service) != set(PROPERTIES)
        or service["ActiveState"] != "active" or service["SubState"] != "running"
        or any(service[key] != "no" for key in ("PrivateNetwork", "PrivateUsers", "PrivateMounts"))
        or any(service[key] for key in (
            "NetworkNamespacePath", "RootDirectory", "RootImage", "JoinsNamespaceOf",
        ))
        or not re.fullmatch(r"[1-9][0-9]*", service["MainPID"])
        or "path=" + DAEMON + " ;" not in service["ExecStart"]
        or service["ExecStart"].count("path=") != 1
    ):
        raise RunError("unsupported_teardown_service")
    pid = int(service["MainPID"])
    identity = processes.process(pid)
    if not identity or identity["zombie"] or identity["uid"] != 0:
        raise RunError("daemon_identity_unproven")
    argv = (Path("/proc") / str(pid) / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    if argv not in (
        [DAEMON.encode()], [DAEMON.encode(), b"--timeout", b"120"],
        [DAEMON.encode(), b"--timeout=120"],
    ):
        raise RunError("unsupported_teardown_daemon_arguments")
    hook_observation = hooks()
    # procfs may deny or return an invalid/empty daemon link. Neither means equal.
    namespace = {"provenance": "operator-assertion", "measured_equal": False}
    try:
        pair = []
        for process in ("self", str(pid)):
            path = Path("/proc") / process / "ns/net"
            link, info = os.readlink(path), path.stat()
            if not stat.S_ISREG(info.st_mode) or link != f"net:[{info.st_ino}]":
                raise ValueError
            pair.append((info.st_dev, info.st_ino))
        if pair[0] != pair[1]:
            raise RunError("visible_namespace_policy_contradiction")
        namespace = {"provenance": "procfs-measured", "measured_equal": True, "identity": list(pair[0])}
    except (OSError, ValueError):
        pass
    if processes.process(pid) != identity:
        raise RunError("daemon_identity_changed")
    return {
        "profile": PROFILE, "platform": "fedora44", "build": BUILD,
        "source_rpm": SOURCE_RPM, "files": measured,
        "service_digest": hashlib.sha256(json.dumps(service, sort_keys=True).encode()).hexdigest(),
        "daemon": {"pid": pid, "start": identity["start"], "boot": processes.boot_id()},
        "namespace": namespace, "hooks": hook_observation,
        "assumptions": ASSUMPTIONS,
        "claim": "normal-libvirt-network-and-bridge-teardown-only",
    }
