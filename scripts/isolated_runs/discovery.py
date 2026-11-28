"""Strict, read-only host and backend discovery; errors never mean absence."""

import ipaddress
from contextvars import ContextVar
import json
import os
import subprocess
import time
import uuid
import xml.etree.ElementTree as ET

from .state import RunError

VIRSH = ["virsh", "--connect", "qemu:///system"]
PODMAN = ["podman", "--remote=false"]
NETWORK_ATTEMPTS = 3
NETWORK_SECONDS = 60
_deadline = ContextVar("discovery_command_deadline", default=None)


class CommandFailure(RunError):
    """Nonzero exit facts are private; absence classification must use structure."""

    def __init__(self, argv, returncode, stderr):
        self.argv = tuple(argv)
        self.returncode = returncode
        self.stderr = stderr
        super().__init__("Command failed: " + " ".join(argv[:3]) + "\n" + stderr)

    def __repr__(self):
        return "CommandFailure(returncode=" + str(self.returncode) + ")"


def command(argv: list, timeout: int = 60, *, deadline=None, **kwargs) -> str:
    """Execute without a shell and with bounded backend command duration."""
    from .managed_owned import active, command_binding
    from .state import startup_diagnostics
    trace = startup_diagnostics()

    inherited = _deadline.get()
    budget = inherited if deadline is None else deadline if inherited is None else min(deadline, inherited)
    token = _deadline.set(budget)
    try:
        if budget is not None and time.monotonic() >= budget:
            trace.deadline()
            raise RunError("Network inventory deadline exceeded; allocation not performed")
        argv = command_binding(argv)
        if budget is not None:
            remaining = budget - time.monotonic()
            if remaining <= 0:
                trace.deadline()
                raise RunError("Network inventory deadline exceeded; allocation not performed")
            timeout = min(timeout, remaining)
        if active():
            # Prospective execution requires already available noninteractive
            # authorization; never read an authentication response.
            kwargs["stdin"] = subprocess.DEVNULL
        try:
            result = subprocess.run(
                argv, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                check=False, timeout=timeout, **kwargs,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise RunError("Command unavailable or timed out: " + argv[0]) from exc
        if budget is not None and time.monotonic() >= budget:
            trace.deadline()
            raise RunError("Network inventory deadline exceeded; allocation not performed")
        if result.returncode:
            raise CommandFailure(argv, result.returncode, result.stderr)
        return result.stdout.strip()
    finally:
        _deadline.reset(token)


def podman_context() -> dict:
    """Reject rootful/remote contexts; record storage/runtime identity."""
    if os.getuid() == 0 or any(os.environ.get(key) for key in (
        "CONTAINER_HOST", "CONTAINER_CONNECTION", "DOCKER_HOST",
    )):
        raise RunError("Only local rootless Podman with no remote override is supported")
    info = json.loads(command(PODMAN + ["info", "--format", "json"]))
    if info["host"]["security"]["rootless"] is not True:
        raise RunError("Podman context is not rootless")
    return {
        "uid": os.getuid(), "graph_root": info["store"]["graphRoot"],
        "run_root": info["store"]["runRoot"],
        "network_backend": info["host"]["networkBackend"],
    }


def libvirt_networks(runner=None) -> list:
    """Whole A/dump/B passes; opaque recovery runners remain strict, not retried."""
    from .state import startup_diagnostics
    trace = startup_diagnostics()

    with trace.inventory() as report:
        deadline = time.monotonic() + NETWORK_SECONDS
        ordinary = runner is None

        def query(argv):
            report["reason"] = "other"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                report["reason"] = "deadline"
                raise RunError("Network inventory deadline exceeded; allocation not performed")
            try:
                if ordinary:
                    result = command(argv, timeout=min(60, remaining), deadline=deadline,
                                     env={**os.environ, "LC_ALL": "C", "LANG": "C"})
                else:
                    # Preserve authenticated runners' closed grammars and own timeouts.
                    # No locale/error facts can be inferred from an opaque runner.
                    result = runner(argv)
            except (RunError, OSError, subprocess.TimeoutExpired):
                if report["reason"] != "deadline":
                    report["reason"] = "command_failed"
                raise
            if time.monotonic() >= deadline:
                report["reason"] = "deadline"
                raise RunError("Network inventory deadline exceeded; allocation not performed")
            return result

        def identities():
            values = query(VIRSH + ["net-list", "--all", "--uuid"]).splitlines()
            try:
                valid = all(str(uuid.UUID(value)) == value for value in values)
            except (ValueError, AttributeError):
                valid = False
            if not valid or len(values) != len(set(values)):
                report["reason"] = "invalid_inventory"
                raise RunError("Invalid libvirt network UUID inventory")
            return set(values)

        attempts = NETWORK_ATTEMPTS if ordinary else 1
        for attempt in range(1, attempts + 1):
            report["attempt"] = attempt
            trace.emit("network_inventory_pass", attempt=attempt)
            before = identities()
            networks = []
            names = set()
            for identity in sorted(before):
                try:
                    text = query(VIRSH + ["net-dumpxml", identity])
                except CommandFailure as error:
                    if not ordinary or not network_disappeared(error, identity):
                        raise
                    if identity in identities():
                        report["reason"] = "command_failed"
                        raise  # Even the exact error is not independent absence proof.
                    if attempt < attempts:
                        trace.emit("network_inventory_retry", attempt=attempt, reason="listed_network_disappeared")
                    break  # Discard EVERY collected XML; start a fresh whole pass.
                try:
                    root = ET.fromstring(text)
                    validate_network_identity(root, identity)
                    if root.findtext("name") in names:
                        raise RunError("Duplicate libvirt network XML name")
                    names.add(root.findtext("name"))
                    libvirt_subnets(root)  # Malformed addressing is fatal even during churn.
                except (RunError, ValueError, KeyError, TypeError, ET.ParseError):
                    report["reason"] = "invalid_inventory"
                    raise
                networks.append(root)
            else:
                if identities() == before:
                    return networks
                if attempt < attempts:
                    trace.emit("network_inventory_retry", attempt=attempt, reason="identity_set_changed")
        if not ordinary:
            raise RunError("Libvirt network inventory changed under restricted runner")
        report["reason"] = "attempts_exhausted"
        raise RunError("Network inventory changed repeatedly; allocation not performed")


def network_disappeared(error, identity):
    """Only exact UUID-specific C-locale errors from our explicit local query."""
    from .managed_owned import URI

    if (error.returncode != 1 or len(error.argv) != 5
            or error.argv[0] != "virsh" or error.argv[1] != "--connect"
            or error.argv[2] not in ("qemu:///system", URI)
            or error.argv[3:] != ("net-dumpxml", identity)):
        return False
    lines = error.stderr.strip().splitlines()
    if lines and lines[0] == "error: failed to get network '" + identity + "'":
        lines = lines[1:]
    message = "error: Network not found: no network with matching uuid '" + identity + "'"
    name = " (itr-" + identity.replace("-", "")[:24] + ")"
    return lines in ([message], [message + name])


def validate_network_identity(root, identity):
    if (root.tag != "network" or len(root.findall("uuid")) != 1
            or len(root.findall("name")) != 1 or root.findtext("uuid") != identity):
        raise RunError("Libvirt network XML identity mismatch")
    for key in ("name", "uuid"):
        node = root.find(key)
        value = node.text
        if (node.attrib or len(node) or not value or value.strip() != value
                or len(value) > 255 or not all(character.isprintable() for character in value)):
            raise RunError("Invalid libvirt network XML identity")


def libvirt_subnets(root):
    """Preserve existing IPv4 occupancy semantics; malformed input is never churn."""
    networks = []
    for address in root.findall("ip"):
        if address.get("family", "ipv4") == "ipv4":
            prefix = address.get("prefix") or address.get("netmask")
            if not prefix:
                raise RunError("Libvirt IPv4 network has no prefix or netmask")
            networks.append(ipaddress.ip_network(address.attrib["address"] + "/" + prefix, strict=False))
    for route in root.findall("route"):
        if route.get("family", "ipv4") == "ipv4":
            prefix = route.get("prefix") or route.get("netmask")
            if prefix is None:
                raise RunError("Libvirt route has no prefix")
            network = ipaddress.ip_network(route.attrib["address"] + "/" + prefix, strict=False)
            if network.prefixlen:
                networks.append(network)
    return networks


def podman_networks() -> list:
    names = command(PODMAN + ["network", "ls", "--format", "{{.Name}}"]).splitlines()
    if not names:
        return []
    result = json.loads(command(PODMAN + ["network", "inspect"] + names))
    if not isinstance(result, list) or len(result) != len(names):
        raise RunError("Incomplete Podman network discovery")
    return result


def discover() -> list:
    """Scan both backends, all interfaces and all routing tables."""
    podman_context()
    networks = []
    addresses = json.loads(command(["ip", "-j", "address", "show"]))
    for interface in addresses:
        for address in interface["addr_info"]:
            if address["family"] == "inet":
                networks.append(ipaddress.ip_network(
                    "{}/{}".format(address["local"], address["prefixlen"]), strict=False,
                ))
    routes = json.loads(command(["ip", "-j", "-4", "route", "show", "table", "all"]))
    for route in routes:
        destination = route.get("dst")
        if destination in ("default", "0.0.0.0/0"):
            continue
        if not destination:
            raise RunError("Route has no destination; cannot prove subnet availability")
        networks.append(ipaddress.ip_network(destination, strict=False))
    for root in libvirt_networks():
        networks.extend(libvirt_subnets(root))
    for network in podman_networks():
        for subnet in network["subnets"]:
            networks.append(ipaddress.ip_network(subnet["subnet"], strict=False))
    return networks
