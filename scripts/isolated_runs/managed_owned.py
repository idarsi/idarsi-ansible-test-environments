"""Prospective cooperative owned-resource contract, not historical recovery.

Only the original live supervisor and its gated descendants may use this
contract. Root, the endpoint daemon, tools and the owning UID are trusted.
Neither socket identity nor self namespace continuity attests a physical host.
"""

import contextlib
from contextvars import ContextVar
import functools
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import uuid
import xml.etree.ElementTree as ET

from . import processes
from .state import RunError

PROTOCOL = "managed-cache-owned-v1"
KEY = "managed_cache_owned"
SOCKET = Path("/run/libvirt/libvirt-sock")
URI = "qemu+unix:///system?socket=/run/libvirt/libvirt-sock&mode=legacy"
_scope = ContextVar("managed_owned_transport", default=None)
_pins = ContextVar("managed_owned_origin_pins", default=None)


def active():
    return _scope.get() is not None


def generation(function):
    """Keep original supervisor namespace FDs alive for its entire execution."""
    @functools.wraps(function)
    def wrapped(*args, **kwargs):
        with contextlib.ExitStack() as stack:
            token = _pins.set(stack)
            try:
                return function(*args, **kwargs)
            finally:
                _pins.reset(token)
    return wrapped


def pair(info):
    return [info.st_dev, info.st_ino]


def socket_binding():
    """0666 is normal: daemon authentication, not socket DAC, authorizes RPCs."""
    with contextlib.ExitStack() as stack:
        fd = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        stack.callback(os.close, fd)
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RunError("Unprotected endpoint filesystem root")
        parents = []
        for name in SOCKET.parts[1:-1]:
            child = os.open(name, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            stack.callback(os.close, child)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise RunError("Managed endpoint requires protected root-owned ancestors")
            parents.append(pair(info))
        info = os.stat(SOCKET.name, dir_fd=fd, follow_symlinks=False)
        if info.st_uid != 0 or not stat.S_ISSOCK(info.st_mode):
            raise RunError("Managed endpoint requires the root-owned compatibility socket")
        return {"uri": URI, "socket_path": str(SOCKET), "parents": parents, "socket": pair(info)}


def self_view(storage, *, pin=False):
    namespaces = {}
    for name in ("net", "mnt", "pid", "user"):
        fd = os.open("/proc/self/ns/" + name, os.O_RDONLY | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RunError("Self namespace identity unavailable")
            namespaces[name] = pair(info)
        finally:
            if pin:
                stack = _pins.get()
                if stack is None:
                    os.close(fd)
                    raise RunError("Managed capability requires the original live supervisor scope")
                stack.callback(os.close, fd)
            else:
                os.close(fd)
    with storage.directory() as fd:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise RunError("Managed owned storage requires its trusted single writer")
        root = {"path": str(storage.root), "identity": pair(info)}
    return {"boot": processes.boot_id(), "uid": os.getuid(), "namespaces": namespaces, "storage": root}


def capture(storage):
    """Call before allocating the generation; never synthesize on cleanup."""
    if os.getuid() == 0:
        raise RunError("Managed owned execution requires the ordinary owning UID")
    supervisor = processes.process(os.getpid())
    if not supervisor or supervisor["uid"] != os.getuid():
        raise RunError("Original supervisor identity unavailable")
    binding = {
        "protocol": PROTOCOL, "endpoint": socket_binding(),
        "view": self_view(storage, pin=True),
        "supervisor": {"pid": supervisor["pid"], "start": supervisor["start"]},
    }
    from .discovery import command, VIRSH
    capabilities = ET.fromstring(command(["virsh", "--connect", URI, "capabilities"], stdin=subprocess.DEVNULL))
    binding["daemon_host_uuid"] = capability_uuid(capabilities)
    with transport(binding, storage):
        # These RPCs also verify NETWORK support and existing noninteractive
        # authorization. Socket activation needs no systemd or daemon-PID probe.
        first = endpoint_observations()
        if first != endpoint_observations():
            raise RunError("Initial endpoint configuration changed during preflight")
    return binding


def capability_uuid(root):
    value = root.findtext("./host/uuid")
    if root.tag != "capabilities" or root.find("guest") is None or not value or str(uuid.UUID(value)) != value:
        raise RunError("Managed endpoint lacks canonical domain capability identity")
    return value


def validate(binding, storage):
    if (
        type(binding) is not dict
        or set(binding) != {"protocol", "endpoint", "view", "supervisor", "daemon_host_uuid"}
        or binding["protocol"] != PROTOCOL
        or binding["endpoint"] != socket_binding()
        or binding["view"] != self_view(storage)
    ):
        raise RunError("Managed endpoint, namespace, boot or storage binding changed")
    origin = binding["supervisor"]
    fd = os.pidfd_open(origin["pid"])
    try:
        import select
        if select.select([fd], [], [], 0)[0]:
            raise RunError("Original managed supervisor exited")
        current = processes.process(origin["pid"])
        if not current or current["start"] != origin["start"] or current["uid"] != os.getuid():
            raise RunError("Original managed supervisor identity changed")
        # No retained-run adoption: the caller must still descend from the
        # original live supervising process, not merely share its UID.
        item = processes.process(os.getpid())
        for _ in range(64):
            if not item or item["uid"] != os.getuid():
                break
            if item["pid"] == origin["pid"] and item["start"] == origin["start"]:
                return
            item = processes.process(item["parent"])
        raise RunError("Managed capability is limited to the original live execution")
    finally:
        os.close(fd)


@contextlib.contextmanager
def transport(binding, storage):
    validate(binding, storage)
    token = _scope.set((binding, storage))
    try:
        from .discovery import command, VIRSH
        if capability_uuid(ET.fromstring(command(VIRSH + ["capabilities"]))) != binding["daemon_host_uuid"]:
            raise RunError("Managed endpoint daemon capability identity changed")
        yield
    finally:
        _scope.reset(token)


def command_binding(argv):
    """Every imported discovery.command shares this process-local RPC scope."""
    scope = _scope.get()
    if scope is None:
        return argv
    binding, storage = scope
    validate(binding, storage)
    if argv and argv[0] in ("virsh", "virt-install"):
        if len(argv) < 3 or argv[1:3] != ["--connect", "qemu:///system"]:
            raise RunError("Unbound secondary libvirt command refused")
        if argv[0] == "virt-install" or (len(argv) > 3 and argv[3] in {
            "net-create", "net-destroy", "define", "start", "shutdown", "destroy", "undefine",
        }):
            from .discovery import command, VIRSH
            if capability_uuid(ET.fromstring(command(VIRSH + ["capabilities"]))) != binding["daemon_host_uuid"]:
                raise RunError("Managed endpoint daemon identity changed before mutation")
        return [argv[0], "--connect", URI, *argv[3:]]
    return argv


def backend_scope(function):
    @functools.wraps(function)
    def wrapped(self, *args, **kwargs):
        if KEY not in self.data:
            return function(self, *args, **kwargs)
        binding = self.data[KEY]
        from . import admission
        if (
            self.data.get("mode") != "supervised" or self.data["backend"] != "kvm"
            or self.data.get("mutation_protocol") != "sealed-v1"
            or self.data.get("admission_protocol") != admission.PROTOCOL
        ):
            raise RunError("Invalid prospective managed-owned generation")
        with transport(binding, self.storage):
            return function(self, *args, **kwargs)
    return wrapped


def inventory(query, *, network):
    from .discovery import VIRSH
    verb = "net-list" if network else "list"
    result = []
    for flags in (["--all"], [], ["--all", "--persistent"]):
        values = query(VIRSH + [verb, *flags, "--uuid"]).splitlines()
        if len(set(values)) != len(values) or any(str(uuid.UUID(value)) != value for value in values):
            raise RunError("Malformed managed endpoint UUID inventory")
        result.append(set(values))
    all_ids, active, persistent = result
    if active | persistent != all_ids:
        raise RunError("Incomplete or changing managed endpoint inventory")
    return all_ids, active, persistent


def classify_network(root, owned_subnet=None):
    """Closed endpoint-only profile, independently of attached domain inventory.

    Ordinary libvirt-managed isolated/NAT/route/open bridges and unrelated
    address-only routes are supported. Explicit device forwarding, existing
    bridge/macvtap/OVS attachment and opaque extensions need kernel alias
    knowledge and therefore cannot authorize this cleanup.
    """
    allowed = {
        "network": {"name", "uuid", "bridge", "mac", "forward", "domain", "mtu", "dns", "ip", "route"},
        "forward": {"nat"}, "nat": {"port"}, "ip": {"dhcp", "tftp"},
        "dhcp": {"range", "host", "bootp"}, "range": {"lease"},
    }
    for node in root.iter():
        if any("}" in key for key in node.attrib):
            raise RunError("Opaque endpoint network attribute")
        if node.tag not in allowed and node.tag not in {
            "name", "uuid", "bridge", "mac", "domain", "mtu", "dns", "port",
            "route", "tftp", "host", "bootp", "lease",
        }:
            raise RunError("Opaque endpoint network extension")
        if any(child.tag not in allowed.get(node.tag, set()) for child in node):
            raise RunError("Unsupported endpoint network definition")
    bridges, forwards = root.findall("bridge"), root.findall("forward")
    if (
        len(bridges) != 1 or not bridges[0].get("name")
        or set(bridges[0].attrib) - {"name", "stp", "delay"}
        or len(forwards) > 1
        or any(set(node.attrib) != {"mode"} or node.get("mode") not in ("nat", "route", "open") for node in forwards)
        or any(node.get("mode") != "nat" and len(node) for node in forwards)
    ):
        raise RunError("Endpoint network requires kernel alias knowledge")
    target = ipaddress.ip_network(owned_subnet) if owned_subnet is not None else None
    for node in root.findall("route"):
        if (
            set(node.attrib) - {"family", "address", "prefix", "netmask", "gateway", "metric"}
            or not node.get("address") or not node.get("gateway")
            or bool(node.get("prefix")) == bool(node.get("netmask"))
        ):
            raise RunError("Unresolvable endpoint network route")
        network = ipaddress.ip_network(node.get("address") + "/" + (node.get("prefix") or node.get("netmask")), strict=False)
        gateway = ipaddress.ip_address(node.get("gateway"))
        if (
            gateway.version != network.version
            or node.get("family", "ipv4") != ("ipv4" if network.version == 4 else "ipv6")
            or (target is not None and (network.overlaps(target) or gateway in target))
        ):
            raise RunError("Endpoint route references owned network or has ambiguous family")


def dangling_literal(interface, reference, *, inactive, active, state):
    """Only a shut-off persistent domain's plain OTHER literal network name.

    This is a daemon network-name reference, not a host interface/alias. It
    neither proves the old network valid nor grants old-resource cleanup.
    """
    if (
        not inactive or active or state != "shut off"
        or not isinstance(reference, str)
        or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,126}", reference)
        or interface.attrib != {"type": "network"}
        or len(interface.findall("source")) != 1
        or (interface.text or "").strip()
    ):
        return False
    try:
        uuid.UUID(reference)
    except ValueError:
        pass
    else:
        return False  # UUID-looking strings are not a disjoint-name proof.
    source = interface.find("source")
    if source.attrib != {"network": reference} or list(source) or (source.text or "").strip():
        return False
    allowed = {
        "source": {"network"}, "mac": {"address"}, "model": {"type"},
        "address": {"type", "domain", "bus", "slot", "function", "multifunction"},
        "alias": {"name"}, "target": {"dev"}, "link": {"state"},
        "boot": {"order", "loadparm"}, "rom": {"bar", "file", "enabled"}, "mtu": {"size"},
    }
    return all(
        child.tag in allowed and not set(child.attrib) - allowed[child.tag] and not list(child)
        and not (child.text or "").strip() and not (child.tail or "").strip()
        for child in interface
    )


def endpoint_unused(intent, subnet):
    """Endpoint-scoped dependencies only; no kernel aliases or host absence."""
    return endpoint_observations(intent, subnet)


def endpoint_observations(intent=None, subnet=None):
    """Shared closed-profile preflight and target-specific teardown scanner."""
    from .discovery import command, VIRSH
    from .network_references import owned_bridge
    nets = inventory(command, network=True)
    domains = inventory(command, network=False)
    if intent is not None and (intent["id"] not in nets[1] or intent["id"] in nets[2]):
        raise RunError("Owned endpoint network must be active and transient")
    roots, aliases, observations = {}, {}, []
    for identity in sorted(nets[0]):
        for inactive in (False, True):
            if identity not in nets[2 if inactive else 1]:
                continue
            xml = command(VIRSH + ["net-dumpxml", identity] + (["--inactive"] if inactive else []))
            root = ET.fromstring(xml)
            name = root.findtext("name")
            if (
                root.tag != "network" or len(root.findall("uuid")) != 1 or root.findtext("uuid") != identity
                or len(root.findall("name")) != 1 or not name
            ):
                raise RunError("Ambiguous endpoint network identity")
            for alias in (name, identity):
                if alias in aliases and aliases[alias] != identity:
                    raise RunError("Ambiguous endpoint network alias")
                aliases[alias] = identity
            roots.setdefault(identity, []).append(root)
            observations.append(("network", identity, inactive, xml))
    owned = roots[intent["id"]][0] if intent is not None else None
    bridge = owned_bridge(owned, intent, subnet) if owned is not None else None
    # A network can consume a host device without any attached domain. Classify
    # BOTH its active and persistent definitions before considering domains.
    for group in roots.values():
        for definition in group:
            classify_network(definition, subnet)
    if owned is not None and any(node.tag not in {
        "network", "name", "uuid", "bridge", "mac", "forward", "nat", "port",
        "domain", "ip", "dhcp", "range",
    } for node in owned.iter()):
        raise RunError("Unsupported owned endpoint network configuration")
    if bridge is not None and any(
        node.get("name") == bridge for identity, group in roots.items()
        if identity != intent["id"] for root in group for node in root.findall("bridge")
    ):
        raise RunError("Owned endpoint bridge is shared by another network")
    if intent is not None and any(root.findtext("name") == intent["name"] for identity, group in roots.items()
           if identity != intent["id"] for root in group):
        raise RunError("Owned endpoint network name was replaced")
    for identity in sorted(domains[0]):
        state = None
        if identity not in domains[1]:
            state = command(VIRSH + ["domstate", identity], env={**os.environ, "LC_ALL": "C"})
            observations.append(("state", identity, state))
        for inactive in (False, True):
            if identity not in domains[2 if inactive else 1]:
                continue
            xml = command(VIRSH + ["dumpxml", identity] + (["--inactive"] if inactive else []))
            root = ET.fromstring(xml)
            if (
                root.tag != "domain" or len(root.findall("uuid")) != 1 or root.findtext("uuid") != identity
                or len(root.findall("devices")) != 1 or root.find("./devices/hostdev") is not None
                or any("}" in node.tag for node in root.iter())
                or any("}" in key for node in root.iter() for key in node.attrib)
            ):
                raise RunError("Opaque or changed endpoint domain XML")
            for interface in root.findall("./devices/interface"):
                source = interface.findall("source")
                if interface.get("type") == "user" and not source and interface.find("actual") is None:
                    continue
                if interface.get("type") != "network" or len(source) != 1:
                    raise RunError("Endpoint attachment requires kernel alias knowledge")
                node = source[0]
                reference = node.get("network")
                if intent is not None and reference in (intent["name"], intent["id"], bridge):
                    raise RunError("Owned endpoint network is referenced")
                if not reference or set(node.attrib) - {"network", "bridge", "portid", "portgroup"}:
                    raise RunError("Unresolvable endpoint network reference")
                if reference not in aliases:
                    if dangling_literal(
                        interface, reference, inactive=inactive,
                        active=identity in domains[1], state=state,
                    ):
                        continue
                    raise RunError("Unresolvable endpoint network reference")
                resolved = aliases[reference]
                if intent is not None and resolved == intent["id"]:
                    raise RunError("Owned endpoint network is referenced")
                other = roots[resolved]
                for definition in other:
                    bridges = definition.findall("bridge")
                    if bridge is not None and bridges[0].get("name") == bridge:
                        raise RunError("Ambiguous or shared endpoint bridge")
                expected = {definition.find("bridge").get("name") for definition in other}
                if len(expected) != 1 or None in expected or (node.get("bridge") and node.get("bridge") not in expected):
                    raise RunError("Ambiguous endpoint resolved bridge")
                if list(node) or interface.find("actual") is not None:
                    raise RunError("Unsupported resolved endpoint attachment")
            observations.append(("domain", identity, inactive, xml))
    if nets != inventory(command, network=True) or domains != inventory(command, network=False):
        raise RunError("Endpoint inventory changed during observation")
    return observations
