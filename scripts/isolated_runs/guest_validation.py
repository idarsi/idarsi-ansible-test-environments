"""Existing-generation KVM target proof. No allocation or mutation authority."""

import argparse
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
from typing import BinaryIO
import uuid

from . import admission, context
from .backends import Backend, kvm_instance
from .discovery import VIRSH, command, libvirt_networks
from .network_references import InterfaceReferences, owned_bridge
from .readonly import canonical, directory, read_file, read_molecule_state, strict_json
from .state import RunError, Store, existing_lock

SCHEMA = "idarsi.scenario-context/guest-validation-v1"
INPUT_LIMIT = 16 * 1024
STATE_LIMIT = 4 * 1024 * 1024


class ExistingStore(Store):
    """Use the existing Store layout with bounded, strict private JSON reads."""

    def load(self, run_id: str) -> dict:
        data = strict_json(read_file(self.directory(run_id) / "manifest.json", STATE_LIMIT))
        if (
            not isinstance(data, dict) or data.get("version") != 1
            or data.get("uid") != os.getuid() or data.get("id") != run_id
        ):
            raise RunError("Invalid existing manifest")
        return data


def connection(stream: BinaryIO) -> dict:
    value = stream.read(INPUT_LIMIT + 1)
    if len(value) > INPUT_LIMIT:
        raise RunError("Oversized guest connection")
    data = strict_json(value)
    if not isinstance(data, dict) or set(data) != {"address", "port", "user", "identity_file"}:
        raise RunError("Invalid guest connection fields")
    if (
        type(data["port"]) is not int or data["port"] != 22
        or not all(isinstance(data[key], str) and data[key] for key in ("address", "user", "identity_file"))
        or str(ipaddress.ip_address(data["address"])) != data["address"]
    ):
        raise RunError("Invalid guest connection values")
    if str(canonical(Path(data["identity_file"]))) != data["identity_file"]:
        raise RunError("Noncanonical key spelling")
    return data


def normalized_config(config: dict, ephemeral: Path) -> dict:
    """Rebind only the bridge's recorded ephemeral prefix, not source semantics."""
    old = config["_idarsi_effective_ephemeral"]
    if not isinstance(old, str) or not Path(old).is_absolute() or old == "/":
        raise RunError("Invalid recorded effective ephemeral")

    def normalize(value):
        if isinstance(value, dict):
            return {key: normalize(item) for key, item in value.items()}
        if isinstance(value, list):
            return [normalize(item) for item in value]
        if isinstance(value, str) and (value == old or value.startswith(old + "/")):
            return str(ephemeral) + value[len(old):]
        return value

    return normalize(config)


def binding(data: dict, args: argparse.Namespace) -> None:
    for field, expected in (
        ("role", str(args.role)), ("scenario", args.scenario), ("backend", "kvm"),
        ("status", "running"),
    ):
        if data.get(field) != expected:
            raise RunError("Existing generation identity mismatch")
    if data.get("storage_probe") or not isinstance(data.get("config"), dict):
        raise RunError("Incomplete generation")
    operations = data.get("operations")
    if not isinstance(operations, list) or not operations or operations[-1].get("action") != "create":
        raise RunError("No completed create")
    context.require_completed(data, quiescent=False)
    if data["mode"] == "direct":
        if data.get("context_publication") != "published" or not data.get("instances_ready"):
            raise RunError("Unpublished direct instance mapping")
    elif (
        data["mode"] != "supervised" or data.get("mutation_protocol") != "sealed-v1"
        or data.get("admission_protocol") != admission.PROTOCOL
    ):
        raise RunError("Unsupported generation shape")


def observations(backend: Backend, guest: dict, address: str) -> None:
    """Only fresh read-only native observations; no SSH or peer-key attestation."""
    data = backend.data
    if data["context"].get("libvirt") != "qemu:///system":
        raise RunError("Unsupported backend context")
    for disk in backend.disks(guest):
        if backend.verify_disk(disk) is None:
            raise RunError("Missing owned disk")
    root = backend.owned_domain(guest)
    if (
        root is None or root.tag != "domain" or len(root.findall("uuid")) != 1
        or root.findtext("uuid") != guest["id"] or len(root.findall("name")) != 1
        or len(root.findall("description")) != 1 or len(root.findall("devices")) != 1
    ):
        raise RunError("Incomplete owned domain")
    if command(VIRSH + ["domstate", guest["id"]], env={**os.environ, "LC_ALL": "C"}) != "running":
        raise RunError("Guest is not running")
    networks = libvirt_networks()
    intent = data["network"]
    matches = [net for net in networks if (
        net.findtext("uuid") == intent["id"] or net.findtext("name") == intent["name"]
    )]
    if len(matches) != 1:
        raise RunError("Missing or replaced owned network")
    bridge = owned_bridge(matches[0], intent, data["subnet"])
    active = command(VIRSH + ["net-list", "--uuid"]).splitlines()
    if (
        len(active) != len(set(active)) or any(str(uuid.UUID(item)) != item for item in active)
        or intent["id"] not in active
    ):
        raise RunError("Owned network is not active")
    interfaces = root.findall("./devices/interface")
    if len(interfaces) != 1 or interfaces[0].get("type") != "network":
        raise RunError("Unexpected guest interfaces")
    interface = interfaces[0]
    sources = interface.findall("source")
    if (
        len(sources) != 1 or sources[0].get("network") != intent["name"]
        or sources[0].get("bridge") != bridge
        or set(sources[0].attrib) - {"network", "bridge", "portid"} or list(sources[0])
        or interface.findall("actual") or interface.findall("virtualport")
        or any(link.get("state") != "up" for link in interface.findall("link"))
    ):
        raise RunError("Guest live interface is not the owned network")
    links = InterfaceReferences(bridge, intent, networks)
    links.load_links()
    ordinary = links.links[bridge]
    # Keep ordinary cleanup snapshots unchanged. Only this target proof needs
    # detailed linkinfo, and it must describe the same fresh kernel identity.
    details = strict_json(command(["ip", "-d", "-j", "link", "show", "dev", bridge]))
    if not isinstance(details, list) or len(details) != 1 or not isinstance(details[0], dict):
        raise RunError("Owned bridge observation is incomplete")
    detailed = details[0]
    if (
        ordinary.get("ifname") != bridge
        or not isinstance(ordinary.get("address"), str)
        or not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", ordinary["address"])
        or detailed.get("ifname") != bridge
        or type(detailed.get("ifindex")) is not int
        or detailed["ifindex"] != ordinary["ifindex"]
        or detailed.get("address") != ordinary["address"]
        or not isinstance(detailed.get("linkinfo"), dict)
        or detailed["linkinfo"].get("info_kind") != "bridge"
    ):
        raise RunError("Owned bridge observation is incomplete")
    target = ipaddress.ip_address(address)
    if target.is_loopback or target.is_unspecified or target.is_multicast:
        raise RunError("Unsafe guest address")
    addresses = strict_json(command(["ip", "-j", "address", "show"]))
    if not isinstance(addresses, list) or not addresses:
        raise RunError("Incomplete controller address discovery")
    for item in addresses:
        if not isinstance(item, dict) or not isinstance(item.get("addr_info"), list):
            raise RunError("Incomplete controller address discovery")
        for assigned in item["addr_info"]:
            if not isinstance(assigned, dict) or assigned.get("family") not in ("inet", "inet6"):
                raise RunError("Incomplete controller address discovery")
            local = ipaddress.ip_address(assigned["local"])
            if local == target:
                raise RunError("Guest address belongs to controller")


def validate(args: argparse.Namespace, supplied: dict, store: Store) -> dict:
    """Lock an existing context before asking installed Molecule for its config."""
    args.role = canonical(Path(args.role))
    directory(args.role)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", args.scenario):
        raise RunError("Invalid scenario")
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,62}", args.platform):
        raise RunError("Invalid platform")
    ephemeral = directory(Path(os.environ.get("MOLECULE_EPHEMERAL_DIRECTORY", "")))
    directory(ephemeral / "inventory")
    read_molecule_state(ephemeral / "state.yml", STATE_LIMIT)
    directory(store.root, private=True)
    markers = any(key == "IDARSI_RUN_ID" or key.startswith("IDARSI_HANDOFF") for key in os.environ)
    result = {
        "role": str(args.role), "scenario": args.scenario, "backend": "kvm",
        "ephemeral_directory": str(ephemeral),
    }
    with contextlib.ExitStack() as stack:
        if markers:
            if (
                os.environ.get("IDARSI_HANDOFF") != "v1" or not os.environ.get("IDARSI_RUN_ID")
                or any(key.startswith("IDARSI_HANDOFF") and key != "IDARSI_HANDOFF" for key in os.environ)
            ):
                raise RunError("Partial supervised handoff")
            run_id = os.environ["IDARSI_RUN_ID"]
            if store.ephemeral(run_id) != ephemeral:
                raise RunError("Supervised ephemeral mismatch")
        else:
            path, identity = context.existing_pointer_path(store, result)
            directory(path.parent, private=True)
            stack.enter_context(existing_lock(path.with_suffix(".lock")))
            pointer = strict_json(read_file(path, INPUT_LIMIT))
            if not isinstance(pointer, dict) or set(pointer) != {"identity", "generation"} or pointer["identity"] != identity:
                raise RunError("Invalid existing direct pointer")
            run_id = pointer["generation"]
        stack.enter_context(existing_lock(store.directory(run_id) / ".resources.lock"))
        data = store.load(run_id)
        if markers != (data.get("mode") == "supervised"):
            raise RunError("Context mode mismatch")
        binding(data, args)
        if not markers and (
            data.get("direct_identity") != identity
            or data.get("direct_context", {}).get("generation") != run_id
            or any(data["direct_context"].get(key) != value for key, value in result.items())
        ):
            raise RunError("Direct pointer generation mismatch")
        if markers:
            admission.validate_existing(store, run_id, {
                "id": run_id, "role": str(args.role), "scenario": args.scenario,
                "backend": "kvm", "ephemeral": str(ephemeral),
            })
        from .existing_config import parse_existing_configuration

        config = parse_existing_configuration(args.role, args.scenario, dict(os.environ), ephemeral)
        resolved, config = context.resolved(args, store, existing_config=config)
        if resolved["mode"] != ("supervised" if markers else "direct"):
            raise RunError("Effective context mode mismatch")
        if config != normalized_config(data["config"], ephemeral):
            raise RunError("Current effective configuration changed")
        if markers:
            stack.enter_context(existing_lock(store.directory(run_id) / ".admission.lock"))
            control = admission.validate_gate(strict_json(read_file(
                store.directory(run_id) / "admission.json", INPUT_LIMIT,
            )), run_id)
            if control["state"] != "open":
                raise RunError("Supervised admission is closed")
        platforms = config["platforms"]
        if len([item for item in platforms if item["name"] == args.platform]) != 1:
            raise RunError("Unknown platform")
        guests = data["guests"]
        if (
            not isinstance(guests, list) or len(guests) != len(platforms)
            or [guest["logical"] for guest in guests] != [item["name"] for item in platforms]
            or len({guest["name"] for guest in guests}) != len(guests)
            or len({guest["id"] for guest in guests}) != len(guests)
        ):
            raise RunError("Ambiguous guest inventory")
        for guest in guests:
            if not re.fullmatch(r"itr-[a-f0-9]{32}", guest["name"]) or str(uuid.UUID(guest["id"])) != guest["id"]:
                raise RunError("Malformed physical guest identity")
        key = store.directory(run_id) / "kvm_ed25519"
        read_file(key, INPUT_LIMIT, contents=False)
        expected = [kvm_instance(item, data["subnet"], index, key) for index, item in enumerate(platforms)]
        artifact = ephemeral / "instance_config.yml"
        canonical(artifact)
        if os.environ.get("MOLECULE_INSTANCE_CONFIG") != str(artifact):
            raise RunError("Overridden instance artifact")
        actual = strict_json(read_file(artifact, STATE_LIMIT))
        if actual != expected or any(
            not isinstance(item, dict) or set(item) != set(expected[0])
            or not all(isinstance(value, str) for value in item.values()) for item in actual
        ):
            raise RunError("Stale or overridden instance mapping")
        if not markers and data["instances_ready"] != expected:
            raise RunError("Direct create mapping changed")
        index = next(index for index, item in enumerate(platforms) if item["name"] == args.platform)
        target = expected[index]
        disks = guests[index].get("disks")
        specs = [{"name": "root"}] + platforms[index].get("data_disks", [])
        if (
            not isinstance(disks, list) or len(disks) != len(specs)
            or [disk.get("name") for disk in disks] != [spec["name"] for spec in specs]
            or any(
                disk.get("serial") != "itr-" + spec["name"]
                or type(disk.get("device")) is not int or type(disk.get("inode")) is not int
                for disk, spec in zip(disks, specs)
            )
        ):
            raise RunError("Incomplete disk ownership journal")
        if supplied != {**{key: target[key] for key in ("address", "user", "identity_file")}, "port": 22}:
            raise RunError("Effective connection mismatch")
        observations(Backend(store, data), guests[index], target["address"])
        if store.load(run_id) != data:
            raise RunError("Generation changed during validation")
    return {
        "schema": SCHEMA, "role": str(args.role), "scenario": args.scenario,
        "generation": run_id, "platform": args.platform, "backend": "kvm", "validated": True,
    }


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise RunError("Invalid validate-guest arguments")


def main(argv=None) -> int:
    try:
        parser = Parser(description=__doc__, allow_abbrev=False, add_help=False)
        parser.add_argument("--backend", required=True, choices=("kvm",))
        parser.add_argument("--role", required=True)
        parser.add_argument("--scenario", required=True)
        parser.add_argument("--platform", required=True)
        args = parser.parse_args(argv)
        supplied = connection(sys.stdin.buffer)
        result = validate(args, supplied, ExistingStore.open_existing())
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        # Never echo connection inputs, native stderr, config, manifests or keys.
        print("scenario-context: guest validation refused", file=sys.stderr)
        return 1
