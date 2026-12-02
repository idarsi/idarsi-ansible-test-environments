"""Sealed, generation-owned KVM power control without storage removal."""

import contextlib
import os
from pathlib import Path
import re
import shlex
import sys
import uuid
import xml.etree.ElementTree as ET

from . import admission, base_cache, managed_owned
from .backends import Backend, REPO
from .discovery import VIRSH, command, libvirt_networks
from .network_references import owned_bridge
from .processes import spawn, stop_workers
from .state import RunError, lock
from .storage_references import (
    assert_owned_domain_unused, assert_pending_unused, image_chain, validated_chain, xml_evidence,
    eligible_private_disk, private_pending_claims,
)

PROTOCOL = "owned-kvm-v1"
ACTIONS = ("guest-stop", "guest-start")


@contextlib.contextmanager
def storage_attribution(phase, owner_scope, guest_index):
    """Keep refusal authority unchanged while identifying only a finite phase."""
    try:
        yield
    except RunError as exc:
        if exc.attribution is None:
            exc.attribute_storage(phase, owner_scope, guest_index)
        raise
    except (OSError, ValueError, ET.ParseError) as exc:
        raise RunError("Managed storage validation unavailable", reason="unavailable").attribute_storage(
            phase, owner_scope, guest_index,
        ) from exc


def comparable_configuration(config: dict) -> dict:
    """Normalize only relocation of Molecule's own effective ephemeral root.

    Keep every configuration field and environment export in the comparison;
    the caller separately proves the current root's generation binding.
    """
    ephemeral = config.get("_idarsi_effective_ephemeral")
    if not isinstance(ephemeral, str) or not Path(ephemeral).is_absolute():
        return config
    def path_value(value):
        # Lexical containment only: never adopt or resolve filesystem objects.
        # Even an internally cancelling traversal may refer outside the root.
        if ".." in value.split("/"):
            return value
        if value == ephemeral or value.startswith(ephemeral + "/"):
            # Configs originate as JSON: a typed tuple cannot collide with a
            # caller's literal placeholder string or list/dict value.
            return ("idarsi.ephemeral-path/v1", value[len(ephemeral):])
        return value

    def dependency_command(value):
        # Preserve the command's spelling/quoting and every unrelated argument.
        # Only the role's explicit path arguments are relocation fields. Simple
        # quoted tokens support spaces; escapes/unsupported forms stay literal.
        token_pattern = re.compile(r"""(?:[^\s"'\\]+|"[^"\\]*"|'[^']*')+""")
        matches = list(token_pattern.finditer(value))
        position, tokens = 0, []
        for match in matches:
            if value[position:match.start()].strip():
                return value
            parsed = shlex.split(match.group(), posix=True)
            if len(parsed) != 1:
                return value
            tokens.append(parsed[0])
            position = match.end()
        if value[position:].strip():
            return value
        replacements = []
        for index, option in enumerate(tokens[:-1]):
            if option not in ("--ephemeral-directory", "--molecule-file"):
                continue
            raw, decoded = matches[index + 1].group(), tokens[index + 1]
            normalized = path_value(decoded)
            if normalized == decoded:
                continue
            if raw == decoded:
                start, end = matches[index + 1].start(), matches[index + 1].end()
            elif raw in ('"' + decoded + '"', "'" + decoded + "'"):
                start, end = matches[index + 1].start() + 1, matches[index + 1].end() - 1
            else:
                return value
            replacements.append((start, end, normalized))
        if not replacements:
            return value
        parts, position = [], 0
        for start, end, replacement in replacements:
            parts.extend((value[position:start], replacement))
            position = end
        parts.append(value[position:])
        return ("idarsi.dependency-command/v1", tuple(parts))

    def normalize(value, location=()):
        if isinstance(value, str):
            if location == ("dependency", "command"):
                return dependency_command(value)
            return path_value(value)
        if isinstance(value, list):
            return [normalize(item, location + (index,)) for index, item in enumerate(value)]
        if isinstance(value, dict):
            return {key: normalize(item, location + (key,)) for key, item in value.items()}
        return value

    return normalize(config)


def validate_intent(operation: dict) -> None:
    """Reject unsupported dispatch and malformed durable target identities."""
    for key in ("id", "domain_uuid"):
        value = operation.get(key)
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise RunError("Invalid guest-control operation identity")
    worker = operation.get("worker", {})
    if (
        operation.get("action") not in ACTIONS or operation.get("protocol") != PROTOCOL
        or not isinstance(operation.get("guest"), str) or not operation["guest"]
        or not isinstance(worker, dict)
        or set(worker) != {"pid", "start", "boot"} or type(worker["pid"]) is not int
        or worker["pid"] <= 1 or not isinstance(worker["start"], str) or not worker["start"]
        or not isinstance(worker["boot"], str) or not worker["boot"]
    ):
        raise RunError("Invalid guest-control operation intent")


def validate_operation(operation: dict, data: dict) -> None:
    """Validate a completed guest mutation, not merely its completion token."""
    validate_intent(operation)
    result = operation.get("result", {})
    expected = "shut-off" if operation["action"] == "guest-stop" else "running"
    guests = [g for g in data["config"]["platforms"] if g.get("name") == operation.get("guest")]
    recorded = [g for g in data["guests"] if g.get("logical") == operation["guest"]]
    if (
        len(guests) != 1
        or (data["guests"] and (len(recorded) != 1 or recorded[0]["id"] != operation["domain_uuid"]))
        or not isinstance(result, dict)
        or result.get("state") != expected or type(result.get("changed")) is not bool
        or result.get("operation") != operation["id"]
        or result.get("guest") != operation["guest"]
        or result.get("action") != operation["action"]
    ):
        raise RunError("Invalid completed guest-control operation")


def target(data: dict, result: dict, config: dict, logical: str) -> dict:
    """Require the original running generation and exactly one declared guest."""
    from .context import require_completed

    require_completed(data, quiescent=False)
    if (
        data["status"] != "running" or data["backend"] != "kvm"
        or comparable_configuration(data["config"]) != comparable_configuration(config)
        or (
            "_idarsi_effective_ephemeral" in config
            and config["_idarsi_effective_ephemeral"] != result["ephemeral_directory"]
        )
        or any(data[key] != result[key] for key in ("role", "scenario", "backend"))
        or not any(op["action"] == "create" for op in data["operations"])
        or any(op["action"] == "destroy" for op in data["operations"])
        or not data.get("instances_ready")
    ):
        raise RunError("Guest control requires an unchanged successfully created generation")
    configured = [p for p in config["platforms"] if p["name"] == logical]
    guests = [g for g in data["guests"] if g.get("logical") == logical]
    if len(configured) != 1 or len(guests) != 1:
        raise RunError("Guest must uniquely match configuration and generation")
    if len([item for item in data["instances_ready"] if item.get("instance") == logical]) != 1:
        raise RunError("Guest has no unique completed instance mapping")
    return guests[0]


def validate_interface(root, network: dict, bridge: str) -> None:
    """Check all supplied network-source evidence, including resolved live XML."""
    interfaces = root.findall("./devices/interface")
    if len(interfaces) != 1:
        raise RunError("Guest network attachment changed")
    interface = interfaces[0]
    sources = interface.findall("source")
    if interface.get("type") != "network" or len(sources) != 1:
        raise RunError("Guest network source is unsupported or ambiguous")

    def source(node, required: str) -> None:
        allowed = {"network": network["name"], "bridge": bridge}
        if node.get(required) != allowed[required] or len(node):
            raise RunError("Guest network source changed")
        for key, value in node.attrib.items():
            if key == "portid":
                if str(uuid.UUID(value)) != value:
                    raise RunError("Guest network port identity is invalid")
            elif key not in allowed or value != allowed[key]:
                raise RunError("Guest network source evidence is contradictory")

    source(sources[0], "network")
    actuals = interface.findall("actual")
    if len(actuals) > 1:
        raise RunError("Guest has ambiguous resolved network sources")
    if actuals:
        actual = actuals[0]
        if actual.attrib != {"type": "bridge"} or len(actual.findall("source")) != 1:
            raise RunError("Guest resolved network source is unsupported")
        if any(child.tag != "source" for child in actual):
            raise RunError("Guest resolved network evidence is unsupported")
        source(actual.find("source"), "bridge")


def inspect_domain(backend: Backend, guest: dict) -> str:
    """Validate both definitions, owned network, inodes and authorized graphs."""
    data = backend.data
    identity = guest["id"]
    if str(uuid.UUID(identity)) != identity or not re.fullmatch(r"itr-[a-f0-9]{32}", guest["name"]):
        raise RunError("Invalid owned domain identity")
    if identity not in command(VIRSH + ["list", "--all", "--persistent", "--uuid"]).splitlines():
        raise RunError("Guest control requires the existing persistent domain")
    saved = re.findall(r"^Managed save:\s+(yes|no)\s*$", command(VIRSH + ["dominfo", identity]), re.MULTILINE)
    if saved != ["no"]:
        raise RunError("Guest managed-save state is present or uncertain")
    state = command(VIRSH + ["domstate", identity])
    if state not in ("running", "shut off", "shutoff"):
        raise RunError("Unsupported guest power state")
    network = data["network"]
    matches = [root for root in libvirt_networks() if (
        root.findtext("uuid") == network["id"] or root.findtext("name") == network["name"]
    )]
    if len(matches) != 1:
        raise RunError("Owned guest network is absent or ambiguous")
    bridge = owned_bridge(matches[0], network, data["subnet"])
    disks = backend.disks(guest)
    if not disks:
        raise RunError("Guest has no authorized disks")
    with backend.storage.directory() as directory_fd:
        for disk in disks:
            if backend.storage.verify(disk, directory_fd) is None:
                raise RunError("Owned guest disk is missing")
    for inactive in (False, True):
        root = ET.fromstring(command(VIRSH + ["dumpxml", identity] + (["--inactive"] if inactive else [])))
        for field, value in (
            ("uuid", identity), ("name", guest["name"]), ("description", "idarsi-run:" + data["id"]),
        ):
            if len(root.findall(field)) != 1 or root.findtext(field) != value:
                raise RunError("Guest live/persistent ownership mismatch")
        backend.verify_attachments(guest, root)
        allowed_devices = {
            "emulator", "disk", "controller", "interface", "serial", "console",
            "input", "graphics", "video", "audio", "sound", "memballoon", "rng",
            "watchdog", "panic",
        }
        if (
            len(root.findall("devices")) != 1
            or any(node.tag not in allowed_devices for node in root.find("devices"))
            or root.find("./os/nvram") is not None
        ):
            raise RunError("Guest has unsupported storage-bearing devices")
        validate_interface(root, network, bridge)
        evidence = xml_evidence(root, state == "running" and not inactive)
        if len(evidence) != len(disks):
            raise RunError("Guest has additional storage attachments")
        for disk in disks:
            chain = validated_chain(disk["image_chain"])
            if chain[0] != {
                "path": disk["path"], "device": disk["device"],
                "inode": disk["inode"], "format": "qcow2",
            }:
                raise RunError("Guest disk chain ownership changed")
            entries = [entry for entry in evidence if entry["head"] == disk["path"]]
            if len(entries) != 1:
                raise RunError("Guest storage graph is ambiguous")
            entry = entries[0]
            if (
                entry["chain"] != chain[:len(entry["chain"])]
                or any(str(path) not in {item["path"] for item in chain} for path in entry["refs"])
                or (entry["structurally_complete"] and entry["chain"] != chain)
            ):
                raise RunError("Guest storage graph changed")
            if state != "running":
                if image_chain(Path(disk["path"]))["members"] != chain:
                    raise RunError("Inactive guest image headers changed")
            elif not inactive and not entry["complete"]:
                raise RunError("Running guest lacks complete live storage evidence")
    return "running" if state == "running" else "shut-off"


def execute(store, data: dict, operation: dict) -> dict:
    """Caller holds resources; graph lock bounds validation and exact-UUID RPC."""
    validate_intent(operation)
    return _execute(Backend(store, data), operation)


@managed_owned.backend_scope
def _execute(backend: Backend, operation: dict) -> dict:
    """Bind every inspection, secondary query and power RPC, not only deletion."""
    data, store = backend.data, backend.store
    if data["context"].get("libvirt") != "qemu:///system":
        raise RunError("Unsupported libvirt context")
    guests = [g for g in data["guests"] if g.get("logical") == operation["guest"]]
    if len(guests) != 1 or guests[0]["id"] != operation["domain_uuid"]:
        raise RunError("Guest mutation target changed")
    guest = guests[0]
    guest_index = data["guests"].index(guest)
    with lock(store.root / ".storage-graph.lock"):
        with storage_attribution("selected_domain", "selected", guest_index):
            before = inspect_domain(backend, guest)
        assert_exclusive(backend, guest)
        desired = "shut-off" if operation["action"] == "guest-stop" else "running"
        changed = before != desired
        if changed:
            binding = data.get(managed_owned.KEY, {})
            if desired == "running" and binding.get("protocol") == managed_owned.COPY_PROTOCOL:
                platforms = [p for p in data["config"]["platforms"] if p.get("name") == operation["guest"]]
                if len(platforms) != 1:
                    raise RunError("Copied image guest-start platform changed")
                managed_owned.copied_platform(data, platforms[0], backend.storage)
            if desired == "running" and binding.get("protocol") == managed_owned.IMPORT_PROTOCOL:
                platforms = [p for p in data["config"]["platforms"] if p.get("name") == operation["guest"]]
                if len(platforms) != 1:
                    raise RunError("Local-image guest-start platform binding changed")
                if managed_owned.is_import(data, platforms[0]):
                    managed_owned.verify_import(data, platforms[0], backend.storage)
                elif not platforms[0].get("_base_binding"):
                    raise RunError("Unsupported local-image guest-start source kind")
            command(VIRSH + ["destroy" if desired == "shut-off" else "start", guest["id"]], timeout=60)
        with storage_attribution("selected_domain", "selected", guest_index):
            if inspect_domain(backend, guest) != desired:
                raise RunError("Guest power transition was not confirmed")
    return {
        "action": operation["action"], "guest": operation["guest"],
        "operation": operation["id"], "changed": changed, "state": desired,
    }


def assert_exclusive(backend: Backend, guest: dict) -> None:
    """Reject pending managed claims and observable foreign disk consumers."""
    data = backend.data
    active = command(VIRSH + ["list", "--uuid"]).splitlines()
    persistent = command(VIRSH + ["list", "--all", "--persistent", "--uuid"]).splitlines()
    for disk in backend.disks(guest):
        with storage_attribution("selected_domain", "selected", data["guests"].index(guest)):
            cache_private = require_cache_private_power_target(backend, guest, disk)
        if data.get(managed_owned.KEY, {}).get("protocol") == managed_owned.COPY_PROTOCOL:
            # inspect_domain and the live transport scope already prove the
            # exact owned guest. Power control grants no unlink authority;
            # dynamic libvirt DAC may currently own the running overlay.
            if not eligible_private_disk(
                backend.store, data["context"], data["id"], guest["id"], disk, backend.storage.root,
            ):
                raise RunError("Copied import control requires original private publication")
            for claim in private_pending_claims(backend.store, data["context"], data["id"]):
                if claim["path"] == disk["path"] or (claim["device"], claim["inode"]) == (disk["device"], disk["inode"]):
                    raise RunError("Copied import control has a pending private-disk dependency")
        elif cache_private:
            for claim in private_pending_claims(backend.store, data["context"], data["id"]):
                if claim["path"] == disk["path"] or (
                    claim["device"], claim["inode"]
                ) == (disk["device"], disk["inode"]):
                    raise RunError("Cache-owned control has a pending private-disk dependency")
        else:
            assert_pending_unused(backend.store, data["context"], data["id"], disk)
        for guest_index, identity in enumerate(command(VIRSH + ["list", "--all", "--uuid"]).splitlines()):
            if identity == guest["id"]:
                continue
            with storage_attribution("foreign_domain_graph", "other", guest_index):
                live = ET.fromstring(command(VIRSH + ["dumpxml", identity])) if identity in active else None
                defined = ET.fromstring(command(VIRSH + ["dumpxml", identity, "--inactive"])) if identity in persistent else None
                if live is None and defined is None:
                    raise RunError("Foreign domain changed during guest storage discovery")
                assert_owned_domain_unused(
                    live, defined, disk, backend.store, data["context"], data["id"],
                    guest["id"], backend.storage.root,
                )


def require_cache_private_power_target(backend: Backend, guest: dict, disk: dict) -> bool:
    """Prove original cache/private publication for power only, never deletion.

    Legacy records stay on the strict resolver. Claimed but contradictory
    evidence is fatal; neither this function nor its cache lookup repairs it.
    Running overlays may have libvirt dynamic DAC ownership.
    """
    data = backend.data
    if data.get(managed_owned.KEY, {}).get("protocol") != managed_owned.PROTOCOL:
        return False
    platforms = [p for p in data["config"]["platforms"] if p.get("name") == guest.get("logical")]
    if len(platforms) != 1:
        raise RunError("Cache-owned control requires a unique platform")
    platform = platforms[0]
    binding = platform.get("_base_binding")
    managed = guest.get("managed_base")
    if "_base_binding" not in platform and "managed_base" not in guest:
        return False
    if (
        not isinstance(binding, dict) or not binding
        or not isinstance(managed, dict) or managed.get("binding") != binding
        or not isinstance(managed.get("path"), str) or not managed["path"]
    ):
        raise RunError("Cache-owned control base binding changed")
    if ("image_path" in platform) == ("install_source" in platform):
        raise RunError("Cache-owned control source kind changed")
    if "image_path" in platform:
        if managed["path"] != platform["image_path"]:
            raise RunError("Cache-owned control base binding changed")
    elif not isinstance(platform["install_source"], str) or not platform["install_source"]:
        raise RunError("Cache-owned control install source changed")
    if (
        data.get("mode") != "supervised" or data.get("backend") != "kvm"
        or data.get("status") != "running" or data.get("mutation_protocol") != "sealed-v1"
        or data.get("admission_protocol") != admission.PROTOCOL
        or data["context"].get("libvirt") != "qemu:///system"
        or not any(op.get("action") == "create" and op.get("completion") == op.get("id")
                   for op in data["operations"])
        or any(op.get("action") == "destroy" for op in data["operations"])
        or len([g for g in data["guests"] if g.get("logical") == guest.get("logical")]) != 1
        or len([item for item in data["instances_ready"]
                if item.get("instance") == guest.get("logical")]) != 1
        or backend.disks(guest) != [disk] or disk.get("name") != "root"
    ):
        raise RunError("Cache-owned control requires an unchanged created generation")
    managed_owned.validate(data[managed_owned.KEY], backend.storage)
    private = eligible_private_disk(
        backend.store, data["context"], data["id"], guest["id"], disk, backend.storage.root,
    )
    # ISO/auto platforms retain install_source in the manifest. cached_platform
    # adds image_path only to a provisioning copy. Derive path authority from
    # the verified cache binding, never from that absent field or a guest claim.
    verified_base = base_cache.BaseCache(backend.storage).verify_bound_image(
        binding, managed["path"], advance_label=False,
    )
    base_path = str(verified_base)
    if managed["path"] != base_path:
        raise RunError("Cache-owned control base binding changed")
    if not private:
        return False
    for record in (guest.get("source_chain"), disk.get("image_chain")):
        if (
            type(record) is not dict or set(record) != {"version", "complete", "provenance", "members"}
            or type(record["version"]) is not int or record["version"] != 1
            or record["complete"] is not True or record["provenance"] != "qemu-img-before-start"
        ):
            raise RunError("Cache-owned control has unsupported selected chain evidence")
    source = validated_chain(guest.get("source_chain"))
    chain = validated_chain(disk.get("image_chain"))
    if (
        len(source) != 1 or source[0]["path"] != base_path or source[0]["format"] != "qcow2"
        or chain != [{
            "path": disk["path"], "device": disk["device"], "inode": disk["inode"], "format": "qcow2",
        }] + source
    ):
        raise RunError("Cache-owned control requires the exact standalone base and root overlay")
    return True


def seal(store, run_id: str, operation: dict, outcome: dict) -> None:
    """Never seal an interrupted, substituted or failed mutation."""
    data = store.load(run_id)
    if data["operations"][-1] != operation:
        raise RunError("Guest mutation journal changed before completion")
    completed = data["operations"][-1]
    completed["result"] = outcome
    completed["completion"] = completed["id"]
    validate_operation(completed, data)
    store.save(data)


def control(args, store, result: dict, config: dict) -> dict:
    """Use existing direct workers or the admitted supervised current session."""
    from .context import pointer_path, read_private, require_completed

    if result["mode"] == "supervised":
        run_id = result["generation"]
        expected = {key: result[key] for key in ("role", "scenario", "backend")}
        expected.update(id=run_id, ephemeral=result["ephemeral_directory"])
        with lock(store.directory(run_id) / ".resources.lock"):
            with admission.mutation_boundary(store, run_id, expected) as (data, worker):
                guest = target(data, result, config, args.guest)
                operation = intent(args, guest, worker)
                data["operations"].append(operation)
                store.save(data)
            outcome = execute(store, data, operation)
            seal(store, run_id, operation, outcome)
        return dict(result, **outcome)
    path, identity = pointer_path(store, result)
    with lock(path.with_suffix(".lock")):
        pointer = read_private(path)
        if pointer["identity"] != identity:
            raise RunError("Direct context identity mismatch")
        run_id = pointer["generation"]
        result["generation"] = run_id
        with lock(store.directory(run_id) / ".supervisor.lock", blocking=False):
            stop_workers(store.load(run_id))
            with lock(store.directory(run_id) / ".resources.lock", blocking=False):
                data = store.load(run_id)
                require_completed(data)
                if data.get("mode") != "direct" or data.get("direct_identity") != identity:
                    raise RunError("Direct generation provenance mismatch")
                guest = target(data, result, config, args.guest)
                operation = intent(args, guest)
                data["operations"].append(operation)
                child = spawn(
                    store, data, [sys.executable, str(REPO / "scripts/scenario-context"),
                                  "_worker", run_id, operation["id"], args.action],
                    dict(os.environ), result["role"], operation=operation,
                )
            code = child.wait()
            stop_workers(store.load(run_id))
            with lock(store.directory(run_id) / ".resources.lock", blocking=False):
                data = store.load(run_id)
                require_completed(data)
                if code or data["operations"][-1]["id"] != operation["id"]:
                    raise RunError("Guest mutation worker failed; lease retained")
                return dict(result, **data["operations"][-1]["result"])


def intent(args, guest: dict, worker=None) -> dict:
    """Create immutable target intent before any backend mutation."""
    operation = {
        "id": str(uuid.uuid4()), "action": args.action, "protocol": PROTOCOL,
        "guest": args.guest, "domain_uuid": guest["id"],
    }
    if worker is not None:
        operation["worker"] = worker
    return operation
