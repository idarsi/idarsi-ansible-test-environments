"""Additive, exact-UUID maintenance for a closed, empty supervised network tail.

This is separate from boot-fenced recover-destroy and never completes its old
operation. Every attempt needs current proof, including retries after intent
was cleared. The profile assumptions are operator assertions, not measurements.
"""

import copy
from contextlib import contextmanager, ExitStack
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time
import uuid
import xml.etree.ElementTree as ET

from . import admission, processes, recovery, recovery_host, recovery_system
from . import retained_tail_profile as profile
from .backends import Backend, REPO
from .discovery import VIRSH, libvirt_networks
from .network_recovery import expected_network
from .network_references import assert_network_unused
from .state import RunError, existing_lock

KEY = "retained_tail_maintenance"
PROTOCOL = "retained-tail-maintenance-v1"
FIELDS = {
    "version", "id", "uid", "backend", "context", "subnet", "status", "role",
    "scenario", "network", "guests", "workers", "config", "mode",
    "mutation_protocol", "operations", "admission_protocol", "error", KEY,
}


def controller(data: dict) -> dict:
    """Measure canonical current/next tooling; missing old annotations are explicit."""
    current = recovery._executing_context(lambda: None)
    if current["lane"] not in ("ansible-current", "ansible-next"):
        raise RunError("unsupported_retained_tail_controller")
    for name in ("retained_tail", "retained_tail_profile"):
        source = Path(sys.modules[__package__ + "." + name].__file__)
        expected = REPO / "scripts/isolated_runs" / (name + ".py")
        if source != expected or recovery.trusted_path(source) != expected:
            raise RunError("executing_module_root_mismatch")
        current["sources"][name] = hashlib.sha256(source.read_bytes()).hexdigest()
    config = data["config"]
    environment = config.get("_idarsi_effective_env")
    if (
        not isinstance(environment, dict)
        or config.get("_idarsi_effective_role") != data["role"]
        or config.get("_idarsi_effective_scenario") != data["scenario"]
        or data["context"].get("libvirt") != "qemu:///system"
    ):
        raise RunError("original_context_mismatch")
    recovery.trusted_path(Path(data["role"]))
    for action in ("create", "destroy"):
        paths = [
            config.get(section, {}).get("playbooks", {}).get(action)
            for section in ("ansible", "provisioner")
            if config.get(section, {}).get("playbooks", {}).get(action)
        ]
        if not paths:
            raise RunError("original_playbook_binding_changed")
        for value in paths:
            path = Path(value)
            if not path.is_absolute():
                path = Path(data["role"]) / "molecule" / data["scenario"] / path
            if recovery.trusted_path(path) != REPO / "molecule/managed" / (action + ".yml"):
                raise RunError("original_playbook_binding_changed")
    missing = []
    for key, expected in (
        ("IDARSI_TEST_ENVIRONMENT", current["root"]), ("VIRTUAL_ENV", current["prefix"]),
    ):
        if key not in environment:
            missing.append(key)
        elif not isinstance(environment[key], str) or environment[key] != expected:
            raise RunError("historical_controller_environment_conflicting")
        if key in os.environ and os.environ[key] != expected:
            raise RunError("unsupported_controller_override")
    if any(os.environ.get(key) for key in (
        "LIBVIRT_DEFAULT_URI", "LIBVIRT_AUTH_FILE", "CONTAINER_HOST", "CONTAINER_CONNECTION",
        "IDARSI_RUN_ID", "IDARSI_HANDOFF", "PYTHONPATH", "PYTHONHOME",
        "LD_PRELOAD", "LD_LIBRARY_PATH",
    )):
        raise RunError("unsupported_controller_override")
    return {"current": current, "missing_historical_annotations": missing,
            "namespace_policy": "operator-accepted-profile-not-init-comparison"}


def validate(data: dict, operation_id: str) -> tuple:
    """Validate the closed profile's entire additive schema and original binding."""
    recovery_host.canonical_uuid(operation_id)
    recovery_host.canonical_uuid(data["id"])
    if (
        set(data) - FIELDS or data.get("version") != 1 or data.get("uid") != os.getuid()
        or data.get("mode") != "supervised" or data.get("backend") != "kvm"
        or data.get("mutation_protocol") != "sealed-v1"
        or data.get("admission_protocol") != "session-v1"
        or data.get("status") not in ("cleaning", "cleanup_failed", "cleaned")
        or data.get("guests") != [] or type(data.get("guests")) is not list
    ):
        raise RunError("unsupported_retained_network_tail")
    history, workers = data.get("operations"), data.get("workers")
    if not isinstance(history, list) or not history or not isinstance(workers, list) or not workers:
        raise RunError("invalid_operation_journal")
    for worker in workers:
        recovery.validate_worker(worker)
    if len({(worker["boot"], worker["pid"]) for worker in workers}) != len(workers):
        raise RunError("ambiguous_worker_journal")
    record = data.get(KEY)
    original_workers, network = workers, data.get("network")
    if KEY in data:
        if (
            not isinstance(record, dict)
            or set(record) != {
                "protocol", "operation", "binding", "original_workers", "network",
                "plan", "plan_digest", "attempts", "acceptance",
            }
            or record["protocol"] != PROTOCOL or record["operation"] != operation_id
            or not isinstance(record["attempts"], list) or not record["attempts"]
            or record.get("acceptance") != acceptance_receipt()
        ):
            raise RunError("unsupported_retained_maintenance_journal")
        original_workers, network = record["original_workers"], record["network"]
        if not isinstance(original_workers, list) or not original_workers:
            raise RunError("invalid_original_workers")
        expected_workers = copy.deepcopy(original_workers)
        attempt_ids = set()
        for index, attempt in enumerate(record["attempts"]):
            if (
                not isinstance(attempt, dict)
                or set(attempt) - {"id", "phase", "worker", "plan_digest", "error", "evidence", "settlement"}
                or attempt.get("phase") not in ("intent", "resources_verified", "settlement_verified", "completed")
                or attempt.get("plan_digest") != record["plan_digest"]
                or "error" in attempt and not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", attempt["error"])
            ):
                raise RunError("invalid_retained_maintenance_attempt")
            recovery_host.canonical_uuid(attempt["id"])
            if attempt["id"] in attempt_ids:
                raise RunError("invalid_retained_maintenance_attempt")
            attempt_ids.add(attempt["id"])
            if "worker" in attempt:
                recovery.validate_worker(attempt["worker"])
                expected_workers.append(attempt["worker"])
            if attempt["phase"] != "intent" and (
                "worker" not in attempt or attempt.get("evidence") != absence_receipt()
            ):
                raise RunError("invalid_retained_maintenance_evidence")
            if attempt["phase"] in ("settlement_verified", "completed"):
                if attempt.get("settlement") != settlement_receipt(record["plan"], attempt):
                    raise RunError("invalid_parent_settlement_receipt")
                if index != len(record["attempts"]) - 1:
                    raise RunError("invalid_parent_settlement_order")
            elif "settlement" in attempt or attempt["phase"] == "intent" and "evidence" in attempt:
                raise RunError("unexpected_parent_settlement_receipt")
            if attempt["phase"] == "completed" and data["status"] != "cleaned":
                raise RunError("invalid_terminal_maintenance_state")
        if expected_workers != workers or recovery.digest(record["plan"]) != record["plan_digest"]:
            raise RunError("retained_maintenance_binding_changed")
        if data["network"] not in (network, None):
            raise RunError("retained_network_intent_changed")
    elif data["status"] == "cleaned":
        raise RunError("missing_retained_maintenance_journal")
    ids = set()
    for index, operation in enumerate(history):
        if (
            not isinstance(operation, dict)
            or set(operation) - {"id", "action", "worker", "purpose", "completion"}
            or operation.get("worker") not in original_workers
            or operation.get("action") not in ("create", "destroy")
        ):
            raise RunError("invalid_operation_journal")
        recovery_host.canonical_uuid(operation["id"])
        if operation["id"] in ids:
            raise RunError("invalid_operation_journal")
        ids.add(operation["id"])
        if index < len(history) - 1 and operation.get("completion") != operation["id"]:
            raise RunError("multiple_incomplete_operations")
    tail = history[-1]
    if (
        tail["id"] != operation_id or tail["action"] != "destroy"
        or tail.get("purpose") != "supervisor-cleanup" or "completion" in tail
    ):
        raise RunError("not_exact_incomplete_destroy_tail")
    if not isinstance(network, dict) or set(network) != {"id", "name"}:
        raise RunError("incomplete_network_intent")
    recovery_host.canonical_uuid(network["id"])
    view = copy.deepcopy(data)
    view["network"] = network
    expected_network(view)
    binding = recovery.original_binding(data, original_workers, network)
    if record and (
        binding != record["binding"] or record["plan"].get("binding") != binding
        or data["status"] == "cleaned" and (
            data["network"] is not None or record["attempts"][-1]["phase"] != "completed"
        )
    ):
        raise RunError("retained_maintenance_binding_changed")
    return binding, original_workers, network


def writer_barrier(store, data: dict, current_boot: str, own_worker=None) -> None:
    """Bounded audited userspace writers only; never signal an opaque process."""
    recovery_system.complete_proc_view()
    if admission.gate(store, data["id"])["state"] != "closed":
        raise RunError("admission_gate_not_closed")
    for worker in data["workers"]:
        if worker["boot"] != current_boot:
            raise RunError("retained_tail_requires_same_boot")
        if worker == own_worker:
            identity = processes.process(os.getpid())
            if (
                not identity or identity["pid"] != worker["pid"] or identity["start"] != worker["start"]
                or identity["session"] != worker["pid"] or identity["uid"] != os.getuid()
                or identity["zombie"] or os.getsid(0) != worker["pid"]
            ):
                raise RunError("maintenance_worker_identity_changed")
            continue
        # members rejects PID reuse as well as non-empty surviving sessions.
        if processes.members(worker) or processes.process(worker["pid"]) is not None:
            raise RunError("userspace_writer_not_gone")
    if processes.boot_id() != current_boot:
        raise RunError("host_boot_changed")


def generated_xml(store, data: dict, network: dict) -> str:
    """Authenticate the original generated file, not unrelated live configuration."""
    path = store.directory(data["id"]) / "network.xml"
    recovery.trusted_path(path)
    view = copy.deepcopy(data)
    view["network"] = network
    expected = ET.tostring(expected_network(view), encoding="unicode").encode()
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise RunError("original_network_xml_untrusted")
        if stream.read(65537) != expected:
            raise RunError("original_network_xml_changed")
    return hashlib.sha256(expected).hexdigest()


def normalized_xml(root) -> str:
    """Permit only libvirt's documented generated defaults, never custom XML."""
    root = copy.deepcopy(root)
    if root.attrib:
        raise RunError("network_xml_not_generated")
    bridge = root.find("bridge")
    if bridge is not None:
        for key, value in (("stp", "on"), ("delay", "0")):
            if key in bridge.attrib:
                if bridge.attrib.pop(key) != value:
                    raise RunError("network_xml_not_generated")
    mac = root.findall("mac")
    if mac:
        if len(mac) != 1 or set(mac[0].attrib) != {"address"} or not re.fullmatch(
            r"52:54:00(?::[0-9a-f]{2}){3}", mac[0].get("address", ""),
        ) or list(mac[0]):
            raise RunError("network_xml_not_generated")
        root.remove(mac[0])
    forward = root.find("forward")
    if forward is not None and list(forward):
        if ET.tostring(forward, encoding="unicode").strip() != (
            '<forward mode="nat"><nat><port start="1024" end="65535" /></nat></forward>'
        ):
            # Whitespace is removed below before this helper is called.
            raise RunError("network_xml_not_generated")
        forward.clear()
        forward.set("mode", "nat")
    # libvirt reorders generated elements; compare structural tuples, not ordering.
    def tree(element):
        return (element.tag, sorted(element.attrib.items()), (element.text or "").strip(),
                sorted(tree(child) for child in element))
    return recovery.digest({"tree": tree(root)})


def inventory(data: dict, network: dict, *, require_absent=False) -> dict:
    """Two fresh guard-2 snapshots, exact transient identity, narrow postcondition."""
    def snapshot():
        networks = libvirt_networks(runner=profile.read_query)
        names, ids = set(), set()
        for root in networks:
            identity, name = root.findtext("uuid"), root.findtext("name")
            recovery_host.canonical_uuid(identity)
            if (
                root.tag != "network" or len(root.findall("uuid")) != 1
                or len(root.findall("name")) != 1 or not name or name in names or identity in ids
            ):
                raise RunError("invalid_network_inventory")
            names.add(name)
            ids.add(identity)
        def identities(arguments):
            values = profile.read_query(VIRSH + arguments).splitlines()
            for value in values:
                recovery_host.canonical_uuid(value)
            if len(values) != len(set(values)):
                raise RunError("invalid_network_inventory")
            return set(values)
        all_ids = identities(["net-list", "--all", "--uuid"])
        active = identities(["net-list", "--uuid"])
        persistent = identities(["net-list", "--all", "--persistent", "--uuid"])
        if all_ids != ids or active | persistent != ids:
            raise RunError("network_inventory_changed")
        targets = [root for root in networks if (
            root.findtext("uuid") == network["id"] or root.findtext("name") == network["name"]
        )]
        view = copy.deepcopy(data)
        view["network"] = network
        expected = expected_network(view)
        if targets:
            if require_absent:
                raise RunError("network_remains")
            if len(targets) != 1:
                raise RunError("network_identity_replaced")
            if network["id"] in persistent or network["id"] not in active:
                raise RunError("target_network_not_active_transient")
            # Strip formatting, not attributes or unknown elements.
            target = copy.deepcopy(targets[0])
            for item in target.iter():
                item.text = (item.text or "").strip() or None
                item.tail = None
            if normalized_xml(target) != normalized_xml(expected):
                raise RunError("network_identity_replaced")
            references = assert_network_unused(
                targets[0], network, data["subnet"], networks,
                runner=profile.read_query, allow_inactive_dangling=True, owned_domain_ids=[],
            )
            return {"state": "present", "snapshot": references}
        references = assert_network_unused(
            expected, network, data["subnet"], networks, bridge_absent=True,
            runner=profile.read_query, allow_inactive_dangling=True, owned_domain_ids=[],
        )
        # The complete link inventory is mandatory even with no foreign domains.
        links = references[-2]
        bridge = expected.find("bridge").get("name")
        if bridge in links:
            raise RunError("owned_bridge_remains")
        return {"state": "absent", "snapshot": references}
    first, second = snapshot(), snapshot()
    if first != second:
        raise RunError("network_dependencies_changed")
    return {"network": first["state"], "bridge": "absent" if first["state"] == "absent" else "present"}


def absence_receipt() -> dict:
    return {"network_uuid": "absent", "network_name": "absent", "owned_bridge": "absent",
            "scope": "profile-trusted-host-view-not-firewall-or-global-helper-absence"}


def acceptance_receipt() -> dict:
    """Explicitly distinguish operator acceptance from present-time measurement."""
    return {"profile": profile.PROFILE, "provenance": "operator-cli-accept-profile",
            "assumptions": profile.ASSUMPTIONS}


def settlement_receipt(plan: dict, attempt: dict) -> dict:
    """Parent-authored physical settlement; never reusable cancellation authority."""
    return {
        "author": "parent-after-worker-exit-v1", "attempt": attempt["id"],
        "worker": attempt["worker"], "worker_exit": 0,
        "plan_digest": attempt["plan_digest"], "boot": plan["boot"],
        "binding": plan["binding"], "absence": absence_receipt(),
        "settlement": "qualified-current-context-and-all-recorded-sessions-empty",
    }


def proof(store, data: dict, operation_id: str, own_worker=None) -> tuple:
    binding, workers, network = validate(data, operation_id)
    boot = recovery_host.canonical_uuid(processes.boot_id())
    writer_barrier(store, data, boot, own_worker)
    context = controller(data)
    qualification = profile.qualify()
    recovery.persistent_store(store)
    plan = {
        "protocol": PROTOCOL, "profile": profile.PROFILE, "run_id": data["id"],
        "operation": operation_id, "binding": binding, "network": network,
        "original_operations_digest": recovery.digest({"operations": data["operations"]}),
        "original_workers_digest": recovery.digest({"workers": workers}),
        "generated_xml_sha256": generated_xml(store, data, network),
        "boot": boot, "controller": context, "runtime": qualification,
        "checks": ["exact-incomplete-destroy", "closed-gate", "audited-session-writers-gone",
                   "active-transient-generated-network-or-absent", "two-fresh-guard-2",
                   "network-uuid-and-name-and-bridge-absent-before-allocator-release"],
        "assumptions": profile.ASSUMPTIONS,
    }
    record = data.get(KEY)
    if record and (record["plan"] != plan or record["plan_digest"] != recovery.digest(plan)):
        raise RunError("maintenance_plan_changed")
    writer_barrier(store, data, boot, own_worker)
    return plan, network


def inspect(store, run_id: str, operation_id: str) -> dict:
    """Existing locks only; no gate write, signalling, spawn or backend mutation."""
    with existing_lock(store.directory(run_id) / ".supervisor.lock"):
        with existing_lock(store.directory(run_id) / ".resources.lock"):
            data = store.load(run_id)
            plan, network = proof(store, data, operation_id)
            with existing_lock(store.root / ".storage-graph.lock"):
                observation = inventory(data, network)
            if proof(store, store.load(run_id), operation_id)[0] != plan:
                raise RunError("maintenance_plan_changed")
            return {"eligible": True, "plan_digest": recovery.digest(plan), "plan": plan,
                    "observation": observation, "audit_written": False,
                    "acceptance_required": profile.PROFILE}


@contextmanager
def worker_resource_lock(path: Path):
    """Wait at most ten seconds for gated handoff, pinning the existing lock inode.

    Only lock acquisition is retried. Body errors, replacement, unsafe metadata
    and missing files propagate immediately. No manifest/backend access occurs
    before acquisition. Ordinary lifecycle locking is deliberately unchanged.
    """
    pin = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        original = os.fstat(pin)

        def check_pin():
            current, entry = os.fstat(pin), path.lstat()
            if (original.st_dev, original.st_ino) != (entry.st_dev, entry.st_ino):
                raise RunError("recovery_lock_replaced")
            for info in (current, entry):
                if (
                    not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                ):
                    raise RunError("unsafe_existing_lock")

        deadline = time.monotonic() + 10
        with ExitStack() as stack:
            while True:
                check_pin()
                if time.monotonic() >= deadline:
                    raise RunError("maintenance_resource_lock_timeout")
                try:
                    acquired = stack.enter_context(existing_lock(path))
                except RunError as exc:
                    if str(exc) != "recovery_lock_busy":
                        raise
                    check_pin()
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise RunError("maintenance_resource_lock_timeout") from exc
                    time.sleep(min(0.05, remaining))
                    continue
                info = os.fstat(acquired)
                if (info.st_dev, info.st_ino) != (original.st_dev, original.st_ino):
                    raise RunError("recovery_lock_replaced")
                check_pin()
                if time.monotonic() >= deadline:
                    raise RunError("maintenance_resource_lock_timeout")
                break
            # Deliberately outside the acquisition-only exception handler.
            yield
            check_pin()
    finally:
        os.close(pin)


def worker(store, run_id: str, operation_id: str, attempt_id: str, plan_digest: str) -> None:
    """Private gated worker: network destroy only, never an ordinary seal bypass."""
    with worker_resource_lock(store.directory(run_id) / ".resources.lock"):
        data = store.load(run_id)
        validate(data, operation_id)
        attempt = data[KEY]["attempts"][-1]
        own = attempt.get("worker")
        if (
            attempt["id"] != attempt_id or attempt["phase"] != "intent" or not own
            or attempt["plan_digest"] != plan_digest or own["pid"] != os.getpid()
        ):
            raise RunError("maintenance_worker_not_admitted")
        plan, network = proof(store, data, operation_id, own)
        if recovery.digest(plan) != plan_digest:
            raise RunError("maintenance_plan_changed")
        try:
            with existing_lock(store.root / ".storage-graph.lock"):
                inventory(data, network)
            # Backend already performs two fresh dependency guards and exact UUID
            # net-destroy under graph lock. It never undefines persistent networks.
            # Restore only this in-memory view on retry; immutable intent is additive.
            data["network"] = copy.deepcopy(network)
            Backend(store, data).destroy_network()
            proof(store, data, operation_id, own)
            with existing_lock(store.root / ".storage-graph.lock"):
                inventory(data, network, require_absent=True)
            attempt.update(phase="resources_verified", evidence=absence_receipt())
            store.save(data)
        except (RunError, OSError, ValueError, KeyError, TypeError) as exc:
            if isinstance(exc, RunError):
                fresh = store.load(run_id)
                validate(fresh, operation_id)
                current = fresh[KEY]["attempts"][-1]
                if current["id"] == attempt_id:
                    reason = str(exc)
                    current["error"] = reason if re.fullmatch(r"[a-z][a-z0-9_]{0,79}", reason) else "network_teardown_failed"
                    store.save(fresh)
            raise


def publish_terminal(store, data: dict, operation_id: str) -> dict:
    """Publish or republish a freshly proved terminal candidate; never roll back."""
    validate(data, operation_id)
    if data[KEY]["attempts"][-1]["phase"] not in ("settlement_verified", "completed"):
        raise RunError("parent_settlement_receipt_required")
    with existing_lock(store.root / ".allocator.lock"):
        data[KEY]["attempts"][-1]["phase"] = "completed"
        data["network"], data["status"] = None, "cleaned"
        try:
            store.save(data)
        except Exception as exc:
            # Publication boundary: replace may already be visible before fsync
            # fails. Never speculate with a rollback or claim the lease is held.
            raise RunError("terminal_commit_unconfirmed") from exc
    return {"eligible": True, "run_id": data["id"], "operation": operation_id, "outcome": "cleaned"}


def finish_settlement(store, data: dict, operation_id: str, plan: dict, network: dict) -> dict:
    """Caller owns supervisor/resources and has observed worker exit success.

    A retry may enter only from a validated parent settlement receipt, and still
    repeats all current proofs and durably rewrites that nonterminal receipt.
    """
    run_id = data["id"]
    attempt = data[KEY]["attempts"][-1]
    if attempt["phase"] not in ("resources_verified", "settlement_verified"):
        raise RunError("parent_settlement_phase_invalid")
    if proof(store, data, operation_id)[0] != plan:
        raise RunError("maintenance_plan_changed")
    with existing_lock(store.root / ".storage-graph.lock"):
        inventory(data, network, require_absent=True)
    fresh = store.load(run_id)
    if (
        proof(store, fresh, operation_id)[0] != plan
        or fresh != data
    ):
        raise RunError("maintenance_plan_changed")
    # This save MUST return after directory fsync before any terminal publish.
    # On failure here terminal release was NOT ATTEMPTED. The storage failure
    # itself does not justify promises about arbitrary filesystem corruption.
    attempt.update(phase="settlement_verified", settlement=settlement_receipt(plan, attempt))
    store.save(data)
    # Graph lock is gone; allocator is last, while resources remain held.
    return publish_terminal(store, data, operation_id)


def apply(store, run_id: str, operation_id: str, plan_digest: str, acceptance: str) -> dict:
    """Fresh proof -> additive intent -> gated worker -> exit -> allocator LAST."""
    if acceptance != profile.PROFILE:
        raise RunError("explicit_profile_acceptance_required")
    if not isinstance(plan_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", plan_digest):
        raise RunError("exact_plan_digest_required")
    with existing_lock(store.directory(run_id) / ".supervisor.lock"):
        with existing_lock(store.directory(run_id) / ".resources.lock"):
            data = store.load(run_id)
            plan, network = proof(store, data, operation_id)
            if recovery.digest(plan) != plan_digest:
                raise RunError("maintenance_plan_changed")
            with existing_lock(store.root / ".storage-graph.lock"):
                inventory(data, network, require_absent=data["status"] == "cleaned")
            # All bounded old userspace writers must be absent before ANY write.
            fresh = store.load(run_id)
            if proof(store, fresh, operation_id)[0] != plan or fresh != data:
                raise RunError("maintenance_plan_changed")
            data = fresh
            if data["status"] == "cleaned":
                # Visible cleaned state after a failed fsync is not confirmation.
                # Fresh proofs above plus successful republish/fsync are required.
                return publish_terminal(store, data, operation_id)
            if KEY in data and data[KEY]["attempts"][-1]["phase"] == "settlement_verified":
                return finish_settlement(store, data, operation_id, plan, network)
            if KEY not in data:
                data[KEY] = {
                    "protocol": PROTOCOL, "operation": operation_id, "binding": plan["binding"],
                    "original_workers": copy.deepcopy(data["workers"]), "network": copy.deepcopy(network),
                    "plan": plan, "plan_digest": plan_digest, "attempts": [],
                    "acceptance": acceptance_receipt(),
                }
            attempt = {"id": str(uuid.uuid4()), "phase": "intent", "plan_digest": plan_digest}
            data[KEY]["attempts"].append(attempt)
            store.save(data)
            # Fixed PATH/HOME/config roots for the existing Backend's subprocesses.
            # Controller executable is absolute and measured; no arbitrary override.
            environment = dict(profile.recovery_commands.ENVIRONMENT)
            environment.update(VIRTUAL_ENV=plan["controller"]["current"]["prefix"],
                               IDARSI_TEST_ENVIRONMENT=str(REPO))
            child = processes.spawn(
                store, data,
                [sys.executable, str(REPO / "scripts/test-run"), "_retained-tail-worker",
                 run_id, "--operation", operation_id, "--attempt", attempt["id"],
                 "--plan", plan_digest],
                environment, str(REPO), operation=attempt,
            )
        # Never hold resources while the gated worker needs them; never signal.
        try:
            code = child.wait(timeout=180)
        except subprocess.TimeoutExpired as exc:
            raise RunError("maintenance_worker_timeout_lease_retained") from exc
        with existing_lock(store.directory(run_id) / ".resources.lock"):
            data = store.load(run_id)
            if proof(store, data, operation_id)[0] != plan:
                raise RunError("maintenance_plan_changed")
            latest = data[KEY]["attempts"][-1]
            if code or latest["id"] != attempt["id"] or latest["phase"] != "resources_verified":
                raise RunError("maintenance_worker_failed_lease_retained")
            return finish_settlement(store, data, operation_id, plan, network)
