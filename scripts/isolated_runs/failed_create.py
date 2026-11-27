"""Narrow additive reconciliation, never a successful or retroactively sealed create."""

import argparse
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid
import xml.etree.ElementTree as ET

from . import admission, failed_create_controller as controller, failed_create_source as source
from .failed_create_refusal import emit as emit_refusal
from . import processes
from . import namespace_witness
from . import direct_network_tail_runtime as runtime
from . import direct_network_tail_standard as network
from .backends import REPO
from .base_cache import BaseCache
from .discovery import VIRSH
from .guest_validation import ExistingStore
from .readonly import read_file, strict_json
from .recovery import namespace_context
from .state import RunError, atomic_json, existing_lock
from .storage import Storage
from .storage_references import assert_owned_domain_unused, assert_pending_unused

PROTOCOL = "failed-create-sealed-builder-v1"
PLAN = "failed-create-plan.json"
PHASES = ("planned", "disk-removing", "disk-removed", "network-removing", "network-removed", "resources-verified", "terminal")


def qualify_namespace(use_namespace_witness):
    if use_namespace_witness:
        namespace_witness.require_context()
    else:
        namespace_context()


def canonical_uuid(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise RunError("failed_create_uuid_invalid")
    return value


def validate(original):
    """The profiled producer has no RPC after sealed before cache staging.

    Its publish first verifies sources, and never deletes staging on error.
    Thus sealed + this historical refusal + no final/staging proves the source
    refusal occurred before any subsequent image subprocess, not an RPC timeout.
    """
    if (
        original.get("backend") != "kvm" or original.get("mode") != "supervised"
        or original.get("mutation_protocol") != "sealed-v1"
        or original.get("admission_protocol") != admission.PROTOCOL or original.get("status") != "running"
        or original.get("uid") != os.getuid() or original.get("context", {}).get("libvirt") != "qemu:///system"
        or original.get("storage_probe") or "instances_ready" in original
        or len(original["operations"]) != 1 or len(original["guests"]) != 1
        or len(original["base_builds"]) != 1 or len(original["config"]["platforms"]) != 1
        or len(original["workers"]) != 4
    ):
        raise RunError("failed_create_record_not_profiled")
    operation, guest, build, platform = (
        original["operations"][0], original["guests"][0], original["base_builds"][0],
        original["config"]["platforms"][0],
    )
    canonical_uuid(original["id"])
    canonical_uuid(operation["id"])
    canonical_uuid(guest["id"])
    if (
        set(operation) != {"id", "action", "worker"} or operation["action"] != "create"
        or operation["worker"] not in original["workers"]
        or guest.get("disk") is not None or len(guest.get("disks", [])) != 1
        or set(guest) != {"id", "name", "logical", "disk", "disks", "base_build"}
        or not re.fullmatch(r"base-[a-f0-9]{12}", guest["logical"])
        or not re.fullmatch(r"itr-[a-f0-9]{32}", guest["name"])
        or guest.get("base_build") != build or set(build) != {"key", "phase"} or build["phase"] != "sealed"
        or platform.get("_base_image_mode") != "auto" or platform.get("image_path")
    ):
        raise RunError("failed_create_checkpoint_not_profiled")
    binding = platform["_base_binding"]
    key = hashlib.sha256(json.dumps(binding["recipe"], sort_keys=True).encode()).hexdigest()
    if (
        binding["key"] != key or build["key"] != key
        or binding["recipe"].get("revision") != "managed-iso-base-v2"
        or "source_identity_protocol" in binding["recipe"]
        or platform["name"] == guest["logical"]
    ):
        raise RunError("failed_create_recipe_not_profiled")
    for name in ("install_source", "kickstart"):
        value = binding["sources"][name]
        if value["path"] != platform[name] or value["sha256"] != binding["recipe"]["sources"][name]:
            raise RunError("failed_create_source_binding_changed")
    disk = guest["disks"][0]
    storage = Storage()
    storage.basename(disk)
    publication = disk["publication"]
    if (
        disk.get("name") != "root" or disk.get("serial") != "itr-root"
        or type(disk.get("device")) is not int or type(disk.get("inode")) is not int
        or disk["device"] < 0 or disk["inode"] <= 0
        or disk.get("image_chain") != {
            "version": 1, "complete": True, "provenance": "qemu-img-before-start",
            "members": [{"path": disk["path"], "device": disk["device"], "inode": disk["inode"], "format": "qcow2"}],
        }
        or disk.get("device") != publication.get("device") or disk.get("inode") != publication.get("inode")
        or publication != {
            "device": disk["device"], "inode": disk["inode"], "owner": original["id"],
            "path": disk["path"], "policy": "supervisor-private-nonexport-v1",
            "protocol": "linux-o-tmpfile-linkat-v1", "state": "published",
        }
    ):
        raise RunError("failed_create_disk_publication_changed")
    ownership = original["network"]["domain_ownership"]
    canonical_uuid(original["network"]["id"])
    if original["network"]["name"] != "itr-" + original["network"]["id"].replace("-", "")[:24]:
        raise RunError("failed_create_network_identity_changed")
    if ownership != {
        "domains": [{"id": guest["id"], "name": guest["name"]}],
        "generation": original["id"], "protocol": "create-intent-v1", "version": 1,
    }:
        raise RunError("failed_create_network_ownership_changed")
    return key, guest, disk


def reconciliation(data):
    if len(data["operations"]) == 1:
        return None
    if len(data["operations"]) != 2:
        raise RunError("failed_create_unrelated_operation")
    record = data["operations"][1]
    if (
        record.get("action") != "reconcile-failed-create" or record.get("protocol") != PROTOCOL
        or record.get("phase") not in PHASES or record.get("plan_digest") != source.digest(record["plan"])
        or set(record) - {"id", "action", "protocol", "phase", "plan", "plan_digest", "attempts", "completion", "receipt"}
    ):
        raise RunError("failed_create_reconciliation_invalid")
    canonical_uuid(record["id"])
    return record


def original_binding(data):
    original, evidence = source.authenticate(data, REPO)
    validate(original)
    record = reconciliation(data)
    actual = copy.deepcopy(data)
    if record:
        if (
            record["plan"].get("protocol") != PROTOCOL
            or record["plan"].get("generation") != original["id"]
            or record["plan"].get("original") != source.digest(original)
            or record["plan"].get("producing") != evidence
            or record["plan"].get("resources") != resources(original)
        ):
            raise RunError("failed_create_recorded_plan_binding_changed")
        attempts = record["attempts"]
        if not isinstance(attempts, list) or not attempts:
            raise RunError("failed_create_attempts_invalid")
        workers = []
        for attempt in attempts:
            canonical_uuid(attempt["id"])
            if set(attempt) - {"id", "worker", "completion"} or "worker" not in attempt:
                raise RunError("failed_create_attempt_invalid")
            if attempt.get("completion") not in (None, attempt["id"]):
                raise RunError("failed_create_attempt_completion_invalid")
            workers.append(attempt["worker"])
        if actual["workers"] != original["workers"] + workers:
            raise RunError("failed_create_worker_journal_changed")
        actual["operations"] = actual["operations"][:1]
        actual["workers"] = original["workers"]
        if data["status"] == "cleaned":
            if (
                record["phase"] != "terminal" or record.get("completion") != record["id"]
                or data["guests"] != [] or data["network"] is not None
                or record.get("receipt") != receipt(original)
            ):
                raise RunError("failed_create_terminal_invalid")
            actual.update(status=original["status"], guests=original["guests"], network=original["network"])
    if actual != original:
        raise RunError("failed_create_original_journal_changed")
    return original, evidence, record


def resources(original):
    return {
        "guest": copy.deepcopy(original["guests"][0]), "network": copy.deepcopy(original["network"]),
        "subnet": original["subnet"], "uid": original["uid"], "generation": original["id"],
    }


def receipt(original):
    return {
        "protocol": PROTOCOL, "outcome": "failed-create-reconciled",
        "successful_create": False, "original_create": source.digest(original["operations"][0]),
        "resources": "verified-absent", "lease": "released",
    }


def gate_closed(store, run_id):
    value = strict_json(read_file(store.directory(run_id) / "admission.json", 4096))
    if admission.validate_gate(value, run_id)["state"] != "closed":
        raise RunError("failed_create_requires_closed_admission")


def cache_absent(cache, key):
    with cache.directory() as fd:
        try:
            os.stat(key, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise RunError("failed_create_base_already_published")
        for name in os.listdir(fd):
            if name.startswith(".staging-"):
                path = cache.root / name
                # Ambiguous, replaced or unfinished intent cannot be ignored.
                from .readonly import directory
                directory(path)
                intent = strict_json(read_file(path / "intent.json", 65536))
                candidate = intent.get("key")
                if not isinstance(candidate, str) or not re.fullmatch(r"[a-f0-9]{64}", candidate) or candidate == key:
                    raise RunError("failed_create_staging_ambiguous")


@contextlib.contextmanager
def resource_locks(store, data, *, worker=False):
    # A gated child can run before its parent releases resources. Only that
    # worker uses the bounded, inode-pinned handoff wait; callers stay fail-fast.
    acquire = network.worker_resource_lock if worker else existing_lock
    with acquire(store.directory(data["id"]) / ".resources.lock"):
        original, _, _ = original_binding(store.load(data["id"]))
        key, _, _ = validate(original)
        cache = BaseCache(Storage())
        with cache.directory():
            pass
        # This historical builder already journalled/acquired this stable lock.
        # Existing-only: a dry-run never creates a cache resource or lock.
        with existing_lock(cache.root / (key + ".lock")):
            cache_absent(cache, key)
            yield original


def domains_and_storage(store, data, original, *, disk_absent=False):
    """Complete UUID/name inventories, private non-export and pending-ref guards."""
    _, guest, disk = validate(original)
    def identities(args):
        values = runtime.read_query(VIRSH + args).splitlines()
        if len(values) != len(set(values)):
            raise RunError("failed_create_domain_inventory_invalid")
        for value in values:
            canonical_uuid(value)
        return set(values)
    all_ids = identities(["list", "--all", "--uuid"])
    active = identities(["list", "--uuid"])
    persistent = identities(["list", "--all", "--persistent", "--uuid"])
    if active | persistent != all_ids or guest["id"] in all_ids:
        raise RunError("failed_create_builder_not_absent")
    names, observations = set(), []
    for identity in sorted(all_ids):
        live = ET.fromstring(runtime.read_query(VIRSH + ["dumpxml", identity])) if identity in active else None
        defined = ET.fromstring(runtime.read_query(VIRSH + ["dumpxml", identity, "--inactive"])) if identity in persistent else None
        current_names = {root.findtext("name") for root in (live, defined) if root is not None}
        if len(current_names) != 1 or None in current_names or guest["name"] in current_names or names & current_names:
            raise RunError("failed_create_domain_name_changed")
        names |= current_names
        for root in (live, defined):
            if root is not None:
                if root.findtext("uuid") != identity:
                    raise RunError("failed_create_domain_identity_changed")
                # The profiled private-disk guard needs no foreign image opens.
                # Reject pool/block/protocol sources instead of invoking an
                # unqualified volume resolver through the ordinary PATH.
                for node in root.findall(".//source"):
                    if any(key in node.attrib for key in ("pool", "volume", "protocol", "dev")):
                        raise RunError("failed_create_foreign_storage_unsupported")
                    if disk_absent and node.get("file"):
                        path = Path(node.get("file"))
                        if not path.is_absolute() or str(path.resolve()) == disk["path"]:
                            raise RunError("failed_create_absent_disk_still_referenced")
        if not disk_absent:
            assert_owned_domain_unused(live, defined, disk, store, original["context"], original["id"], guest["id"])
        observations.append([
            identity, ET.tostring(live, encoding="unicode") if live is not None else None,
            ET.tostring(defined, encoding="unicode") if defined is not None else None,
        ])
    if all_ids != identities(["list", "--all", "--uuid"]):
        raise RunError("failed_create_domain_inventory_changed")
    storage = Storage()
    with storage.directory() as fd:
        info = storage.verify(disk, fd)
        if disk_absent != (info is None):
            raise RunError("failed_create_disk_presence_changed")
        if info is not None and (
            info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise RunError("failed_create_disk_security_changed")
    assert_pending_unused(store, original["context"], original["id"], disk)
    return source.digest(observations)


def proof(store, data, *, own_worker=None, use_namespace_witness=False):
    qualify_namespace(use_namespace_witness)
    original, producing, record = original_binding(data)
    gate_closed(store, data["id"])
    boot = processes.boot_id()
    network.writer_barrier(data, boot, own_worker)
    current = controller.measure(original, use_namespace_witness=use_namespace_witness)
    qualification = runtime.qualify_current_runtime()
    network.generated_xml(store, original)
    phase = record["phase"] if record else "planned"
    if phase == "network-removing":
        raise RunError("failed_create_network_rpc_unsettled")
    absent = phase in ("disk-removed", "network-removed", "resources-verified", "terminal")
    if phase == "disk-removing":
        _, _, disk = validate(original)
        with Storage().directory() as fd:
            absent = Storage().verify(disk, fd) is None
    with existing_lock(store.root / ".storage-graph.lock"):
        first = domains_and_storage(store, data, original, disk_absent=absent)
        second = domains_and_storage(store, data, original, disk_absent=absent)
    if first != second:
        raise RunError("failed_create_storage_snapshot_changed")
    observed = network.observe_network(original, require_absent=phase in ("network-removed", "resources-verified", "terminal"))
    if phase in ("planned", "disk-removing", "disk-removed") and observed["network"] != "present":
        raise RunError("failed_create_initial_network_not_present")
    network.writer_barrier(data, boot, own_worker)
    return {
        "protocol": PROTOCOL, "profile": source.PROFILE, "generation": original["id"],
        "original": source.digest(original), "boot": boot, "producing": producing,
        "controller": current, "runtime": qualification, "resources": resources(original),
        "namespace_policy": namespace_witness.policy(use_namespace_witness),
    }


def checkpoint(store, data, record, phase):
    record["phase"] = phase
    store.save(data)


def worker(store, run_id, operation_id, attempt_id, *, use_namespace_witness=False):
    qualify_namespace(use_namespace_witness)
    data = store.load(run_id)
    record = reconciliation(data)
    if record is None or record["id"] != operation_id or record["attempts"][-1]["id"] != attempt_id:
        raise RunError("failed_create_worker_unbound")
    attempt = record["attempts"][-1]
    own = attempt["worker"]
    with resource_locks(store, data, worker=True) as original:
        data = store.load(run_id)
        record = reconciliation(data)
        attempt = record["attempts"][-1]
        if proof(store, data, own_worker=own, use_namespace_witness=use_namespace_witness) != record["plan"]:
            raise RunError("failed_create_plan_changed")
        if record["phase"] in ("planned", "disk-removing"):
            checkpoint(store, data, record, "disk-removing")
            with existing_lock(store.root / ".storage-graph.lock"):
                _, _, disk = validate(original)
                with Storage().directory() as fd:
                    absent = Storage().verify(disk, fd) is None
                domains_and_storage(store, data, original, disk_absent=absent)
                # Pure inode-owned unlink+fsync, no domain destroy/undefine RPC.
                Storage().remove(disk)
            checkpoint(store, data, record, "disk-removed")
        if record["phase"] == "disk-removed":
            with existing_lock(store.root / ".storage-graph.lock"):
                observed = network.observe_network(original)
                if observed["network"] != "present":
                    raise RunError("failed_create_network_disappeared_without_own_progress")
                checkpoint(store, data, record, "network-removing")
                # Final references, bounded UUID RPC and absence are one graph
                # transaction: cooperative peers cannot add an attachment.
                # Any missing return/progress remains unsettled, never adopted.
                runtime.destroy_exact_network(original["network"]["id"])
                network.observe_network(original, require_absent=True)
                checkpoint(store, data, record, "network-removed")
        proof(store, data, own_worker=own, use_namespace_witness=use_namespace_witness)
        checkpoint(store, data, record, "resources-verified")
        attempt["completion"] = attempt["id"]
        store.save(data)


def finish(store, data, *, use_namespace_witness=False):
    """Parent settlement after worker exit; allocator release is the last write."""
    qualify_namespace(use_namespace_witness)
    record = reconciliation(data)
    if record is None or record["phase"] != "resources-verified":
        raise RunError("failed_create_worker_not_verified")
    with resource_locks(store, data) as original:
        fresh = store.load(data["id"])
        record = reconciliation(fresh)
        if proof(store, fresh, use_namespace_witness=use_namespace_witness) != record["plan"]:
            raise RunError("failed_create_final_plan_changed")
        with existing_lock(store.root / ".allocator.lock"):
            if store.load(data["id"]) != fresh:
                raise RunError("failed_create_final_journal_changed")
            record.update(phase="terminal", completion=record["id"], receipt=receipt(original))
            fresh.update(status="cleaned", guests=[], network=None)
            store.save(fresh)
    return record["receipt"]


def dry_run(store, run_id, *, write_plan=True, use_namespace_witness=False):
    qualify_namespace(use_namespace_witness)
    with existing_lock(store.directory(run_id) / ".supervisor.lock"):
        data = store.load(run_id)
        with resource_locks(store, data):
            data = store.load(run_id)
            if reconciliation(data):
                raise RunError("failed_create_existing_reconciliation_use_apply")
            plan = proof(store, data, use_namespace_witness=use_namespace_witness)
            if write_plan:
                path = store.directory(run_id) / PLAN
                if path.exists() or path.is_symlink():
                    previous = strict_json(read_file(path, 4 * 1024 * 1024))
                    if previous.get("protocol") != PROTOCOL or previous.get("generation") != run_id:
                        raise RunError("failed_create_foreign_plan_refused")
                atomic_json(path, plan)
    return {
        "protocol": PROTOCOL, "generation": run_id, "plan_digest": source.digest(plan),
        "backend_mutation": False, "plan_written": write_plan,
    }


def apply(store, run_id, *, use_namespace_witness=False):
    qualify_namespace(use_namespace_witness)
    with existing_lock(store.directory(run_id) / ".supervisor.lock"):
        data = store.load(run_id)
        original, _, record = original_binding(data)
        if data["status"] == "cleaned":
            return record["receipt"]
        controller.measure(original, use_namespace_witness=use_namespace_witness)
        # The supported close operation, not a gate-format rewrite.
        admission.close(store, run_id)
        plan = strict_json(read_file(store.directory(run_id) / PLAN, 4 * 1024 * 1024))
        with resource_locks(store, data):
            data = store.load(run_id)
            record = reconciliation(data)
            if proof(store, data, use_namespace_witness=use_namespace_witness) != plan or record and record["plan"] != plan:
                raise RunError("failed_create_plan_changed")
            if record and record["phase"] == "resources-verified":
                child = None
            else:
                if record is None:
                    record = {
                        "id": str(uuid.uuid4()), "action": "reconcile-failed-create", "protocol": PROTOCOL,
                        "phase": "planned", "plan": plan, "plan_digest": source.digest(plan), "attempts": [],
                    }
                    data["operations"].append(record)
                attempt = {"id": str(uuid.uuid4())}
                record["attempts"].append(attempt)
                arguments = [
                    sys.executable, "-B", str(REPO / "scripts/reconcile-failed-create"),
                    run_id, "--worker", record["id"], attempt["id"],
                ]
                if use_namespace_witness:
                    arguments.append("--namespace-witness")
                child = processes.spawn(
                    store, data,
                    arguments,
                    dict(os.environ), str(REPO), operation=attempt,
                )
        if child is not None and child.wait() != 0:
            raise RunError("failed_create_worker_incomplete_resources_and_lease_retained")
        return finish(store, store.load(run_id), use_namespace_witness=use_namespace_witness)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    def argument(value):
        try:
            return canonical_uuid(value)
        except (RunError, ValueError, TypeError, AttributeError):
            raise argparse.ArgumentTypeError("Expected a canonical run UUID") from None
    parser.add_argument("run_id", type=argument)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--dry-run", action="store_true")
    modes.add_argument("--apply", action="store_true")
    modes.add_argument("--worker", nargs=2, metavar=("OPERATION", "ATTEMPT"), help=argparse.SUPPRESS)
    parser.add_argument("--no-plan", action="store_true", help="Dry-run observation only; do not write a private plan")
    parser.add_argument("--namespace-witness", action="store_true", help="Explicitly use reviewed root witness only when direct namespace observation is unavailable")
    args = parser.parse_args(argv)
    if args.no_plan and not args.dry_run:
        parser.error("--no-plan requires --dry-run")
    os.umask(0o077)
    context = "state-open"
    try:
        store = ExistingStore.open_existing()
        if args.worker:
            context = "worker"
            worker(
                store, args.run_id, *(canonical_uuid(value) for value in args.worker),
                use_namespace_witness=args.namespace_witness,
            )
            return 0
        context = "dry-run" if args.dry_run else "apply"
        result = dry_run(
            store, args.run_id, write_plan=not args.no_plan, use_namespace_witness=args.namespace_witness,
        ) if args.dry_run else apply(store, args.run_id, use_namespace_witness=args.namespace_witness)
        print(json.dumps(result, sort_keys=True))
        return 0
    except (RunError, OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        emit_refusal(error, context, sys.stderr)
        return 1
