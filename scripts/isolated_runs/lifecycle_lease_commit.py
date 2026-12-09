"""Settlement-gated lease availability: fixed read-only verifier, no loader.

Only finalize() writes, via an independently bound actual KVM adapter and the
shared allocator lock. Readers never construct actors/adapters, execute backend
commands, refresh approval, repair history or recurse into verified_terminal.
"""

import contextlib
from copy import deepcopy
import ipaddress
import os
from pathlib import Path

from . import lifecycle_contract as c
from . import lifecycle_claim_authority as claim_authority
from .lifecycle_kvm_plan import validate_plan
from .lifecycle_resources import _ResourceJournal
from .lifecycle_scratch import _acl
from .lifecycle_store import (
    Slots,
    child_directory,
    local_filesystem,
    names,
    publish,
    read,
    validate_allocation,
)
from .lifecycle_workers import directory_facts
from .startup_requests import protected, root_directory

POLICY = "settlement-gated-retained-reservations/v2"
LEASE = "idarsi.lifecycle-lease/v4"
RELEASE = "idarsi.lifecycle-lease-release-intent/v1"
COMMIT = "idarsi.lifecycle-lease-commit/v1"
BASE = {
    "schema",
    "generation",
    "nonce",
    "declaration_digest",
    "resource_identity",
    "subnet",
}
EVIDENCE_DOMAIN = "synthetic-component/v1"


def _members(fd):
    # Unlike the authority reader's names(), this can recognize a partial
    # commit publication WITHOUT treating it as physical-disposal evidence.
    result = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            if len(result) >= 5:
                c.fail("journal_uncertain")
            result.add(entry.name)
    return result


def _directory(fd):
    protected(fd, directory=True)
    local_filesystem(fd)
    _acl(fd)
    return directory_facts(fd)


def capture(slots, fd, declared, resource, subnet):
    """Source-selected Slots, original protected descriptors; data only."""
    if resource["properties"]["release_policy"] != POLICY:
        c.fail("ownership_unproved")
    with slots.directory() as root, slots.open(declared["nonce"]) as slot:
        if _directory(slot) != _directory(fd):
            c.fail("ownership_unproved")
        locator = {
            "root": str(slots.root),
            "root_identity": _directory(root),
            "slot_identity": _directory(slot),
            "nonce": declared["nonce"],
        }
    return {
        "schema": LEASE,
        "generation": declared["generation"],
        "nonce": declared["nonce"],
        "declaration_digest": c.digest(declared),
        "resource_identity": resource["identity"],
        "subnet": subnet,
        "release_policy": POLICY,
        "slot": locator,
        "evidence_domain": EVIDENCE_DOMAIN,
    }


def validate_payload(lease):
    c.exact(
        lease, BASE | {"release_policy", "slot", "evidence_domain", "owner_binding"}
    )
    claim_authority.validate_owner(lease["owner_binding"])
    if (
        lease["schema"] != LEASE
        or lease["release_policy"] != POLICY
        or lease["evidence_domain"] != EVIDENCE_DOMAIN
    ):
        c.fail("ownership_unproved")
    c.identifier(lease["generation"])
    c.identifier(lease["resource_identity"])
    c.hexadecimal(lease["nonce"], 32)
    c.hexadecimal(lease["declaration_digest"])
    network = ipaddress.ip_network(lease["subnet"], strict=True)
    if network.version != 4 or network.prefixlen != 24 or not network.is_private:
        c.fail("ownership_unproved")
    locator = lease["slot"]
    c.exact(locator, {"root", "root_identity", "slot_identity", "nonce"})
    c.path(locator["root"])
    if locator["nonce"] != lease["nonce"]:
        c.fail("ownership_unproved")
    for key in ("root_identity", "slot_identity"):
        c.exact(locator[key], {"device", "inode", "uid", "mount"})
        for value in locator[key].values():
            c.integer(value)
    return lease


def validate_lease(lease):
    c.exact(
        lease,
        BASE
        | {
            "release_policy",
            "slot",
            "reservation_claim",
            "evidence_domain",
            "owner_binding",
        },
    )
    validate_payload(
        {key: value for key, value in lease.items() if key != "reservation_claim"}
    )
    reference = lease["reservation_claim"]
    c.exact(reference, {"authority_id", "sequence", "claim_digest"})
    c.identifier(reference["authority_id"])
    c.integer(reference["sequence"], minimum=1)
    c.hexadecimal(reference["claim_digest"])
    return lease


def release_intent(lease, intent):
    validate_lease(lease)
    if (
        intent["action"] != "release_owned_allocator"
        or intent["target"] != lease["resource_identity"]
        or intent["parameters"] != {}
        or intent["declaration_digest"] != lease["declaration_digest"]
    ):
        c.fail("ownership_unproved")
    return {
        "schema": RELEASE,
        "lease_digest": c.digest(lease),
        "intent": deepcopy(intent),
    }


@contextlib.contextmanager
def _slot(lease, allocator_root):
    validate_lease(lease)
    locator = lease["slot"]
    slots = Slots(
        Path(locator["root"])
    )  # fixed codec, path is data, never an implementation selector
    with slots.directory() as root, slots.open(lease["nonce"]) as fd:
        if (
            _directory(root) != locator["root_identity"]
            or _directory(fd) != locator["slot_identity"]
        ):
            c.fail("ownership_unproved")
        declared = c.declaration(read(fd, "declaration.json"))
        expected = {
            key: declared[key]
            for key in ("source", "controller", "context", "workload")
        }
        expected["declaration_digest"] = lease["declaration_digest"]
        slots.declared(
            fd, lease["nonce"], expected
        )  # includes consumed original mandatory floor
        if declared["generation"] != lease["generation"]:
            c.fail("ownership_unproved")
        plan = validate_plan(read(fd, "plan.json"), declared)
        resource = next(
            row for row in plan["resources"] if row["identity"] == plan["allocator"]
        )
        if (
            resource["identity"] != lease["resource_identity"]
            or resource["properties"]["release_policy"] != POLICY
            or resource["properties"]["root"] != str(allocator_root)
            or resource["properties"]["lease"]
            != str(Path(allocator_root) / ".lifecycle-v2-leases" / lease["generation"])
        ):
            c.fail("ownership_unproved")
        allocation = validate_allocation(read(fd, "allocation.json"), declared, fd=fd)
        yield slots, fd, declared, plan, resource, allocation
        if _directory(fd) != locator["slot_identity"]:
            c.fail("ownership_unproved")


def _workers(fd, declared, grants, operations, allocation, plan):
    """Reconstruct positive closure from protected records, without a backend."""
    from . import lifecycle_workers as native
    from . import lifecycle_molecule_workers as ordinary
    from .lifecycle_worker_inventory import (
        SCHEMA as INVENTORY,
        NEVER,
        CONSUMED,
        _permit_file,
    )

    native_rows, ordinary_rows, closures, results, jobs = [], [], [], [], []
    settled = {c.digest(row["intent"]) for row in operations if row["settled"]}
    with child_directory(fd, "resources") as resources:
        private = next(
            row for row in plan["resources"] if row["identity"] == plan["artifacts"]
        )
        history = _ResourceJournal(resources, declared, private).read()
    namespaces = [
        row["observation"]["namespace"]
        for row in history
        if row["state"] == "directory_journalled" and "namespace" in row["observation"]
    ]
    with child_directory(fd, "workers") as parent:
        entries = names(parent)
        if len(entries) > 129:
            c.fail("worker_scope_uncertain")
        admission = (
            read(parent, ordinary.ADMISSION) if ordinary.ADMISSION in entries else None
        )
        for worker in sorted(entries - {ordinary.ADMISSION}):
            c.identifier(worker)
            with child_directory(parent, worker) as directory:
                present = names(directory)
                job = read(directory, "intent.json")
                if job["schema"] == native.JOB:
                    if present != {
                        "intent.json",
                        "process.json",
                        "witness.json",
                        "exit.json",
                    }:
                        c.fail("worker_scope_uncertain")
                    process, witness = (
                        read(directory, "process.json"),
                        read(directory, "witness.json"),
                    )
                    native._validate_witness(witness, job, process)
                    from .lifecycle_identity import validate

                    validate(process["process"], declared)
                    if (
                        job["worker"] != worker
                        or job["declaration_digest"] != c.digest(declared)
                        or job["source"] != declared["source"]
                        or job["controller"] != declared["controller"]
                        or job["actor_epoch"] not in {g["actor_epoch"] for g in grants}
                        or job["operation_digest"] not in settled
                        or namespaces != [job["namespace"]]
                        or read(directory, "exit.json")
                        != {
                            "schema": native.EXIT,
                            "job_digest": c.digest(job),
                            "witness_digest": c.digest(witness),
                            "guardian_returncode": 0,
                            "control_failed": False,
                        }
                    ):
                        c.fail("worker_scope_uncertain")
                    jobs.append(
                        {
                            "worker": worker,
                            "job_digest": c.digest(job),
                            "witness_digest": c.digest(witness),
                        }
                    )
                    native_rows.append(
                        {
                            "worker": worker,
                            "intent_digest": c.digest(job),
                            "records": {
                                n: c.digest(read(directory, n)) for n in sorted(present)
                            },
                        }
                    )
                elif job["schema"] == ordinary.INTENT:
                    if (
                        present
                        != {
                            "intent.json",
                            "process.json",
                            "release-intent.json",
                            "released.json",
                            "closure.json",
                            "result.json",
                        }
                        or admission != job
                    ):
                        c.fail("worker_scope_uncertain")
                    c.exact(
                        job,
                        {
                            "schema",
                            "worker",
                            "declaration_digest",
                            "actor_epoch",
                            "invocation_digest",
                        },
                    )
                    if (
                        job["worker"] != worker
                        or job["declaration_digest"] != c.digest(declared)
                        or job["actor_epoch"] not in {g["actor_epoch"] for g in grants}
                    ):
                        c.fail("worker_scope_uncertain")
                    process = ordinary._process(
                        read(directory, "process.json"), job, declared
                    )
                    for name, phase in (
                        ("release-intent.json", "releasing"),
                        ("released.json", "released"),
                    ):
                        ordinary._release(read(directory, name), job, process, phase)
                    closure = read(directory, "closure.json")
                    ordinary.OrdinaryWorkerRegistry._closure(closure, job, process)
                    result = read(directory, "result.json")
                    ordinary.OrdinaryWorkerRegistry._result(
                        result, declared, job, process, closure
                    )
                    closures.append(c.digest(closure))
                    results.append(c.digest(result))
                    ordinary_rows.append(
                        {
                            "worker": worker,
                            "intent_digest": c.digest(job),
                            "records": {
                                n: c.digest(read(directory, n)) for n in sorted(present)
                            },
                        }
                    )
                else:
                    c.fail("worker_scope_uncertain")
    native_proof = {
        "schema": "idarsi.lifecycle-worker-closure/v2",
        "declaration_digest": c.digest(declared),
        "jobs": jobs,
    }
    if "ordinary_admission" not in allocation:
        if admission is not None or ordinary_rows:
            c.fail("worker_scope_uncertain")
        return native_proof
    anchor = allocation["ordinary_admission"]
    snapshot = {
        "schema": INVENTORY,
        "declaration_digest": c.digest(declared),
        "epochs_digest": c.digest(grants),
        "actor_epoch": grants[-1]["actor_epoch"],
        "native": native_rows,
        "ordinary": ordinary_rows,
        "admission_digest": None if admission is None else c.digest(admission),
    }
    with child_directory(fd, "ordinary-admission") as directory:
        if _directory(directory) != anchor["directory_identity"]:
            c.fail("ownership_unproved")
        if admission is None:
            if names(directory) != {"permit.json"} or ordinary_rows:
                c.fail("worker_scope_uncertain")
            value, identity = _permit_file(directory)
            if (
                identity != anchor["permit_identity"]
                or c.digest(value) != anchor["permit_digest"]
                or value["invocation_digest"] != anchor["invocation_digest"]
                or value["declaration_digest"] != c.digest(declared)
            ):
                c.fail("ownership_unproved")
        else:
            if (
                len(ordinary_rows) != 1
                or names(directory) != {"consumed.json"}
                or admission["invocation_digest"] != anchor["invocation_digest"]
                or read(directory, "consumed.json")
                != {
                    "schema": CONSUMED,
                    "declaration_digest": c.digest(declared),
                    "allocation_digest": c.digest(allocation),
                    "permit_anchor_digest": c.digest(anchor),
                    "intent_digest": c.digest(admission),
                }
            ):
                c.fail("worker_scope_uncertain")
    if admission is None:
        ordinary_proof = {
            "schema": NEVER,
            "declaration_digest": c.digest(declared),
            "inventory_digest": c.digest(snapshot),
            "fence_digest": c.digest(read(fd, "closed.json")),
            "allocation_digest": c.digest(allocation),
            "permit_anchor_digest": c.digest(anchor),
            "actor_epoch": snapshot["actor_epoch"],
            "epochs_digest": snapshot["epochs_digest"],
        }
    else:
        ordinary_proof = {
            "schema": ordinary.CLOSURE,
            "declaration_digest": c.digest(declared),
            "closures": closures,
            "results": results,
        }
    return {
        "schema": "idarsi.lifecycle-combined-workers/v2",
        "declaration_digest": c.digest(declared),
        "inventory_digest": c.digest(snapshot),
        "actor_epoch": snapshot["actor_epoch"],
        "epochs_digest": snapshot["epochs_digest"],
        "native": native_proof,
        "ordinary": ordinary_proof,
    }


def _phase_inventory(fd, operations):
    """Bind every immutable phase's bytes, not only reconstructed presence flags."""
    inventory = []
    with child_directory(fd, "mutations") as parent:
        for row in operations:
            operation = row["intent"]["operation"]
            with child_directory(parent, operation) as directory:
                inventory.append(
                    {
                        "operation": operation,
                        "records": {
                            name: c.digest(read(directory, name))
                            for name in sorted(names(directory))
                        },
                    }
                )
    return c.digest(inventory)


def _facts(allocator_root, directory, lease, *, receipt):
    from .lifecycle_runtime import (
        epochs,
        mutations,
        evidence_identity,
        verify_execution_outcome,
    )
    from .lifecycle_worker_inventory import WorkerInventory
    from .lifecycle_reservations import validate_association

    validate_association(allocator_root, lease, directory)
    members = _members(directory)
    allowed = {"lease.json", "release-intent.json", "commit.json"}
    if not receipt:
        allowed |= {
            ".pending-commit.json",
            ".write-commit.json",
        }  # not disposal evidence
    if members - allowed or "release-intent.json" not in members:
        c.fail("journal_uncertain")
    _directory(directory)
    for name in members if receipt else {"lease.json", "release-intent.json"}:
        _acl(directory, name)
    if read(directory, "lease.json") != lease:
        c.fail("ownership_unproved")
    with _slot(lease, allocator_root) as (
        slots,
        fd,
        declared,
        plan,
        resource,
        allocation,
    ):
        if c.NATIVE_REFUSAL in names(fd):
            c.fail("backend_request_unsettled")
        with root_directory(Path(resource["properties"]["lease"])) as named:
            if _directory(named) != _directory(directory):
                c.fail("ownership_unproved")
        WorkerInventory.fence(fd, declared)
        grants = epochs(fd, declared)
        operations = mutations(fd, declared, grants)
        if not grants or any(
            row["authorized"] and not row["settled"] for row in operations
        ):
            c.fail("backend_request_unsettled")
        release = read(directory, "release-intent.json")
        c.exact(release, {"schema", "lease_digest", "intent"})
        intent = release["intent"]
        if release != release_intent(lease, intent):
            c.fail("ownership_unproved")
        matching = [
            row
            for row in operations
            if row["intent"] == intent and row["authorized"] and row["settled"]
        ]
        if len(matching) != 1:
            c.fail("backend_request_unsettled")
        with (
            child_directory(fd, "mutations") as mutations_fd,
            child_directory(mutations_fd, intent["operation"]) as operation,
        ):
            authorization = read(operation, "authorization.json")
            settled = read(operation, "settled.json")
        with child_directory(fd, "resources") as resources:
            if names(resources) - {row["identity"] for row in plan["resources"]}:
                c.fail("ownership_unproved")
            chains = {
                row["identity"]: _ResourceJournal(resources, declared, row).read()
                for row in plan["resources"]
                if row["kind"] != "cache_entry"
            }
        for row in operations:
            target = row["intent"]["target"]
            if row["authorized"] and target in chains and not chains[target]:
                c.fail("ownership_unproved")
        history = chains[resource["identity"]]
        c.exact(
            settled["evidence"],
            {
                "schema",
                "intent_digest",
                "resource_digest",
                "state",
                "observation_digest",
                "commands",
            },
        )
        prepared = {
            "lease_digest": c.digest(lease),
            "release_intent_digest": c.digest(release),
            "operation_digest": c.digest(intent),
        }
        if (
            not history
            or history[-1]["state"] != "lease_release_prepared"
            or history[-1]["operation_digest"] != c.digest(intent)
            or history[-1]["observation"] != prepared
            or history[-1]["actor_epoch"] != intent["actor_epoch"]
            or settled["evidence"]["schema"] != "idarsi.lifecycle-kvm-completion/v2"
            or settled["evidence"]["commands"] != []
            or settled["evidence"]["resource_digest"] != c.digest(resource)
            or settled["evidence"]["intent_digest"] != c.digest(intent)
            or settled["evidence"]["state"] != "lease_release_prepared"
            or settled["evidence"]["observation_digest"] != c.digest(prepared)
        ):
            c.fail("ownership_unproved")
        facts = {
            "schema": COMMIT,
            "lease_digest": c.digest(lease),
            "release_intent_digest": c.digest(release),
            "declaration_digest": c.digest(declared),
            "generation": declared["generation"],
            "allocator": resource["identity"],
            "actor_epoch": grants[-1]["actor_epoch"],
            "allocator_digest": c.digest(resource),
            "release_intent": intent,
            "authorization_digest": c.digest(authorization),
            "settled_digest": c.digest(settled),
            "prepared_digest": c.digest(history[-1]),
            "epochs_digest": c.digest(grants),
            "mutations_digest": c.digest(operations),
            "mutation_phases_digest": _phase_inventory(fd, operations),
        }
        if not receipt:
            return facts
        chain = slots.chain(fd, declared)
        if not chain or chain[-1][0]["disposition"] != "cleaned":
            c.fail("backend_request_unsettled")
        cleaned, evidence = chain[-1]
        verify_execution_outcome(fd, declared, cleaned, evidence)
        if evidence_identity(declared, cleaned, evidence, grants) != grants[
            -1
        ] or evidence["mutations_digest"] != c.digest(operations):
            c.fail("ownership_unproved")
        terminal = evidence["adapter_evidence"]
        c.exact(terminal, {"schema", "declaration_digest", "resources", "workers"})
        resource_proof = []
        for row in plan["resources"]:
            if row["kind"] == "cache_entry":
                continue
            history = chains[row["identity"]]
            expected = (
                "lease_release_prepared" if row["kind"] == "allocator" else "absent"
            )
            if history and history[-1]["state"] not in (expected, "committed"):
                c.fail("ownership_unproved")
            resource_proof.append(
                {
                    "identity": row["identity"],
                    "binding_digest": c.digest(row),
                    "journal_digest": c.digest(history),
                    "state": "not_created" if not history else history[-1]["state"],
                }
            )
        if (
            terminal["schema"] != "idarsi.lifecycle-kvm-terminal/v2"
            or terminal["declaration_digest"] != c.digest(declared)
            or terminal["resources"] != resource_proof
            or terminal["workers"]
            != _workers(fd, declared, grants, operations, allocation, plan)
        ):
            c.fail("worker_scope_uncertain")
        facts.update(
            receipt_sequence=cleaned["sequence"],
            receipt_digest=c.digest(cleaned),
            evidence_digest=c.digest(evidence),
            head_digest=c.digest(read(fd, "head.json")),
        )
        return facts


def prepared(allocator_root, directory, lease):
    """Stable terminal disposal evidence: independent of commit presence."""
    return _facts(allocator_root, directory, lease, receipt=False)


def _verified_commit(allocator_root, directory, lease):
    """Backend-free complete disk proof, independent of ALL registry policy.

    This read observes complete present evidence; it does not acknowledge a
    failed durability barrier, finish publication, or reconstruct a permit.
    """
    validate_lease(lease)
    from .lifecycle_reservations import validate_association

    validate_association(allocator_root, lease, directory)
    members = _members(directory)
    if members - {"lease.json", "release-intent.json", "commit.json"}:
        c.fail("journal_uncertain")
    if "commit.json" not in members:
        return False
    observation = _availability_observation(allocator_root, directory, lease)
    actual = _facts(allocator_root, directory, lease, receipt=True)
    if c.canonical(read(directory, "commit.json")) != c.canonical(actual):
        c.fail("ownership_unproved")
    # Resample after all referenced records; no inverse availability/backend call.
    if _facts(allocator_root, directory, lease, receipt=True) != actual:
        c.fail("journal_uncertain")
    if _availability_observation(allocator_root, directory, lease) != observation:
        c.fail("journal_uncertain")
    return True


def available(allocator_root, directory, lease):
    """Read present complete proof; a known local denial/ambiguity still vetoes."""
    from .lifecycle_reservations import ReservationAuthority

    if not _verified_commit(allocator_root, directory, lease):
        return False
    authority = ReservationAuthority.open_existing(Path(allocator_root))
    return claim_authority.commit_read_allowed(authority, lease)


def _disk_resolution(allocator_root, directory, lease):
    """Stopped publisher: proven absence/pending is incomplete, errors unknown."""
    from .lifecycle_reservations import validate_association

    validate_association(allocator_root, lease, directory)
    members = _members(directory)
    if members - {
        "lease.json",
        "release-intent.json",
        "commit.json",
        ".pending-commit.json",
        ".write-commit.json",
    }:
        c.fail("journal_uncertain")
    if "commit.json" not in members or members & {
        ".pending-commit.json",
        ".write-commit.json",
    }:
        return claim_authority.Resolution.INCOMPLETE
    if _verified_commit(allocator_root, directory, lease):
        return claim_authority.Resolution.COMPLETE
    c.fail("journal_uncertain")


def _recognize_complete(adapter, gate, *, resync=False):
    """Under gate -> ALLOC: recognize exact complete evidence, never repair it."""
    if gate.state == "denied":
        return False
    if gate._lease is None:
        c.fail("allocator_unsettled")
    resource = adapter.records[adapter.plan["allocator"]]
    with adapter.reservation_authority.snapshot() as snapshot:
        if gate._lease not in snapshot.derived():
            c.fail("ownership_unproved")
        if gate._lease["generation"] not in snapshot.inventory:
            return False  # exact claim, positively absent lease publication
    with root_directory(Path(resource["properties"]["lease"])) as directory:
        lease = read(directory, "lease.json")
        if not gate.matches(lease):
            c.fail("ownership_unproved")
        if (
            _disk_resolution(adapter.allocator.root, directory, lease)
            is claim_authority.Resolution.INCOMPLETE
        ):
            return False
        if resync:
            before = _availability_observation(adapter.allocator.root, directory, lease)
            gate.start_acknowledgment(lease)
            try:
                os.fsync(
                    directory
                )  # one bounded barrier on the original pinned directory
                proof = _verified_commit(adapter.allocator.root, directory, lease)
                if not proof:
                    c.fail("journal_uncertain")
                if (
                    _availability_observation(adapter.allocator.root, directory, lease)
                    != before
                ):
                    c.fail("journal_uncertain")
            except BaseException:
                gate.finish_terminal(lease, claim_authority.Resolution.UNKNOWN)
                raise
            gate.finish_terminal(lease, claim_authority.Resolution.COMPLETE)
            return True
        gate.complete(lease, True)
        return True


def _availability_observation(allocator_root, directory, lease):
    """Fixed bounded identity/content pins for a positive read, never authority.

    Full commit proof is still revalidated by available(); this observation
    binds that proof to its named generation, immutable publications and slot
    HEAD rather than trusting an earlier boolean across final consistency.
    """
    from .lifecycle_reservations import validate_association, _observe

    validate_association(allocator_root, lease, directory)
    publications = {
        name: _observe(directory, name)
        for name in ("lease.json", "release-intent.json", "commit.json")
    }
    with _slot(lease, allocator_root) as (
        slots,
        fd,
        declared,
        plan,
        resource,
        allocation,
    ):
        head = _observe(fd, "head.json")
        slot = _directory(fd)
    validate_association(allocator_root, lease, directory)
    return {
        "generation": _directory(directory),
        "publications": publications,
        "slot": slot,
        "head": head,
    }


def profile(adapter):
    from .lifecycle_kvm import KvmLifecycleAdapter

    return (
        isinstance(adapter, KvmLifecycleAdapter)
        and adapter.records[adapter.plan["allocator"]]["properties"].get(
            "release_policy"
        )
        == POLICY
    )


def unused(fd, declared, resource, history):
    """Positive unused-resource compatibility, never missing-history adoption."""
    from .lifecycle_runtime import epochs, mutations
    from .lifecycle_reservations import authority

    with authority(Path(resource["properties"]["root"])) as snapshot:
        if any(
            lease["generation"] == declared["generation"]
            for lease in snapshot.derived()
        ):
            if not history:
                c.fail("ownership_unproved")
        snapshot.check()
    if history:
        return False
    if any(
        row["authorized"] and row["intent"]["target"] == resource["identity"]
        for row in mutations(fd, declared, epochs(fd, declared))
    ):
        c.fail("ownership_unproved")
    # Check fixed prospective children without traversing substituted parents.
    with root_directory(Path(resource["properties"]["root"])) as root:
        _directory(root)
        for parent in (".work", ".lifecycle-v2-leases"):
            try:
                os.stat(parent, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                continue
            with child_directory(root, parent) as directory:
                _directory(directory)
                try:
                    os.stat(
                        declared["generation"], dir_fd=directory, follow_symlinks=False
                    )
                except FileNotFoundError:
                    continue
                c.fail("ownership_unproved")
    return True


def committed(adapter):
    """Read-only consumability guard; corrupt/partial evidence is never true."""
    if not profile(adapter):
        return True
    resource = adapter.records[adapter.plan["allocator"]]
    try:
        with adapter.slots.open(adapter.nonce) as fd:
            if unused(
                fd, adapter.declared, resource, adapter.backend.chain(fd, resource)
            ):
                return True
        with root_directory(Path(resource["properties"]["lease"])) as directory:
            return available(
                adapter.allocator.root, directory, read(directory, "lease.json")
            )
    except (c.LifecycleError, OSError, ValueError, TypeError, KeyError):
        return False


def finalize(slots, fd, declared, adapter, receipt, *, resources_lock):
    """Uncommitted completion requires the original live process-local permit."""
    from .lifecycle_runtime import _require_resources_lock

    _require_resources_lock(resources_lock, fd)
    if (
        not profile(adapter)
        or adapter.slots is not slots
        or adapter.declared != declared
        or adapter.nonce != declared["nonce"]
    ):
        c.fail("adapter_unavailable")
    chain = slots.chain(fd, declared)
    if not chain or chain[-1][0] != receipt or receipt["disposition"] != "cleaned":
        c.fail("ownership_unproved")
    gate = adapter._claim_gate
    if gate is not None:
        with gate.owned():
            if gate._terminal:
                c.fail("allocator_unsettled")
            if gate.key != claim_authority.slot_key(slots, fd, declared):
                c.fail("ownership_unproved")
            if gate.state == "prospective" and not gate._started:
                with gate.positive(), gate.allocator(adapter.reservation_authority):
                    resource = adapter.records[adapter.plan["allocator"]]
                    if unused(
                        fd, declared, resource, adapter.backend.chain(fd, resource)
                    ):
                        adapter.verify_context(declared)
                        adapter.verify_terminal(
                            declared, chain[-1][1]["adapter_evidence"]
                        )
                        claim_authority.checkpoint(required=True)
                        return receipt
    # Already completed proof is independently readable, never reconstructed
    # into positive authority and never permission to write anything.
    resource = adapter.records[adapter.plan["allocator"]]
    with root_directory(Path(resource["properties"]["lease"])) as directory:
        lease = read(directory, "lease.json")
        if lease["slot"]["root"] != str(slots.root) or lease["slot"][
            "slot_identity"
        ] != _directory(fd):
            c.fail("ownership_unproved")
        if available(adapter.allocator.root, directory, lease):
            return receipt
    gate = adapter._claim_gate
    if gate is None:
        c.fail("allocator_unsettled")
    with gate.owned():
        if gate.key != claim_authority.slot_key(slots, fd, declared):
            c.fail("ownership_unproved")
        with gate.allocator(adapter.reservation_authority):
            if _recognize_complete(adapter, gate, resync=gate.state == "uncertain"):
                return receipt
            with gate.positive():
                return _finalize(
                    slots, fd, declared, adapter, receipt, resources_lock=resources_lock
                )


def _finalize(slots, fd, declared, adapter, receipt, *, resources_lock):
    """Called under SLOT->SUP->RES, then allocator lock, AFTER durable HEAD.

    Once cleaned is durable no cleanup_needed successor is ever appended.
    A publish exception is ambiguity: return cleaned only on fresh positive
    commit verification, otherwise remain cleaned but unconsumable/reserved.
    """
    from .lifecycle_runtime import _require_resources_lock

    claim_authority.checkpoint(required=True, declaration_digest=c.digest(declared))
    _require_resources_lock(resources_lock, fd)
    if (
        not profile(adapter)
        or adapter.slots is not slots
        or adapter.nonce != declared["nonce"]
        or adapter.declared != declared
    ):
        c.fail("adapter_unavailable")
    adapter.verify_context(declared)
    chain = slots.chain(fd, declared)
    if not chain or chain[-1][0] != receipt or receipt["disposition"] != "cleaned":
        c.fail("ownership_unproved")
    adapter.verify_terminal(declared, chain[-1][1]["adapter_evidence"])
    resource = adapter.records[adapter.plan["allocator"]]
    # A refused/never-created allocator needs no commit and no retrofit.
    if unused(fd, declared, resource, adapter.backend.chain(fd, resource)):
        return receipt
    with adapter._claim_gate.allocator(adapter.reservation_authority):
        with root_directory(Path(resource["properties"]["lease"])) as directory:
            lease = read(directory, "lease.json")
            if (
                lease["slot"]["root"] != str(slots.root)
                or _directory(fd) != lease["slot"]["slot_identity"]
            ):
                c.fail("ownership_unproved")
            wanted = _facts(adapter.allocator.root, directory, lease, receipt=True)
            if "commit.json" in names(directory):
                if not available(adapter.allocator.root, directory, lease):
                    c.fail("backend_request_unsettled")
                return receipt
            if not _terminal_publish(adapter, directory, lease, wanted):
                c.fail("backend_request_unsettled")
    return receipt


def _terminal_publish(adapter, directory, lease, wanted):
    """Fixed terminal section; reentrant refusal queues, never waits or mutates.

    The last pending marker is removed only while this original publication
    still has authority. Full present proof wins before the later cache update.
    A failed publication barrier can be acknowledged only by one successful
    pinned-directory resync bracketed by unchanged complete proof.
    """
    gate = adapter._claim_gate
    claim_authority.checkpoint(required=True)
    gate.start_terminal(lease, directory)
    error = None
    outcome = claim_authority.Resolution.UNKNOWN
    try:
        try:
            publish(directory, "commit.json", wanted)
        except BaseException as exc:
            error = exc
        outcome = _disk_resolution(adapter.allocator.root, directory, lease)
        if outcome is claim_authority.Resolution.COMPLETE and error is not None:
            before = _availability_observation(adapter.allocator.root, directory, lease)
            os.fsync(directory)
            if not _verified_commit(adapter.allocator.root, directory, lease):
                c.fail("journal_uncertain")
            if (
                _availability_observation(adapter.allocator.root, directory, lease)
                != before
            ):
                c.fail("journal_uncertain")
        if outcome is claim_authority.Resolution.INCOMPLETE and _members(directory) & {
            ".pending-commit.json",
            ".write-commit.json",
        }:
            gate.mark_uncertain()
    except BaseException:
        gate.finish_terminal(lease, claim_authority.Resolution.UNKNOWN)
        raise
    else:
        gate.finish_terminal(lease, outcome)
    if outcome is not claim_authority.Resolution.COMPLETE and error is not None:
        raise error
    return outcome is claim_authority.Resolution.COMPLETE
