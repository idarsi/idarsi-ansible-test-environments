"""V2 authority engine with an explicit, independently selected adapter boundary.

This module is not a production backend selector. Adapters are Python objects
selected by trusted canonical code, never classes/commands imported from JSON.
The normal V1 CLI and managed-owned live-supervisor validation are unchanged.
"""

import contextlib
import contextvars
from copy import deepcopy
from dataclasses import dataclass
import json
import os
import threading
import time
from typing import Protocol
import uuid

from . import lifecycle_contract as c
from . import lifecycle_identity
from .lifecycle_store import (
    Slots,
    cancellation,
    child_directory,
    locked,
    names,
    publish,
    read,
    require_no_authorization,
    validate_allocation,
)
from .state import RunError

OUTCOMES = ("passed", "failed", "cancelled", "unknown")
RESOURCE_CLAIM_SECONDS = 0.25
ACTIONS = {
    "allocate": "allocator",
    "create_domain": "domain",
    "create_network": "network",
    "create_overlay": "overlay",
    "guest_stop": "domain",
    "guest_start": "domain",
    "stop_owned_domain": "domain",
    "remove_owned_domain": "domain",
    "remove_owned_network": "network",
    "remove_owned_overlay": "overlay",
    "release_owned_allocator": "allocator",
    "materialize_artifact": "artifact",
    "remove_owned_artifact": "artifact",
    "modify_owned_overlay": "overlay",
    "create_cache_stage": "cache_stage",
    "populate_cache_stage": "cache_stage",
    "commit_cache_stage": "cache_stage",
    "remove_owned_cache_stage": "cache_stage",
    "define_domain": "domain",
    "start_domain": "domain",
    "shutdown_domain": "domain",
}


class Adapter(Protocol):
    """Security-critical canonical backend contract, not configurable callbacks.

    confirm() must prove operation-specific positive completion, not infer it
    from PID/connection absence. quiesce() must prove worker containment and
    birth/boot/namespace-bound termination. cleanup() may mutate only through
    Actor.mutate; terminal() and verify_terminal() are read-only and prove exact
    creation ownership, absence and allocator completion, not JSON labels.
    """

    def verify_context(self, declared: dict) -> None: ...
    def actor_process(self, declared: dict) -> dict: ...
    def confirm(self, intent: dict, result) -> dict: ...
    def quiesce(self, declared: dict) -> None: ...
    def cleanup(self, actor: "Actor") -> None: ...
    def terminal(self, declared: dict) -> dict: ...
    def verify_terminal(self, declared: dict, evidence: dict) -> None: ...


def epochs(fd: int, declared: dict) -> list:
    with (
        child_directory(fd, "epochs") as directory,
        child_directory(fd, "actors") as actors,
    ):
        entries = names(directory)
        if len(entries) > c.MAX_RECORDS or entries != {
            f"{i:08d}.json" for i in range(1, len(entries) + 1)
        }:
            c.fail()
        result, previous, seen = [], None, set()
        for index in range(1, len(entries) + 1):
            grant = read(directory, f"{index:08d}.json")
            c.exact(
                grant,
                {
                    "schema",
                    "sequence",
                    "predecessor_digest",
                    "declaration_digest",
                    "actor_epoch",
                    "purpose",
                    "process_digest",
                },
            )
            c.identifier(grant["actor_epoch"])
            if (
                grant["schema"] != "idarsi.lifecycle-actor/v2"
                or type(grant["sequence"]) is not int
                or grant["sequence"] != index
                or grant["predecessor_digest"] != previous
                or grant["declaration_digest"] != c.digest(declared)
                or grant["purpose"] not in ("run", "cleanup")
                or grant["actor_epoch"] in seen
                or (index == 1 and grant["actor_epoch"] != declared["actor_epoch"])
            ):
                c.fail()
            seen.add(grant["actor_epoch"])
            identity = read(actors, grant["actor_epoch"] + ".json")
            c.exact(
                identity, {"schema", "declaration_digest", "actor_epoch", "process"}
            )
            if (
                identity["schema"] != "idarsi.lifecycle-actor-process/v2"
                or identity["declaration_digest"] != c.digest(declared)
                or identity["actor_epoch"] != grant["actor_epoch"]
                or c.digest(identity) != grant["process_digest"]
            ):
                c.fail()
            lifecycle_identity.validate(identity["process"], declared)
            previous = c.digest(grant)
            result.append(grant)
        if names(actors) != {item["actor_epoch"] + ".json" for item in result}:
            c.fail()
        return result


def mutations(fd: int, declared: dict, grants: list) -> list:
    """Reconstruct without upgrading incomplete records or retrying any RPC."""
    known_epochs = {item["actor_epoch"] for item in grants}
    intents = {item["identity"]: item["kind"] for item in declared["resource_intents"]}
    with child_directory(fd, "mutations") as directory:
        entries = names(directory)
        if len(entries) > c.MAX_RECORDS:
            c.fail()
        result = []
        for name in sorted(entries):
            c.identifier(name)
            with child_directory(directory, name) as operation:
                files = names(operation)
                if not {"intent.json"} <= files or files - {
                    "intent.json",
                    "validated.json",
                    "authorization.json",
                    "settled.json",
                    "refused.json",
                }:
                    c.fail()
                intent = read(operation, "intent.json")
                c.exact(
                    intent,
                    {
                        "schema",
                        "operation",
                        "declaration_digest",
                        "actor_epoch",
                        "action",
                        "target",
                        "parameters",
                    },
                )
                if type(intent["parameters"]) is not dict:
                    c.fail()
                if (
                    intent["schema"] != "idarsi.lifecycle-mutation/v2"
                    or intent["operation"] != name
                    or intent["declaration_digest"] != c.digest(declared)
                    or intent["actor_epoch"] not in known_epochs
                    or intent.get("action") not in ACTIONS
                    or intents.get(intent["target"]) != ACTIONS[intent["action"]]
                ):
                    c.fail()
                if "refused.json" in files and files - {
                    "intent.json",
                    "validated.json",
                    "refused.json",
                }:
                    c.fail()
                if "authorization.json" in files and "validated.json" not in files:
                    c.fail()
                if "settled.json" in files and "authorization.json" not in files:
                    c.fail()
                for phase in ("validated", "authorization", "settled", "refused"):
                    if phase + ".json" not in files:
                        continue
                    value = read(operation, phase + ".json")
                    c.exact(value, {"schema", "intent_digest", "phase", "evidence"})
                    if (
                        value["schema"] != "idarsi.lifecycle-mutation-phase/v2"
                        or value["intent_digest"] != c.digest(intent)
                        or value["phase"] != phase
                        or (
                            phase in ("validated", "authorization")
                            and value["evidence"] is not None
                        )
                        or (
                            phase == "refused"
                            and value["evidence"] != {"reason": "execution_failed"}
                        )
                    ):
                        c.fail()
                result.append(
                    {
                        "intent": intent,
                        "authorized": "authorization.json" in files,
                        "settled": "settled.json" in files,
                        "refused": "refused.json" in files,
                    }
                )
        return result


def bundle(
    fd: int, declared: dict, grant: dict, outcome: str, adapter_evidence
) -> dict:
    return {
        "schema": "idarsi.lifecycle-evidence/v2",
        "declaration_digest": c.digest(declared),
        "actor_epoch": grant["actor_epoch"],
        "epoch_sequence": grant["sequence"],
        "execution_outcome": outcome,
        "mutations_digest": c.digest(mutations(fd, declared, epochs(fd, declared))),
        "adapter_evidence": adapter_evidence,
    }


def close_admission(fd: int, declared: dict) -> None:
    """Caller holds resources; permanent mutation fence, never reopened."""
    if "closed.json" not in names(fd):
        publish(
            fd,
            "closed.json",
            {
                "schema": "idarsi.lifecycle-closed/v2",
                "declaration_digest": c.digest(declared),
                "actor_epoch": declared["actor_epoch"],
            },
        )


def evidence_identity(
    declared: dict, receipt: dict, evidence: dict, grants: list
) -> dict:
    """Validate historical bundle identity without pretending it is current."""
    c.exact(
        evidence,
        {
            "schema",
            "declaration_digest",
            "actor_epoch",
            "epoch_sequence",
            "execution_outcome",
            "mutations_digest",
            "adapter_evidence",
        },
    )
    known = [g for g in grants if g["actor_epoch"] == receipt["actor_epoch"]]
    c.hexadecimal(evidence["mutations_digest"])
    if (
        len(known) != 1
        or evidence["schema"] != "idarsi.lifecycle-evidence/v2"
        or evidence["declaration_digest"] != c.digest(declared)
        or evidence["actor_epoch"] != receipt["actor_epoch"]
        or type(evidence["epoch_sequence"]) is not int
        or evidence["epoch_sequence"] != known[0]["sequence"]
        or evidence["execution_outcome"] not in OUTCOMES
    ):
        c.fail()
    return known[0]


def _allocation_authority(
    fd, declared, adapter, *, slots=None, nonce=None, expected=None, inventory=None
):
    """An allocation can REQUIRE compatible code, never select/construct that code.

    Legacy three-field records keep the original adapter contract. Mixed
    authority is gated on an actual, independently injected composite with a
    live slot/selection/invocation/anchor binding. This is not a closure proof.
    """
    if c.NATIVE_REFUSAL in names(fd):
        c.fail("backend_request_unsettled")
    allocation = (
        validate_allocation(read(fd, "allocation.json"), declared, fd=fd)
        if "allocation.json" in names(fd)
        else None
    )
    if allocation is None:
        require_no_authorization(fd, declared)
    mixed = allocation is not None and "ordinary_admission" in allocation
    if not mixed and inventory is None:
        return None
    if allocation is not None and not mixed:
        c.fail("ownership_unproved")  # never retrofit existing legacy allocation
    from .lifecycle_combined_workers import CombinedWorkers

    workers = getattr(adapter, "workers", None)
    if type(workers) is not CombinedWorkers:
        c.fail("adapter_unavailable")
    # Call the approved concrete method, not an instance-provided boolean hook.
    return CombinedWorkers.allocation_binding(
        workers,
        fd,
        declared,
        adapter=adapter,
        slots=slots,
        nonce=nonce,
        expected=expected,
        allocation=allocation,
        inventory=inventory,
    )


def reconcile_execution_outcome(fd, declared, requested):
    """An immutable worker failure/cancellation cannot become caller success."""
    from .lifecycle_molecule_workers import execution_outcomes

    if requested not in OUTCOMES:
        c.fail("worker_scope_uncertain")
    outcomes = execution_outcomes(fd, declared)
    if "failed" in outcomes or (
        requested == "passed"
        and any(
            row["refused"] or (row["authorized"] and not row["settled"])
            for row in mutations(fd, declared, epochs(fd, declared))
        )
    ):
        return "failed"
    if requested == "passed" and "cancelled" in outcomes:
        return "cancelled"
    return requested


def verify_execution_outcome(fd, declared, receipt, evidence):
    """Independent receipt check, also used by the backend-free lease verifier."""
    outcome = evidence["execution_outcome"]
    expected_reason = (
        "execution_failed"
        if outcome == "failed"
        else "cancelled"
        if outcome == "cancelled"
        else None
    )
    if (
        reconcile_execution_outcome(fd, declared, outcome) != outcome
        or receipt["reason"] != expected_reason
    ):
        c.fail("worker_scope_uncertain")


def verified_terminal(
    fd: int,
    declared: dict,
    receipt: dict,
    evidence: dict,
    adapter,
    *,
    require_commit=True,
) -> None:
    """Labels are insufficient: verify authority fences and adapter proof."""
    grants = epochs(fd, declared)
    grant = evidence_identity(declared, receipt, evidence, grants)
    operations = mutations(fd, declared, grants)
    if grant != grants[-1] or evidence["mutations_digest"] != c.digest(operations):
        c.fail()
    if adapter is None:
        c.fail("adapter_unavailable")
    _allocation_authority(fd, declared, adapter)
    adapter.verify_context(declared)
    if "closed.json" not in names(fd):
        c.fail()
    if receipt["disposition"] == "no_allocation":
        if (
            "revocation.json" not in names(fd)
            or "allocation.json" in names(fd)
            or operations
            or evidence["adapter_evidence"] is not None
        ):
            c.fail()
    elif receipt["disposition"] == "cleaned":
        verify_execution_outcome(fd, declared, receipt, evidence)
        if "allocation.json" not in names(fd) or any(
            op["authorized"] and not op["settled"] for op in operations
        ):
            c.fail("backend_request_unsettled")
        adapter.verify_terminal(declared, evidence["adapter_evidence"])
        if require_commit:
            from .lifecycle_lease_commit import committed

            if not committed(adapter):
                c.fail("backend_request_unsettled")


def inspect(slots: Slots, nonce: str, expected: dict, adapter=None) -> dict:
    """Existing-only and read-only; no locks, writes, source imports or repair."""
    try:
        with slots.open(nonce) as fd:
            declared = slots.declared(fd, nonce, expected)
            if "allocation.json" not in names(fd):
                # Even STARTING needs a positive floor; consumed/lost history
                # is UNKNOWN, never inferred startup.
                _allocation_authority(
                    fd, declared, adapter, slots=slots, nonce=nonce, expected=expected
                )
            if adapter is not None:
                adapter.verify_context(declared)
            chain = slots.chain(fd, declared)
            grants = epochs(fd, declared)
            previous_epoch_sequence = 0
            for receipt, proof in chain:
                grant = evidence_identity(declared, receipt, proof, grants)
                if grant["sequence"] < previous_epoch_sequence:
                    c.fail()
                previous_epoch_sequence = grant["sequence"]
            mutations(fd, declared, grants)
            reason = cancellation(fd, declared)
            allocated = "allocation.json" in names(fd)
            closed = bool({"closed.json", "preparation-revocation.json"} & names(fd))
            cleanup_epoch = bool(
                allocated and grants and grants[-1]["purpose"] == "cleanup"
            )
            response = {
                "schema": c.INSPECTION,
                "nonce": nonce,
                "declaration_digest": c.digest(declared),
                "generation": declared["generation"] if allocated else None,
                "actor_epoch": grants[-1]["actor_epoch"]
                if grants
                else declared["actor_epoch"],
                "phase": "cleaning"
                if cleanup_epoch
                else "cancelling"
                if reason or closed
                else ("running" if allocated else "starting"),
                "outcome": "unknown",
                "settlement_sequence": None,
                "settlement_receipt_digest": None,
                "disposition": None,
                "reason": reason,
                "consumable": False,
                "resources": "present_or_unknown" if allocated else "unknown",
                "admission": "held",
                "source": {"complete": True},
            }
            if chain:
                receipt, evidence = chain[-1]
                committed = True
                # cleanup_needed is evidence only, never release authority.
                if receipt["disposition"] != "cleanup_needed":
                    verified_terminal(
                        fd, declared, receipt, evidence, adapter, require_commit=False
                    )
                    if receipt["disposition"] == "cleaned":
                        from .lifecycle_lease_commit import committed as lease_committed

                        committed = lease_committed(adapter)
                response.update(
                    disposition=receipt["disposition"],
                    reason=receipt["reason"],
                    settlement_sequence=receipt["sequence"],
                    settlement_receipt_digest=c.digest(receipt),
                    outcome=evidence.get("execution_outcome", "unknown"),
                    phase="cleanup_needed"
                    if receipt["disposition"] == "cleanup_needed"
                    else "completed",
                )
                if (
                    receipt["disposition"] == "cleanup_needed"
                    and cleanup_epoch
                    and grants[-1]["sequence"] > evidence["epoch_sequence"]
                ):
                    response["phase"] = "cleaning"
                if receipt["disposition"] in ("cleaned", "no_allocation") and committed:
                    response.update(
                        consumable=True,
                        admission="releasable",
                        resources="absent" if allocated else "not_allocated",
                    )
                elif receipt["disposition"] == "cleaned":
                    response.update(
                        phase="cleanup_needed", reason="backend_request_unsettled"
                    )
            return response
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise c.LifecycleError("journal_uncertain") from exc


@contextlib.contextmanager
def worker_start_gate(
    slots: Slots, nonce: str, expected: dict, actor_epoch: str, adapter: Adapter
):
    """Revalidate queued starts AFTER resources acquisition, never acquire slot.

    The canonical launcher must journal and gate its child under this boundary
    and pass neither this descriptor nor any control/lock fd to that child.
    Backend dispatches require their own fresh protected epoch/admission check.
    """
    c.identifier(actor_epoch)
    with slots.open(nonce) as fd, locked(fd, ".resources.lock"):
        declared = slots.declared(fd, nonce, expected)
        _allocation_authority(
            fd, declared, adapter, slots=slots, nonce=nonce, expected=expected
        )
        grants = epochs(fd, declared)
        adapter.verify_context(declared)
        if (
            not grants
            or grants[-1]["actor_epoch"] != actor_epoch
            or grants[-1]["purpose"] != "run"
            or "allocation.json" not in names(fd)
            or {"revocation.json", "closed.json", "preparation-revocation.json"}
            & names(fd)
            or cancellation(fd, declared)
            or slots.chain(fd, declared)
        ):
            c.fail("cancelled")
        if any(
            op["authorized"] and not op["settled"]
            for op in mutations(fd, declared, grants)
        ):
            c.fail("backend_request_unsettled")
        yield declared


_DISPATCH_ISSUER = object()
_CURRENT_DISPATCH = contextvars.ContextVar("lifecycle_typed_dispatch", default=None)
_CURRENT_RESOURCES = contextvars.ContextVar("lifecycle_resource_boundary", default=None)


def _current_resources(adapter):
    """Borrow only this thread's already live, verified RES boundary; never grant one."""
    boundary = _CURRENT_RESOURCES.get()
    if boundary is None:
        return None
    if (
        type(boundary) is not _MutationBoundary
        or not boundary._active
        or boundary._pid != os.getpid()
        or boundary._thread != threading.get_ident()
        or boundary.actor.adapter is not adapter
    ):
        c.fail("ownership_unproved")
    _require_resources_lock(boundary._handle, boundary.actor.fd)
    return boundary


def _require_resources_lock(handle, fd):
    from .startup_requests import protected

    info = protected(handle)
    path = os.stat(".resources.lock", dir_fd=fd, follow_symlinks=False)
    if (path.st_dev, path.st_ino) != (info.st_dev, info.st_ino):
        c.fail("ownership_unproved")
    with open(f"/proc/self/fdinfo/{handle}", encoding="ascii") as stream:
        content = stream.read(8193)
    device_inode = (
        f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
    )
    wanted = ["FLOCK", "ADVISORY", "WRITE", str(os.getpid()), device_inode, "0", "EOF"]
    if len(content) > 8192 or not any(
        line.split()[2:] == wanted
        for line in content.splitlines()
        if line.startswith("lock:")
    ):
        c.fail("ownership_unproved")
    return info


class _AuthorizedDispatch:
    """Opaque synchronous capability, not journal or caller-provided authority."""

    def __init__(self, issuer, boundary, operation, intent):
        if issuer is not _DISPATCH_ISSUER or type(operation) is not _TypedOperation:
            c.fail("ownership_unproved")
        self._issuer, self._active = issuer, True
        self.boundary, self.operation = boundary, operation
        self._actor = boundary.actor
        self._declaration = c.digest(self._actor.declared)
        self._grant, self._intent = c.canonical(self._actor.grant), c.canonical(intent)
        self._pid, self._thread = os.getpid(), threading.get_ident()
        info = os.fstat(boundary._handle)
        self._lock = (info.st_dev, info.st_ino)

    def __reduce__(self):
        raise TypeError("Live dispatch capabilities cannot be serialized")

    @property
    def intent(self):
        return json.loads(self._intent)

    def verify(self, declared):
        boundary, actor, intent = self.boundary, self._actor, self.intent
        if (
            self._issuer is not _DISPATCH_ISSUER
            or not self._active
            or _CURRENT_DISPATCH.get() is not self
            or self._pid != os.getpid()
            or self._thread != threading.get_ident()
            or type(boundary) is not _MutationBoundary
            or not boundary._active
            or boundary.actor is not actor
            or boundary._pid != self._pid
            or boundary._thread != self._thread
            or c.digest(declared) != self._declaration
            or actor.declared != declared
            or c.canonical(actor.grant) != self._grant
            or epochs(actor.fd, declared)[-1] != actor.grant
            or self.operation.action != intent["action"]
            or self.operation.target != intent["target"]
            or self.operation.parameters != intent["parameters"]
            or intent["actor_epoch"] != actor.grant["actor_epoch"]
        ):
            c.fail("ownership_unproved")
        info = _require_resources_lock(boundary._handle, actor.fd)
        if (info.st_dev, info.st_ino) != self._lock:
            c.fail("ownership_unproved")
        pending = [
            row["intent"]
            for row in mutations(actor.fd, declared, epochs(actor.fd, declared))
            if row["authorized"] and not row["settled"]
        ]
        if pending != [intent]:
            c.fail("backend_request_unsettled")
        _allocation_authority(
            actor.fd,
            declared,
            actor.adapter,
            slots=actor.slots,
            nonce=actor.nonce,
            expected=actor.expected,
        )
        return self


def _current_dispatch(declared):
    value = _CURRENT_DISPATCH.get()
    if type(value) is not _AuthorizedDispatch:
        c.fail("ownership_unproved")
    return value.verify(declared)


class Actor:
    """One bounded actor; lock order slot -> supervisor -> resources.

    Slot and supervisor locks survive for the entire actor lifetime. Epoch
    publication and every dispatch recheck happen after acquiring resources.
    No lock or client liveness descriptor is inheritable by workers.
    """

    def __init__(
        self, slots: Slots, nonce: str, expected: dict, adapter=None, *, purpose="run"
    ):
        if purpose not in ("run", "cleanup"):
            c.fail()
        self.slots, self.nonce, self.expected = slots, nonce, deepcopy(expected)
        self.adapter, self.purpose = adapter, purpose
        self.tainted = False
        self._ordinary_start_attempted = False  # denial only; never nonadmission proof
        self._cleanup_cancelled = False

    def __enter__(self):
        if hasattr(self.adapter, "_claim_gate"):
            gate = self.adapter._claim_gate
            if gate is None:
                c.fail("allocator_unsettled")
            gate.require()
        self.stack = contextlib.ExitStack()
        try:
            self.fd = self.stack.enter_context(self.slots.open(self.nonce))
            self.stack.enter_context(locked(self.fd, ".slot.lock"))
            self.stack.enter_context(locked(self.fd, ".supervisor.lock"))
            self.declared = self.slots.declared(self.fd, self.nonce, self.expected)
            _allocation_authority(
                self.fd,
                self.declared,
                self.adapter,
                slots=self.slots,
                nonce=self.nonce,
                expected=self.expected,
            )
            if self.purpose == "cleanup":
                return self._claim_cleanup()
            if "preparation-revocation.json" in names(self.fd):
                c.fail("cancelled")
            with locked(self.fd, ".resources.lock"):
                chain = self.slots.chain(self.fd, self.declared)
                if chain and chain[-1][0]["disposition"] != "cleanup_needed":
                    c.fail()
                if self.adapter is None:
                    c.fail("adapter_unavailable")
                self.adapter.verify_context(self.declared)
                grants = epochs(self.fd, self.declared)
                if len(grants) >= c.MAX_RECORDS or (grants and self.purpose == "run"):
                    c.fail()
                self._publish_grant(grants)
            return self
        except BaseException:
            self.stack.close()
            raise

    from .lifecycle_claim_authority import guarded_actor

    @guarded_actor
    def _publish_grant(self, grants):
        if len(grants) >= c.MAX_RECORDS:
            c.fail()
        self.grant = {
            "schema": "idarsi.lifecycle-actor/v2",
            "sequence": len(grants) + 1,
            "predecessor_digest": c.digest(grants[-1]) if grants else None,
            "declaration_digest": c.digest(self.declared),
            "actor_epoch": str(uuid.uuid4())
            if grants
            else self.declared["actor_epoch"],
            "purpose": self.purpose,
        }
        identity = {
            "schema": "idarsi.lifecycle-actor-process/v2",
            "declaration_digest": c.digest(self.declared),
            "actor_epoch": self.grant["actor_epoch"],
            "process": lifecycle_identity.validate(
                self.adapter.actor_process(self.declared), self.declared
            ),
        }
        self.grant["process_digest"] = c.digest(identity)
        with child_directory(self.fd, "actors") as directory:
            publish(directory, self.grant["actor_epoch"] + ".json", identity)
        with child_directory(self.fd, "epochs") as directory:
            publish(directory, f"{self.grant['sequence']:08d}.json", self.grant)

    def _claim_cleanup(self):
        """Only after BOTH actor locks: cancel, fence, drain, then grant epoch."""
        if self.adapter is None:
            c.fail("adapter_unavailable")
        _allocation_authority(
            self.fd,
            self.declared,
            self.adapter,
            slots=self.slots,
            nonce=self.nonce,
            expected=self.expected,
        )
        # No writes have occurred before slot+supervisor ownership. Healthy
        # actors (including a busy supervisor after acquiring slot) are untouched.
        self.adapter.verify_context(self.declared)
        chain = self.slots.chain(self.fd, self.declared)
        if chain and chain[-1][0]["disposition"] != "cleanup_needed":
            c.fail()
        self.slots.request_cancel(self.nonce, self.expected)
        self._cleanup_cancelled = True
        try:
            with _claim_resources(self.fd):
                self.slots.declared(self.fd, self.nonce, self.expected)
                _allocation_authority(
                    self.fd,
                    self.declared,
                    self.adapter,
                    slots=self.slots,
                    nonce=self.nonce,
                    expected=self.expected,
                )
                self.adapter.verify_context(self.declared)
                close_admission(self.fd, self.declared)
                grants = epochs(self.fd, self.declared)
                baseline = c.digest(mutations(self.fd, self.declared, grants))
        except BaseException:
            # Safe cancellation remains obligatory even if publication or an
            # old operation journal is uncertain. This runs AFTER releasing RES.
            try:
                self.adapter.quiesce(self.declared)
            except Exception:
                pass
            raise
        # Never wait for/drain workers under resources. Holding the actor locks
        # is NOT evidence that an orphan worker or appliance is gone.
        self.adapter.quiesce(self.declared)
        with _claim_resources(self.fd):
            self.slots.declared(self.fd, self.nonce, self.expected)
            _allocation_authority(
                self.fd,
                self.declared,
                self.adapter,
                slots=self.slots,
                nonce=self.nonce,
                expected=self.expected,
            )
            self.adapter.verify_context(self.declared)
            if (
                epochs(self.fd, self.declared) != grants
                or c.digest(mutations(self.fd, self.declared, grants)) != baseline
                or "closed.json" not in names(self.fd)
            ):
                c.fail("worker_scope_uncertain")
            self._publish_grant(grants)
        return self

    def __exit__(self, *exc):
        self.stack.close()

    def check(self, *, cleanup=False, allow_unsettled=False) -> None:
        """Resources lock must already be held; no slot reacquisition."""
        self.slots.declared(self.fd, self.nonce, self.expected)
        _allocation_authority(
            self.fd,
            self.declared,
            self.adapter,
            slots=self.slots,
            nonce=self.nonce,
            expected=self.expected,
        )
        if self.tainted or epochs(self.fd, self.declared)[-1] != self.grant:
            c.fail()
        if self.adapter is not None:
            self.adapter.verify_context(self.declared)
        chain = self.slots.chain(self.fd, self.declared)
        if chain and chain[-1][0]["disposition"] != "cleanup_needed":
            c.fail()
        if not cleanup and (
            {"revocation.json", "closed.json", "preparation-revocation.json"}
            & names(self.fd)
            or cancellation(self.fd, self.declared)
        ):
            c.fail("cancelled")
        if not allow_unsettled and any(
            item["authorized"] and not item["settled"]
            for item in mutations(
                self.fd, self.declared, epochs(self.fd, self.declared)
            )
        ):
            c.fail("backend_request_unsettled")

    def authorize_allocation(self, *, inventory=None) -> None:
        """MUST complete durably before any allocator or backend mutation."""
        if self.purpose != "run":
            c.fail("ownership_unproved")
        from .lifecycle_claim_authority import optional_positive

        with (
            locked(self.fd, ".resources.lock") as handle,
            optional_positive(self.adapter),
        ):
            self.check()
            if "allocation.json" in names(self.fd):
                c.fail()
            value = {
                "schema": "idarsi.lifecycle-allocation/v2",
                "declaration_digest": c.digest(self.declared),
                "actor_epoch": self.declared["actor_epoch"],
            }
            try:
                if inventory is not None:
                    from .lifecycle_worker_inventory import WorkerInventory
                    from .lifecycle_store import ADMISSION_ALLOCATION

                    if type(inventory) is not WorkerInventory:
                        c.fail("ownership_unproved")
                    _allocation_authority(
                        self.fd,
                        self.declared,
                        self.adapter,
                        slots=self.slots,
                        nonce=self.nonce,
                        expected=self.expected,
                        inventory=inventory,
                    )
                    anchor = inventory.initialize_permit(self, handle)
                    value = dict(
                        value, schema=ADMISSION_ALLOCATION, ordinary_admission=anchor
                    )
                from .lifecycle_authorization_floor import consume

                consume(self.fd, self.declared)
                publish(self.fd, "allocation.json", value)
            except BaseException:
                self.tainted = True
                raise

    @contextlib.contextmanager
    def resource_session(self):
        """Acquire resources exactly once; graph locks may be taken inside."""
        with locked(self.fd, ".resources.lock") as handle:
            self.check(cleanup=True, allow_unsettled=True)
            boundary = _MutationBoundary(self, handle)
            token = _CURRENT_RESOURCES.set(boundary)
            try:
                yield boundary
            finally:
                boundary._active = False
                _CURRENT_RESOURCES.reset(token)

    def mutate(self, action: str, target: str, validate, rpc):
        """Compatibility fixture API; production uses typed resource sessions."""
        from .lifecycle_kvm import KvmLifecycleAdapter

        if isinstance(self.adapter, KvmLifecycleAdapter):
            self.adapter._refuse_native_actor(self)
            c.refuse_native()
        with self.resource_session() as boundary:
            return self._journal_mutation(boundary, action, target, {}, validate, rpc)

    def _journal_mutation(
        self,
        boundary,
        action,
        target,
        parameters,
        validate,
        rpc,
        *,
        _typed_operation=None,
        _issuer=None,
    ):
        if (
            not isinstance(boundary, _MutationBoundary)
            or boundary.actor is not self
            or not boundary._active
        ):
            c.fail("ownership_unproved")
        if _typed_operation is None:
            from .lifecycle_kvm import KvmLifecycleAdapter

            if isinstance(self.adapter, KvmLifecycleAdapter):
                self.adapter._refuse_native_actor(self)
                c.refuse_native()
        # Planned builder/probe retirement is normal run work, not permission
        # to cross the permanent cancellation fence. The fixed adapter must
        # additionally restrict the target to a prospective builder/probe.
        retiring = (
            self.purpose == "run"
            and parameters == {"stage": "provision"}
            and action
            in (
                "remove_owned_domain",
                "remove_owned_overlay",
                "remove_owned_cache_stage",
            )
        )
        cleanup = action in c.CLEANUP and not retiring
        if action not in ACTIONS or (self.purpose == "cleanup" and not cleanup):
            c.fail("ownership_unproved")
        if not any(
            item["identity"] == target and item["kind"] == ACTIONS[action]
            for item in self.declared["resource_intents"]
        ):
            c.fail("ownership_unproved")
        self.check(cleanup=cleanup)
        if "allocation.json" not in names(self.fd) or self.adapter is None:
            c.fail("adapter_unavailable")
        if cleanup and "closed.json" not in names(self.fd):
            c.fail("ownership_unproved")
        identifier = str(uuid.uuid4())
        with child_directory(self.fd, "mutations") as parent:
            if len(names(parent)) >= c.MAX_RECORDS:
                c.fail()
            os.mkdir(identifier, 0o700, dir_fd=parent)
            os.fsync(parent)
            with child_directory(parent, identifier) as operation:
                intent = {
                    "schema": "idarsi.lifecycle-mutation/v2",
                    "operation": identifier,
                    "declaration_digest": c.digest(self.declared),
                    "actor_epoch": self.grant["actor_epoch"],
                    "action": action,
                    "target": target,
                    "parameters": deepcopy(parameters),
                }
                publish(operation, "intent.json", intent)

                def phase(name, evidence=None):
                    publish(
                        operation,
                        name + ".json",
                        {
                            "schema": "idarsi.lifecycle-mutation-phase/v2",
                            "intent_digest": c.digest(intent),
                            "phase": name,
                            "evidence": evidence,
                        },
                    )

                try:
                    validate()
                except Exception:
                    phase("refused", {"reason": "execution_failed"})
                    raise
                phase("validated")
                self.check(cleanup=cleanup)
                try:
                    phase("authorization")
                except BaseException:
                    self.tainted = True
                    raise
                if _typed_operation is None:
                    result = rpc()  # compatibility mutate cannot mint a capability
                else:
                    if (
                        _issuer is not _DISPATCH_ISSUER
                        or _CURRENT_DISPATCH.get() is not None
                    ):
                        c.fail("ownership_unproved")
                    capability = _AuthorizedDispatch(
                        _issuer, boundary, _typed_operation, intent
                    )
                    token = _CURRENT_DISPATCH.set(capability)
                    try:
                        capability.verify(self.declared)
                        result = rpc()
                    finally:
                        capability._active = False
                        _CURRENT_DISPATCH.reset(token)
                evidence = self.adapter.confirm(intent, result)
                phase("settled", evidence)
                return result

    def settle(self, outcome: str) -> dict:
        """Retain uncertain dispatches; no retry or guessed libvirt barrier."""
        if outcome not in OUTCOMES:
            c.fail()
        from . import lifecycle_lease_commit as lease_commit

        if lease_commit.profile(self.adapter):
            with locked(self.fd, ".resources.lock") as resources_lock:
                chain = self.slots.chain(self.fd, self.declared)
                if chain and chain[-1][0]["disposition"] == "cleaned":
                    return _finalize_cleaned(
                        self.slots,
                        self.fd,
                        self.declared,
                        self.adapter,
                        chain[-1][0],
                        resources_lock=resources_lock,
                    )
        try:
            with locked(self.fd, ".resources.lock"):
                self.check(cleanup=True, allow_unsettled=True)
                close_admission(self.fd, self.declared)
                allocated = "allocation.json" in names(self.fd)
                operations = mutations(
                    self.fd, self.declared, epochs(self.fd, self.declared)
                )
        except Exception:
            # Uncertain publication prohibits more authority writes/deletion,
            # not safe cancellation of already identified workers. The adapter
            # must independently validate identity/context before signalling.
            if self.adapter is not None:
                try:
                    self.adapter.quiesce(self.declared)
                except Exception:
                    pass
            raise
        if outcome == "passed" and any(
            op["refused"] or (op["authorized"] and not op["settled"])
            for op in operations
        ):
            outcome = "failed"
        unsettled = any(op["authorized"] and not op["settled"] for op in operations)
        reason = "backend_request_unsettled" if unsettled else None
        if self.adapter is None:
            reason = reason or "adapter_unavailable"
        else:
            try:
                # Never wait for workers under resources, nor infer quiescence
                # merely because this actor acquired supervisor authority.
                self.adapter.quiesce(self.declared)
            except c.LifecycleError as exc:
                reason = reason or exc.lifecycle_reason
            except (RunError, OSError, ValueError, TypeError, KeyError):
                reason = reason or "worker_scope_uncertain"
            if allocated and reason is None:
                try:
                    with locked(self.fd, ".resources.lock"):
                        self.check(cleanup=True, allow_unsettled=True)
                        outcome = reconcile_execution_outcome(
                            self.fd, self.declared, outcome
                        )
                except (
                    c.LifecycleError,
                    RunError,
                    OSError,
                    ValueError,
                    TypeError,
                    KeyError,
                ):
                    reason = "worker_scope_uncertain"
            if allocated and reason is None:
                try:
                    _allocation_authority(
                        self.fd,
                        self.declared,
                        self.adapter,
                        slots=self.slots,
                        nonce=self.nonce,
                        expected=self.expected,
                    )
                    self.adapter.cleanup(self)
                except c.LifecycleError as exc:
                    reason = exc.lifecycle_reason
                except (RunError, OSError, ValueError, TypeError, KeyError):
                    operations = mutations(
                        self.fd, self.declared, epochs(self.fd, self.declared)
                    )
                    reason = (
                        "backend_request_unsettled"
                        if any(
                            op["authorized"] and not op["settled"] for op in operations
                        )
                        else "ownership_unproved"
                    )
        from .lifecycle_claim_authority import optional_positive

        with (
            locked(self.fd, ".resources.lock") as resources_lock,
            optional_positive(self.adapter),
        ):
            self.check(cleanup=True, allow_unsettled=True)
            adapter_proof = None
            if not allocated and reason is None:
                require_no_authorization(self.fd, self.declared)
                if operations:
                    c.fail()
                if "revocation.json" not in names(self.fd):
                    publish(
                        self.fd,
                        "revocation.json",
                        {
                            "schema": "idarsi.lifecycle-revocation/v2",
                            "declaration_digest": c.digest(self.declared),
                            "actor_epoch": self.declared["actor_epoch"],
                        },
                    )
                proof = bundle(self.fd, self.declared, self.grant, outcome, None)
                return self.slots.append(
                    self.fd,
                    self.declared,
                    self.grant["actor_epoch"],
                    "no_allocation",
                    "startup_revoked",
                    proof,
                )
            if reason is None:
                operations = mutations(
                    self.fd, self.declared, epochs(self.fd, self.declared)
                )
                if any(op["authorized"] and not op["settled"] for op in operations):
                    reason = "backend_request_unsettled"
                else:
                    adapter_proof = self.adapter.terminal(self.declared)
                    self.adapter.verify_terminal(self.declared, adapter_proof)
            if reason == "worker_scope_uncertain" and outcome == "passed":
                outcome = "unknown"  # an unverified caller report is not worker success
            proof = bundle(self.fd, self.declared, self.grant, outcome, adapter_proof)
            receipt = self.slots.append(
                self.fd,
                self.declared,
                self.grant["actor_epoch"],
                "cleanup_needed" if reason else "cleaned",
                reason
                or (
                    "execution_failed"
                    if outcome == "failed"
                    else "cancelled"
                    if outcome == "cancelled"
                    else None
                ),
                proof,
            )
            if reason is None and lease_commit.profile(self.adapter):
                return _finalize_cleaned(
                    self.slots,
                    self.fd,
                    self.declared,
                    self.adapter,
                    receipt,
                    resources_lock=resources_lock,
                )
            return receipt


@dataclass(frozen=True)
class _TypedOperation:
    action: str
    target: str
    _parameters: bytes

    @classmethod
    def make(cls, action: str, target: str, parameters: dict):
        c.identifier(target)
        if action not in ACTIONS or type(parameters) is not dict:
            c.fail()
        return cls(action, target, c.canonical(parameters))

    @property
    def parameters(self):
        return json.loads(self._parameters)


class _MutationBoundary:
    """Private live lock scope, not serializable authority or a bypass flag."""

    def __init__(self, actor, handle):
        self.actor, self._handle, self._active = actor, handle, True
        self._pid, self._thread = os.getpid(), threading.get_ident()

    from .lifecycle_claim_authority import guarded_dispatch

    @guarded_dispatch
    def _dispatch(self, operation: _TypedOperation):
        if not self._active or type(operation) is not _TypedOperation:
            c.fail("ownership_unproved")
        if _CURRENT_DISPATCH.get() is not None:
            c.fail("ownership_unproved")
        if self._pid != os.getpid() or self._thread != threading.get_ident():
            c.fail("worker_scope_uncertain")
        before = os.fstat(self._handle)
        now = os.stat(".resources.lock", dir_fd=self.actor.fd, follow_symlinks=False)
        if (before.st_dev, before.st_ino) != (now.st_dev, now.st_ino):
            c.fail()
        return self.actor._journal_mutation(
            self,
            operation.action,
            operation.target,
            operation.parameters,
            lambda: self.actor.adapter.validate_operation(operation, self),
            lambda: self.actor.adapter.execute_operation(operation, self),
            _typed_operation=operation,
            _issuer=_DISPATCH_ISSUER,
        )


@contextlib.contextmanager
def _worker_resource_session(slots, nonce, expected, actor_epoch, worker, adapter):
    """Worker RES -> GRAPH; no actor/supervisor lock acquisition or inherited fd."""
    with slots.open(nonce) as fd, locked(fd, ".resources.lock") as handle:
        declared = slots.declared(fd, nonce, expected)
        _allocation_authority(
            fd, declared, adapter, slots=slots, nonce=nonce, expected=expected
        )
        grants = epochs(fd, declared)
        if not grants or grants[-1]["actor_epoch"] != actor_epoch:
            c.fail("cancelled")
        adapter.verify_worker(fd, declared, grants[-1], worker)
        proxy = Actor.__new__(Actor)
        proxy.slots, proxy.nonce, proxy.expected = slots, nonce, deepcopy(expected)
        proxy.fd, proxy.declared, proxy.grant = fd, declared, grants[-1]
        proxy.adapter, proxy.purpose, proxy.tainted = (
            adapter,
            grants[-1]["purpose"],
            False,
        )
        proxy.check(cleanup=proxy.purpose == "cleanup")
        boundary = _MutationBoundary(proxy, handle)
        token = _CURRENT_RESOURCES.set(boundary)
        try:
            yield boundary
        finally:
            boundary._active = False
            _CURRENT_RESOURCES.reset(token)


@contextlib.contextmanager
def _claim_resources(fd):
    """Bounded orphan claim, allowing a cancelled worker to drop resources."""
    deadline = time.monotonic() + RESOURCE_CLAIM_SECONDS
    with contextlib.ExitStack() as stack:
        while True:
            try:
                handle = stack.enter_context(locked(fd, ".resources.lock"))
                break
            except c.LifecycleError as exc:
                if exc.lifecycle_reason != "actor_busy" or time.monotonic() >= deadline:
                    raise
                time.sleep(min(0.01, max(0, deadline - time.monotonic())))
        yield handle


def reconcile(slots: Slots, nonce: str, expected: dict, adapter=None) -> dict:
    """On-demand exact new-generation cleanup; no daemon or TTL reclamation."""
    current = inspect(slots, nonce, expected, adapter)
    if current["consumable"]:
        return current
    from .lifecycle_lease_commit import profile

    if current["disposition"] == "cleaned" and profile(adapter):
        # Original-owner finalization only; no recovery permit is reconstructed.
        try:
            with (
                slots.open(nonce) as fd,
                locked(fd, ".slot.lock"),
                locked(fd, ".supervisor.lock"),
                locked(fd, ".resources.lock") as resources_lock,
            ):
                declared = slots.declared(fd, nonce, expected)
                chain = slots.chain(fd, declared)
                if (
                    not chain
                    or c.digest(chain[-1][0]) != current["settlement_receipt_digest"]
                    or chain[-1][0]["disposition"] != "cleaned"
                ):
                    c.fail("journal_uncertain")
                _allocation_authority(
                    fd, declared, adapter, slots=slots, nonce=nonce, expected=expected
                )
                verified_terminal(
                    fd, declared, *chain[-1], adapter, require_commit=False
                )
                try:
                    _finalize_cleaned(
                        slots,
                        fd,
                        declared,
                        adapter,
                        chain[-1][0],
                        resources_lock=resources_lock,
                    )
                except (
                    c.LifecycleError,
                    RunError,
                    OSError,
                    ValueError,
                    TypeError,
                    KeyError,
                ):
                    pass  # cleaned is immutable; retained/unconsumable, never contradict it
        except c.LifecycleError as exc:
            if exc.lifecycle_reason != "actor_busy":
                raise
            return {**current, "reason": "actor_busy"}
        return inspect(slots, nonce, expected, adapter)
    claimant = Actor(slots, nonce, expected, adapter, purpose="cleanup")
    try:
        with claimant as actor:
            actor.settle(
                current["outcome"] if current["outcome"] in OUTCOMES else "unknown"
            )
    except c.LifecycleError as exc:
        if exc.lifecycle_reason != "actor_busy":
            raise
        # Slot/supervisor contention is read-only. Resources contention occurs
        # only AFTER an orphan claim and may legitimately leave cancellation.
        if claimant._cleanup_cancelled:
            # The worker may still be in an uncertain journal publication.
            # Cancellation was positively published by THIS claimant; do not
            # turn a known lock-contention blocker into an inspection error.
            current = {**current, "phase": "cancelling"}
        return {**current, "reason": "actor_busy"}
    return inspect(slots, nonce, expected, adapter)


def _finalize_cleaned(slots, fd, declared, adapter, receipt, *, resources_lock):
    from . import lifecycle_lease_commit as lease_commit

    try:
        return lease_commit.finalize(
            slots, fd, declared, adapter, receipt, resources_lock=resources_lock
        )
    except BaseException:
        # A committed transaction is irreversible even if notification/return
        # failed. NEVER append a contradictory cleanup_needed successor.
        gate = getattr(adapter, "_claim_gate", None)
        if (gate is None or gate.state == "completed") and lease_commit.committed(
            adapter
        ):
            return receipt
        raise
