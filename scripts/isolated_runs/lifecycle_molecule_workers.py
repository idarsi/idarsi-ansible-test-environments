"""Ordinary-worker component, deliberately separate from the native registry.

No executable selection, spawn implementation, recovery loader or default
transport is provided. An independently supplied backend stages a blocked scope;
release is its sole, nonblocking execution gate. All backend observation/polling
is bounded. Quiescence must positively close the entire scope, not just its root.
The backend is trusted code, never selected by a request/journal. Same boot,
endpoint/context, owning UID and cooperative trusted source only. Mixed inventory
requires explicit WorkerInventory/CombinedWorkers selection; standalone remains
the default. No production transport or native ordinary containment is provided.
"""

from __future__ import annotations

import contextlib
import json
import os
import time
from dataclasses import dataclass
from typing import Protocol
import uuid

from . import lifecycle_contract as c
from . import lifecycle_identity as identity
from .lifecycle_control import prepare_request
from .lifecycle_runtime import _worker_resource_session, epochs, worker_start_gate
from .lifecycle_store import (
    cancellation,
    child_directory,
    locked,
    names,
    publish,
    read,
    validate_allocation,
)

INTENT = "idarsi.lifecycle-molecule-worker/v2"
PROCESS = "idarsi.lifecycle-molecule-process/v2"
RELEASE = "idarsi.lifecycle-molecule-release/v2"
CLOSURE = "idarsi.lifecycle-molecule-closure/v2"
ADMISSION = "ordinary-admission.json"
RESULT = "idarsi.lifecycle-molecule-result/v2"


def _object(blob):
    if type(blob) is not bytes:
        c.fail("context_changed")
    from .readonly import strict_json

    value = strict_json(blob)
    if type(value) is not dict or c.canonical(value) != blob:
        c.fail("context_changed")
    return value


@dataclass(frozen=True)
class MoleculeInvocation:
    """Canonical PREP, full raw normalized config, semantic ENV and controller.

    Construct independently at qualification; retain this frozen value for
    launch. ENV is not an existing PREP/selection field, so its independent
    freeze is explicit here, not inferred from a configuration projection.
    """

    preparation_json: bytes
    configuration_json: bytes
    environment_json: bytes
    controller_json: bytes

    def __post_init__(self):
        requested, configuration, environment, controller = (
            _object(blob)
            for blob in (
                self.preparation_json,
                self.configuration_json,
                self.environment_json,
                self.controller_json,
            )
        )
        prepare_request(requested, controller)
        if (
            any(
                type(key) is not str or type(value) is not str
                for key, value in environment.items()
            )
            or not configuration
        ):
            c.fail("context_changed")
        # Bound the aggregate now, not after workload preparation/allocation.
        _ = self.digest

    @property
    def digest(self):
        return c.digest(
            {
                "preparation": _object(self.preparation_json),
                "configuration": _object(self.configuration_json),
                "environment": _object(self.environment_json),
                "controller": _object(self.controller_json),
            }
        )

    def verify(self, declared):
        requested = _object(self.preparation_json)
        configuration = _object(self.configuration_json)
        if (
            any(
                requested[key] != declared[key]
                for key in (
                    "nonce",
                    "execution",
                    "admission_token",
                    "role",
                    "scenario",
                    "controller",
                )
            )
            or declared["generation"] != requested["execution"]
            or _object(self.controller_json) != declared["controller"]
            or c.digest(configuration) != declared["workload"]["configuration_digest"]
            or configuration.get("_idarsi_lifecycle_role_source_digest")
            != declared["workload"]["source_digest"]
        ):
            c.fail("context_changed")


@dataclass(frozen=True)
class BlockedWorker:
    """Backend-owned blocked scope and live pidfd; no inherited authority FDs."""

    handle: object
    pidfd: int


class OrdinaryWorkerBackend(Protocol):
    def stage(
        self, invocation: MoleculeInvocation, worker_identity: str
    ) -> BlockedWorker: ...
    def observe(self, handle: BlockedWorker, declared: dict) -> dict: ...
    def release(self, handle: BlockedWorker) -> None: ...
    def poll(self, handle: BlockedWorker) -> int | None: ...
    def quiesce(self, declared: dict) -> None: ...
    def terminal(self, declared: dict) -> dict: ...


def execution_outcomes(fd, declared):
    """Revalidate immutable ordinary results without a caller or backend opinion."""
    from .lifecycle_runtime import epochs
    from .lifecycle_workers import JOB

    outcomes, admitted = [], None
    grants = {row["actor_epoch"] for row in epochs(fd, declared)}
    with child_directory(fd, "workers") as parent:
        present = names(parent)
        admission = read(parent, ADMISSION) if ADMISSION in present else None
        for worker in sorted(present - {ADMISSION}):
            c.identifier(worker)
            with child_directory(parent, worker) as directory:
                job = read(directory, "intent.json")
                if type(job) is not dict:
                    c.fail("worker_scope_uncertain")
                if job.get("schema") == JOB:
                    continue  # native completion is independently checked by terminal proofs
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
                c.hexadecimal(job["invocation_digest"])
                if (
                    job["schema"] != INTENT
                    or job["worker"] != worker
                    or admission != job
                    or admitted is not None
                    or job["declaration_digest"] != c.digest(declared)
                    or job["actor_epoch"] not in grants
                    or names(directory)
                    != {
                        "intent.json",
                        "process.json",
                        "release-intent.json",
                        "released.json",
                        "closure.json",
                        "result.json",
                    }
                ):
                    c.fail("worker_scope_uncertain")
                admitted = job
                process = _process(read(directory, "process.json"), job, declared)
                for name, phase in (
                    ("release-intent.json", "releasing"),
                    ("released.json", "released"),
                ):
                    _release(read(directory, name), job, process, phase)
                closure = read(directory, "closure.json")
                OrdinaryWorkerRegistry._closure(closure, job, process)
                outcomes.append(
                    OrdinaryWorkerRegistry._result(
                        read(directory, "result.json"),
                        declared,
                        job,
                        process,
                        closure,
                    )
                )
        if admission != admitted:
            c.fail("worker_scope_uncertain")
    return tuple(outcomes)


def _pidfd(fd, process):
    c.integer(fd, minimum=3)
    info = os.fstat(fd)
    # Inspect only the specifically supplied descriptor, not unrelated PIDs.
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as stream:
        fields = dict(line.rstrip().split(":", 1) for line in stream if ":" in line)
    if fields.get("Pid", "").strip() != str(process["pid"]):
        c.fail("worker_scope_uncertain")
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "pid": process["pid"],
        "start": process["start"],
        "boot": process["boot"],
    }


def _intent(value, declared, invocation):
    c.exact(
        value,
        {"schema", "worker", "declaration_digest", "actor_epoch", "invocation_digest"},
    )
    c.identifier(value["worker"])
    c.identifier(value["actor_epoch"])
    if (
        value["schema"] != INTENT
        or value["declaration_digest"] != c.digest(declared)
        or value["actor_epoch"] != declared["actor_epoch"]
        or value["invocation_digest"] != invocation.digest
    ):
        c.fail("ownership_unproved")
    return value


def _process(value, intent, declared):
    c.exact(value, {"schema", "intent_digest", "process", "pidfd"})
    process = identity.validate(value["process"], declared)
    pair = value["pidfd"]
    c.exact(pair, {"device", "inode", "pid", "start", "boot"})
    for key in ("device", "inode"):
        c.integer(pair[key], minimum=0)
    if (
        value["schema"] != PROCESS
        or value["intent_digest"] != c.digest(intent)
        or any(pair[key] != process[key] for key in ("pid", "start", "boot"))
    ):
        c.fail("ownership_unproved")
    return value


def _release(value, intent, process, phase):
    c.exact(value, {"schema", "intent_digest", "process_digest", "phase"})
    if value != {
        "schema": RELEASE,
        "intent_digest": c.digest(intent),
        "process_digest": c.digest(process),
        "phase": phase,
    }:
        c.fail("ownership_unproved")


class _Child:
    def __init__(self, backend, handle, registry):
        self.backend, self.handle, self.registry, self.returncode = (
            backend,
            handle,
            registry,
            None,
        )

    def poll(self):
        try:
            result = self.backend.poll(self.handle)
            if result is not None and type(result) is not int:
                c.fail("worker_scope_uncertain")
        except Exception:
            self.registry._poll_error = True
            raise
        if result is not None:
            if len(self.registry._poll_statuses) >= c.MAX_RECORDS:
                self.registry._poll_error = True
                c.fail("worker_scope_uncertain")
            self.registry._poll_statuses.append(result)
        self.returncode = result
        return result


class OrdinaryWorkerRegistry:
    """Ordinary-family journal. Constructors do not touch the filesystem.

    An incomplete/ambiguous launch is sticky unresolved, including reconstructed
    registries: partial records cannot be retried or upgraded into closure.
    A shared inventory is opt-in trusted constructor data, never journal policy.
    """

    def __init__(
        self, *, slots, nonce, expected, invocation: MoleculeInvocation, inventory=None
    ):
        if type(invocation) is not MoleculeInvocation:
            c.fail("context_changed")
        self.slots, self.nonce = slots, nonce
        self._expected = c.canonical(expected)
        self.invocation = invocation
        self.inventory = inventory
        if inventory is not None:
            from .lifecycle_worker_inventory import WorkerInventory

            if type(inventory) is not WorkerInventory:
                c.fail("source_changed")
            inventory.matches(slots, nonce, expected, invocation=invocation)
        self._backend = None
        self._uncertain = False
        self._poll_statuses = []
        self._poll_error = False
        self._closed_rows = None
        self._owner = None  # only independently selected composite code may bind an allocator owner

    def _allocation(self, fd, declared, grant):
        if grant["purpose"] != "run" or grant["actor_epoch"] != declared["actor_epoch"]:
            c.fail("cancelled")
        allocation = validate_allocation(read(fd, "allocation.json"), declared, fd=fd)
        if self.inventory is not None:
            self.inventory.allocation(fd, declared)
        elif "ordinary_admission" in allocation:
            c.fail("ownership_unproved")

    def _bind(self, fd, declared):
        if self.slots.declared(fd, self.nonce, json.loads(self._expected)) != declared:
            c.fail("context_changed")
        self.invocation.verify(declared)

    def _records(self, fd, declared, worker):
        c.identifier(worker)
        with (
            child_directory(fd, "workers") as parent,
            child_directory(parent, worker) as directory,
        ):
            present = names(directory)
            if (
                not {
                    "intent.json",
                    "process.json",
                    "release-intent.json",
                    "released.json",
                }
                <= present
            ):
                c.fail("worker_scope_uncertain")
            if present - {
                "intent.json",
                "process.json",
                "release-intent.json",
                "released.json",
                "closure.json",
                "result.json",
            }:
                c.fail("worker_scope_uncertain")
            intent = _intent(read(directory, "intent.json"), declared, self.invocation)
            if intent["worker"] != worker or read(parent, ADMISSION) != intent:
                c.fail("ownership_unproved")
            process = _process(read(directory, "process.json"), intent, declared)
            _release(
                read(directory, "release-intent.json"), intent, process, "releasing"
            )
            _release(read(directory, "released.json"), intent, process, "released")
            return intent, process

    def launch(
        self, *, actor, invocation: MoleculeInvocation, backend: OrdinaryWorkerBackend
    ):
        if self is not None and self._owner is not None:
            self._owner._refuse_native_actor(actor)
        elif actor is not None:
            from .lifecycle_kvm import KvmLifecycleAdapter

            if type(actor.adapter) is KvmLifecycleAdapter:
                actor.adapter._refuse_native_actor(actor)
        c.refuse_native()
        expected = json.loads(self._expected)
        if (
            self._uncertain
            or self._backend is not None
            or actor.purpose != "run"
            or actor.tainted
            or self.inventory is not None
            and getattr(actor, "_ordinary_start_attempted", False)
            or actor.slots is not self.slots
            or actor.nonce != self.nonce
            or actor.expected != expected
            or invocation != self.invocation
        ):
            c.fail("ownership_unproved")
        invocation.verify(actor.declared)
        worker = str(uuid.uuid4())
        intent = {
            "schema": INTENT,
            "worker": worker,
            "declaration_digest": c.digest(actor.declared),
            "actor_epoch": actor.grant["actor_epoch"],
            "invocation_digest": invocation.digest,
        }
        self._backend = backend  # fixed in-process injection; never load it from JSON
        try:
            with worker_start_gate(
                self.slots,
                self.nonce,
                expected,
                actor.grant["actor_epoch"],
                actor.adapter,
            ):
                self._allocation(actor.fd, actor.declared, actor.grant)
                if self.inventory is not None:
                    # Deny a replacement registry retry in this same live run.
                    # Across a crash the existing one-run-epoch rule forbids
                    # reentry; this flag is NEVER used to prove nonadmission.
                    actor._ordinary_start_attempted = True
                with child_directory(actor.fd, "workers") as parent:
                    existing = names(parent)
                    if self.inventory is not None:
                        snapshot = self.inventory.scan(actor.fd, actor.declared)
                        existing = set(snapshot.family("ordinary"))
                        if snapshot.value["admission_digest"] is not None:
                            c.fail("worker_scope_uncertain")
                    if existing:  # no retry/adoption; mixed mode is explicit
                        c.fail("worker_scope_uncertain")
                    if self.inventory is not None:
                        self.inventory.consume_permit(actor, intent)
                        self.inventory.consumed_permit(actor.fd, actor.declared, intent)
                    publish(parent, ADMISSION, intent)
                    os.mkdir(worker, 0o700, dir_fd=parent)
                    os.fsync(parent)
                    with child_directory(parent, worker) as directory:
                        publish(directory, "intent.json", intent)
            # Staging may wait for a blocked child. Never do so under RES.
            if self.inventory is not None:
                self.inventory.consumed_permit(actor.fd, actor.declared, intent)
            handle = backend.stage(invocation, worker)
            if type(handle) is not BlockedWorker:
                c.fail("worker_scope_uncertain")
            observed = json.loads(
                c.canonical(
                    identity.validate(
                        backend.observe(handle, actor.declared), actor.declared
                    )
                )
            )
            process = {
                "schema": PROCESS,
                "intent_digest": c.digest(intent),
                "process": observed,
                "pidfd": _pidfd(handle.pidfd, observed),
            }
            with worker_start_gate(
                self.slots,
                self.nonce,
                expected,
                actor.grant["actor_epoch"],
                actor.adapter,
            ):
                self._allocation(actor.fd, actor.declared, actor.grant)
                if self.inventory is not None:
                    self.inventory.consumed_permit(actor.fd, actor.declared, intent)
                with (
                    child_directory(actor.fd, "workers") as parent,
                    child_directory(parent, worker) as directory,
                ):
                    publish(directory, "process.json", process)
            with worker_start_gate(
                self.slots,
                self.nonce,
                expected,
                actor.grant["actor_epoch"],
                actor.adapter,
            ):
                self._allocation(actor.fd, actor.declared, actor.grant)
                if self.inventory is not None:
                    self.inventory.consumed_permit(actor.fd, actor.declared, intent)
                if (
                    backend.observe(handle, actor.declared) != observed
                    or _pidfd(handle.pidfd, observed) != process["pidfd"]
                ):
                    c.fail("worker_scope_uncertain")
                with (
                    child_directory(actor.fd, "workers") as parent,
                    child_directory(parent, worker) as directory,
                ):
                    releasing = {
                        "schema": RELEASE,
                        "intent_digest": c.digest(intent),
                        "process_digest": c.digest(process),
                        "phase": "releasing",
                    }
                    publish(directory, "release-intent.json", releasing)
                    actor.check()
                    self._allocation(actor.fd, actor.declared, actor.grant)
                    if self.inventory is not None:
                        self.inventory.consumed_permit(actor.fd, actor.declared, intent)
                    # Sole execution gate. Backend contract: bounded/nonblocking.
                    backend.release(handle)
                    publish(
                        directory, "released.json", dict(releasing, phase="released")
                    )
            return _Child(backend, handle, self)
        except BaseException:
            self._uncertain = True
            raise

    def verify_worker(self, fd, declared, grant, worker):
        self._bind(fd, declared)
        if self._uncertain or epochs(fd, declared)[-1] != grant:
            c.fail("worker_scope_uncertain")
        self._allocation(fd, declared, grant)
        if self.inventory is not None:
            if worker not in self.inventory.scan(fd, declared).family("ordinary"):
                c.fail("ownership_unproved")
        _, process = self._records(fd, declared, worker)
        if identity.current(declared) != process["process"]:
            c.fail("ownership_unproved")

    def _waiting_identity(self, actor_epoch, worker, stop_reason):
        """Only immutable predecessors authorize waiting, NEVER dispatch."""
        reason = stop_reason()
        if reason:
            if reason not in ("cancelled", "client_lost"):
                c.fail("context_changed")
            c.fail("cancelled")
        with self.slots.open(self.nonce) as fd:
            declared = self.slots.declared(fd, self.nonce, json.loads(self._expected))
            self._bind(fd, declared)
            grants = epochs(fd, declared)
            if (
                not grants
                or grants[-1]["actor_epoch"] != actor_epoch
                or {"revocation.json", "closed.json", "preparation-revocation.json"}
                & names(fd)
                or cancellation(fd, declared)
            ):
                c.fail("cancelled")
            self._allocation(fd, declared, grants[-1])
            with (
                child_directory(fd, "workers") as parent,
                child_directory(parent, worker) as directory,
            ):
                # Only release publication may be in flight after sole GO.
                present = set(os.listdir(directory))
                if present - {
                    "intent.json",
                    "process.json",
                    "release-intent.json",
                    "released.json",
                    ".pending-released.json",
                    ".write-released.json",
                }:
                    c.fail("worker_scope_uncertain")
                intent = _intent(
                    read(directory, "intent.json"), declared, self.invocation
                )
                if intent["worker"] != worker or read(parent, ADMISSION) != intent:
                    c.fail("ownership_unproved")
                process = _process(read(directory, "process.json"), intent, declared)
                _release(
                    read(directory, "release-intent.json"), intent, process, "releasing"
                )
                if identity.current(declared) != process["process"]:
                    c.fail("ownership_unproved")

    @contextlib.contextmanager
    def resource_session(
        self,
        *,
        actor_epoch,
        worker,
        adapter,
        stop_reason=lambda: None,
        wait_seconds=2.0,
    ):
        """Source-selected worker handshake, then the unchanged real session.

        Bounded read-only waiting outside RES bridges sole GO to durable
        released.json/lock handoff. No GO retry or pending-record authority.
        Local stop/EOF callback and durable cancellation/epoch/fences are checked
        every attempt. A caller must supply its local stop/EOF callback when
        applicable; owning-client descriptors are not inherited. Failure or
        timeout performs no dispatch and writes no journal.
        """
        if type(wait_seconds) not in (int, float) or not 0 < wait_seconds <= 5:
            c.fail("context_changed")
        c.identifier(actor_epoch)
        c.identifier(worker)
        deadline = time.monotonic() + wait_seconds
        while True:
            self._waiting_identity(actor_epoch, worker, stop_reason)
            stack = contextlib.ExitStack()
            try:
                boundary = stack.enter_context(
                    _worker_resource_session(
                        self.slots,
                        self.nonce,
                        json.loads(self._expected),
                        actor_epoch,
                        worker,
                        adapter,
                    )
                )
            except c.LifecycleError as exc:
                stack.close()
                if exc.lifecycle_reason != "actor_busy":
                    raise
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    c.fail("worker_scope_uncertain")
                time.sleep(min(0.01, remaining))
                continue
            except BaseException:
                stack.close()
                raise
            # Do NOT retry an actor_busy raised by the workload's dispatch.
            with stack:
                reason = stop_reason()  # bounded local read, never a worker wait
                if reason:
                    if reason not in ("cancelled", "client_lost"):
                        c.fail("context_changed")
                    c.fail("cancelled")
                yield boundary
            return

    def quiesce(self, declared):
        """Drain outside RES, then publish positive whole-scope evidence."""
        try:
            self._quiesce(declared)
        except BaseException:
            self._uncertain = True
            raise

    def _quiesce(self, declared):
        with self.slots.open(self.nonce) as fd:
            self._bind(fd, declared)
        if self._backend is None:
            with (
                self.slots.open(self.nonce) as fd,
                child_directory(fd, "workers") as parent,
            ):
                if self.inventory is not None:
                    self.inventory.never_admitted(fd, declared)
                    return
                if names(parent) or "allocation.json" in names(fd):
                    c.fail("worker_scope_uncertain")
            return
        self._backend.quiesce(declared)
        if self._uncertain:
            c.fail("worker_scope_uncertain")
        closure = self._backend.terminal(declared)
        c.exact(closure, {"schema", "declaration_digest", "workers"})
        if (
            closure["schema"] != CLOSURE
            or closure["declaration_digest"] != c.digest(declared)
            or type(closure["workers"]) is not list
        ):
            c.fail("worker_scope_uncertain")
        with self.slots.open(self.nonce) as fd, locked(fd, ".resources.lock"):
            self._bind(fd, declared)
            with child_directory(fd, "workers") as parent:
                workers = (
                    names(parent) - {ADMISSION}
                    if self.inventory is None
                    else set(self.inventory.scan(fd, declared).family("ordinary"))
                )
                admission = _intent(read(parent, ADMISSION), declared, self.invocation)
                if workers != {admission["worker"]}:
                    c.fail("worker_scope_uncertain")
                if len(workers) != len(closure["workers"]):
                    c.fail("worker_scope_uncertain")
                rows = {}
                for row in closure["workers"]:
                    c.exact(
                        row,
                        {
                            "worker",
                            "intent_digest",
                            "process_digest",
                            "root_returncode",
                            "root_reaped",
                            "descendants_closed",
                        },
                    )
                    c.identifier(row["worker"])
                    if row["worker"] in rows:
                        c.fail("worker_scope_uncertain")
                    rows[row["worker"]] = row
                if set(rows) != workers:
                    c.fail("worker_scope_uncertain")
                for worker, row in rows.items():
                    intent, process = self._records(fd, declared, worker)
                    self._closure(row, intent, process)
                    with child_directory(parent, worker) as directory:
                        if "closure.json" in names(directory):
                            if read(directory, "closure.json") != row:
                                c.fail("worker_scope_uncertain")
                        else:
                            publish(directory, "closure.json", row)
                self._closed_rows = {
                    worker: c.canonical(row) for worker, row in rows.items()
                }

    @staticmethod
    def _closure(row, intent, process):
        c.exact(
            row,
            {
                "worker",
                "intent_digest",
                "process_digest",
                "root_returncode",
                "root_reaped",
                "descendants_closed",
            },
        )
        if (
            row["worker"] != intent["worker"]
            or row["intent_digest"] != c.digest(intent)
            or row["process_digest"] != c.digest(process)
            or type(row["root_returncode"]) is not int
            or row["root_reaped"] is not True
            or row["descendants_closed"] is not True
        ):
            c.fail("worker_scope_uncertain")

    @staticmethod
    def _result(value, declared, intent, process, closure):
        c.exact(
            value,
            {
                "schema",
                "declaration_digest",
                "worker",
                "actor_epoch",
                "invocation_digest",
                "intent_digest",
                "process_digest",
                "closure",
                "poll_statuses",
                "poll_error",
                "requested_outcome",
                "control_state",
                "control_boundary",
                "outcome",
            },
        )
        statuses = value["poll_statuses"]
        if (
            value["schema"] != RESULT
            or value["declaration_digest"] != c.digest(declared)
            or any(
                value[key] != intent[key]
                for key in ("worker", "actor_epoch", "invocation_digest")
            )
            or value["intent_digest"] != c.digest(intent)
            or value["process_digest"] != c.digest(process)
            or value["closure"] != closure
            or type(statuses) is not list
            or len(statuses) > c.MAX_RECORDS
            or any(type(status) is not int for status in statuses)
            or type(value["poll_error"]) is not bool
            or value["requested_outcome"] not in ("passed", "failed", "cancelled")
            or value["control_state"]
            not in ("active", "cancelled", "client_lost", "unknown")
            or value["control_boundary"] != "after_scope_closure_before_result"
        ):
            c.fail("worker_scope_uncertain")
        failed = (
            value["requested_outcome"] == "failed"
            or value["poll_error"]
            or value["control_state"] == "unknown"
            or closure["root_returncode"] != 0
            or any(status != 0 for status in statuses)
        )
        outcome = (
            "failed"
            if failed
            else "cancelled"
            if value["requested_outcome"] == "cancelled"
            or value["control_state"] != "active"
            else "passed"
        )
        if value["outcome"] != outcome:
            c.fail("worker_scope_uncertain")
        return outcome

    def record_result(self, declared, *, requested_outcome, control_state):
        """Reconcile preliminary reports with positive closure; never erase FAIL.

        A status contradiction is an execution failure, not a fabricated scope
        ownership failure. Positive closure still permits cleanup/release.
        """
        try:
            if self._uncertain or self._closed_rows is None:
                c.fail("worker_scope_uncertain")
            with self.slots.open(self.nonce) as fd, locked(fd, ".resources.lock"):
                self._bind(fd, declared)
                grants = epochs(fd, declared)
                if not grants:
                    c.fail("worker_scope_uncertain")
                self._allocation(fd, declared, grants[-1])
                with child_directory(fd, "workers") as parent:
                    admission = _intent(
                        read(parent, ADMISSION), declared, self.invocation
                    )
                    intent, process = self._records(fd, declared, admission["worker"])
                    with child_directory(parent, intent["worker"]) as directory:
                        closure = read(directory, "closure.json")
                        self._closure(closure, intent, process)
                        if self._closed_rows.get(intent["worker"]) != c.canonical(
                            closure
                        ):
                            c.fail("worker_scope_uncertain")
                        failed = (
                            requested_outcome == "failed"
                            or self._poll_error
                            or control_state == "unknown"
                            or closure["root_returncode"] != 0
                            or any(code != 0 for code in self._poll_statuses)
                        )
                        value = {
                            "schema": RESULT,
                            "declaration_digest": c.digest(declared),
                            **{
                                key: intent[key]
                                for key in (
                                    "worker",
                                    "actor_epoch",
                                    "invocation_digest",
                                )
                            },
                            "intent_digest": c.digest(intent),
                            "process_digest": c.digest(process),
                            "closure": closure,
                            "poll_statuses": list(self._poll_statuses),
                            "poll_error": self._poll_error,
                            "requested_outcome": requested_outcome,
                            "control_state": control_state,
                            "control_boundary": "after_scope_closure_before_result",
                            "outcome": "failed"
                            if failed
                            else "cancelled"
                            if requested_outcome == "cancelled"
                            or control_state != "active"
                            else "passed",
                        }
                        outcome = self._result(
                            value, declared, intent, process, closure
                        )
                        publish(directory, "result.json", value)
                        return outcome
        except BaseException:
            self._uncertain = True
            raise

    def terminal(self, declared):
        """Read-only proof for adapter terminal; never wait under RES."""
        if self._uncertain:
            c.fail("worker_scope_uncertain")
        result = []
        executions = []
        with (
            self.slots.open(self.nonce) as fd,
            child_directory(fd, "workers") as parent,
        ):
            self._bind(fd, declared)
            if self.inventory is not None:
                snapshot = self.inventory.scan(fd, declared)
                if not snapshot.family("ordinary"):
                    if self._backend is not None:
                        c.fail("worker_scope_uncertain")
                    return self.inventory.never_admitted(fd, declared)
                workers = set(snapshot.family("ordinary"))
            else:
                workers = names(parent) - {ADMISSION}
            intent = _intent(read(parent, ADMISSION), declared, self.invocation)
            if workers != {intent["worker"]}:
                c.fail("worker_scope_uncertain")
            for worker in sorted(workers):
                intent, process = self._records(fd, declared, worker)
                with child_directory(parent, worker) as directory:
                    row = read(directory, "closure.json")
                    if "result.json" in names(directory):
                        value = read(directory, "result.json")
                        self._result(value, declared, intent, process, row)
                        executions.append(c.digest(value))
                self._closure(row, intent, process)
                result.append(c.digest(row))
        return {
            "schema": CLOSURE,
            "declaration_digest": c.digest(declared),
            "closures": result,
            "results": executions,
        }
