"""Opt-in composition of the actual native and ordinary registries.

No native executor, default mode, launch hook, CLI or recovery implementation.
Both registries share an explicitly selected inventory, not a filtered Slots
facade. Family closure remains distinct from ordinary execution result.
Cold-media security audit and native runtime qualification remain blocked.
"""

import json

from . import lifecycle_contract as c
from .lifecycle_molecule_workers import OrdinaryWorkerRegistry
from .lifecycle_runtime import epochs, mutations
from .lifecycle_store import child_directory, names, read
from .lifecycle_worker_inventory import MixedAllocationBinding, WorkerInventory, NEVER
from .lifecycle_workers import WorkerRegistry

SCHEMA = "idarsi.lifecycle-combined-workers/v2"


class CombinedWorkers:
    """Implements the existing KVM worker Protocol; constructors allocate nothing."""

    def __init__(self, *, native, ordinary, inventory):
        if (
            type(native) is not WorkerRegistry
            or type(ordinary) is not OrdinaryWorkerRegistry
            or type(inventory) is not WorkerInventory
            or native.inventory is not inventory
            or ordinary.inventory is not inventory
        ):
            c.fail("source_changed")
        inventory.matches(
            native.slots, native.nonce, native.expected, approval=native.approval
        )
        inventory.matches(
            ordinary.slots,
            ordinary.nonce,
            json.loads(ordinary._expected),
            invocation=ordinary.invocation,
        )
        from .lifecycle_kvm import KvmLifecycleAdapter

        if isinstance(native.owner, KvmLifecycleAdapter):
            if (
                native.owner.slots is not ordinary.slots
                or native.owner.nonce != ordinary.nonce
                or c.canonical(native.owner.expected) != ordinary._expected
            ):
                c.fail("context_changed")
            ordinary._owner = (
                native.owner
            )  # explicit composite binding, never inferred from slot JSON
        self.native, self.ordinary, self.inventory = native, ordinary, inventory
        self._failure = None

    def _healthy(self):
        if self._failure is not None:
            c.fail(self._failure)
        if self.ordinary._uncertain:
            c.fail("worker_scope_uncertain")
        self.native._check_control()

    def allocation_binding(
        self,
        fd,
        declared,
        *,
        adapter,
        slots=None,
        nonce=None,
        expected=None,
        allocation=None,
        inventory=None,
    ):
        """Actual opt-in capability, revalidated without treating history as closed."""
        selected = self.inventory
        if (
            type(self) is not CombinedWorkers
            or type(selected) is not WorkerInventory
            or inventory is not None
            and selected is not inventory
            or type(self.native) is not WorkerRegistry
            or type(self.ordinary) is not OrdinaryWorkerRegistry
            or self.native.inventory is not selected
            or self.ordinary.inventory is not selected
            or self.native.owner is not adapter
            or getattr(adapter, "workers", None) is not self
            or self.native.declared != declared
        ):
            c.fail("adapter_unavailable")
        selected.matches(
            self.native.slots,
            self.native.nonce,
            self.native.expected,
            approval=self.native.approval,
        )
        selected.matches(
            self.ordinary.slots,
            self.ordinary.nonce,
            json.loads(self.ordinary._expected),
            invocation=self.ordinary.invocation,
        )
        binding = WorkerInventory.allocation_binding(
            selected,
            fd,
            declared,
            workers=self,
            adapter=adapter,
            slots=slots,
            nonce=nonce,
            expected=expected,
            allocation=allocation,
        )
        if (
            type(binding) is not MixedAllocationBinding
            or binding.inventory is not selected
            or binding.workers is not self
            or binding.adapter is not adapter
        ):
            c.fail("adapter_unavailable")
        return binding

    def require_scope(self, scope):
        self._healthy()
        return self.native.require_scope(scope)

    def run_command(self, command, boundary, intent, *, stdout_sink=None):
        self._healthy()
        return self.native.run_command(
            command, boundary, intent, stdout_sink=stdout_sink
        )

    def poll_control(self):
        # A pulse is inside an ALREADY authorized bounded storage barrier.
        # Native polling records failure but must let that barrier finish.
        return self.native.poll_control()

    def verify_worker(self, fd, declared, grant, worker):
        self._healthy()
        c.identifier(worker)
        snapshot = self.inventory.scan(fd, declared)
        if worker not in snapshot.family("ordinary"):
            c.fail("ownership_unproved")
        # A native guardian is never delegated an ordinary grant.
        return self.ordinary.verify_worker(fd, declared, grant, worker)

    def quiesce(self, declared):
        """Always try BOTH known-scope drains, outside RES, even on bad inventory."""
        errors = []
        # The ordinary scope can itself own synchronous native guardians.
        # Drain that outer scope first, then verify/drain the native inventory;
        # otherwise its legitimately in-flight jobs would look orphaned.
        for registry in (self.ordinary, self.native):
            try:
                registry.quiesce(declared)
            except Exception as exc:
                errors.append(exc)
        if errors:
            self._failure = self._failure or (
                errors[0].lifecycle_reason
                if isinstance(errors[0], c.LifecycleError)
                else "worker_scope_uncertain"
            )
        self._healthy()
        try:
            self.terminal(declared)
        except Exception as exc:
            self._failure = (
                exc.lifecycle_reason
                if isinstance(exc, c.LifecycleError)
                else "worker_scope_uncertain"
            )
            raise

    def terminal(self, declared):
        self._healthy()
        with self.inventory.slots.open(self.inventory.nonce) as fd:
            snapshot = self.inventory.scan(fd, declared, closed=True)
            native = self.native.terminal(declared)
            ordinary = self.ordinary.terminal(declared)
            expected_native = {
                "schema": "idarsi.lifecycle-worker-closure/v2",
                "declaration_digest": c.digest(declared),
                "jobs": [
                    {
                        "worker": row["worker"],
                        "job_digest": row["intent_digest"],
                        "witness_digest": row["records"]["witness.json"],
                    }
                    for row in snapshot.value["native"]
                ],
            }
            if native != expected_native:
                c.fail("worker_scope_uncertain")
            if snapshot.family("ordinary"):
                expected_ordinary = {
                    "schema": "idarsi.lifecycle-molecule-closure/v2",
                    "declaration_digest": c.digest(declared),
                    "closures": [
                        row["records"]["closure.json"]
                        for row in snapshot.value["ordinary"]
                    ],
                    "results": [
                        row["records"]["result.json"]
                        for row in snapshot.value["ordinary"]
                        if "result.json" in row["records"]
                    ],
                }
                if ordinary != expected_ordinary:
                    c.fail("worker_scope_uncertain")
            elif ordinary.get(
                "schema"
            ) != NEVER or ordinary != self.inventory.never_admitted(fd, declared):
                c.fail("worker_scope_uncertain")
            if self.inventory.scan(fd, declared, closed=True).digest != snapshot.digest:
                c.fail("worker_scope_uncertain")
        result = {
            "schema": SCHEMA,
            "declaration_digest": c.digest(declared),
            "inventory_digest": snapshot.digest,
            "actor_epoch": snapshot.value["actor_epoch"],
            "epochs_digest": snapshot.value["epochs_digest"],
            "native": native,
            "ordinary": ordinary,
        }
        c.canonical(result)  # bound the complete proof, not just individual fields
        return result

    def namespace_proof(self, declared, binding):
        """Both families must close; preserve the strict native envelope unchanged."""
        before = self.terminal(declared)
        with self.inventory.slots.open(self.inventory.nonce) as fd:
            self.inventory.fence(fd, declared)
            grants = epochs(fd, declared)
            if not grants or grants[-1]["actor_epoch"] != before["actor_epoch"]:
                c.fail("worker_scope_uncertain")
            pending = [
                op["intent"]
                for op in mutations(fd, declared, grants)
                if op["authorized"] and not op["settled"]
            ]
            if pending:
                from .lifecycle_runtime import _current_dispatch
                from .lifecycle_kvm import KvmLifecycleAdapter
                from .lifecycle_kvm_plan import validate_plan

                try:
                    capability = _current_dispatch(declared)
                except c.LifecycleError as exc:
                    raise c.LifecycleError("backend_request_unsettled") from exc
                actor = capability.boundary.actor
                owner = self.native.owner
                if (
                    len(pending) != 1
                    or pending[0] != capability.intent
                    or not isinstance(owner, KvmLifecycleAdapter)
                    or actor.adapter is not owner
                    or capability.operation.action != "remove_owned_artifact"
                    or capability.operation.parameters != {}
                ):
                    c.fail("backend_request_unsettled")
                plan = validate_plan(read(fd, "plan.json"), declared)
                resource, intent = owner.backend._authority(
                    capability.operation,
                    capability.boundary,
                    authorized=True,
                )
                if (
                    intent != capability.intent
                    or resource["identity"] != plan["artifacts"]
                    or resource["kind"] != "artifact"
                    or resource["purpose"] != "private-workspace"
                    or resource["properties"]["root"] != binding["root"]
                ):
                    c.fail("backend_request_unsettled")
                observed = [
                    row["observation"]["namespace"]
                    for row in owner.backend.chain(fd, resource)
                    if row["state"] == "directory_journalled"
                    and "namespace" in row["observation"]
                ]
                if observed != [binding]:
                    c.fail("ownership_unproved")
        proof = self.native.namespace_proof(declared, binding)
        if self.terminal(declared) != before:
            c.fail("worker_scope_uncertain")
        return proof

    def molecule_metadata_proof(self, declared, binding):
        """Allocator-only closure proof; NOT a generalized namespace grant."""
        from .lifecycle_kvm import KvmLifecycleAdapter
        from .lifecycle_kvm_plan import validate_plan
        from .lifecycle_molecule_metadata import PROOF, validate_binding
        from .lifecycle_runtime import _current_dispatch

        before = self.terminal(declared)
        owner = self.native.owner
        if (
            type(self) is not CombinedWorkers
            or not isinstance(owner, KvmLifecycleAdapter)
            or owner.workers is not self
        ):
            c.fail("adapter_unavailable")
        with self.inventory.slots.open(self.inventory.nonce) as fd:
            if "closed.json" not in names(fd):
                c.fail("worker_scope_uncertain")
            self.inventory.fence(fd, declared)
            grants = epochs(fd, declared)
            if not grants or before["actor_epoch"] != grants[-1]["actor_epoch"]:
                c.fail("worker_scope_uncertain")
            plan = validate_plan(read(fd, "plan.json"), declared)
            resource = owner.records[plan["allocator"]]
            validate_binding(resource, declared, binding)
            created = [
                row["observation"]["molecule_metadata"]
                for row in owner.backend.chain(fd, resource)
                if row["state"] == "molecule_metadata_created"
            ]
            if created != [binding]:
                c.fail("ownership_unproved")
            operations = mutations(fd, declared, grants)
            pending = [
                row["intent"]
                for row in operations
                if row["authorized"] and not row["settled"]
            ]
            if pending:
                try:
                    capability = _current_dispatch(declared)
                except c.LifecycleError as exc:
                    raise c.LifecycleError("backend_request_unsettled") from exc
                if (
                    pending != [capability.intent]
                    or capability.boundary.actor.adapter is not owner
                    or capability.operation.action != "release_owned_allocator"
                    or capability.operation.target != plan["allocator"]
                    or capability.operation.parameters != {}
                ):
                    c.fail("backend_request_unsettled")
                actual, intent = owner.backend._authority(
                    capability.operation,
                    capability.boundary,
                    authorized=True,
                )
                if actual != resource or intent != capability.intent:
                    c.fail("backend_request_unsettled")
            settled = {c.digest(row["intent"]) for row in operations if row["settled"]}
            # Native closure is whole-scope, not private-parent namespace adoption.
            with child_directory(fd, "workers") as workers:
                for row in before["native"]["jobs"]:
                    with child_directory(workers, row["worker"]) as job:
                        if read(job, "intent.json")["operation_digest"] not in settled:
                            c.fail("backend_request_unsettled")
        if self.terminal(declared) != before:
            c.fail("worker_scope_uncertain")
        return {
            "schema": PROOF,
            "binding_digest": c.digest(binding),
            "combined": before,
        }
