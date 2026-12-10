"""Explicitly selected mixed inventory; no routing or code selection from JSON.

Read-only classification is NOT closure. Recognized partial jobs can be listed
for admission, but cannot prove terminal coverage. Unknown/mixed records refuse.
Registries must drain their known live scopes BEFORE relying on this scanner:
an unreadable sibling must never abandon an already identified writer.
Standalone registries do not select this mode automatically.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from types import SimpleNamespace
import uuid

from . import lifecycle_contract as c
from . import lifecycle_identity
from .lifecycle_runtime import epochs, mutations
from .lifecycle_store import (
    ADMISSION_ANCHOR,
    ADMISSION_DIRECTORY,
    child_directory,
    local_filesystem,
    names,
    publish,
    read,
    validate_allocation,
)

SCHEMA = "idarsi.lifecycle-worker-inventory/v2"
NEVER = "idarsi.lifecycle-molecule-never-admitted/v2"
MAX_JOBS = 128
PERMIT = "idarsi.lifecycle-ordinary-admission-permit/v2"
CONSUMED = "idarsi.lifecycle-ordinary-admission-consumed/v2"


def _permit(value, declared, invocation_digest=None):
    c.exact(
        value,
        {
            "schema",
            "declaration_digest",
            "actor_epoch",
            "invocation_digest",
            "permit_id",
        },
    )
    c.identifier(value["permit_id"])
    c.hexadecimal(value["invocation_digest"])
    if (
        value["schema"] != PERMIT
        or value["declaration_digest"] != c.digest(declared)
        or value["actor_epoch"] != declared["actor_epoch"]
        or invocation_digest is not None
        and value["invocation_digest"] != invocation_digest
    ):
        c.fail("ownership_unproved")
    return value


def _permit_file(directory):
    """Pin original, single-link 0600 inode and compare the descriptor AND name."""
    from .lifecycle_workers import mount_id
    from .readonly import strict_json
    from .startup_requests import protected

    opened = os.open(
        "permit.json",
        os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
        dir_fd=directory,
    )
    try:
        from .lifecycle_scratch import _acl

        before = protected(opened)
        _acl(opened)
        raw = os.read(opened, c.LIMIT + 1)
        value = strict_json(raw)
        if raw != c.canonical(value):
            c.fail("ownership_unproved")
        after = protected(opened)
        _acl(opened)
        named = os.stat("permit.json", dir_fd=directory, follow_symlinks=False)
        fields = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_nlink",
            "st_size",
            "st_ctime_ns",
        )
        if any(
            getattr(before, field) != getattr(after, field)
            or getattr(named, field) != getattr(after, field)
            for field in fields
        ):
            c.fail("ownership_unproved")
        return value, {
            "device": after.st_dev,
            "inode": after.st_ino,
            "mount": mount_id(opened),
            "uid": after.st_uid,
            "size": after.st_size,
            "ctime_ns": after.st_ctime_ns,
        }
    finally:
        os.close(opened)


def validate_unused_initialization(fd, declared):
    """Preparation revocation only: strict unused metadata, NOT allocation authority."""
    with child_directory(fd, ADMISSION_DIRECTORY) as directory:
        local_filesystem(directory)
        if names(directory) != {"permit.json"}:
            c.fail("worker_scope_uncertain")
        value, _ = _permit_file(directory)
        return _permit(value, declared)


@dataclass(frozen=True)
class Inventory:
    _json: bytes

    @property
    def value(self):
        return json.loads(self._json)

    @property
    def digest(self):
        return c.digest(self.value)

    def family(self, name):
        return tuple(row["worker"] for row in self.value[name])


@dataclass(frozen=True)
class MixedAllocationBinding:
    """Live registry association, NOT historical nonadmission or scope closure.

    Unknown/lost worker history must still be drained and refused by the actual
    composite. This descriptor only prevents an incapable default implementation
    from consuming the mixed allocation's authority.
    """

    inventory: object
    workers: object
    adapter: object
    slot_identity: tuple
    nonce: str
    declaration_digest: str
    selection_json: bytes
    invocation_digest: str
    allocation_json: bytes | None

    def __reduce__(self):
        raise TypeError("Live mixed allocation bindings cannot be serialized")


class WorkerInventory:
    """Trusted bootstrap injection, bound to independent approval + invocation.

    Constructor performs no filesystem observations, initialization or allocation.
    No registry/filesystem facade, fallback, executable recovery or adoption.
    """

    def __init__(self, *, slots, nonce, expected, approval, invocation):
        from .lifecycle_molecule_workers import MoleculeInvocation
        from .lifecycle_transport import RuntimeApproval

        if (
            type(approval) is not RuntimeApproval
            or type(invocation) is not MoleculeInvocation
        ):
            c.fail("source_changed")
        self.slots, self.nonce, self.approval, self.invocation = (
            slots,
            nonce,
            approval,
            invocation,
        )
        self._expected = c.canonical(expected)
        self._allocation_anchor = (
            None  # source binding cache, NEVER closure/nonadmission evidence
        )

    def matches(self, slots, nonce, expected, *, approval=None, invocation=None):
        if (
            slots is not self.slots
            or nonce != self.nonce
            or c.canonical(expected) != self._expected
            or approval is not None
            and approval is not self.approval
            or invocation is not None
            and invocation != self.invocation
        ):
            c.fail("context_changed")

    def bind(self, fd, declared):
        if self.slots.declared(fd, self.nonce, json.loads(self._expected)) != declared:
            c.fail("context_changed")
        self.approval.verify(declared)
        self.invocation.verify(declared)

    def allocation_binding(
        self,
        fd,
        declared,
        *,
        workers,
        adapter,
        slots=None,
        nonce=None,
        expected=None,
        allocation=None,
    ):
        """Bind the independently selected inventory to the actual protected slot.

        Does not infer history from missing files, repair metadata, select code,
        or require history to be complete before known-scope quiescence.
        Positive history/closure remains mandatory before actual cleanup.
        """
        from .lifecycle_store import Slots
        from .startup_requests import protected

        if (
            type(self.slots) is not Slots
            or self.nonce != declared["nonce"]
            or nonce is not None
            and nonce != self.nonce
            or slots is not None
            and (type(slots) is not Slots or slots.root != self.slots.root)
            or expected is not None
            and c.canonical(expected) != self._expected
        ):
            c.fail("ownership_unproved")
        self.bind(
            fd, declared
        )  # full independent source/controller/context/invocation selection
        actual = protected(fd, directory=True)
        with self.slots.open(self.nonce) as selected:
            selected_info = protected(selected, directory=True)
            if (actual.st_dev, actual.st_ino, actual.st_uid) != (
                selected_info.st_dev,
                selected_info.st_ino,
                selected_info.st_uid,
            ):
                c.fail("ownership_unproved")
        if allocation is not None:
            current, anchor = self.allocation(fd, declared)
            if current != allocation:
                c.fail("ownership_unproved")
            anchor_json = c.canonical(anchor)
            if self._allocation_anchor is None:
                # Reconstruction binds the selected implementation to the
                # anchored inode or anchored consumed header. A consumed header
                # is denial evidence only: missing child records still cannot
                # produce closure. No initialization/repair happens here.
                with child_directory(fd, ADMISSION_DIRECTORY) as directory:
                    self._anchor_directory(directory, anchor)
                    present = names(directory)
                    if present == {"permit.json"}:
                        self.unused_permit(fd, declared)
                    elif present == {"consumed.json"}:
                        consumed = read(directory, "consumed.json")
                        c.exact(
                            consumed,
                            {
                                "schema",
                                "declaration_digest",
                                "allocation_digest",
                                "permit_anchor_digest",
                                "intent_digest",
                            },
                        )
                        c.hexadecimal(consumed["intent_digest"])
                        if consumed != {
                            "schema": CONSUMED,
                            "declaration_digest": c.digest(declared),
                            "allocation_digest": c.digest(allocation),
                            "permit_anchor_digest": c.digest(anchor),
                            "intent_digest": consumed["intent_digest"],
                        }:
                            c.fail("ownership_unproved")
                    else:
                        c.fail("worker_scope_uncertain")
                self._allocation_anchor = anchor_json
            elif self._allocation_anchor != anchor_json:
                c.fail("ownership_unproved")
        return MixedAllocationBinding(
            self,
            workers,
            adapter,
            (actual.st_dev, actual.st_ino, actual.st_uid),
            self.nonce,
            c.digest(declared),
            self._expected,
            self.invocation.digest,
            c.canonical(allocation) if allocation is not None else None,
        )

    def initialize_permit(self, actor, handle):
        """Only explicit mixed allocation under the actor's verified RES lock.

        No reconstruction/constructor initialization. Any existing directory,
        pending publication or partial initialization prohibits retry.
        """
        from .lifecycle_runtime import Actor, _require_resources_lock
        from .lifecycle_workers import directory_facts

        if type(actor) is not Actor or actor.purpose != "run" or actor.tainted:
            c.fail("ownership_unproved")
        self.matches(actor.slots, actor.nonce, actor.expected)
        _require_resources_lock(handle, actor.fd)
        self.bind(actor.fd, actor.declared)
        actor.check()
        if epochs(actor.fd, actor.declared) != [actor.grant]:
            c.fail("ownership_unproved")
        if "allocation.json" in names(actor.fd) or ADMISSION_DIRECTORY in names(
            actor.fd
        ):
            c.fail("ownership_unproved")
        with child_directory(actor.fd, "workers") as workers:
            if names(workers):
                c.fail("worker_scope_uncertain")
        os.mkdir(ADMISSION_DIRECTORY, 0o700, dir_fd=actor.fd)
        os.fsync(actor.fd)
        permit = {
            "schema": PERMIT,
            "declaration_digest": c.digest(actor.declared),
            "actor_epoch": actor.declared["actor_epoch"],
            "invocation_digest": self.invocation.digest,
            "permit_id": str(uuid.uuid4()),
        }
        with child_directory(actor.fd, ADMISSION_DIRECTORY) as directory:
            local_filesystem(directory)
            publish(directory, "permit.json", permit)
            value, identity = _permit_file(directory)
            if value != permit or names(directory) != {"permit.json"}:
                c.fail("ownership_unproved")
            anchor = {
                "schema": ADMISSION_ANCHOR,
                "directory_identity": directory_facts(directory),
                "permit_identity": identity,
                "permit_digest": c.digest(permit),
                "permit_id": permit["permit_id"],
                "invocation_digest": self.invocation.digest,
            }
            self._allocation_anchor = c.canonical(anchor)
            return anchor

    def allocation(self, fd, declared):
        value = validate_allocation(read(fd, "allocation.json"), declared, fd=fd)
        anchor = value.get("ordinary_admission")
        if anchor is None or anchor["invocation_digest"] != self.invocation.digest:
            c.fail("worker_scope_uncertain")
        return value, anchor

    def _anchor_directory(self, directory, anchor):
        from .lifecycle_workers import directory_facts

        local_filesystem(directory)
        if directory_facts(directory) != anchor["directory_identity"]:
            c.fail("ownership_unproved")

    def unused_permit(self, fd, declared):
        allocation, anchor = self.allocation(fd, declared)
        with child_directory(fd, ADMISSION_DIRECTORY) as directory:
            self._anchor_directory(directory, anchor)
            if names(directory) != {"permit.json"}:
                c.fail("worker_scope_uncertain")
            permit, identity = _permit_file(directory)
            _permit(permit, declared, self.invocation.digest)
            if (
                identity != anchor["permit_identity"]
                or c.digest(permit) != anchor["permit_digest"]
                or permit["permit_id"] != anchor["permit_id"]
            ):
                c.fail("ownership_unproved")
        return allocation, anchor

    def consume_permit(self, actor, intent):
        """Called only inside the registry's first real worker_start_gate."""
        self.matches(actor.slots, actor.nonce, actor.expected)
        actor.check()
        self.bind(actor.fd, actor.declared)
        allocation, anchor = self.unused_permit(actor.fd, actor.declared)
        with child_directory(actor.fd, ADMISSION_DIRECTORY) as directory:
            self._anchor_directory(directory, anchor)
            consumed = {
                "schema": CONSUMED,
                "declaration_digest": c.digest(actor.declared),
                "allocation_digest": c.digest(allocation),
                "permit_anchor_digest": c.digest(anchor),
                "intent_digest": c.digest(intent),
            }
            publish(directory, "consumed.json", consumed)
            # Failure after intent publication remains unknown, even if unlink
            # never happened. No stage/GO is permitted before durable completion.
            permit, identity = _permit_file(directory)
            if (
                identity != anchor["permit_identity"]
                or c.digest(permit) != anchor["permit_digest"]
            ):
                c.fail("ownership_unproved")
            os.unlink("permit.json", dir_fd=directory)
            os.fsync(directory)
            if names(directory) != {"consumed.json"}:
                c.fail("worker_scope_uncertain")

    def consumed_permit(self, fd, declared, intent):
        allocation, anchor = self.allocation(fd, declared)
        with child_directory(fd, ADMISSION_DIRECTORY) as directory:
            self._anchor_directory(directory, anchor)
            if names(directory) != {"consumed.json"}:
                c.fail("worker_scope_uncertain")
            expected = {
                "schema": CONSUMED,
                "declaration_digest": c.digest(declared),
                "allocation_digest": c.digest(allocation),
                "permit_anchor_digest": c.digest(anchor),
                "intent_digest": c.digest(intent),
            }
            if read(directory, "consumed.json") != expected:
                c.fail("ownership_unproved")
        return expected

    def _native(self, job, declared, worker, grants, operations):
        from . import lifecycle_workers as native

        c.exact(
            job,
            {
                "schema",
                "worker",
                "declaration_digest",
                "actor_epoch",
                "operation_digest",
                "command_digest",
                "command",
                "namespace",
                "source",
                "controller",
            },
        )
        if (
            job["schema"] != native.JOB
            or job["worker"] != worker
            or job["declaration_digest"] != c.digest(declared)
            or job["source"] != declared["source"]
            or job["controller"] != declared["controller"]
            or job["actor_epoch"] not in {grant["actor_epoch"] for grant in grants}
        ):
            c.fail("ownership_unproved")
        c.hexadecimal(job["operation_digest"])
        c.hexadecimal(job["command_digest"])
        authorized = [
            op["intent"]
            for op in operations
            if op["authorized"] and c.digest(op["intent"]) == job["operation_digest"]
        ]
        if len(authorized) != 1 or authorized[0]["actor_epoch"] != job["actor_epoch"]:
            c.fail("ownership_unproved")
        if worker != str(
            uuid.uuid5(uuid.UUID(authorized[0]["operation"]), job["command_digest"])
        ):
            c.fail("ownership_unproved")
        command = job["command"]
        c.exact(
            command,
            {
                "operation_digest",
                "tool",
                "argv",
                "environment",
                "stdin_sha256",
                "timeout",
                "maximum_stdout",
                "scope",
            },
        )
        if (
            job["command_digest"] != c.digest(command)
            or command["operation_digest"] != job["operation_digest"]
            or type(command["argv"]) is not list
            or not 1 <= len(command["argv"]) <= 64
            or any(type(arg) is not str for arg in command["argv"])
            or type(command["environment"]) is not dict
            or any(
                type(key) is not str or type(value) is not str
                for key, value in command["environment"].items()
            )
        ):
            c.fail("ownership_unproved")
        c.hexadecimal(command["stdin_sha256"])
        c.integer(command["timeout"], minimum=1)
        c.integer(command["maximum_stdout"], minimum=0)
        # Reuse the native finite profile, not a second weaker argv parser.
        # This is presence-only stdin evidence, never reconstructed executable input.
        view = SimpleNamespace(
            **{
                **command,
                "argv": tuple(command["argv"]),
                "environment": tuple(command["environment"].items()),
                "stdin": b""
                if command["stdin_sha256"] == hashlib.sha256(b"").hexdigest()
                else b"nonempty",
            }
        )
        native._validate_profile(view, self.approval, authorized[0])
        namespace = job["namespace"]
        c.exact(
            namespace,
            {
                "schema",
                "root",
                "identity",
                "parent",
                "mode",
                "empty",
                "generation",
                "declaration_digest",
                "profile_digest",
            },
        )
        c.path(namespace["root"])
        for key in ("identity", "parent"):
            # Existing namespace identities include the mount identifier.
            c.exact(namespace[key], {"device", "inode", "uid", "mount"})
            for value in namespace[key].values():
                c.integer(value)
            if namespace[key]["uid"] != declared["owner_uid"]:
                c.fail("ownership_unproved")
        if (
            namespace["schema"] != "idarsi.lifecycle-tool-namespace/v2"
            or namespace["mode"] != 0o700
            or namespace["empty"] is not True
            or namespace["generation"] != declared["generation"]
            or namespace["declaration_digest"] != c.digest(declared)
            or namespace["profile_digest"] != native.tool_profile(self.approval)
        ):
            c.fail("ownership_unproved")
        root = namespace["root"]
        private_environment = {"HOME": root + "/home", "TMPDIR": root + "/tool-tmp"}
        if command["scope"] == "appliance":
            private_environment.update(
                {
                    "XDG_RUNTIME_DIR": root + "/runtime",
                    "LIBGUESTFS_TMPDIR": root + "/guestfs-tmp",
                    "LIBGUESTFS_CACHEDIR": root + "/guestfs-cache",
                }
            )
        if any(
            command["environment"].get(key) != value
            for key, value in private_environment.items()
        ):
            c.fail("ownership_unproved")

    def scan(self, fd, declared, *, closed=False):
        from . import lifecycle_workers as native
        from . import lifecycle_molecule_workers as ordinary

        self.bind(fd, declared)
        grants = epochs(fd, declared)
        operations = mutations(fd, declared, grants)
        result = {
            "schema": SCHEMA,
            "declaration_digest": c.digest(declared),
            "epochs_digest": c.digest(grants),
            "actor_epoch": grants[-1]["actor_epoch"] if grants else None,
            "native": [],
            "ordinary": [],
            "admission_digest": None,
        }
        with child_directory(fd, "workers") as parent:
            entries = names(parent)
            if len(entries) > MAX_JOBS + 1:
                c.fail("worker_scope_uncertain")
            admission = None
            if ordinary.ADMISSION in entries:
                admission = ordinary._intent(
                    read(parent, ordinary.ADMISSION), declared, self.invocation
                )
                self.consumed_permit(fd, declared, admission)
                result["admission_digest"] = c.digest(admission)
            for worker in sorted(entries - {ordinary.ADMISSION}):
                c.identifier(worker)
                with child_directory(parent, worker) as directory:
                    present = names(
                        directory
                    )  # pending/ambiguous publication is never closure
                    job = read(directory, "intent.json")
                    schema = job.get("schema") if type(job) is dict else None
                    if schema == native.JOB:
                        family = "native"
                        required = {
                            "intent.json",
                            "process.json",
                            "witness.json",
                            "exit.json",
                        }
                        if present - required or "intent.json" not in present:
                            c.fail("worker_scope_uncertain")
                        self._native(job, declared, worker, grants, operations)
                        if "process.json" in present:
                            process = read(directory, "process.json")
                            c.exact(process, {"schema", "job_digest", "process"})
                            if process["schema"] != native.PROCESS or process[
                                "job_digest"
                            ] != c.digest(job):
                                c.fail("ownership_unproved")
                            lifecycle_identity.validate(process["process"], declared)
                        elif present != {"intent.json"}:
                            c.fail("worker_scope_uncertain")
                        if "witness.json" in present:
                            native._validate_witness(
                                read(directory, "witness.json"), job, process
                            )
                        elif "exit.json" in present:
                            c.fail("worker_scope_uncertain")
                        if "exit.json" in present:
                            witness = read(directory, "witness.json")
                            exit_record = read(directory, "exit.json")
                            if (
                                exit_record
                                != {
                                    "schema": native.EXIT,
                                    "job_digest": c.digest(job),
                                    "witness_digest": c.digest(witness),
                                    "guardian_returncode": 0,
                                    "control_failed": False,
                                }
                                or type(exit_record["guardian_returncode"]) is not int
                                or exit_record["control_failed"] is not False
                            ):
                                c.fail("worker_scope_uncertain")
                    elif schema == ordinary.INTENT:
                        family = "ordinary"
                        required = {
                            "intent.json",
                            "process.json",
                            "release-intent.json",
                            "released.json",
                            "closure.json",
                        }
                        allowed = required | {"result.json"}
                        if closed:
                            required = allowed  # closure alone never authorizes allocator retirement
                        if present - allowed:
                            c.fail("worker_scope_uncertain")
                        ordinary._intent(job, declared, self.invocation)
                        if job["worker"] != worker or admission != job:
                            c.fail("ownership_unproved")
                        order = [
                            "intent.json",
                            "process.json",
                            "release-intent.json",
                            "released.json",
                            "closure.json",
                        ]
                        count = sum(name in present for name in order)
                        if set(order[:count]) != present - {"result.json"}:
                            c.fail("worker_scope_uncertain")
                        if "process.json" in present:
                            process = ordinary._process(
                                read(directory, "process.json"), job, declared
                            )
                        for name, phase in (
                            ("release-intent.json", "releasing"),
                            ("released.json", "released"),
                        ):
                            if name in present:
                                ordinary._release(
                                    read(directory, name), job, process, phase
                                )
                        if "closure.json" in present:
                            closure = read(directory, "closure.json")
                            ordinary.OrdinaryWorkerRegistry._closure(
                                closure, job, process
                            )
                        if "result.json" in present:
                            if "closure.json" not in present:
                                c.fail("worker_scope_uncertain")
                            ordinary.OrdinaryWorkerRegistry._result(
                                read(directory, "result.json"),
                                declared,
                                job,
                                process,
                                closure,
                            )
                    else:
                        c.fail("worker_scope_uncertain")
                    if closed and not required <= present:
                        c.fail("worker_scope_uncertain")
                    result[family].append(
                        {
                            "worker": worker,
                            "intent_digest": c.digest(job),
                            "records": {
                                name: c.digest(read(directory, name))
                                for name in sorted(present)
                            },
                        }
                    )
            ordinary_ids = [row["worker"] for row in result["ordinary"]]
            if ordinary_ids != ([] if admission is None else [admission["worker"]]):
                c.fail("worker_scope_uncertain")
            if admission is None:
                # Even classification cannot silently downgrade an allocated
                # mixed run whose admission history has disappeared.
                self.unused_permit(fd, declared)
        return Inventory(c.canonical(result))

    @staticmethod
    def fence(fd, declared):
        fence = read(fd, "closed.json")
        if fence != {
            "schema": "idarsi.lifecycle-closed/v2",
            "declaration_digest": c.digest(declared),
            "actor_epoch": declared["actor_epoch"],
        }:
            c.fail("worker_scope_uncertain")
        return c.digest(fence)

    def never_admitted(self, fd, declared):
        allocation, anchor = self.unused_permit(fd, declared)
        snapshot = self.scan(fd, declared)
        if (
            snapshot.family("ordinary")
            or snapshot.value["admission_digest"] is not None
        ):
            c.fail("worker_scope_uncertain")
        return {
            "schema": NEVER,
            "declaration_digest": c.digest(declared),
            "inventory_digest": snapshot.digest,
            "fence_digest": self.fence(fd, declared),
            "allocation_digest": c.digest(allocation),
            "permit_anchor_digest": c.digest(anchor),
            "actor_epoch": snapshot.value["actor_epoch"],
            "epochs_digest": snapshot.value["epochs_digest"],
        }
