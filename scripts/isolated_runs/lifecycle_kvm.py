"""Canonical V2 KVM adapter. No V1 supervisor impersonation or CLI activation.

All mutation entry points require the live resource boundary and its durable
authorization. Worker execution is a required trusted dependency, not an argv
callback selected from a request. Uncertain execution is never made retryable.
"""

import base64
import contextlib
from copy import deepcopy
import ctypes
from dataclasses import dataclass
import errno
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import stat
import threading
from typing import Protocol, runtime_checkable
import xml.etree.ElementTree as ET

from . import lifecycle_contract as c
from . import lifecycle_identity
from . import lifecycle_kvm_media as media
from .base_cache import (
    BaseCache,
    PROTOCOL,
    content_fingerprint,
    fingerprint,
    source_file,
    verify_sources,
)
from .base_cache_security import require_label, validate_xml
from .lifecycle_kvm_plan import validate_plan
from .lifecycle_resources import _ResourceJournal, file_facts, require_same_file
from .lifecycle_reservations import ReservationAuthority
from .lifecycle_runtime import (
    ACTIONS,
    _MutationBoundary,
    _TypedOperation,
    epochs,
    mutations,
)
from .lifecycle_store import child_directory, names, publish, read
from . import lifecycle_claim_authority as claim_authority
from .lifecycle_transport import ReadOnlyScope, RuntimeApproval
from .startup_requests import root_directory
from .state import (
    Store,
    RunError,
    existing_lock,
    lifecycle_leases,
    select_private_subnet,
)
from .storage import Storage

URI = "qemu:///system"
COMMAND_SECONDS = 60
MAX_FILE = 1024 * 1024
NATIVE_REFUSAL = c.NATIVE_REFUSAL


@dataclass(frozen=True)
class KvmCommand:
    """Fixed-runner output, not a public command/RPC request schema."""

    operation_digest: str
    tool: str
    argv: tuple
    environment: tuple
    stdin: bytes = b""
    timeout: int = COMMAND_SECONDS
    maximum_stdout: int = 1024 * 1024
    scope: str = "client"

    @property
    def digest(self):
        return c.digest(
            {
                "operation_digest": self.operation_digest,
                "tool": self.tool,
                "argv": list(self.argv),
                "environment": dict(self.environment),
                "stdin_sha256": hashlib.sha256(self.stdin).hexdigest(),
                "timeout": self.timeout,
                "maximum_stdout": self.maximum_stdout,
                "scope": self.scope,
            }
        )


@dataclass(frozen=True)
class KvmCompletion:
    """Positive synchronous worker completion bound to the exact command."""

    command_digest: str
    worker_digest: str
    returncode: int
    stdout: bytes


@runtime_checkable
class WorkerRegistry(Protocol):
    """Required canonical worker dependency, never supplied by JSON.

    run_command must gate before exec, durably bind operation/source/epoch and
    birth/boot/namespaces, close authority FDs, drain bounded output, and return
    only after positive completion AND containment of all descendants.
    Timeout/lost response/nonzero exit MUST NOT yield KvmCompletion(success).
    quiesce must drain authorized native tools without resources held; ordinary
    Molecule workers use separately verified cancellation authority. Lost
    guardians or closure witnesses must raise worker_scope_uncertain;
    PID/session absence is not containment. A new registry must verify protected
    persisted records, not discard them because it has no in-memory children.
    """

    def require_scope(self, scope: str) -> None: ...
    def run_command(
        self,
        command: KvmCommand,
        boundary: _MutationBoundary,
        intent: dict,
        *,
        stdout_sink=None,
    ) -> KvmCompletion: ...
    def quiesce(self, declared: dict) -> None: ...
    def terminal(self, declared: dict) -> dict: ...
    def verify_worker(
        self, fd: int, declared: dict, grant: dict, worker: dict
    ) -> None: ...
    def namespace_proof(self, declared: dict, binding: dict) -> dict: ...
    def poll_control(self) -> None: ...


class _V2Cache(BaseCache):
    """Reuse immutable-cache validation without its ambient V1 command runner."""

    def __init__(self, storage, scope):
        super().__init__(storage)
        self.scope = scope

    def _standalone(self, image):
        _standalone(json.loads(self.scope.image_info(str(image))))
        self.scope.image_check(str(image))


def _standalone(info):
    if (
        type(info) is not dict
        or info.get("format") != "qcow2"
        or info.get("backing-filename")
        or info.get("full-backing-filename")
        or info.get("data-file")
        or info.get("encrypted")
        or info.get("format-specific", {}).get("data", {}).get("data-file")
    ):
        c.fail("ownership_unproved")


def _ids(content: bytes) -> set:
    try:
        result = content.decode("ascii").splitlines()
    except UnicodeError:
        c.fail("context_changed")
    if len(result) > 65536 or len(result) != len(set(result)):
        c.fail("context_changed")
    for identity in result:
        c.identifier(identity)
    return set(result)


def _tree(value):
    """Bounded traversal of claims; never imports a module from a manifest."""
    pending, count = [value], 0
    while pending:
        item = pending.pop()
        count += 1
        if count > 65536:
            c.fail("ownership_unproved")
        if isinstance(item, dict):
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str):
            yield item


def _same_object(path, wanted):
    if path == wanted["path"]:
        return True
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return False
    return (info.st_dev, info.st_ino) == (wanted["device"], wanted["inode"])


@contextlib.contextmanager
def _directory(path, modes=(0o700,)):
    """Existing-only no-follow directory; unlike slot roots, cache may be 0755."""
    with Storage(Path(path)).directory() as fd:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) not in modes:
            c.fail("ownership_unproved")
        yield fd


def _projection(root):
    """Security-bearing domain XML; ignore libvirt-generated addresses/IDs."""
    if (
        root.tag != "domain"
        or root.get("type") != "kvm"
        or any("}" in node.tag for node in root.iter())
        or any(
            node.tag
            not in (
                "emulator",
                "disk",
                "controller",
                "interface",
                "serial",
                "console",
                "input",
                "memballoon",
                "panic",
            )
            for node in root.findall("./devices/*")
        )
        or any(
            node.get("type") != "pty"
            for node in root.findall("./devices/serial")
            + root.findall("./devices/console")
        )
    ):
        c.fail("ownership_unproved")
    for node in root.findall("./devices/disk/source"):
        if set(node.attrib) - {"file", "index", "startupPolicy"} or not node.get(
            "file"
        ):
            c.fail("ownership_unproved")
    for node in root.findall("seclabel"):
        if node.get("type") not in (None, "dynamic") or node.get("relabel") == "no":
            c.fail("ownership_unproved")
    for disk in root.findall("./devices/disk"):
        for node in disk.findall("seclabel") + disk.findall("./source/seclabel"):
            if node.get("type") in ("none", "static") or node.get("relabel") == "no":
                c.fail("ownership_unproved")
    return {
        "uuid": root.findtext("uuid"),
        "name": root.findtext("name"),
        "description": root.findtext("description"),
        "disks": [
            {
                "device": node.get("device"),
                "type": node.get("type"),
                "source": node.find("source").get("file")
                if node.find("source") is not None
                else None,
                "target": node.find("target").get("dev")
                if node.find("target") is not None
                else None,
                "serial": node.findtext("serial"),
                "readonly": node.find("readonly") is not None,
            }
            for node in root.findall("./devices/disk")
        ],
        "interfaces": [
            (
                node.get("type"),
                dict(node.find("source").attrib),
                dict(node.find("mac").attrib) if node.find("mac") is not None else None,
            )
            for node in root.findall("./devices/interface")
            if node.find("source") is not None
        ],
        "emulator": root.findtext("./devices/emulator"),
        "kernel": root.findtext("./os/kernel"),
        "initrd": root.findtext("./os/initrd"),
        "cmdline": root.findtext("./os/cmdline"),
    }


class KvmLifecycleAdapter:
    """Actual typed adapter; source selection and admission remain external.

    slots, expected, approval, allocator and workers are independently selected
    canonical objects. A declaration/request must never construct these objects.
    This constructor is read-only and requires an existing planned slot.
    """

    def __init__(
        self,
        *,
        slots,
        nonce: str,
        expected: dict,
        approval: RuntimeApproval,
        allocator: Store,
        reservation_authority: ReservationAuthority,
        workers: WorkerRegistry,
        boot_media_approval=None,
    ):
        if (
            type(approval) is not RuntimeApproval
            or not isinstance(workers, WorkerRegistry)
            or type(allocator) is not Store
            or type(reservation_authority) is not ReservationAuthority
        ):
            c.fail("adapter_unavailable")
        if allocator.root != reservation_authority.root:
            c.fail("context_changed")
        self.reservation_authority = reservation_authority
        with reservation_authority.snapshot():
            pass
        c.hexadecimal(nonce, 32)
        self.slots, self.nonce, self.expected = slots, nonce, deepcopy(expected)
        self.approval, self.allocator, self.workers = approval, allocator, workers
        self.boot_media_approval = boot_media_approval
        from .lifecycle_lease_commit import _directory as slot_identity

        with slots.directory() as root, slots.open(nonce) as fd:
            self.declared = slots.declared(fd, nonce, expected)
            self.plan = validate_plan(read(fd, "plan.json"), self.declared)
            self._slot_root_identity = slot_identity(root)
            self._slot_identity = slot_identity(fd)
            info = os.stat(".resources.lock", dir_fd=fd, follow_symlinks=False)
            self._resources_identity = (info.st_dev, info.st_ino)
        self.records = {item["identity"]: item for item in self.plan["resources"]}
        allocated = self.records[self.plan["allocator"]]["properties"]
        if str(allocator.root) != allocated["root"]:
            c.fail("context_changed")
        if (
            Path(allocated["lease"])
            != allocator.root / ".lifecycle-v2-leases" / self.declared["generation"]
            or Path(allocated["workspace"])
            != allocator.root / ".work" / self.declared["generation"]
        ):
            c.fail("context_changed")
        self._work_identity = self._existing_work_identity()
        self.scope = ReadOnlyScope(approval, self.declared)
        self.scope._owner = self  # independently selected owner, never request-derived
        self.storage = Storage(Path(self.declared["context"]["storage"]["root"]))
        self.cache = _V2Cache(self.storage, self.scope)
        self.backend = KvmLifecycleBackend(self)
        locator = {
            "root": str(slots.root),
            "root_identity": self._slot_root_identity,
            "slot_identity": self._slot_identity,
            "nonce": nonce,
        }
        key = claim_authority.binding_key(
            reservation_authority, locator, self.declared, self.plan["allocator"]
        )
        with slots.open(nonce) as fd:
            pristine = not self.backend.chain(fd, self.records[self.plan["allocator"]])
        self._claim_gate = claim_authority.join(
            key, reservation_authority, self.declared["generation"], pristine=pristine
        )

    def _existing_work_identity(self):
        from .lifecycle_workers import directory_facts

        with root_directory(self.allocator.root) as root:
            try:
                os.stat(".work", dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                return None
            with child_directory(root, ".work") as work:
                return directory_facts(work)

    @contextlib.contextmanager
    def allocator_root(self):
        """Pin the bound root for private writes, never a substituted pathname."""
        from .lifecycle_reservations import _directory as allocator_identity

        with root_directory(self.allocator.root) as root:
            with self.reservation_authority.snapshot() as selected:
                if allocator_identity(root) != selected.genesis["root_identity"]:
                    c.fail("ownership_unproved")
            yield root
            with self.reservation_authority.snapshot():
                pass

    def verify_context(self, declared: dict) -> None:
        if self._claim_gate is not None and self._claim_gate.state != "completed":
            self._claim_gate.require()
        if declared != self.declared:
            c.fail("context_changed")
        with self.reservation_authority.snapshot():
            pass
        if (
            self._work_identity is not None
            and self._existing_work_identity() != self._work_identity
        ):
            c.fail("ownership_unproved")
        self.approval.verify(declared)
        with self.slots.open(self.nonce) as fd:
            if NATIVE_REFUSAL in names(fd):
                c.fail("backend_request_unsettled")
            if self.slots.declared(fd, self.nonce, self.expected) != declared:
                c.fail("context_changed")
            validate_plan(read(fd, "plan.json"), declared)
            from .lifecycle_preparation import FENCE, _no_authorization

            preparation_revoked = FENCE in names(fd) and _no_authorization(fd, declared)
        if not preparation_revoked:
            from .lifecycle_configuration import role_source_digest

            if (
                role_source_digest(Path(declared["role"]))
                != declared["workload"]["source_digest"]
            ):
                c.fail("source_changed")

    def actor_process(self, declared: dict) -> dict:
        if self._claim_gate is None:
            c.fail("allocator_unsettled")
        self._claim_gate.require()
        self.verify_context(declared)
        return lifecycle_identity.current(declared)

    def validate_operation(self, operation, boundary):
        self.backend.validate_operation(operation, boundary)

    def execute_operation(self, operation, boundary):
        return self.backend.execute_operation(operation, boundary)

    def confirm(self, intent: dict, result) -> dict:
        return self.backend.confirm(intent, result)

    def verify_worker(self, fd, declared, grant, worker):
        self.verify_context(declared)
        self.workers.verify_worker(fd, declared, grant, worker)

    def verify_command_sources(self, command, boundary, intent):
        """Repeat provider input verification at the native worker GO gate."""
        if command.tool != "virsh":
            return
        resource = self.records[intent["target"]]
        if resource["kind"] != "domain":
            return
        xml = self.backend._provider_xml(
            boundary.actor.fd, resource, stdin=command.stdin
        )
        with self.backend._provider_media_guard(boundary.actor.fd, resource, xml):
            pass

    def quiesce(self, declared: dict) -> None:
        # A partial mutation/slot publication forbids new dispatch and deletion,
        # but must not prevent the registry cancelling independently identified
        # workers. Do not reparse the uncertain slot authority on this path.
        if declared != self.declared:
            c.fail("context_changed")
        try:
            self.approval.verify(declared)
            with self.reservation_authority.snapshot():
                pass
        except Exception:
            try:
                self.workers.quiesce(declared)
            except Exception:
                pass
            raise
        self.workers.quiesce(declared)

    def cleanup(self, actor) -> None:
        """Only creation-proved resources; allocator is deliberately last."""
        self.verify_context(actor.declared)
        for kind in (
            "domain",
            "network",
            "overlay",
            "cache_stage",
            "artifact",
            "allocator",
        ):
            for record in reversed(self.plan["resources"]):
                if record["kind"] != kind:
                    continue
                with actor.resource_session() as boundary:
                    chain = self.backend.chain(boundary.actor.fd, record)
                    if not chain or chain[-1]["state"] in (
                        "absent",
                        "lease_released",
                        "lease_release_prepared",
                        "committed",
                    ):
                        continue
                    if kind == "domain":
                        root = self.backend.owned_domain(record, chain)
                        if (
                            root is not None
                            and self.backend.domain_state(record) != "shut off"
                        ):
                            boundary._dispatch(
                                _TypedOperation.make(
                                    "stop_owned_domain", record["identity"], {}
                                )
                            )
                        boundary._dispatch(
                            _TypedOperation.make(
                                "remove_owned_domain", record["identity"], {}
                            )
                        )
                    else:
                        action = {
                            "network": "remove_owned_network",
                            "overlay": "remove_owned_overlay",
                            "cache_stage": "remove_owned_cache_stage",
                            "artifact": "remove_owned_artifact",
                            "allocator": "release_owned_allocator",
                        }[kind]
                        boundary._dispatch(
                            _TypedOperation.make(action, record["identity"], {})
                        )

    def terminal(self, declared: dict) -> dict:
        self.verify_context(declared)
        worker_proof = self.workers.terminal(declared)
        with self.slots.open(self.nonce) as fd:
            proof = self.backend.absence(fd)
        return {
            "schema": "idarsi.lifecycle-kvm-terminal/v2",
            "declaration_digest": c.digest(declared),
            "resources": proof,
            "workers": worker_proof,
        }

    def verify_terminal(self, declared: dict, evidence: dict) -> None:
        if evidence != self.terminal(declared):
            c.fail("ownership_unproved")

    def provision(self, actor) -> list:
        self._refuse_native_actor(actor)
        c.refuse_native()
        return self.backend.provision(actor)

    def _denial_slot(self, root, fd):
        from .lifecycle_lease_commit import _directory as slot_identity

        if (
            slot_identity(root) != self._slot_root_identity
            or slot_identity(fd) != self._slot_identity
            or self.slots.declared(fd, self.nonce, self.expected) != self.declared
            or validate_plan(read(fd, "plan.json"), self.declared) != self.plan
        ):
            c.fail("ownership_unproved")

    def _refuse_native_actor(self, actor):
        """Complete proof wins; otherwise invalidate the original owner's gate.

        No RES is acquired or borrowed, including another adapter's live scope.
        Foreign processes cannot communicate denial or obtain mutating authority.
        """
        gate = self._claim_gate
        if gate is None:
            c.refuse_native()
        with gate.owned():
            if gate.queue_negative():
                c.refuse_native()  # immediate refusal, decision belongs to outer publisher
            if gate.state == "prospective" and not gate._started:
                c.refuse_native()
            try:
                with gate.allocator(self.reservation_authority):
                    from .lifecycle_lease_commit import _recognize_complete

                    complete = gate.state != "denied" and _recognize_complete(
                        self, gate, resync=gate.state == "uncertain"
                    )
            except BaseException:
                gate.mark_uncertain()  # unable to determine is NOT denial
                raise
            if complete:
                c.refuse_native()
            gate.deny()  # irreversible BEFORE optional actor validation/negative I/O
            with gate.allocator(self.reservation_authority):
                with self.reservation_authority.snapshot() as selected:
                    claims = [
                        row
                        for row in selected.derived()
                        if row["generation"] == self.declared["generation"]
                    ]
                if len(claims) != 1 or not gate.matches(claims[0]):
                    c.fail("ownership_unproved")
                with self.slots.directory() as root, self.slots.open(self.nonce) as fd:
                    from .lifecycle_lease_commit import _directory as identity

                    if (
                        identity(root) != self._slot_root_identity
                        or identity(fd) != self._slot_identity
                    ):
                        c.fail("ownership_unproved")
                    lock = os.stat(".resources.lock", dir_fd=fd, follow_symlinks=False)
                    if (lock.st_dev, lock.st_ino) != self._resources_identity:
                        c.fail("ownership_unproved")
                    value = {
                        "schema": "idarsi.lifecycle-native-refusal/v1",
                        "declaration_digest": c.digest(self.declared),
                    }
                    if NATIVE_REFUSAL in names(fd):
                        if read(fd, NATIVE_REFUSAL) != value:
                            c.fail("ownership_unproved")
                    else:
                        self._denial_slot(root, fd)
                        claim_authority.negative_publish(fd, c.digest(self.declared))
            if actor is not None:
                from .lifecycle_runtime import Actor, epochs

                if (
                    type(actor) is not Actor
                    or actor.adapter is not self
                    or actor.slots is not self.slots
                    or actor.nonce != self.nonce
                    or actor.expected != self.expected
                    or actor.declared != self.declared
                    or identity(actor.fd) != self._slot_identity
                    or not epochs(actor.fd, self.declared)
                    or epochs(actor.fd, self.declared)[-1] != actor.grant
                ):
                    c.fail("ownership_unproved")
        c.refuse_native()

    def reserve(self, actor) -> dict:
        """Reserve only after the caller's explicit durable allocation grant."""
        from .lifecycle_runtime import Actor

        if (
            type(actor) is not Actor
            or actor.adapter is not self
            or actor.purpose != "run"
            or actor.slots is not self.slots
            or actor.nonce != self.nonce
            or actor.declared != self.declared
        ):
            c.fail("ownership_unproved")
        with actor.resource_session() as boundary:
            result = boundary._dispatch(
                _TypedOperation.make("allocate", self.plan["allocator"], {})
            )
        return json.loads(result.observation_json)

    def preflight_cold_media(self) -> dict:
        self._refuse_native_actor(None)
        c.refuse_native()
        from .lifecycle_boot_media import preflight

        self.verify_context(self.declared)
        return preflight(self.backend)

    def publish_cold_media(self, actor) -> dict:
        """Mutating media unit, NOT inert canonical prepare or a launch API."""
        self._refuse_native_actor(actor)
        c.refuse_native()
        if actor.adapter is not self or actor.declared != self.declared:
            c.fail("ownership_unproved")
        self.preflight_cold_media()  # before allocation/lease/workspace publication
        actor.authorize_allocation()
        from .lifecycle_boot_media import STAGES

        media_id = next(
            item["identity"]
            for item in self.plan["resources"]
            if item["purpose"] == "boot-media"
        )
        operations = [
            ("allocate", self.plan["allocator"], {}),
            (
                "materialize_artifact",
                self.plan["artifacts"],
                {"operation": "initialize"},
            ),
            ("materialize_artifact", self.plan["artifacts"], {"operation": "keypair"}),
        ] + [
            ("materialize_artifact", media_id, {"operation": stage}) for stage in STAGES
        ]
        for action, target, parameters in operations:
            with actor.resource_session() as boundary:
                boundary._dispatch(_TypedOperation.make(action, target, parameters))
        return deepcopy(self.plan["builders"][0]["media"])

    def instance_info(self) -> list:
        """Read-only V2 manifest view, not an alternative V1 lock entry point."""
        self.verify_context(self.declared)
        with self.slots.open(self.nonce) as fd:
            subnet = self.backend.subnet(fd)
            return self.backend.instances(subnet)

    def guest_control(self, actor, logical: str, action: str) -> None:
        self._refuse_native_actor(actor)
        c.refuse_native()
        if action not in ("guest_start", "guest_stop"):
            c.fail("ownership_unproved")
        selected = [
            record
            for record in self.plan["resources"]
            if record["kind"] == "domain"
            and record["purpose"] == "guest"
            and record["properties"]["logical"] == logical
        ]
        if len(selected) != 1:
            c.fail("ownership_unproved")
        with actor.resource_session() as boundary:
            boundary._dispatch(
                _TypedOperation.make(action, selected[0]["identity"], {})
            )


@dataclass(frozen=True)
class _Result:
    intent_digest: str
    resource_digest: str
    state: str
    observation_json: bytes
    commands: tuple


class KvmLifecycleBackend:
    """Finite production action mapping; no generic mutating argv/callback API."""

    def __init__(self, adapter: KvmLifecycleAdapter):
        self.adapter = adapter
        self._completed = {}

    def chain(self, fd, resource):
        with child_directory(fd, "resources") as directory:
            return _ResourceJournal(directory, self.adapter.declared, resource).read()

    def _append(self, fd, resource, intent, state, observation):
        with child_directory(fd, "resources") as directory:
            return _ResourceJournal(directory, self.adapter.declared, resource).append(
                intent, state, observation
            )

    def _authority(self, operation, boundary, *, authorized=False):
        if (
            type(boundary) is not _MutationBoundary
            or not boundary._active
            or type(operation) is not _TypedOperation
            or boundary.actor.adapter is not self.adapter
            or boundary._pid != os.getpid()
            or boundary._thread != threading.get_ident()
            or boundary.actor.declared != self.adapter.declared
        ):
            c.fail("ownership_unproved")
        info = os.fstat(boundary._handle)
        actual = os.stat(
            ".resources.lock", dir_fd=boundary.actor.fd, follow_symlinks=False
        )
        if (info.st_dev, info.st_ino) != (actual.st_dev, actual.st_ino):
            c.fail("ownership_unproved")
        resource = self.adapter.records.get(operation.target)
        if resource is None or resource["kind"] != ACTIONS.get(operation.action):
            c.fail("ownership_unproved")
        self.adapter.verify_context(self.adapter.declared)
        if authorized:
            pending = [
                item["intent"]
                for item in mutations(
                    boundary.actor.fd,
                    self.adapter.declared,
                    epochs(boundary.actor.fd, self.adapter.declared),
                )
                if item["authorized"] and not item["settled"]
            ]
            if (
                len(pending) != 1
                or pending[0]["action"] != operation.action
                or pending[0]["target"] != operation.target
                or pending[0]["parameters"] != operation.parameters
                or pending[0]["actor_epoch"] != boundary.actor.grant["actor_epoch"]
            ):
                c.fail("backend_request_unsettled")
            return resource, pending[0]
        return resource, None

    @contextlib.contextmanager
    def _graph(self):
        # Existing shared lock only; no initialization hidden in observation.
        with existing_lock(self.adapter.allocator.root / ".storage-graph.lock"):
            yield

    def _operation_graph(self, operation):
        # Reservation and private lease retirement use ALLOC, never the storage
        # graph or another campaign's locks.
        return (
            contextlib.nullcontext()
            if operation.action in ("allocate", "release_owned_allocator")
            else self._graph()
        )

    def validate_operation(self, operation, boundary):
        resource, _ = self._authority(operation, boundary)
        self._parameters(operation, resource)
        try:
            with self._operation_graph(operation):
                self._validate(operation, boundary, resource)
        except c.LifecycleError as exc:
            if exc.lifecycle_reason == "adapter_unavailable":
                self.adapter._refuse_native_actor(boundary.actor)
            raise

    def _parameters(self, operation, resource):
        parameters = operation.parameters
        action = operation.action
        if action in ("define_domain", "create_domain"):
            c.exact(parameters, {"phase"})
            if parameters["phase"] not in ("install", "final"):
                c.fail()
        elif action == "modify_owned_overlay":
            c.exact(parameters, {"mode"})
            if parameters["mode"] not in ("customize", "sysprep", "seal"):
                c.fail()
        elif action == "materialize_artifact":
            if resource["purpose"] == "boot-media":
                from .lifecycle_boot_media import STAGES

                c.exact(parameters, {"operation"})
                if parameters["operation"] not in STAGES:
                    c.fail("ownership_unproved")
                return
            if parameters in ({"operation": "initialize"}, {"operation": "keypair"}):
                if resource["purpose"] != "private-workspace":
                    c.fail("ownership_unproved")
                return
            c.exact(parameters, {"member", "content"})
            if parameters["member"] not in resource["properties"]["files"]:
                c.fail("ownership_unproved")
            if (
                type(parameters["content"]) is not str
                or len(parameters["content"]) > 2 * MAX_FILE
            ):
                c.fail()
            try:
                content = base64.b64decode(parameters["content"], validate=True)
            except ValueError:
                c.fail()
            if len(content) > MAX_FILE:
                c.fail()
        elif (
            action
            in (
                "remove_owned_domain",
                "remove_owned_overlay",
                "remove_owned_cache_stage",
            )
            and parameters
        ):
            c.exact(parameters, {"stage"})
            if parameters["stage"] != "provision" or not (
                resource["purpose"] in ("builder", "storage-probe", "base-publication")
                or resource["purpose"].startswith("builder:")
            ):
                c.fail("ownership_unproved")
        else:
            c.exact(parameters, {})

    def _validate(self, operation, boundary, resource):
        fd, action = boundary.actor.fd, operation.action
        if (
            operation.parameters == {"stage": "provision"}
            and boundary.actor.purpose != "run"
        ):
            c.fail("ownership_unproved")
        chain = self.chain(fd, resource)
        if action in (
            "allocate",
            "create_overlay",
            "create_network",
            "create_cache_stage",
        ):
            if chain:
                c.fail("ownership_unproved")
            if resource["kind"] == "domain":
                c.fail()
            if action == "create_overlay":
                self._missing(resource["properties"]["path"])
                self._overlay_spec(resource)  # includes verified warm base
            elif action == "create_network":
                self.subnet(fd)
                if resource["identity"] in self._network_ids():
                    c.fail("ownership_unproved")
                addresses, _ = self.adapter.scope.host_networks()
                if any(
                    item.get("ifname") == resource["properties"]["bridge"]
                    for item in addresses
                ):
                    c.fail("ownership_unproved")
                for identity in self._network_ids():
                    root = ET.fromstring(
                        self.adapter.scope.virsh("net-dumpxml", identity)
                    )
                    if root.findtext("name") == resource["properties"]["name"] or any(
                        node.get("name") == resource["properties"]["bridge"]
                        for node in root.findall("bridge")
                    ):
                        c.fail("ownership_unproved")
            elif action == "create_cache_stage":
                self._missing(resource["properties"]["path"])
                with self.adapter.cache.directory():
                    pass
        elif action in ("create_domain", "define_domain"):
            proposed = self._domain_xml(resource, operation.parameters["phase"])
            with self._provider_media_guard(fd, resource, proposed):
                pass
            if chain:
                root = self.owned_domain(resource, chain)
                if root is None or self.domain_state(resource) != "shut off":
                    c.fail("ownership_unproved")
            elif resource["identity"] in self._domain_ids():
                c.fail("ownership_unproved")
            for disk in self._domain_disks(resource):
                self._disk(fd, disk)
        elif action in (
            "start_domain",
            "guest_start",
            "guest_stop",
            "stop_owned_domain",
            "shutdown_domain",
            "remove_owned_domain",
        ):
            root = self.owned_domain(resource, chain)
            if root is None:
                c.fail("ownership_unproved")
            with self._provider_media_guard(fd, resource, root):
                pass
            for disk in self._domain_disks(resource):
                self._disk(fd, disk)
            if action in ("start_domain", "guest_start", "remove_owned_domain"):
                if self.domain_state(resource) != "shut off":
                    c.fail("ownership_unproved")
            if action in ("start_domain", "guest_start"):
                for disk in self._domain_disks(resource):
                    self._verify_overlay(fd, disk)
        elif action == "modify_owned_overlay":
            self._disk(fd, resource)
            self._unused(fd, resource)
            self._verify_overlay(fd, resource)
            self.adapter.workers.require_scope("appliance")
            self.adapter.approval.guestfs_environment(self._private())
            mode = operation.parameters["mode"]
            if mode == "customize" and not self._guest_for_disk(resource):
                c.fail("ownership_unproved")
            if mode in ("sysprep", "seal") and not self._builder_for_disk(resource):
                c.fail("ownership_unproved")
        elif action == "remove_owned_overlay":
            self._disk(fd, resource)
            self._unused(fd, resource)
        elif action == "remove_owned_network":
            self._owned_network(resource, chain)
            self._network_unused(resource)
        elif action in (
            "populate_cache_stage",
            "commit_cache_stage",
            "remove_owned_cache_stage",
        ):
            self._owned_directory(fd, resource)
            if action == "populate_cache_stage":
                builder = self._builder_for_stage(resource)
                disk = self.adapter.records[builder["disk"]]
                self._disk(fd, disk)
                self._unused(fd, disk)
                if not any(
                    item["state"] == "modified"
                    and item["observation"].get("mode") == "seal"
                    for item in self.chain(fd, disk)
                ):
                    c.fail("ownership_unproved")
            elif action == "commit_cache_stage" and (
                not chain or chain[-1]["state"] != "populated"
            ):
                c.fail("ownership_unproved")
        elif action == "materialize_artifact":
            if resource["purpose"] == "boot-media":
                from .lifecycle_boot_media import preflight

                stage = operation.parameters["operation"]
                self._media(fd, resource).expect(stage)
                if stage == "initialize-media":
                    if chain:
                        c.fail("ownership_unproved")
                    self._missing(resource["properties"]["root"])
                    preflight(self)
                else:
                    self._media(fd, resource).verify()
                return
            if chain:
                self._owned_directory(fd, resource)
            else:
                self._missing(resource["properties"]["root"])
            if operation.parameters == {"operation": "keypair"}:
                for member in (
                    "kvm_ed25519",
                    "kvm_ed25519.pub",
                    "keygen/key",
                    "keygen/key.pub",
                ):
                    self._missing(self._root_path(resource) / member)
        elif action == "remove_owned_artifact":
            if resource["purpose"] == "boot-media":
                self._media(fd, resource).verify(self._media_observations(fd, resource))
                self._media_unused(fd, resource)
            elif resource["purpose"] == "private-workspace":
                self._owned_directory(fd, resource)
                with self._namespace_batch(fd, resource):
                    pass  # complete bounded inventory validation, zero unlinks
        elif action == "release_owned_allocator":
            self.absence(fd, include_allocator=False)
            self.subnet(fd)
            with self._molecule_metadata_batch(fd, resource):
                pass  # bounded read-only scan, no deletion before authorization
        else:
            c.fail("adapter_unavailable")

    @staticmethod
    def _missing(path):
        try:
            os.lstat(path)
        except FileNotFoundError:
            return
        c.fail("ownership_unproved")

    @claim_authority.guarded_backend
    def execute_operation(self, operation, boundary):
        resource, intent = self._authority(operation, boundary, authorized=True)
        self._parameters(operation, resource)
        try:
            with self._operation_graph(operation):
                self._validate(operation, boundary, resource)  # no validation/RPC gap
                self._receipts = []
                state, observation = self._execute(
                    operation, boundary, resource, intent
                )
                self._append(boundary.actor.fd, resource, intent, state, observation)
                result = _Result(
                    c.digest(intent),
                    c.digest(resource),
                    state,
                    c.canonical(observation),
                    tuple(self._receipts),
                )
                self._completed[c.digest(intent)] = result
                return result
        except Exception as exc:
            gate = self.adapter._claim_gate
            if (
                operation.action == "allocate"
                and gate._started
                and gate.state != "denied"
            ):
                gate.mark_uncertain()
            if (
                operation.action == "release_owned_allocator"
                or resource["purpose"] == "boot-media"
                or operation.action == "remove_owned_artifact"
                and resource["purpose"] == "private-workspace"
            ):
                # Authorization is already durable. Partial/no visible removal
                # cannot settle this batch, even if a completion append failed.
                raise c.LifecycleError("backend_request_unsettled") from exc
            raise

    def confirm(self, intent, result):
        key = c.digest(intent)
        if (
            type(result) is not _Result
            or self._completed.pop(key, None) is not result
            or result.intent_digest != key
            or result.resource_digest
            != c.digest(self.adapter.records[intent["target"]])
        ):
            c.fail("backend_request_unsettled")
        self.adapter.verify_context(self.adapter.declared)
        return {
            "schema": "idarsi.lifecycle-kvm-completion/v2",
            "intent_digest": key,
            "resource_digest": result.resource_digest,
            "state": result.state,
            "observation_digest": c.digest(json.loads(result.observation_json)),
            "commands": list(result.commands),
        }

    def _run(
        self,
        tool,
        arguments,
        boundary,
        intent,
        *,
        stdin=b"",
        appliance=False,
        maximum=1024 * 1024,
        stdout_sink=None,
    ):
        if self is not None:
            self.adapter._refuse_native_actor(None)
        c.refuse_native()
        environment = (
            self.adapter.approval.guestfs_environment(self._private())
            if appliance
            else {
                "PATH": "/usr/bin:/usr/sbin",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "HOME": self._private() + "/home",
                "TMPDIR": self._private() + "/tool-tmp",
            }
        )
        command = KvmCommand(
            c.digest(intent),
            tool,
            (self.adapter.approval.tool(tool), *arguments),
            tuple(sorted(environment.items())),
            stdin,
            timeout=self._timeout(intent["target"]) if appliance else COMMAND_SECONDS,
            maximum_stdout=maximum,
            scope="appliance" if appliance else "client",
        )
        self.adapter.workers.require_scope(command.scope)
        kwargs = {"stdout_sink": stdout_sink} if stdout_sink is not None else {}
        completed = self.adapter.workers.run_command(
            command, boundary, intent, **kwargs
        )
        if (
            type(completed) is not KvmCompletion
            or completed.command_digest != command.digest
            or type(completed.returncode) is not int
            or completed.returncode != 0
            or type(completed.stdout) is not bytes
            or len(completed.stdout) > maximum
        ):
            c.fail("backend_request_unsettled")
        c.hexadecimal(completed.worker_digest)
        self._receipts.append(
            {"command_digest": command.digest, "worker_digest": completed.worker_digest}
        )
        return completed.stdout

    def _virsh(self, verb, resource, boundary, intent, *, stdin=b""):
        arguments = ("--connect", URI, verb)
        arguments += (
            ("/dev/stdin",)
            if verb in ("define", "net-create")
            else (resource["identity"],)
        )
        xml = (
            self._provider_xml(boundary.actor.fd, resource, stdin=stdin)
            if resource["kind"] == "domain"
            else None
        )
        # A fresh check after enrollment and immediately before runner dispatch,
        # with original descriptors pinned through the provider command.
        with self._provider_media_guard(boundary.actor.fd, resource, xml):
            return self._run("virsh", arguments, boundary, intent, stdin=stdin)

    def _execute(self, operation, boundary, resource, intent):
        action, fd = operation.action, boundary.actor.fd
        if action == "allocate":
            return "lease_reserved", self._allocate(fd, resource, intent)
        if action == "release_owned_allocator":
            from .lifecycle_lease_commit import release_intent

            self._retire_molecule_metadata(resource, boundary, intent)
            self._release_workspace(fd, resource)
            with self.adapter._claim_gate.allocator(self.adapter.reservation_authority):
                with root_directory(Path(resource["properties"]["lease"])) as directory:
                    lease = read(directory, "lease.json")
                    from .lifecycle_reservations import validate_association

                    validate_association(self.adapter.allocator.root, lease, directory)
                    prepared = release_intent(lease, intent)
                    publish(directory, "release-intent.json", prepared)
            return "lease_release_prepared", {
                "lease_digest": c.digest(lease),
                "release_intent_digest": c.digest(prepared),
                "operation_digest": c.digest(intent),
            }
        if action == "create_network":
            root = self._network_xml(self.subnet(fd))
            self._append(
                fd,
                resource,
                intent,
                "enrolled",
                {"xml": ET.tostring(root, encoding="unicode")},
            )
            self._virsh(
                "net-create", resource, boundary, intent, stdin=ET.tostring(root)
            )
            actual = self._owned_network(resource, self.chain(fd, resource))
            return "created", {"xml": ET.tostring(actual, encoding="unicode")}
        if action == "remove_owned_network":
            self._virsh("net-destroy", resource, boundary, intent)
            if resource["identity"] in self._network_ids():
                c.fail("backend_request_unsettled")
            return "absent", {}
        if action in ("create_domain", "define_domain"):
            root = self._domain_xml(resource, operation.parameters["phase"])
            self._append(
                fd,
                resource,
                intent,
                "enrolled",
                {
                    "xml": ET.tostring(root, encoding="unicode"),
                    "phase": operation.parameters["phase"],
                },
            )
            self._virsh("define", resource, boundary, intent, stdin=ET.tostring(root))
            actual = self.owned_domain(resource, self.chain(fd, resource))
            return "defined", dict(
                {"phase": operation.parameters["phase"]},
                **self._domain_media(fd, resource, actual),
            )
        if action in (
            "start_domain",
            "guest_start",
            "guest_stop",
            "stop_owned_domain",
            "shutdown_domain",
            "remove_owned_domain",
        ):
            before_xml = self.owned_domain(resource, self.chain(fd, resource))
            if self.domain_state(resource) == "running":
                before_xml = ET.fromstring(
                    self.adapter.scope.virsh("dumpxml", resource["identity"])
                )
            verb, state = {
                "start_domain": ("start", "running"),
                "guest_start": ("start", "running"),
                "guest_stop": ("destroy", "shutoff"),
                "stop_owned_domain": ("destroy", "shutoff"),
                "shutdown_domain": ("shutdown", "shutoff"),
                "remove_owned_domain": ("undefine", "absent"),
            }[action]
            self._virsh(verb, resource, boundary, intent)
            if state == "absent":
                if resource["identity"] in self._domain_ids():
                    c.fail("backend_request_unsettled")
            else:
                wanted = "running" if state == "running" else "shut off"
                if self.domain_state(resource) != wanted:
                    # In particular shutdown success alone isn't poweroff proof.
                    c.fail("backend_request_unsettled")
                self.owned_domain(resource, self.chain(fd, resource))
            actual = (
                ET.fromstring(self.adapter.scope.virsh("dumpxml", resource["identity"]))
                if state == "running"
                else before_xml
            )
            return state, self._domain_media(fd, resource, actual)
        if action == "create_overlay":
            return "formatted", self._create_disk(resource, boundary, intent)
        if action == "modify_owned_overlay":
            mode = operation.parameters["mode"]
            self._modify(resource, mode, boundary, intent)
            actual = self._disk(fd, resource)
            self._verify_overlay(fd, resource)
            self.adapter.scope.image_check(resource["properties"]["path"])
            actual = self._disk(fd, resource)
            return "modified", {"file": actual, "mode": mode}
        if action == "remove_owned_overlay":
            actual = self._disk(fd, resource)
            path = Path(resource["properties"]["path"])
            with self.adapter.storage.directory() as directory:
                now = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
                if (now.st_dev, now.st_ino) != (actual["device"], actual["inode"]):
                    c.fail("ownership_unproved")
                os.unlink(path.name, dir_fd=directory)
                os.fsync(directory)
                self._missing(path)
            return "absent", actual
        if action in ("create_cache_stage", "materialize_artifact"):
            if resource["purpose"] == "boot-media":
                stage = operation.parameters["operation"]
                observation = self._media(fd, resource).stage(boundary, intent, stage)
                state = (
                    "directory_journalled"
                    if stage == "initialize-media"
                    else "media_ready"
                    if stage == "publish-media"
                    else "file_published"
                )
                return state, observation
            if not self.chain(fd, resource):
                self._create_directory(fd, resource, intent)
            if action == "materialize_artifact":
                if operation.parameters == {"operation": "initialize"}:
                    return "directory_journalled", {
                        "directory": self._owned_directory(fd, resource)
                    }
                if operation.parameters == {"operation": "keypair"}:
                    generated = self._root_path(resource) / "keygen/key"
                    self._run(
                        "ssh-keygen",
                        ("-q", "-t", "ed25519", "-N", "", "-f", str(generated)),
                        boundary,
                        intent,
                    )
                    for source, member in (
                        (generated, "kvm_ed25519"),
                        (Path(str(generated) + ".pub"), "kvm_ed25519.pub"),
                    ):
                        with source_file(source) as opened:
                            info = file_facts(opened)
                            if info["uid"] != os.getuid() or info["size"] > MAX_FILE:
                                c.fail("ownership_unproved")
                            content = os.read(opened, MAX_FILE + 1)
                        facts = self._write_file(fd, resource, intent, member, content)
                        self._append(
                            fd,
                            resource,
                            intent,
                            "file_published",
                            {"member": member, "file": facts},
                        )
                        # The generated originals are private tool scratch, not
                        # publishable ownership of arbitrary existing files.
                        self._append(
                            fd,
                            resource,
                            intent,
                            "file_journalled",
                            {
                                "member": str(
                                    source.relative_to(self._root_path(resource))
                                ),
                                "file": info,
                            },
                        )
                    return "file_published", {
                        "member": "kvm_ed25519.pub",
                        "file": facts,
                    }
                content = base64.b64decode(
                    operation.parameters["content"], validate=True
                )
                facts = self._write_file(
                    fd, resource, intent, operation.parameters["member"], content
                )
                return "file_published", {
                    "member": operation.parameters["member"],
                    "file": facts,
                }
            builder = self._builder_for_stage(resource)
            binding = self.adapter.plan["configuration"]["platforms"][
                builder["platform_index"]
            ]["_base_binding"]
            self._write_file(fd, resource, intent, "intent.json", c.canonical(binding))
            return "directory_journalled", {
                "directory": self._owned_directory(fd, resource)
            }
        if action == "populate_cache_stage":
            return "populated", self._populate(fd, resource, boundary, intent)
        if action == "commit_cache_stage":
            return self._commit(fd, resource, intent)
        if action in ("remove_owned_artifact", "remove_owned_cache_stage"):
            if resource["purpose"] == "boot-media":
                self._media(fd, resource).remove(
                    intent, self._media_observations(fd, resource)
                )
                return "absent", {}
            if resource["purpose"] == "private-workspace":
                return "absent", self._retire_namespace(resource, boundary, intent)
            self._remove_directory(fd, resource)
            return "absent", {}
        c.fail("adapter_unavailable")

    def _private(self):
        return self.adapter.records[self.adapter.plan["artifacts"]]["properties"][
            "root"
        ]

    def _timeout(self, target):
        resource = self.adapter.records[target]
        builder = self._builder_for_disk(resource)
        guest = self._guest_for_disk(resource)
        index = (
            builder["platform_index"]
            if builder
            else self.adapter.records[guest["domain"]]["properties"]["platform_index"]
        )
        return self.adapter.plan["configuration"]["platforms"][index]["install_timeout"]

    def _builder_for_disk(self, resource):
        return next(
            (
                item
                for item in self.adapter.plan["builders"]
                if item["disk"] == resource["identity"]
            ),
            None,
        )

    def _builder_for_stage(self, resource):
        return next(
            item
            for item in self.adapter.plan["builders"]
            if item["stage"] == resource["identity"]
        )

    def _guest_for_disk(self, resource):
        return next(
            (
                item
                for item in self.adapter.plan["guests"]
                if resource["identity"] in item["disks"]
            ),
            None,
        )

    def _domain_disks(self, resource):
        for item in self.adapter.plan["builders"]:
            if item["domain"] == resource["identity"]:
                return [self.adapter.records[item["disk"]]]
        for item in self.adapter.plan["guests"]:
            if item["domain"] == resource["identity"]:
                return [self.adapter.records[identity] for identity in item["disks"]]
        c.fail("ownership_unproved")

    def _overlay_spec(self, resource):
        builder, guest = (
            self._builder_for_disk(resource),
            self._guest_for_disk(resource),
        )
        if resource["identity"] == self.adapter.plan["storage_probe"]:
            return "1M", None
        index = (
            builder["platform_index"]
            if builder
            else self.adapter.records[guest["domain"]]["properties"]["platform_index"]
        )
        platform = self.adapter.plan["configuration"]["platforms"][index]
        if builder:
            return str(platform["disk_size_gb"]) + "G", None
        position = guest["disks"].index(resource["identity"])
        if position:
            return str(platform["data_disks"][position - 1]["size_gb"]) + "G", None
        binding = platform["_base_binding"]
        base = self.adapter.cache.root / binding["key"] / "base.qcow2"
        self.adapter.cache.verify_bound_image(binding, base, advance_label=False)
        return None, str(base)

    def _disk(self, fd, resource):
        chain = self.chain(fd, resource)
        original = next(
            (
                entry["observation"]["file"]
                for entry in chain
                if entry["state"] == "published"
            ),
            None,
        )
        if original is None or chain[-1]["state"] == "absent":
            c.fail("ownership_unproved")
        with source_file(Path(resource["properties"]["path"])) as opened:
            actual = require_same_file(
                opened, original, publisher_uid=self.adapter.declared["owner_uid"]
            )
        return actual

    def _verify_overlay(self, fd, resource):
        self._disk(fd, resource)
        path = resource["properties"]["path"]
        _, backing = self._overlay_spec(resource)
        chain = json.loads(self.adapter.scope.image_info(path, backing_chain=True))
        expected = [path] + ([backing] if backing else [])
        if type(chain) is not list or len(chain) != len(expected):
            c.fail("ownership_unproved")
        for item, name in zip(chain, expected):
            if (
                item.get("filename") != name
                or item.get("format") != "qcow2"
                or item.get("data-file")
                or item.get("encrypted")
                or item.get("format-specific", {}).get("data", {}).get("data-file")
            ):
                c.fail("ownership_unproved")
        if chain[-1].get("backing-filename") or chain[-1].get("full-backing-filename"):
            c.fail("ownership_unproved")
        if (
            backing
            and chain[0].get("full-backing-filename", chain[0].get("backing-filename"))
            != backing
        ):
            c.fail("ownership_unproved")

    def _create_disk(self, resource, boundary, intent):
        fd = boundary.actor.fd
        path = Path(resource["properties"]["path"])
        size, backing = self._overlay_spec(resource)
        self._append(fd, resource, intent, "intent", {"path": str(path)})
        with self.adapter.storage.directory() as directory:
            opened = os.open(
                ".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=directory
            )
            try:
                info = os.fstat(opened)
                facts = {
                    "device": info.st_dev,
                    "inode": info.st_ino,
                    "uid": info.st_uid,
                    "mode": 0o600,
                    "links": 0,
                    "size": 0,
                }
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_nlink != 0
                ):
                    c.fail("ownership_unproved")
                os.fsync(opened)
                self._append(fd, resource, intent, "inode_journalled", {"file": facts})
                os.link(
                    "/proc/self/fd/" + str(opened),
                    path.name,
                    dst_dir_fd=directory,
                    follow_symlinks=True,
                )
                os.fsync(directory)
                original = file_facts(opened)
                self._append(fd, resource, intent, "published", {"file": original})
                args = ("create", "-f", "qcow2")
                args += ("-F", "qcow2", "-b", backing) if backing else ()
                args += (str(path),) + ((size,) if size else ())
                self._run("qemu-img", args, boundary, intent)
                current = self._disk(fd, resource)
                data = json.loads(self.adapter.scope.image_info(str(path)))
                if backing:
                    if (
                        data.get("format") != "qcow2"
                        or data.get(
                            "full-backing-filename", data.get("backing-filename")
                        )
                        != backing
                    ):
                        c.fail("backend_request_unsettled")
                    self._overlay_spec(resource)
                else:
                    _standalone(data)
                self.adapter.scope.image_check(str(path))
                os.fsync(opened)
                current = self._disk(fd, resource)
                return {"file": current, "backing": backing}
            finally:
                os.close(opened)

    def _domain_ids(self):
        return _ids(self.adapter.scope.virsh("list", "--all", "--uuid"))

    def _network_ids(self):
        return _ids(self.adapter.scope.virsh("net-list", "--all", "--uuid"))

    def domain_state(self, resource):
        state = (
            self.adapter.scope.virsh("domstate", resource["identity"])
            .decode("ascii")
            .strip()
        )
        if state not in (
            "running",
            "shut off",
            "paused",
            "in shutdown",
            "crashed",
            "pmsuspended",
        ):
            c.fail("ownership_unproved")
        return state

    def _domain_xml(self, resource, phase):
        builder = next(
            (
                item
                for item in self.adapter.plan["builders"]
                if item["domain"] == resource["identity"]
            ),
            None,
        )
        recipe = None
        if phase == "install":
            if builder is None:
                c.fail("ownership_unproved")
            with self.adapter.slots.open(self.adapter.nonce) as fd:
                record = next(
                    item
                    for item in self.adapter.plan["resources"]
                    if item["purpose"] == "boot-media"
                )
                publication = self._media(fd, record)
                publication.verify(
                    self._media_observations(fd, record), require_ready=True
                )
                ready = publication.ready()
                recipe = media.InstallerRecipe(**ready["recipe"])
                from .lifecycle_boot_media import _source

                platform = self.adapter.plan["configuration"]["platforms"][
                    builder["platform_index"]
                ]
                with source_file(
                    Path(platform["_base_binding"]["sources"]["install_source"]["path"])
                ) as opened:
                    if _source(opened) != ready["profile"]["source"]:
                        c.fail("source_changed")
        return ET.fromstring(
            media.domain_xml(
                self.adapter.plan,
                self.adapter.declared,
                resource["identity"],
                phase=phase,
                emulator=self.adapter.approval.tool("qemu"),
                recipe=recipe,
            )
        )

    def owned_domain(self, resource, chain):
        if not chain:
            c.fail("ownership_unproved")
        enrolled = [
            item["observation"] for item in chain if item["state"] == "enrolled"
        ]
        if not enrolled:
            c.fail("ownership_unproved")
        if resource["identity"] not in self._domain_ids():
            if chain[-1]["state"] == "absent":
                return None
            c.fail("ownership_unproved")
        actual = ET.fromstring(
            self.adapter.scope.virsh("dumpxml", resource["identity"], "--inactive")
        )
        expected = ET.fromstring(enrolled[-1]["xml"])
        if _projection(actual) != _projection(expected):
            c.fail("ownership_unproved")
        for label in actual.findall("seclabel"):
            if (
                label.get("type") not in (None, "dynamic")
                or label.get("relabel") == "no"
            ):
                c.fail("ownership_unproved")
        guest = next(
            (
                item
                for item in self.adapter.plan["guests"]
                if item["domain"] == resource["identity"]
            ),
            None,
        )
        if guest:
            disk = self.adapter.records[guest["disks"][0]]
            _, backing = self._overlay_spec(disk)
            validate_xml(actual, disk["properties"]["path"], backing)
        active = _ids(self.adapter.scope.virsh("list", "--uuid"))
        if resource["identity"] in active:
            live = ET.fromstring(
                self.adapter.scope.virsh("dumpxml", resource["identity"])
            )
            if _projection(live) != _projection(expected):
                c.fail("ownership_unproved")
            if guest:
                validate_xml(live, disk["properties"]["path"], backing)
        return actual

    def _network_xml(self, subnet):
        resource = self.adapter.records[self.adapter.plan["network"]]
        network = ipaddress.ip_network(subnet)
        root = ET.Element("network")
        ET.SubElement(root, "name").text = resource["properties"]["name"]
        ET.SubElement(root, "uuid").text = resource["identity"]
        ET.SubElement(root, "description").text = (
            "idarsi-run:" + self.adapter.declared["generation"]
        )
        ET.SubElement(root, "bridge", name=resource["properties"]["bridge"])
        ET.SubElement(root, "forward", mode="nat")
        ip = ET.SubElement(root, "ip", address=str(network[1]), netmask="255.255.255.0")
        ET.SubElement(
            ET.SubElement(ip, "dhcp"),
            "range",
            start=str(network[100]),
            end=str(network[250]),
        )
        return root

    @staticmethod
    def _network_projection(root):
        return (
            root.findtext("name"),
            root.findtext("uuid"),
            root.findtext("description"),
            [(node.get("name")) for node in root.findall("bridge")],
            [(node.get("mode")) for node in root.findall("forward")],
            [
                (
                    node.get("address"),
                    node.get("netmask"),
                    node.get("prefix"),
                    [
                        (child.get("start"), child.get("end"))
                        for child in node.findall("./dhcp/range")
                    ],
                )
                for node in root.findall("ip")
            ],
        )

    def _owned_network(self, resource, chain):
        enrolled = [
            entry["observation"]["xml"]
            for entry in chain
            if entry["state"] == "enrolled"
        ]
        if not enrolled or resource["identity"] not in self._network_ids():
            c.fail("ownership_unproved")
        actual = ET.fromstring(
            self.adapter.scope.virsh("net-dumpxml", resource["identity"])
        )
        if self._network_projection(actual) != self._network_projection(
            ET.fromstring(enrolled[0])
        ):
            c.fail("ownership_unproved")
        return actual

    def _network_unused(self, resource):
        for _, _, root in self._domain_inventory():
            for node in root.findall("./devices/interface"):
                source = node.find("source")
                if source is not None and (
                    source.get("network") == resource["properties"]["name"]
                    or source.get("bridge") == resource["properties"]["bridge"]
                ):
                    c.fail("ownership_unproved")
        if _ids(
            self.adapter.scope.virsh("net-port-list", resource["identity"], "--uuid")
        ):
            c.fail("ownership_unproved")

    def _domain_inventory(self, *, maximum=None):
        all_ids = self._domain_ids()
        active = _ids(self.adapter.scope.virsh("list", "--uuid"))
        defined = _ids(
            self.adapter.scope.virsh("list", "--all", "--persistent", "--uuid")
        )
        if maximum is not None and len(all_ids) > maximum:
            c.fail("ownership_unproved")
        result = []
        if not active | defined == all_ids:
            c.fail("ownership_unproved")
        for identity in sorted(all_ids):
            if identity in active:
                result.append(
                    (
                        identity,
                        True,
                        ET.fromstring(self.adapter.scope.virsh("dumpxml", identity)),
                    )
                )
            if identity in defined:
                result.append(
                    (
                        identity,
                        False,
                        ET.fromstring(
                            self.adapter.scope.virsh("dumpxml", identity, "--inactive")
                        ),
                    )
                )
        if (
            self._domain_ids() != all_ids
            or _ids(self.adapter.scope.virsh("list", "--uuid")) != active
            or _ids(self.adapter.scope.virsh("list", "--all", "--persistent", "--uuid"))
            != defined
        ):
            c.fail("ownership_unproved")
        return result

    def _foreign_disk_paths(self, disk, active):
        """Complete explicit XML plus inactive on-disk chains; never force-share."""
        sources = disk.findall("source")
        if (
            len(sources) != 1
            or list(sources[0])
            or set(sources[0].attrib) - {"file", "index", "startupPolicy"}
            or not sources[0].get("file")
        ):
            c.fail("ownership_unproved")
        path = sources[0].get("file")
        c.path(path)
        xml_sources = [path]
        yield path
        node = disk
        for depth in range(64):
            backings = node.findall("backingStore")
            if not backings and depth == 0 and not active:
                break  # inactive metadata below must still prove a full chain
            if len(backings) != 1:
                c.fail("ownership_unproved")
            backing = backings[0]
            if (
                not backing.attrib
                and not list(backing)
                and not (backing.text or "").strip()
            ):
                break
            if (
                set(backing.attrib) - {"type", "index"}
                or backing.get("type") not in (None, "file")
                or any(
                    child.tag not in ("format", "source", "backingStore")
                    for child in backing
                )
            ):
                c.fail("ownership_unproved")
            children = backing.findall("source")
            if (
                len(children) != 1
                or list(children[0])
                or set(children[0].attrib) - {"file", "index"}
                or not children[0].get("file")
            ):
                c.fail("ownership_unproved")
            child_path = children[0].get("file")
            c.path(child_path)
            xml_sources.append(child_path)
            yield child_path
            node = backing
        else:
            c.fail("ownership_unproved")
        if active:
            return
        for source_path in dict.fromkeys(xml_sources):
            yield from self._inactive_image_paths(source_path)

    def _inactive_image_paths(self, path):
        chain = json.loads(self.adapter.scope.image_info(path, backing_chain=True))
        if type(chain) is not list or not 1 <= len(chain) <= 64:
            c.fail("ownership_unproved")
        expected = path
        for member in chain:
            if type(member) is not dict:
                c.fail("ownership_unproved")
            specific = member.get("format-specific", {})
            if (
                type(specific) is not dict
                or type(specific.get("data", {})) is not dict
                or member.get("filename") != expected
                or member.get("format") not in ("raw", "qcow2")
                or member.get("data-file")
                or specific.get("data", {}).get("data-file")
            ):
                c.fail("ownership_unproved")
            c.path(member["filename"])
            yield member["filename"]
            backing = member.get("full-backing-filename") or member.get(
                "backing-filename"
            )
            if backing is not None and type(backing) is not str:
                c.fail("ownership_unproved")
            expected = (
                None
                if not backing
                else str(
                    Path(backing)
                    if Path(backing).is_absolute()
                    else Path(member["filename"]).parent / backing
                )
            )
        if expected is not None:
            c.fail("ownership_unproved")

    def _media_xml_paths(self, root, active, *, disk_graph=True):
        """Closed foreign-XML subset. Unsupported consumers are unknown, not absent.

        Reuse owned projection checks and the shared conservative disk-chain
        reader. Raw loader/NVRAM, kernel/initrd/DTB, emulator, PTY sources/logs
        and all absolute path attributes in the supported grammar are included.
        No qemu namespace, pool/network disk, dataStore, hostdev/filesystem,
        arbitrary command line or opaque metadata extension is ignored.
        """
        shape = {
            "domain": (
                {"type", "id"},
                {
                    "name",
                    "uuid",
                    "title",
                    "description",
                    "memory",
                    "currentMemory",
                    "vcpu",
                    "os",
                    "features",
                    "cpu",
                    "clock",
                    "on_poweroff",
                    "on_reboot",
                    "on_crash",
                    "devices",
                    "seclabel",
                    "genid",
                },
            ),
            "name": (set(), set()),
            "uuid": (set(), set()),
            "genid": (set(), set()),
            "title": (set(), set()),
            "description": (set(), set()),
            "memory": ({"unit", "dumpCore"}, set()),
            "currentMemory": ({"unit"}, set()),
            "vcpu": ({"placement", "current"}, set()),
            "os": (
                {"firmware"},
                {
                    "type",
                    "kernel",
                    "initrd",
                    "dtb",
                    "cmdline",
                    "boot",
                    "bootmenu",
                    "loader",
                    "nvram",
                    "smbios",
                },
            ),
            "type": ({"arch", "machine"}, set()),
            "kernel": (set(), set()),
            "initrd": (set(), set()),
            "dtb": (set(), set()),
            "cmdline": (set(), set()),
            "boot": ({"dev", "order", "loadparm"}, set()),
            "bootmenu": ({"enable", "timeout"}, set()),
            "smbios": ({"mode"}, set()),
            "loader": ({"readonly", "secure", "type", "stateless", "format"}, set()),
            "nvram": ({"template", "templateFormat", "format"}, set()),
            "features": (set(), {"acpi", "apic", "pae"}),
            "acpi": (set(), set()),
            "apic": ({"eoi"}, set()),
            "pae": (set(), set()),
            "cpu": (
                {"mode", "match", "check", "migratable"},
                {"model", "vendor", "topology", "feature"},
            ),
            "model": ({"name", "type", "fallback", "vendor_id"}, set()),
            "vendor": (set(), set()),
            "topology": ({"sockets", "dies", "clusters", "cores", "threads"}, set()),
            "feature": ({"policy", "name"}, set()),
            "clock": ({"offset", "adjustment", "basis", "timezone"}, {"timer"}),
            "timer": (
                {"name", "tickpolicy", "present", "track", "frequency", "mode"},
                set(),
            ),
            "on_poweroff": (set(), set()),
            "on_reboot": (set(), set()),
            "on_crash": (set(), set()),
            "devices": (
                set(),
                {
                    "emulator",
                    "disk",
                    "controller",
                    "interface",
                    "serial",
                    "console",
                    "input",
                    "memballoon",
                    "panic",
                },
            ),
            "emulator": (set(), set()),
            "disk": (
                {"type", "device", "snapshot", "model", "rawio", "sgio"},
                {
                    "driver",
                    "source",
                    "target",
                    "serial",
                    "readonly",
                    "shareable",
                    "boot",
                    "alias",
                    "address",
                    "backingStore",
                },
            ),
            "driver": (
                {
                    "name",
                    "type",
                    "cache",
                    "io",
                    "discard",
                    "error_policy",
                    "rerror_policy",
                    "detect_zeroes",
                    "copy_on_read",
                    "iothread",
                    "queues",
                    "iommu",
                    "ats",
                    "packed",
                    "page_per_vq",
                },
                set(),
            ),
            "source": (
                {
                    "file",
                    "index",
                    "startupPolicy",
                    "path",
                    "network",
                    "bridge",
                    "portid",
                    "dev",
                    "mode",
                },
                set(),
            ),
            "target": (
                {"dev", "bus", "tray", "removable", "type", "port", "name", "state"},
                {"model"},
            ),
            "serial": ({"type"}, {"source", "target", "alias", "address", "log"}),
            "console": (
                {"type", "tty"},
                {"source", "target", "alias", "address", "log"},
            ),
            "readonly": (set(), set()),
            "shareable": (set(), set()),
            "alias": ({"name"}, set()),
            "address": (
                {
                    "type",
                    "domain",
                    "bus",
                    "slot",
                    "function",
                    "multifunction",
                    "controller",
                    "target",
                    "unit",
                    "port",
                },
                set(),
            ),
            "backingStore": ({"type", "index"}, {"format", "source", "backingStore"}),
            "format": ({"type"}, set()),
            "controller": (
                {"type", "index", "model", "ports", "vectors"},
                {"model", "target", "alias", "address", "driver", "pcihole64"},
            ),
            "pcihole64": ({"unit"}, set()),
            "interface": (
                {"type", "managed", "trustGuestRxFilters"},
                {
                    "mac",
                    "source",
                    "model",
                    "target",
                    "alias",
                    "address",
                    "driver",
                    "link",
                    "mtu",
                    "boot",
                },
            ),
            "mac": ({"address"}, set()),
            "link": ({"state"}, set()),
            "mtu": ({"size"}, set()),
            "input": ({"type", "bus"}, {"alias", "address", "driver"}),
            "memballoon": (
                {"model", "autodeflate", "freePageReporting"},
                {"alias", "address", "driver"},
            ),
            "panic": ({"model"}, {"alias", "address"}),
            "log": ({"file", "append"}, set()),
            "seclabel": (
                {"type", "model", "relabel"},
                {"label", "imagelabel", "baselabel"},
            ),
            "label": (set(), set()),
            "imagelabel": (set(), set()),
            "baselabel": (set(), set()),
        }
        count = 0
        pending = [(root, None)]
        while pending:
            node, parent = pending.pop()
            count += 1
            if count > 4096 or node.tag not in shape:
                c.fail("ownership_unproved")
            attributes, children = shape[node.tag]
            if set(node.attrib) - attributes or any(
                child.tag not in children for child in node
            ):
                c.fail("ownership_unproved")
            pending.extend((child, node.tag) for child in node)
            if node.tag == "source":
                if parent not in (
                    "disk",
                    "backingStore",
                    "interface",
                    "serial",
                    "console",
                ):
                    c.fail("ownership_unproved")
                if parent == "interface" and set(node.attrib) - {
                    "network",
                    "bridge",
                    "portid",
                    "dev",
                    "mode",
                }:
                    c.fail("ownership_unproved")
                if parent in ("serial", "console") and set(node.attrib) - {"path"}:
                    c.fail("ownership_unproved")
            if node.tag in ("loader", "nvram") and (
                node.get("format") not in (None, "raw")
                or node.get("templateFormat") not in (None, "raw")
            ):
                c.fail("ownership_unproved")
            if node.tag in ("kernel", "initrd", "dtb", "loader", "nvram", "emulator"):
                c.path(node.text)
                yield node.text
            for key, value in node.attrib.items():
                if key in ("file", "path", "template", "tty") or value.startswith("/"):
                    c.path(value)
                    yield value
        _projection(root)
        if not disk_graph:
            return
        for disk in root.findall("./devices/disk"):
            drivers = disk.findall("driver")
            if (
                disk.get("type") not in (None, "file")
                or len(drivers) != 1
                or drivers[0].get("type") not in ("raw", "qcow2")
            ):
                c.fail("ownership_unproved")
            for backing in disk.iter("backingStore"):
                if list(backing):
                    formats = backing.findall("format")
                    if len(formats) != 1 or formats[0].get("type") not in (
                        "raw",
                        "qcow2",
                    ):
                        c.fail("ownership_unproved")
            yield from self._foreign_disk_paths(disk, active)

    def _unused(self, fd, resource):
        facts = self._disk(fd, resource)
        wanted = {**facts, "path": resource["properties"]["path"]}
        for _, active, root in self._domain_inventory():
            for disk in root.findall("./devices/disk"):
                for path in self._foreign_disk_paths(disk, active):
                    if _same_object(path, wanted):
                        c.fail("ownership_unproved")
        # Original V1 pending claims are read without adopting their authority.
        for run in self.adapter.allocator.runs():
            if run.get("status") != "cleaned":
                for value in _tree(run):
                    if value.startswith("/") and _same_object(value, wanted):
                        c.fail("ownership_unproved")
        with self.adapter.slots.directory() as directory:
            for name in names(directory) - {".index.lock", self.adapter.nonce}:
                c.hexadecimal(name, 32)
                with child_directory(directory, name) as slot:
                    declaration = c.declaration(read(slot, "declaration.json"))
                    plan = validate_plan(read(slot, "plan.json"), declaration)
                    for value in _tree(plan):
                        if value.startswith("/") and _same_object(value, wanted):
                            c.fail("ownership_unproved")

    def _allocate(self, fd, resource, intent):
        claim_authority.checkpoint(required=True)
        gate = self.adapter._claim_gate
        with gate.allocator(self.adapter.reservation_authority) as allocator_lock:
            retained = lifecycle_leases(
                self.adapter.allocator.root
            )  # mandatory complete authority BEFORE side effects
            occupied = []
            occupied.extend(
                ipaddress.ip_network(run["subnet"])
                for run in self.adapter.allocator.runs()
                if run.get("status") != "cleaned"
            )
            occupied.extend(ipaddress.ip_network(item["subnet"]) for item in retained)
            selected = str(select_private_subnet(occupied))
            from .lifecycle_lease_commit import capture

            payload = capture(
                self.adapter.slots, fd, self.adapter.declared, resource, selected
            )
            payload["owner_binding"] = gate.owner_binding()
            with gate.publishing():
                with (
                    self.adapter.reservation_authority.snapshot() as selected_authority
                ):
                    lease = selected_authority.append(
                        payload, allocator_lock=allocator_lock
                    )
                gate.bind(lease)
            # Durable operation journal plus shared lease precede net-create.
            self._append(fd, resource, intent, "lease_reserved", {"lease": lease})
            with self.adapter.allocator_root() as root:
                with child_directory(root, ".lifecycle-v2-leases") as directory:
                    os.mkdir(lease["generation"], 0o700, dir_fd=directory)
                    os.fsync(directory)
                    with child_directory(directory, lease["generation"]) as target:
                        publish(target, "lease.json", lease)
            workspace = Path(resource["properties"]["workspace"])
            with self.adapter.allocator_root() as root:
                try:
                    os.mkdir(".work", 0o700, dir_fd=root)
                    os.fsync(root)
                except FileExistsError:
                    pass
                with child_directory(root, ".work") as work:
                    from .lifecycle_workers import directory_facts

                    now = directory_facts(work)
                    if (
                        self.adapter._work_identity is not None
                        and now != self.adapter._work_identity
                    ):
                        c.fail("ownership_unproved")
                    self.adapter._work_identity = now
                    os.mkdir(workspace.name, 0o700, dir_fd=work)
                    os.fsync(work)
                    with child_directory(work, workspace.name) as generation:
                        os.mkdir("ephemeral", 0o700, dir_fd=generation)
                        os.fsync(generation)
                        original = os.fstat(generation)
                        with child_directory(generation, "ephemeral") as ephemeral:
                            child = os.fstat(ephemeral)
                            from .lifecycle_molecule_metadata import capture

                            binding = capture(
                                resource,
                                self.adapter.declared,
                                allocator=root,
                                work=work,
                                generation=generation,
                                ephemeral=ephemeral,
                            )
                            self._append(
                                fd,
                                resource,
                                intent,
                                "molecule_metadata_created",
                                {"molecule_metadata": binding},
                            )
            return {
                "lease": lease,
                "workspace": {"device": original.st_dev, "inode": original.st_ino},
                "ephemeral": {"device": child.st_dev, "inode": child.st_ino},
            }

    @claim_authority.guarded_backend
    def _release_workspace(self, fd, resource):
        from .lifecycle_molecule_metadata import _directory, _names, validate_binding

        chain = self.chain(fd, resource)
        bindings = [
            row["observation"]["molecule_metadata"]
            for row in chain
            if row["state"] == "molecule_metadata_created"
        ]
        planned = [
            row["observation"]
            for row in chain
            if row["state"] == "metadata_retirement_planned"
        ]
        completed = [
            row["observation"]
            for row in chain
            if row["state"] == "metadata_retirement_completed"
        ]
        if (
            len(bindings) != 1
            or len(planned) != 1
            or len(completed) != 1
            or planned[0]["manifest_digest"] != c.digest(planned[0]["manifest"])
            or completed[0]["manifest_digest"] != planned[0]["manifest_digest"]
            or completed[0]["root"]
            != {"identity": bindings[0]["hierarchy"]["ephemeral"], "empty": True}
        ):
            c.fail("ownership_unproved")
        binding = validate_binding(resource, self.adapter.declared, bindings[0])
        workspace = Path(resource["properties"]["workspace"])
        with (
            root_directory(self.adapter.allocator.root) as allocator,
            root_directory(workspace.parent) as parent,
        ):
            if (
                _directory(allocator, self.adapter.declared)
                != binding["hierarchy"]["allocator"]
                or _directory(parent, self.adapter.declared)
                != binding["hierarchy"]["work"]
            ):
                c.fail("ownership_unproved")
            with child_directory(parent, workspace.name) as generation:
                if _directory(generation, self.adapter.declared) != binding[
                    "hierarchy"
                ]["generation"] or _names(generation) != {"ephemeral"}:
                    c.fail("ownership_unproved")
                with child_directory(generation, "ephemeral") as ephemeral:
                    if _directory(ephemeral, self.adapter.declared) != binding[
                        "hierarchy"
                    ]["ephemeral"] or _names(ephemeral):
                        c.fail("ownership_unproved")
                    claim_authority.checkpoint(required=True)
                    os.rmdir("ephemeral", dir_fd=generation)
                    if os.fstat(ephemeral).st_nlink != 0:
                        c.fail("backend_request_unsettled")
                os.fsync(generation)
                with root_directory(workspace) as named:
                    if _directory(named, self.adapter.declared) != binding["hierarchy"][
                        "generation"
                    ] or _names(named):
                        c.fail("ownership_unproved")
                with root_directory(workspace.parent) as named:
                    if (
                        _directory(named, self.adapter.declared)
                        != binding["hierarchy"]["work"]
                    ):
                        c.fail("ownership_unproved")
                claim_authority.checkpoint(required=True)
                os.rmdir(workspace.name, dir_fd=parent)
                if os.fstat(generation).st_nlink != 0:
                    c.fail("backend_request_unsettled")
            os.fsync(parent)

    @contextlib.contextmanager
    def _molecule_metadata_batch(self, fd, resource):
        from .lifecycle_combined_workers import CombinedWorkers
        from .lifecycle_molecule_metadata import MetadataBatch
        from .lifecycle_worker_inventory import WorkerInventory

        chain = self.chain(fd, resource)
        bindings = [
            row["observation"]["molecule_metadata"]
            for row in chain
            if row["state"] == "molecule_metadata_created"
        ]
        if len(bindings) != 1 or "closed.json" not in names(fd):
            c.fail("ownership_unproved")
        WorkerInventory.fence(fd, self.adapter.declared)
        proof = (
            CombinedWorkers.molecule_metadata_proof(
                self.adapter.workers, self.adapter.declared, bindings[0]
            )
            if type(self.adapter.workers) is CombinedWorkers
            else None
        )
        environment = (
            json.loads(self.adapter.workers.inventory.invocation.environment_json)
            if type(self.adapter.workers) is CombinedWorkers
            else None
        )
        with MetadataBatch(
            resource=resource,
            declared=self.adapter.declared,
            binding=bindings[0],
            configuration=self.adapter.plan["configuration"],
            chain=chain,
            proof=proof,
            environment=environment,
        ) as batch:
            child = self.adapter.records[self.adapter.plan["artifacts"]]
            history = self.chain(fd, child)
            if history:
                planned = [
                    row["observation"]
                    for row in history
                    if row["state"] == "retirement_planned"
                ]
                completed = [
                    row["observation"]
                    for row in history
                    if row["state"] == "retirement_completed"
                ]
                if (
                    history[-1]["state"] != "absent"
                    or len(planned) != 1
                    or len(completed) != 1
                    or c.digest(planned[0]["manifest"])
                    != completed[0]["manifest_digest"]
                    or history[-1]["observation"]
                    != {"retirement_manifest_digest": completed[0]["manifest_digest"]}
                ):
                    c.fail("ownership_unproved")
                settled = {
                    c.digest(row["intent"])
                    for row in mutations(
                        fd, self.adapter.declared, epochs(fd, self.adapter.declared)
                    )
                    if row["settled"]
                    and row["intent"]["action"] == "remove_owned_artifact"
                    and row["intent"]["target"] == child["identity"]
                    and row["intent"]["parameters"] == {}
                }
                if history[-1]["operation_digest"] not in settled:
                    c.fail("backend_request_unsettled")
            elif batch.nodes or any(
                row["authorized"] and row["intent"]["target"] == child["identity"]
                for row in mutations(
                    fd, self.adapter.declared, epochs(fd, self.adapter.declared)
                )
            ):
                c.fail("ownership_unproved")  # missing child history is NOT retirement
            yield batch

    @claim_authority.guarded_backend
    def _retire_molecule_metadata(self, resource, boundary, intent):
        from .lifecycle_combined_workers import CombinedWorkers

        fd = boundary.actor.fd
        with self._molecule_metadata_batch(fd, resource) as batch:
            manifest = batch.manifest(intent)
            digest = c.digest(manifest)
            self._append(
                fd,
                resource,
                intent,
                "metadata_retirement_planned",
                {"manifest_digest": digest, "manifest": manifest},
            )
            boundary.actor.check(cleanup=True, allow_unsettled=True)
            if type(self.adapter.workers) is CombinedWorkers:
                proof = CombinedWorkers.molecule_metadata_proof(
                    self.adapter.workers, self.adapter.declared, batch.binding
                )
                if proof != batch.proof:
                    c.fail("worker_scope_uncertain")
            empty = batch.remove()
            boundary.actor.check(cleanup=True, allow_unsettled=True)
            self._append(
                fd,
                resource,
                intent,
                "metadata_retirement_completed",
                {"manifest_digest": digest, "root": empty},
            )

    def subnet(self, fd):
        resource = self.adapter.records[self.adapter.plan["allocator"]]
        chain = self.chain(fd, resource)
        leases = [
            entry["observation"]["lease"]
            for entry in chain
            if entry["state"] == "lease_reserved"
        ]
        if (
            not leases
            or chain[-1]["state"] == "lease_released"
            or any(item != leases[0] for item in leases)
        ):
            c.fail("ownership_unproved")
        with root_directory(Path(resource["properties"]["lease"])) as directory:
            if (
                names(directory) != {"lease.json"}
                or read(directory, "lease.json") != leases[0]
            ):
                c.fail("ownership_unproved")
        return leases[0]["subnet"]

    def _root_path(self, resource):
        return Path(
            resource["properties"].get("root") or resource["properties"]["path"]
        )

    def _create_directory(self, fd, resource, intent):
        path = self._root_path(resource)
        self._append(fd, resource, intent, "intent", {"path": str(path)})
        with _directory(path.parent, modes=(0o700, 0o755, 0o711)) as parent:
            os.mkdir(path.name, 0o700, dir_fd=parent)
            os.fsync(parent)
            with child_directory(parent, path.name) as directory:
                info = os.fstat(directory)
                facts = {
                    "device": info.st_dev,
                    "inode": info.st_ino,
                    "uid": info.st_uid,
                }
                observation = {"directory": facts}
                if resource["purpose"] == "private-workspace":
                    from .lifecycle_workers import directory_facts, tool_profile

                    if names(directory) or any(
                        name.startswith("system.posix_acl_")
                        for name in os.listxattr(directory)
                    ):
                        c.fail("ownership_unproved")
                    observation["namespace"] = {
                        "schema": "idarsi.lifecycle-tool-namespace/v2",
                        "root": str(path),
                        "identity": directory_facts(directory),
                        "parent": directory_facts(parent),
                        "mode": 0o700,
                        "empty": True,
                        "generation": self.adapter.declared["generation"],
                        "declaration_digest": c.digest(self.adapter.declared),
                        "profile_digest": tool_profile(self.adapter.approval),
                    }
                self._append(fd, resource, intent, "directory_journalled", observation)
                if resource["kind"] == "artifact":
                    for member in resource["properties"].get("directories", []):
                        os.mkdir(member, 0o700, dir_fd=directory)
                        with child_directory(directory, member) as child:
                            info = os.fstat(child)
                            self._append(
                                fd,
                                resource,
                                intent,
                                "directory_journalled",
                                {
                                    "member": member,
                                    "directory": {
                                        "device": info.st_dev,
                                        "inode": info.st_ino,
                                        "uid": info.st_uid,
                                    },
                                },
                            )
                    os.fsync(directory)

    def _owned_directory(self, fd, resource):
        with self._pinned_directory(fd, resource) as directory:
            info = os.fstat(directory)
            return {"device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid}

    @contextlib.contextmanager
    def _pinned_directory(self, fd, resource):
        chain = self.chain(fd, resource)
        original = next(
            (
                item["observation"]["directory"]
                for item in chain
                if item["state"] == "directory_journalled"
                and "member" not in item["observation"]
            ),
            None,
        )
        if original is None or chain[-1]["state"] in ("absent", "committed"):
            c.fail("ownership_unproved")
        with _directory(self._root_path(resource), modes=(0o700, 0o555)) as directory:
            info = os.fstat(directory)
            if (info.st_dev, info.st_ino, info.st_uid) != (
                original["device"],
                original["inode"],
                original["uid"],
            ):
                c.fail("ownership_unproved")
            yield directory

    def _member_parent(self, stack, directory, fd, resource, member):
        parts = Path(member).parts
        if (
            not parts
            or any(part in (".", "..") for part in parts)
            or Path(member).is_absolute()
        ):
            c.fail("ownership_unproved")
        chain = self.chain(fd, resource)
        originals = {
            item["observation"]["member"]: item["observation"]["directory"]
            for item in chain
            if item["state"] == "directory_journalled"
            and "member" in item["observation"]
        }
        for index, part in enumerate(parts[:-1]):
            directory = stack.enter_context(child_directory(directory, part))
            info = os.fstat(directory)
            if {
                "device": info.st_dev,
                "inode": info.st_ino,
                "uid": info.st_uid,
            } != originals.get("/".join(parts[: index + 1])):
                c.fail("ownership_unproved")
        return directory, parts[-1]

    def _write_file(
        self,
        fd,
        resource,
        intent,
        member,
        content=None,
        *,
        source_fd=None,
        source_size=None,
    ):
        # All members are enumerated by the immutable plan. No request path.
        if member not in resource["properties"]["files"]:
            c.fail("ownership_unproved")
        path = self._root_path(resource) / member
        with contextlib.ExitStack() as stack:
            directory = stack.enter_context(self._pinned_directory(fd, resource))
            directory, leaf = self._member_parent(
                stack, directory, fd, resource, member
            )
            opened = os.open(
                ".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=directory
            )
            try:
                if source_fd is None:
                    blocks = (content,)
                else:

                    def bounded_blocks():
                        count = 0
                        while block := os.read(source_fd, 1024 * 1024):
                            count += len(block)
                            if count > source_size:
                                c.fail("ownership_unproved")
                            yield block
                        if count != source_size:
                            c.fail("ownership_unproved")

                    blocks = bounded_blocks()
                for block in blocks:
                    view = memoryview(block)
                    while view:
                        count = os.write(opened, view)
                        if count <= 0:
                            c.fail("journal_uncertain")
                        view = view[count:]
                os.fsync(opened)
                info = os.fstat(opened)
                facts = {
                    "device": info.st_dev,
                    "inode": info.st_ino,
                    "uid": info.st_uid,
                    "mode": 0o600,
                    "links": 0,
                    "size": info.st_size,
                }
                self._append(
                    fd,
                    resource,
                    intent,
                    "file_journalled",
                    {"member": member, "file": facts},
                )
                os.link(
                    "/proc/self/fd/" + str(opened),
                    leaf,
                    dst_dir_fd=directory,
                    follow_symlinks=True,
                )
                os.fsync(directory)
                published = file_facts(opened)
                with source_file(path) as current:
                    require_same_file(current, published, publisher_uid=os.getuid())
                return published
            finally:
                os.close(opened)

    def _modify(self, resource, mode, boundary, intent):
        path = resource["properties"]["path"]
        arguments = ("--no-network", "--format", "qcow2", "-a", path)
        if mode == "sysprep":
            self._run(
                "virt-sysprep",
                (*arguments, "--operations", "defaults"),
                boundary,
                intent,
                appliance=True,
            )
        elif mode == "seal":
            builder = self._builder_for_disk(resource)
            platform = self.adapter.plan["configuration"]["platforms"][
                builder["platform_index"]
            ]
            self._run(
                "virt-customize",
                (
                    *arguments,
                    "--delete",
                    "/home/" + platform["ssh_user"] + "/.ssh",
                    "--delete",
                    "/root/.ssh",
                    "--delete",
                    "/etc/NetworkManager/system-connections/*",
                    "--delete",
                    "/etc/sysconfig/network-scripts/ifcfg-*",
                    "--delete",
                    "/var/lib/dbus/machine-id",
                    "--truncate",
                    "/etc/machine-id",
                    "--selinux-relabel",
                ),
                boundary,
                intent,
                appliance=True,
            )
        else:
            guest = self._guest_for_disk(resource)
            domain = self.adapter.records[guest["domain"]]
            platform = self.adapter.plan["configuration"]["platforms"][
                domain["properties"]["platform_index"]
            ]
            public = Path(self._private()) / "kvm_ed25519.pub"
            network = Path(self._private()) / (
                domain["properties"]["name"] + ".nmconnection"
            )
            # These inputs must have been published by prior artifact dispatch.
            self._artifact_file(boundary.actor.fd, public)
            self._artifact_file(boundary.actor.fd, network)
            self._run(
                "virt-customize",
                (
                    *arguments,
                    "--hostname",
                    platform["name"],
                    "--ssh-inject",
                    platform["ssh_user"] + ":file:" + str(public),
                    "--upload",
                    str(network)
                    + ":/etc/NetworkManager/system-connections/99-idarsi-test.nmconnection",
                    "--chown",
                    "0:0:/etc/NetworkManager/system-connections/99-idarsi-test.nmconnection",
                    "--chmod",
                    "0600:/etc/NetworkManager/system-connections/99-idarsi-test.nmconnection",
                    "--selinux-relabel",
                ),
                boundary,
                intent,
                appliance=True,
            )
            self._overlay_spec(resource)

    def _artifact_file(self, fd, path):
        for resource in self.adapter.plan["resources"]:
            if resource["kind"] != "artifact":
                continue
            root = self._root_path(resource)
            if path.is_relative_to(root):
                member = str(path.relative_to(root))
                chain = self.chain(fd, resource)
                original = next(
                    (
                        item["observation"]["file"]
                        for item in chain
                        if item["state"] == "file_published"
                        and item["observation"]["member"] == member
                    ),
                    None,
                )
                if original is None:
                    c.fail("ownership_unproved")
                with source_file(path) as opened:
                    require_same_file(opened, original, publisher_uid=os.getuid())
                    return
        c.fail("ownership_unproved")

    def _populate(self, fd, resource, boundary, intent):
        builder = self._builder_for_stage(resource)
        platform = self.adapter.plan["configuration"]["platforms"][
            builder["platform_index"]
        ]
        binding = platform["_base_binding"]
        verify_sources(binding)
        disk = self.adapter.records[builder["disk"]]
        source = Path(disk["properties"]["path"])
        before = fingerprint(source)
        with source_file(source) as opened:
            # Copy bounded by the positively observed source size. No anonymous
            # callback or newly selected stage; all names already in the plan.
            self._write_file(
                fd,
                resource,
                intent,
                "base.qcow2",
                source_fd=opened,
                source_size=before["identity"][2],
            )
        if before != fingerprint(source):
            c.fail("ownership_unproved")
        path = self._root_path(resource)
        _standalone(json.loads(self.adapter.scope.image_info(str(path / "base.qcow2"))))
        self.adapter.scope.image_check(str(path / "base.qcow2"))
        image = content_fingerprint(path / "base.qcow2")
        image["path"] = str(self.adapter.cache.root / binding["key"] / "base.qcow2")
        provenance = {
            **binding,
            "image": image,
            "protocol": PROTOCOL,
            "sealed_source": before,
            "producer": {
                "generation": self.adapter.declared["generation"],
                "builder": builder["domain"],
            },
        }
        self._write_file(
            fd, resource, intent, "provenance.json", c.canonical(provenance)
        )
        with root_directory(path) as directory:
            require_label(directory)
            for member in ("base.qcow2", "provenance.json"):
                opened = os.open(
                    member, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory
                )
                try:
                    require_label(opened)
                    os.fchmod(opened, 0o444)
                    os.fsync(opened)
                finally:
                    os.close(opened)
            os.fsync(directory)
        verify_sources(binding)
        return {"provenance_digest": c.digest(provenance)}

    def _commit(self, fd, resource, intent):
        builder = self._builder_for_stage(resource)
        binding = self.adapter.plan["configuration"]["platforms"][
            builder["platform_index"]
        ]["_base_binding"]
        verify_sources(binding)
        path = self._root_path(resource)
        with self.adapter.cache.directory() as directory:
            with root_directory(path) as stage:
                os.fchmod(stage, 0o555)
                os.fsync(stage)
                self.adapter.cache._verify_published_security(stage, path)
            libc = ctypes.CDLL(None, use_errno=True)
            rename = libc.renameat2
            rename.argtypes = [
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_uint,
            ]
            rename.restype = ctypes.c_int
            if (
                rename(
                    directory,
                    os.fsencode(path.name),
                    directory,
                    binding["key"].encode(),
                    1,
                )
                != 0
            ):
                if ctypes.get_errno() == errno.EEXIST:
                    # A winner is verified but never acquired for cleanup. The
                    # losing stage is retained, with its original inode proof.
                    self.adapter.cache.verify_bound_image(
                        binding,
                        self.adapter.cache.root / binding["key"] / "base.qcow2",
                        advance_label=False,
                    )
                    with _directory(path, modes=(0o555,)) as losing:
                        original = self._owned_directory(fd, resource)
                        info = os.fstat(losing)
                        if (info.st_dev, info.st_ino) != (
                            original["device"],
                            original["inode"],
                        ):
                            c.fail("ownership_unproved")
                        os.fchmod(losing, 0o700)
                        os.fsync(losing)
                    os.fsync(directory)
                    return "populated", {"verified_winner": builder["entry"]}
                raise OSError(ctypes.get_errno(), "Cache no-replace publication failed")
            os.fsync(directory)
        image = self.adapter.cache.verify_bound_image(
            binding,
            self.adapter.cache.root / binding["key"] / "base.qcow2",
            advance_label=False,
        )
        return "committed", {"entry": builder["entry"], "image": str(image)}

    def _media(self, fd, resource):
        from .lifecycle_boot_media import _MediaPublication

        return _MediaPublication(self, fd, resource)

    def _provider_xml(self, fd, resource, *, stdin=b""):
        if stdin:
            return ET.fromstring(stdin)
        actual = self.owned_domain(resource, self.chain(fd, resource))
        if actual is None:
            c.fail("ownership_unproved")
        return actual

    @contextlib.contextmanager
    def _provider_media_guard(self, fd, domain, xml):
        if domain["kind"] != "domain" or domain["purpose"] != "builder":
            yield
            return
        resource = next(
            item
            for item in self.adapter.plan["resources"]
            if item["purpose"] == "boot-media"
        )
        if not self.chain(fd, resource):
            yield  # old warm/cache fixture builders never enrolled media
            return
        publication = self._media(fd, resource)
        if domain["identity"] in _ids(self.adapter.scope.virsh("list", "--uuid")):
            live = ET.fromstring(
                self.adapter.scope.virsh("dumpxml", domain["identity"])
            )
            publication.attachment_binding(live)
        with publication.provider_guard(xml, self._media_observations(fd, resource)):
            yield

    def _media_observations(self, fd, resource):
        result = []
        for builder in self.adapter.plan["builders"]:
            domain = self.adapter.records[builder["domain"]]
            for entry in self.chain(fd, domain):
                value = entry["observation"].get("media_access")
                if value is not None:
                    if value["resource_digest"] != c.digest(resource):
                        c.fail("ownership_unproved")
                    result.append(value)
        return result

    def _domain_media(self, fd, domain, xml):
        if domain["purpose"] != "builder":
            return {}
        resource = next(
            item
            for item in self.adapter.plan["resources"]
            if item["purpose"] == "boot-media"
        )
        if not self.chain(fd, resource):
            return {}
        return {"media_access": self._media(fd, resource).observe(xml)}

    def _media_unused(self, fd, resource):
        files = self._media(fd, resource).files()
        count = 0
        for _, active, root in self._domain_inventory(maximum=16):
            for path in self._media_xml_paths(root, active):
                count += 1
                if count > 1024:
                    c.fail("ownership_unproved")
                for leaf, value in files.items():
                    wanted = dict(
                        value["media_file"],
                        path=str(Path(resource["properties"]["root"]) / leaf),
                    )
                    if _same_object(path, wanted):
                        c.fail("ownership_unproved")

    def _namespace_batch(self, fd, resource):
        from .lifecycle_scratch import _NamespaceBatch
        from .lifecycle_workers import tool_profile

        chain = self.chain(fd, resource)
        bindings = [
            item["observation"]["namespace"]
            for item in chain
            if "namespace" in item["observation"]
            and item["state"] == "directory_journalled"
        ]
        if len(bindings) != 1 or bindings[0]["profile_digest"] != tool_profile(
            self.adapter.approval
        ):
            c.fail("ownership_unproved")
        # Pure protected-record verification only. Worker draining happened
        # outside RES in Actor.settle/reconcile; never wait for workers here.
        closure = self.adapter.workers.namespace_proof(
            self.adapter.declared, bindings[0]
        )
        return _NamespaceBatch(
            resource=resource,
            declared=self.adapter.declared,
            binding=bindings[0],
            chain=chain,
            closure=closure,
        )

    def _retire_namespace(self, resource, boundary, intent):
        fd = boundary.actor.fd
        with self._namespace_batch(fd, resource) as batch:
            manifest = batch.manifest(intent)
            digest = c.digest(manifest)
            self._append(
                fd,
                resource,
                intent,
                "retirement_planned",
                {"manifest_digest": digest, "manifest": manifest},
            )
            boundary.actor.check(cleanup=True, allow_unsettled=True)
            batch.remove()
            boundary.actor.check(cleanup=True, allow_unsettled=True)
            self._append(
                fd,
                resource,
                intent,
                "retirement_completed",
                {"manifest_digest": digest},
            )
        return {"retirement_manifest_digest": digest}

    def _remove_directory(self, fd, resource):
        self._owned_directory(fd, resource)
        root = self._root_path(resource)
        chain = self.chain(fd, resource)
        files = {}
        directories = {}
        for entry in chain:
            observation = entry["observation"]
            if "member" in observation and "file" in observation:
                files[observation["member"]] = observation["file"]
            if "member" in observation and "directory" in observation:
                directories[observation["member"]] = observation["directory"]
        # No recursive shutil/rmtree, symlink following or adoption of new files.
        with self._pinned_directory(fd, resource) as directory:
            if (
                resource["kind"] == "cache_stage"
                and stat.S_IMODE(os.fstat(directory).st_mode) == 0o555
            ):
                os.fchmod(directory, 0o700)
                os.fsync(directory)
            for member in sorted(
                files, key=lambda value: value.count("/"), reverse=True
            ):
                with contextlib.ExitStack() as stack:
                    parent, leaf = self._member_parent(
                        stack, directory, fd, resource, member
                    )
                    opened = os.open(
                        leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent
                    )
                    stack.callback(os.close, opened)
                    original = dict(files[member], links=1)
                    require_same_file(opened, original, publisher_uid=os.getuid())
                    os.unlink(leaf, dir_fd=parent)
                    os.fsync(parent)
            for member in reversed(resource["properties"].get("directories", [])):
                with child_directory(directory, member) as child:
                    info = os.fstat(child)
                    if {
                        "device": info.st_dev,
                        "inode": info.st_ino,
                        "uid": info.st_uid,
                    } != directories.get(member):
                        c.fail("ownership_unproved")
                    if names(child):
                        # Dynamic tool scratch needs positive registry-scoped
                        # creation proof; private parent alone isn't that proof.
                        c.fail("ownership_unproved")
                os.rmdir(member, dir_fd=directory)
            if names(directory):
                c.fail("ownership_unproved")
            os.fsync(directory)
        with _directory(root.parent, modes=(0o700, 0o755, 0o711)) as parent:
            os.rmdir(root.name, dir_fd=parent)
            os.fsync(parent)

    def absence(self, fd, *, include_allocator=True):
        self.adapter.workers.terminal(self.adapter.declared)
        # Native resources are unavailable in this component. Empty creation
        # history is valid only in the explicitly synthetic claim domain.
        native = [
            row
            for row in self.adapter.plan["resources"]
            if row["kind"] in ("domain", "network")
        ]
        if any(self.chain(fd, row) for row in native):
            c.refuse_native()
        domains, networks = set(), set()
        result = []
        for resource in self.adapter.plan["resources"]:
            if resource["kind"] == "cache_entry" or (
                resource["kind"] == "allocator" and not include_allocator
            ):
                continue
            chain = self.chain(fd, resource)
            if resource["kind"] == "domain":
                if resource["identity"] in domains:
                    c.fail("ownership_unproved")
            elif resource["kind"] == "network":
                if resource["identity"] in networks:
                    c.fail("ownership_unproved")
            elif resource["kind"] in ("overlay", "artifact", "cache_stage"):
                self._missing(
                    resource["properties"].get("path") or resource["properties"]["root"]
                )
            elif resource["kind"] == "allocator":
                from .lifecycle_lease_commit import prepared, unused

                if chain:
                    self._missing(resource["properties"]["workspace"])
                    with root_directory(
                        Path(resource["properties"]["lease"])
                    ) as directory:
                        prepared(
                            self.adapter.allocator.root,
                            directory,
                            read(directory, "lease.json"),
                        )
                else:
                    unused(fd, self.adapter.declared, resource, chain)
            expected = (
                "lease_release_prepared"
                if resource["kind"] == "allocator"
                else "absent"
            )
            if chain and chain[-1]["state"] not in (expected, "committed"):
                c.fail("ownership_unproved")
            result.append(
                {
                    "identity": resource["identity"],
                    "binding_digest": c.digest(resource),
                    "journal_digest": c.digest(chain),
                    "state": "not_created" if not chain else chain[-1]["state"],
                }
            )
        return result

    def instances(self, subnet):
        network = ipaddress.ip_network(subnet)
        return [
            {
                "instance": self.adapter.records[item["domain"]]["properties"][
                    "logical"
                ],
                "address": str(network[index + 10]),
                "user": self.adapter.plan["configuration"]["platforms"][index][
                    "ssh_user"
                ],
                "port": "22",
                "identity_file": str(Path(self._private()) / "kvm_ed25519"),
            }
            for index, item in enumerate(self.adapter.plan["guests"])
        ]

    def provision(self, actor):
        """Execute only the supported planned warm path; cold remains gated."""
        self.adapter._refuse_native_actor(actor)
        c.refuse_native()
        self.adapter.verify_context(actor.declared)
        # ALL unsupported dependency/boot-policy checks precede authorization.
        self.adapter.workers.require_scope("client")
        self.adapter.workers.require_scope("appliance")
        try:
            capabilities = ET.fromstring(
                self.adapter.scope.virsh("domcapabilities", "--virttype", "kvm")
            )
        except (RunError, OSError, ValueError, ET.ParseError) as exc:
            raise c.LifecycleError("adapter_unavailable") from exc
        backing = capabilities.findall("./features/backingStoreInput")
        if len(backing) != 1 or backing[0].get("supported") != "yes":
            # Read-only denial/absence is unverified, never a writable probe.
            c.fail("adapter_unavailable")
        for builder in self.adapter.plan["builders"]:
            platform = self.adapter.plan["configuration"]["platforms"][
                builder["platform_index"]
            ]
            from .lifecycle_boot_media import (
                validate_profile,
                MediaPreflightError,
                VOLUME_PATTERN,
            )

            validate_profile(platform)
            label = media.volume_label(
                self.adapter.scope.iso_description(platform["install_source"])
            )
            if re.fullmatch(VOLUME_PATTERN, label) is None:
                raise MediaPreflightError("media_profile_unsupported")
            verify_sources(platform["_base_binding"])
            if (
                self.adapter.cache.lookup(
                    platform["_base_binding"], advance_label=False
                )
                is None
            ):
                c.fail("adapter_unavailable")
        # Key generation needs its own artifact operation (never a direct
        # side-effecting subprocess outside this dispatch boundary).
        tools = (
            "virsh",
            "qemu-img",
            "qemu",
            "supermin",
            "virt-customize",
            "ssh-keygen",
            "ip",
        )
        for tool in tools:
            self.adapter.approval.tool(tool)
        self.adapter.approval.guestfs_environment(self._private())
        actor.authorize_allocation()

        def dispatch(action, identity, parameters=None):
            with actor.resource_session() as boundary:
                return boundary._dispatch(
                    _TypedOperation.make(action, identity, parameters or {})
                )

        def artifact(member, content):
            dispatch(
                "materialize_artifact",
                self.adapter.plan["artifacts"],
                {
                    "member": member,
                    "content": base64.b64encode(content).decode("ascii"),
                },
            )

        self.adapter.reserve(actor)
        dispatch(
            "materialize_artifact",
            self.adapter.plan["artifacts"],
            {"operation": "initialize"},
        )
        dispatch(
            "materialize_artifact",
            self.adapter.plan["artifacts"],
            {"operation": "keypair"},
        )
        dispatch("create_overlay", self.adapter.plan["storage_probe"])
        dispatch(
            "remove_owned_overlay",
            self.adapter.plan["storage_probe"],
            {"stage": "provision"},
        )
        dispatch("create_network", self.adapter.plan["network"])
        subnet = self.subnet(actor.fd)
        network = ipaddress.ip_network(subnet)
        for index, guest in enumerate(self.adapter.plan["guests"]):
            resource = self.adapter.records[guest["domain"]]
            config = (
                "[connection]\nid=idarsi-test\ntype=ethernet\nautoconnect=true\n"
                "autoconnect-priority=999\nmatch-device=type:ethernet\n"
                "[ipv4]\nmethod=manual\naddress1="
                + str(network[index + 10])
                + "/24,"
                + str(network[1])
                + "\ndns="
                + str(network[1])
                + ";\n[ipv6]\nmethod=disabled\n"
            ).encode("ascii")
            artifact(resource["properties"]["name"] + ".nmconnection", config)
            for identity in guest["disks"]:
                dispatch("create_overlay", identity)
            dispatch("modify_owned_overlay", guest["disks"][0], {"mode": "customize"})
            dispatch("define_domain", guest["domain"], {"phase": "final"})
            dispatch("start_domain", guest["domain"])
        instances = self.instances(subnet)
        artifact("instances.json", c.canonical({"instances": instances}))
        return instances
