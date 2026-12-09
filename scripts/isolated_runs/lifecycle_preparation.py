"""Durable pre-declaration identity and preparation-only revocation.

These controls never choose executable code and never constitute a resource
cleanup receipt. Source/controller/context/workload selection is independent.
"""

from copy import deepcopy
import ctypes
import json
import os

from . import lifecycle_contract as c
from .lifecycle_control import prepare_request
from .lifecycle_store import (
    DIRECTORIES,
    LOCKS,
    _exclusive,
    child_directory,
    locked,
    names,
    publish,
    read,
)
from .startup_requests import protected
from .state import RunError

RECORD = "idarsi.lifecycle-preparation/v2"
CONTROL = "idarsi.lifecycle-preparation-control/v2"
RESPONSE = "idarsi.lifecycle-preparation-response/v2"
REVOCATION = "idarsi.lifecycle-preparation-revocation/v2"
FENCE = "preparation-revocation.json"
COMMANDS = ("inspect-preparation", "revoke-preparation")
SELECTION_FIELDS = ("source", "controller", "context", "workload")


def selection(value):
    c.exact(value, set(SELECTION_FIELDS))
    c.context(value["context"])
    c.exact(value["source"], {"installation", "manifest_digest", "snapshot_digest"})
    c.path(value["source"]["installation"])
    c.hexadecimal(value["source"]["manifest_digest"])
    c.hexadecimal(value["source"]["snapshot_digest"])
    c.exact(value["controller"], {"profile", "environment_bin", "environment_digest"})
    c.path(value["controller"]["environment_bin"])
    c.hexadecimal(value["controller"]["environment_digest"])
    if value["controller"]["profile"] not in (
        "ansible-min",
        "ansible-current",
        "ansible-next",
    ):
        c.fail("context_changed")
    c.exact(value["workload"], {"source_digest", "configuration_digest"})
    for digest in value["workload"].values():
        c.hexadecimal(digest)
    return json.loads(c.canonical(value))


def identity(request, selected):
    selected = selection(selected)
    request = prepare_request(request, selected["controller"])
    return json.loads(
        c.canonical(
            {
                "schema": RECORD,
                "request": request,
                "request_digest": c.digest(request),
                "selection_digest": c.digest(selected),
            }
        )
    )


def request(command, preparation_request, selected):
    if command not in COMMANDS:
        c.fail()
    record = identity(preparation_request, selected)
    return {
        "schema": CONTROL,
        "command": command,
        "preparation_request": record["request"],
        "preparation_request_digest": record["request_digest"],
        "selection_digest": record["selection_digest"],
    }


def validate_request(value, selected):
    c.exact(
        value,
        {
            "schema",
            "command",
            "preparation_request",
            "preparation_request_digest",
            "selection_digest",
        },
    )
    expected = request(value["command"], value["preparation_request"], selected)
    if value != expected:
        c.fail("context_changed")
    return deepcopy(expected)


def validate_record(value, request, selected):
    c.exact(
        value,
        {
            "schema",
            "request",
            "request_digest",
            "selection_digest",
            "authorization_floor",
        },
    )
    c.authorization_floor_anchor(value["authorization_floor"])
    logical = {
        key: value[key]
        for key in ("schema", "request", "request_digest", "selection_digest")
    }
    if logical != identity(request, selected):
        c.fail("context_changed")
    return value


def declaration_matches(declared, record, selected):
    c.declaration(declared)
    selected = selection(selected)
    validate_record(record, record["request"], selected)
    if declared["authorization_floor"] != record["authorization_floor"]:
        c.fail("context_changed")
    requested = record["request"]
    for key in (
        "nonce",
        "execution",
        "admission_token",
        "role",
        "scenario",
        "controller",
    ):
        if declared[key] != requested[key]:
            c.fail("context_changed")
    if declared["generation"] != requested["execution"]:
        c.fail("context_changed")
    for key in SELECTION_FIELDS:
        if declared[key] != selected[key]:
            c.fail("context_changed")
    return declared


def validate_fence(value, record, declared):
    c.exact(
        value,
        {
            "schema",
            "nonce",
            "preparation_request_digest",
            "selection_digest",
            "disposition",
            "declaration_digest",
        },
    )
    if value != {
        "schema": REVOCATION,
        "nonce": record["request"]["nonce"],
        "preparation_request_digest": record["request_digest"],
        "selection_digest": record["selection_digest"],
        "disposition": "revoked_before_allocation",
        "declaration_digest": c.digest(declared) if declared else None,
    }:
        c.fail("journal_uncertain")
    return value


def _publication_names(nonce):
    return ".preparation-" + nonce, ".pending-preparation-" + nonce


def _raw_names(directory):
    result = set()
    with os.scandir(directory) as entries:
        for entry in entries:
            if len(result) >= 2 * c.MAX_RECORDS + 32:
                c.fail("journal_uncertain")
            result.add(entry.name)
    return result


def check_publication(root, nonce):
    stage, marker = _publication_names(nonce)
    if {stage, marker} & _raw_names(root):
        c.fail("journal_uncertain")


def _restore_marker(directory, name, value):
    """Keep uncertainty visible, including a failed last-marker-removal fsync."""
    try:
        _exclusive(directory, name, c.canonical(value))
    except FileExistsError:
        pass


def _start_locked(root, record, selected):
    from . import lifecycle_authorization_floor as floor

    nonce = record["request"]["nonce"]
    stage, marker = _publication_names(nonce)
    entries = _raw_names(root)
    if nonce in entries:
        raise FileExistsError("Preparation nonce already exists")
    if stage in entries or marker in entries:
        c.fail("journal_uncertain")
    marker_value = {"nonce": nonce, "preparation_digest": c.digest(record)}
    try:
        _exclusive(root, marker, c.canonical(marker_value))
        os.mkdir(stage, 0o700, dir_fd=root)
        with child_directory(root, stage) as directory:
            for name in LOCKS:
                _exclusive(directory, name, b"")
            for name in DIRECTORIES:
                os.mkdir(name, 0o700, dir_fd=directory)
            record = dict(
                record,
                authorization_floor=floor.initialize(directory, record, selected),
            )
            publish(directory, "preparation.json", record)
            os.fsync(directory)
        os.fsync(root)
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
        if rename(root, stage.encode(), root, nonce.encode(), 1) != 0:
            raise OSError(ctypes.get_errno(), "Preparation skeleton publication failed")
        os.fsync(root)
        os.unlink(marker, dir_fd=root)
        os.fsync(root)
        return record
    except (OSError, c.LifecycleError):
        _restore_marker(root, marker, marker_value)
        c.fail("journal_uncertain")


def start(slots, preparation_request, selected):
    """Publish an inert skeleton BEFORE plan/declaration construction."""
    record = identity(preparation_request, selected)
    with slots.directory() as root, locked(root, ".index.lock"):
        record = _start_locked(root, record, selected)
    return deepcopy(record)


def complete(slots, preparation_request, selected, declared, *, plan=None):
    """Complete an existing skeleton under its permanent slot lock, once."""
    from . import lifecycle_authorization_floor as floor

    logical = identity(preparation_request, selected)
    declared = json.loads(c.canonical(c.declaration(declared)))
    if plan is not None:
        from .lifecycle_kvm_plan import validate_plan

        plan = json.loads(c.canonical(validate_plan(plan, declared)))
    with slots.open(logical["request"]["nonce"]) as fd, locked(fd, ".slot.lock"):
        record = validate_record(
            read(fd, "preparation.json"), logical["request"], selected
        )
        declaration_matches(declared, record, selected)
        floor.require_unused(fd, record, selected)
        entries = names(fd)
        if FENCE in entries:
            validate_fence(
                read(fd, FENCE), record, _stored_declaration(fd, record, selected)
            )
            c.fail("cancelled")
        if entries != set(LOCKS) | set(DIRECTORIES) | {
            "preparation.json",
            floor.DIRECTORY,
        }:
            c.fail("journal_uncertain")
        for directory in DIRECTORIES:
            with child_directory(fd, directory) as child:
                if names(child):
                    c.fail("journal_uncertain")
        if plan is not None:
            publish(fd, "plan.json", plan)
        publish(fd, "declaration.json", declared)
    return deepcopy(declared)


def _stored_declaration(fd, record, selected):
    if "declaration.json" not in _raw_names(fd):
        return None
    declared = declaration_matches(read(fd, "declaration.json"), record, selected)
    if "plan.json" in _raw_names(fd):
        from .lifecycle_kvm_plan import validate_plan

        validate_plan(read(fd, "plan.json"), declared)
    return declared


def _entries(fd, *, allocation_pending=False):
    from .lifecycle_authorization_floor import DIRECTORY
    from .lifecycle_store import ADMISSION_DIRECTORY

    entries = _raw_names(fd)
    if c.NATIVE_REFUSAL in entries:
        c.fail("backend_request_unsettled")
    required = set(LOCKS) | set(DIRECTORIES) | {"preparation.json", DIRECTORY}
    allowed = required | {
        "plan.json",
        "declaration.json",
        "allocation.json",
        "revocation.json",
        "closed.json",
        "head.json",
        FENCE,
    }
    if allocation_pending:
        allowed |= {".pending-allocation.json", ".write-allocation.json"}
    if "declaration.json" in entries:
        allowed.add(ADMISSION_DIRECTORY)
    if (
        len(entries) > 2 * c.MAX_RECORDS + 16
        or not required <= entries
        or entries - allowed
    ):
        c.fail("journal_uncertain")
    for name in LOCKS:
        opened = os.open(
            name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd
        )
        try:
            info = protected(opened)
            named = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino):
                c.fail("ownership_unproved")
        finally:
            os.close(opened)
    for name in DIRECTORIES:
        with child_directory(fd, name):
            pass
    with child_directory(fd, DIRECTORY):
        pass
    if ADMISSION_DIRECTORY in entries:
        with child_directory(fd, ADMISSION_DIRECTORY):
            pass
    return entries


def _no_authorization(fd, declared, *, record=None, selected=None):
    from . import lifecycle_authorization_floor as floor

    entries = _entries(fd)
    if "allocation.json" in entries:
        return False
    if declared is not None:
        selected = {key: declared[key] for key in SELECTION_FIELDS}
        record = read(fd, "preparation.json")
        declaration_matches(declared, record, selected)
    if record is None or selected is None:
        c.fail("journal_uncertain")
    floor.require_unused(fd, record, selected)
    from .lifecycle_store import (
        ADMISSION_DIRECTORY,
        Slots,
        cancellation,
        validate_authority_marker,
    )

    if ADMISSION_DIRECTORY in entries:
        if declared is None:
            c.fail("journal_uncertain")
        from .lifecycle_worker_inventory import validate_unused_initialization

        validate_unused_initialization(fd, declared)
    # A missing authority file alone is insufficient: incomplete publication
    # fails names(), and no resource mutations or workers may be left behind.
    for name in ("mutations", "workers", "resources"):
        with child_directory(fd, name) as directory:
            if names(directory):
                return False
    if declared is not None:
        from .lifecycle_runtime import epochs, evidence_identity

        grants = epochs(fd, declared)
        cancellation(fd, declared)  # malformed/partial inbox is not an inert startup
        for marker in ("revocation.json", "closed.json"):
            if marker in entries:
                validate_authority_marker(read(fd, marker), marker, declared)
        # Surviving uncertain/allocated settlement history cannot be rewritten
        # as startup revocation merely because allocation.json disappeared.
        for receipt, proof in Slots.chain(fd, declared):
            if (
                receipt["disposition"] != "no_allocation"
                or proof.get("adapter_evidence") is not None
                or proof.get("mutations_digest") != c.digest([])
            ):
                return False
            if evidence_identity(declared, receipt, proof, grants) != grants[-1]:
                return False
    else:
        if {"head.json", "revocation.json", "closed.json"} & entries:
            c.fail("journal_uncertain")
        for name in ("actors", "epochs", "receipts", "evidence", "inbox"):
            with child_directory(fd, name) as directory:
                if names(directory):
                    c.fail("journal_uncertain")
    return True


def _response(record, state, *, declared=None, fence=None, reason=None):
    return {
        "schema": RESPONSE,
        "ok": reason is None,
        "reason": reason,
        "nonce": record["request"]["nonce"],
        "preparation_request_digest": record["request_digest"],
        "selection_digest": record["selection_digest"],
        "state": state,
        "declaration": deepcopy(declared),
        "declaration_digest": c.digest(declared) if declared else None,
        "revocation": deepcopy(fence),
        "revocation_digest": c.digest(fence) if fence else None,
        "consumable": state == "revoked" and reason is None,
    }


def validate_response(value, preparation_request, selected):
    record = identity(preparation_request, selected)
    c.exact(
        value,
        {
            "schema",
            "ok",
            "reason",
            "nonce",
            "preparation_request_digest",
            "selection_digest",
            "state",
            "declaration",
            "declaration_digest",
            "revocation",
            "revocation_digest",
            "consumable",
        },
    )
    state, declared, fence = value["state"], value["declaration"], value["revocation"]
    if state not in ("prepared", "pending", "revoked", "uncertain"):
        c.fail()
    if value["reason"] is not None and (
        type(value["reason"]) is not str or value["reason"] not in c.REASONS
    ):
        c.fail()
    if declared is not None:
        c.declaration(declared)
        # Wire validation only: physical authority is checked by inspect/revoke,
        # never established by reconstructing this response-local record.
        declaration_matches(
            declared,
            dict(record, authorization_floor=declared["authorization_floor"]),
            selected,
        )
    if (state == "prepared") != (declared is not None and fence is None):
        # A revoked response may retain the original stored declaration.
        if not (state == "revoked" and fence is not None):
            c.fail()
    if state in ("pending", "uncertain") and (
        declared is not None or fence is not None
    ):
        c.fail()
    if state == "revoked":
        validate_fence(fence, record, declared)
        if value["reason"] is not None:
            c.fail()
    elif fence is not None:
        c.fail()
    if value != _response(
        record, state, declared=declared, fence=fence, reason=value["reason"]
    ):
        c.fail()
    if type(value["ok"]) is not bool or type(value["consumable"]) is not bool:
        c.fail()
    return deepcopy(value)


def inspect(slots, preparation_request, selected, authority):
    """Existing-only and read-only; absence is PENDING, never release proof."""
    record = identity(preparation_request, selected)
    try:
        if not isinstance(authority, PreparationAuthority):
            c.fail("source_changed")
        authority.verify(selected)
        with slots.open(record["request"]["nonce"]) as fd:
            record = validate_record(
                read(fd, "preparation.json"), record["request"], selected
            )
            declared = _stored_declaration(fd, record, selected)
            entries = _entries(fd, allocation_pending=True)
            # Preserve a valid immutable declaration when allocation may already
            # have happened. Preparation controls must NOT revoke it or retry.
            if {
                "allocation.json",
                ".pending-allocation.json",
                ".write-allocation.json",
            } & entries:
                if FENCE in entries:
                    c.fail("journal_uncertain")
                if declared is not None:
                    return _response(record, "prepared", declared=declared)
                c.fail("journal_uncertain")
            entries = _entries(fd)
            if FENCE in entries:
                if not _no_authorization(
                    fd, declared, record=record, selected=selected
                ):
                    c.fail("journal_uncertain")
                fence = validate_fence(read(fd, FENCE), record, declared)
                return _response(record, "revoked", declared=declared, fence=fence)
            if declared is not None:
                return _response(record, "prepared", declared=declared)
            from .lifecycle_authorization_floor import require_unused

            require_unused(fd, record, selected)
            return _response(record, "pending")
    except FileNotFoundError:
        # A missing member inside an existing slot is NOT a missing slot.
        with slots.directory() as root:
            if record["request"]["nonce"] in _raw_names(root):
                return _response(record, "uncertain", reason="journal_uncertain")
        return _response(record, "pending")
    except c.LifecycleError as exc:
        return _response(record, "uncertain", reason=exc.lifecycle_reason)
    except (RunError, OSError, ValueError, TypeError, KeyError, RecursionError):
        return _response(record, "uncertain", reason="journal_uncertain")


def revoke(slots, preparation_request, selected, authority):
    """Ensure identity under index, then independently claim SLOT -> SUP -> RES."""
    record = identity(preparation_request, selected)
    try:
        if not isinstance(authority, PreparationAuthority):
            c.fail("source_changed")
        authority.verify(selected)
        # Existing-only: absence cannot manufacture a virgin floor or proof.
        with slots.directory() as root, locked(root, ".index.lock"):
            check_publication(root, record["request"]["nonce"])
            if record["request"]["nonce"] not in _raw_names(root):
                return _response(record, "uncertain", reason="journal_uncertain")
            else:
                with child_directory(root, record["request"]["nonce"]) as fd:
                    validate_record(
                        read(fd, "preparation.json"), record["request"], selected
                    )
        with slots.open(record["request"]["nonce"]) as fd:
            with (
                locked(fd, ".slot.lock"),
                locked(fd, ".supervisor.lock"),
                locked(fd, ".resources.lock"),
            ):
                authority.verify(selected)
                record = validate_record(
                    read(fd, "preparation.json"), record["request"], selected
                )
                declared = _stored_declaration(fd, record, selected)
                entries = _entries(fd, allocation_pending=True)
                if {
                    "allocation.json",
                    ".pending-allocation.json",
                    ".write-allocation.json",
                } & entries:
                    if FENCE in entries:
                        c.fail("journal_uncertain")
                    if declared is not None:
                        return _response(record, "prepared", declared=declared)
                    c.fail("journal_uncertain")
                if not _no_authorization(
                    fd, declared, record=record, selected=selected
                ):
                    if declared is not None:
                        return _response(record, "prepared", declared=declared)
                    return _response(record, "uncertain", reason="allocator_unsettled")
                fence = {
                    "schema": REVOCATION,
                    "nonce": record["request"]["nonce"],
                    "preparation_request_digest": record["request_digest"],
                    "selection_digest": record["selection_digest"],
                    "disposition": "revoked_before_allocation",
                    "declaration_digest": c.digest(declared) if declared else None,
                }
                if FENCE in names(fd):
                    validate_fence(read(fd, FENCE), record, declared)
                else:
                    try:
                        publish(fd, FENCE, fence)
                    except (OSError, c.LifecycleError):
                        _restore_marker(
                            fd,
                            ".pending-" + FENCE,
                            {"target": FENCE, "digest": c.digest(fence)},
                        )
                        c.fail("journal_uncertain")
                return _response(record, "revoked", declared=declared, fence=fence)
    except c.LifecycleError as exc:
        return _response(
            record,
            "pending" if exc.lifecycle_reason == "actor_busy" else "uncertain",
            reason=exc.lifecycle_reason,
        )
    except (RunError, OSError, ValueError, TypeError, KeyError, RecursionError):
        return _response(record, "uncertain", reason="journal_uncertain")


class PreparationAuthority:
    """Trusted bootstrap selection; JSON cannot construct this authority."""

    def __init__(self, approval, selected):
        from .lifecycle_transport import RuntimeApproval

        if type(approval) is not RuntimeApproval:
            c.fail("source_changed")
        self.approval, self.selected = approval, selection(selected)

    def verify(self, selected):
        from .lifecycle_transport import ReadOnlyScope

        if selection(selected) != self.selected:
            c.fail("context_changed")
        source = self.approval.verify()
        if (
            source != self.selected["source"]
            or json.loads(self.approval.controller_json) != self.selected["controller"]
            or json.loads(self.approval.workload_json) != self.selected["workload"]
            or ReadOnlyScope(self.approval).context != self.selected["context"]
        ):
            c.fail("context_changed")


def handle(value, *, slots, selected, authority):
    """Return (status, exact envelope) for a syntactically valid control identity.

    Invalid control identity raises LifecycleError BEFORE authority observation
    or slot mutation. A CLI must treat that as a protocol error, not synthesize
    an identity or release proof. These are Python hooks, not CLI argv support.
    """
    value = validate_request(value, selected)
    if not isinstance(authority, PreparationAuthority):
        c.fail("source_changed")
    try:
        if value["command"] == "inspect-preparation":
            result = inspect(slots, value["preparation_request"], selected, authority)
        else:
            result = revoke(slots, value["preparation_request"], selected, authority)
    except c.LifecycleError as exc:
        result = _response(
            identity(value["preparation_request"], selected),
            "uncertain",
            reason=exc.lifecycle_reason,
        )
    except (RunError, OSError, ValueError, TypeError, KeyError, RecursionError):
        result = _response(
            identity(value["preparation_request"], selected),
            "uncertain",
            reason="source_changed",
        )
    validate_response(result, value["preparation_request"], selected)
    return (0 if result["ok"] else 2), result
