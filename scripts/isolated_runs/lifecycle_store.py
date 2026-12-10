"""Descriptor-relative V2 authority journal on trusted same-UID local filesystems.

No V1 files are read or upgraded. Permanent lock inodes are never replaced.
Every metadata publication has a durable pending marker, removed only after
the published target's directory fsync. Incomplete publication blocks readers.
"""

import contextlib
import ctypes
import fcntl
import os
from pathlib import Path

from . import lifecycle_contract as c
from . import lifecycle_claim_authority as claim_authority
from .startup_requests import child_directory, protected, root_directory
from .state import RunError

DIRECTORIES = (
    "receipts",
    "evidence",
    "mutations",
    "epochs",
    "inbox",
    "actors",
    "workers",
    "resources",
)
LOCKS = (".slot.lock", ".supervisor.lock", ".resources.lock")
ADMISSION_DIRECTORY = "ordinary-admission"  # optional, never a skeleton requirement
ADMISSION_ANCHOR = "idarsi.lifecycle-ordinary-admission-anchor/v2"
ADMISSION_ALLOCATION = "idarsi.lifecycle-allocation-admission/v2"


def validate_allocation(value, declared, *, fd):
    """Strict legacy or explicitly opt-in allocation; null/unknown extensions refuse."""
    fields = {"schema", "declaration_digest", "actor_epoch"}
    extended = type(value) is dict and "ordinary_admission" in value
    c.exact(value, fields | ({"ordinary_admission"} if extended else set()))
    if (
        value["schema"]
        != (ADMISSION_ALLOCATION if extended else "idarsi.lifecycle-allocation/v2")
        or value["declaration_digest"] != c.digest(declared)
        or value["actor_epoch"] != declared["actor_epoch"]
    ):
        c.fail("ownership_unproved")
    if extended:
        anchor = value["ordinary_admission"]
        c.exact(
            anchor,
            {
                "schema",
                "directory_identity",
                "permit_identity",
                "permit_digest",
                "permit_id",
                "invocation_digest",
            },
        )
        if anchor["schema"] != ADMISSION_ANCHOR:
            c.fail("ownership_unproved")
        c.identifier(anchor["permit_id"])
        c.hexadecimal(anchor["permit_digest"])
        c.hexadecimal(anchor["invocation_digest"])
        for field, keys in (
            ("directory_identity", {"device", "inode", "mount", "uid"}),
            (
                "permit_identity",
                {"device", "inode", "mount", "uid", "size", "ctime_ns"},
            ),
        ):
            c.exact(anchor[field], keys)
            for number in anchor[field].values():
                c.integer(number)
            if anchor[field]["uid"] != declared["owner_uid"]:
                c.fail("ownership_unproved")
    from .lifecycle_authorization_floor import require_consumed

    require_consumed(fd, declared)
    return value


def validate_authority_marker(value, name, declared):
    """Shared strict codec for the existing permanent startup fences."""
    if name not in ("revocation.json", "closed.json"):
        c.fail("journal_uncertain")
    c.exact(value, {"schema", "declaration_digest", "actor_epoch"})
    if (
        value["schema"] != "idarsi.lifecycle-" + name[:-5] + "/v2"
        or value["declaration_digest"] != c.digest(declared)
        or value["actor_epoch"] != declared["actor_epoch"]
    ):
        c.fail("journal_uncertain")
    return value


def require_no_authorization(fd, declared):
    """Missing allocation is insufficient. Use the same strict preparation guard.

    Requires the mandatory original anchored floor, not reconstruction/repair
    from absent history. Hostile snapshot rollback is outside this trust model.
    """
    from .lifecycle_preparation import _no_authorization

    if _no_authorization(fd, declared) is not True:
        c.fail("worker_scope_uncertain")


def local_filesystem(fd: int) -> None:
    """Reject known remote/unsupported filesystems; no mount or policy changes."""
    buffer = ctypes.create_string_buffer(256)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.fstatfs(fd, buffer) != 0:
        c.fail()
    kind = ctypes.c_ulong.from_buffer(buffer).value & 0xFFFFFFFF
    if kind not in (0xEF53, 0x58465342, 0x9123683E, 0x01021994, 0x794C7630):
        c.fail("context_changed")


def read(fd: int, name: str):
    """Stable bounded exact-0600/single-link JSON, with duplicate-key refusal."""
    from .startup_requests import read_json

    try:
        result = read_json(fd, name)
        c.canonical(result)
        return result
    except FileNotFoundError:
        raise
    except (RunError, OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise c.LifecycleError("journal_uncertain") from exc


def names(fd: int) -> set:
    entries = os.listdir(fd)
    if len(entries) > 2 * c.MAX_RECORDS + 16:
        c.fail()
    if any(
        entry.startswith(".pending-") or entry.startswith(".write-")
        for entry in entries
    ):
        c.fail()
    return set(entries)


def _exclusive(fd: int, name: str, content: bytes) -> None:
    claim_authority.checkpoint(publication=(fd, name))
    target = os.open(
        name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
        dir_fd=fd,
    )
    with os.fdopen(target, "wb") as stream:
        protected(stream.fileno())
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(fd)


def publish(fd: int, name: str, value, *, replace_head=False) -> None:
    """Immutable publication except the explicitly versioned chain head.

    Errors before durable publication retain pending files. An error after
    marker removal can leave an already durable target; a healthy reader must
    still verify the complete journal. Never infer no-dispatch from an error.
    A healthy reconciler may fail closed rather than repair uncertain metadata.
    """
    claim_authority.checkpoint(publication=(fd, name))
    if "/" in name or name.startswith(".") or not name.endswith(".json"):
        c.fail()
    if replace_head != (name == "head.json"):
        c.fail()
    content = c.canonical(value)
    pending = ".pending-" + name
    temporary = ".write-" + name
    try:
        _exclusive(
            fd, pending, c.canonical({"target": name, "digest": c.digest(value)})
        )
        _exclusive(fd, temporary, content)
        claim_authority.checkpoint(publication=(fd, name))
        if replace_head:
            os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
        else:
            # link+unlink is no-replace. Transient nlink=2 is never authority.
            os.link(
                temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False
            )
            os.unlink(temporary, dir_fd=fd)
        os.fsync(fd)
        claim_authority.checkpoint(publication=(fd, name))
        os.unlink(pending, dir_fd=fd)
        os.fsync(fd)
    except OSError as exc:
        raise c.LifecycleError("journal_uncertain") from exc


@contextlib.contextmanager
def locked(fd: int, name: str):
    """Bounded nonblocking existing-only lock, checking the permanent inode."""
    handle = os.open(
        name, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd
    )
    try:
        before = protected(handle)
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise c.LifecycleError("actor_busy") from exc
        now = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (now.st_dev, now.st_ino) != (before.st_dev, before.st_ino):
            c.fail()
        yield handle
        now = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (now.st_dev, now.st_ino) != (before.st_dev, before.st_ino):
            c.fail()
    finally:
        os.close(handle)


class Slots:
    """Explicit private V2 root supplied by the independently selected caller.

    Construction does not create directories; inspection never initializes or
    repairs anything. This root is not the V1 generation store.
    """

    def __init__(self, root: Path):
        self.root = Path(root)

    @contextlib.contextmanager
    def directory(self):
        with root_directory(self.root) as fd:
            local_filesystem(fd)
            yield fd

    @contextlib.contextmanager
    def open(self, nonce: str):
        c.hexadecimal(nonce, 32)
        from .lifecycle_preparation import check_publication

        with self.directory() as root:
            check_publication(root, nonce)
            with child_directory(root, nonce) as fd:
                yield fd

    def initialize(self) -> None:
        """Create only the index lock in an already protected, selected root."""
        with self.directory() as root:
            entries = set(os.listdir(root))
            if ".index.lock" not in entries and entries:
                # Never replace lost authority for an existing nonce/old store.
                c.fail("journal_uncertain")
            try:
                _exclusive(root, ".index.lock", b"")
            except FileExistsError:
                with locked(root, ".index.lock"):
                    pass

    def prepare(self, declaration: dict, expected: dict) -> None:
        self._prepare(declaration, expected, None)

    def prepare_with_plan(self, declaration: dict, expected: dict, plan: dict) -> None:
        from .lifecycle_kvm_plan import validate_plan

        validate_plan(plan, declaration)
        self._prepare(declaration, expected, plan)

    def _prepare(self, declaration: dict, expected: dict, plan) -> None:
        c.declaration(declaration)
        c.selection(declaration, expected)
        if declaration["generation"] != declaration["execution"]:
            c.fail("context_changed")
        from . import lifecycle_preparation as preparation
        from .lifecycle_control import PREPARE

        selected = {key: expected[key] for key in preparation.SELECTION_FIELDS}
        request = {
            "schema": PREPARE,
            **{
                key: declaration[key]
                for key in (
                    "nonce",
                    "execution",
                    "admission_token",
                    "role",
                    "scenario",
                    "controller",
                )
            },
        }
        # Completion only. Never invent/retrofit a floor after digest selection.
        self.publish_declaration(request, selected, declaration, plan=plan)

    def prep_start(self, request: dict, selected: dict) -> dict:
        from .lifecycle_preparation import start

        return start(self, request, selected)

    def publish_declaration(
        self, request: dict, selected: dict, declaration: dict, *, plan=None
    ) -> dict:
        from .lifecycle_preparation import complete

        return complete(self, request, selected, declaration, plan=plan)

    def declared(self, fd: int, nonce: str, expected: dict) -> dict:
        from .lifecycle_authorization_floor import DIRECTORY

        entries = names(fd)
        if c.NATIVE_REFUSAL in entries:
            c.fail("backend_request_unsettled")
        if (
            not set(LOCKS)
            | set(DIRECTORIES)
            | {"preparation.json", "declaration.json", DIRECTORY}
            <= entries
        ):
            c.fail()
        if entries - (
            set(LOCKS)
            | set(DIRECTORIES)
            | {
                "preparation.json",
                "preparation-revocation.json",
                "declaration.json",
                "plan.json",
                "allocation.json",
                "revocation.json",
                "closed.json",
                "head.json",
                ADMISSION_DIRECTORY,
                DIRECTORY,
            }
        ):
            c.fail()
        declared = c.declaration(read(fd, "declaration.json"))
        if declared["nonce"] != nonce:
            c.fail()
        c.selection(declared, expected)
        from . import lifecycle_preparation as preparation

        selected = {key: expected[key] for key in preparation.SELECTION_FIELDS}
        record = read(fd, "preparation.json")
        preparation.declaration_matches(declared, record, selected)
        with child_directory(fd, DIRECTORY):
            pass
        if preparation.FENCE in entries:
            preparation.validate_fence(read(fd, preparation.FENCE), record, declared)
            if "allocation.json" in entries:
                c.fail("journal_uncertain")
        if "plan.json" in entries:
            from .lifecycle_kvm_plan import validate_plan

            validate_plan(read(fd, "plan.json"), declared)
        for name in LOCKS:
            handle = os.open(
                name,
                os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=fd,
            )
            try:
                info = protected(handle)
                named = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino):
                    c.fail("ownership_unproved")
            finally:
                os.close(handle)
        if ADMISSION_DIRECTORY in entries:
            with child_directory(fd, ADMISSION_DIRECTORY):
                pass
        if "allocation.json" in entries and "revocation.json" in entries:
            c.fail()
        for name in ("allocation.json", "revocation.json", "closed.json"):
            if name in entries:
                value = read(fd, name)
                if name == "allocation.json":
                    validate_allocation(value, declared, fd=fd)
                    continue
                validate_authority_marker(value, name, declared)
        return declared

    @staticmethod
    def chain(fd: int, declared: dict) -> list:
        """Read-only contiguous chain; unpublished successors block consumption."""
        with (
            child_directory(fd, "receipts") as receipts,
            child_directory(fd, "evidence") as evidence,
        ):
            files, bundles = names(receipts), names(evidence)
            if len(files) > c.MAX_RECORDS or len(bundles) != len(files):
                c.fail()
            wanted = {f"{index:08d}.json" for index in range(1, len(files) + 1)}
            if files != wanted or bundles != wanted:
                c.fail()
            result, predecessor = [], None
            for index in range(1, len(files) + 1):
                if result and result[-1][0]["disposition"] != "cleanup_needed":
                    c.fail()
                name = f"{index:08d}.json"
                receipt = c.settlement(
                    read(receipts, name), declared, index, predecessor
                )
                bundle = read(evidence, name)
                if receipt["evidence_digest"] != c.digest(bundle):
                    c.fail()
                result.append((receipt, bundle))
                predecessor = c.digest(receipt)
            if result:
                head = read(fd, "head.json")
                c.exact(head, {"schema", "sequence", "receipt_digest"})
                if (
                    head
                    != {
                        "schema": c.HEAD,
                        "sequence": len(result),
                        "receipt_digest": predecessor,
                    }
                    or type(head["sequence"]) is not int
                ):
                    c.fail()
            elif "head.json" in names(fd):
                c.fail()
            if names(receipts) != files or names(evidence) != bundles:
                c.fail()
            return result

    @claim_authority.guarded_receipt
    def append(
        self,
        fd: int,
        declared: dict,
        epoch: str,
        disposition: str,
        reason,
        evidence: dict,
    ) -> dict:
        """Caller holds slot/supervisor/resources, and has verified real evidence."""
        if disposition == "no_allocation":
            if not {"closed.json", "revocation.json"} <= names(fd):
                c.fail("journal_uncertain")
            expected = {
                key: declared[key]
                for key in ("source", "controller", "context", "workload")
            }
            expected["declaration_digest"] = c.digest(declared)
            self.declared(fd, declared["nonce"], expected)
            require_no_authorization(fd, declared)
        chain = self.chain(fd, declared)
        if (chain and chain[-1][0]["disposition"] != "cleanup_needed") or len(
            chain
        ) >= c.MAX_RECORDS:
            c.fail()
        sequence = len(chain) + 1
        receipt = {
            "schema": c.RECEIPT,
            "sequence": sequence,
            "predecessor_digest": c.digest(chain[-1][0]) if chain else None,
            "nonce": declared["nonce"],
            "declaration_digest": c.digest(declared),
            "generation": None
            if disposition == "no_allocation"
            else declared["generation"],
            "actor_epoch": epoch,
            "disposition": disposition,
            "reason": reason,
            "evidence_digest": c.digest(evidence),
        }
        c.settlement(receipt, declared, sequence, receipt["predecessor_digest"])
        name = f"{sequence:08d}.json"
        with child_directory(fd, "evidence") as directory:
            publish(directory, name, evidence)
        with child_directory(fd, "receipts") as directory:
            publish(directory, name, receipt)
        publish(
            fd,
            "head.json",
            {
                "schema": c.HEAD,
                "sequence": sequence,
                "receipt_digest": c.digest(receipt),
            },
            replace_head=True,
        )
        return receipt

    def request_cancel(self, nonce: str, expected: dict, reason="cancelled") -> None:
        """Idempotent exact-declaration inbox; never waits for the actor lock."""
        if reason not in ("cancelled", "client_lost"):
            c.fail()
        with self.open(nonce) as fd:
            # Cancellation must remain publishable while the actor is in an
            # authority write/fsync window. It does NOT validate or consume
            # that incomplete authority, only the immutable declaration.
            declared = c.declaration(read(fd, "declaration.json"))
            if declared["nonce"] != nonce:
                c.fail()
            c.selection(declared, expected)
            value = {
                "schema": "idarsi.lifecycle-cancel/v2",
                "nonce": nonce,
                "declaration_digest": c.digest(declared),
                "reason": reason,
            }
            with child_directory(fd, "inbox") as inbox:
                # Atomic immutable publication. Concurrent callers may race;
                # return busy/uncertain rather than overwrite any first request.
                if "cancel.json" in names(inbox):
                    current = read(inbox, "cancel.json")
                    if {**current, "reason": reason} != value or current[
                        "reason"
                    ] not in ("cancelled", "client_lost"):
                        c.fail()
                    return
                publish(inbox, "cancel.json", value)


def cancellation(fd: int, declared: dict):
    with child_directory(fd, "inbox") as inbox:
        entries = names(inbox)
        if not entries:
            return None
        if entries != {"cancel.json"}:
            c.fail()
        value = read(inbox, "cancel.json")
        c.exact(value, {"schema", "nonce", "declaration_digest", "reason"})
        if (
            value["schema"] != "idarsi.lifecycle-cancel/v2"
            or value["nonce"] != declared["nonce"]
            or value["declaration_digest"] != c.digest(declared)
            or value["reason"] not in ("cancelled", "client_lost")
        ):
            c.fail()
        return value["reason"]
