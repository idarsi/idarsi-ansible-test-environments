"""Mandatory positive pre-allocation floor; missing history NEVER means unused.

Only private preparation staging initializes this floor. Constructors/readers
never repair it. The optional ordinary worker admission permit is independent.
Callers serialize consumption under the permanent resources lock.
"""

from contextlib import contextmanager
import os
import uuid

from . import lifecycle_contract as c
from .lifecycle_store import child_directory, local_filesystem, names, publish, read
from .startup_requests import protected
from .state import RunError

DIRECTORY = "authorization-floor"
ANCHOR = "idarsi.lifecycle-authorization-floor-anchor/v1"
CONSUMED = "idarsi.lifecycle-authorization-floor-consumed/v1"


@contextmanager
def _inspection():
    """Keep missing/unsafe/malformed floor observations finite and fail-closed."""
    try:
        yield
    except c.LifecycleError:
        raise
    except (RunError, OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise c.LifecycleError("journal_uncertain") from exc


def _directory_identity(fd):
    from .lifecycle_workers import mount_id

    info = protected(fd, directory=True)
    local_filesystem(fd)
    _acl(fd)
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "mount": mount_id(fd),
        "uid": info.st_uid,
    }


def _acl(fd):
    # Reuse the fixed scratch policy: reject POSIX access/default ACLs, not
    # SELinux security metadata. No repair, commands or xattr-error fallback.
    from .lifecycle_scratch import _acl as reject_acl

    reject_acl(fd)


def _authority_file(fd, name):
    from .lifecycle_workers import mount_id
    from .readonly import strict_json

    opened = os.open(
        name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd
    )
    try:
        before = protected(opened)
        _acl(opened)
        raw = os.read(opened, c.LIMIT + 1)
        value = strict_json(raw)
        if raw != c.canonical(value):
            c.fail("ownership_unproved")
        after = protected(opened)
        _acl(opened)
        named = os.stat(name, dir_fd=fd, follow_symlinks=False)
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


def _permit_file(fd):
    return _authority_file(fd, "permit.json")


def _permit(record, selected, floor_id):
    return {
        "schema": c.CONTRACT["authorization"],
        "floor_id": floor_id,
        "nonce": record["request"]["nonce"],
        "execution": record["request"]["execution"],
        "preparation_request_digest": record["request_digest"],
        "selection_digest": record["selection_digest"],
        "owner_uid": os.getuid(),
        "boot": selected["context"]["boot"],
    }


def initialize(fd, record, selected):
    """Private, not-yet-published skeleton ONLY; capture identity after durability."""
    os.mkdir(DIRECTORY, 0o700, dir_fd=fd)
    os.fsync(fd)
    floor_id = str(uuid.uuid4())
    with child_directory(fd, DIRECTORY) as directory:
        _directory_identity(directory)  # reject inherited ACL BEFORE publication
        permit = _permit(record, selected, floor_id)
        publish(directory, "permit.json", permit)
        value, identity = _permit_file(directory)
        if names(directory) != {"permit.json"} or value != permit:
            c.fail("journal_uncertain")
        anchor = {
            "schema": ANCHOR,
            "floor_id": floor_id,
            "permit_digest": c.digest(permit),
            "directory_identity": _directory_identity(directory),
            "permit_identity": identity,
        }
        return c.authorization_floor_anchor(anchor)


def _bound_directory(fd, anchor):
    if _directory_identity(fd) != anchor["directory_identity"]:
        c.fail("ownership_unproved")


def _unused(directory, record, selected):
    anchor = c.authorization_floor_anchor(record["authorization_floor"])
    _bound_directory(directory, anchor)
    if names(directory) != {"permit.json"}:
        c.fail("journal_uncertain")
    value, identity = _permit_file(directory)
    if (
        identity != anchor["permit_identity"]
        or c.digest(value) != anchor["permit_digest"]
        or c.canonical(value)
        != c.canonical(_permit(record, selected, anchor["floor_id"]))
    ):
        c.fail("ownership_unproved")
    _bound_directory(directory, anchor)


def require_unused(fd, record, selected):
    """Positive original inode proof, including before declaration publication."""
    from .lifecycle_preparation import validate_record

    validate_record(record, record["request"], selected)
    with _inspection(), child_directory(fd, DIRECTORY) as directory:
        _unused(directory, record, selected)


def _record(fd, declared):
    from .lifecycle_preparation import SELECTION_FIELDS, declaration_matches

    selected = {key: declared[key] for key in SELECTION_FIELDS}
    record = read(fd, "preparation.json")
    declaration_matches(declared, record, selected)
    return record, selected


def _consumed(declared):
    return {
        "schema": CONSUMED,
        "floor_anchor_digest": c.digest(declared["authorization_floor"]),
        "declaration_digest": c.digest(declared),
        "original_run_actor_epoch": declared["actor_epoch"],
        "purpose": "allocation_authorization",
    }


def _check_consumed(directory, declared, anchor, *, permit_present=False):
    _bound_directory(directory, anchor)
    wanted = {"consumed.json", "permit.json"} if permit_present else {"consumed.json"}
    if names(directory) != wanted or _authority_file(directory, "consumed.json")[
        0
    ] != _consumed(declared):
        c.fail("journal_uncertain")
    _bound_directory(directory, anchor)


def consume(fd, declared):
    """Single use: durable denial BEFORE original unlink BEFORE allocation publish."""
    record, selected = _record(fd, declared)
    with child_directory(fd, DIRECTORY) as directory:
        _unused(directory, record, selected)
        publish(directory, "consumed.json", _consumed(declared))
        _check_consumed(
            directory, declared, record["authorization_floor"], permit_present=True
        )
        # _unused would now (correctly) refuse; pin the original again explicitly.
        value, identity = _permit_file(directory)
        anchor = record["authorization_floor"]
        if (
            identity != anchor["permit_identity"]
            or c.digest(value) != anchor["permit_digest"]
        ):
            c.fail("ownership_unproved")
        os.unlink("permit.json", dir_fd=directory)
        os.fsync(directory)
        _check_consumed(directory, declared, anchor)


def require_consumed(fd, declared):
    """Allocation/recovery authority requires the exact durable consumed floor."""
    record, _ = _record(fd, declared)
    with _inspection(), child_directory(fd, DIRECTORY) as directory:
        _check_consumed(directory, declared, record["authorization_floor"])
