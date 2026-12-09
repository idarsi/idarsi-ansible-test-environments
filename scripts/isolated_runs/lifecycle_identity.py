"""V2 process identity records; observation is separate from signal authority."""

import os
import re
import stat

from . import lifecycle_contract as c


def validate(value: dict, declared: dict) -> dict:
    c.exact(value, {"pid", "parent", "session", "start", "uid", "boot", "namespaces"})
    for field in ("pid", "parent", "session", "uid"):
        c.integer(value[field], minimum=0 if field == "uid" else 1)
    if (
        value["pid"] <= 1
        or value["session"] <= 1
        or type(value["start"]) is not str
        or re.fullmatch(r"[0-9]{1,20}", value["start"]) is None
        or value["uid"] != declared["owner_uid"]
        or value["boot"] != declared["context"]["boot"]
        or value["namespaces"] != declared["context"]["namespaces"]
    ):
        c.fail("worker_scope_uncertain")
    return value


def current(declared: dict) -> dict:
    """Canonical adapter only. Tests supply explicit synthetic identity providers."""
    return observe(os.getpid(), declared)


def observe(pid: int, declared: dict) -> dict:
    """Observe only a specifically owned child/self; never enumerate host PIDs."""
    from .processes import boot_id, process

    c.integer(pid, minimum=2)
    before = process(pid)
    if before is None or before["zombie"]:
        c.fail("worker_scope_uncertain")
    namespaces = {}
    for name in ("mnt", "net", "pid", "user"):
        fd = os.open("/proc/" + str(pid) + "/ns/" + name, os.O_RDONLY | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                c.fail("worker_scope_uncertain")
            namespaces[name] = {"device": info.st_dev, "inode": info.st_ino}
        finally:
            os.close(fd)
    if process(pid) != before:
        c.fail("worker_scope_uncertain")
    return validate(
        {key: before[key] for key in ("pid", "parent", "session", "start", "uid")}
        | {
            "boot": boot_id(),
            "namespaces": namespaces,
        },
        declared,
    )
