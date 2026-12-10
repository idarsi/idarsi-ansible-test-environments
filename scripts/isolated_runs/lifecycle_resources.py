"""V2 per-resource immutable creation/publication evidence, not ownership by tag.

The canonical adapter constructs these private writers only under a live
resources boundary. Actual kernel/XML/chain validation remains mandatory before
using an observation to authorize a backend operation or removal.
"""

import os
import stat

from . import lifecycle_contract as c
from .lifecycle_store import child_directory, local_filesystem, names, publish, read
from .startup_requests import protected

SCHEMA = "idarsi.lifecycle-resource-state/v2"
STATES = {
    "allocator": {
        "lease_reserved",
        "lease_released",
        "molecule_metadata_created",
        "metadata_retirement_planned",
        "metadata_retirement_completed",
        "lease_release_prepared",
    },
    "network": {"enrolled", "created", "absent"},
    "domain": {"enrolled", "defined", "running", "shutoff", "absent"},
    "overlay": {
        "intent",
        "inode_journalled",
        "published",
        "formatted",
        "modified",
        "absent",
    },
    "artifact": {
        "intent",
        "directory_journalled",
        "file_journalled",
        "file_published",
        "access_prepared",
        "access_published",
        "media_ready",
        "retirement_planned",
        "retirement_completed",
        "absent",
    },
    "cache_stage": {
        "intent",
        "directory_journalled",
        "file_journalled",
        "populated",
        "committed",
        "absent",
    },
    # A cache entry is immutable shared publisher output, never a cleanup target.
    "cache_entry": {"observed"},
}
LIMIT = 256


def file_facts(fd: int) -> dict:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        c.fail("ownership_unproved")
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "uid": info.st_uid,
        "mode": stat.S_IMODE(info.st_mode),
        "links": info.st_nlink,
        "size": info.st_size,
    }


def require_same_file(fd: int, published: dict, *, publisher_uid: int) -> dict:
    """Keep the original inode; dynamic DAC is not adopted as new publication."""
    c.exact(published, {"device", "inode", "uid", "mode", "links", "size"})
    c.integer(publisher_uid)
    for value in published.values():
        c.integer(value)
    if published["links"] != 1:
        c.fail("ownership_unproved")
    actual = file_facts(fd)
    if published["uid"] != publisher_uid or (actual["device"], actual["inode"]) != (
        published["device"],
        published["inode"],
    ):
        c.fail("ownership_unproved")
    return actual


class _ResourceJournal:
    """Descriptor-relative records beneath one protected resource-journal root.

    The parent descriptor is supplied by the fixed adapter, never a request
    pathname. This low-level class is directly usable by synthetic fixtures;
    it does not itself constitute a live dispatch or deletion capability.
    """

    def __init__(self, parent_fd: int, declared: dict, resource: dict):
        protected(parent_fd, directory=True)
        local_filesystem(parent_fd)
        c.declaration(declared)
        c.exact(resource, {"schema", "kind", "purpose", "identity", "properties"})
        c.identifier(resource["identity"])
        if resource["kind"] not in STATES or not any(
            item
            == {
                "kind": resource["kind"],
                "identity": resource["identity"],
                "binding_digest": c.digest(resource),
            }
            for item in declared["resource_intents"]
        ):
            c.fail("ownership_unproved")
        self.parent, self.declared, self.resource = parent_fd, declared, resource

    def _entries(self, directory):
        files = names(directory)
        if len(files) > LIMIT or files != {
            f"{i:08d}.json" for i in range(1, len(files) + 1)
        }:
            c.fail()
        return files

    def read(self) -> list:
        try:
            with child_directory(self.parent, self.resource["identity"]) as directory:
                files = self._entries(directory)
                previous, result = None, []
                for index in range(1, len(files) + 1):
                    entry = read(directory, f"{index:08d}.json")
                    c.exact(
                        entry,
                        {
                            "schema",
                            "sequence",
                            "predecessor_digest",
                            "declaration_digest",
                            "binding_digest",
                            "actor_epoch",
                            "operation_digest",
                            "state",
                            "observation",
                        },
                    )
                    c.identifier(entry["actor_epoch"])
                    c.hexadecimal(entry["operation_digest"])
                    if (
                        entry["schema"] != SCHEMA
                        or type(entry["sequence"]) is not int
                        or entry["sequence"] != index
                        or entry["predecessor_digest"] != previous
                        or entry["declaration_digest"] != c.digest(self.declared)
                        or entry["binding_digest"] != c.digest(self.resource)
                        or entry["state"] not in STATES[self.resource["kind"]]
                        or type(entry["observation"]) is not dict
                    ):
                        c.fail()
                    result.append(entry)
                    previous = c.digest(entry)
                if self._entries(directory) != files:
                    c.fail()
                return result
        except FileNotFoundError:
            # Absence of the resource's metadata is NOT absence of a kernel
            # resource. The fixed adapter must separately prove pre-creation.
            try:
                os.stat(
                    self.resource["identity"], dir_fd=self.parent, follow_symlinks=False
                )
            except FileNotFoundError:
                return []
            c.fail()

    def append(self, operation: dict, state: str, observation: dict) -> dict:
        if (
            state not in STATES[self.resource["kind"]]
            or type(observation) is not dict
            or operation.get("target") != self.resource["identity"]
            or operation.get("declaration_digest") != c.digest(self.declared)
        ):
            c.fail("ownership_unproved")
        c.identifier(operation.get("actor_epoch"))
        chain = self.read()
        if len(chain) >= LIMIT or (
            chain
            and chain[-1]["state"]
            in ("absent", "lease_released", "lease_release_prepared", "committed")
        ):
            c.fail()
        entry = {
            "schema": SCHEMA,
            "sequence": len(chain) + 1,
            "predecessor_digest": c.digest(chain[-1]) if chain else None,
            "declaration_digest": c.digest(self.declared),
            "binding_digest": c.digest(self.resource),
            "actor_epoch": operation["actor_epoch"],
            "operation_digest": c.digest(operation),
            "state": state,
            "observation": observation,
        }
        try:
            os.mkdir(self.resource["identity"], 0o700, dir_fd=self.parent)
            os.fsync(self.parent)
        except FileExistsError:
            pass
        with child_directory(self.parent, self.resource["identity"]) as directory:
            if self._entries(directory) != {
                f"{i:08d}.json" for i in range(1, len(chain) + 1)
            }:
                c.fail()
            publish(directory, f"{len(chain) + 1:08d}.json", entry)
        return entry
