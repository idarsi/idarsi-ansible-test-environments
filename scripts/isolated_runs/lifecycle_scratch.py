"""Private creation-bound namespace batch; not standalone deletion authority.

The fixed KVM backend alone supplies a planned resource, original creation
records, positive writer closure and a live audited cleanup operation. No path,
profile, manifest or recovery executable is accepted from a frontend request.
Interrupted batches have no replay/absence-based settlement contract.
"""

import contextlib
import os
from pathlib import Path
import re
import stat

from . import lifecycle_contract as c
from .lifecycle_resources import file_facts
from .lifecycle_store import local_filesystem
from .lifecycle_workers import directory_facts, mount_id
from .startup_requests import root_directory

POLICY = "bounded-generation-private-tool-scratch/v2"
SCHEMA = "idarsi.lifecycle-scratch-retirement/v2"
# This is a fixed structural footprint, not an allowlist learned from output.
# Only these planned subtrees admit dynamically named entries. Keygen/injection
# directories and root files still need their individual creation journals.
DYNAMIC = frozenset(
    {"tool-tmp", "guestfs-tmp", "guestfs-cache", "supermin", "home", "runtime"}
)
PROFILE = {
    "policy": POLICY,
    "dynamic_roots": sorted(DYNAMIC),
    "directory_modes": [0o700, 0o755],
    "regular_modes": [0o400, 0o444, 0o600, 0o644, 0o700, 0o755],
    "socket_modes": [0o600, 0o700, 0o755],
    "symlink_modes": [0o777],
    "component_pattern": r"[A-Za-z0-9._+-]{1,128}",
    "maximum_entries": 128,
    "maximum_depth": 8,
    "maximum_path_bytes": 768,
    "maximum_file_bytes": 8 * 1024**3,
    "maximum_total_bytes": 16 * 1024**3,
    "maximum_manifest_bytes": 48 * 1024,
}


def _acl(fd, name=None):
    # O_PATH descriptors (including socket/symlink pins) cannot use flistxattr.
    # Linux llistxattr on a pinned parent's proc-fd/name never follows the final
    # symlink or opens its target. Identity is compared before and after.
    attributes = (
        os.listxattr(fd)
        if name is None
        else os.listxattr(
            "/proc/self/fd/" + str(fd) + "/" + name,
            follow_symlinks=False,
        )
    )
    if any(item.startswith("system.posix_acl_") for item in attributes):
        c.fail("ownership_unproved")


def _facts(fd):
    info = os.fstat(fd)
    return {
        "device": info.st_dev,
        "inode": info.st_ino,
        "mount": mount_id(fd),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mode": info.st_mode,
        "links": info.st_nlink,
        "size": info.st_size,
        "mtime_ns": info.st_mtime_ns,
        "ctime_ns": info.st_ctime_ns,
    }


def _identity(facts):
    # Directory size/link counts/timestamps change during our own batch. The
    # exact remaining child-name sets are checked instead, before each removal.
    return {
        key: facts[key] for key in ("device", "inode", "mount", "uid", "gid", "mode")
    }


class _NamespaceBatch:
    """Pinned, bounded storage helper, used only inside typed backend dispatch."""

    def __init__(self, *, resource, declared, binding, chain, closure):
        if (
            resource["kind"] != "artifact"
            or resource["purpose"] != "private-workspace"
            or resource["properties"]["scratch_policy"] != POLICY
            or binding["root"] != resource["properties"]["root"]
            or binding["schema"] != "idarsi.lifecycle-tool-namespace/v2"
            or binding["declaration_digest"] != c.digest(declared)
            or binding["generation"] != declared["generation"]
            or binding["empty"] is not True
            or binding["mode"] != 0o700
        ):
            c.fail("ownership_unproved")
        c.exact(closure, {"schema", "binding_digest", "jobs"})
        if (
            closure["schema"] != "idarsi.lifecycle-namespace-closure/v2"
            or closure["binding_digest"] != c.digest(binding)
            or type(closure["jobs"]) is not list
            or len(closure["jobs"]) > c.MAX_RECORDS
        ):
            c.fail("worker_scope_uncertain")
        for job in closure["jobs"]:
            c.exact(job, {"worker", "job_digest", "witness_digest"})
            c.identifier(job["worker"])
            c.hexadecimal(job["job_digest"])
            c.hexadecimal(job["witness_digest"])
        if any(item["state"].startswith("retirement_") for item in chain):
            c.fail("backend_request_unsettled")
        self.resource, self.declared, self.binding, self.closure = (
            resource,
            declared,
            binding,
            closure,
        )
        self.original_files, self.original_dirs = {}, {}
        for item in chain:
            observation = item["observation"]
            if "member" in observation:
                if "file" in observation:
                    self.original_files[observation["member"]] = observation["file"]
                if "directory" in observation:
                    self.original_dirs[observation["member"]] = observation["directory"]
        self.root_path = Path(binding["root"])
        self.nodes, self.children, self.ordered, self.total = {}, {}, [], 0
        self.stack = contextlib.ExitStack()

    def __enter__(self):
        try:
            self.parent = self.stack.enter_context(
                root_directory(self.root_path.parent)
            )
            self.root = self.stack.enter_context(root_directory(self.root_path))
            local_filesystem(self.root)
            self.root_facts = _facts(self.root)
            self._root()
            self._scan(self.root, ())
            self._all()
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def _root(self):
        # Reopen the full parent spelling to detect ancestor rename/substitution,
        # then compare the root name to the retained descriptor.
        with root_directory(self.root_path.parent) as parent:
            if directory_facts(parent) != self.binding["parent"]:
                c.fail("ownership_unproved")
            opened = os.open(
                self.root_path.name,
                os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=parent,
            )
            try:
                info = _facts(opened)
                if (
                    _identity(info) != _identity(self.root_facts)
                    or directory_facts(opened) != self.binding["identity"]
                    or info["uid"] != self.declared["owner_uid"]
                    or info["gid"] != os.getegid()
                    or info["mode"] != (stat.S_IFDIR | 0o700)
                ):
                    c.fail("ownership_unproved")
            finally:
                os.close(opened)
            _acl(parent)
        if directory_facts(self.parent) != self.binding["parent"]:
            c.fail("ownership_unproved")
        _acl(self.root)

    @staticmethod
    def _names(fd):
        result = set()
        # Never materialize an unbounded os.listdir before checking the limit.
        with os.scandir(fd) as entries:
            for entry in entries:
                if (
                    len(result) >= PROFILE["maximum_entries"]
                    or re.fullmatch(PROFILE["component_pattern"], entry.name) is None
                    or entry.name in (".", "..")
                ):
                    c.fail("ownership_unproved")
                result.add(entry.name)
        return result

    def _scan(self, parent, parts):
        names = self._names(parent)
        self.children[parts] = names
        for name in sorted(names):
            path = parts + (name,)
            member = "/".join(path)
            if (
                len(self.nodes) >= PROFILE["maximum_entries"]
                or len(path) > PROFILE["maximum_depth"]
                or len(member.encode("ascii")) > PROFILE["maximum_path_bytes"]
            ):
                c.fail("ownership_unproved")
            fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            self.stack.callback(os.close, fd)
            facts = _facts(fd)
            kind = stat.S_IFMT(facts["mode"])
            modes = {
                stat.S_IFDIR: PROFILE["directory_modes"],
                stat.S_IFREG: PROFILE["regular_modes"],
                stat.S_IFSOCK: PROFILE["socket_modes"],
                stat.S_IFLNK: PROFILE["symlink_modes"],
            }
            if (
                kind not in modes
                or stat.S_IMODE(facts["mode"]) not in modes[kind]
                or facts["uid"] != self.declared["owner_uid"]
                or facts["gid"] != os.getegid()
                or facts["mount"] != self.root_facts["mount"]
                or facts["device"] != self.root_facts["device"]
                or (kind != stat.S_IFDIR and facts["links"] != 1)
            ):
                c.fail("ownership_unproved")
            if kind == stat.S_IFREG:
                self.total += facts["size"]
                if (
                    facts["size"] > PROFILE["maximum_file_bytes"]
                    or self.total > PROFILE["maximum_total_bytes"]
                ):
                    c.fail("ownership_unproved")
            dynamic = path[0] in DYNAMIC and len(path) > 1
            if dynamic and not self.closure["jobs"]:
                c.fail("worker_scope_uncertain")
            if not dynamic:
                if kind == stat.S_IFDIR:
                    if (
                        member not in self.resource["properties"]["directories"]
                        or self.original_dirs.get(member)
                        != {
                            "device": facts["device"],
                            "inode": facts["inode"],
                            "uid": facts["uid"],
                        }
                        or stat.S_IMODE(facts["mode"]) != 0o700
                    ):
                        c.fail("ownership_unproved")
                elif (
                    kind != stat.S_IFREG
                    or member not in self.resource["properties"]["files"]
                    or self.original_files.get(member) != file_facts(fd)
                ):
                    c.fail("ownership_unproved")
            _acl(parent, name)
            if _facts(fd) != facts:
                c.fail("ownership_unproved")
            node = {
                "path": path,
                "fd": fd,
                "facts": facts,
                "directory": kind == stat.S_IFDIR,
            }
            self.nodes[path] = node
            if node["directory"]:
                directory = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=parent,
                )
                self.stack.callback(os.close, directory)
                if _facts(directory) != facts:
                    c.fail("ownership_unproved")
                node["directory_fd"] = directory
                self._scan(directory, path)
            self.ordered.append(node)  # fixed postorder, no recursive unlink
        if self._names(parent) != names:
            c.fail("ownership_unproved")
        if not parts:
            # Missing planned empty directories are not adopted as earlier
            # successful retirement. Published files must also still exist.
            required = set(self.resource["properties"]["directories"]) | set(
                self.original_files
            )
            if any(tuple(item.split("/")) not in self.nodes for item in required):
                c.fail("ownership_unproved")

    def _directory(self, parts):
        return self.root if not parts else self.nodes[parts]["directory_fd"]

    def _node(self, node):
        parts = node["path"]
        parent = self._directory(parts[:-1])
        opened = os.open(
            parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent
        )
        try:
            actual = _facts(opened)
            pinned = _facts(node["fd"])
            if node["directory"]:
                if (
                    _identity(actual) != _identity(node["facts"])
                    or _identity(pinned) != _identity(node["facts"])
                    or self._names(node["directory_fd"]) != self.children[parts]
                ):
                    c.fail("ownership_unproved")
            elif actual != node["facts"] or pinned != node["facts"]:
                c.fail("ownership_unproved")
            _acl(parent, parts[-1])
            if _facts(opened) != actual:
                c.fail("ownership_unproved")
        finally:
            os.close(opened)

    def _hierarchy(self, parts):
        self._root()
        if self._names(self.root) != self.children[()]:
            c.fail("ownership_unproved")
        for depth in range(1, len(parts) + 1):
            self._node(self.nodes[parts[:depth]])

    def _all(self):
        for node in self.ordered:
            self._hierarchy(node["path"])

    def manifest(self, intent):
        if (
            intent["action"] != "remove_owned_artifact"
            or intent["target"] != self.resource["identity"]
            or intent["declaration_digest"] != c.digest(self.declared)
        ):
            c.fail("ownership_unproved")
        manifest = {
            "schema": SCHEMA,
            "declaration_digest": c.digest(self.declared),
            "resource_digest": c.digest(self.resource),
            "generation": self.declared["generation"],
            "actor_epoch": intent["actor_epoch"],
            "operation_digest": c.digest(intent),
            "namespace": self.binding,
            "profile_digest": c.digest(PROFILE),
            "writer_closure": self.closure,
            "entries": [
                {
                    "path": list(node["path"]),
                    "operation": "rmdir" if node["directory"] else "unlink",
                    "facts": node["facts"],
                }
                for node in self.ordered
            ],
            "remove_root": self.root_facts,
        }
        if len(c.canonical(manifest)) > PROFILE["maximum_manifest_bytes"]:
            c.fail("ownership_unproved")
        return manifest

    def remove(self):
        # Caller MUST have durably published this exact batch's manifest under
        # its one live audited operation. Recheck the whole inventory before the
        # first unlink; each later removal rechecks the pinned hierarchy.
        self._all()
        for node in self.ordered:
            parts = node["path"]
            self._hierarchy(parts)
            parent = self._directory(parts[:-1])
            if node["directory"]:
                os.rmdir(parts[-1], dir_fd=parent)
            else:
                os.unlink(parts[-1], dir_fd=parent)
            if os.fstat(node["fd"]).st_nlink != 0:
                c.fail("backend_request_unsettled")
            os.fsync(parent)
            self.children[parts[:-1]].remove(parts[-1])
        self._root()
        if self._names(self.root):
            c.fail("backend_request_unsettled")
        os.fsync(self.root)
        self._root()
        os.rmdir(self.root_path.name, dir_fd=self.parent)
        if os.fstat(self.root).st_nlink != 0:
            c.fail("backend_request_unsettled")
        os.fsync(self.parent)
        with root_directory(self.root_path.parent) as parent:
            if directory_facts(parent) != self.binding["parent"]:
                c.fail("backend_request_unsettled")
        try:
            os.stat(self.root_path.name, dir_fd=self.parent, follow_symlinks=False)
        except FileNotFoundError:
            return
        c.fail("backend_request_unsettled")
