"""Creation-bound Molecule metadata batch, only inside typed allocator release.

No recovery/replay, contents, arbitrary paths, worker drain or root removal.
Shared security helpers are read-only imports; scratch policy is not widened.
"""

import contextlib
import os
from pathlib import Path
import stat

from . import lifecycle_contract as c
from .lifecycle_scratch import _acl, _facts, _identity
from .lifecycle_store import local_filesystem
from .startup_requests import root_directory

POLICY = "bounded-molecule-26.8-metadata/v1"
CREATION = "idarsi.lifecycle-molecule-metadata-creation/v1"
PROOF = "idarsi.lifecycle-molecule-metadata-closure/v1"
SCHEMA = "idarsi.lifecycle-molecule-metadata-retirement/v1"
PROFILE = {
    "policy": POLICY,
    "root_files": ["ansible.cfg", "instance_config.yml", "molecule.yml", "state.yml"],
    "directory": "inventory",
    "inventory_files": ["ansible_inventory.yml"],
    "qualified_optional_log": "ansible.log",
    "directory_mode": 0o700,
    "file_mode": 0o600,
    "maximum_entries": 16,
    "maximum_depth": 2,
    "maximum_file_bytes": 8 * 1024**2,
    "maximum_total_bytes": 32 * 1024**2,
    "maximum_manifest_bytes": 48 * 1024,
}


def _names(fd):
    result = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            if len(result) >= PROFILE["maximum_entries"]:
                c.fail("ownership_unproved")
            result.add(entry.name)
    return result


def _directory(fd, declared, *, device=None, mount=None):
    facts = _facts(fd)
    if (
        facts["uid"] != declared["owner_uid"]
        or facts["mode"] != stat.S_IFDIR | 0o700
        or device is not None
        and facts["device"] != device
        or mount is not None
        and facts["mount"] != mount
    ):
        c.fail("ownership_unproved")
    _acl(fd)
    local_filesystem(fd)
    return _identity(facts)


def capture(resource, declared, *, allocator, work, generation, ephemeral):
    """Immediately after mkdir, on original pinned FDs, NEVER a later scan."""
    if resource["properties"]["molecule_metadata_policy"] != POLICY or _names(
        ephemeral
    ):
        c.fail("ownership_unproved")
    root = _directory(allocator, declared)
    identities = {"allocator": root}
    for name, fd in (
        ("work", work),
        ("generation", generation),
        ("ephemeral", ephemeral),
    ):
        identities[name] = _directory(
            fd, declared, device=root["device"], mount=root["mount"]
        )
    # Confirm all descriptor/name associations before persisting creation.
    for parent, name, child in (
        (allocator, ".work", work),
        (work, declared["generation"], generation),
        (generation, "ephemeral", ephemeral),
    ):
        opened = os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
            dir_fd=parent,
        )
        try:
            if _identity(_facts(opened)) != _identity(_facts(child)):
                c.fail("ownership_unproved")
        finally:
            os.close(opened)
    if _names(generation) != {"ephemeral"}:
        c.fail("ownership_unproved")
    if _names(ephemeral):
        c.fail("ownership_unproved")
    return {
        "schema": CREATION,
        "root": resource["properties"]["workspace"] + "/ephemeral",
        "generation": declared["generation"],
        "declaration_digest": c.digest(declared),
        "resource_digest": c.digest(resource),
        "policy_digest": c.digest(PROFILE),
        "empty": True,
        "hierarchy": identities,
    }


def validate_binding(resource, declared, binding):
    c.exact(
        binding,
        {
            "schema",
            "root",
            "generation",
            "declaration_digest",
            "resource_digest",
            "policy_digest",
            "empty",
            "hierarchy",
        },
    )
    if (
        resource["kind"] != "allocator"
        or resource["purpose"] != "allocator"
        or resource["properties"]["molecule_metadata_policy"] != POLICY
        or binding["schema"] != CREATION
        or binding["root"] != resource["properties"]["workspace"] + "/ephemeral"
        or binding["generation"] != declared["generation"]
        or binding["empty"] is not True
        or binding["declaration_digest"] != c.digest(declared)
        or binding["resource_digest"] != c.digest(resource)
        or binding["policy_digest"] != c.digest(PROFILE)
    ):
        c.fail("ownership_unproved")
    c.exact(binding["hierarchy"], {"allocator", "work", "generation", "ephemeral"})
    for facts in binding["hierarchy"].values():
        c.exact(facts, {"device", "inode", "mount", "uid", "gid", "mode"})
        for value in facts.values():
            c.integer(value)
        if (
            facts["uid"] != declared["owner_uid"]
            or facts["mode"] != stat.S_IFDIR | 0o700
        ):
            c.fail("ownership_unproved")
    return binding


def destinations(configuration, binding, environment=None):
    """Only these qualified logical destinations; absence is legacy-empty only."""
    effective = configuration.get("_idarsi_effective_env")
    if effective is None:
        return False, False
    root = binding["root"]
    expected = {
        "MOLECULE_EPHEMERAL_DIRECTORY": root,
        "MOLECULE_STATE_FILE": root + "/state.yml",
        "MOLECULE_FILE": root + "/molecule.yml",
        "MOLECULE_INVENTORY_FILE": root + "/inventory/ansible_inventory.yml",
        "MOLECULE_INSTANCE_CONFIG": root + "/instance_config.yml",
    }
    if any(effective.get(key) != value for key, value in expected.items()):
        c.fail("ownership_unproved")
    # Config.env does not include Ansible exports; use only the qualified raw
    # provisioner/ansible env. Outside-root logs are NEVER metadata targets.
    logs = [
        configuration.get(section, {}).get("env", {}).get("ANSIBLE_LOG_PATH")
        for section in ("provisioner", "ansible")
    ]
    if environment is not None:
        if c.digest(environment) != configuration.get(
            "_idarsi_lifecycle_environment_digest"
        ):
            c.fail("context_changed")
        logs.append(environment.get("ANSIBLE_LOG_PATH"))
    if any(value is not None and type(value) is not str for value in logs):
        c.fail("context_changed")
    internal_log = any(value == root + "/ansible.log" for value in logs)
    if any(
        value is not None
        and value.startswith(root + "/")
        and value != root + "/ansible.log"
        for value in logs
    ):
        c.fail("ownership_unproved")
    return True, internal_log


class MetadataBatch:
    """Private bounded, descriptor-relative metadata-only inventory."""

    def __init__(
        self,
        *,
        resource,
        declared,
        binding,
        configuration,
        chain,
        proof,
        environment=None,
    ):
        validate_binding(resource, declared, binding)
        if any(row["state"].startswith("metadata_retirement_") for row in chain):
            c.fail("backend_request_unsettled")
        if proof is not None and (
            proof.get("schema") != PROOF
            or proof.get("binding_digest") != c.digest(binding)
        ):
            c.fail("worker_scope_uncertain")
        self.qualified, self.log = destinations(configuration, binding, environment)
        self.resource, self.declared, self.binding, self.proof = (
            resource,
            declared,
            binding,
            proof,
        )
        self.stack = contextlib.ExitStack()
        self.nodes, self.children, self.ordered, self.total = {}, {}, [], 0

    def __enter__(self):
        try:
            self.root = self.stack.enter_context(
                root_directory(Path(self.binding["root"]))
            )
            self.root_identity = _directory(self.root, self.declared)
            self.check_root()
            self.scan(self.root, ())
            if self.nodes and (not self.qualified or self.proof is None):
                c.fail("worker_scope_uncertain")
            self.check_all()
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def check_root(self):
        resource, binding = self.resource, self.binding
        root = Path(resource["properties"]["root"])
        paths = {
            "allocator": root,
            "work": root / ".work",
            "generation": Path(resource["properties"]["workspace"]),
            "ephemeral": Path(binding["root"]),
        }
        for name, path in paths.items():
            with root_directory(path) as opened:
                actual = _directory(opened, self.declared)
                if actual != binding["hierarchy"][name]:
                    c.fail("ownership_unproved")
                if name == "generation" and _names(opened) != {"ephemeral"}:
                    c.fail("ownership_unproved")
        if (
            _directory(self.root, self.declared) != binding["hierarchy"]["ephemeral"]
            or self.root_identity != binding["hierarchy"]["ephemeral"]
        ):
            c.fail("ownership_unproved")

    def scan(self, parent, parts):
        names = _names(parent)
        allowed = set(
            PROFILE["inventory_files"]
            if parts
            else PROFILE["root_files"] + ["inventory"]
        )
        if not parts and self.log:
            allowed.add("ansible.log")
        if names - allowed:
            c.fail("ownership_unproved")
        self.children[parts] = names
        for name in sorted(names):
            path = parts + (name,)
            if (
                len(self.nodes) >= PROFILE["maximum_entries"]
                or len(path) > PROFILE["maximum_depth"]
            ):
                c.fail("ownership_unproved")
            fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            self.stack.callback(os.close, fd)
            facts = _facts(fd)
            directory = path == ("inventory",)
            if (
                facts["uid"] != self.declared["owner_uid"]
                or facts["device"] != self.root_identity["device"]
                or facts["mount"] != self.root_identity["mount"]
                or facts["mode"]
                != ((stat.S_IFDIR | 0o700) if directory else (stat.S_IFREG | 0o600))
                or not directory
                and facts["links"] != 1
            ):
                c.fail("ownership_unproved")
            if not directory:
                self.total += facts["size"]
                if (
                    facts["size"] > PROFILE["maximum_file_bytes"]
                    or self.total > PROFILE["maximum_total_bytes"]
                ):
                    c.fail("ownership_unproved")
            _acl(parent, name)
            if _facts(fd) != facts:
                c.fail("ownership_unproved")
            node = {"path": path, "fd": fd, "facts": facts, "directory": directory}
            self.nodes[path] = node
            if directory:
                opened = os.open(
                    name,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                    dir_fd=parent,
                )
                self.stack.callback(os.close, opened)
                if _facts(opened) != facts:
                    c.fail("ownership_unproved")
                node["directory_fd"] = opened
                self.scan(opened, path)
            self.ordered.append(node)
        if _names(parent) != names:
            c.fail("ownership_unproved")

    def parent(self, parts):
        return self.root if not parts else self.nodes[parts]["directory_fd"]

    def check(self, node):
        parts = node["path"]
        parent = self.parent(parts[:-1])
        opened = os.open(
            parts[-1], os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent
        )
        try:
            actual, pinned = _facts(opened), _facts(node["fd"])
            if node["directory"]:
                if (
                    _identity(actual) != _identity(node["facts"])
                    or _identity(pinned) != _identity(node["facts"])
                    or _names(node["directory_fd"]) != self.children[parts]
                ):
                    c.fail("ownership_unproved")
            elif actual != node["facts"] or pinned != node["facts"]:
                c.fail("ownership_unproved")
            _acl(parent, parts[-1])
            if _facts(opened) != actual:
                c.fail("ownership_unproved")
        finally:
            os.close(opened)

    def hierarchy(self, parts):
        self.check_root()
        if _names(self.root) != self.children[()]:
            c.fail("ownership_unproved")
        for depth in range(1, len(parts) + 1):
            self.check(self.nodes[parts[:depth]])

    def check_all(self):
        self.check_root()
        if _names(self.root) != self.children[()]:
            c.fail("ownership_unproved")
        for node in self.ordered:
            self.hierarchy(node["path"])

    def manifest(self, intent):
        if (
            intent["action"] != "release_owned_allocator"
            or intent["target"] != self.resource["identity"]
            or intent["parameters"] != {}
            or intent["declaration_digest"] != c.digest(self.declared)
        ):
            c.fail("ownership_unproved")
        value = {
            "schema": SCHEMA,
            "declaration_digest": c.digest(self.declared),
            "generation": self.declared["generation"],
            "resource_digest": c.digest(self.resource),
            "binding": self.binding,
            "actor_epoch": intent["actor_epoch"],
            "operation_digest": c.digest(intent),
            "profile_digest": c.digest(PROFILE),
            "writer_proof": self.proof,
            "entries": [
                {
                    "path": list(node["path"]),
                    "operation": "rmdir" if node["directory"] else "unlink",
                    "facts": node["facts"],
                }
                for node in self.ordered
            ],
        }
        if len(c.canonical(value)) > PROFILE["maximum_manifest_bytes"]:
            c.fail("ownership_unproved")
        return value

    def remove(self):
        from .lifecycle_claim_authority import checkpoint

        self.check_all()
        for node in self.ordered:
            parts = node["path"]
            self.hierarchy(parts)
            parent = self.parent(parts[:-1])
            checkpoint(required=True)
            if node["directory"]:
                os.rmdir(parts[-1], dir_fd=parent)
            else:
                os.unlink(parts[-1], dir_fd=parent)
            if os.fstat(node["fd"]).st_nlink != 0:
                c.fail("backend_request_unsettled")
            os.fsync(parent)
            self.children[parts[:-1]].remove(parts[-1])
        self.check_root()
        if _names(self.root):
            c.fail("backend_request_unsettled")
        os.fsync(self.root)
        return {"identity": _directory(self.root, self.declared), "empty": True}
