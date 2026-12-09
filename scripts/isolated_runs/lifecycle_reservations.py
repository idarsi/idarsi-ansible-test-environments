"""Mandatory retained reservation authority; never infer empty from lease loss.

Only the explicit exclusive-root factory initializes authority. All normal
constructors/readers/allocators/reconcilers are existing-only. No GC, adoption,
repair, slot scanning, backend execution or implementation selection.
"""

import contextlib
from copy import deepcopy
from dataclasses import dataclass
import fcntl
import os
from pathlib import Path
import uuid

from . import lifecycle_contract as c
from .lifecycle_scratch import _acl, _facts, _identity
from .lifecycle_store import _exclusive, child_directory, local_filesystem, publish
from .readonly import strict_json
from .startup_requests import protected, root_directory

POLICY = "retained-synthetic-reservation-claims/v1"
EVIDENCE_DOMAIN = "synthetic-component/v1"
GENESIS = ".lifecycle-reservation-genesis.json"
HEAD = ".lifecycle-reservation-head.json"
CLAIMS = ".lifecycle-reservations"
LEASES = ".lifecycle-v2-leases"
SCHEMA = "idarsi.lifecycle-reservation-genesis/v1"
HEAD_SCHEMA = "idarsi.lifecycle-reservation-head/v1"
CLAIM_SCHEMA = "idarsi.lifecycle-reservation-claim/v1"


def _directory(fd):
    protected(fd, directory=True)
    _acl(fd)
    local_filesystem(fd)
    return _identity(_facts(fd))


def _names(fd, maximum=None):
    result = set()
    with os.scandir(fd) as entries:
        for entry in entries:
            if (
                maximum is not None
                and len(result) >= maximum
                or entry.name.startswith(".pending-")
                or entry.name.startswith(".write-")
            ):
                c.fail("journal_uncertain")
            result.add(entry.name)
    return result


def _read(fd, name):
    with _regular_file(fd, name) as pin:
        before = _facts(pin)
        # Reopen only OUR validated regular inode, not a substitutable pathname.
        opened = os.open(
            f"/proc/self/fd/{pin}", os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC
        )
        try:
            protected(opened)
            _acl(opened)
            raw = os.read(opened, c.LIMIT + 1)
            if (
                len(raw) > c.LIMIT
                or len(raw) != before["size"]
                or before != _facts(opened)
                or before != _facts(pin)
            ):
                c.fail("journal_uncertain")
            named = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (named.st_dev, named.st_ino) != (before["device"], before["inode"]):
                c.fail("ownership_unproved")
            value = strict_json(raw)
            c.canonical(value)
            return value
        finally:
            os.close(opened)


@contextlib.contextmanager
def _regular_file(fd, name):
    """Inspect an inode without opening FIFO/device/socket data or waiting."""
    opened = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
    try:
        protected(opened)
        _acl(fd, name)
        local_filesystem(opened)
        facts, parent = _facts(opened), _facts(fd)
        named = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if (facts["device"], facts["mount"]) != (parent["device"], parent["mount"]) or (
            named.st_dev,
            named.st_ino,
        ) != (facts["device"], facts["inode"]):
            c.fail("ownership_unproved")
        yield opened
    finally:
        os.close(opened)


def _file_metadata(fd, name):
    with _regular_file(fd, name) as opened:
        return _facts(opened)


def _lock_identity(fd):
    facts = _file_metadata(fd, ".allocator.lock")
    return {
        key: facts[key] for key in ("device", "inode", "uid", "gid", "mode", "mount")
    }


def has_authority_artifacts(path):
    """V1 opt-in detection only; any fixed partial publication is authoritative."""
    from .state import has_reservation_artifacts

    return has_reservation_artifacts(Path(path))


@dataclass(frozen=True)
class ReservationAuthority:
    """Trusted existing-only binding, with no descriptors retained between calls."""

    root: Path
    _binding: bytes

    @classmethod
    def open_existing(cls, root):
        """Bind immutable identity only; mutable authority is checked after flock."""
        root = Path(root)
        c.path(str(root))
        if str(root.resolve(strict=True)) != str(root):
            c.fail("ownership_unproved")
        with root_directory(root) as directory:
            binding = cls._static_identity(root, directory)
        return cls(root, binding)

    @staticmethod
    def _static_identity(path, root):
        """Only immutable bindings before ALLOC; a writer may be changing HEAD."""
        identity = _directory(root)
        publication = _observe(root, GENESIS)
        genesis = _read(root, GENESIS)
        c.exact(
            genesis,
            {
                "schema",
                "authority_id",
                "root_identity",
                "claims_identity",
                "leases_identity",
                "allocator_identity",
                "policy",
                "evidence_domain",
            },
        )
        c.identifier(genesis["authority_id"])
        if (
            genesis["schema"] != SCHEMA
            or genesis["policy"] != POLICY
            or genesis["evidence_domain"] != EVIDENCE_DOMAIN
            or genesis["root_identity"] != identity
            or genesis["allocator_identity"] != _lock_identity(root)
            or publication != _observe(root, GENESIS)
            or publication["digest"] != c.digest(genesis)
        ):
            c.fail("ownership_unproved")
        return c.canonical(
            {
                "root": str(path),
                "identity": identity,
                "genesis": publication,
                "allocator": genesis["allocator_identity"],
            }
        )

    @staticmethod
    def _identity(selected):
        return c.canonical(
            {
                "root": str(selected.path),
                "identity": selected.genesis["root_identity"],
                "genesis": selected.genesis_file,
                "allocator": selected.genesis["allocator_identity"],
            }
        )

    @contextlib.contextmanager
    def snapshot(self):
        """Reopen and revalidate the original root, genesis and allocator inode."""
        if str(self.root.resolve(strict=True)) != str(self.root):
            c.fail("ownership_unproved")
        with authority(self.root) as selected:
            if self._identity(selected) != self._binding:
                c.fail("ownership_unproved")
            yield selected
            selected.check()
            if self._identity(selected) != self._binding:
                c.fail("ownership_unproved")

    @contextlib.contextmanager
    def allocator_lock(self, *, blocking=False):
        """V2 nonblocking; V1 explicitly retains its ordinary blocking policy."""
        with root_directory(self.root) as root:
            if self._static_identity(self.root, root) != self._binding:
                c.fail("ownership_unproved")
            original = _lock_identity(root)
            from .lifecycle_claim_authority import AllocatorFD

            lifetime = None if blocking else AllocatorFD(root)
            opened = (
                lifetime.require()
                if lifetime is not None
                else os.open(
                    ".allocator.lock",
                    os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    dir_fd=root,
                )
            )
            try:
                info = protected(opened)
                if (info.st_dev, info.st_ino) != (
                    original["device"],
                    original["inode"],
                ):
                    c.fail("ownership_unproved")
                try:
                    fcntl.flock(
                        opened, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB)
                    )
                except BlockingIOError as exc:
                    raise c.LifecycleError("actor_busy") from exc
                with self.snapshot() as selected:
                    info = os.fstat(opened)
                    original = selected.genesis["allocator_identity"]
                    if (info.st_dev, info.st_ino) != (
                        original["device"],
                        original["inode"],
                    ):
                        c.fail("ownership_unproved")
                yield opened
                if lifetime is not None:
                    lifetime.require()
                with self.snapshot():
                    pass
            finally:
                if lifetime is not None:
                    lifetime.close()
                else:
                    os.close(opened)


def _observe(fd, name):
    """Bind immutable publication identity AND strict canonical content."""
    before = _file_metadata(fd, name)
    value = _read(fd, name)
    if _file_metadata(fd, name) != before:
        c.fail("journal_uncertain")
    return {"file": before, "digest": c.digest(value)}


def _publish_root(fd, name, value, *, replace=False):
    """Fixed private dotfile publisher; no generic path or repair interface."""
    if name not in (GENESIS, HEAD) or replace and name != HEAD:
        c.fail("ownership_unproved")
    pending, temporary = ".pending-" + name, ".write-" + name
    _exclusive(fd, pending, c.canonical({"target": name, "digest": c.digest(value)}))
    _exclusive(fd, temporary, c.canonical(value))
    from .lifecycle_claim_authority import checkpoint

    checkpoint()
    if replace:
        os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
    else:
        os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.unlink(temporary, dir_fd=fd)
    os.fsync(fd)
    os.unlink(pending, dir_fd=fd)
    os.fsync(fd)


def create_fresh_allocator_root(path):
    """EXCLUSIVELY create a new root. ANY existing path is incompatible here."""
    path = Path(path)
    c.path(str(path))
    with root_directory(path.parent) as parent:
        os.mkdir(
            path.name, 0o700, dir_fd=parent
        )  # never exist_ok, never initialize-existing
        os.fsync(parent)
        with child_directory(parent, path.name) as root:
            identity = _directory(root)
            from .lifecycle_claim_authority import AllocatorFD

            lifetime = AllocatorFD.create_exclusive(root)
            lock = lifetime.require()
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                _acl(root, ".allocator.lock")
                protected(lock)
                os.fsync(lock)
                if _names(root) != {".allocator.lock"}:
                    c.fail("journal_uncertain")
                for name in (CLAIMS, LEASES):
                    os.mkdir(name, 0o700, dir_fd=root)
                    os.fsync(root)
                with (
                    child_directory(root, CLAIMS) as claims,
                    child_directory(root, LEASES) as leases,
                ):
                    genesis = {
                        "schema": SCHEMA,
                        "authority_id": str(uuid.uuid4()),
                        "root_identity": identity,
                        "claims_identity": _directory(claims),
                        "leases_identity": _directory(leases),
                        "allocator_identity": _lock_identity(root),
                        "policy": POLICY,
                        "evidence_domain": EVIDENCE_DOMAIN,
                    }
                    os.fsync(claims)
                    os.fsync(leases)
                    os.fsync(root)
                if _names(root) != {".allocator.lock", CLAIMS, LEASES}:
                    c.fail("journal_uncertain")
                _publish_root(root, GENESIS, genesis)
                lifetime.require()
                _publish_root(
                    root,
                    HEAD,
                    {
                        "schema": HEAD_SCHEMA,
                        "authority_id": genesis["authority_id"],
                        "sequence": 0,
                        "last_claim_digest": None,
                    },
                )
                lifetime.require()
                if _names(root) != {".allocator.lock", CLAIMS, LEASES, GENESIS, HEAD}:
                    c.fail("journal_uncertain")
            finally:
                lifetime.close()
    # Interruption before this complete verification is never resumed as empty.
    with authority(path):
        pass
    return path


def _lease(claim):
    from .lifecycle_lease_commit import validate_payload

    payload = claim["lease_payload"]
    validate_payload(payload)
    return {
        **deepcopy(payload),
        "reservation_claim": {
            "authority_id": claim["authority_id"],
            "sequence": claim["sequence"],
            "claim_digest": c.digest(claim),
        },
    }


class Authority:
    """Pinned read-only snapshot. Publication only via append() under ALLOC."""

    def __init__(
        self, path, root, claims, leases, genesis, head, records, inventory, identities
    ):
        self.path, self.root, self.claims, self.leases = path, root, claims, leases
        self.genesis, self.head, self.records, self.inventory = (
            genesis,
            head,
            records,
            inventory,
        )
        self.identities = identities
        self.released = []
        self.genesis_file, self.head_file = (
            _observe(root, GENESIS),
            _observe(root, HEAD),
        )
        if self.genesis_file["digest"] != c.digest(genesis) or self.head_file[
            "digest"
        ] != c.digest(head):
            c.fail("journal_uncertain")

    def check(self):
        with root_directory(self.path) as root:
            if _directory(root) != self.genesis["root_identity"]:
                c.fail("ownership_unproved")
            if _lock_identity(root) != self.genesis["allocator_identity"]:
                c.fail("ownership_unproved")
            for name, fd, key in (
                (CLAIMS, self.claims, "claims_identity"),
                (LEASES, self.leases, "leases_identity"),
            ):
                with child_directory(root, name) as named:
                    if (
                        _directory(named) != self.genesis[key]
                        or _directory(fd) != self.genesis[key]
                    ):
                        c.fail("ownership_unproved")
            if (
                _observe(root, GENESIS) != self.genesis_file
                or _observe(root, HEAD) != self.head_file
            ):
                c.fail("journal_uncertain")
            for name in (GENESIS, HEAD):
                if any(
                    _exists(root, prefix + name) for prefix in (".pending-", ".write-")
                ):
                    c.fail("journal_uncertain")
        if _names(self.claims) != {
            f"{index:08d}.json" for index in range(1, len(self.records) + 1)
        }:
            c.fail("journal_uncertain")
        for index, record in enumerate(self.records, 1):
            if c.canonical(_read(self.claims, f"{index:08d}.json")) != c.canonical(
                record
            ):
                c.fail("journal_uncertain")
        if _names(self.leases) != self.inventory:
            c.fail("journal_uncertain")
        for generation in self.inventory:
            with child_directory(self.leases, generation) as directory:
                identity = _directory(directory)
                if identity != self.identities[generation] or (
                    identity["device"],
                    identity["mount"],
                ) != (
                    self.genesis["root_identity"]["device"],
                    self.genesis["root_identity"]["mount"],
                ):
                    c.fail("ownership_unproved")
        # Positive decisions stay tied to pinned generations and the SAME
        # immutable publications/slot HEAD through this final consistency pass.
        from .lifecycle_lease_commit import available, _availability_observation

        for generation, lease, proof in self.released:
            with child_directory(self.leases, generation) as directory:
                if _directory(directory) != self.identities[generation]:
                    c.fail("ownership_unproved")
                if (
                    _availability_observation(self.path, directory, lease) != proof
                    or not available(self.path, directory, lease)
                    or _availability_observation(self.path, directory, lease) != proof
                ):
                    c.fail("journal_uncertain")
        # Released generations were reopened one at a time. Do not overlook a
        # concurrent authority publication while checking their independent proofs.
        with root_directory(self.path) as root:
            if (
                _directory(root) != self.genesis["root_identity"]
                or _observe(root, GENESIS) != self.genesis_file
                or _observe(root, HEAD) != self.head_file
                or _names(self.claims)
                != {f"{index:08d}.json" for index in range(1, len(self.records) + 1)}
                or _names(self.leases) != self.inventory
            ):
                c.fail("journal_uncertain")

    def derived(self):
        return [_lease(record) for record in self.records]

    def append(self, payload, *, allocator_lock):
        """Claim and HEAD durable BEFORE any lease/workspace/infrastructure."""
        info = protected(allocator_lock)
        _acl(self.root, ".allocator.lock")
        named = os.stat(".allocator.lock", dir_fd=self.root, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino):
            c.fail("ownership_unproved")
        with open(f"/proc/self/fdinfo/{allocator_lock}", encoding="ascii") as stream:
            content = stream.read(8193)
        device_inode = (
            f"{os.major(info.st_dev):02x}:{os.minor(info.st_dev):02x}:{info.st_ino}"
        )
        wanted = [
            "FLOCK",
            "ADVISORY",
            "WRITE",
            str(os.getpid()),
            device_inode,
            "0",
            "EOF",
        ]
        if len(content) > 8192 or not any(
            line.split()[2:] == wanted
            for line in content.splitlines()
            if line.startswith("lock:")
        ):
            c.fail("ownership_unproved")
        self.check()
        from .lifecycle_lease_commit import validate_payload

        validate_payload(payload)
        if payload["generation"] in {
            row["lease_payload"]["generation"] for row in self.records
        }:
            c.fail("ownership_unproved")
        claim = {
            "schema": CLAIM_SCHEMA,
            "authority_id": self.genesis["authority_id"],
            "sequence": len(self.records) + 1,
            "predecessor_digest": self.head["last_claim_digest"],
            "lease_payload": deepcopy(payload),
        }
        publish(self.claims, f"{claim['sequence']:08d}.json", claim)
        head = {
            "schema": HEAD_SCHEMA,
            "authority_id": claim["authority_id"],
            "sequence": claim["sequence"],
            "last_claim_digest": c.digest(claim),
        }
        _publish_root(self.root, HEAD, head, replace=True)
        self.head = head
        self.head_file = _observe(self.root, HEAD)
        if self.head_file["digest"] != c.digest(head):
            c.fail("journal_uncertain")
        self.records.append(claim)
        self.check()
        return _lease(claim)


def _exists(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


@contextlib.contextmanager
def authority(path):
    """Mandatory existing genesis/head/identities/contiguous complete chain."""
    path = Path(path)
    with root_directory(path) as root:
        identity = _directory(root)
        for name in (GENESIS, HEAD):
            if any(_exists(root, prefix + name) for prefix in (".pending-", ".write-")):
                c.fail("journal_uncertain")
        genesis, head = _read(root, GENESIS), _read(root, HEAD)
        c.exact(
            genesis,
            {
                "schema",
                "authority_id",
                "root_identity",
                "claims_identity",
                "leases_identity",
                "allocator_identity",
                "policy",
                "evidence_domain",
            },
        )
        c.identifier(genesis["authority_id"])
        if (
            genesis["schema"] != SCHEMA
            or genesis["policy"] != POLICY
            or genesis["root_identity"] != identity
            or genesis["evidence_domain"] != EVIDENCE_DOMAIN
            or genesis["allocator_identity"] != _lock_identity(root)
        ):
            c.fail("ownership_unproved")
        c.exact(head, {"schema", "authority_id", "sequence", "last_claim_digest"})
        c.integer(head["sequence"])
        if (
            head["schema"] != HEAD_SCHEMA
            or head["authority_id"] != genesis["authority_id"]
        ):
            c.fail("journal_uncertain")
        with (
            child_directory(root, CLAIMS) as claims,
            child_directory(root, LEASES) as leases,
        ):
            if (
                _directory(claims) != genesis["claims_identity"]
                or _directory(leases) != genesis["leases_identity"]
            ):
                c.fail("ownership_unproved")
            for identity in (
                genesis["root_identity"],
                genesis["claims_identity"],
                genesis["leases_identity"],
            ):
                c.exact(identity, {"device", "inode", "mount", "uid", "gid", "mode"})
                for value in identity.values():
                    c.integer(value)
                if (identity["device"], identity["mount"]) != (
                    genesis["root_identity"]["device"],
                    genesis["root_identity"]["mount"],
                ):
                    c.fail("ownership_unproved")
            _file_metadata(root, ".allocator.lock")
            inventory_names = _names(claims)
            # Compare actual inventory size BEFORE any sequence-driven work.
            if len(inventory_names) != head["sequence"]:
                c.fail("journal_uncertain")
            for index, name in enumerate(
                sorted(inventory_names, key=lambda value: (len(value), value)), 1
            ):
                if name != f"{index:08d}.json":
                    c.fail("journal_uncertain")
            previous, records, generations = None, [], set()
            for index in range(1, head["sequence"] + 1):
                claim = _read(claims, f"{index:08d}.json")
                c.exact(
                    claim,
                    {
                        "schema",
                        "authority_id",
                        "sequence",
                        "predecessor_digest",
                        "lease_payload",
                    },
                )
                if (
                    claim["schema"] != CLAIM_SCHEMA
                    or claim["authority_id"] != genesis["authority_id"]
                    or type(claim["sequence"]) is not int
                    or claim["sequence"] != index
                    or claim["predecessor_digest"] != previous
                ):
                    c.fail("journal_uncertain")
                lease = _lease(claim)
                if lease["generation"] in generations:
                    c.fail("ownership_unproved")
                generations.add(lease["generation"])
                previous = c.digest(claim)
                records.append(claim)
            if head["last_claim_digest"] != previous:
                c.fail("journal_uncertain")
            inventory = _names(leases)
            if inventory - generations:
                c.fail(
                    "ownership_unproved"
                )  # no unclaimed/old lease directory adoption
            identities = {}
            for name in inventory:
                c.identifier(name)
                with child_directory(leases, name) as directory:
                    identities[name] = _directory(directory)
            snapshot = Authority(
                path,
                root,
                claims,
                leases,
                genesis,
                head,
                records,
                inventory,
                identities,
            )
            snapshot.check()
            yield snapshot


def validate_association(path, lease, directory):
    """Direct commit reader/finalizer guard, not just allocator-side validation."""
    with authority(path) as snapshot:
        matches = [
            row
            for row in snapshot.derived()
            if row["generation"] == lease["generation"]
        ]
        if len(matches) != 1 or c.canonical(matches[0]) != c.canonical(lease):
            c.fail("ownership_unproved")
        with child_directory(snapshot.leases, lease["generation"]) as named:
            if _directory(named) != _directory(directory):
                c.fail("ownership_unproved")
            if c.canonical(_read(named, "lease.json")) != c.canonical(lease):
                c.fail("ownership_unproved")
        snapshot.check()


def occupied(path):
    """Enumerate immutable CLAIMS, not erasable lease generations. No repair."""
    from .lifecycle_lease_commit import available, _availability_observation

    with authority(path) as snapshot:
        result = []
        for lease in snapshot.derived():
            generation = lease["generation"]
            if generation not in snapshot.inventory:
                result.append(lease)
                continue
            with child_directory(snapshot.leases, generation) as directory:
                if _directory(directory) != snapshot.identities[generation]:
                    c.fail("ownership_unproved")
                members = _names(directory, maximum=5)
                if members - {"lease.json", "release-intent.json", "commit.json"}:
                    c.fail("journal_uncertain")
                if "lease.json" not in members:
                    result.append(lease)
                    continue
                if c.canonical(_read(directory, "lease.json")) != c.canonical(lease):
                    c.fail("ownership_unproved")
                proof = (
                    _availability_observation(path, directory, lease)
                    if "commit.json" in members
                    else None
                )
                if not available(path, directory, lease):
                    result.append(lease)
                else:
                    if proof is None:
                        c.fail("journal_uncertain")
                    snapshot.released.append((generation, lease, proof))
        snapshot.check()
        return result
