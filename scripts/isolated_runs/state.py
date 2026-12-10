"""Durable manifests, leases and advisory locks shared by every checkout."""

import contextlib
import fcntl
import ipaddress
import itertools
import json
import os
from pathlib import Path
import stat
import tempfile
import uuid


class RunError(RuntimeError):
    """An operation could not be proved safe."""

    def __init__(self, *args, reason=None, member_index=None):
        super().__init__(*args)
        if reason not in (None, "canonical_path", "device", "inode", "format", "shape", "unavailable", "unsupported"):
            raise ValueError("Invalid storage refusal reason")
        if member_index is not None and (type(member_index) is not int or not 0 <= member_index < 64):
            raise ValueError("Invalid storage member index")
        self.reason = reason
        self.member_index = member_index
        self.attribution = None

    def attribute_storage(self, phase, owner_scope, guest_index):
        """Attach only finite, non-identifying storage refusal context."""
        if phase not in ("selected_domain", "pending_managed_source", "foreign_domain_graph"):
            raise ValueError("Invalid storage refusal phase")
        if owner_scope not in ("selected", "other") or type(guest_index) is not int or guest_index < 0:
            raise ValueError("Invalid storage refusal owner")
        self.attribution = {
            "phase": phase, "owner_scope": owner_scope, "guest_index": min(guest_index, 65535),
            "member_index": self.member_index, "reason": self.reason or "shape",
        }
        return self

    def __str__(self):
        message = super().__str__()
        if self.attribution is not None:
            message += " [" + ", ".join(f"{key}={value}" for key, value in self.attribution.items()) + "]"
        return message


class _NoStartupDiagnostics:
    """No-op sink when optional diagnostics cannot be imported."""

    def emit(self, *args, **kwargs):
        pass

    stage = failed = receipt_failed = deadline = emit

    def recording(self, *args):
        return contextlib.nullcontext()

    def inventory(self):
        return contextlib.nullcontext({"attempt": 1, "reason": "other"})


_NO_STARTUP_DIAGNOSTICS = _NoStartupDiagnostics()


def startup_diagnostics():
    """Contain failures ONLY loading the diagnostic sink, never core execution."""
    try:
        from . import startup_trace
    except BaseException:
        return _NO_STARTUP_DIAGNOSTICS
    return startup_trace


def fsync_directory(path: Path) -> None:
    """Persist directory entries without following a substituted directory."""
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_directory(path: Path) -> Path:
    """Create a private directory, refusing substituted or shared state."""
    if not path.parent.exists():
        private_directory(path.parent)
    try:
        path.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
        raise RunError("State directory must be a real directory owned by this UID")
    if stat.S_IMODE(info.st_mode) != 0o700:
        raise RunError("State directory must have mode 0700: " + str(path))
    # Also sync existing entries: a previous writer could have died after mkdir.
    fsync_directory(path)
    fsync_directory(path.parent)
    return path


def atomic_json(path: Path, value: dict) -> None:
    """Commit JSON and its directory entry before returning."""
    fd, temporary = tempfile.mkstemp(prefix=".write-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


@contextlib.contextmanager
def lock(path: Path, blocking: bool = True):
    """Lock a private, non-symlink file; never unlink a lock inode."""
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or not stat.S_ISREG(info.st_mode):
            raise RunError("Unsafe lock file: " + str(path))
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except BlockingIOError as exc:
            raise RunError("Run is locked by an active supervisor or lifecycle worker") from exc
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def existing_lock(path: Path):
    """Recovery-only nonblocking lock, without creating or repairing any file."""
    fd = os.open(str(path), os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
        ):
            raise RunError("unsafe_existing_lock")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RunError("recovery_lock_busy") from exc
        if (path.lstat().st_dev, path.lstat().st_ino) != (info.st_dev, info.st_ino):
            raise RunError("recovery_lock_replaced")
        yield fd
        if (path.lstat().st_dev, path.lstat().st_ino) != (info.st_dev, info.st_ino):
            raise RunError("recovery_lock_replaced")
    finally:
        os.close(fd)


def select_private_subnet(occupied):
    """Return the first disjoint /24 in the historical three-pool order."""
    candidates = itertools.chain.from_iterable(
        ipaddress.ip_network(pool).subnets(new_prefix=24)
        for pool in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    )
    for candidate in candidates:
        if not any(candidate.overlaps(other) for other in occupied if other.version == 4):
            return candidate
    raise RunError("No disjoint private /24 available")


def lifecycle_leases(root: Path) -> list:
    """Strict V2 claim reader, never an empty-state fallback or backend probe."""
    from .lifecycle_reservations import occupied

    return occupied(root)


def has_reservation_artifacts(root):
    """Fixed no-follow opt-in detection without importing the V2 dependency closure."""
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        for name in (
            ".lifecycle-reservation-genesis.json", ".lifecycle-reservation-head.json",
            ".pending-.lifecycle-reservation-genesis.json", ".write-.lifecycle-reservation-genesis.json",
            ".pending-.lifecycle-reservation-head.json", ".write-.lifecycle-reservation-head.json",
            ".lifecycle-reservations", ".lifecycle-v2-leases",
        ):
            try:
                os.stat(name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                continue
            return True
        return False
    finally:
        os.close(directory)


def _reservation_authority(root):
    if not has_reservation_artifacts(root):
        return None
    from .lifecycle_reservations import ReservationAuthority

    return ReservationAuthority.open_existing(root)


@contextlib.contextmanager
def _allocator_lock(root):
    selected = _reservation_authority(root)
    manager = selected.allocator_lock(blocking=True) if selected is not None else lock(root / ".allocator.lock")
    with manager as handle:
        # A partial/raced authority is not legacy-empty, even after lock acquisition.
        current = _reservation_authority(root)
        if current is not None:
            with current.snapshot() as snapshot:
                info = os.fstat(handle)
                original = snapshot.genesis["allocator_identity"]
                if (info.st_dev, info.st_ino) != (original["device"], original["inode"]):
                    raise RunError("Allocator lock changed")
        yield current


class Store:
    """One allocator per real Unix user, independent of clone and XDG overrides."""

    @staticmethod
    def default_root() -> Path:
        """Return the passwd-authoritative root without initialization or I/O writes."""
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir) / ".idarsi-test-runs"

    def __init__(self, root: Path = None):
        if root is None:
            root = self.default_root()
        self.root = private_directory(root)

    @classmethod
    def open_existing(cls, root: Path = None):
        """Open recovery state without mkdir, directory fsync or initialization."""
        if root is None:
            root = cls.default_root()
        info = root.lstat()
        if (
            not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise RunError("Unsafe existing state directory")
        instance = cls.__new__(cls)
        instance.root = root
        return instance

    def ephemeral(self, run_id: str) -> Path:
        """Disposable Molecule state is never an ancestor of the journal."""
        self.directory(run_id)
        return self.root / ".work" / run_id / "ephemeral"

    def directory(self, run_id: str) -> Path:
        if str(uuid.UUID(run_id)) != run_id:
            raise RunError("Run ID must be a canonical UUID")
        directory = self.root / run_id
        for path in (self.root, directory):
            info = path.lstat()
            if (
                not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o700
            ):
                raise RunError("Unsafe state/run directory")
        return directory

    def load(self, run_id: str) -> dict:
        path = self.directory(run_id) / "manifest.json"
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd) as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            ):
                raise RunError("Manifest must be a private regular file owned by this UID")
            data = json.load(stream)
        if data["version"] != 1 or data["uid"] != os.getuid() or data["id"] != run_id:
            raise RunError("Manifest schema, owner or identity mismatch")
        return data

    def save(self, data: dict) -> None:
        atomic_json(self.directory(data["id"]) / "manifest.json", data)

    def runs(self) -> list:
        result = []
        for path in sorted(self.root.iterdir()):
            if path.name.startswith("."):
                continue
            # Incomplete directory creation holds no lease and has no resources.
            if (path / "manifest.json").exists():
                result.append(self.load(path.name))
        return result

    def allocate(self, backend: str, context: dict, discover, role: Path, scenario: str, *,
                 managed_cache_owned=None, _startup=None) -> dict:
        """Discovery and reservation share one lock; a manifest IS the lease."""
        trace = startup_diagnostics()

        trace.stage("allocation")
        if managed_cache_owned is not None and backend != "kvm":
            raise RunError("Managed owned capability requires a new KVM generation")
        with _allocator_lock(self.root) as reservation_authority:
            retained = lifecycle_leases(self.root) if reservation_authority is not None else []
            trace.stage("discovery")
            trace.emit("discovery_entered")
            occupied = list(discover())
            trace.emit("discovery_completed")
            trace.stage("allocation")
            for run in self.runs():
                if run["status"] != "cleaned":
                    occupied.append(ipaddress.ip_network(run["subnet"]))
            occupied.extend(ipaddress.ip_network(item["subnet"]) for item in retained)
            subnet = select_private_subnet(occupied)
            if reservation_authority is not None:
                with reservation_authority.snapshot():
                    pass
            run_id = str(uuid.uuid4()) if _startup is None else _startup.generation
            if _startup is not None:
                _startup.before_commit(self, backend, role, scenario)
            private_directory(self.root / run_id)
            private_directory(self.root / ".work")
            private_directory(self.root / ".work" / run_id)
            private_directory(self.ephemeral(run_id))
            data = {
                "version": 1, "id": run_id, "uid": os.getuid(), "backend": backend,
                "context": context, "subnet": str(subnet), "status": "allocated",
                "role": str(role), "scenario": scenario, "network": None,
                "guests": [], "workers": [], "config": None,
            }
            if managed_cache_owned is not None:
                data["managed_cache_owned"] = managed_cache_owned
            self.save(data)
            trace.emit("manifest_committed")
            if _startup is not None:
                _startup.allocated()
            return data
