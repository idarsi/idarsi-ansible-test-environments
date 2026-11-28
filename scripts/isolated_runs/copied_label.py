"""Private monotonic observations for v3 copied bases only; never relabel."""

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import uuid

from .state import RunError

POLICY = "targeted-enforcing-copied-base-oneway-v1"
SYSTEM = "system_u:object_r:virt_content_t:s0"
UNCONFINED = "unconfined_u:object_r:virt_content_t:s0"


def context(raw):
    """Strict full contexts, not suffix/type equivalence."""
    if raw not in (SYSTEM.encode(), UNCONFINED.encode(),
                   SYSTEM.encode() + b"\0", UNCONFINED.encode() + b"\0"):
        raise RunError("Unsupported copied-base full SELinux context")
    return raw.removesuffix(b"\0").decode("ascii")


def transition(previous, current):
    if previous not in (SYSTEM, UNCONFINED) or current not in (SYSTEM, UNCONFINED):
        raise RunError("Invalid copied-base label state")
    if previous == SYSTEM and current != SYSTEM:
        raise RunError("Copied-base SELinux normalization reversed")


def host_policy(path):
    """Fresh active policy, enforcement and actual canonical pathname default."""
    from .recovery_host import trusted_root_path

    def query(tool, *args):
        executable = Path("/usr/sbin", tool).resolve(strict=True)
        before = trusted_root_path(executable)
        result = subprocess.run(
            [str(executable), *args], check=True, capture_output=True, timeout=15,
            env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
        )
        if before != trusted_root_path(executable) or len(result.stdout) > 16384:
            raise RunError("Copied-base host policy tool changed")
        return result.stdout.decode("ascii")

    try:
        if query("getenforce") != "Enforcing\n":
            raise RunError("Copied-base normalization requires enforcing SELinux")
        status = query("sestatus")
        policies = [line.split(":", 1)[1].strip() for line in status.splitlines()
                    if line.startswith("Loaded policy name:")]
        if policies != ["targeted"]:
            raise RunError("Copied-base normalization requires active targeted policy")
        if query("matchpathcon", "-n", "--", str(path)) != SYSTEM + "\n":
            raise RunError("Copied-base default path context differs")
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
        raise RunError("Copied-base host policy unsupported/unproven") from error


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n"


def digest(value):
    return hashlib.sha256(encoded(value)).hexdigest()


def snapshot(fd):
    from .image_import import no_acl

    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o444):
        raise RunError("Unsafe copied-base integrity")
    return {"uid": info.st_uid, "gid": info.st_gid, "mode": info.st_mode,
            "links": info.st_nlink, "filesystem": no_acl(fd),
            "context": context(os.getxattr(fd, "security.selinux"))}


def protected(fd, mode, *, directory=False):
    from .image_import import no_acl

    info = os.fstat(fd)
    if (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode
            or not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode))
            or (not directory and info.st_nlink != 1)):
        raise RunError("Unsafe copied-base private label state")
    no_acl(fd, directory=directory)
    return [info.st_dev, info.st_ino]


@contextlib.contextmanager
def state_directory(cache, key, *, create=False):
    """Separate 0700 sidecar; no writes inside immutable published entries."""
    with cache.directory() as root:
        if create:
            try:
                os.mkdir(".copied-labels-v3", 0o700, dir_fd=root)
                os.fsync(root)
            except FileExistsError:
                pass
        parent = os.open(".copied-labels-v3", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
        try:
            protected(parent, 0o700, directory=True)
            if create:
                # An orphan epoch is never reset or adopted.
                os.mkdir(key, 0o700, dir_fd=parent)
                os.fsync(parent)
            child = os.open(key, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                protected(child, 0o700, directory=True)
                yield child
            finally:
                os.close(child)
        finally:
            os.close(parent)


def enroll(cache, binding, image, image_path):
    """Durably reserve a unique epoch before the cache entry is discoverable."""
    from .base_cache import source_file

    canonical = cache.root / binding["key"] / "base.qcow2"
    host_policy(canonical)
    with source_file(image_path) as source:
        security = snapshot(source)
    with state_directory(cache, binding["key"], create=True) as directory:
        fd = os.open("ledger", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
        try:
            epoch = {"id": uuid.uuid4().hex, "ledger": protected(fd, 0o600)}
            # Header is completed with the immutable provenance before rename.
            return epoch, {"image": image, "security": security}
        finally:
            os.close(fd)
            os.fsync(directory)


def initialize(cache, binding, epoch, initial, provenance):
    with state_directory(cache, binding["key"]) as directory:
        fd = os.open("ledger", os.O_RDWR | os.O_NOFOLLOW, dir_fd=directory)
        try:
            if protected(fd, 0o600) != epoch["ledger"] or os.fstat(fd).st_size:
                raise RunError("Copied-base epoch initialization mismatch")
            value = {"epoch": epoch, "provenance": digest(provenance), **initial}
            with os.fdopen(os.dup(fd), "wb") as stream:
                stream.write(encoded(value))
                stream.flush()
                os.fsync(stream.fileno())
            os.fsync(directory)
        finally:
            os.close(fd)


@contextlib.contextmanager
def observation(cache, binding, provenance, *, advance=True):
    """Per-key lock covers fresh policy, full stable read and durable progression."""
    from .base_cache import source_file

    path = cache.root / binding["key"] / "base.qcow2"
    epoch = provenance["label_epoch"]
    with state_directory(cache, binding["key"]) as directory:
        fd = os.open("ledger", os.O_RDWR | os.O_NOFOLLOW, dir_fd=directory)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            current_stat = os.stat("ledger", dir_fd=directory, follow_symlinks=False)
            if (protected(fd, 0o600) != epoch["ledger"]
                    or [current_stat.st_dev, current_stat.st_ino] != epoch["ledger"]):
                raise RunError("Copied-base label ledger replaced")
            try:
                os.stat("uncertain", dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise RunError("Copied-base label update uncertain; maintenance required")
            with os.fdopen(os.dup(fd), "rb") as stream:
                raw = stream.read(1048577)
            if len(raw) > 1048576 or not raw.endswith(b"\n"):
                raise RunError("Incomplete copied-base label ledger")
            records = [json.loads(line) for line in raw.splitlines()]
            if len(records) not in (1, 2):
                raise RunError("Invalid copied-base label history")
            initial = records[0]
            if (initial.get("epoch") != epoch or initial.get("provenance") != digest(provenance)
                    or initial.get("image") != provenance["image"]):
                raise RunError("Copied-base label epoch/provenance mismatch")
            previous = initial["security"]["context"]
            if len(records) == 2:
                if records[1] != {"context": SYSTEM} or previous != UNCONFINED:
                    raise RunError("Invalid copied-base label progression")
                previous = SYSTEM
            host_policy(path)
            with source_file(path) as source:
                current = snapshot(source)
            expected = dict(initial["security"], context=current["context"])
            if current != expected:
                raise RunError("Copied-base full integrity drift")
            transition(previous, current["context"])
            if not advance and current["context"] != previous:
                raise RunError("Uncertain phase cannot authenticate label progression")
            yield current
            # The caller has now finished the FULL fingerprint and descriptor checks.
            host_policy(path)
            with source_file(path) as source:
                if snapshot(source) != current:
                    raise RunError("Copied-base security changed within observation")
            latest = os.stat("ledger", dir_fd=directory, follow_symlinks=False)
            if (protected(fd, 0o600) != epoch["ledger"]
                    or [latest.st_dev, latest.st_ino] != epoch["ledger"]):
                raise RunError("Copied-base label ledger replaced during observation")
            if previous != current["context"]:
                marker = os.open("uncertain", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o600, dir_fd=directory)
                os.close(marker)
                os.fsync(directory)
                try:
                    os.lseek(fd, 0, os.SEEK_END)
                    block = encoded({"context": SYSTEM})
                    if os.write(fd, block) != len(block):
                        raise RunError("Short copied-base label ledger write")
                    os.fsync(fd)
                    os.unlink("uncertain", dir_fd=directory)
                    os.fsync(directory)
                except BaseException:
                    # Retain/restore a poison marker even on cancellation or fsync uncertainty.
                    poison = os.open("uncertain", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW,
                                     0o600, dir_fd=directory)
                    os.close(poison)
                    raise
        finally:
            os.close(fd)
