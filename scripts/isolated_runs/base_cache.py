"""Single-writer immutable bases with distinct ISO and copied-import recipes.

The prepared storage and this namespace must be trusted against other UIDs.
The owning UID is deliberately not a hostile-writer security boundary.
"""

import contextlib
import ctypes
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform as host_platform
import stat
import time
import uuid

from .discovery import command
from .state import RunError
from .base_cache_security import PREREQUISITE, require_label

REVISION = "managed-iso-base-v2"
PROTOCOL = "managed-base-directory-noreplace-v2"
SOURCE_IDENTITY_PROTOCOL = "managed-source-content-v1"
PUBLISHED_READ_ATTEMPTS = 3
IDENTITY_FIELDS = ("device", "inode", "size", "mtime", "ctime")


class CacheValidationFailure(RunError):
    """Pure deterministic cache validation, not I/O/RPC/unknown exceptions."""


class SourceValidationFailure(CacheValidationFailure):
    """Deterministic byte/binding mismatch, never a command or write failure."""


class FingerprintChanged(RunError):
    """Finite changed-field diagnostics, never paths or metadata values."""

    def __init__(self, before, after, *, pathname=False):
        self.fields = tuple(name for name, left, right in zip(IDENTITY_FIELDS, before, after) if left != right)
        phase = "pathname changed" if pathname else "changed"
        super().__init__("Cache source " + phase + " while reading; fields=" + ",".join(self.fields))


@contextlib.contextmanager
def source_file(path):
    """Pin a regular source, refusing symlinks in every pathname component."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise RunError("Cache sources require absolute non-traversing paths")
    fd = os.open("/", os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        child = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        os.close(fd)
        fd = child
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RunError("Cache source must be a regular file")
        yield fd
    finally:
        os.close(fd)


def identity(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def fingerprint(path):
    """Full content identity with descriptor and pathname stability checks."""
    with source_file(path) as fd:
        before = identity(os.fstat(fd))
        digest = hashlib.sha256()
        while block := os.read(fd, 1024 * 1024):
            digest.update(block)
        after = identity(os.fstat(fd))
        if before != after:
            raise FingerprintChanged(before, after)
        with source_file(path) as again:
            after = identity(os.fstat(again))
            if before != after:
                raise FingerprintChanged(before, after, pathname=True)
        return {"path": str(path), "identity": before, "sha256": digest.hexdigest()}


def content_fingerprint(path):
    """Persistent content identity; ctime is only a within-read stability guard.

    Label/xattr metadata changes advance ctime without changing immutable bytes.
    Device/inode, size, mtime and the complete digest must still match. Published
    base DAC, links and shared-read-only SELinux policy are checked separately.
    ISO sources may undergo libvirt security-metadata changes across uses.
    """
    result = fingerprint(path)
    result["identity"] = result["identity"][:4]
    return result


def published_fingerprint(path, expected, *, copied=False):
    """Bounded ctime-only retry for an already published immutable base ONLY.

    Discard the interrupted read; accept only a fresh fully stable read matching
    the exact original inode/size/mtime AND provenance SHA. ISO/source reads keep
    their original strict behavior. No I/O, mtime, inode or byte-mismatch retry.
    """
    def security(fd):
        if copied:
            from .copied_label import snapshot

            return snapshot(fd)
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o444:
            raise CacheValidationFailure("Unsafe published base file")
        label = os.getxattr(fd, "security.selinux")
        require_label(fd)
        return (info.st_uid, info.st_gid, info.st_mode, info.st_nlink, label)

    with source_file(path) as pinned:
        original_security = security(pinned)

        def recheck(read_identity=None):
            if security(pinned) != original_security:
                raise CacheValidationFailure("Published base pinned security changed")
            current_identity = identity(os.fstat(pinned))
            if current_identity[:4] != expected["identity"]:
                fields = ",".join(
                    name for name, left, right in zip(IDENTITY_FIELDS[:4], expected["identity"], current_identity)
                    if left != right
                )
                raise CacheValidationFailure("Published base content changed; fields=" + fields)
            with source_file(path) as current:
                current_identity = identity(os.fstat(current))
                if current_identity[:4] != expected["identity"] or security(current) != original_security:
                    raise CacheValidationFailure("Published base pathname identity/security changed")
                after = identity(os.fstat(current))
                if read_identity is not None and read_identity != after:
                    raise FingerprintChanged(read_identity, after, pathname=True)

        recheck()
        for attempt in range(PUBLISHED_READ_ATTEMPTS):
            try:
                actual = fingerprint(path)
                recheck(actual["identity"])
            except FingerprintChanged as error:
                if error.fields != ("ctime",):
                    raise
                recheck()
                if attempt == PUBLISHED_READ_ATTEMPTS - 1:
                    raise CacheValidationFailure("Published base metadata unstable; fields=ctime") from error
                continue
            actual["identity"] = actual["identity"][:4]
            if actual != expected:
                raise CacheValidationFailure("Published base content changed")
            return actual


def bind(platform):
    """Bind local ISO bytes before allocation; URLs/trees remain direct installs."""
    source = platform.get("install_source", "")
    if not source or source.startswith(("http://", "https://")) or Path(source).is_dir():
        return None
    sources = {key: content_fingerprint(platform[key]) for key in ("install_source", "kickstart")}
    recipe = {
        "revision": REVISION, "arch": host_platform.machine(),
        "source_identity_protocol": SOURCE_IDENTITY_PROTOCOL,
        "disk_size_gb": platform["disk_size_gb"], "ssh_user": platform["ssh_user"],
        "sources": {key: value["sha256"] for key, value in sources.items()},
    }
    key = hashlib.sha256(json.dumps(recipe, sort_keys=True).encode()).hexdigest()
    return {"key": key, "recipe": recipe, "sources": sources}


def verify_sources(binding):
    if is_image_import(binding):
        from .image_import import verify_sources as verify_import

        return verify_import(binding)
    if binding["recipe"].get("source_identity_protocol") != SOURCE_IDENTITY_PROTOCOL:
        raise SourceValidationFailure("Incompatible managed source identity; start a new managed generation")
    if any(content_fingerprint(value["path"]) != value for value in binding["sources"].values()):
        raise SourceValidationFailure("Bound ISO/kickstart changed; start a new managed generation")


def is_image_import(binding):
    return binding.get("recipe", {}).get("source_identity_protocol") in (
        "managed-image-import-source-v1", "managed-image-import-source-v2", "managed-image-import-source-v3",
    )


def standalone(path):
    info = json.loads(command(["qemu-img", "info", "--output=json", str(path)]))
    if (
        info.get("format") != "qcow2" or info.get("backing-filename")
        or info.get("full-backing-filename") or info.get("data-file")
        or info.get("format-specific", {}).get("data", {}).get("data-file")
        or info.get("encrypted")
    ):
        raise RunError("Managed base must be a standalone unencrypted qcow2")
    command(["qemu-img", "check", "-f", "qcow2", str(path)])


class BaseCache:
    """Published entries are never replaced, removed or garbage-collected."""

    def __init__(self, storage):
        self.storage = storage
        self.root = storage.root / "managed-base-cache"

    def _standalone(self, image):
        """Default V1 validation; experimental adapters may bind a fixed transport."""
        return standalone(image)

    @contextlib.contextmanager
    def directory(self):
        with self.storage.directory() as parent:
            parent_info = os.fstat(parent)
            if parent_info.st_mode & 0o022:
                raise RunError("Managed cache parent must not be group/world writable")
            try:
                fd = os.open(self.root.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            except FileNotFoundError as error:
                raise RunError(PREREQUISITE) from error
            try:
                info = os.fstat(fd)
                if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o755:
                    raise RunError("Managed base cache requires a single trusted writer UID and mode 0755")
                require_label(fd)
                yield fd
            finally:
                os.close(fd)

    @contextlib.contextmanager
    def acquire(self, binding, checkpoint, timeout=3600, *, source_check=None):
        """Resource lock precedes key lock; never hold graph lock while waiting."""
        key = binding["key"]
        with self.directory() as directory:
            fd = os.open(key + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            try:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                ):
                    raise RunError("Unsafe managed cache key lock")
                deadline = time.monotonic() + timeout
                while True:
                    checkpoint()
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise RunError("Timed out waiting for managed base cache key")
                        time.sleep(0.2)
                if (info.st_dev, info.st_ino) != (
                    (current := os.stat(key + ".lock", dir_fd=directory, follow_symlinks=False)).st_dev,
                    current.st_ino,
                ):
                    raise RunError("Managed cache lock was replaced")
                (source_check or verify_sources)(binding)
                yield
            finally:
                os.close(fd)

    def lookup(self, binding, *, advance_label=True):
        if is_image_import(binding):
            from .image_import import no_acl, validate

            validate(binding)
        with self.directory() as directory:
            if is_image_import(binding):
                no_acl(directory, directory=True)
            try:
                fd = os.open(binding["key"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            except FileNotFoundError:
                return None
            try:
                path = self.root / binding["key"]
                self._verify_published_security(fd, path)
                if is_image_import(binding):
                    self._verify_import_sharing(fd, path)
                    self._verify_import_intent(path, binding)
                with source_file(path / "provenance.json") as metadata_fd:
                    before = identity(os.fstat(metadata_fd))
                    with os.fdopen(os.dup(metadata_fd)) as stream:
                        provenance = json.load(stream)
                    if before != identity(os.fstat(metadata_fd)):
                        raise RunError("Published base provenance changed while reading")
                if provenance.get("protocol") != PROTOCOL:
                    raise CacheValidationFailure("Incompatible managed base provenance protocol; deliberate maintenance required")
                if is_image_import(binding):
                    from .image_import import public_binding

                    expected_recipe = public_binding(binding)["recipe"]
                    if set(provenance) != {"key", "recipe", "image", "protocol", "import_input", "producer", "label_epoch"}:
                        raise CacheValidationFailure("Unsafe copied-import public provenance schema")
                    if provenance["producer"] is not None or provenance["import_input"] != {
                        "sharing_policy": expected_recipe["sharing_policy"],
                        "sha256": binding["recipe"]["sha256"], "size": binding["recipe"]["size"],
                    }:
                        raise CacheValidationFailure("Unsafe copied-import input provenance")
                else:
                    expected_recipe = binding["recipe"]
                if provenance["recipe"] != expected_recipe or provenance["key"] != binding["key"]:
                    raise CacheValidationFailure("Published base provenance mismatch")
                if is_image_import(binding) and (
                    provenance["image"]["sha256"] != binding["recipe"]["sha256"]
                    or provenance["image"]["identity"][2] != binding["recipe"]["size"]
                ):
                    raise CacheValidationFailure("Published image import differs from selected source bytes")
                image = path / "base.qcow2"
                with contextlib.ExitStack() as phase:
                    if is_image_import(binding):
                        from .copied_label import observation

                        phase.enter_context(observation(self, binding, provenance, advance=advance_label))
                    published_fingerprint(image, provenance["image"], copied=is_image_import(binding))
                    self._standalone(image)
                    self._verify_published_security(fd, path)
                    if is_image_import(binding):
                        self._verify_import_sharing(fd, path)
                        self._verify_import_intent(path, binding)
                return image
            finally:
                os.close(fd)

    @staticmethod
    def _verify_import_sharing(directory, path):
        from .image_import import no_acl

        no_acl(directory, directory=True)
        for name in ("base.qcow2", "provenance.json"):
            with source_file(path / name) as source:
                no_acl(source)

    @staticmethod
    def _verify_import_intent(path, binding):
        from .image_import import no_acl, public_binding

        with source_file(path / "intent.json") as source:
            info = os.fstat(source)
            if info.st_uid != os.getuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o444:
                raise CacheValidationFailure("Unsafe published image import intent")
            require_label(source)
            no_acl(source)
            with os.fdopen(os.dup(source)) as stream:
                text = stream.read(65537)
            if len(text) > 65536 or json.loads(text) != public_binding(binding):
                raise CacheValidationFailure("Unsafe copied-import public intent schema")

    @staticmethod
    def _verify_published_security(fd, path):
        info = os.fstat(fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o555:
            raise CacheValidationFailure("Unsafe published base directory")
        require_label(fd)
        for name in ("provenance.json", "base.qcow2"):
            with source_file(path / name) as source:
                info = os.fstat(source)
                if (
                    info.st_uid != os.getuid() or info.st_nlink != 1
                    or stat.S_IMODE(info.st_mode) != 0o444
                ):
                    raise CacheValidationFailure("Unsafe published base file")
                require_label(source)

    def publish(self, binding, source, *, producer=None, source_check=None):
        """Copy sealed offline bytes into a private inode, then commit once.

        The whole directory (image plus provenance) becomes visible in one
        no-replace rename. Failure never unlinks an entry, including a winner.
        Interrupted staging is retained for inspection, not speculatively adopted.
        """
        check = source_check or verify_sources
        check(binding)
        if is_image_import(binding) and producer is not None:
            raise RunError("Copied-import shared provenance must not contain producer details")
        if is_image_import(binding):
            winner = self.lookup(binding)
            if winner is not None:
                check(binding)
                return winner
        with self.directory() as directory:
            if is_image_import(binding):
                from .image_import import no_acl

                no_acl(directory, directory=True)
            name = ".staging-" + uuid.uuid4().hex
            os.mkdir(name, 0o700, dir_fd=directory)
            stage = self.root / name
            if is_image_import(binding):
                from .image_import import public_binding

                publication = public_binding(binding)
                self._write(stage / "intent.json", publication)
            else:
                publication = binding
                self._write(stage / "intent.json", {
                    "key": binding["key"], "recipe": binding["recipe"], "sources": binding["sources"],
                })
            stage_fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            try:
                stage_info = os.fstat(stage_fd)
                if stage_info.st_uid != os.getuid() or stat.S_IMODE(stage_info.st_mode) != 0o700:
                    raise RunError("Unsafe newly created cache staging directory")
                require_label(stage_fd)
                if is_image_import(binding):
                    no_acl(stage_fd, directory=True)
                os.fsync(stage_fd)
                os.fsync(directory)
                imported = is_image_import(binding)
                if imported:
                    from .image_import import copy_bound, validate

                    before = validate(binding)
                    if str(source) != before["path"]:
                        raise RunError("Image import publication source differs from binding")
                else:
                    before = fingerprint(source)
                with contextlib.ExitStack() as copy_stack:
                    source_fd = None if imported else copy_stack.enter_context(source_file(source))
                    target = os.open("base.qcow2", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=stage_fd)
                    try:
                        if imported:
                            copy_bound(binding, target)
                        else:
                            while block := os.read(source_fd, 1024 * 1024):
                                view = memoryview(block)
                                while view:
                                    view = view[os.write(target, view):]
                        os.fsync(target)
                        info = os.fstat(target)
                        if (
                            not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                        ):
                            raise RunError("Unsafe newly created cache image")
                        require_label(target)
                        if imported:
                            no_acl(target)
                        os.fchmod(target, 0o444)
                        os.fsync(target)
                    finally:
                        os.close(target)
                if not imported and before != fingerprint(source):
                    raise RunError("Sealed builder disk changed during publication")
                self._standalone(stage / "base.qcow2")
                with source_file(stage / "base.qcow2") as sealed_fd:
                    require_label(sealed_fd)
                    os.fsync(sealed_fd)
                if imported:
                    from .image_import import destination_fingerprint

                    image = destination_fingerprint(stage / "base.qcow2", binding["recipe"]["size"])
                else:
                    image = content_fingerprint(stage / "base.qcow2")
                if imported and (
                    image["sha256"] != binding["recipe"]["sha256"]
                    or image["identity"][2] != binding["recipe"]["size"]
                ):
                    raise RunError("Image import destination bytes differ from bound source")
                # Rename changes the path, not the inode/content identity.
                image["path"] = str(self.root / binding["key"] / "base.qcow2")
                provenance = {
                    **publication, "image": image, "protocol": PROTOCOL,
                    ("import_input" if imported else "sealed_source"): (
                        {"sharing_policy": publication["recipe"]["sharing_policy"],
                         "sha256": binding["recipe"]["sha256"], "size": binding["recipe"]["size"]}
                        if imported else before
                    ), "producer": producer,
                }
                if imported:
                    from .copied_label import enroll, initialize

                    check(binding)
                    epoch, initial = enroll(self, binding, image, stage / "base.qcow2")
                    provenance["label_epoch"] = epoch
                    initialize(self, binding, epoch, initial, provenance)
                self._write(stage / "provenance.json", provenance, mode=0o444)
                check(binding)
                if imported:
                    with source_file(stage / "intent.json") as intent:
                        info = os.fstat(intent)
                        if info.st_uid != os.getuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
                            raise RunError("Unsafe image import intent")
                        require_label(intent)
                        os.fchmod(intent, 0o444)
                        os.fsync(intent)
                os.fchmod(stage_fd, 0o555)
                self._verify_published_security(stage_fd, stage)
                if imported:
                    self._verify_import_sharing(stage_fd, stage)
                    self._verify_import_intent(stage, binding)
                os.fsync(stage_fd)
                libc = ctypes.CDLL(None, use_errno=True)
                rename = libc.renameat2
                rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
                rename.restype = ctypes.c_int
                if rename(directory, os.fsencode(name), directory, binding["key"].encode(), 1) != 0:
                    error = ctypes.get_errno()
                    if error != errno.EEXIST:
                        raise OSError(error, os.strerror(error))
                os.fsync(directory)
            finally:
                os.close(stage_fd)
        return self.lookup(binding)

    def verify_bound_image(self, binding, image, *, advance_label=True):
        """Verify the exact canonical image, including DAC and actual SELinux label."""
        actual = self.lookup(binding, advance_label=advance_label)
        if actual is None or str(actual) != str(image):
            raise RunError("Managed backing differs from the verified published base")
        return actual

    @staticmethod
    def _write(path, value, mode=0o600):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, "w") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o022
            ):
                raise RunError("Unsafe newly created cache metadata")
            require_label(stream.fileno())
            os.fchmod(stream.fileno(), mode)
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
