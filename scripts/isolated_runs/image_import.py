"""Supervised standalone image input -> verified immutable copy, never adoption."""

import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat

from . import base_cache
from .discovery import command
from .state import RunError

SOURCE_PROTOCOL = "managed-image-import-source-v3"
RECIPE = "managed-image-import-v3"
SHARING_POLICY = "posix-public-read-search-private-provenance-v1"
LOCAL_POSIX = {"ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs", "overlay"}


class SharingEvidenceError(RunError):
    """Finite classification for ancestry diagnostics, without paths or values."""

    def __init__(self, message, field):
        super().__init__(message)
        self.field = field


def ancestor_changed(depth, phase, fields):
    return RunError(
        "Image import ancestry sharing/identity changed; phase=" + phase
        + "; depth=" + str(depth) + "; fields=" + ",".join(fields)
    )


def compare_ancestors(expected, current, phase):
    """Directory ctime records child activity, not stable security/topology."""
    if len(expected) != len(current):
        raise ancestor_changed(min(len(expected), len(current)), phase, ("topology",))
    for depth, (before, after) in enumerate(zip(expected, current)):
        fields = [name for index, name in enumerate(("device", "inode"))
                  if before["identity"][index] != after["identity"][index]]
        fields.extend(name for name in ("uid", "gid", "mode", "acl", "filesystem")
                      if before[name] != after[name])
        if fields:
            raise ancestor_changed(depth, phase, fields)


def no_acl(fd, *, directory=False):
    """No named restrictions/default inheritance or unqualified remote ACLs."""
    from .recovery_system import containing, mounts

    pinned = "/proc/self/fd/" + str(fd)
    filesystem = containing(mounts(), Path(os.readlink(pinned)))["filesystem"]
    if filesystem not in LOCAL_POSIX:
        raise SharingEvidenceError("Shared image import requires a supported local POSIX filesystem", "filesystem")
    names = ["system.posix_acl_access"]
    if directory:
        names.append("system.posix_acl_default")
    for name in names:
        try:
            os.getxattr(pinned, name)
        except OSError as error:
            if error.errno == errno.ENODATA:
                continue
            raise SharingEvidenceError("Shared image import ACL absence is unproven", "acl") from error
        raise SharingEvidenceError("Shared image import refuses access/default ACLs", "acl")
    return filesystem


def directory_security(fd, *, sticky=False, depth=0, phase="walk"):
    info = os.fstat(fd)
    fields = []
    if info.st_uid not in (0, os.getuid()):
        fields.append("uid")
    if (info.st_mode & 0o111 != 0o111
            or (info.st_mode & 0o022 and not (sticky and info.st_uid == 0 and info.st_mode & stat.S_ISVTX))):
        fields.append("mode")
    if fields:
        raise ancestor_changed(depth, phase, fields)
    try:
        filesystem = no_acl(fd, directory=True)
    except SharingEvidenceError as error:
        raise ancestor_changed(depth, phase, (error.field,)) from None
    except (RunError, OSError, ValueError, KeyError):
        raise ancestor_changed(depth, phase, ("filesystem",)) from None
    return {"identity": [info.st_dev, info.st_ino], "uid": info.st_uid, "gid": info.st_gid,
            "mode": stat.S_IMODE(info.st_mode), "ctime": info.st_ctime_ns,
            "acl": "absent", "filesystem": filesystem}


def trusted_owners():
    """Only explicit distribution QEMU accounts, never caller-supplied UIDs."""
    result = {0, os.getuid()}
    for name in ("qemu",):
        try:
            result.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            pass
    return result


def security(fd):
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
        or (info.st_uid not in (0, os.getuid()) and info.st_uid not in trusted_owners())
        or info.st_mode & 0o022
        or info.st_mode & 0o444 != 0o444
    ):
        raise RunError("Shared image import requires qualified owner/type/links and read access for every permission class")
    filesystem = no_acl(fd)
    try:
        base_cache.require_label(fd)
    except RunError as error:
        raise RunError("Image import input requires existing virt_content_t:s0; original is never repaired") from error
    label = os.getxattr(fd, "security.selinux").hex()
    return {"identity": base_cache.identity(info), "uid": info.st_uid, "gid": info.st_gid,
            "mode": stat.S_IMODE(info.st_mode), "links": info.st_nlink, "label": label,
            "acl": "absent", "filesystem": filesystem}


@contextlib.contextmanager
def source_walk(raw, *, phase="walk"):
    """Pin every ORIGINAL raw component; never follow a directory symlink."""
    if type(raw) is not str or not raw.startswith("/") or "\0" in raw:
        raise RunError("Image import requires an absolute raw file path")
    parts = raw.split("/")
    if parts[-1] in ("", ".", ".."):
        raise RunError("Image import has no file name")
    flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with contextlib.ExitStack() as stack:
        parent = os.open("/", flags)
        stack.callback(os.close, parent)
        directories = []
        for index, part in enumerate(parts[:-1]):
            try:
                if part:
                    parent = os.open(part, flags, dir_fd=parent)
                    stack.callback(os.close, parent)
            except OSError:
                raise ancestor_changed(index, phase, ("topology",)) from None
            sticky = index < len(parts) - 2
            directories.append((parent, sticky, directory_security(
                parent, sticky=sticky, depth=index, phase=phase,
            )))
        yield parent, directories


@contextlib.contextmanager
def source_file(raw, *, capture=None, expected=None):
    """Stable ancestry security/topology; leaf full security stays exact."""
    with source_walk(raw) as (parent, directories), contextlib.ExitStack() as stack:
        snapshots = [value for _, _, value in directories]
        if expected is not None:
            compare_ancestors(expected, snapshots, "expected")
        if capture is not None:
            capture.extend(snapshots)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        fd = os.open(raw.split("/")[-1], flags, dir_fd=parent)
        stack.callback(os.close, fd)
        leaf = security(fd)
        try:
            yield fd
        finally:
            current = [directory_security(parent, sticky=sticky, depth=depth, phase="pinned")
                       for depth, (parent, sticky, _) in enumerate(directories)]
            compare_ancestors(snapshots, current, "pinned")
            with source_walk(raw, phase="rewalk") as (again, fresh):
                compare_ancestors(snapshots, [value for _, _, value in fresh], "rewalk")
                check = os.open(raw.split("/")[-1], flags, dir_fd=again)
                try:
                    if security(fd) != leaf or security(check) != leaf:
                        raise RunError("Image import source changed during read; fields=identity,security")
                finally:
                    os.close(check)


def descriptor(fd):
    """Explicit read-only format and inherited FD; no original-path reopen."""
    value = json.loads(command([
        "qemu-img", "info", "-f", "qcow2", "--output=json", "/proc/self/fd/" + str(fd),
    ], pass_fds=(fd,)))
    specific = value.get("format-specific", {}) if type(value) is dict else {}
    data = specific.get("data", {}) if type(specific) is dict else None
    if (
        type(value) is not dict or type(data) is not dict or value.get("format") != "qcow2"
        or value.get("backing-filename") or value.get("full-backing-filename")
        or "data-file" in value or "data-file" in data
        or value.get("encrypted") or "encrypt" in data or "encryption" in data
    ):
        raise RunError("Image import requires standalone unencrypted qcow2 without external data")
    command(["qemu-img", "check", "-f", "qcow2", "/proc/self/fd/" + str(fd)], pass_fds=(fd,))


def bounded_digest(fd, size, *, target=None):
    """Exactly captured size + one EOF check: never chase a growing source."""
    result = hashlib.sha256()
    remaining = size
    while remaining:
        block = os.read(fd, min(1024 * 1024, remaining))
        if not block:
            raise RunError("Image import input truncated")
        remaining -= len(block)
        result.update(block)
        if target is not None:
            view = memoryview(block)
            while view:
                count = os.write(target, view)
                if count <= 0:
                    raise RunError("Image import copy made no progress")
                view = view[count:]
    if os.read(fd, 1):
        raise RunError("Image import input grew")
    return result.hexdigest()


def validate(binding):
    if type(binding) is not dict or set(binding) != {"key", "recipe", "sources"}:
        raise RunError("Invalid image import binding")
    recipe = binding["recipe"]
    sources = binding["sources"]
    if (
        type(recipe) is not dict
        or set(recipe) != {"revision", "source_identity_protocol", "sharing_policy", "label_policy", "path", "size", "sha256"}
        or recipe["revision"] != RECIPE or recipe["source_identity_protocol"] != SOURCE_PROTOCOL
        or recipe["sharing_policy"] != SHARING_POLICY
        or recipe["label_policy"] != "targeted-enforcing-copied-base-oneway-v1"
        or type(sources) is not dict or set(sources) != {"image"}
    ):
        raise RunError("Invalid image import recipe")
    source = sources["image"]
    if (
        type(source) is not dict or set(source) != {"path", "raw", "sha256", "security", "ancestors"}
        or type(recipe["path"]) is not str or not Path(recipe["path"]).is_absolute()
        or "\0" in recipe["path"] or recipe["path"].startswith("//")
        or str(Path(recipe["path"])) != recipe["path"] or ".." in Path(recipe["path"]).parts
        or source["path"] != recipe["path"] or source["sha256"] != recipe["sha256"]
        or type(source["raw"]) is not str or not source["raw"].startswith("/") or "\0" in source["raw"]
        or type(recipe["size"]) is not int or recipe["size"] <= 0
        or type(recipe["sha256"]) is not str or len(recipe["sha256"]) != 64
        or any(char not in "0123456789abcdef" for char in recipe["sha256"])
        or type(source["security"]) is not dict
        or set(source["security"]) != {"identity", "uid", "gid", "mode", "links", "label", "acl", "filesystem"}
        or type(source["ancestors"]) is not list or not 1 <= len(source["ancestors"]) <= 256
    ):
        raise RunError("Invalid image import source evidence")
    captured = source["security"]
    if (
        type(captured["identity"]) is not list or len(captured["identity"]) != 5
        or any(type(value) is not int for value in captured["identity"])
        or captured["identity"][0] < 0 or captured["identity"][1] <= 0
        or captured["identity"][2] != recipe["size"]
        or any(type(captured[key]) is not int or captured[key] < 0 for key in ("uid", "gid", "mode", "links"))
        or captured["links"] != 1 or captured["mode"] & 0o022 or captured["mode"] > 0o7777
        or captured["mode"] & 0o444 != 0o444
        or captured["acl"] != "absent" or captured["filesystem"] not in LOCAL_POSIX
        or (
            type(captured["label"]) is not str or not captured["label"]
            or len(captured["label"]) > 8192 or len(captured["label"]) % 2
            or any(char not in "0123456789abcdef" for char in captured["label"])
        )
        or binding["key"] != hashlib.sha256(json.dumps(recipe, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    ):
        raise RunError("Invalid image import identity/key")
    for index, ancestor in enumerate(source["ancestors"]):
        if (
            type(ancestor) is not dict
            or set(ancestor) != {"identity", "uid", "gid", "mode", "ctime", "acl", "filesystem"}
            or type(ancestor["identity"]) is not list or len(ancestor["identity"]) != 2
            or any(type(value) is not int or value < 0 for value in ancestor["identity"])
            or ancestor["identity"][1] <= 0
            or any(type(ancestor[key]) is not int or ancestor[key] < 0 for key in ("uid", "gid", "mode", "ctime"))
            or ancestor["mode"] > 0o7777 or ancestor["mode"] & 0o111 != 0o111
            or (ancestor["mode"] & 0o022 and not (
                index < len(source["ancestors"]) - 1 and ancestor["uid"] == 0 and ancestor["mode"] & stat.S_ISVTX
            ))
            or ancestor["acl"] != "absent" or ancestor["filesystem"] not in LOCAL_POSIX
        ):
            raise RunError("Invalid image import ancestor sharing evidence")
    return source


def bind(path, raw):
    """Fresh full input hash before allocation, never modify original metadata."""
    ancestors = []
    with source_file(raw, capture=ancestors) as fd:
        before = security(fd)
        canonical = str(Path(raw).resolve(strict=True))
        if canonical != str(path):
            raise RunError("Image import raw head differs from selected normalized source")
        descriptor(fd)
        # Probes must not disturb where the bounded content read begins.
        os.lseek(fd, 0, os.SEEK_SET)
        sha = bounded_digest(fd, before["identity"][2])
        if security(fd) != before:
            raise RunError("Image import source changed during qualification")
    with source_file(raw, expected=ancestors) as fd:
        if security(fd) != before or str(Path(raw).resolve(strict=True)) != canonical:
            raise RunError("Image import source pathname changed")
    source = {"path": canonical, "raw": raw, "sha256": sha, "security": before, "ancestors": ancestors}
    recipe = {"revision": RECIPE, "source_identity_protocol": SOURCE_PROTOCOL,
              "sharing_policy": SHARING_POLICY,
              "label_policy": "targeted-enforcing-copied-base-oneway-v1",
              "path": canonical, "size": before["identity"][2], "sha256": sha}
    result = {"recipe": recipe, "sources": {"image": source},
              "key": hashlib.sha256(json.dumps(recipe, sort_keys=True, separators=(",", ":")).encode()).hexdigest()}
    validate(result)
    return result


def verify_sources(binding):
    source = validate(binding)
    with source_file(source["raw"], expected=source["ancestors"]) as fd:
        if security(fd) != source["security"] or str(Path(source["raw"]).resolve(strict=True)) != source["path"]:
            raise RunError("Image import source identity/security changed before resolution")


def copy_bound(binding, target):
    """Copy only selected bytes, with strict original FD/path guards."""
    source = validate(binding)
    verify_sources(binding)
    with source_file(source["raw"], expected=source["ancestors"]) as fd:
        if security(fd) != source["security"]:
            raise RunError("Image import source changed before copy")
        copied = bounded_digest(fd, binding["recipe"]["size"], target=target)
        if copied != source["sha256"] or security(fd) != source["security"]:
            raise RunError("Image import copied bytes/source changed")
    verify_sources(binding)


def destination_fingerprint(path, size):
    """Independently read exactly the sealed destination size, without retries."""
    def checked(fd):
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o444 or info.st_size != size
        ):
            raise RunError("Image import destination security/size changed")
        base_cache.require_label(fd)
        return base_cache.identity(info), os.getxattr(fd, "security.selinux")
    with base_cache.source_file(path) as fd:
        before = checked(fd)
        sha = bounded_digest(fd, size)
        if checked(fd) != before:
            raise RunError("Image import destination changed while hashing")
    with base_cache.source_file(path) as fd:
        if checked(fd) != before:
            raise RunError("Image import destination pathname changed")
    return {"path": str(path), "identity": before[0][:4], "sha256": sha}


def resolve(platform, raw, cache):
    selected = Path(platform["image_path"])
    if (
        selected.parent == cache.storage.root and re.fullmatch(r"itr-[a-f0-9]{32}\.qcow2", selected.name)
    ) or selected.is_relative_to(cache.root):
        raise RunError("Image import input cannot export private overlays or recursively adopt cache entries")
    binding = bind(platform["image_path"], raw)
    with cache.acquire(binding, lambda: None):
        image = cache.lookup(binding)
        if image is None:
            image = cache.publish(binding, Path(platform["image_path"]))
        verify_sources(binding)  # Last original-input check, at resolution boundary.
    # From this point on, the immutable copy is the generation's authority.
    return {"binding": binding, "path": str(image)}


def validate_resolved(record, storage):
    if type(record) is not dict or set(record) != {"binding", "path"}:
        raise RunError("Invalid resolved image import")
    validate(record["binding"])
    if record["path"] != str(storage.root / "managed-base-cache" / record["binding"]["key"] / "base.qcow2"):
        raise RunError("Resolved image import path differs from immutable publication")


def public_binding(binding):
    """Publish no original input path, UID, raw spelling or security metadata."""
    validate(binding)
    recipe = dict(binding["recipe"])
    path = recipe.pop("path")
    recipe["path_sha256"] = hashlib.sha256(path.encode()).hexdigest()
    return {"key": binding["key"], "recipe": recipe}
