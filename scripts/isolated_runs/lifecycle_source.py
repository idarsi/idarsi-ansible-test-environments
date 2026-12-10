"""V2 selected-source verification; never import a path named by a request."""

import hashlib
import os
from pathlib import Path
import stat

from . import lifecycle_contract as c
from .base_cache import source_file
from .state import RunError

ENDPOINTS = ("scripts/test-run", "scripts/scenario-context")


def source_names(installation: Path) -> list:
    """Capture ALL current isolated-run modules, without changing V1 profiles."""
    installation = Path(installation)
    if str(installation.resolve(strict=True)) != str(installation):
        c.fail("source_changed")
    for ancestor in (installation, *installation.parents):
        info = ancestor.lstat()
        sticky = (
            ancestor != installation
            and info.st_uid == 0
            and info.st_mode & stat.S_ISVTX
        )
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (0, os.getuid())
            or info.st_mode & 0o022
            and not sticky
        ):
            c.fail("source_changed")
    for name in ("scripts", "scripts/isolated_runs", "molecule", "molecule/managed"):
        info = (installation / name).lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o022
        ):
            c.fail("source_changed")
    result = list(ENDPOINTS)
    result.extend(
        str(path.relative_to(installation))
        for path in (installation / "scripts").iterdir()
        if path.is_file()
    )
    result.extend(
        str(path.relative_to(installation))
        for path in (installation / "scripts/isolated_runs").glob("*.py")
    )
    result.extend(
        str(path.relative_to(installation))
        for path in (installation / "molecule/managed").glob("*.yml")
    )
    result = sorted(set(result))
    if len(result) > 256 or len(result) < 3:
        c.fail("source_changed")
    return result


def manifest(installation: Path) -> dict:
    """Read-only stable bounded inventory of a caller-selected approved root.

    This is a digest operation, not approval of an arbitrary installation.
    The frontend must validate its independently configured root/controller
    before starting Python; a declaration is never used to choose this root.
    """
    result = {}
    try:
        for name in source_names(installation):
            with source_file(Path(installation) / name) as fd:
                before = os.fstat(fd)
                if (
                    before.st_uid != os.getuid()
                    or before.st_nlink != 1
                    or stat.S_IMODE(before.st_mode) & 0o022
                    or before.st_size > 2 * 1024 * 1024
                ):
                    c.fail("source_changed")
                digest = hashlib.sha256()
                count = 0
                while True:
                    block = os.read(fd, 65536)
                    if not block:
                        break
                    count += len(block)
                    if count > 2 * 1024 * 1024:
                        c.fail("source_changed")
                    digest.update(block)
                after = os.fstat(fd)
                fields = (
                    "st_dev",
                    "st_ino",
                    "st_size",
                    "st_mtime_ns",
                    "st_ctime_ns",
                    "st_mode",
                    "st_uid",
                    "st_nlink",
                )
                if any(
                    getattr(before, field) != getattr(after, field) for field in fields
                ):
                    c.fail("source_changed")
                with source_file(Path(installation) / name) as current:
                    now = os.fstat(current)
                    if any(
                        getattr(before, field) != getattr(now, field)
                        for field in fields
                    ):
                        c.fail("source_changed")
                result[name] = digest.hexdigest()
        if source_names(installation) != sorted(result):
            c.fail("source_changed")
        return result
    except (RunError, OSError, ValueError, TypeError) as exc:
        raise c.LifecycleError("source_changed") from exc


def verify(installation: Path, approved_manifest: dict) -> dict:
    """Approval is passed independently from settings, not loaded from a slot."""
    if (
        type(approved_manifest) is not dict
        or manifest(installation) != approved_manifest
    ):
        c.fail("source_changed")
    return {
        "installation": str(installation),
        "manifest_digest": c.digest(approved_manifest),
        "snapshot_digest": c.digest(
            {"schema": "idarsi.lifecycle-source/v2", "files": approved_manifest}
        ),
    }
