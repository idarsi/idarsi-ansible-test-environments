"""Shareable synthetic image data only; never operator input or private state."""

import contextlib
import os
import shutil
import stat
import tempfile
from pathlib import Path


def _remove_dummy_data(root: Path, identity, parent_identity) -> None:
    """Remove one identity-bound dummy tree, including its owned sealed dirs.

    Only owner-write on owned 0555/0500 directories may be restored. Files and
    symlink targets are never chmodded. Mounted fixture subtrees are unsupported;
    device checks do not detect same-device bind mounts. This is cooperative
    cleanup, not isolation against malicious code running as this UID.
    """
    try:
        info = root.lstat()
    except FileNotFoundError:
        return

    def qualified(info, expected):
        return (
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and identity is not None
            and info.st_dev == identity[0]
            and (info.st_dev, info.st_ino) == expected
            and (
                stat.S_IMODE(info.st_mode) in (0o555, 0o500)
                or info.st_mode & 0o700 == 0o700
            )
        )

    if not qualified(info, identity):
        raise RuntimeError("Synthetic data root replaced or unsafe; cleanup refused")
    if not shutil.rmtree.avoids_symlink_attacks:
        raise RuntimeError("Synthetic data cleanup requires symlink-resistant rmtree")

    def parent_qualified(info):
        sticky = (
            root.parent == Path("/tmp")
            and info.st_uid == 0
            and info.st_mode & stat.S_ISVTX
        )
        return (
            (info.st_dev, info.st_ino, info.st_uid, info.st_gid) == parent_identity
            and stat.S_ISDIR(info.st_mode)
            and info.st_mode & 0o111 == 0o111
            and not (info.st_mode & 0o022 and not sticky)
        )

    def verify_parent():
        if root.parent.resolve(strict=True) != root.parent or not parent_qualified(
            root.parent.lstat()
        ):
            raise RuntimeError("Synthetic data parent changed; cleanup refused")

    verify_parent()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with contextlib.ExitStack() as stack:
        parent_fd = os.open(
            root.parent, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
        stack.callback(os.close, parent_fd)
        if not parent_qualified(os.fstat(parent_fd)):
            raise RuntimeError("Synthetic data parent changed; cleanup refused")
        pinned = []

        def verify(fd, parent, name, expected):
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            actual = os.fstat(fd)
            if (
                not qualified(actual, expected)
                or not qualified(named, expected)
                or actual.st_mode != named.st_mode
            ):
                raise RuntimeError("Synthetic data directory changed; cleanup refused")
            return actual

        def pin(parent, name, expected):
            fd = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            verify(fd, parent, name, expected)
            pinned.append((fd, parent, name, expected))
            for entry in os.listdir(fd):
                child = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISDIR(child.st_mode):
                    child_identity = (child.st_dev, child.st_ino)
                    if not qualified(child, child_identity):
                        raise RuntimeError(
                            "Unsafe synthetic directory; cleanup refused"
                        )
                    pin(fd, entry, child_identity)
                elif not (stat.S_ISREG(child.st_mode) or stat.S_ISLNK(child.st_mode)):
                    raise RuntimeError("Unknown synthetic entry; cleanup refused")

        # Qualify the whole small fixture tree before restoring any permission.
        pin(parent_fd, root.name, identity)
        for fd, parent, name, expected in pinned:
            verify_parent()
            if not qualified(root.lstat(), identity):
                raise RuntimeError("Synthetic data root replaced; cleanup refused")
            for entry in pinned:
                verify(*entry)
            info = verify(fd, parent, name, expected)
            if not info.st_mode & stat.S_IWUSR:
                os.fchmod(fd, stat.S_IMODE(info.st_mode) | stat.S_IWUSR)
                verify(fd, parent, name, expected)
        for entry in pinned:
            verify(*entry)
        verify_parent()
        if not qualified(root.lstat(), identity):
            raise RuntimeError("Synthetic data root replaced; cleanup refused")
        # Python 3.9 has no rmtree(dir_fd=...). The original canonical path is
        # qualified again above; symlink-resistant rmtree pins its own root.
        shutil.rmtree(root)


def dummy_data_directory(case, *, parent=None) -> Path:
    """Create one new empty owned 0755 dummy-data root, without parent repair.

    TEST_DATA_PARENT is test-harness configuration, not a production override.
    Allocators, logs, keys and other private state belong in a separate private
    TemporaryDirectory. Every real ancestor must already be safely searchable.
    """
    if parent is None:
        parent = os.environ.get("TEST_DATA_PARENT", "/tmp")
    raw_parent = os.fspath(parent)
    parent = Path(parent)
    if (
        raw_parent != str(parent)
        or not parent.is_absolute()
        or parent.resolve(strict=True) != parent
    ):
        raise ValueError("Synthetic data parent must be an existing canonical path")
    for path in reversed((parent, *parent.parents)):
        info = path.lstat()
        sticky = (
            path == Path("/tmp") and info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        )
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid not in (0, os.geteuid())
            or info.st_mode & 0o111 != 0o111
            or (info.st_mode & 0o022 and not sticky)
        ):
            raise ValueError("Synthetic data parent ancestry is not shareable")
    info = parent.lstat()
    parent_identity = (info.st_dev, info.st_ino, info.st_uid, info.st_gid)
    # No TemporaryDirectory finalizer may later remove a replacement pathname.
    root = Path(tempfile.mkdtemp(dir=parent, prefix="idarsi-synthetic-data-"))
    identity = None

    def unchanged(info):
        return (
            stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid()
            and (info.st_dev, info.st_ino) == identity
        )

    def cleanup():
        _remove_dummy_data(root, identity, parent_identity)

    case.addCleanup(cleanup)  # Immediately, before qualification or descriptor open.
    info = root.lstat()
    identity = (info.st_dev, info.st_ino)
    if not unchanged(info) or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("Synthetic data root must be newly created, owned and private")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not unchanged(os.fstat(fd)) or not unchanged(root.lstat()):
            raise ValueError("Synthetic data root identity changed")
        if os.listdir(fd):
            raise ValueError(
                "Synthetic data root must be newly created, owned and empty"
            )
        os.fchmod(fd, 0o755)  # Only the pinned, new, empty, fixture-owned directory.
        if not unchanged(root.lstat()):
            raise ValueError("Synthetic data root identity changed")
    finally:
        os.close(fd)
    return root
