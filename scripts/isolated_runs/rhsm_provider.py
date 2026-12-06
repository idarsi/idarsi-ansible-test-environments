"""Private-file RHSM credential boundary; never format input in diagnostics."""

import json
import os
import stat
import sys
from pathlib import Path

from .state import RunError

ENABLED = "IDARSI_TEST_RHSM_ENABLED"
REFERENCE = "IDARSI_TEST_RHSM_CREDENTIAL_FILE"
UNSAFE_ALIASES = frozenset(
    {
        "RHSM_KEY",
        "RHSM_ACTIVATION_KEY",
        "RHSM_PASSWORD",
        "IDARSI_TEST_RHSM_ORG_ID",
        "IDARSI_TEST_RHSM_ACTIVATION_KEY",
        "IDARSI_TEST_RHSM_USERNAME",
        "IDARSI_TEST_RHSM_PASSWORD",
    }
)
LIMIT = 16384
PREFLIGHT_PROTOCOL = "rhsm-credential-preflight:v1"


def absolute_reference(reference):
    """Reject POSIX double-root and traversal aliases before containment checks."""
    raw = os.fspath(reference)
    if not isinstance(raw, str) or raw.startswith("//") or "\x00" in raw:
        raise ValueError
    path = Path(raw)
    if path.anchor != "/" or ".." in path.parts or path == Path("/"):
        raise ValueError
    return path


def guard(environment):
    """Validate names before Molecule can capture/interpolate the environment."""
    if any(
        name in UNSAFE_ALIASES
        or (name.startswith("IDARSI_TEST_RHSM_") and name not in (ENABLED, REFERENCE))
        for name in environment
    ):
        raise RunError("RHSM unsafe or unsupported environment")
    if environment.get(ENABLED, "0") not in ("0", "1"):
        raise RunError("RHSM invalid enable switch")
    reference = environment.get(REFERENCE)
    if reference is not None:
        try:
            absolute_reference(reference)
        except (ValueError, TypeError):
            raise RunError("RHSM invalid private-file reference") from None
    return environment.get(ENABLED, "0") == "1"


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate")
        result[key] = value
    return result


def checked_directory(descriptor):
    """Validate a pinned ancestor; callers choose their private-leaf policy."""
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.getuid()):
        raise ValueError
    if info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX):
        raise ValueError
    try:
        os.stat(".git", dir_fd=descriptor, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        raise ValueError
    bare_markers = 0
    for marker in ("HEAD", "objects", "refs"):
        try:
            os.stat(marker, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            bare_markers += 1
    if bare_markers == 3:
        raise ValueError
    return info


def canonical_exclusion(root):
    """Resolve existing root ancestors strictly; permit only an unambiguous missing suffix."""
    path = Path(root)
    if not path.is_absolute():
        raise ValueError
    suffix = []
    while True:
        try:
            resolved = path.resolve(strict=True)
            if not stat.S_ISDIR(resolved.stat().st_mode):
                raise ValueError
            return resolved.joinpath(*reversed(suffix))
        except FileNotFoundError:
            # A dangling symlink is not a prospective missing directory.
            if path.is_symlink() or path.name in ("", ".", ".."):
                raise ValueError
            suffix.append(path.name)
            path = path.parent


def credential_preflight(reference, helper_root, store_root):
    """Metadata-only shared-root policy, not universal safety or registration readiness."""
    if os.getuid() != os.geteuid():
        raise ValueError
    path = absolute_reference(reference)
    forbidden = [canonical_exclusion(root) for root in (helper_root, store_root)]
    if any(path == root or root in path.parents for root in forbidden):
        return "refused"
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    private_anchor = False
    try:
        checked_directory(descriptor)
        for component in path.parts[1:-1]:
            try:
                info = os.stat(component, dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                # The writer may create the missing private directory suffix;
                # this probe does not create it or predict its eventual modes.
                return "allowed"
            if not stat.S_ISDIR(info.st_mode):
                return "refused"
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=descriptor,
            )
            os.close(descriptor)
            descriptor = child
            info = checked_directory(descriptor)
            if info.st_mode & 0o022:
                private_anchor = False
            elif info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700:
                private_anchor = True
        if not private_anchor:
            return "refused"
        try:
            info = os.stat(path.name, dir_fd=descriptor, follow_symlinks=False)
        except FileNotFoundError:
            return "allowed"
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size > LIMIT
        ):
            return "refused"
        return "allowed"
    finally:
        os.close(descriptor)


def preflight_main(arguments):
    """One bounded, fixed-schema response, including malformed invocation failures."""
    status = "refused"
    try:
        if len(arguments) == 2 and arguments[0] == "--credential-file":
            # Validate before passwd lookup or root resolution.
            absolute_reference(arguments[1])
            if os.getuid() != os.geteuid():
                raise ValueError
            from .backends import REPO
            from .state import Store

            status = credential_preflight(arguments[1], REPO, Store.default_root())
    except (ValueError, TypeError):
        status = "refused"
    except BaseException:  # noqa: BLE001 - standalone boundary must not echo paths or errors
        status = "unavailable"
    try:
        sys.stdout.write(
            json.dumps({"protocol": PREFLIGHT_PROTOCOL, "status": status}) + "\n"
        )
    except BaseException:  # noqa: BLE001 - even a failed output sink must not emit exception details
        return 1
    return 0 if status == "allowed" else 1


def read_credentials(reference, excluded=()):
    """Read fresh via directory FDs, refusing symlinks, Git and artifact roots."""
    try:
        if os.getuid() != os.geteuid():
            raise ValueError
        path = absolute_reference(reference)
        forbidden = [absolute_reference(value).resolve() for value in excluded]
        if any(path == root or root in path.parents for root in forbidden):
            raise ValueError
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
        private_anchor = False
        try:
            for component in path.parts[1:-1]:
                child = os.open(
                    component,
                    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                    dir_fd=descriptor,
                )
                os.close(descriptor)
                descriptor = child
                info = checked_directory(descriptor)
                if info.st_mode & 0o022:
                    private_anchor = False
                elif info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700:
                    private_anchor = True
            if not private_anchor:
                raise ValueError
            fd = os.open(
                path.name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=descriptor,
            )
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1
                    or info.st_size > LIMIT
                ):
                    raise ValueError
                raw = stream.read(LIMIT + 1)
                if len(raw) > LIMIT:
                    raise ValueError
        finally:
            os.close(descriptor)
        value = json.loads(raw, object_pairs_hook=unique_object)
        if (
            type(value) is not dict
            or set(value) != {"schema", "org_id", "activation_key"}
            or value["schema"] != "idarsi.rhsm-credentials/v1"
            or type(value["org_id"]) is not str
            or not value["org_id"]
            or len(value["org_id"]) > 64
            or not value["org_id"].isascii()
            or not value["org_id"].isdecimal()
            or type(value["activation_key"]) is not str
            or not value["activation_key"]
            or len(value["activation_key"]) > 1024
            or not value["activation_key"].isprintable()
            or not value["activation_key"].strip()
            or len(value["activation_key"].encode("utf-8")) > 4096
        ):
            raise ValueError
        return value
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
        raise RunError("RHSM private-file provider refused") from None
