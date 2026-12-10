"""Bounded local journal identity proof; never accepts caller-supplied receipts."""

import json
import os
import re
import selectors
import stat
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from .state import RunError

_BOOT_SECONDS = 15
_BOOT_STDOUT_BYTES = 134217728
_BOOT_RECORDS = 262144
_BOOT_RECORD_BYTES = 8192
_BOOT_STDERR_BYTES = 8192
_BOOT_READ_BYTES = 4096
_BOOT_CLEANUP_SECONDS = 1


def _prove_journal_boot(
    executable: Path,
    files: list[Path],
    boot_hex: str,
    machine_hex: str,
) -> None:
    """Prove every selected boot record using bounded, complete metadata output."""

    def refuse():
        raise RunError("historical_host_identity_unproven") from None

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                refuse()
            result[key] = value
        return result

    def invalid_constant(value):
        refuse()

    def validate(line):
        try:
            record = json.loads(
                line.decode("utf-8", errors="strict"),
                object_pairs_hook=unique_object,
                parse_constant=invalid_constant,
            )
        except (ValueError, RecursionError):
            refuse()
        required = {
            "_BOOT_ID",
            "_MACHINE_ID",
            "__CURSOR",
            "__REALTIME_TIMESTAMP",
            "__MONOTONIC_TIMESTAMP",
        }
        sequence = {"__SEQNUM", "__SEQNUM_ID"}
        if not isinstance(record, dict) or set(record) not in (
            required,
            required | sequence,
        ):
            refuse()
        if any(not isinstance(value, str) for value in record.values()):
            refuse()
        for key, expected in (("_BOOT_ID", boot_hex), ("_MACHINE_ID", machine_hex)):
            if (
                not re.fullmatch(r"[0-9a-f]{32}", record[key])
                or record[key] != expected
            ):
                refuse()
        if not re.fullmatch(r"[\x20-\x7e]{1,8192}", record["__CURSOR"]):
            refuse()
        for key in ("__REALTIME_TIMESTAMP", "__MONOTONIC_TIMESTAMP"):
            value = record[key]
            if (
                not re.fullmatch(r"[0-9]{1,20}", value)
                or int(value) > 18446744073709551615
            ):
                refuse()
        if "__SEQNUM" in record:
            # Transport addressing only; neither identity authority nor ordering proof.
            value = record["__SEQNUM"]
            if (
                not re.fullmatch(r"(?:0|[1-9][0-9]{0,19})", value)
                or int(value) > 18446744073709551615
            ):
                refuse()
            if not re.fullmatch(r"[0-9a-f]{32}", record["__SEQNUM_ID"]):
                refuse()

    argv = [
        str(executable),
        *[arg for path in files for arg in ("--file", str(path))],
        "--quiet",
        "--no-pager",
        "--output=json",
        "--output-fields=_BOOT_ID,_MACHINE_ID",
        "_BOOT_ID=" + boot_hex,
    ]
    deadline = time.monotonic() + _BOOT_SECONDS
    child = None
    active_error = None
    try:
        child = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
        )
        with selectors.DefaultSelector() as selector:
            for pipe in (child.stdout, child.stderr):
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ)
            pending = bytearray()
            stdout_bytes = stderr_bytes = records = 0
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    refuse()
                for key, _ in selector.select(remaining):
                    if time.monotonic() >= deadline:
                        refuse()
                    try:
                        chunk = os.read(key.fd, _BOOT_READ_BYTES)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    if key.fileobj is child.stderr:
                        stderr_bytes += len(chunk)
                        if stderr_bytes > _BOOT_STDERR_BYTES:
                            refuse()
                        continue
                    stdout_bytes += len(chunk)
                    if stdout_bytes > _BOOT_STDOUT_BYTES:
                        refuse()
                    pending.extend(chunk)
                    while b"\n" in pending:
                        end = pending.index(b"\n") + 1
                        records += 1
                        # Work limits precede UTF-8/JSON decoding, including LF.
                        if records > _BOOT_RECORDS or end > _BOOT_RECORD_BYTES:
                            refuse()
                        validate(bytes(pending[: end - 1]))
                        del pending[:end]
                        if time.monotonic() >= deadline:
                            refuse()
                    if len(pending) >= _BOOT_RECORD_BYTES:
                        refuse()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                refuse()
            code = child.wait(timeout=remaining)
            if time.monotonic() >= deadline or code or pending or not records:
                refuse()
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RunError("historical_host_identity_unproven") from None
    except BaseException as exc:
        # Track only an exception propagating from this call, then re-raise it.
        active_error = exc
        raise
    finally:
        # Also runs on cancellation. Never use Popen.__exit__'s unbounded wait.
        if child is not None:
            try:
                try:
                    if child.poll() is None:
                        child.kill()
                finally:
                    try:
                        for pipe in (child.stdout, child.stderr):
                            if pipe is not None:
                                pipe.close()
                    finally:
                        child.wait(timeout=_BOOT_CLEANUP_SECONDS)
            except (OSError, ValueError, subprocess.SubprocessError):
                if active_error is not None and not isinstance(active_error, Exception):
                    # Preserve cancellation and expose only a sanitized cleanup cause.
                    raise active_error from RunError(
                        "historical_host_identity_unproven"
                    )
                raise RunError("historical_host_identity_unproven") from None


def canonical_uuid(value: str) -> str:
    """Reject aliases, non-strings and noncanonical UUID spellings."""
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise RunError("invalid_identity")
    return value


def trusted_root_path(path: Path, directory: bool = False):
    """Require an absolute, unsubstituted, root-controlled local metadata path."""
    if not path.is_absolute():
        raise RunError("historical_host_identity_unproven")
    for item in reversed((path, *path.parents)):
        info = item.lstat()
        if (
            info.st_uid != 0
            or info.st_mode & 0o022
            or stat.S_ISLNK(info.st_mode)
            or (item != path and not stat.S_ISDIR(info.st_mode))
        ):
            raise RunError("historical_host_identity_unproven")
    info = path.lstat()
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise RunError("historical_host_identity_unproven")
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise RunError("historical_host_identity_unproven")
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def journal_command(argv: list) -> str:
    """Bound metadata output and time; never request journal MESSAGE fields."""
    with (
        tempfile.TemporaryFile() as output,
        subprocess.Popen(
            argv,
            stdout=output,
            stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
        ) as child,
    ):
        try:
            child.wait(timeout=15)
        except subprocess.TimeoutExpired as exc:
            child.kill()
            child.wait()
            raise RunError("historical_host_identity_unproven") from exc
        if child.returncode or output.tell() > 8192:
            raise RunError("historical_host_identity_unproven")
        output.seek(0)
        return output.read(8193).decode("utf-8", errors="strict")


def machine_identity() -> str:
    """Measure the current root-controlled machine identity, not manifest history."""
    path = Path("/etc/machine-id")
    stamp = trusted_root_path(path)
    value = path.read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{32}", value) or trusted_root_path(path) != stamp:
        raise RunError("historical_host_identity_unproven")
    return value


def boot_fence(workers: list, current_boot: str) -> dict:
    """Match every historical boot to local root-controlled journal machine ID."""
    canonical_uuid(current_boot)
    old_boots = sorted({canonical_uuid(worker["boot"]) for worker in workers})
    if not old_boots:
        raise RunError("historical_host_identity_unproven")
    if current_boot in old_boots:
        raise RunError("same_boot_not_fenced")
    machine_path = Path("/etc/machine-id")
    machine_stamp = trusted_root_path(machine_path)
    machine = machine_path.read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{32}", machine):
        raise RunError("historical_host_identity_unproven")
    executable = Path("/usr/bin/journalctl")
    executable_stamp = trusted_root_path(executable)
    directory = Path("/var/log/journal") / machine
    directory_stamp = trusted_root_path(directory, directory=True)
    # No journal traversal outside the current machine's persistent local store.
    files = sorted(directory.glob("system*.journal"))
    if not files or len(files) > 256:
        raise RunError("historical_host_identity_unproven")
    stamps = {path: trusted_root_path(path) for path in files}
    selectors = [argument for path in files for argument in ("--file", str(path))]
    # --verify validates the actual selected journal files, not an unrelated source.
    with subprocess.Popen(
        [str(executable), *selectors, "--verify"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
    ) as child:
        try:
            code = child.wait(timeout=30)
        except subprocess.TimeoutExpired as exc:
            child.kill()
            child.wait()
            raise RunError("historical_host_identity_unproven") from exc
        if code:
            raise RunError("historical_host_identity_unproven")
    for boot in old_boots:
        _prove_journal_boot(executable, files, boot.replace("-", ""), machine)
    if (
        trusted_root_path(machine_path) != machine_stamp
        or trusted_root_path(executable) != executable_stamp
        or trusted_root_path(directory, directory=True) != directory_stamp
        or any(trusted_root_path(path) != stamp for path, stamp in stamps.items())
    ):
        raise RunError("historical_host_identity_unproven")
    return {"route": "host-boot", "current_boot": current_boot, "old_boots": old_boots}
