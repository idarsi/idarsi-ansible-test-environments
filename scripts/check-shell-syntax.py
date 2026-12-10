"""Syntax-check tracked Bash files without executing their bodies."""

import os
import re
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASH_SHEBANG = re.compile(
    rb"^#![ \t]*/(?:usr/)?bin/(?:bash|env[ \t]+(?:-S[ \t]+)?bash)(?:[ \t\r\n]|$)"
)


def regular_file(root, name):
    """Reject escaping paths and skip links before opening any file."""
    relative = Path(name)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise ValueError(f"Unsafe tracked path: {name!r}")
    path = root
    for index, part in enumerate(relative.parts):
        path = path / part
        mode = path.lstat().st_mode
        if stat.S_ISLNK(mode):
            return None
        if index < len(relative.parts) - 1 and not stat.S_ISDIR(mode):
            raise ValueError(f"Non-directory tracked ancestor: {name!r}")
    return path if stat.S_ISREG(mode) else None


def check(root):
    """Use the working contents of Git's tracked regular files only."""
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith("GIT_") and key != "BASH_ENV"
    }
    result = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=root,
        env=environment,
        check=True,
        stdout=subprocess.PIPE,
        timeout=30,
    )
    if result.stdout and not result.stdout.endswith(b"\0"):
        raise ValueError("Invalid NUL-delimited Git file list")
    scripts = []
    for name in result.stdout.split(b"\0")[:-1]:
        path = regular_file(root, os.fsdecode(name))
        if path is None:
            continue
        if path.suffix != ".sh":
            with path.open("rb") as stream:
                if not BASH_SHEBANG.match(stream.readline(256)):
                    continue
        scripts.append(path)
    if not scripts:
        raise ValueError("No tracked Bash scripts selected")
    for path in scripts:
        subprocess.run(
            ["bash", "-n", str(path)],
            cwd=root,
            env=environment,
            check=True,
            stdin=subprocess.DEVNULL,
            timeout=30,
        )
    print(f"Checked {len(scripts)} tracked Bash scripts (syntax only).")


def main():
    try:
        check(ROOT)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"Bash syntax check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
