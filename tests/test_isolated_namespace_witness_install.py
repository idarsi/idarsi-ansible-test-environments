"""Execute only the shipped literal bootstrap against private injected test paths.

Ownership/chown are mocked; no root, sudo, system destinations or helper
execution. Production has only a source-data argument, never a target override.
"""

import ast
import contextlib
import hashlib
import io
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]


def bootstrap():
    text = (ROOT / "scripts/install-namespace-witness").read_text()
    return text.split("<<'PY'\n", 1)[1].rsplit("\nPY\n", 1)[0]


class FixtureOS:
    """Local literal-bootstrap OS view; never replace the process's os module."""

    def __init__(self, case):
        self.case = case
        self.ancestors = frozenset(case.root.parents)
        self.descriptors = {}

    def __getattr__(self, name):
        return getattr(os, name)

    def _facts(self, info, path):
        if path is None or not (
            path in self.ancestors or path == self.case.root or path.is_relative_to(self.case.root)
        ):
            return info
        values = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
        values.update(st_uid=0, st_gid=0)
        if path in self.ancestors:
            # Enumerated synthetic protected-prefix ancestors only. Actual
            # fixture root/leaf modes, link counts and identities remain real.
            values["st_mode"] = stat.S_IFDIR | 0o755
        if path == self.case.foreign:
            values["st_uid"] = 12345
        return SimpleNamespace(**values)

    def _path(self, value, dir_fd=None):
        path = Path(value)
        if path.parts[:3] == ("/", "proc", "self") and path.parent == Path("/proc/self/fd"):
            return self.descriptors.get(int(path.name))
        if path.is_absolute():
            return path
        parent = self.descriptors.get(dir_fd)
        return parent / path if parent is not None else None

    def open(self, path, flags, *args, **kwargs):
        fd = os.open(path, flags, *args, **kwargs)
        self.descriptors[fd] = self._path(path, kwargs.get("dir_fd"))
        return fd

    def close(self, fd):
        try:
            return os.close(fd)
        finally:
            self.descriptors.pop(fd, None)

    def fstat(self, fd):
        return self._facts(os.fstat(fd), self.descriptors.get(fd))

    def stat(self, path, *args, **kwargs):
        return self._facts(os.stat(path, *args, **kwargs), self._path(path, kwargs.get("dir_fd")))

    def fchown(self, fd, uid, gid):
        path = self.descriptors.get(fd)
        if path is None or not path.is_relative_to(self.case.root) or (uid, gid) != (0, 0):
            raise AssertionError("Only fixture-owned descriptors may receive synthetic ownership")
        # No real chown, even for this fixture.


class InstallTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        # Keep the private envelope at 0700; only its synthetic prefix is 0755.
        self.root = Path(temporary.name) / "synthetic-prefix"
        self.root.mkdir(mode=0o755)
        self.root.chmod(0o755)
        self.assertEqual(0o700, stat.S_IMODE(os.stat(self.root.parent).st_mode))
        source_dir = self.root / "source checkout"
        source_dir.mkdir()
        self.source = source_dir / "namespace-witness-root.py"
        self.reviewed = (ROOT / "scripts/namespace-witness-root.py").read_bytes()
        self.source.write_bytes(self.reviewed)
        self.source.chmod(0o644)
        self.namespace = {"__name__": "installation_fixture"}
        exec(compile(bootstrap(), "<reviewed-admin-bootstrap>", "exec"), self.namespace)
        self.assertEqual(("usr", "local", "libexec"), self.namespace["PREFIX"])
        # Test-only namespace injection. There is NO corresponding CLI/env option.
        self.namespace["PREFIX"] = (*self.root.parts[1:], "libexec")
        self.libexec = self.root / "libexec"
        self.directory = self.libexec / "idarsi-test-environments"
        self.target = self.directory / "namespace-witness.py"
        self.foreign = None
        self.real_fstat, self.real_stat = os.fstat, os.stat
        self.real_link, self.real_read = os.link, os.read
        self.os = FixtureOS(self)
        # Functions in the compiled literal retain this private globals map.
        # No sys.modules entry, global import hook or global os patch is used.
        self.namespace["os"] = self.os

    def install(self):
        return self.namespace["install"](str(self.source))

    def test_literal_bootstrap_pin_is_current_and_source_never_executes(self):
        self.assertEqual(self.namespace["EXPECTED"], hashlib.sha256(self.reviewed).hexdigest())
        tree = ast.parse(bootstrap())
        imports = {
            name.name for node in ast.walk(tree) if isinstance(node, ast.Import) for name in node.names
        }
        self.assertEqual({"sys", "contextlib", "hashlib", "os", "stat"}, imports)
        self.assertEqual(
            ["pathlib"], [node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)],
        )
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(node.func.attr, {"replace", "rename", "unlink", "system", "execv", "execve"})

    def test_install_and_identical_rerun_preserve_inode_without_repair(self):
        self.assertEqual("installed", self.install())
        before = self.real_stat(self.target)
        self.assertEqual(self.reviewed, self.target.read_bytes())
        self.assertEqual(0o644, stat.S_IMODE(before.st_mode))
        self.assertEqual(1, before.st_nlink)
        self.assertEqual(0o755, stat.S_IMODE(self.real_stat(self.directory).st_mode))
        with patch.object(self.os, "fchown") as chown, patch.object(self.os, "fchmod") as chmod, patch.object(
            self.os, "open", wraps=self.os.open,
        ) as opened:
            self.assertEqual("already-installed", self.install())
        chown.assert_not_called()
        chmod.assert_not_called()
        self.assertFalse(any(
            len(call.args) >= 2 and call.args[1] & os.O_TMPFILE == os.O_TMPFILE
            for call in opened.call_args_list
        ))
        self.assertEqual(before.st_ino, self.real_stat(self.target).st_ino)

    def test_wrong_digest_refuses_before_destination_creation(self):
        self.source.write_bytes(b"raise RuntimeError('not executed')")
        with self.assertRaises(self.namespace["Refused"]):
            self.install()
        self.assertFalse(self.libexec.exists())

    def test_source_mutation_and_symlink_components_refuse(self):
        changed = False
        def mutate(fd, size):
            nonlocal changed
            value = self.real_read(fd, size)
            if not changed and Path(os.readlink("/proc/self/fd/" + str(fd))) == self.source:
                changed = True
                self.source.chmod(0o640)
            return value
        with patch.object(self.os, "read", side_effect=mutate), self.assertRaises(self.namespace["Refused"]):
            self.install()
        self.source.chmod(0o644)
        alias = self.root / "alias"
        alias.symlink_to(self.source.parent, target_is_directory=True)
        with self.assertRaises(OSError):
            self.namespace["install"](str(alias / self.source.name))
        self.assertFalse(self.libexec.exists())

    def test_unsafe_parent_owner_mode_and_symlink_never_repaired(self):
        self.root.chmod(0o777)
        with self.assertRaises(self.namespace["Refused"]):
            self.install()
        self.assertEqual(0o777, stat.S_IMODE(self.real_stat(self.root).st_mode))
        self.root.chmod(0o755)
        self.foreign = self.root
        with self.assertRaises(self.namespace["Refused"]):
            self.install()
        self.foreign = None
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        self.libexec.symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(OSError):
            self.install()
        self.assertEqual([], list(elsewhere.iterdir()))

    def test_existing_different_or_unsafe_target_is_never_overwritten(self):
        self.assertEqual("installed", self.install())
        before = self.real_stat(self.target).st_ino
        self.target.write_bytes(b"existing different content")
        with self.assertRaises(self.namespace["Refused"]):
            self.install()
        self.assertEqual(before, self.real_stat(self.target).st_ino)
        self.assertEqual(b"existing different content", self.target.read_bytes())
        self.target.write_bytes(self.reviewed)
        self.target.chmod(0o666)
        with self.assertRaises(self.namespace["Refused"]):
            self.install()
        self.assertEqual(0o666, stat.S_IMODE(self.real_stat(self.target).st_mode))

    def test_existing_target_symlink_is_never_followed(self):
        self.libexec.mkdir()
        self.libexec.chmod(0o755)
        self.directory.mkdir(mode=0o755)
        self.directory.chmod(0o755)
        target = self.root / "other"
        target.write_bytes(b"must not change")
        self.target.symlink_to(target)
        with self.assertRaises(OSError):
            self.install()
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(b"must not change", target.read_bytes())

    def test_hardlinked_target_and_wrong_directory_mode_refuse_without_repair(self):
        self.assertEqual("installed", self.install())
        alias = self.root / "hardlink"
        os.link(self.target, alias)
        with self.assertRaises(self.namespace["Refused"]):
            self.install()
        self.assertEqual(2, self.real_stat(self.target).st_nlink)
        alias.unlink()
        self.directory.chmod(0o750)
        with self.assertRaises(self.namespace["Refused"]):
            self.install()
        self.assertEqual(0o750, stat.S_IMODE(self.real_stat(self.directory).st_mode))

    def test_directory_rebinding_before_publication_refuses(self):
        original = self.namespace["current_destination"]
        calls = 0
        displaced = self.root / "displaced"
        def rebind(fd):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.directory.rename(displaced)
                self.directory.mkdir()
                self.directory.chmod(0o755)
            original(fd)
        with patch.dict(self.namespace, {"current_destination": rebind}):
            with self.assertRaises(self.namespace["Refused"]):
                self.install()
        self.assertEqual([], list(displaced.iterdir()))
        self.assertEqual([], list(self.directory.iterdir()))

    def test_unsupported_private_staging_has_no_named_or_replacing_fallback(self):
        real_open = self.os.open
        def unsupported(path, flags, *args, **kwargs):
            if flags & os.O_TMPFILE == os.O_TMPFILE:
                raise OSError("fixture filesystem lacks O_TMPFILE")
            return real_open(path, flags, *args, **kwargs)
        with patch.object(self.os, "open", side_effect=unsupported):
            with self.assertRaises(OSError):
                self.install()
        self.assertEqual([], list(self.directory.iterdir()))

    def test_namespace_proxy_does_not_change_global_or_untracked_descriptor_facts(self):
        original = os.fstat
        parent_mode = self.real_stat(self.root.parent).st_mode
        with self.source.open("rb") as stream:
            self.assertEqual(self.os.fstat(stream.fileno()), os.fstat(stream.fileno()))
        self.assertEqual("installed", self.install())
        self.assertIs(os.fstat, original)
        self.assertEqual(self.real_stat(self.root.parent).st_mode, parent_mode)
        self.assertEqual(0o700, stat.S_IMODE(self.real_stat(self.root.parent).st_mode))
        self.assertEqual(0o755, stat.S_IMODE(self.real_stat(self.root).st_mode))
        self.assertEqual(self.os.descriptors, {})

    def test_production_entry_has_no_destination_or_digest_argument(self):
        with patch.object(self.os, "getuid", return_value=0), patch.object(
            self.os, "geteuid", return_value=0,
        ), patch.object(sys, "flags", SimpleNamespace(isolated=1)), patch.object(
            sys, "executable", "/usr/bin/python3",
        ), patch.object(sys, "argv", ["-", str(self.source), "/arbitrary-destination"]), patch.dict(
            self.namespace, {"install": Mock(side_effect=AssertionError("install forbidden"))},
        ), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(1, self.namespace["main"]())
        self.assertFalse(self.libexec.exists())

    def test_no_replace_race_validates_winner_and_never_deletes_it(self):
        for winner in (self.reviewed, b"different concurrent winner"):
            if self.target.exists():
                self.target.unlink()  # Test fixture reset only, never bootstrap behavior.
            created = []
            def race(src, dst, **kwargs):
                fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=kwargs["dst_dir_fd"])
                try:
                    os.write(fd, winner)
                    os.fchmod(fd, 0o644)
                    os.fsync(fd)
                    created.append(self.real_fstat(fd).st_ino)
                finally:
                    os.close(fd)
                return self.real_link(src, dst, **kwargs)
            with patch.object(self.os, "link", side_effect=race):
                if winner == self.reviewed:
                    self.assertEqual("already-installed", self.install())
                else:
                    with self.assertRaises(self.namespace["Refused"]):
                        self.install()
            self.assertEqual(created[0], self.real_stat(self.target).st_ino)
            self.assertEqual(winner, self.target.read_bytes())

    def test_private_stage_is_fsynced_and_sealed_before_no_replace_link(self):
        real_chmod, real_sync = os.fchmod, os.fsync
        events = []
        def chmod(fd, mode):
            if not stat.S_ISDIR(self.real_fstat(fd).st_mode):
                events.append(("mode", mode))
            return real_chmod(fd, mode)
        def sync(fd):
            if stat.S_ISREG(self.real_fstat(fd).st_mode):
                events.append(("sync", stat.S_IMODE(self.real_fstat(fd).st_mode)))
            return real_sync(fd)
        def link(src, dst, **kwargs):
            self.assertIn(("sync", 0o444), events)
            self.assertIn(("sync", 0o644), events)
            return self.real_link(src, dst, **kwargs)
        with patch.object(self.os, "fchmod", side_effect=chmod), patch.object(self.os, "fsync", side_effect=sync), patch.object(
            self.os, "link", side_effect=link,
        ):
            self.assertEqual("installed", self.install())

    def test_fsync_failure_after_commit_preserves_published_target(self):
        real_sync = os.fsync
        def failure(fd):
            if self.target.exists():
                raise OSError("fixture post-publication durability failure")
            return real_sync(fd)
        with patch.object(self.os, "fsync", side_effect=failure):
            with self.assertRaises(OSError):
                self.install()
        before = self.real_stat(self.target).st_ino
        self.assertEqual(self.reviewed, self.target.read_bytes())
        self.assertEqual("already-installed", self.install())
        self.assertEqual(before, self.real_stat(self.target).st_ino)


if __name__ == "__main__":
    unittest.main()
