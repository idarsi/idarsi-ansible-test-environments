"""In-process dummy-data fixtures: no image tools, workers or backend calls."""

import ast
import gc
import inspect
import os
import stat
import tempfile
import textwrap
import unittest
from pathlib import Path
from unittest.mock import patch

import fixture_data
import test_isolated_image_import as import_fixtures
from fixture_umask import current_umask


class FixtureDataTests(unittest.TestCase):
    def setUp(self):
        # This is itself a new, empty, dummy-only envelope, never a private root.
        self.parent = fixture_data.dummy_data_directory(self)

    def case(self):
        case = unittest.TestCase()
        self.addCleanup(case.doCleanups)
        return case

    def test_new_owned_empty_root_modes_cleanup_and_private_sibling(self):
        self.addCleanup(os.umask, current_umask())
        for mask in (0o022, 0o077):
            with self.subTest(umask=oct(mask)):
                os.umask(mask)
                case = self.case()
                original = os.fchmod
                initial = []

                def chmod(fd, mode, initial=initial, original=original):
                    initial.append(stat.S_IMODE(os.fstat(fd).st_mode))
                    return original(fd, mode)

                with patch.object(os, "fchmod", side_effect=chmod) as change:
                    root = fixture_data.dummy_data_directory(case, parent=self.parent)
                self.assertEqual([0o700], initial)
                self.assertEqual(0o755, change.call_args.args[1])
                self.assertEqual(1, change.call_count)
                self.assertEqual([], list(root.iterdir()))
                self.assertEqual(os.geteuid(), root.stat().st_uid)
                self.assertEqual(0o755, stat.S_IMODE(root.stat().st_mode))
                with tempfile.TemporaryDirectory(dir=self.parent) as name:
                    private = Path(name)
                    self.assertEqual(0o700, stat.S_IMODE(private.stat().st_mode))
                    self.assertNotIn(root, private.parents)
                case.doCleanups()
                self.assertFalse(root.exists())

    def test_ancestor_identity_ownership_modes_and_xattrs_unchanged(self):
        paths = (self.parent, *self.parent.parents)

        def metadata(path):
            info = path.lstat()
            return (
                info.st_dev,
                info.st_ino,
                info.st_uid,
                info.st_gid,
                info.st_mode,
                {name: os.getxattr(path, name) for name in os.listxattr(path)},
            )

        before = {path: metadata(path) for path in paths}
        case = self.case()
        fixture_data.dummy_data_directory(case, parent=self.parent)
        self.assertEqual(before, {path: metadata(path) for path in paths})
        case.doCleanups()
        self.assertEqual(before, {path: metadata(path) for path in paths})
        # Parent mtime/ctime necessarily change on child creation/removal.

    def test_missing_relative_empty_and_symlinked_parents_refuse_before_creation(self):
        link = self.parent / "link"
        link.symlink_to(self.parent, target_is_directory=True)
        for parent in (
            self.parent / "missing",
            Path("relative"),
            "",
            link,
            str(self.parent) + "/.",
            str(self.parent) + "/../" + self.parent.name,
        ):
            with (
                self.subTest(parent=parent),
                patch.object(fixture_data.tempfile, "mkdtemp") as create,
            ):
                with self.assertRaises((ValueError, FileNotFoundError)):
                    fixture_data.dummy_data_directory(self.case(), parent=parent)
                create.assert_not_called()

    def test_private_group_only_and_writable_parent_or_ancestor_refuse(self):
        unsafe = self.parent / "unsafe"
        unsafe.mkdir(mode=0o700)
        child = unsafe / "child"
        child.mkdir(mode=0o755)
        child.chmod(0o755)
        for mode in (0o700, 0o750, 0o705, 0o775, 0o777, 0o1777):
            unsafe.chmod(mode)  # Only this test's newly owned dummy directory.
            for parent in (unsafe, child):
                with (
                    self.subTest(mode=oct(mode), parent=parent.name),
                    patch.object(fixture_data.tempfile, "mkdtemp") as create,
                    patch.object(os, "fchmod") as chmod,
                ):
                    with self.assertRaises(ValueError):
                        fixture_data.dummy_data_directory(self.case(), parent=parent)
                    create.assert_not_called()
                    chmod.assert_not_called()
        unsafe.chmod(0o700)

    def test_environment_parent_is_explicit_and_never_falls_back(self):
        with patch.dict(os.environ, {"TEST_DATA_PARENT": str(self.parent)}):
            root = fixture_data.dummy_data_directory(self.case())
        self.assertEqual(self.parent, root.parent)
        for value in ("", "relative", str(self.parent / "missing")):
            with (
                self.subTest(value=value),
                patch.dict(os.environ, {"TEST_DATA_PARENT": value}),
                patch.object(fixture_data.tempfile, "mkdtemp") as create,
            ):
                with self.assertRaises((ValueError, FileNotFoundError)):
                    fixture_data.dummy_data_directory(self.case())
                create.assert_not_called()

    def test_absent_parent_uses_validated_tmp_without_workspace_or_private_tmpdir(self):
        original = Path.resolve
        case = self.case()

        def without_workspace(path, *args, **kwargs):
            if path == Path("/tmp/opencode"):
                raise FileNotFoundError("workspace parent is not provisioned")
            return original(path, *args, **kwargs)

        before = Path("/tmp").stat()
        with (
            patch.dict(os.environ, {"TMPDIR": str(self.parent / "private-missing")}),
            patch.object(Path, "resolve", without_workspace),
        ):
            os.environ.pop("TEST_DATA_PARENT", None)
            root = fixture_data.dummy_data_directory(case)
            self.assertEqual(Path("/tmp"), root.parent)
            self.assertEqual(0o755, stat.S_IMODE(root.stat().st_mode))
            self.assertTrue(case.doCleanups())
        self.assertFalse(root.exists())
        after = Path("/tmp").stat()
        self.assertEqual(
            (
                before.st_dev,
                before.st_ino,
                before.st_uid,
                before.st_gid,
                before.st_mode,
            ),
            (after.st_dev, after.st_ino, after.st_uid, after.st_gid, after.st_mode),
        )

    def test_nonempty_new_root_refuses_without_chmod_and_still_cleans_up(self):
        original = fixture_data.tempfile.mkdtemp
        created = []

        def nonempty(**kwargs):
            name = original(**kwargs)
            root = Path(name)
            (root / "dummy").write_bytes(b"synthetic only")
            created.append(root)
            return name

        case = self.case()
        with (
            patch.object(fixture_data.tempfile, "mkdtemp", side_effect=nonempty),
            patch.object(os, "fchmod") as chmod,
        ):
            with self.assertRaisesRegex(ValueError, "owned and empty"):
                fixture_data.dummy_data_directory(case, parent=self.parent)
            chmod.assert_not_called()
        self.assertEqual(0o700, stat.S_IMODE(created[0].stat().st_mode))
        case.doCleanups()
        self.assertFalse(created[0].exists())

    def test_pinned_identity_mismatch_refuses_before_chmod_and_closes_fd(self):
        case = self.case()
        original = os.fstat
        descriptors = []

        def mismatch(fd):
            descriptors.append(fd)
            fields = list(original(fd))
            fields[1] += 1
            return os.stat_result(fields)

        before = set(self.parent.iterdir())
        with (
            patch.object(os, "fstat", side_effect=mismatch),
            patch.object(os, "fchmod") as chmod,
        ):
            with self.assertRaisesRegex(ValueError, "identity changed"):
                fixture_data.dummy_data_directory(case, parent=self.parent)
            chmod.assert_not_called()
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)
        case.doCleanups()
        self.assertEqual(before, set(self.parent.iterdir()))

    def test_replacement_cleanup_refuses_and_gc_cannot_remove_replacement(self):
        for symlink in (False, True):
            with self.subTest(symlink=symlink):
                case = self.case()
                root = fixture_data.dummy_data_directory(case, parent=self.parent)
                original = root.with_name(root.name + "-original")
                replacement = root.with_name(root.name + "-replacement")
                root.rename(original)
                replacement.mkdir(mode=0o700)
                marker = replacement / "dummy"
                marker.write_bytes(b"synthetic replacement only")
                if symlink:
                    root.symlink_to(replacement, target_is_directory=True)
                else:
                    replacement.rename(root)
                    marker = root / "dummy"
                cleanup, args, kwargs = case._cleanups[-1]
                try:
                    with self.assertRaisesRegex(RuntimeError, "cleanup refused"):
                        cleanup(*args, **kwargs)
                    gc.collect()
                    self.assertTrue(marker.is_file())
                    self.assertEqual(b"synthetic replacement only", marker.read_bytes())
                finally:
                    if symlink:
                        root.unlink()
                        marker.unlink()
                        replacement.rmdir()
                    else:
                        marker.unlink()
                        root.rmdir()
                    original.rename(root)
                    case.doCleanups()
                self.assertFalse(root.exists())

    def test_independent_roots_have_independent_cleanup(self):
        first_case, second_case = self.case(), self.case()
        first = fixture_data.dummy_data_directory(first_case, parent=self.parent)
        second = fixture_data.dummy_data_directory(second_case, parent=self.parent)
        self.assertNotEqual(first.stat().st_ino, second.stat().st_ino)
        first_case.doCleanups()
        self.assertFalse(first.exists())
        self.assertTrue(second.is_dir())
        second_case.doCleanups()
        self.assertFalse(second.exists())

    def test_owned_sealed_nested_directories_cleanup_without_chmodding_files(self):
        case = self.case()
        root = fixture_data.dummy_data_directory(case, parent=self.parent)
        cache = root / "cache"
        nested = cache / "nested"
        nested.mkdir(parents=True, mode=0o700)
        image = nested / "dummy.qcow2"
        image.write_bytes(b"synthetic sealed cache only")
        image.chmod(0o444)
        nested.chmod(0o500)
        cache.chmod(0o555)
        root.chmod(0o555)
        original = os.fchmod
        changed = []

        def restore(fd, mode):
            info = os.fstat(fd)
            self.assertTrue(stat.S_ISDIR(info.st_mode))
            changed.append((stat.S_IMODE(info.st_mode), mode))
            return original(fd, mode)

        with patch.object(os, "fchmod", side_effect=restore):
            self.assertTrue(case.doCleanups())
        self.assertEqual([(0o555, 0o755), (0o555, 0o755), (0o500, 0o700)], changed)
        self.assertFalse(root.exists())

    def test_cleanup_accepts_python39_rmtree_signature_with_readonly_child(self):
        case = self.case()
        root = fixture_data.dummy_data_directory(case, parent=self.parent)
        child = root / "cache"
        child.mkdir(mode=0o700)
        (child / "dummy").write_bytes(b"synthetic legacy-signature cache")
        child.chmod(0o555)
        original = fixture_data.shutil.rmtree
        calls = []

        def legacy(path, ignore_errors=False, onerror=None):
            calls.append(path)
            return original(path, ignore_errors=ignore_errors, onerror=onerror)

        legacy.avoids_symlink_attacks = original.avoids_symlink_attacks
        with patch.object(fixture_data.shutil, "rmtree", legacy):
            self.assertTrue(case.doCleanups())
        self.assertEqual([root], calls)
        self.assertTrue(root.is_absolute())
        self.assertFalse(root.exists())

    def test_cleanup_parent_symlink_alias_refuses_before_chmod_or_delete(self):
        parent_case, case = self.case(), self.case()
        parent = fixture_data.dummy_data_directory(parent_case, parent=self.parent)
        root = fixture_data.dummy_data_directory(case, parent=parent)
        root.chmod(0o555)
        saved = parent.with_name(parent.name + "-original")
        parent.rename(saved)
        parent.symlink_to(saved, target_is_directory=True)
        cleanup, args, kwargs = case._cleanups[-1]
        try:
            with (
                patch.object(os, "fchmod") as chmod,
                patch.object(fixture_data.shutil, "rmtree") as remove,
                self.assertRaisesRegex(RuntimeError, "parent changed"),
            ):
                cleanup(*args, **kwargs)
            chmod.assert_not_called()
            remove.assert_not_called()
            self.assertEqual(0o555, stat.S_IMODE(root.stat().st_mode))
        finally:
            parent.unlink()
            saved.rename(parent)
            self.assertTrue(case.doCleanups())
            self.assertTrue(parent_case.doCleanups())
        self.assertFalse(parent.exists())

    def test_cleanup_requires_symlink_resistant_rmtree_without_permission_changes(self):
        case = self.case()
        root = fixture_data.dummy_data_directory(case, parent=self.parent)
        root.chmod(0o555)
        cleanup, args, kwargs = case._cleanups[-1]
        with (
            patch.object(fixture_data.shutil.rmtree, "avoids_symlink_attacks", False),
            patch.object(os, "fchmod") as chmod,
            self.assertRaisesRegex(RuntimeError, "symlink-resistant rmtree"),
        ):
            cleanup(*args, **kwargs)
        chmod.assert_not_called()
        self.assertEqual(0o555, stat.S_IMODE(root.stat().st_mode))
        self.assertTrue(case.doCleanups())
        self.assertFalse(root.exists())

    def test_cleanup_symlink_target_and_hardlinked_file_permissions_unchanged(self):
        case = self.case()
        root = fixture_data.dummy_data_directory(case, parent=self.parent)
        external = self.parent / "external"
        external.mkdir(mode=0o700)
        sentinel = external / "dummy"
        sentinel.write_bytes(b"synthetic external sentinel")
        sentinel.chmod(0o444)
        os.link(sentinel, root / "hardlink")
        external.chmod(0o500)
        (root / "outside").symlink_to(external, target_is_directory=True)

        def metadata(path):
            info = path.lstat()
            return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode)

        before = (metadata(external), metadata(sentinel), sentinel.read_bytes())
        with patch.object(os, "fchmod") as chmod:
            self.assertTrue(case.doCleanups())
            chmod.assert_not_called()
        self.assertEqual(
            before, (metadata(external), metadata(sentinel), sentinel.read_bytes())
        )
        self.assertEqual(1, sentinel.stat().st_nlink)
        self.assertFalse(root.exists())

    def test_cleanup_foreign_owner_or_cross_device_refuses_before_chmod(self):
        original = os.stat
        for field in (4, 2):  # stat_result UID and device; no real chown or mount.
            with self.subTest(field=field):
                case = self.case()
                root = fixture_data.dummy_data_directory(case, parent=self.parent)
                child = root / "sealed"
                child.mkdir(mode=0o700)
                child.chmod(0o555)

                def forged(path, *args, field=field, **kwargs):
                    info = original(path, *args, **kwargs)
                    if path == "sealed":
                        fields = list(info)
                        fields[field] += 100000
                        return os.stat_result(fields)
                    return info

                cleanup, args, kwargs = case._cleanups[-1]
                with (
                    patch.object(os, "stat", side_effect=forged),
                    patch.object(os, "fchmod") as chmod,
                    patch.object(fixture_data.shutil, "rmtree") as remove,
                    self.assertRaisesRegex(RuntimeError, "cleanup refused"),
                ):
                    cleanup(*args, **kwargs)
                chmod.assert_not_called()
                remove.assert_not_called()
                self.assertEqual(0o555, stat.S_IMODE(child.stat().st_mode))
                self.assertTrue(case.doCleanups())
                self.assertFalse(root.exists())

    def test_cleanup_substituted_directory_refuses_without_chmod_and_closes_fds(self):
        case = self.case()
        root = fixture_data.dummy_data_directory(case, parent=self.parent)
        for name in ("sealed", "other"):
            (root / name).mkdir(mode=0o700)
            (root / name).chmod(0o555)
        original = os.open
        descriptors = []

        def substitute(path, flags, *args, **kwargs):
            fd = original("other" if path == "sealed" else path, flags, *args, **kwargs)
            descriptors.append(fd)
            return fd

        cleanup, args, kwargs = case._cleanups[-1]
        with (
            patch.object(os, "open", side_effect=substitute),
            patch.object(os, "fchmod") as chmod,
            self.assertRaisesRegex(RuntimeError, "cleanup refused"),
        ):
            cleanup(*args, **kwargs)
        chmod.assert_not_called()
        for fd in descriptors:
            with self.assertRaises(OSError):
                os.fstat(fd)
        self.assertTrue(case.doCleanups())
        self.assertFalse(root.exists())

    def test_cleanup_unknown_directory_modes_refuse_without_repair(self):
        for mode in (0o000, 0o511):
            with self.subTest(mode=oct(mode)):
                case = self.case()
                root = fixture_data.dummy_data_directory(case, parent=self.parent)
                child = root / "unexpected"
                child.mkdir(mode=0o700)
                child.chmod(mode)
                cleanup, args, kwargs = case._cleanups[-1]
                try:
                    with (
                        patch.object(os, "fchmod") as chmod,
                        self.assertRaisesRegex(RuntimeError, "cleanup refused"),
                    ):
                        cleanup(*args, **kwargs)
                    chmod.assert_not_called()
                    self.assertEqual(mode, stat.S_IMODE(child.stat().st_mode))
                finally:
                    child.chmod(0o700)  # Only the test's own deliberately unsafe dummy.
                    self.assertTrue(case.doCleanups())
                self.assertFalse(root.exists())

    def test_symlink_swap_before_pin_refuses_and_preserves_replacement(self):
        case = self.case()
        original_open = os.open
        paths = []

        def swap(path, flags, *args, **kwargs):
            root = Path(path)
            saved = root.with_name(root.name + "-original")
            root.rename(saved)
            root.symlink_to(self.parent, target_is_directory=True)
            paths.extend((root, saved))
            return original_open(path, flags, *args, **kwargs)

        with (
            patch.object(os, "open", side_effect=swap),
            self.assertRaises(OSError),
        ):
            fixture_data.dummy_data_directory(case, parent=self.parent)
        root, saved = paths
        cleanup, args, kwargs = case._cleanups[-1]
        try:
            with self.assertRaisesRegex(RuntimeError, "cleanup refused"):
                cleanup(*args, **kwargs)
            gc.collect()
            self.assertTrue(root.is_symlink())
            self.assertTrue(self.parent.is_dir())
        finally:
            root.unlink()
            saved.rename(root)
            case.doCleanups()
        self.assertFalse(root.exists())

    def test_search_only_ancestor_requires_no_read_bits(self):
        original = Path.lstat

        def search_only(path, *args, **kwargs):
            info = original(path, *args, **kwargs)
            if path == self.parent:
                fields = list(info)
                fields[0] = (info.st_mode & ~0o777) | 0o111
                return os.stat_result(fields)
            return info

        with patch.object(Path, "lstat", search_only):
            root = fixture_data.dummy_data_directory(self.case(), parent=self.parent)
        self.assertTrue(root.is_dir())

    def test_import_setup_failure_cleans_private_and_dummy_roots(self):
        fixture = import_fixtures.ImportCopyTests(
            "test_original_bytes_and_security_unchanged_excluding_atime"
        )
        self.addCleanup(fixture.doCleanups)  # Before setUp, including failure.
        with (
            patch.dict(os.environ, {"TEST_DATA_PARENT": str(self.parent)}),
            patch.object(import_fixtures, "Store", side_effect=RuntimeError("fixture")),
            self.assertRaisesRegex(RuntimeError, "fixture"),
        ):
            fixture.setUp()
        self.assertEqual(0o700, stat.S_IMODE(fixture.private_root.stat().st_mode))
        self.assertEqual(0o755, stat.S_IMODE(fixture.root.stat().st_mode))
        fixture.doCleanups()
        self.assertFalse(fixture.private_root.exists())
        self.assertFalse(fixture.root.exists())

    def test_import_store_and_direct_ephemeral_remain_private(self):
        fixture = import_fixtures.ImportCopyTests(
            "test_original_bytes_and_security_unchanged_excluding_atime"
        )
        self.addCleanup(fixture.doCleanups)
        with patch.dict(os.environ, {"TEST_DATA_PARENT": str(self.parent)}):
            fixture.setUp()
        self.assertIs(type(fixture.store), import_fixtures.Store)  # Original V1.
        self.assertEqual(fixture.private_root / "state", fixture.store.root)
        self.assertNotIn(fixture.root, fixture.store.root.parents)
        for path in (fixture.private_root, fixture.store.root):
            self.assertEqual(0o700, stat.S_IMODE(path.stat().st_mode))
        self.assertEqual(
            {"selected.qcow2", "storage"},
            {path.name for path in fixture.root.iterdir()},
        )
        # Guard placement without executing the broader context/backend method.
        method = import_fixtures.ImportCopyTests.test_new_allocation_and_unauthenticated_direct_copy_claim_still_require_original
        tree = ast.parse(textwrap.dedent(inspect.getsource(method)))
        assignments = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "ephemeral"
                for target in node.targets
            )
        ]
        self.assertEqual(1, len(assignments))
        self.assertEqual(
            ast.dump(
                ast.parse("self.private_root / 'direct-ephemeral'", mode="eval").body
            ),
            ast.dump(assignments[0].value),
        )
