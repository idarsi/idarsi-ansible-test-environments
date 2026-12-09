"""Copied import fixtures: temporary files only, no native QEMU/libvirt or VMs."""

import contextlib
import copy
import errno
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import fixture_image_consumer_child as consumer_fixture
from fixture_data import dummy_data_directory
from fixture_umask import current_umask

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isolated_runs import admission, backends, base_cache, base_cache_security, cli, context, copied_label, guest_control, image_import, managed_owned
from isolated_runs.state import RunError, Store
from isolated_runs.storage import Storage, STORAGE
from isolated_runs.storage_references import member
HOST_LABEL_POLICY = copied_label.host_policy
CONSUMER_HELPER_SHA256 = "a76f3d1873fb5dfb2a0dc4c10dca411fe28d3bdff7c13056c1c4df1816b67108"


class ImportCopyTests(unittest.TestCase):
    def setUp(self):
        # CLI calls below retain their real 077 policy during the test, but must
        # not export that process-wide state to the next unittest fixture.
        self.addCleanup(os.umask, current_umask())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.private_root = Path(temporary.name)
        self.root = dummy_data_directory(self)
        self.source = self.root / "selected.qcow2"
        self.source.write_bytes(b"standalone selected bytes for mocked descriptor")
        self.source.chmod(0o644)
        self.storage = Storage(self.root / "storage")
        self.storage.root.mkdir(mode=0o755)
        self.storage.root.chmod(0o755)
        self.cache = base_cache.BaseCache(self.storage)
        self.cache.root.mkdir(mode=0o755)
        self.cache.root.chmod(0o755)
        self.platform = {"name": "instance-idarsi-patroni", "image_path": str(self.source),
                         "ssh_user": "molecule", "memory_mb": 2048, "vcpus": 2}
        self.store = Store(self.private_root / "state")
        self.origin = {"protocol": managed_owned.PROTOCOL, "endpoint": {}, "view": {},
                       "supervisor": {"pid": 99999, "start": "1"},
                       "daemon_host_uuid": "11111111-1111-4111-8111-111111111111"}
        self.commands = []
        def query(argv, **kwargs):
            self.commands.append((argv, kwargs))
            self.assertIn("-f", argv)
            self.assertEqual("qcow2", argv[argv.index("-f") + 1])
            fd = int(argv[-1].rsplit("/", 1)[1])
            self.assertEqual((fd,), kwargs.get("pass_fds"), "source descriptor must be explicitly inherited")
            os.fstat(fd)
            self.assertNotIn("--backing-chain", argv)
            self.assertNotIn("-r", argv, "no repair flag may be sent")
            return json.dumps({"format": "qcow2"}) if argv[1] == "info" else ""
        def xattr(target, name, *args, **kwargs):
            if name == "security.selinux":
                return b"system_u:object_r:virt_content_t:s0"
            raise OSError(errno.ENODATA, "no ACL")
        for target, name, value in (
            (base_cache, "require_label", lambda fd: None),
            (base_cache, "standalone", lambda path: None),
            (base_cache_security, "require_capability", lambda: None),
            (image_import, "command", query),
            (image_import.os, "getxattr", xattr),
            (copied_label, "host_policy", lambda path: None),
        ):
            mocked = patch.object(target, name, side_effect=value)
            mocked.start()
            self.addCleanup(mocked.stop)

    def bind(self):
        return image_import.bind(str(self.source), str(self.source))

    def test_sibling_activity_between_qualification_walks_keeps_leaf_exact(self):
        binding = self.bind()
        leaf = image_import.security
        with image_import.source_file(str(self.source)) as fd:
            original = leaf(fd)
        sibling = self.root / "unrelated-overlay"
        sibling.write_bytes(b"unrelated fixture bytes")
        self.assertNotEqual(binding["sources"]["image"]["ancestors"][-1]["ctime"],
                            self.root.stat().st_ctime_ns)
        image_import.verify_sources(binding)
        sibling.unlink()
        image_import.verify_sources(binding)
        with image_import.source_file(str(self.source)) as fd:
            self.assertEqual(original, leaf(fd))
            self.assertEqual(binding["recipe"]["sha256"],
                             image_import.bounded_digest(fd, binding["recipe"]["size"]))

    def test_sibling_activity_during_pinned_read_keeps_leaf_exact(self):
        binding = self.bind()
        sibling = self.root / "unrelated-overlay"
        with image_import.source_file(str(self.source), expected=binding["sources"]["image"]["ancestors"]) as fd:
            original = image_import.security(fd)
            sibling.write_bytes(b"unrelated fixture bytes")
            sibling.unlink()
            self.assertEqual(binding["recipe"]["sha256"],
                             image_import.bounded_digest(fd, binding["recipe"]["size"]))
            self.assertEqual(original, image_import.security(fd))
        self.assertNotEqual(binding["sources"]["image"]["ancestors"][-1]["ctime"],
                            self.root.stat().st_ctime_ns)

    def test_sibling_activity_before_and_during_bounded_fixture_copy(self):
        binding = self.bind()
        sibling = self.root / "unrelated-overlay"
        sibling.write_bytes(b"unrelated fixture bytes")
        actual = image_import.bounded_digest
        def activity(fd, size, *, target=None):
            sibling.unlink()
            sibling.write_bytes(b"new unrelated fixture bytes")
            return actual(fd, size, target=target)
        destination = self.storage.root / "fixture-only-copy"
        fd = os.open(destination, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with patch.object(image_import, "bounded_digest", side_effect=activity):
                image_import.copy_bound(binding, fd)
        finally:
            os.close(fd)
        self.assertEqual(self.source.read_bytes(), destination.read_bytes())
        image_import.verify_sources(binding)

    def test_two_qualifiers_with_sibling_activity_are_independent(self):
        second = self.root / "second-selected.qcow2"
        second.write_bytes(b"second standalone fixture")
        second.chmod(0o644)
        barrier = threading.Barrier(2)
        actual = image_import.descriptor
        def synchronized(fd):
            actual(fd)
            barrier.wait(timeout=5)
            sibling = self.root / ("unrelated-" + str(threading.get_ident()))
            sibling.write_bytes(b"unrelated fixture bytes")
            sibling.unlink()
            barrier.wait(timeout=5)
        results, errors = [], []
        def qualify(source):
            try:
                results.append(image_import.bind(str(source), str(source)))
            except BaseException as error:
                errors.append(error)
        with patch.object(image_import, "descriptor", side_effect=synchronized):
            threads = [threading.Thread(target=qualify, args=(source,)) for source in (self.source, second)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual([], errors)
        self.assertEqual(2, len(results))
        for result in results:
            image_import.verify_sources(result)

    def test_ancestor_uid_gid_and_safe_mode_drift_report_only_fields_and_depth(self):
        binding = self.bind()
        original = os.fstat
        root = self.root.stat()
        for field, value in (("uid", 0 if root.st_uid else root.st_uid + 100000),
                             ("gid", root.st_gid + 1),
                             ("mode", (root.st_mode & ~0o777) | 0o711)):
            def changed(fd):
                info = original(fd)
                if (info.st_dev, info.st_ino) != (root.st_dev, root.st_ino):
                    return info
                values = {name: getattr(info, name) for name in (
                    "st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_ctime_ns",
                )}
                values["st_" + field] = value
                return SimpleNamespace(**values)
            with self.subTest(field=field), patch.object(os, "fstat", side_effect=changed):
                with self.assertRaises(RunError) as caught:
                    image_import.verify_sources(binding)
                text = str(caught.exception)
                self.assertIn("fields=" + field, text)
                self.assertRegex(text, r"depth=[0-9]+")
                self.assertNotIn(str(self.root), text)
                self.assertNotIn(str(value), text.split("; fields=")[-1])

    def test_ancestor_access_default_or_unreadable_acl_refuses_with_finite_diagnostic(self):
        binding = self.bind()
        original = os.getxattr
        for acl in ("system.posix_acl_access", "system.posix_acl_default", "unreadable"):
            def changed(target, name, *args, **kwargs):
                if (isinstance(target, str) and target.startswith("/proc/self/fd/")
                        and Path(os.readlink(target)) == self.root and name.startswith("system.posix_acl")):
                    if acl == "unreadable":
                        raise PermissionError("private synthetic ACL query failure")
                    if name == acl:
                        return b"synthetic named ACL"
                return original(target, name, *args, **kwargs)
            with self.subTest(acl=acl), patch.object(os, "getxattr", side_effect=changed):
                with self.assertRaisesRegex(RunError, r"depth=[0-9]+; fields=acl") as caught:
                    image_import.verify_sources(binding)
                self.assertNotIn("private synthetic", str(caught.exception))

    def test_ancestor_filesystem_classification_changes_or_becomes_unqualified(self):
        from isolated_runs import recovery_system
        binding = self.bind()
        original = recovery_system.containing
        captured = binding["sources"]["image"]["ancestors"][-1]["filesystem"]
        for filesystem in ("xfs" if captured != "xfs" else "ext4", "nfs4"):
            def changed(mounts, path):
                result = original(mounts, path)
                return {**result, "filesystem": filesystem} if path == self.root else result
            with self.subTest(filesystem=filesystem), patch.object(
                recovery_system, "containing", side_effect=changed,
            ):
                with self.assertRaisesRegex(RunError, r"depth=[0-9]+; fields=filesystem"):
                    image_import.verify_sources(binding)

    def test_ancestor_directory_replacement_before_walk_is_not_sibling_activity(self):
        directory = self.root / "selected-input"
        directory.mkdir(mode=0o755)
        self.source = self.source.rename(directory / self.source.name)
        binding = self.bind()
        original = self.source.read_bytes()
        directory.rename(self.root / "old-input")
        directory.mkdir(mode=0o755)
        self.source.write_bytes(original)
        self.source.chmod(0o644)
        with self.assertRaisesRegex(RunError, r"phase=expected; depth=[0-9]+; fields=inode"):
            image_import.verify_sources(binding)

    def test_midread_ancestor_symlink_rebinding_is_caught_by_fresh_raw_walk(self):
        directory = self.root / "selected-input"
        directory.mkdir(mode=0o755)
        self.source = self.source.rename(directory / self.source.name)
        binding = self.bind()
        with self.assertRaisesRegex(RunError, r"phase=rewalk; depth=[0-9]+; fields=topology"):
            with image_import.source_file(str(self.source), expected=binding["sources"]["image"]["ancestors"]) as fd:
                directory.rename(self.root / "old-input")
                directory.symlink_to(self.root / "old-input", target_is_directory=True)
                self.assertEqual(binding["recipe"]["sha256"],
                                 image_import.bounded_digest(fd, binding["recipe"]["size"]))

    def test_midread_ancestor_inode_rebinding_is_caught_even_with_same_leaf_bytes(self):
        directory = self.root / "selected-input"
        directory.mkdir(mode=0o755)
        self.source = self.source.rename(directory / self.source.name)
        binding = self.bind()
        original = self.source.read_bytes()
        with self.assertRaisesRegex(RunError, r"phase=rewalk; depth=[0-9]+; fields=inode"):
            with image_import.source_file(str(self.source), expected=binding["sources"]["image"]["ancestors"]) as fd:
                directory.rename(self.root / "old-input")
                directory.mkdir(mode=0o755)
                self.source.write_bytes(original)
                self.source.chmod(0o644)
                self.assertEqual(binding["recipe"]["sha256"],
                                 image_import.bounded_digest(fd, binding["recipe"]["size"]))

    def test_leaf_content_with_restored_mtime_and_ctime_only_changes_still_refuse(self):
        binding = self.bind()
        original = self.source.stat()
        self.source.write_bytes(b"x" * original.st_size)
        os.utime(self.source, ns=(original.st_atime_ns, original.st_mtime_ns))
        with self.assertRaises(RunError):
            image_import.verify_sources(binding)
        self.assertEqual(original.st_mtime_ns, self.source.stat().st_mtime_ns)
        binding = self.bind()
        self.source.chmod(0o600)
        self.source.chmod(0o644)
        with self.assertRaises(RunError):
            image_import.verify_sources(binding)
        binding = self.bind()
        with self.assertRaises(RunError):
            with image_import.source_file(str(self.source), expected=binding["sources"]["image"]["ancestors"]):
                self.source.chmod(0o600)
                self.source.chmod(0o644)

    def resolve(self):
        return image_import.resolve(self.platform, str(self.source), self.cache)

    def copied_context(self, initial=copied_label.UNCONFINED):
        """Only mock the copied inode's label, never source or metadata."""
        label = [initial]
        original = os.getxattr
        def xattr(target, name, *args, **kwargs):
            if isinstance(target, int):
                path = Path(os.readlink("/proc/self/fd/" + str(target)))
            else:
                path = Path(os.path.realpath(target))
            if name == "security.selinux" and path.name == "base.qcow2":
                return label[0].encode()
            return original(target, name, *args, **kwargs)
        mocked = patch.object(os, "getxattr", side_effect=xattr)
        mocked.start()
        self.addCleanup(mocked.stop)
        return label

    def ledger(self, record):
        return self.cache.root / ".copied-labels-v3" / record["binding"]["key"] / "ledger"

    def test_copied_full_context_parser_and_all_phase_pairs(self):
        u, s = copied_label.UNCONFINED, copied_label.SYSTEM
        for raw in (u.encode(), s.encode(), u.encode() + b"\0", s.encode() + b"\0"):
            self.assertIn(copied_label.context(raw), (u, s))
        for raw in (b"", b"virt_content_t:s0", b":object_r:virt_content_t:s0",
                    b"staff_u:object_r:virt_content_t:s0", b"system_u:system_r:virt_content_t:s0",
                    b"system_u:object_r:virt_image_t:s0", s.encode() + b":c1",
                    s.encode() + b"-s0", s.encode() + b"\n", s.encode() + b"\0\0",
                    b"\xff", b"system_u::virt_content_t:s0"):
            with self.subTest(raw=raw), self.assertRaises(RunError):
                copied_label.context(raw)
        for before, after in ((u, u), (s, s), (u, s)):
            copied_label.transition(before, after)
        with self.assertRaises(RunError):
            copied_label.transition(s, u)

    def test_monotonic_label_history_never_uses_publication_as_latest_state(self):
        label = self.copied_context()
        record = self.resolve()
        ledger = self.ledger(record)
        first = ledger.read_bytes()
        self.cache.lookup(record["binding"])
        self.assertEqual(first, ledger.read_bytes())
        label[0] = copied_label.SYSTEM
        self.cache.lookup(record["binding"])
        advanced = ledger.read_bytes()
        self.assertEqual(2, len(advanced.splitlines()))
        self.cache.lookup(record["binding"])
        self.assertEqual(advanced, ledger.read_bytes())
        # A different generation/cache instance shares the latest authenticated state.
        label[0] = copied_label.UNCONFINED
        with self.assertRaisesRegex(RunError, "reversed"):
            base_cache.BaseCache(self.storage).lookup(record["binding"])
        self.assertEqual(advanced, ledger.read_bytes())

    def test_originally_system_context_cannot_reverse(self):
        label = self.copied_context(copied_label.SYSTEM)
        record = self.resolve()
        label[0] = copied_label.UNCONFINED
        with self.assertRaisesRegex(RunError, "reversed"):
            self.cache.lookup(record["binding"])

    def test_uncertain_helper_check_does_not_advance_label(self):
        label = self.copied_context()
        record = self.resolve()
        ledger = self.ledger(record)
        original = ledger.read_bytes()
        label[0] = copied_label.SYSTEM
        with self.assertRaisesRegex(RunError, "Uncertain phase"):
            self.cache.verify_bound_image(record["binding"], record["path"], advance_label=False)
        self.assertEqual(original, ledger.read_bytes())

    def test_midread_label_change_refuses_without_ctime_retry(self):
        label = self.copied_context()
        record = self.resolve()
        original = self.ledger(record).read_bytes()
        real = base_cache.fingerprint
        calls = []
        def changing(path):
            calls.append(path)
            result = real(path)
            label[0] = copied_label.SYSTEM
            raise base_cache.FingerprintChanged(
                result["identity"], [*result["identity"][:4], result["identity"][4] + 1],
            )
        with patch.object(base_cache, "fingerprint", side_effect=changing):
            with self.assertRaisesRegex(RunError, "security changed"):
                self.cache.lookup(record["binding"])
        self.assertEqual(1, len(calls))
        self.assertEqual(original, self.ledger(record).read_bytes())

    def test_copied_ctime_only_retry_remains_bounded_and_full_label_stable(self):
        self.copied_context()
        record = self.resolve()
        real = base_cache.fingerprint
        calls = []
        def once(path):
            calls.append(path)
            result = real(path)
            if len(calls) == 1:
                raise base_cache.FingerprintChanged(
                    result["identity"], [*result["identity"][:4], result["identity"][4] + 1],
                )
            return result
        with patch.object(base_cache, "fingerprint", side_effect=once):
            self.cache.lookup(record["binding"])
        self.assertEqual(2, len(calls))
        def always(path):
            result = real(path)
            raise base_cache.FingerprintChanged(
                result["identity"], [*result["identity"][:4], result["identity"][4] + 1],
            )
        with patch.object(base_cache, "fingerprint", side_effect=always) as mocked:
            with self.assertRaisesRegex(RunError, "unstable"):
                self.cache.lookup(record["binding"])
        self.assertEqual(3, mocked.call_count)

    def test_missing_replaced_symlink_bad_mode_owner_and_reset_epoch_refuse(self):
        record = self.resolve()
        ledger = self.ledger(record)
        saved = ledger.read_bytes()
        ledger.chmod(0o644)
        with self.assertRaises(RunError):
            self.cache.lookup(record["binding"])
        ledger.chmod(0o600)
        original = os.getuid
        with patch.object(copied_label.os, "getuid", return_value=original() + 1):
            with self.assertRaises(RunError):
                self.cache.lookup(record["binding"])
        backup = ledger.with_name("original")
        ledger.rename(backup)
        with self.assertRaises(FileNotFoundError):
            self.cache.lookup(record["binding"])
        ledger.symlink_to(backup)
        with self.assertRaises(OSError):
            self.cache.lookup(record["binding"])
        ledger.unlink()
        ledger.write_bytes(saved)
        ledger.chmod(0o600)
        with self.assertRaisesRegex(RunError, "replaced"):
            self.cache.lookup(record["binding"])
        ledger.unlink()
        backup.rename(ledger)
        data = json.loads(saved)
        data["epoch"]["id"] = "0" * 32
        ledger.write_bytes(copied_label.encoded(data))
        with self.assertRaisesRegex(RunError, "epoch/provenance"):
            self.cache.lookup(record["binding"])

    def test_label_update_fsync_failure_poisoned_no_success_or_reenrollment(self):
        label = self.copied_context()
        record = self.resolve()
        ledger = self.ledger(record)
        label[0] = copied_label.SYSTEM
        real = os.fsync
        def fail(fd):
            if os.readlink("/proc/self/fd/" + str(fd)) == str(ledger):
                raise OSError("synthetic ledger fsync uncertainty")
            return real(fd)
        with patch.object(copied_label.os, "fsync", side_effect=fail):
            with self.assertRaises(OSError):
                self.cache.lookup(record["binding"])
        self.assertTrue(ledger.with_name("uncertain").exists())
        with self.assertRaisesRegex(RunError, "uncertain"):
            self.cache.lookup(record["binding"])
        with self.assertRaises(FileExistsError):
            with copied_label.state_directory(self.cache, record["binding"]["key"], create=True):
                self.fail("epoch must not be re-enrolled")

    def test_publication_initialization_failure_retains_epoch_without_published_entry(self):
        binding = self.bind()
        with patch.object(copied_label, "initialize", side_effect=OSError("synthetic crash")):
            with self.assertRaises(OSError):
                self.cache.publish(binding, self.source)
        self.assertFalse((self.cache.root / binding["key"]).exists())
        self.assertTrue((self.cache.root / ".copied-labels-v3" / binding["key"] / "ledger").exists())
        with self.assertRaises(FileExistsError):
            self.cache.publish(binding, self.source)

    def test_publication_parent_fsync_uncertainty_retains_entry_and_ledger(self):
        binding = self.bind()
        published = self.cache.root / binding["key"]
        real = os.fsync
        def fail(fd):
            if published.exists() and os.readlink("/proc/self/fd/" + str(fd)) == str(self.cache.root):
                raise OSError("synthetic publication durability uncertainty")
            return real(fd)
        with patch.object(os, "fsync", side_effect=fail):
            with self.assertRaises(OSError):
                self.cache.publish(binding, self.source)
        self.assertTrue((published / "base.qcow2").exists())
        self.assertTrue((self.cache.root / ".copied-labels-v3" / binding["key"] / "ledger").exists())
        self.assertEqual(published / "base.qcow2", self.cache.lookup(binding))

    def test_short_label_update_and_truncated_ledger_refuse(self):
        label = self.copied_context()
        record = self.resolve()
        ledger = self.ledger(record)
        label[0] = copied_label.SYSTEM
        real = os.write
        def short(fd, data):
            if os.readlink("/proc/self/fd/" + str(fd)) == str(ledger):
                return real(fd, data[:3])
            return real(fd, data)
        with patch.object(os, "write", side_effect=short):
            with self.assertRaisesRegex(RunError, "Short"):
                self.cache.lookup(record["binding"])
        self.assertTrue(ledger.with_name("uncertain").exists())
        with self.assertRaises(RunError):
            self.cache.lookup(record["binding"])

    def test_policy_mismatch_cannot_publish_or_advance_existing_epoch(self):
        binding = self.bind()
        with patch.object(copied_label, "host_policy", side_effect=RunError("unsupported policy")):
            with self.assertRaises(RunError):
                self.cache.publish(binding, self.source)
        self.assertFalse((self.cache.root / binding["key"]).exists())
        self.assertFalse((self.cache.root / ".copied-labels-v3").exists())
        label = self.copied_context()
        record = self.resolve()
        before = self.ledger(record).read_bytes()
        label[0] = copied_label.SYSTEM
        with patch.object(copied_label, "host_policy", side_effect=RunError("policy changed")):
            with self.assertRaises(RunError):
                self.cache.lookup(record["binding"])
        self.assertEqual(before, self.ledger(record).read_bytes())

    def test_full_hash_dac_gid_acl_and_source_security_stay_exact(self):
        self.copied_context()
        record = self.resolve()
        image = Path(record["path"])
        image.chmod(0o644)
        with self.assertRaises(RunError):
            self.cache.lookup(record["binding"])
        image.chmod(0o444)
        real_snapshot = copied_label.snapshot
        def changed_gid(fd):
            value = real_snapshot(fd)
            value["gid"] += 1
            return value
        with patch.object(copied_label, "snapshot", side_effect=changed_gid):
            with self.assertRaisesRegex(RunError, "integrity drift"):
                self.cache.lookup(record["binding"])
        real_xattr = os.getxattr
        def acl(target, name, *args, **kwargs):
            if name == "system.posix_acl_access":
                return b"named ACL"
            return real_xattr(target, name, *args, **kwargs)
        with patch.object(os, "getxattr", side_effect=acl):
            with self.assertRaises(RunError):
                self.cache.lookup(record["binding"])
        source_binding = self.bind()
        def changed_source(target, name, *args, **kwargs):
            if name == "security.selinux":
                return copied_label.UNCONFINED.encode()
            return real_xattr(target, name, *args, **kwargs)
        with patch.object(os, "getxattr", side_effect=changed_source):
            with self.assertRaises(RunError):
                image_import.verify_sources(source_binding)
        image.chmod(0o644)
        info = image.stat()
        image.write_bytes(b"x" * image.stat().st_size)
        os.utime(image, ns=(info.st_atime_ns, info.st_mtime_ns))
        image.chmod(0o444)
        with self.assertRaises(RunError):
            self.cache.lookup(record["binding"])

    def test_parallel_stale_observer_cannot_overwrite_progression(self):
        label = self.copied_context()
        record = self.resolve()
        label[0] = copied_label.SYSTEM
        inside, release, finished = threading.Event(), threading.Event(), threading.Event()
        real = base_cache.published_fingerprint
        results = []
        def fingerprint(*args, **kwargs):
            value = real(*args, **kwargs)
            if threading.current_thread().name == "progress":
                inside.set()
                if not release.wait(5):
                    raise RuntimeError("fixture timed out")
            return value
        def policy(path):
            if threading.current_thread().name == "stale":
                if not finished.wait(5):
                    raise RuntimeError("fixture timed out")
                label[0] = copied_label.UNCONFINED
        def lookup():
            try:
                self.cache.lookup(record["binding"])
                results.append(threading.current_thread().name + ":ok")
            except RunError:
                results.append(threading.current_thread().name + ":refused")
            finally:
                if threading.current_thread().name == "progress":
                    finished.set()
        with patch.object(base_cache, "published_fingerprint", side_effect=fingerprint), patch.object(
            copied_label, "host_policy", side_effect=policy,
        ):
            first = threading.Thread(target=lookup, name="progress")
            second = threading.Thread(target=lookup, name="stale")
            first.start()
            self.assertTrue(inside.wait(5))
            second.start()
            release.set()
            first.join(5)
            second.join(5)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertCountEqual(["progress:ok", "stale:refused"], results)
        self.assertEqual(2, len(self.ledger(record).read_bytes().splitlines()))

    def test_scoped_policy_lookup_refuses_unsupported_enforcement_policy_or_default(self):
        # Exercise real policy parser, with trusted host execution boundaries mocked.
        for changed in ("none", "permissive", "policy", "path", "tool"):
            def run(argv, **kwargs):
                tool = Path(argv[0]).name
                if changed == "tool":
                    raise FileNotFoundError("unsupported tool")
                output = {"getenforce": "Enforcing\n", "sestatus": "Loaded policy name: targeted\n",
                          "matchpathcon": copied_label.SYSTEM + "\n"}[tool]
                if changed == "permissive" and tool == "getenforce":
                    output = "Permissive\n"
                if changed == "policy" and tool == "sestatus":
                    output = "Loaded policy name: mls\n"
                if changed == "path" and tool == "matchpathcon":
                    output = copied_label.UNCONFINED + "\n"
                return SimpleNamespace(stdout=output.encode())
            with self.subTest(changed=changed), patch.object(Path, "resolve", autospec=True, side_effect=lambda p, **kw: p), patch(
                "isolated_runs.recovery_host.trusted_root_path", return_value=(1, 2),
            ), patch.object(copied_label.subprocess, "run", side_effect=run):
                if changed == "none":
                    HOST_LABEL_POLICY(self.cache.root / "a" / "base.qcow2")
                else:
                    with self.assertRaises(RunError):
                        HOST_LABEL_POLICY(self.cache.root / "a" / "base.qcow2")

    def test_prepared_fixture_modes_do_not_depend_on_caller_umask(self):
        for mask in (0o022, 0o077):
            with self.subTest(umask=oct(mask)):
                previous = os.umask(mask)
                fixture = type(self)("test_original_bytes_and_security_unchanged_excluding_atime")
                self.addCleanup(fixture.doCleanups)
                try:
                    fixture.setUp()
                    for path in (fixture.root, fixture.storage.root, fixture.cache.root):
                        self.assertEqual(0o755, path.stat().st_mode & 0o777)
                    for path in (fixture.private_root, fixture.store.root):
                        self.assertEqual(0o700, path.stat().st_mode & 0o777)
                    self.assertEqual(fixture.private_root / "state", fixture.store.root)
                    self.assertNotIn(fixture.root, fixture.store.root.parents)
                    self.assertEqual(0o644, fixture.source.stat().st_mode & 0o777)
                    with fixture.cache.directory():
                        pass  # Keep the real production mode guard in this regression.
                finally:
                    fixture.doCleanups()
                    os.umask(previous)

    def allocation(self):
        class Allocated(RunError):
            pass
        captured = []
        real_allocate = self.store.allocate
        def allocate(backend, context, discover, role, scenario, **kwargs):
            captured.append(real_allocate(backend, context, lambda: [], role, scenario, **kwargs))
            raise Allocated("stop after durable allocation")
        real_storage = Storage
        def storage(root=STORAGE):
            return self.storage if root == STORAGE else real_storage(root)
        args = SimpleNamespace(role=str(self.root), scenario="kvm-rocky9-patroni-config", backend="kvm")
        with patch.object(cli.shutil, "which", return_value="/tool"), patch.object(
            cli, "managed_environment", return_value={},
        ), patch.object(cli, "parse_configuration", return_value={"platforms": [self.platform]}), patch.object(
            cli, "podman_context", return_value={},
        ), patch.object(managed_owned, "capture", return_value=self.origin), patch.object(
            managed_owned, "transport", side_effect=lambda *args: contextlib.nullcontext(),
        ), patch("isolated_runs.storage.Storage", side_effect=storage), patch.object(
            self.store, "allocate", side_effect=allocate,
        ):
            try:
                cli.run(args, self.store)
            except Allocated:
                pass
        return captured

    def existing_generation(self):
        record = self.resolve()
        role = self.root / "role"
        scenario = "kvm-rocky9-config"
        (role / "molecule" / scenario).mkdir(parents=True)
        data = self.store.allocate(
            "kvm", {"libvirt": "qemu:///system", "podman": {}}, lambda: [], role, scenario,
            managed_cache_owned={**self.origin, "protocol": managed_owned.COPY_PROTOCOL,
                                 "imports": {self.platform["name"]: record}},
        )
        ephemeral = str(self.store.ephemeral(data["id"]))
        current = {
            "platforms": [copy.deepcopy(self.platform)],
            "driver": {"name": "default", "options": {"managed": True},
                       "safe_files": [ephemeral + "/collections/*"]},
            "ansible": {"env": {"IDARSI_MOLECULE_BACKEND": "kvm"}},
            "_idarsi_effective_role": str(role), "_idarsi_effective_scenario": scenario,
            "_idarsi_effective_ephemeral": ephemeral, "_idarsi_effective_env": {},
        }
        recorded = copy.deepcopy(current)
        recorded["platforms"] = backends.validate_platforms(
            "kvm", recorded["platforms"], role / "molecule" / scenario, cache_mode="auto",
        )
        worker = {"pid": 99999, "start": "1", "boot": "33333333-3333-4333-8333-333333333333"}
        data.update(mode="supervised", status="running", config=recorded, workers=[worker], operations=[],
                    mutation_protocol="sealed-v1", admission_protocol=admission.PROTOCOL)
        self.store.save(data)
        return data, current, record, worker

    @contextlib.contextmanager
    def handoff(self, data, current):
        # Only external admission/supervisor/controller boundaries are mocked.
        # Keep PUBLIC resolution and the real platform/path validator intact.
        real_storage = Storage
        with patch.dict(os.environ, {"IDARSI_RUN_ID": data["id"], "IDARSI_HANDOFF": "v1"}, clear=True), patch.object(
            context, "parse_configuration", side_effect=lambda *args, **kwargs: copy.deepcopy(current),
        ), patch.object(admission, "authorize", return_value=data), patch.object(
            admission, "validate_existing", return_value=data,
        ), patch.object(managed_owned, "transport", side_effect=lambda *args: contextlib.nullcontext()), patch(
            "isolated_runs.storage.Storage",
            side_effect=lambda root=STORAGE: self.storage if root == STORAGE else real_storage(root),
        ):
            yield SimpleNamespace(role=data["role"], scenario=data["scenario"], backend="kvm")

    def test_public_resolution_uses_authenticated_copy_when_original_missing_or_rebound(self):
        data, current, record, _ = self.existing_generation()
        self.source.unlink()
        with self.handoff(data, current) as args:
            result, normalized = context.resolved(args, self.store)
            self.assertEqual(data["id"], result["generation"])
            self.assertEqual(data["config"], normalized)
        other = self.root / "different.qcow2"
        other.write_bytes(b"different original content")
        self.source.symlink_to(other)
        with self.handoff(data, current) as args:
            _, normalized = context.resolved(args, self.store, existing_config=copy.deepcopy(current))
        self.assertEqual(data["config"], normalized)
        self.assertTrue(Path(record["path"]).exists())

    def test_public_create_and_control_accept_deleted_then_rebound_original(self):
        data, current, record, worker = self.existing_generation()
        self.source.unlink()
        guest = {"id": "22222222-2222-4222-8222-222222222222", "name": "itr-" + "a" * 32,
                 "logical": self.platform["name"]}
        @contextlib.contextmanager
        def boundary(store, run, expected):
            yield store.load(run), worker
        def create(platforms):
            self.assertEqual(data["config"]["platforms"], platforms)
            updated = self.store.load(data["id"])
            updated["guests"] = [guest]
            self.store.save(updated)
            return [{"instance": guest["logical"]}]
        def backend(store, value):
            result = backends.Backend(store, value)
            result.storage = self.storage
            return result
        arguments = ["--role", data["role"], "--scenario", data["scenario"], "--backend", "kvm"]
        with self.handoff(data, current), patch.object(context, "Store", return_value=self.store), patch.object(
            admission, "mutation_boundary", side_effect=boundary,
        ), patch.object(context, "mapping"), patch.object(cli, "Backend") as create_backend, patch(
            "sys.stdout", new_callable=io.StringIO,
        ), patch.object(image_import, "source_file", side_effect=AssertionError("original reopened")):
            create_backend.return_value.create.side_effect = create
            self.assertEqual(0, context.main(["create", *arguments]))
            other = self.root / "replacement.qcow2"
            other.write_bytes(b"not the selected bytes")
            self.source.symlink_to(other)
            with patch.object(guest_control, "Backend", side_effect=backend), patch.object(
                guest_control, "inspect_domain", side_effect=["shut-off", "running"],
            ), patch.object(guest_control, "assert_exclusive"), patch.object(guest_control, "command") as command:
                self.assertEqual(0, context.main(["guest-start", *arguments, "--guest", guest["logical"]]))
                self.assertEqual("start", command.call_args.args[0][-2])
        final = self.store.load(data["id"])
        self.assertEqual(data["config"], final["config"])
        self.assertEqual("guest-start", final["operations"][-1]["action"])
        self.assertEqual(final["operations"][-1]["id"], final["operations"][-1]["completion"])
        self.assertTrue(Path(record["path"]).exists())

    def test_existing_copy_requires_authorization_live_scope_exact_config_and_valid_cache(self):
        data, current, record, _ = self.existing_generation()
        self.source.unlink()
        with self.handoff(data, current) as args:
            with patch.object(admission, "authorize", side_effect=RunError("not admitted")):
                with self.assertRaisesRegex(RunError, "not admitted"):
                    context.resolved(args, self.store)
            with patch.object(managed_owned, "transport", side_effect=RunError("original supervisor exited")):
                with self.assertRaisesRegex(RunError, "supervisor exited"):
                    context.resolved(args, self.store)
            for field in ("memory", "source", "ignore"):
                changed = copy.deepcopy(current)
                if field == "memory":
                    changed["platforms"][0]["memory_mb"] += 1024
                elif field == "source":
                    changed["platforms"][0]["image_path"] = str(self.root / "not-authorized")
                else:
                    changed["ignore_original"] = True
                with self.subTest(field=field):
                    with self.assertRaises(RunError):
                        context.resolved(args, self.store, existing_config=changed)
            path = Path(record["path"])
            path.chmod(0o644)
            with self.assertRaises(RunError):
                context.resolved(args, self.store)

    def test_new_allocation_and_unauthenticated_direct_copy_claim_still_require_original(self):
        data, current, _, _ = self.existing_generation()
        self.source.unlink()
        before = set(run["id"] for run in self.store.runs())
        with self.assertRaises(OSError):
            self.allocation()
        self.assertEqual(before, set(run["id"] for run in self.store.runs()))
        ephemeral = self.private_root / "direct-ephemeral"
        ephemeral.mkdir(mode=0o700)
        direct = copy.deepcopy(current)
        direct["_idarsi_effective_ephemeral"] = str(ephemeral)
        direct["driver"]["safe_files"] = [str(ephemeral / "collections" / "*")]
        args = SimpleNamespace(role=data["role"], scenario=data["scenario"], backend="kvm")
        with patch.dict(os.environ, {}, clear=True), patch.object(
            context, "parse_configuration", return_value=direct,
        ):
            with self.assertRaises(OSError):
                context.resolved(args, self.store)

    def test_actual_image_shape_allocates_distinct_resolved_capability_without_config_substitution(self):
        original = copy.deepcopy(self.platform)
        captured = self.allocation()
        self.assertEqual(1, len(captured))
        capability = captured[0][managed_owned.KEY]
        self.assertEqual(managed_owned.COPY_PROTOCOL, capability["protocol"])
        record = capability["imports"][self.platform["name"]]
        self.assertEqual(image_import.SOURCE_PROTOCOL, record["binding"]["recipe"]["source_identity_protocol"])
        self.assertEqual(str(self.source), record["binding"]["recipe"]["path"])
        self.assertEqual(original, self.platform)
        self.assertNotIn("_base_binding", self.platform)
        self.assertNotEqual(str(self.source), record["path"])
        self.assertEqual(self.source.read_bytes(), Path(record["path"]).read_bytes())
        self.assertEqual(record, self.store.load(captured[0]["id"])[managed_owned.KEY]["imports"][self.platform["name"]])

    def test_qemu_account_is_input_only_not_runtime_backing(self):
        actual = os.fstat
        source_identity = (self.source.stat().st_dev, self.source.stat().st_ino)
        service_uid = os.getuid() + 10000  # Synthetic NSS service account.
        def info(fd):
            value = actual(fd)
            if (value.st_dev, value.st_ino) == source_identity:
                changed = {key: getattr(value, key) for key in (
                    "st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink",
                    "st_size", "st_mtime_ns", "st_ctime_ns",
                )}
                changed["st_uid"] = service_uid
                return SimpleNamespace(**changed)
            return value
        with patch.object(image_import.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=service_uid)), patch.object(
            image_import.os, "fstat", side_effect=info,
        ):
            record = self.resolve()
        runtime = managed_owned.copied_platform(
            {managed_owned.KEY: {**self.origin, "protocol": managed_owned.COPY_PROTOCOL,
                                "imports": {self.platform["name"]: record}}},
            self.platform, self.storage,
        )
        self.assertEqual(record["path"], runtime["image_path"])
        self.assertNotEqual(str(self.source), runtime["image_path"])
        self.assertIn("_image_import_binding", runtime)
        self.assertNotIn("_base_binding", runtime)

    def test_unknown_owner_and_missing_qemu_account_refuse(self):
        actual = os.fstat
        inode = self.source.stat().st_ino
        def info(fd):
            value = actual(fd)
            if value.st_ino == inode:
                fields = list(value)
                fields[4] = os.getuid() + 20000
                return os.stat_result(fields)
            return value
        with patch.object(image_import.pwd, "getpwnam", side_effect=KeyError), patch.object(
            image_import.os, "fstat", side_effect=info,
        ):
            with self.assertRaises(RunError):
                self.allocation()
        self.assertEqual([], self.store.runs())

    def test_private_file_private_ancestor_and_group_only_inputs_refuse_preallocation(self):
        for mode in (0o600, 0o640, 0o604):
            self.source.chmod(mode)
            with self.subTest(file_mode=oct(mode)):
                with self.assertRaises(RunError):
                    self.allocation()
        self.source.chmod(0o644)
        for mode in (0o700, 0o750, 0o705):
            self.root.chmod(mode)
            with self.subTest(ancestor_mode=oct(mode)):
                with self.assertRaises(RunError):
                    self.allocation()
        self.root.chmod(0o755)
        self.assertEqual([], self.store.runs())

    def test_access_default_acl_unknown_acl_and_remote_filesystems_refuse(self):
        absent = image_import.os.getxattr
        for kind in ("file-access", "directory-access", "directory-default", "unknown"):
            def xattr(target, name, *args, **kwargs):
                if name.startswith("system.posix_acl"):
                    path = Path(os.readlink(target)) if isinstance(target, str) and target.startswith("/proc/self/fd/") else None
                    matching = (
                        kind == "file-access" and path == self.source and name.endswith("_access")
                        or kind == "directory-access" and path == self.root and name.endswith("_access")
                        or kind == "directory-default" and path == self.root and name.endswith("_default")
                    )
                    if matching:
                        return b"synthetic named-user denial"
                    if kind == "unknown":
                        raise PermissionError("ACL unreadable")
                return absent(target, name, *args, **kwargs)
            with self.subTest(kind=kind), patch.object(image_import.os, "getxattr", side_effect=xattr):
                with self.assertRaises(RunError):
                    self.allocation()
        with patch("isolated_runs.recovery_system.containing", return_value={"filesystem": "nfs4"}):
            with self.assertRaisesRegex(RunError, "fields=filesystem"):
                self.allocation()
        self.assertEqual([], self.store.runs())

    def test_search_only_namespace_passes_but_public_metadata_never_discloses_input(self):
        directory = self.root / "unlisted-inputs"
        directory.mkdir(mode=0o711)
        directory.chmod(0o711)
        self.source = self.source.rename(directory / "selected.qcow2")
        self.platform["image_path"] = str(self.source)
        record = self.resolve()
        for name in ("intent.json", "provenance.json"):
            text = (Path(record["path"]).parent / name).read_text()
            self.assertNotIn(str(self.source), text)
            self.assertNotIn(directory.name, text)
            self.assertNotIn("selected.qcow2", text)
            value = json.loads(text)
            self.assertNotIn("sources", value)
            self.assertNotIn("path", value["recipe"])
            self.assertIn("path_sha256", value["recipe"])
        self.assertEqual(image_import.SHARING_POLICY, record["binding"]["recipe"]["sharing_policy"])

    def test_permission_revocation_before_publication_and_warm_input_lookup_refuse(self):
        binding = self.bind()
        actual = image_import.destination_fingerprint
        def revoke(path, size):
            value = actual(path, size)
            self.source.chmod(0o600)
            return value
        with patch.object(image_import, "destination_fingerprint", side_effect=revoke):
            with self.assertRaises(RunError):
                self.cache.publish(binding, self.source)
        self.assertFalse((self.cache.root / binding["key"]).exists())
        for stage in self.cache.root.glob(".staging-*"):
            self.assertEqual(0o700, stage.stat().st_mode & 0o777)
        self.source.chmod(0o644)
        self.resolve()
        self.source.chmod(0o600)
        with patch.object(self.cache, "lookup", side_effect=AssertionError("private input must not reach warm lookup")):
            with self.assertRaises(RunError):
                self.resolve()
            self.source.chmod(0o644)
            self.root.chmod(0o700)
            with self.assertRaises(RunError):
                self.resolve()
            self.root.chmod(0o755)

    def test_ancestor_permission_revocation_during_copy_refuses(self):
        binding = self.bind()
        actual = os.read
        changed = False
        def revoke(fd, size):
            nonlocal changed
            block = actual(fd, size)
            if block and not changed:
                changed = True
                self.root.chmod(0o700)
            return block
        with patch.object(image_import.os, "read", side_effect=revoke):
            with self.assertRaises(RunError):
                self.cache.publish(binding, self.source)
        self.root.chmod(0o755)
        self.assertFalse((self.cache.root / binding["key"]).exists())

    def test_old_import_protocol_cannot_be_reclassified_as_shareable(self):
        binding = self.bind()
        old = copy.deepcopy(binding)
        old["recipe"]["revision"] = "managed-image-import-v1"
        old["recipe"]["source_identity_protocol"] = "managed-image-import-source-v1"
        old["recipe"].pop("sharing_policy")
        with self.assertRaises(RunError):
            image_import.validate(old)
        with self.assertRaises(RunError):
            self.cache.lookup(old)
        old = copy.deepcopy(binding)
        old["recipe"]["revision"] = "managed-image-import-v2"
        old["recipe"]["source_identity_protocol"] = "managed-image-import-source-v2"
        old["recipe"].pop("label_policy")
        with self.assertRaises(RunError):
            self.cache.lookup(old)

    def test_unsafe_mode_hardlink_alias_and_shared_ancestor_refuse_before_allocation(self):
        self.source.chmod(0o666)
        with self.assertRaises(RunError):
            self.allocation()
        self.source.chmod(0o644)
        hardlink = self.root / "second-link"
        os.link(self.source, hardlink)
        with self.assertRaises(RunError):
            self.allocation()
        hardlink.unlink()
        alias = self.root / "alias.qcow2"
        alias.symlink_to(self.source)
        self.platform["image_path"] = str(alias)
        with self.assertRaises((RunError, OSError)):
            self.allocation()
        self.platform["image_path"] = str(self.source)
        self.root.chmod(0o770)
        with self.assertRaises(RunError):
            self.allocation()
        self.assertEqual([], self.store.runs())

    def test_backing_external_data_encryption_and_wrong_format_refuse_preallocation(self):
        invalid = [
            {"format": "raw"}, {"format": "qcow2", "backing-filename": "hidden"},
            {"format": "qcow2", "full-backing-filename": "/hidden"},
            {"format": "qcow2", "format-specific": {"data": {"data-file": "hidden"}}},
            {"format": "qcow2", "encrypted": True},
            {"format": "qcow2", "format-specific": {"data": {"encrypt": {"format": "luks"}}}},
        ]
        for descriptor in invalid:
            with self.subTest(descriptor=descriptor), patch.object(
                image_import, "command", return_value=json.dumps(descriptor),
            ):
                with self.assertRaises(RunError):
                    self.allocation()
        self.assertEqual([], self.store.runs())

    def test_source_descriptor_probe_requires_inherited_fd_and_readonly_check(self):
        self.bind()
        self.assertEqual(["info", "check"], [argv[1] for argv, kwargs in self.commands])
        def missing_fd(argv, **kwargs):
            raise RunError("descriptor not inherited")
        with patch.object(image_import, "command", side_effect=missing_fd):
            with self.assertRaisesRegex(RunError, "not inherited"):
                self.bind()

    def test_original_bytes_and_security_unchanged_excluding_atime(self):
        original = self.source.read_bytes()
        with image_import.source_file(str(self.source)) as fd:
            before = image_import.security(fd)
        self.resolve()
        with image_import.source_file(str(self.source)) as fd:
            self.assertEqual(before, image_import.security(fd))
        self.assertEqual(original, self.source.read_bytes())

    def test_source_replacement_and_mutation_before_copy_refuse(self):
        binding = self.bind()
        self.source.write_bytes(b"changed")
        with self.assertRaises(RunError):
            self.cache.publish(binding, self.source)
        binding = self.bind()
        self.source.rename(self.root / "original")
        self.source.write_bytes(b"changed")
        with self.assertRaises(RunError):
            self.cache.publish(binding, self.source)

    def test_bounded_copy_rejects_truncation_growth_and_wrong_stream_digest(self):
        binding = self.bind()
        target = self.root / "destination"
        with target.open("wb") as output:
            actual = os.read
            for failure in ("short", "growth", "corrupt"):
                def read(fd, size):
                    if failure == "short":
                        return b""
                    if failure == "growth" and size == 1:
                        return b"x"
                    value = actual(fd, size)
                    return b"x" * len(value) if failure == "corrupt" else value
                with self.subTest(failure=failure), patch.object(image_import.os, "read", side_effect=read):
                    with self.assertRaises(RunError):
                        image_import.copy_bound(binding, output.fileno())

    def test_independent_destination_digest_corruption_refuses_publication(self):
        binding = self.bind()
        actual = image_import.destination_fingerprint
        def corrupt(path, size):
            value = actual(path, size)
            if Path(path).name == "base.qcow2":
                value["sha256"] = "0" * 64
            return value
        with patch.object(image_import, "destination_fingerprint", side_effect=corrupt):
            with self.assertRaisesRegex(RunError, "destination bytes"):
                self.cache.publish(binding, self.source)
        self.assertFalse((self.cache.root / binding["key"]).exists())

    def test_concurrent_source_write_during_copy_refuses_even_when_read_bytes_match(self):
        binding = self.bind()
        actual = os.read
        changed = False
        def read(fd, size):
            nonlocal changed
            block = actual(fd, size)
            if block and not changed:
                changed = True
                self.source.write_bytes(b"x" * binding["recipe"]["size"])
            return block
        with patch.object(image_import.os, "read", side_effect=read):
            with self.assertRaisesRegex(RunError, "source changed"):
                self.cache.publish(binding, self.source)
        self.assertFalse((self.cache.root / binding["key"]).exists())

    def test_hit_provenance_must_equal_selected_source_digest(self):
        record = self.resolve()
        path = Path(record["path"]).parent / "provenance.json"
        value = json.loads(path.read_text())
        value["image"]["sha256"] = "0" * 64
        path.chmod(0o644)
        path.write_text(json.dumps(value))
        path.chmod(0o444)
        with self.assertRaisesRegex(RunError, "selected source bytes"):
            self.cache.lookup(record["binding"])

    def test_source_change_during_hit_validation_refuses_before_allocation(self):
        self.resolve()
        actual = base_cache.BaseCache.lookup
        def changed(cache, binding):
            value = actual(cache, binding)
            self.source.write_bytes(b"changed during cache hit")
            return value
        with patch.object(base_cache.BaseCache, "lookup", side_effect=changed, autospec=True):
            with self.assertRaisesRegex(RunError, "identity/security changed"):
                self.allocation()
        self.assertEqual([], self.store.runs())

    def test_repeat_hit_one_publication_no_builder_and_no_original_dependency_after_resolution(self):
        first = self.resolve()
        with patch.object(self.cache, "publish", side_effect=AssertionError("must hit")):
            self.assertEqual(first, self.resolve())
        self.source.unlink()
        data = {managed_owned.KEY: {**self.origin, "protocol": managed_owned.COPY_PROTOCOL,
                                   "imports": {self.platform["name"]: first}}}
        with patch.object(image_import, "source_file", side_effect=AssertionError("original must not reopen")):
            runtime = managed_owned.copied_platform(data, self.platform, self.storage)
            self.cache.verify_bound_image(first["binding"], runtime["image_path"])
            managed_owned.validate_copy_records(data[managed_owned.KEY]["imports"], self.storage)
        self.source.write_bytes(b"new generation source")
        self.source.chmod(0o644)
        second = self.resolve()
        self.assertNotEqual(first["binding"]["key"], second["binding"]["key"])
        self.assertTrue(Path(first["path"]).exists(), "no shared cache GC")

    def test_backend_journals_copy_as_managed_base_after_original_disappears(self):
        record = self.resolve()
        data = self.store.allocate("kvm", {"libvirt": "qemu:///system"}, lambda: [], self.root, "fixture",
                                   managed_cache_owned={**self.origin, "protocol": managed_owned.COPY_PROTOCOL,
                                                        "imports": {self.platform["name"]: record}})
        data.update(mode="supervised", status="running", mutation_protocol="sealed-v1",
                    admission_protocol=admission.PROTOCOL, config={"platforms": [copy.deepcopy(self.platform)]})
        guest = {"logical": self.platform["name"], "id": "22222222-2222-4222-8222-222222222222",
                 "name": "itr-" + "a" * 32, "disk": None}
        data["guests"].append(guest)
        self.store.save(data)
        backend = backends.Backend(self.store, data)
        backend.storage = self.storage
        self.source.unlink()
        with patch.object(image_import, "source_file", side_effect=AssertionError("original reopened")):
            runtime = backend.cached_platform(self.platform, 0)
            with patch.object(backend, "owned_domain", return_value=None), patch.object(
                backends, "image_chain", side_effect=lambda path, **kwargs: {
                    "version": 1, "complete": True, "provenance": "qemu-img-before-start",
                    "members": [member(Path(path), "qcow2")],
                },
            ), patch.object(backend, "provision_domain", return_value={}):
                backend.create_domain(guest, runtime, 0)
            peer = self.store.allocate("kvm", data["context"], lambda: [], self.root, "older")
            peer["guests"] = [{"source_chain": {
                "version": 1, "complete": True, "provenance": "qemu-img-before-start",
                "members": [{"path": str(self.source), "format": "qcow2", "device": 9999, "inode": 123456789}],
            }}]
            self.store.save(peer)
            with patch.object(guest_control, "command", return_value=guest["id"]):
                guest_control.assert_exclusive(backend, guest)
                peer["guests"][0]["source_chain"]["members"][0]["path"] = guest["disks"][0]["path"]
                self.store.save(peer)
                with self.assertRaisesRegex(RunError, "pending private-disk dependency"):
                    guest_control.assert_exclusive(backend, guest)
                peer["guests"][0]["source_chain"]["members"][0]["path"] = str(self.source)
                self.store.save(peer)
            with patch.object(backend, "owned_domain", return_value=None), patch.object(
                managed_owned, "validate",
            ), patch.object(backends, "command", return_value=""):
                backend.destroy_owned_guest(guest)
        self.assertEqual(record, guest["managed_base"])
        self.assertTrue(Path(record["path"]).exists(), "run cleanup must not GC shared copy")
        self.assertFalse(Path(guest["disks"][0]["path"]).exists())
        self.assertEqual(self.platform, data["config"]["platforms"][0])
        self.assertEqual(record["path"], guest["source_chain"]["members"][0]["path"])

    def test_guest_restart_verifies_copy_without_reopening_original(self):
        record = self.resolve()
        guest = {"id": "22222222-2222-4222-8222-222222222222", "logical": self.platform["name"]}
        data = self.store.allocate("kvm", {"libvirt": "qemu:///system"}, lambda: [], self.root, "fixture",
                                   managed_cache_owned={**self.origin, "protocol": managed_owned.COPY_PROTOCOL,
                                                        "imports": {self.platform["name"]: record}})
        data.update(mode="supervised", mutation_protocol="sealed-v1", admission_protocol=admission.PROTOCOL,
                    guests=[guest], config={"platforms": [copy.deepcopy(self.platform)]})
        backend = backends.Backend(self.store, data)
        backend.storage = self.storage
        operation = guest_control.intent(
            SimpleNamespace(action="guest-start", guest=self.platform["name"]), guest,
            {"pid": 99999, "start": "1", "boot": "33333333-3333-4333-8333-333333333333"},
        )
        self.source.unlink()
        with patch.object(guest_control, "Backend", return_value=backend), patch.object(
            managed_owned, "transport", side_effect=lambda *args: contextlib.nullcontext(),
        ), patch.object(guest_control, "inspect_domain", side_effect=["shut-off", "running"]), patch.object(
            guest_control, "assert_exclusive",
        ), patch.object(guest_control, "command") as command, patch.object(
            image_import, "source_file", side_effect=AssertionError("original reopened"),
        ):
            result = guest_control.execute(self.store, data, operation)
        self.assertTrue(result["changed"])
        self.assertEqual("start", command.call_args.args[0][-2])

    def test_two_consumers_serialize_to_one_publication_without_builder(self):
        consumer_fixture.run_owned_fixture(CONSUMER_HELPER_SHA256)

    def _exercise_two_consumers(self):
        report_root, token = self._consumer_report_root, self._consumer_token
        original_bytes = self.source.read_bytes()
        with image_import.source_file(str(self.source)) as fd:
            original_security = image_import.security(fd)
        barrier = threading.Barrier(2)
        results, errors = [], []

        def consumer():
            try:
                barrier.wait(timeout=3)
                results.append(self.resolve())
            except BaseException as error:
                errors.append(error)

        publication_patch = patch.object(
            self.cache, "publish", wraps=self.cache.publish
        )
        publication = publication_patch.start()
        threads = self._consumer_threads = []
        try:
            threads.extend(threading.Thread(target=consumer) for _ in range(2))
            consumer_fixture._register_consumers(self)
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=5)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual([], errors)
            self.assertEqual(1, publication.call_count)
            self.assertEqual(2, len(results))
            self.assertEqual(results[0], results[1])
            self.assertTrue(all(argv[0] == "qemu-img" for argv, _ in self.commands))
            with image_import.source_file(str(self.source)) as fd:
                self.assertEqual(original_security, image_import.security(fd))
            self.assertEqual(original_bytes, self.source.read_bytes())
            record = results[0]
            image = Path(record["path"])
            self.assertEqual(original_bytes, image.read_bytes())
            self.assertEqual(image, self.cache.lookup(record["binding"]))
            provenance = json.loads((image.parent / "provenance.json").read_text())
            self.assertEqual(
                record["binding"]["recipe"]["sha256"], provenance["image"]["sha256"]
            )
            self.assertEqual(
                image_import.public_binding(record["binding"]),
                json.loads((image.parent / "intent.json").read_text()),
            )
        finally:
            consumer_fixture.drain_or_park(threads, report_root, token)
            publication_patch.stop()

    def test_identical_platform_inputs_share_resolved_authority_without_reopening_original(self):
        actual = image_import.resolve
        def resolved_then_removed(platform, raw, cache):
            value = actual(platform, raw, cache)
            self.source.unlink()
            return value
        with patch.object(image_import, "resolve", side_effect=resolved_then_removed) as resolve:
            capability = managed_owned.resolve_imports(
                self.origin, [self.platform, dict(self.platform, name="second")],
                {self.platform["name"]: str(self.source), "second": str(self.source)}, self.storage,
            )
        self.assertEqual(1, resolve.call_count)
        self.assertEqual(capability["imports"]["second"], capability["imports"][self.platform["name"]])

    def test_noreplace_existing_winner_is_verified_never_deleted_or_replaced(self):
        binding = self.bind()
        first = self.cache.publish(binding, self.source)
        inode = first.stat().st_ino
        self.assertEqual(first, self.cache.publish(binding, self.source))
        self.assertEqual(inode, first.stat().st_ino)
        self.assertEqual(self.source.read_bytes(), first.read_bytes())

    def test_final_source_check_honors_callback_and_source_kind_dispatch(self):
        binding = self.bind()
        def checked(value):
            self.assertEqual(binding, value)
            image_import.verify_sources(value)
        with patch.object(base_cache, "verify_sources", side_effect=AssertionError("callback bypass")):
            calls = []
            def callback(value):
                calls.append(value)
                checked(value)
            self.cache.publish(binding, self.source, source_check=callback)
        self.assertEqual([binding, binding, binding], calls)

    def test_stage_directory_image_and_metadata_labels_are_checked(self):
        binding = self.bind()
        for role in ("directory", "base.qcow2", "provenance.json", "intent.json"):
            def label(fd):
                path = Path(os.readlink("/proc/self/fd/" + str(fd)))
                if path.name == role or (role == "directory" and path.name.startswith(".staging-")):
                    raise RunError("wrong actual label")
            with self.subTest(role=role), patch.object(base_cache, "require_label", side_effect=label):
                with self.assertRaisesRegex(RunError, "wrong actual label"):
                    self.cache.publish(binding, self.source)
            self.assertFalse((self.cache.root / binding["key"]).exists())

    def test_copy_and_metadata_fsync_errors_prevent_allocation(self):
        binding = self.bind()
        actual = os.fsync
        for name in ("base.qcow2", "provenance.json"):
            def fsync(fd):
                path = Path(os.readlink("/proc/self/fd/" + str(fd)))
                if path.name == name:
                    raise OSError("metadata fsync")
                return actual(fd)
            with self.subTest(name=name), patch.object(base_cache.os, "fsync", side_effect=fsync):
                with self.assertRaises(OSError):
                    self.allocation()
            self.assertFalse((self.cache.root / binding["key"]).exists())
        self.assertEqual([], self.store.runs())

    def test_wrong_source_stage_image_metadata_labels_and_fsync_refuse(self):
        binding = self.bind()
        with patch.object(base_cache, "require_label", side_effect=RunError("wrong source label")):
            with self.assertRaises(RunError):
                self.bind()
        with patch.object(base_cache.os, "fsync", side_effect=OSError("fsync")):
            with self.assertRaises(OSError):
                self.cache.publish(binding, self.source)
        self.assertFalse((self.cache.root / binding["key"]).exists())
        self.assertEqual(0o644, self.source.stat().st_mode & 0o777)

    def test_backing_source_security_optout_does_not_disable_dynamic_overlay(self):
        record = self.resolve()
        import xml.etree.ElementTree as ET
        root = ET.fromstring('<domain><seclabel type="dynamic"/><devices><disk device="disk">'
                             '<source file="/private/overlay"/><target dev="vda"/></disk></devices></domain>')
        base_cache_security.bind_xml(root, "/private/overlay", record["path"])
        self.assertIsNone(root.find("./devices/disk/source/seclabel"))
        self.assertEqual("dynamic", root.find("seclabel").get("type"))
        self.assertEqual({"dac", "selinux"}, {
            node.get("model") for node in root.findall("./devices/disk/backingStore/source/seclabel")
        })
        self.assertEqual(0o444, Path(record["path"]).stat().st_mode & 0o777)
        self.assertEqual(os.getuid(), Path(record["path"]).stat().st_uid)
        self.assertEqual(0o555, Path(record["path"]).parent.stat().st_mode & 0o777)
        provenance = json.loads((Path(record["path"]).parent / "provenance.json").read_text())
        self.assertIn("import_input", provenance)
        self.assertNotIn("sealed_source", provenance, "original input must not be claimed immutable")

    def test_direct_configuration_is_unchanged_and_has_no_copy_authority(self):
        normalized, = backends.validate_platforms("kvm", [self.platform], self.root, cache_mode="off")
        self.assertEqual(str(self.source), normalized["image_path"])
        self.assertNotIn("_image_import_binding", normalized)
        self.assertEqual(normalized, managed_owned.copied_platform({}, normalized, self.storage))


if __name__ == "__main__":
    unittest.main()
