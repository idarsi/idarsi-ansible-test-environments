"""Managed cache fixtures: private files and mocked commands, never real VMs."""

import concurrent.futures
import copy
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import backends, base_cache, base_cache_security, cooperative_stop
from isolated_runs.state import RunError, Store
from isolated_runs.storage import Storage


class CacheFixture:
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.iso = self.root / "fixture.iso"
        self.iso.write_bytes(b"fixture ISO")
        self.ks = self.root / "fixture.ks"
        self.ks.write_text(
            "@@NETWORK_CONFIGURATION@@\nuser @@SSH_USER@@\nkey @@SSH_PUBLIC_KEY@@\n",
        )
        self.platform = backends.validate_platforms("kvm", [{
            "name": "requested", "install_source": str(self.iso),
            "kickstart": str(self.ks), "data_disks": [{"name": "data", "size_gb": 1}],
        }], self.root, cache_mode="auto")[0]
        self.binding = self.platform["_base_binding"]
        storage = self.root / "storage"
        storage.mkdir()
        self.cache = base_cache.BaseCache(Storage(storage))
        self.cache.root.mkdir(mode=0o755)
        self.cache.root.chmod(0o755)
        labels = patch.object(
            base_cache_security.os, "getxattr",
            return_value=b"system_u:object_r:virt_content_t:s0",
        )
        labels.start()
        self.addCleanup(labels.stop)
        self.sealed = self.root / "sealed.qcow2"
        self.sealed.write_bytes(b"fixture sealed image")
        mocker = patch.object(base_cache, "command", side_effect=lambda argv: (
            json.dumps({"format": "qcow2"}) if argv[1] == "info" else ""
        ))
        mocker.start()
        self.addCleanup(mocker.stop)


class CacheTests(CacheFixture, unittest.TestCase):
    def test_cold_publish_and_warm_lookup(self):
        self.assertIsNone(self.cache.lookup(self.binding))
        with self.cache.acquire(self.binding, lambda: None):
            image = self.cache.publish(self.binding, self.sealed)
        self.assertEqual(b"fixture sealed image", image.read_bytes())
        self.assertEqual(image, self.cache.lookup(self.binding))
        metadata = json.loads((image.parent / "provenance.json").read_text())
        self.assertEqual(self.binding["sources"], metadata["sources"])
        self.assertEqual(0o444, image.stat().st_mode & 0o777)

    def test_publication_never_replaces_or_deletes_winner(self):
        image = self.cache.publish(self.binding, self.sealed)
        before = image.stat()
        self.sealed.write_bytes(b"different losing image")
        self.assertEqual(image, self.cache.publish(self.binding, self.sealed))
        self.assertEqual(before.st_ino, image.stat().st_ino)
        self.assertEqual(b"fixture sealed image", image.read_bytes())

    def test_concurrent_no_replace_publication(self):
        # Bypass key serialisation deliberately to exercise the final commit race.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            images = list(executor.map(
                lambda _: self.cache.publish(self.binding, self.sealed), range(2),
            ))
        self.assertEqual(images[0], images[1])
        self.assertEqual(1, len([
            path for path in self.cache.root.glob("*/provenance.json")
            if not path.parent.name.startswith(".")
        ]))
        self.assertEqual(b"fixture sealed image", images[0].read_bytes())

    def test_failed_publication_retains_winner(self):
        image = self.cache.publish(self.binding, self.sealed)
        with patch.object(base_cache.os, "fsync", side_effect=OSError("fixture fsync failure")):
            with self.assertRaises(OSError):
                self.cache.publish(self.binding, self.sealed)
        self.assertTrue(image.exists())

    def test_directory_fsync_failure_after_commit_never_removes_base(self):
        sync = os.fsync
        committed = self.cache.root / self.binding["key"] / "base.qcow2"

        def fail_after_commit(fd):
            if committed.exists():
                raise OSError("fixture committed fsync failure")
            return sync(fd)

        with patch.object(base_cache.os, "fsync", side_effect=fail_after_commit):
            with self.assertRaisesRegex(OSError, "committed"):
                self.cache.publish(self.binding, self.sealed)
        self.assertEqual(committed, self.cache.lookup(self.binding))

    def test_source_mutation_refuses_before_build(self):
        self.iso.write_bytes(b"changed")
        with self.assertRaisesRegex(RunError, "changed"):
            with self.cache.acquire(self.binding, lambda: None):
                self.fail("must not acquire changed recipe")

    def test_source_ctime_only_changes_preserve_exact_normalized_authority(self):
        before = self.iso.stat()
        self.iso.chmod(before.st_mode & 0o777)
        self.ks.chmod(self.ks.stat().st_mode & 0o777)
        self.assertNotEqual(before.st_ctime_ns, self.iso.stat().st_ctime_ns)
        base_cache.verify_sources(self.binding)
        raw = {key: value for key, value in self.platform.items() if not key.startswith("_")}
        actual, = backends.validate_platforms("kvm", [raw], self.root, cache_mode="auto")
        self.assertEqual(self.platform, actual)  # No comparator projection/filter.
        self.assertTrue(self.cache.publish(self.binding, self.sealed).exists())

    def test_source_content_change_with_restored_mtime_is_refused(self):
        before = self.iso.stat()
        self.iso.write_bytes(b"changed ISO")
        os.utime(self.iso, ns=(before.st_atime_ns, before.st_mtime_ns))
        with self.assertRaisesRegex(RunError, "Bound ISO/kickstart changed"):
            base_cache.verify_sources(self.binding)

    def test_source_inode_replacement_with_identical_bytes_and_mtime_is_refused(self):
        before = self.iso.stat()
        replacement = self.root / "replacement.iso"
        replacement.write_bytes(self.iso.read_bytes())
        os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
        os.replace(replacement, self.iso)
        with self.assertRaisesRegex(RunError, "Bound ISO/kickstart changed"):
            base_cache.verify_sources(self.binding)

    def test_source_mtime_only_change_is_refused(self):
        before = self.iso.stat()
        os.utime(self.iso, ns=(before.st_atime_ns, before.st_mtime_ns + 1))
        with self.assertRaisesRegex(RunError, "Bound ISO/kickstart changed"):
            base_cache.verify_sources(self.binding)

    def test_bound_source_symlink_substitution_is_refused(self):
        original = self.root / "original.iso"
        self.iso.rename(original)
        self.iso.symlink_to(original)
        with self.assertRaises(OSError):
            base_cache.verify_sources(self.binding)

    def test_source_security_metadata_change_during_hash_is_refused(self):
        read = os.read
        changed = False

        def changing(fd, size):
            nonlocal changed
            result = read(fd, size)
            if not changed:
                os.fchmod(fd, os.fstat(fd).st_mode & 0o777)
                changed = True
            return result

        with patch.object(base_cache.os, "read", side_effect=changing):
            with self.assertRaisesRegex(RunError, "changed while reading"):
                base_cache.verify_sources(self.binding)

    def test_source_changed_fields_are_finite_and_iso_reads_do_not_retry_ctime(self):
        read, changed = os.read, False
        def changing(fd, size):
            nonlocal changed
            block = read(fd, size)
            if block and not changed:
                changed = True
                os.fchmod(fd, os.fstat(fd).st_mode & 0o777)
            return block
        with patch.object(base_cache.os, "read", side_effect=changing):
            with self.assertRaises(base_cache.FingerprintChanged) as error:
                base_cache.verify_sources(self.binding)
        self.assertEqual(("ctime",), error.exception.fields)
        self.assertEqual("Cache source changed while reading; fields=ctime", str(error.exception))

    def test_legacy_source_authority_is_not_silently_refreshed(self):
        binding = copy.deepcopy(self.binding)
        binding["recipe"].pop("source_identity_protocol")
        with self.assertRaisesRegex(RunError, "Incompatible managed source identity"):
            base_cache.verify_sources(binding)

    def test_source_mutation_during_copy_never_publishes(self):
        original = base_cache.standalone

        def changed(path):
            original(path)
            self.ks.write_text("changed after copy")

        with patch.object(base_cache, "standalone", side_effect=changed):
            with self.assertRaisesRegex(RunError, "changed"):
                self.cache.publish(self.binding, self.sealed)
        self.assertFalse((self.cache.root / self.binding["key"]).exists())

    def test_bounded_wait_preserves_lock_inode(self):
        with self.cache.directory():
            pass
        path = self.cache.root / (self.binding["key"] + ".lock")
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        inode = path.stat().st_ino
        with self.assertRaisesRegex(RunError, "Timed out"):
            with self.cache.acquire(self.binding, lambda: None, timeout=0):
                self.fail()
        self.assertEqual(inode, path.stat().st_ino)

    def test_symlink_source_and_namespace_refused(self):
        alias = self.root / "alias.iso"
        alias.symlink_to(self.iso)
        with self.assertRaises(OSError):
            base_cache.fingerprint(alias)
        self.cache.root.rmdir()
        self.cache.root.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(OSError):
            self.cache.lookup(self.binding)

    def test_mutation_while_hashing_refuses_and_preserves_source(self):
        read = os.read
        mutated = False

        def mutate(fd, length):
            nonlocal mutated
            block = read(fd, length)
            if not mutated:
                mutated = True
                self.iso.write_bytes(b"fixture changed during hash")
            return block

        with patch.object(base_cache.os, "read", side_effect=mutate):
            with self.assertRaisesRegex(RunError, "changed while reading"):
                base_cache.fingerprint(self.iso)
        self.assertEqual(b"fixture changed during hash", self.iso.read_bytes())

    def test_changed_published_image_refused_without_repair(self):
        image = self.cache.publish(self.binding, self.sealed)
        image.chmod(0o644)
        image.write_bytes(b"tampered")
        image.chmod(0o444)
        with self.assertRaisesRegex(RunError, "content changed"):
            self.cache.lookup(self.binding)
        self.assertEqual(b"tampered", image.read_bytes())

    def test_backing_external_data_or_invalid_qcow_refused(self):
        for info in (
            {"format": "raw"}, {"format": "qcow2", "backing-filename": "foreign"},
            {"format": "qcow2", "format-specific": {"data": {"data-file": "foreign"}}},
        ):
            with self.subTest(info=info), patch.object(
                base_cache, "command", return_value=json.dumps(info),
            ), self.assertRaises(RunError):
                self.cache.publish(self.binding, self.sealed)
        self.assertIsNone(self.cache.lookup(self.binding))

    def test_hardlinked_lock_refused_and_stop_checked_before_wait(self):
        with self.cache.directory():
            pass
        lock = self.cache.root / (self.binding["key"] + ".lock")
        lock.write_bytes(b"")
        lock.chmod(0o600)
        os.link(lock, self.root / "alias.lock")
        with self.assertRaisesRegex(RunError, "lock"):
            with self.cache.acquire(self.binding, lambda: None):
                self.fail()
        lock.unlink()
        with self.assertRaisesRegex(RunError, "cancelled"):
            with self.cache.acquire(
                self.binding, lambda: (_ for _ in ()).throw(RunError("cancelled")),
            ):
                self.fail()

    def test_off_url_tree_and_invalid_modes(self):
        for source in (str(self.iso), "https://example.invalid/tree", str(self.root)):
            for mode in ("auto", "off"):
                with self.subTest(source=source, mode=mode):
                    item = backends.validate_platforms("kvm", [{
                        "name": "fixture", "install_source": source, "kickstart": str(self.ks),
                    }], self.root, cache_mode=mode)[0]
                    self.assertEqual(
                        mode == "auto" and source == str(self.iso), bool(item["_base_binding"]),
                    )
        with self.assertRaisesRegex(RunError, "auto or off"):
            backends.validate_platforms("kvm", [{"name": "fixture"}], self.root, cache_mode="invalid")
        self.assertEqual("off", backends.base_image_mode({
            "_idarsi_effective_env": {}, "provisioner": {"env": {"KVM_BASE_IMAGE_MODE": "off"}},
            "ansible": {"env": {"KVM_BASE_IMAGE_MODE": "off"}},
        }))
        with self.assertRaisesRegex(RunError, "Conflicting"):
            backends.base_image_mode({
                "provisioner": {"env": {"KVM_BASE_IMAGE_MODE": "off"}},
                "ansible": {"env": {"KVM_BASE_IMAGE_MODE": "auto"}},
            })

    def test_explicit_images_retain_pre_cache_normalized_authority_shape(self):
        expected = {
            "name": "fixture", "image_path": str(self.sealed), "ssh_user": "molecule",
            "memory_mb": 4096, "vcpus": 2, "disk_size_gb": 30, "install_timeout": 3600,
        }
        for mode in ("auto", "off"):
            with self.subTest(mode=mode):
                actual, = backends.validate_platforms(
                    "kvm", [{"name": "fixture", "image_path": str(self.sealed)}],
                    self.root, cache_mode=mode,
                )
                self.assertEqual(expected, actual)


class PublishedReadTests(CacheFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.image = self.cache.publish(self.binding, self.sealed)
        self.expected = json.loads((self.image.parent / "provenance.json").read_text())["image"]

    def hook(self, mutation, *, repeat=False):
        read, changed = os.read, False
        original = self.image.stat()
        def reading(fd, size):
            nonlocal changed
            block = read(fd, size)
            info = os.fstat(fd)
            if block and (info.st_dev, info.st_ino) == (original.st_dev, original.st_ino) and (repeat or not changed):
                changed = True
                mutation(fd)
            return block
        return patch.object(base_cache.os, "read", side_effect=reading)

    def test_parallel_metadata_only_ctime_change_requires_a_fresh_stable_expected_hash(self):
        ready, done = threading.Event(), threading.Event()
        snapshots = []
        def metadata_writer():
            if not ready.wait(3):
                raise AssertionError("reader never reached fixture barrier")
            before = self.image.stat()
            self.image.chmod(0o444)  # Actual no-op DAC update advances ctime.
            after = self.image.stat()
            snapshots.extend((base_cache.identity(before), base_cache.identity(after)))
            done.set()
        def pause_reader(fd):
            ready.set()
            self.assertTrue(done.wait(3), "metadata writer did not settle")
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            writer = executor.submit(metadata_writer)
            with self.hook(pause_reader), patch.object(
                base_cache, "fingerprint", wraps=base_cache.fingerprint,
            ) as reads:
                self.assertEqual(self.image, self.cache.lookup(self.binding))
            writer.result(timeout=3)
        self.assertEqual(snapshots[0][:4], snapshots[1][:4])
        self.assertNotEqual(snapshots[0][4], snapshots[1][4])
        self.assertEqual(2, reads.call_count)  # Discarded read is never authority.
        self.assertEqual(self.expected, base_cache.content_fingerprint(self.image))

    def test_byte_mutation_with_restored_mtime_cannot_pass_metadata_retry(self):
        before = self.image.stat()
        def writer(fd):
            self.image.chmod(0o644)
            self.image.write_bytes(b"x" * before.st_size)
            os.utime(self.image, ns=(before.st_atime_ns, before.st_mtime_ns))
            self.image.chmod(0o444)
        with self.hook(writer):
            with self.assertRaisesRegex(base_cache.CacheValidationFailure, "content changed"):
                self.cache.lookup(self.binding)

    def test_mtime_change_is_not_retried(self):
        before = self.image.stat()
        with self.hook(lambda fd: os.utime(self.image, ns=(before.st_atime_ns, before.st_mtime_ns + 1))), patch.object(
            base_cache, "fingerprint", wraps=base_cache.fingerprint,
        ) as reads:
            with self.assertRaises(base_cache.FingerprintChanged) as error:
                self.cache.lookup(self.binding)
        self.assertIn("mtime", error.exception.fields)
        self.assertEqual(1, reads.call_count)

    def test_inode_replacement_with_identical_bytes_and_mtime_is_not_adopted(self):
        before = self.image.stat()
        replacement = self.root / "replacement"
        replacement.write_bytes(self.image.read_bytes())
        os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
        replacement.chmod(0o444)
        def replace(fd):
            self.image.parent.chmod(0o755)
            os.replace(replacement, self.image)
            self.image.parent.chmod(0o555)
        with self.hook(replace), patch.object(
            base_cache, "fingerprint", wraps=base_cache.fingerprint,
        ) as reads:
            with self.assertRaises(RunError):
                self.cache.lookup(self.binding)
        self.assertEqual(1, reads.call_count)

    def test_security_drift_and_io_errors_are_not_retried(self):
        with self.hook(lambda fd: os.fchmod(fd, 0o640)), patch.object(
            base_cache, "fingerprint", wraps=base_cache.fingerprint,
        ) as reads:
            with self.assertRaises(RunError):
                self.cache.lookup(self.binding)
        self.assertEqual(1, reads.call_count)
        self.image.chmod(0o444)
        with patch.object(base_cache.os, "read", side_effect=OSError("fixture read failed")) as read:
            with self.assertRaises(OSError):
                self.cache.lookup(self.binding)
        self.assertEqual(1, read.call_count)

    def test_selinux_context_drift_is_not_retried(self):
        with patch.object(
            base_cache.os, "getxattr", return_value=b"system_u:object_r:virt_content_t:s0",
        ) as label:
            def relabel(fd):
                os.fchmod(fd, 0o444)
                label.return_value = b"system_u:object_r:svirt_image_t:s0:c1,c2"
            with self.hook(relabel), patch.object(
                base_cache, "fingerprint", wraps=base_cache.fingerprint,
            ) as reads:
                with self.assertRaises(RunError):
                    self.cache.lookup(self.binding)
        self.assertEqual(1, reads.call_count)

    def test_continuous_ctime_changes_exhaust_fixed_budget_without_accepting_a_receipt(self):
        with self.hook(lambda fd: os.fchmod(fd, 0o444), repeat=True), patch.object(
            base_cache, "fingerprint", wraps=base_cache.fingerprint,
        ) as reads:
            with self.assertRaisesRegex(base_cache.CacheValidationFailure, "metadata unstable; fields=ctime"):
                self.cache.lookup(self.binding)
        self.assertEqual(base_cache.PUBLISHED_READ_ATTEMPTS, reads.call_count)


class BuilderTests(CacheFixture, unittest.TestCase):
    def backend(self):
        store = Store(self.root / "state")
        data = store.allocate("kvm", {}, lambda: [], self.root, "fixture")
        data["network"] = {"domain_ownership": {"domains": []}}
        backend = backends.Backend(store, data)
        backend.storage = self.cache.storage
        return backend

    def test_builder_journal_retired_before_requested_guest_with_data_disks(self):
        backend = self.backend()
        events = []

        def create(builder, platform, index):
            saved = backend.store.load(backend.data["id"])
            self.assertEqual(builder["id"], saved["guests"][0]["id"])
            self.assertEqual("installing", saved["base_builds"][0]["phase"])
            self.assertEqual([], platform["data_disks"])
            self.assertIsNone(platform["_base_binding"])
            self.assertNotIn("image_path", platform)
            builder["disks"] = [{"path": str(self.sealed)}]
            # Native virt-install/libvirt may change ISO security metadata.
            self.iso.chmod(self.iso.stat().st_mode & 0o777)
            events.append("install")

        def retire(builder):
            self.assertEqual("published", builder["base_build"]["phase"])
            self.assertTrue(Path(builder["base_build"]["image"]).exists())
            events.append("retire")

        with patch.object(backend, "create_domain", side_effect=create), patch.object(
            backend, "owned_domain", return_value=object(),
        ), patch.object(backend, "remove_owned_domain") as remove, patch.object(
            backend, "assert_disk_unused",
        ), patch.object(backend, "disk_command"), patch.object(
            backend, "destroy_owned_guest", side_effect=retire,
        ), patch.object(backends, "command", side_effect=lambda argv: (
            "shut off" if argv[-2] == "domstate" else ""
        )), patch.object(cooperative_stop, "check_create_stop"):
            result = backend.cached_platform(self.platform, 0)
            warm = backend.cached_platform(self.platform, 0)
        remove.assert_called_once()
        self.assertEqual(["install", "retire"], events)
        self.assertEqual(result, warm)
        self.assertNotIn("install_source", result)
        self.assertEqual(self.platform["data_disks"], result["data_disks"])
        producer = json.loads(
            (Path(result["image_path"]).parent / "provenance.json").read_text(),
        )["producer"]
        self.assertEqual(backend.data["id"], producer["generation"])
        self.assertEqual("sealed", producer["phase"])
        self.assertEqual([], backend.data["guests"])
        self.assertEqual("builder-retired", backend.store.load(backend.data["id"])["base_builds"][0]["phase"])

    def test_uncertain_builder_failure_retains_owned_journal_no_publication(self):
        backend = self.backend()
        with patch.object(cooperative_stop, "check_create_stop"), patch.object(
            backend, "create_domain", side_effect=RunError("uncertain RPC"),
        ), self.assertRaisesRegex(RunError, "uncertain"):
            backend.cached_platform(self.platform, 0)
        saved = backend.store.load(backend.data["id"])
        self.assertEqual(1, len(saved["guests"]))
        self.assertEqual("installing", saved["base_builds"][0]["phase"])
        self.assertIsNone(self.cache.lookup(self.binding))

    def test_cancelled_builder_retains_cleanup_visible_intent(self):
        backend = self.backend()
        stopped = cooperative_stop.CreateStopped(backend.data["id"], "guest-readiness")
        with patch.object(cooperative_stop, "check_create_stop"), patch.object(
            backend, "create_domain", side_effect=stopped,
        ), self.assertRaises(cooperative_stop.CreateStopped):
            backend.cached_platform(self.platform, 0)
        self.assertEqual(1, len(backend.store.load(backend.data["id"])["guests"]))
        self.assertIsNone(self.cache.lookup(self.binding))

    def test_failed_retirement_preserves_base_and_owned_builder(self):
        backend = self.backend()

        def create(builder, platform, index):
            builder["disks"] = [{"path": str(self.sealed)}]

        with patch.object(cooperative_stop, "check_create_stop"), patch.object(
            backend, "create_domain", side_effect=create,
        ), patch.object(backend, "owned_domain", return_value=object()), patch.object(
            backend, "remove_owned_domain",
        ), patch.object(backend, "assert_disk_unused"), patch.object(
            backend, "disk_command",
        ), patch.object(backend, "destroy_owned_guest", side_effect=RunError("retirement failed")), patch.object(
            backends, "command", side_effect=lambda argv: "shut off" if argv[-2] == "domstate" else "",
        ), self.assertRaisesRegex(RunError, "retirement failed"):
            backend.cached_platform(self.platform, 0)
        image = self.cache.lookup(self.binding)
        self.assertTrue(image.exists())
        saved = backend.store.load(backend.data["id"])
        self.assertEqual("published", saved["base_builds"][0]["phase"])
        self.assertEqual(1, len(saved["guests"]))

    def test_off_has_no_cache_side_effects(self):
        backend = self.backend()
        platform = dict(self.platform, _base_binding=None, _base_image_mode="off")
        self.assertIs(platform, backend.cached_platform(platform, 0))
        self.assertEqual([], list(self.cache.root.iterdir()))


if __name__ == "__main__":
    unittest.main()
