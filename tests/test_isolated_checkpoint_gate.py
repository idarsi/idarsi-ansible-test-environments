"""Descriptor-local atomic-close regressions, without patching global os."""

import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import admission, backends, cooperative_stop
from isolated_runs.state import RunError, Store, atomic_json


class GateOS:
    """Inject real replacement at gate fstat, delegating all other OS calls."""

    def __init__(self, path, replace, second=None):
        self.path = path
        self.replace = replace
        self.second = second
        self.observed = []
        self.gate_opens = 0

    def __getattr__(self, name):
        return getattr(os, name)

    def open(self, path, *args, **kwargs):
        if Path(path).name == self.path.name:
            self.gate_opens += 1
        return os.open(path, *args, **kwargs)

    def fstat(self, fd):
        info = os.fstat(fd)
        if stat.S_ISREG(info.st_mode):
            if not self.observed:
                self.replace()
            elif len(self.observed) == 1 and self.second:
                self.second()
            info = os.fstat(fd)
            self.observed.append(info)
        return info


class CheckpointGateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = Store(self.root / "state")
        self.data = self.store.allocate("kvm", {}, lambda: [], self.root, "fixture")
        self.run_id = self.data["id"]
        self.data.update(
            mode="supervised", status="running", mutation_protocol="sealed-v1",
            admission_protocol=admission.PROTOCOL,
        )
        self.store.save(self.data)
        admission.initialize(self.store, self.run_id)
        self.path = self.store.directory(self.run_id) / "admission.json"

    def publish(self, state="closed", run_id=None):
        atomic_json(self.path, {
            "version": 1, "id": run_id or self.run_id, "state": state,
        })

    def check(self):
        cooperative_stop.check_create_stop(self.store, self.data, "before-network")

    def test_strict_gate_still_rejects_real_unlinked_descriptor(self):
        proxy = GateOS(self.path, self.publish)
        with patch.object(admission, "os", proxy):
            with self.assertRaisesRegex(RunError, "Unsafe supervised admission gate"):
                admission.gate(self.store, self.run_id)
        old, = proxy.observed
        current = self.path.stat()
        self.assertEqual(0, old.st_nlink)
        self.assertEqual(1, current.st_nlink)
        self.assertNotEqual(old.st_ino, current.st_ino)
        self.assertEqual(os.getuid(), old.st_uid)
        self.assertEqual(0o600, stat.S_IMODE(old.st_mode))
        self.assertEqual("closed", admission.gate(self.store, self.run_id)["state"])

    def test_real_atomic_close_becomes_typed_stop_without_backend_work(self):
        proxy = GateOS(self.path, self.publish)
        backend = backends.Backend(self.store, self.data)
        with patch.object(admission, "os", proxy), patch.object(backend, "network") as network:
            with self.assertRaises(cooperative_stop.CreateStopped) as stopped:
                backend.create([])
        network.assert_not_called()
        self.assertEqual(self.run_id, stopped.exception.run_id)
        self.assertEqual("before-network", stopped.exception.checkpoint)
        self.assertEqual([0, 1, 1], [info.st_nlink for info in proxy.observed])
        self.assertEqual(2, proxy.gate_opens)

    def test_unlinked_contents_are_discarded_not_parsed(self):
        self.path.write_text("not JSON and never authority")
        proxy = GateOS(self.path, self.publish)
        with patch.object(admission, "os", proxy):
            with self.assertRaises(cooperative_stop.CreateStopped):
                self.check()
        self.assertEqual(2, proxy.gate_opens)

    def test_normal_open_and_closed(self):
        self.check()
        self.publish()
        with self.assertRaises(cooperative_stop.CreateStopped):
            self.check()

    def test_initial_fifo_is_nonblocking_and_refused_without_data_read(self):
        self.path.unlink()
        os.mkfifo(self.path, 0o600)
        backend = backends.Backend(self.store, self.data)
        with patch.object(backend, "network") as network:
            with self.assertRaisesRegex(RunError, "Unsafe supervised admission checkpoint gate"):
                backend.create([])
        network.assert_not_called()

    def test_replacement_failures_never_become_typed_stop_or_backend_work(self):
        def mode():
            self.publish()
            self.path.chmod(0o640)

        def hardlink():
            self.publish()
            os.link(self.path, self.root / "alias")

        def fifo():
            self.path.unlink()
            os.mkfifo(self.path, 0o600)

        def directory():
            self.path.unlink()
            self.path.mkdir(mode=0o700)

        def symlink():
            self.path.unlink()
            self.path.symlink_to(self.root / "absent")

        def malformed():
            self.publish()
            self.path.write_text("{")

        for label, replace in (
            ("open", lambda: self.publish("open")),
            ("generation", lambda: self.publish(run_id="wrong-generation")),
            ("mode", mode), ("hardlink", hardlink), ("fifo", fifo),
            ("directory", directory), ("symlink", symlink), ("malformed", malformed),
        ):
            with self.subTest(label=label):
                # Restore a fresh, valid initial gate for each independent race.
                if self.path.is_dir() and not self.path.is_symlink():
                    self.path.rmdir()
                elif self.path.exists() or self.path.is_symlink():
                    self.path.unlink()
                self.publish("open")
                backend = backends.Backend(self.store, self.data)
                proxy = GateOS(self.path, replace)
                with patch.object(admission, "os", proxy), patch.object(backend, "network") as network:
                    with self.assertRaises((RunError, ValueError, OSError)) as failed:
                        backend.create([])
                self.assertNotIsInstance(failed.exception, cooperative_stop.CreateStopped)
                network.assert_not_called()
                self.assertLessEqual(proxy.gate_opens, 2)

    def test_second_replacement_is_refused_without_third_open(self):
        proxy = GateOS(self.path, self.publish, self.publish)
        backend = backends.Backend(self.store, self.data)
        with patch.object(admission, "os", proxy), patch.object(backend, "network") as network:
            with self.assertRaisesRegex(RunError, "Unsafe supervised admission checkpoint gate"):
                backend.create([])
        network.assert_not_called()
        self.assertEqual([0, 0], [info.st_nlink for info in proxy.observed])
        self.assertEqual(2, proxy.gate_opens)

    def test_second_replacement_after_read_is_also_refused(self):
        class AfterRead(GateOS):
            def fstat(proxy, fd):
                if len(proxy.observed) == 2:
                    self.publish()
                return super().fstat(fd)

        proxy = AfterRead(self.path, self.publish)
        with patch.object(admission, "os", proxy):
            with self.assertRaisesRegex(RunError, "Unsafe supervised admission checkpoint gate"):
                self.check()
        self.assertEqual([0, 1, 0], [info.st_nlink for info in proxy.observed])
        self.assertEqual(2, proxy.gate_opens)

    def test_unlinked_first_descriptor_with_bad_mode_does_not_retry(self):
        self.path.chmod(0o640)
        proxy = GateOS(self.path, self.publish)
        with patch.object(admission, "os", proxy):
            with self.assertRaisesRegex(RunError, "Unsafe supervised admission checkpoint gate"):
                self.check()
        self.assertEqual(1, len(proxy.observed))

    def test_foreign_uid_observation_is_refused_before_reading_contents(self):
        # An unprivileged test cannot chown to another UID. Alter only this
        # negative fstat observation; actual positive race metadata stays real.
        class ForeignUID(GateOS):
            def fstat(proxy, fd):
                info = super().fstat(fd)
                fields = list(info)
                fields[4] = os.getuid() + 1
                return os.stat_result(fields)

        proxy = ForeignUID(self.path, self.publish)
        backend = backends.Backend(self.store, self.data)
        with patch.object(admission, "os", proxy), patch.object(backend, "network") as network:
            with self.assertRaisesRegex(RunError, "Unsafe supervised admission checkpoint gate"):
                backend.create([])
        network.assert_not_called()
        self.assertEqual(1, len(proxy.observed))

    def test_same_inode_named_observation_does_not_authorize_retry(self):
        # A true unlinked inode cannot also be named. Exercise refusal of that
        # contradictory observation without changing the global OS interface.
        class SameInode(GateOS):
            def stat(proxy, *args, **kwargs):
                fields = list(proxy.observed[0])
                fields[3] = 1
                return os.stat_result(fields)

        proxy = SameInode(self.path, self.publish)
        backend = backends.Backend(self.store, self.data)
        with patch.object(admission, "os", proxy), patch.object(backend, "network") as network:
            with self.assertRaisesRegex(RunError, "still named"):
                backend.create([])
        network.assert_not_called()
        self.assertEqual(1, len(proxy.observed))


if __name__ == "__main__":
    unittest.main()
