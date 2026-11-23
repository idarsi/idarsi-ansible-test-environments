"""Opt-in physical process/filesystem acceptance; private synthetic Stores only."""

import json
import os
from pathlib import Path
import select
import signal
import stat
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

import test_retained_tail as fixtures
from isolated_runs import retained_tail as tail
from isolated_runs.state import RunError, Store, existing_lock, lock


@unittest.skipUnless(
    os.environ.get("IDARSI_TEST_RETAINED_CHILD_HANDOFF") == "1",
    "Tester-owned process/fsync acceptance",
)
class PhysicalPublicationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.TailTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.children = set()
        self.addCleanup(self.reap)

    def reap(self):
        for pid in list(self.children):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)
            self.children.remove(pid)

    def wait(self, pid, seconds=8):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            found, status = os.waitpid(pid, os.WNOHANG)
            if found:
                self.children.remove(pid)
                return status
            time.sleep(0.01)
        self.fail("owned fixture process exceeded deadline")

    def fork(self, function):
        pid = os.fork()
        if pid == 0:
            try:
                function()
            except BaseException:
                import traceback
                traceback.print_exc()
                os._exit(1)
            os._exit(0)
        self.children.add(pid)
        return pid

    def test_sigkill_after_terminal_replace_with_concurrent_allocator(self):
        f = self.fixture
        digest = f.inspect()["plan_digest"]
        original = json.dumps(f.data["operations"], sort_keys=True).encode()
        ready_r, ready_w = os.pipe()
        release_r, release_w = os.pipe()
        self.addCleanup(os.close, ready_r)
        self.addCleanup(os.close, ready_w)
        self.addCleanup(os.close, release_r)
        self.addCleanup(os.close, release_w)
        real_replace, real_fsync = os.replace, os.fsync
        manifest = f.directory / "manifest.json"
        def writer():
            terminal = False
            def replace(source, target):
                nonlocal terminal
                if Path(target) == manifest:
                    candidate = json.loads(Path(source).read_text())
                    if candidate["status"] == "cleaned":
                        prior = f.store.load(f.run_id)
                        self.assertNotEqual(prior["status"], "cleaned")
                        self.assertEqual(prior[tail.KEY]["attempts"][-1]["phase"], "settlement_verified")
                        self.assertEqual(prior[tail.KEY]["attempts"][-1]["settlement"],
                                         candidate[tail.KEY]["attempts"][-1]["settlement"])
                        terminal = True
                real_replace(source, target)
            def fsync(fd):
                if terminal and stat.S_ISDIR(os.fstat(fd).st_mode):
                    os.write(ready_w, b"T")
                    os.read(release_r, 1)  # parent kills only this owned child
                    raise AssertionError("must die before directory fsync")
                real_fsync(fd)
            with patch.object(os, "replace", side_effect=replace), patch.object(os, "fsync", side_effect=fsync):
                f.apply(digest)
        writer_pid = self.fork(writer)
        self.assertTrue(select.select([ready_r], [], [], 8)[0], "terminal boundary not reached")
        self.assertEqual(os.read(ready_r, 1), b"T")
        reader_ready_r, reader_ready_w = os.pipe()
        self.addCleanup(os.close, reader_ready_r)
        self.addCleanup(os.close, reader_ready_w)
        result = f.root / "allocator-result.json"
        def allocator():
            os.write(reader_ready_w, b"R")
            # A real allocator waits on the writer's held allocator lock.
            data = Store.open_existing(f.store.root).allocate(
                "kvm", {}, lambda: [], f.root, "synthetic-reader",
            )
            observed = f.store.load(f.run_id)
            result.write_text(json.dumps({"allocated": data, "observed": observed}))
        reader_pid = self.fork(allocator)
        self.assertTrue(select.select([reader_ready_r], [], [], 3)[0])
        self.assertEqual(os.read(reader_ready_r, 1), b"R")
        time.sleep(0.15)
        self.assertFalse(result.exists(), "allocator bypassed held publication lock")
        os.kill(writer_pid, signal.SIGKILL)
        status = self.wait(writer_pid)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        self.assertEqual(self.wait(reader_pid), 0)
        observed = json.loads(result.read_text())
        self.assertEqual(observed["observed"]["status"], "cleaned")
        self.assertEqual(observed["allocated"]["subnet"], f.data["subnet"])
        self.assertEqual(json.dumps(observed["observed"]["operations"], sort_keys=True).encode(), original)
        # Visible terminal state after death still requires a fresh republish.
        calls = []
        def fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                calls.append(fd)
            real_fsync(fd)
        with patch.object(os, "fsync", side_effect=fsync):
            f.apply(digest)
        self.assertTrue(calls)
        self.assertEqual(f.store.load(f.run_id)["operations"], f.data["operations"])

    def test_double_real_directory_io_error_and_fresh_retry(self):
        f = self.fixture
        digest = f.inspect()["plan_digest"]
        original = json.dumps(f.data["operations"], sort_keys=True).encode()
        real_replace, real_fsync = os.replace, os.fsync
        manifest = f.directory / "manifest.json"
        terminal = False
        terminal_attempts, dir_errors = [], []
        readers = []
        def reap_readers():
            for child in readers:
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=3)
        self.addCleanup(reap_readers)
        def replace(source, target):
            nonlocal terminal
            if Path(target) == manifest:
                candidate = json.loads(Path(source).read_text())
                terminal = candidate["status"] == "cleaned"
                if terminal:
                    prior = f.store.load(f.run_id)
                    self.assertIn(prior[tail.KEY]["attempts"][-1]["phase"], ("settlement_verified", "completed"))
                    terminal_attempts.append(prior["status"])
            real_replace(source, target)
        def fsync(fd):
            if terminal and stat.S_ISDIR(os.fstat(fd).st_mode):
                dir_errors.append(fd)
                output = f.root / ("reader-%d.json" % len(dir_errors))
                ready = output.with_suffix(".ready")
                source = (
                    "import json,sys\nfrom pathlib import Path\n"
                    "from isolated_runs.state import Store,lock\n"
                    "root,run,out,ready=map(Path,sys.argv[1:])\n"
                    "Path(ready).write_text('acquiring')\n"
                    "with lock(root/'.allocator.lock'):\n"
                    " Path(out).write_text(json.dumps(Store.open_existing(root).load(str(run))))\n"
                )
                environment = dict(os.environ)
                environment["PYTHONPATH"] = str(Path(tail.__file__).resolve().parents[1])
                child = subprocess.Popen(
                    [sys.executable, "-B", "-c", source, str(f.store.root), f.run_id,
                     str(output), str(ready)], env=environment,
                )
                readers.append(child)
                deadline = time.monotonic() + 3
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists())
                time.sleep(0.1)
                self.assertIsNone(child.poll())
                self.assertFalse(output.exists(), "reader bypassed terminal allocator lock")
                raise OSError(5, "synthetic directory I/O")
            real_fsync(fd)
        for index in range(2):
            terminal = False
            with patch.object(os, "replace", side_effect=replace), patch.object(os, "fsync", side_effect=fsync):
                with self.assertRaisesRegex(RunError, "^terminal_commit_unconfirmed$"):
                    f.apply(digest)
            self.assertEqual(f.store.load(f.run_id)["status"], "cleaned")
            # Concurrent independent reader proceeds only after failed writer unlocks.
            output = f.root / ("reader-%d.json" % (index + 1))
            self.assertEqual(readers[-1].wait(timeout=5), 0)
            self.assertEqual(json.loads(output.read_text())["status"], "cleaned")
        self.assertEqual(len(dir_errors), 2)
        self.assertEqual(terminal_attempts, ["cleaning", "cleaned"])
        f.inventory.side_effect = RunError("fresh_proof_refused")
        with patch.object(f.store, "save", side_effect=AssertionError("write before fresh proof")):
            with self.assertRaisesRegex(RunError, "fresh_proof_refused"):
                f.apply(digest)
        f.inventory.side_effect = None
        calls = []
        def successful_fsync(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                calls.append(fd)
            real_fsync(fd)
        with patch.object(os, "fsync", side_effect=successful_fsync):
            f.apply(digest)
        self.assertTrue(calls)
        self.assertEqual(json.dumps(f.store.load(f.run_id)["operations"], sort_keys=True).encode(), original)

    def test_real_busy_deadline_and_unsafe_inode_body_refusal(self):
        path = self.fixture.directory / ".resources.lock"
        report = self.fixture.root / "lock-report"
        # Holder is a separate process: no inherited flock description is reused.
        ready_r, ready_w = os.pipe()
        stop_r, stop_w = os.pipe()
        for fd in (ready_r, ready_w, stop_r, stop_w):
            self.addCleanup(os.close, fd)
        def holder():
            with existing_lock(path):
                os.write(ready_w, b"L")
                os.read(stop_r, 1)
        pid = self.fork(holder)
        self.assertTrue(select.select([ready_r], [], [], 3)[0])
        self.assertEqual(os.read(ready_r, 1), b"L")
        started = time.monotonic()
        with self.assertRaisesRegex(RunError, "^maintenance_resource_lock_timeout$"):
            with tail.worker_resource_lock(path):
                self.fail("busy lock entered")
        self.assertGreaterEqual(time.monotonic() - started, 9.9)
        self.assertLess(time.monotonic() - started, 12)
        os.write(stop_w, b"S")
        self.assertEqual(self.wait(pid), 0)
        def unsafe_and_body():
            path.chmod(0o644)
            with self.assertRaisesRegex(RunError, "^unsafe_existing_lock$"):
                with tail.worker_resource_lock(path):
                    self.fail("unsafe inode entered")
            path.chmod(0o600)
            count = 0
            with self.assertRaisesRegex(RunError, "^recovery_lock_busy$"):
                with tail.worker_resource_lock(path):
                    count += 1
                    raise RunError("recovery_lock_busy")
            self.assertEqual(count, 1)
            with self.assertRaisesRegex(RunError, "^recovery_lock_replaced$"):
                with tail.worker_resource_lock(path):
                    path.unlink()
                    path.touch(mode=0o600)
            report.write_text("unsafe/body/replacement refused")
        pid = self.fork(unsafe_and_body)
        self.assertEqual(self.wait(pid), 0)
        self.assertEqual(report.read_text(), "unsafe/body/replacement refused")


if __name__ == "__main__":
    unittest.main()
