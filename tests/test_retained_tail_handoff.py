"""Opt-in tester fixture: real owned child, private temporary state, no backends."""

import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import processes
from isolated_runs.state import Store, existing_lock


@unittest.skipUnless(
    os.environ.get("IDARSI_TEST_RETAINED_CHILD_HANDOFF") == "1",
    "Tester-owned actual-child handoff acceptance; not developer verification",
)
class RealGatedHandoffTests(unittest.TestCase):
    def test_gate_opens_while_parent_holds_resources_then_worker_acquires(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = Store(root / "state")
            data = store.allocate("kvm", {"libvirt": "qemu:///system"}, lambda: [], root, "synthetic")
            lock_path = store.directory(data["id"]) / ".resources.lock"
            lock_path.touch(mode=0o600)
            ready, entered = root / "ready", root / "entered"
            source = (
                "import sys\nfrom pathlib import Path\n"
                "from isolated_runs import retained_tail\n"
                "real_lock = retained_tail.existing_lock\n"
                "def observed_lock(path):\n"
                "    Path(sys.argv[2]).write_text('acquiring')\n"
                "    return real_lock(path)\n"
                "retained_tail.existing_lock = observed_lock\n"
                "worker_resource_lock = retained_tail.worker_resource_lock\n"
                "with worker_resource_lock(Path(sys.argv[1])):\n"
                "    Path(sys.argv[3]).write_text('entered')\n"
            )
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "scripts")
            with existing_lock(lock_path):
                child = processes.spawn(
                    store, data, [sys.executable, "-B", "-c", source, str(lock_path), str(ready), str(entered)],
                    environment, str(root),
                )
                self.addCleanup(child.wait, timeout=12)
                deadline = time.monotonic() + 3
                while not ready.exists() and child.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(ready.exists(), "gated child did not become ready")
                self.assertEqual(ready.read_text(), "acquiring")
                time.sleep(0.1)
                self.assertIsNone(child.poll(), "worker failed during bounded handoff")
                self.assertFalse(entered.exists(), "worker entered while parent held resources")
            self.assertEqual(child.wait(timeout=5), 0)
            self.assertEqual(entered.read_text(), "entered")


if __name__ == "__main__":
    unittest.main()
