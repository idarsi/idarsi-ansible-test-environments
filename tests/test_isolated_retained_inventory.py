"""Ledger-only inventory with private disposable state, never backend queries."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import retained_inventory as inventory
from isolated_runs.state import Store


class InventoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = Store(self.root / ".idarsi-test-runs")
        self.data = self.store.allocate("kvm", {}, lambda: [], self.root / "missing-role", "fixture")
        self.run = self.data["id"]
        self.boot = str(uuid.uuid4())
        self.data.update(
            workers=[{"pid": 123, "start": "1", "boot": self.boot}],
            operations=[{"id": str(uuid.uuid4()), "action": "create"}],
            guests=[{"disks": [{
                "path": "/var/lib/libvirt/images/idarsi-test-bases/itr-" + "a" * 32 + ".qcow2",
                "device": 38, "inode": 12345,
            }]}],
            network={"id": str(uuid.uuid4())},
        )
        self.store.save(self.data)
        for name in (".supervisor.lock", ".resources.lock"):
            (self.store.directory(self.run) / name).touch(mode=0o600)

    def snapshot(self):
        return {str(path): path.read_bytes() for path in self.root.rglob("*") if path.is_file()}

    def test_missing_history_and_unobserved_resources_never_authorize_deletion(self):
        before = self.snapshot()
        with patch.object(inventory, "boot_id", return_value=self.boot), patch.object(
            self.store, "save", side_effect=AssertionError("journal writes forbidden"),
        ), patch("isolated_runs.storage.Storage.directory", side_effect=AssertionError("host disk access forbidden")):
            result = inventory.inventory(self.store, self.run)
        self.assertEqual(before, self.snapshot())
        self.assertTrue(result["read_only"])
        self.assertFalse(result["deletion_authorized"])
        self.assertFalse(result["ownership_continuity_proven"])
        self.assertEqual("not_verified", result["source_history"])
        self.assertEqual("not_observed", result["disks"][0]["current_identity"])
        self.assertEqual("not_observed", result["network"]["current_presence"])

    def test_crossboot_and_unknown_boot_are_reported_honestly(self):
        with patch.object(inventory, "boot_id", return_value=str(uuid.uuid4())):
            result = inventory.inventory(self.store, self.run)
        self.assertTrue(result["cross_boot"])
        self.assertFalse(result["ownership_continuity_proven"])
        with patch.object(inventory, "boot_id", side_effect=OSError("unavailable")):
            self.assertIsNone(inventory.inventory(self.store, self.run)["cross_boot"])

    def test_missing_locks_are_not_created(self):
        path = self.store.directory(self.run) / ".resources.lock"
        path.unlink()
        before = self.snapshot()
        with self.assertRaises(OSError):
            inventory.inventory(self.store, self.run)
        self.assertFalse(path.exists())
        self.assertEqual(before, self.snapshot())

    def test_cli_refuses_temporary_state_and_has_no_root_or_resource_path_options(self):
        errors = io.StringIO()
        with patch.object(inventory.ExistingStore, "open_existing", return_value=self.store), patch.object(
            inventory.pwd, "getpwuid", return_value=SimpleNamespace(pw_dir=str(self.root)),
        ), contextlib.redirect_stderr(errors):
            self.assertEqual(1, inventory.main([self.run]))
        self.assertEqual("inventory_refused", json.loads(errors.getvalue())["code"])
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            inventory.main([self.run, "--root", str(self.root)])


if __name__ == "__main__":
    unittest.main()
