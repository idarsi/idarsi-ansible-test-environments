"""Private temporary journals/disks and mocked host/process boundaries only."""

import copy
import hashlib
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import admission, failed_create as recovery, failed_create_source as source
from isolated_runs.network_recovery import expected_network
from isolated_runs.state import RunError, Store, existing_lock
from isolated_runs.storage import Storage


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = Store(self.root / "state")
        self.storage = Storage(self.root / "storage")
        self.storage.root.mkdir()
        self.data = self.store.allocate("kvm", {"libvirt": "qemu:///system"}, lambda: [], self.root / "role", "fixture")
        self.run_id = self.data["id"]
        self.boot = str(uuid.uuid4())
        workers = [{"pid": 10001 + n, "start": str(n + 1), "boot": self.boot} for n in range(4)]
        recipe = {
            "revision": "managed-iso-base-v2", "arch": "fixture", "ssh_user": "molecule",
            "disk_size_gb": 12, "sources": {"install_source": "a" * 64, "kickstart": "b" * 64},
        }
        self.key = hashlib.sha256(json.dumps(recipe, sort_keys=True).encode()).hexdigest()
        build = {"key": self.key, "phase": "sealed"}
        path = self.storage.root / ("itr-" + uuid.uuid4().hex + ".qcow2")
        path.write_bytes(b"private fixture disk")
        path.chmod(0o600)
        info = path.stat()
        disk = {
            "path": str(path), "device": info.st_dev, "inode": info.st_ino,
            "name": "root", "serial": "itr-root", "publication": {
                "device": info.st_dev, "inode": info.st_ino, "path": str(path), "owner": self.run_id,
                "policy": "supervisor-private-nonexport-v1", "protocol": "linux-o-tmpfile-linkat-v1", "state": "published",
            },
        }
        disk["image_chain"] = {
            "version": 1, "complete": True, "provenance": "qemu-img-before-start",
            "members": [{"path": str(path), "device": info.st_dev, "inode": info.st_ino, "format": "qcow2"}],
        }
        self.disk = disk
        guest = {
            "id": str(uuid.uuid4()), "name": "itr-" + uuid.uuid4().hex,
            "logical": "base-" + uuid.uuid4().hex[:12], "disk": None,
            "base_build": build, "disks": [disk],
        }
        network_id = str(uuid.uuid4())
        platform = {
            "name": "requested", "_base_image_mode": "auto",
            "install_source": "/fixture.iso", "kickstart": "/fixture.ks",
            "_base_binding": {
                "key": self.key, "recipe": recipe, "sources": {
                    name: {"path": value, "identity": [1, 2, 3, 4, 5], "sha256": recipe["sources"][name]}
                    for name, value in (("install_source", "/fixture.iso"), ("kickstart", "/fixture.ks"))
                },
            },
        }
        self.data.update(
            mode="supervised", status="running", mutation_protocol="sealed-v1", admission_protocol=admission.PROTOCOL,
            workers=workers, operations=[{"id": str(uuid.uuid4()), "action": "create", "worker": workers[2]}],
            config={"platforms": [platform]}, base_builds=[build], guests=[guest],
            network={
                "id": network_id, "name": "itr-" + network_id.replace("-", "")[:24],
                "domain_ownership": {
                    "version": 1, "protocol": "create-intent-v1", "generation": self.run_id,
                    "domains": [{"id": guest["id"], "name": guest["name"]}],
                },
            },
        )
        self.store.save(self.data)
        self.original = copy.deepcopy(self.data)
        admission.initialize(self.store, self.run_id)
        admission.close(self.store, self.run_id)
        directory = self.store.directory(self.run_id)
        for name in (".supervisor.lock", ".resources.lock"):
            (directory / name).touch(mode=0o600)
        (self.store.root / ".storage-graph.lock").touch(mode=0o600)
        (directory / "network.xml").write_text(ET.tostring(expected_network(self.original), encoding="unicode"))
        self.cache = self.storage.root / "managed-base-cache"
        self.cache.mkdir(mode=0o755)
        self.cache.chmod(0o755)
        (self.cache / (self.key + ".lock")).touch(mode=0o600)
        self.net_present = True
        self.events = []
        self.next_pid = 20000
        self.measure_controller = recovery.controller.measure

        def observe(data, require_absent=False):
            if require_absent and self.net_present:
                raise RunError("fixture network still present")
            return {"network": "present" if self.net_present else "absent"}

        def barrier(data, boot, own_worker=None):
            self.assertEqual(self.boot, boot)
            self.events.append("barrier-own" if own_worker else "barrier-parent")

        def destroy(identity):
            self.assertEqual(network_id, identity)
            self.events.append("destroy-network")
            self.net_present = False

        def spawn(store, data, argv, env, cwd, operation=None):
            self.next_pid += 1
            worker = {"pid": self.next_pid, "start": "1", "boot": self.boot}
            data["workers"].append(worker)
            operation["worker"] = worker
            store.save(data)  # Gate/intent before the fake child can run.

            def wait():
                self.events.append("wait-worker")
                try:
                    position = argv.index("--worker")
                    recovery.worker(
                        store, self.run_id, argv[position + 1], argv[position + 2],
                        use_namespace_witness="--namespace-witness" in argv,
                    )
                except (RunError, OSError):
                    return 1
                self.events.append("worker-exited")
                return 0
            return SimpleNamespace(wait=wait)

        for mocker in (
            patch.object(recovery, "Storage", return_value=self.storage),
            patch.object(source, "authenticate", side_effect=lambda data, helper: (copy.deepcopy(self.original), {"profile": source.PROFILE})),
            patch.object(recovery.controller, "measure", return_value={"controller": "fixture"}),
            patch.object(recovery, "namespace_context"),
            patch.object(recovery.runtime, "qualify_current_runtime", return_value={"runtime": "fixture"}),
            patch.object(recovery.runtime, "read_query", return_value=""),
            patch.object(recovery.runtime, "destroy_exact_network", side_effect=destroy),
            patch.object(recovery.network, "observe_network", side_effect=observe),
            patch.object(recovery.network, "writer_barrier", side_effect=barrier),
            patch.object(recovery.processes, "boot_id", return_value=self.boot),
            patch.object(recovery.processes, "spawn", side_effect=spawn),
            patch("isolated_runs.base_cache.require_label"),
        ):
            mocker.start()
            self.addCleanup(mocker.stop)

    def test_dry_run_only_writes_private_plan_not_journal_or_resources(self):
        before = (self.store.directory(self.run_id) / "manifest.json").read_bytes()
        result = recovery.dry_run(self.store, self.run_id)
        self.assertFalse(result["backend_mutation"])
        self.assertEqual(before, (self.store.directory(self.run_id) / "manifest.json").read_bytes())
        self.assertTrue(Path(self.disk["path"]).exists())
        self.assertTrue(self.net_present)
        self.assertNotIn("destroy-network", self.events)
        self.assertEqual(0o600, (self.store.directory(self.run_id) / recovery.PLAN).stat().st_mode & 0o777)

    def test_no_plan_dry_run_preserves_all_existing_state_without_writes(self):
        before = {path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()}
        with patch.object(recovery, "atomic_json", side_effect=AssertionError("plan write forbidden")), patch.object(
            self.store, "save", side_effect=AssertionError("journal write forbidden"),
        ), patch.object(admission, "close", side_effect=AssertionError("gate close forbidden")):
            result = recovery.dry_run(self.store, self.run_id, write_plan=False)
        self.assertFalse(result["plan_written"])
        self.assertFalse(result["backend_mutation"])
        self.assertEqual(before, {path: path.read_bytes() for path in self.root.rglob("*") if path.is_file()})
        self.assertNotIn("destroy-network", self.events)

    def test_apply_preserves_original_create_and_releases_allocator_last(self):
        recovery.dry_run(self.store, self.run_id)
        save = self.store.save

        def observe_save(data):
            if data["status"] == "cleaned":
                self.assertFalse(Path(self.disk["path"]).exists())
                self.assertFalse(self.net_present)
                self.assertIn("worker-exited", self.events)
                self.assertEqual("barrier-parent", self.events[-1])
            save(data)

        with patch.object(self.store, "save", side_effect=observe_save):
            result = recovery.apply(self.store, self.run_id)
        actual = self.store.load(self.run_id)
        self.assertEqual(self.original["operations"][0], actual["operations"][0])
        self.assertNotIn("completion", actual["operations"][0])
        self.assertEqual("cleaned", actual["status"])
        self.assertFalse(result["successful_create"])
        self.assertEqual("failed-create-reconciled", result["outcome"])
        self.assertEqual(result, recovery.apply(self.store, self.run_id))

    def test_final_network_observation_rpc_and_absence_share_graph_lock(self):
        observe = recovery.network.observe_network.side_effect
        destroy = recovery.runtime.destroy_exact_network.side_effect
        stages = []

        def locked():
            with self.assertRaisesRegex(RunError, "recovery_lock_busy"):
                with existing_lock(self.store.root / ".storage-graph.lock"):
                    self.fail("cooperating peer could acquire graph lock")

        def checked_observe(data, require_absent=False):
            record = recovery.reconciliation(self.store.load(self.run_id))
            if record and record["phase"] in ("disk-removed", "network-removing"):
                locked()
                stages.append("absence" if require_absent else "references")
            return observe(data, require_absent=require_absent)

        def checked_destroy(identity):
            locked()
            stages.append("destroy")
            return destroy(identity)

        recovery.dry_run(self.store, self.run_id)
        with patch.object(recovery.network, "observe_network", side_effect=checked_observe), patch.object(
            recovery.runtime, "destroy_exact_network", side_effect=checked_destroy,
        ):
            recovery.apply(self.store, self.run_id)
        self.assertEqual(["references", "destroy", "absence"], stages)

    def test_namespace_refusal_precedes_plan_gate_and_worker_progress_changes(self):
        before = (self.store.directory(self.run_id) / "manifest.json").read_bytes()
        with patch.object(recovery, "namespace_context", side_effect=RunError("namespace mismatch")), patch.object(
            admission, "close",
        ) as close, patch.object(recovery.network, "writer_barrier") as barrier:
            for action in (
                lambda: recovery.dry_run(self.store, self.run_id),
                lambda: recovery.apply(self.store, self.run_id),
                lambda: recovery.worker(self.store, self.run_id, str(uuid.uuid4()), str(uuid.uuid4())),
                lambda: recovery.finish(self.store, self.data),
                lambda: recovery.proof(self.store, self.data),
            ):
                with self.assertRaisesRegex(RunError, "namespace mismatch"):
                    action()
        close.assert_not_called()
        barrier.assert_not_called()
        self.assertEqual(before, (self.store.directory(self.run_id) / "manifest.json").read_bytes())
        self.assertFalse((self.store.directory(self.run_id) / recovery.PLAN).exists())
        self.assertTrue(Path(self.disk["path"]).exists())

    def test_controller_qualifies_namespaces_before_controller_paths(self):
        with patch.object(
            recovery.controller.recovery, "namespace_context", side_effect=RunError("namespace unproven"),
        ) as namespaces, patch.object(recovery.controller.recovery, "trusted_path") as trusted:
            with self.assertRaisesRegex(RunError, "namespace unproven"):
                self.measure_controller(self.original)
        namespaces.assert_called_once_with()
        trusted.assert_not_called()

    def test_namespace_change_in_worker_retains_original_resources_and_lease(self):
        recovery.dry_run(self.store, self.run_id)

        def changed():
            if "wait-worker" in self.events:
                raise RunError("worker namespace changed")

        with patch.object(recovery, "namespace_context", side_effect=changed):
            with self.assertRaisesRegex(RunError, "worker_incomplete"):
                recovery.apply(self.store, self.run_id)
        actual = self.store.load(self.run_id)
        self.assertEqual("planned", actual["operations"][1]["phase"])
        self.assertEqual("running", actual["status"])
        self.assertTrue(Path(self.disk["path"]).exists())
        self.assertNotIn("destroy-network", self.events)

    def test_namespace_change_at_parent_settlement_never_releases_lease(self):
        recovery.dry_run(self.store, self.run_id)

        def changed():
            if "worker-exited" in self.events:
                raise RunError("parent namespace changed")

        with patch.object(recovery, "namespace_context", side_effect=changed):
            with self.assertRaisesRegex(RunError, "parent namespace changed"):
                recovery.apply(self.store, self.run_id)
        actual = self.store.load(self.run_id)
        self.assertEqual("running", actual["status"])
        self.assertEqual("resources-verified", actual["operations"][1]["phase"])
        self.assertNotIn("receipt", actual["operations"][1])
        self.assertNotIn("completion", actual["operations"][0])

    def test_explicit_witness_mode_is_bound_to_plan_worker_and_parent(self):
        with patch.object(recovery.namespace_witness, "require_context") as witness:
            recovery.dry_run(self.store, self.run_id, use_namespace_witness=True)
            plan = json.loads((self.store.directory(self.run_id) / recovery.PLAN).read_text())
            self.assertEqual("witness-if-unavailable", plan["namespace_policy"]["mode"])
            recovery.apply(self.store, self.run_id, use_namespace_witness=True)
        self.assertGreaterEqual(witness.call_count, 6)
        self.assertEqual("cleaned", self.store.load(self.run_id)["status"])

    def test_witness_does_not_override_producing_history_or_crossboot_guards(self):
        with patch.object(recovery.namespace_witness, "require_context"), patch.object(
            recovery.network, "writer_barrier", side_effect=RunError("crossboot unproven"),
        ):
            with self.assertRaisesRegex(RunError, "crossboot unproven"):
                recovery.dry_run(self.store, self.run_id, use_namespace_witness=True)
        self.assertTrue(Path(self.disk["path"]).exists())
        self.assertFalse((self.store.directory(self.run_id) / recovery.PLAN).exists())

    def test_environment_cannot_enable_witness_or_hide_genuine_mismatch(self):
        with patch.dict(os.environ, {"IDARSI_NAMESPACE_WITNESS": "1"}), patch.object(
            recovery, "namespace_context", side_effect=RunError("controller_namespace_unproven"),
        ), patch.object(recovery.namespace_witness, "observe") as observe:
            with self.assertRaisesRegex(RunError, "controller_namespace_unproven"):
                recovery.qualify_namespace(False)
        observe.assert_not_called()

    def test_changed_plan_or_original_refuses_before_mutation(self):
        recovery.dry_run(self.store, self.run_id)
        self.data["config"]["extra"] = "changed"
        self.store.save(self.data)
        with self.assertRaisesRegex(RunError, "original_journal_changed"):
            recovery.apply(self.store, self.run_id)
        self.assertTrue(Path(self.disk["path"]).exists())
        self.assertNotIn("destroy-network", self.events)

    def test_uncertain_network_rpc_is_never_retried_or_sealed(self):
        recovery.dry_run(self.store, self.run_id)
        with patch.object(recovery.runtime, "destroy_exact_network", side_effect=RunError("uncertain")) as destroy:
            with self.assertRaisesRegex(RunError, "worker_incomplete"):
                recovery.apply(self.store, self.run_id)
            with self.assertRaisesRegex(RunError, "network_rpc_unsettled"):
                recovery.apply(self.store, self.run_id)
        destroy.assert_called_once()
        actual = self.store.load(self.run_id)
        self.assertEqual("running", actual["status"])
        self.assertEqual("network-removing", actual["operations"][1]["phase"])
        self.assertNotIn("completion", actual["operations"][1])
        self.assertNotIn("completion", actual["operations"][0])

    def test_retry_after_disk_unlink_and_failed_progress_write(self):
        recovery.dry_run(self.store, self.run_id)
        save = self.store.save
        failed = False

        def fail_once(data):
            nonlocal failed
            if len(data["operations"]) == 2 and data["operations"][1]["phase"] == "disk-removed" and not failed:
                failed = True
                raise OSError("fixture progress fsync failed")
            save(data)

        with patch.object(self.store, "save", side_effect=fail_once):
            with self.assertRaisesRegex(RunError, "worker_incomplete"):
                recovery.apply(self.store, self.run_id)
        self.assertFalse(Path(self.disk["path"]).exists())
        self.assertEqual("disk-removing", self.store.load(self.run_id)["operations"][1]["phase"])
        self.assertEqual("failed-create-reconciled", recovery.apply(self.store, self.run_id)["outcome"])

    def test_final_write_failure_keeps_lease_and_can_settle_own_verified_progress(self):
        recovery.dry_run(self.store, self.run_id)
        save = self.store.save

        def failed(data):
            if data["status"] == "cleaned":
                raise OSError("fixture final write failed")
            save(data)

        with patch.object(self.store, "save", side_effect=failed):
            with self.assertRaises(OSError):
                recovery.apply(self.store, self.run_id)
        actual = self.store.load(self.run_id)
        self.assertEqual("running", actual["status"])
        self.assertEqual("resources-verified", actual["operations"][1]["phase"])
        self.assertEqual("failed-create-reconciled", recovery.apply(self.store, self.run_id)["outcome"])

    def test_published_base_or_ambiguous_staging_blocks_dry_run(self):
        (self.cache / self.key).mkdir()
        with self.assertRaisesRegex(RunError, "already_published"):
            recovery.dry_run(self.store, self.run_id)
        (self.cache / self.key).rmdir()
        (self.cache / ".staging-fixture").mkdir()
        with self.assertRaises((RunError, OSError)):
            recovery.dry_run(self.store, self.run_id)
        self.assertTrue(Path(self.disk["path"]).exists())

    def test_disk_replacement_security_and_reference_refusals_retain_resources(self):
        path = Path(self.disk["path"])
        path.chmod(0o644)
        with self.assertRaisesRegex(RunError, "disk_security_changed"):
            recovery.dry_run(self.store, self.run_id)
        path.chmod(0o600)
        with patch.object(recovery, "assert_pending_unused", side_effect=RunError("fixture dependency")):
            with self.assertRaisesRegex(RunError, "dependency"):
                recovery.dry_run(self.store, self.run_id)
        self.assertTrue(path.exists())
        replacement = self.root / "replacement"
        replacement.write_bytes(path.read_bytes())
        replacement.chmod(0o600)
        os.replace(replacement, path)
        with self.assertRaisesRegex(RunError, "inode changed"):
            recovery.dry_run(self.store, self.run_id)
        self.assertTrue(path.exists())

    def test_unregistered_or_wrong_nonce_worker_cannot_mutate(self):
        with self.assertRaisesRegex(RunError, "worker_unbound"):
            recovery.worker(self.store, self.run_id, str(uuid.uuid4()), str(uuid.uuid4()))
        self.assertTrue(Path(self.disk["path"]).exists())
        self.assertNotIn("destroy-network", self.events)

    def test_boot_workers_runtime_and_network_uncertainty_cannot_make_plan(self):
        for boundary in (
            patch.object(recovery.network, "writer_barrier", side_effect=RunError("old writer")),
            patch.object(recovery.runtime, "qualify_current_runtime", side_effect=RunError("unknown runtime")),
            patch.object(recovery.network, "observe_network", side_effect=RunError("consumer")),
        ):
            with boundary, self.assertRaises(RunError):
                recovery.dry_run(self.store, self.run_id)
        self.assertTrue(Path(self.disk["path"]).exists())
        self.assertTrue(self.net_present)

    def test_nonsealed_other_operation_and_ready_instances_not_profiled(self):
        for mutation in ("phase", "operation", "instances"):
            value = copy.deepcopy(self.original)
            if mutation == "phase":
                value["base_builds"][0]["phase"] = "installing"
            elif mutation == "operation":
                value["operations"][0]["action"] = "destroy"
            else:
                value["instances_ready"] = []
            with self.subTest(mutation=mutation), self.assertRaises(RunError):
                recovery.validate(value)


class WorkerHandoffTests(unittest.TestCase):
    def test_real_child_waits_for_parent_resource_lock_before_cache_or_work(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            resources = root / ".resources.lock"
            resources.touch(mode=0o600)
            cache = root / "cache"
            cache.mkdir()
            key = "a" * 64
            (cache / (key + ".lock")).touch(mode=0o600)
            scripts = Path(__file__).resolve().parents[1] / "scripts"
            code = r'''
import contextlib, pathlib, sys
sys.path.insert(0, sys.argv[1])
from isolated_runs import failed_create as recovery
from isolated_runs import direct_network_tail_standard as standard
from isolated_runs.state import RunError
root, key = pathlib.Path(sys.argv[2]), sys.argv[3]
class Store:
    def directory(self, run_id): return root
    def load(self, run_id): return {"id": run_id}
class Cache:
    def __init__(self, storage): self.root = root / "cache"
    @contextlib.contextmanager
    def directory(self): yield
recovery.original_binding = lambda data: (data, None, None)
recovery.validate = lambda data: (key, None, None)
recovery.BaseCache = Cache
recovery.cache_absent = lambda cache, key: None
original_lock, announced = standard.existing_lock, False
@contextlib.contextmanager
def observed_lock(path):
    global announced
    try:
        with original_lock(path) as fd:
            yield fd
    except RunError as error:
        if str(error) == "recovery_lock_busy" and not announced:
            announced = True
            print("waiting", flush=True)
        raise
standard.existing_lock = observed_lock
print("started", flush=True)
with recovery.resource_locks(Store(), {"id": "fixture"}, worker=True):
    print("acquired", flush=True)
'''
            child = None
            try:
                with existing_lock(resources):
                    child = subprocess.Popen(
                        [sys.executable, "-B", "-c", code, str(scripts), str(root), key],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    )
                    observed = b""
                    while b"waiting\n" not in observed:
                        ready, _, _ = select.select([child.stdout], [], [], 5)
                        self.assertTrue(ready, "child did not reach the busy handoff")
                        block = os.read(child.stdout.fileno(), 4096)
                        self.assertTrue(block, "child exited before bounded handoff wait")
                        observed += block
                    self.assertNotIn(b"acquired", observed)
                output, errors = child.communicate(timeout=5)
                self.assertEqual(0, child.returncode, errors.decode())
                self.assertIn(b"acquired\n", output)
            finally:
                if child is not None:
                    if child.poll() is None:
                        child.terminate()
                        child.wait(timeout=5)
                    child.stdout.close()
                    child.stderr.close()


if __name__ == "__main__":
    unittest.main()
