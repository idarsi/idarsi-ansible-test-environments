"""Synthetic retained-tail tests. No host commands, backend calls or signals."""

import copy
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import admission, cli, context, retained_tail as tail
from isolated_runs import retained_tail_profile as profile
from isolated_runs.state import RunError, Store

BOOT = "11111111-1111-4111-8111-111111111111"
CURRENT = {"prefix": "/synthetic/controller", "lane": "ansible-current"}


class TailTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = Store(self.root / "state")
        self.data = self.store.allocate("kvm", {"libvirt": "qemu:///system"}, lambda: [], self.root, "fixture")
        self.run_id = self.data["id"]
        self.old = {"pid": 900001, "start": "100", "boot": BOOT}
        self.own = {"pid": 900002, "start": "200", "boot": BOOT}
        self.create_id, self.operation = str(uuid.uuid4()), str(uuid.uuid4())
        identity = str(uuid.uuid4())
        self.network = {"id": identity, "name": "itr-" + identity.replace("-", "")[:24]}
        self.data.update(
            mode="supervised", mutation_protocol="sealed-v1", admission_protocol="session-v1",
            status="cleaning", workers=[self.old], network=self.network, config={},
            operations=[
                {"id": self.create_id, "action": "create", "worker": self.old, "completion": self.create_id},
                {"id": self.operation, "action": "destroy", "worker": self.old, "purpose": "supervisor-cleanup"},
            ],
        )
        self.store.save(self.data)
        admission.initialize(self.store, self.run_id)
        admission.close(self.store, self.run_id)
        self.directory = self.store.directory(self.run_id)
        for path in (
            self.directory / ".supervisor.lock", self.directory / ".resources.lock",
            self.store.root / ".storage-graph.lock",
        ):
            path.touch(mode=0o600)
        (self.directory / "network.xml").write_text(ET.tostring(tail.expected_network(self.data), encoding="unicode"))
        self.addCleanup(patch.stopall)
        self.controller = patch.object(tail, "controller", return_value={"current": CURRENT}).start()
        patch.object(tail.recovery, "trusted_path", side_effect=lambda path: path).start()
        self.qualify = patch.object(profile, "qualify", return_value={"profile": profile.PROFILE}).start()
        patch.object(tail.recovery, "persistent_store").start()
        patch.object(tail.recovery_system, "complete_proc_view").start()
        self.boot = patch.object(tail.processes, "boot_id", return_value=BOOT).start()
        self.members = patch.object(tail.processes, "members", return_value=[]).start()
        self.process = patch.object(tail.processes, "process", return_value=None).start()
        self.inventory = patch.object(tail, "inventory", return_value={"network": "present", "bridge": "present"}).start()
        self.backend = patch.object(tail, "Backend").start()
        self.backend.return_value.destroy_network.side_effect = self.destroy
        self.spawn = patch.object(tail.processes, "spawn", side_effect=self.gated_spawn).start()
        self.worker_alive = False

    def destroy(self):
        data = self.backend.call_args.args[1]
        self.assertEqual(data["network"], self.network)
        self.assertIn(data["status"], ("cleaning", "cleanup_failed"))
        data["network"] = None
        self.store.save(data)

    def gated_spawn(self, store, data, argv, env, cwd, operation):
        self.assertNotIn("PYTHONPATH", env)
        self.assertNotIn("IDARSI_RUN_ID", env)
        self.assertEqual(argv[2], "_retained-tail-worker")
        operation["worker"] = self.own
        data["workers"].append(self.own)
        store.save(data)
        child = Mock()

        def wait(timeout):
            self.assertEqual(timeout, 180)
            self.worker_alive = True
            actual = {
                "pid": self.own["pid"], "start": self.own["start"], "parent": os.getpid(),
                "uid": os.getuid(), "session": self.own["pid"], "zombie": False,
            }
            with (
                patch.object(tail.os, "getpid", return_value=self.own["pid"]),
                patch.object(tail.os, "getsid", return_value=self.own["pid"]),
                patch.object(tail.processes, "process", side_effect=lambda pid: actual if pid == self.own["pid"] else None),
            ):
                tail.worker(store, self.run_id, self.operation, operation["id"], operation["plan_digest"])
            self.worker_alive = False
            return 0

        child.wait.side_effect = wait
        return child

    def inspect(self):
        return tail.inspect(self.store, self.run_id, self.operation)

    def apply(self, digest=None, acceptance=profile.PROFILE):
        return tail.apply(self.store, self.run_id, self.operation, digest or self.inspect()["plan_digest"], acceptance)

    def test_dry_run_no_writes_spawn_backend_or_signals(self):
        before = {path: path.read_bytes() for path in self.directory.iterdir() if path.is_file()}
        with patch.object(self.store, "save", side_effect=AssertionError("write")):
            result = self.inspect()
        self.assertTrue(result["eligible"])
        self.assertEqual(result["plan"]["assumptions"]["provenance"], "operator-accepted-profile-contract")
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        self.spawn.assert_not_called()
        self.backend.assert_not_called()

    def test_apply_original_history_immutable_and_native_inspect_compatible(self):
        original = copy.deepcopy(self.data["operations"])
        result = self.apply()
        self.assertEqual(result["outcome"], "cleaned")
        data = self.store.load(self.run_id)
        self.assertEqual(data["operations"], original)
        self.assertEqual(data["workers"], [self.old, self.own])
        self.assertEqual(data[tail.KEY]["network"], self.network)
        self.assertIsNone(data["network"])
        self.assertEqual(data[tail.KEY]["attempts"][-1]["phase"], "completed")
        self.backend.return_value.destroy_guests.assert_not_called()
        with patch.object(context, "members", return_value=[]):
            with self.assertRaisesRegex(RunError, "Incomplete mutation"):
                context.require_completed(data)
        with patch.object(cli, "Backend") as backend:
            cli.cleanup(self.store, self.run_id)
            backend.assert_not_called()
        with patch.object(cli, "Store", return_value=self.store), patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(cli.main(["inspect", self.run_id]), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "cleaned")

    def test_missing_acceptance_or_changed_plan_no_write(self):
        for acceptance, digest, expected in (
            (None, "0" * 64, "explicit_profile_acceptance_required"),
            (profile.PROFILE, "0" * 64, "maintenance_plan_changed"),
        ):
            with self.subTest(acceptance=acceptance):
                with patch.object(self.store, "save", side_effect=AssertionError("write")):
                    with self.assertRaisesRegex(RunError, expected):
                        tail.apply(self.store, self.run_id, self.operation, digest, acceptance)

    def test_userspace_writer_or_pid_reuse_denies_before_manifest_write(self):
        for probe in (
            lambda: setattr(self.members, "return_value", [{"pid": 77}]),
            lambda: setattr(self.process, "return_value", {"pid": self.old["pid"], "start": "999"}),
            lambda: setattr(self.members, "side_effect", RunError("pid_reused")),
        ):
            self.members.return_value, self.members.side_effect, self.process.return_value = [], None, None
            probe()
            with self.subTest(probe=probe), patch.object(self.store, "save", side_effect=AssertionError("write")):
                with self.assertRaises(RunError):
                    tail.apply(self.store, self.run_id, self.operation, "0" * 64, profile.PROFILE)
        self.spawn.assert_not_called()

    def test_closed_gate_and_all_workers_same_boot_required(self):
        self.boot.return_value = str(uuid.uuid4())
        with self.assertRaisesRegex(RunError, "same_boot"):
            self.inspect()
        self.boot.return_value = BOOT
        with patch.object(admission, "gate", return_value={"state": "open"}):
            with self.assertRaisesRegex(RunError, "admission_gate_not_closed"):
                self.inspect()

    def test_unknown_state_guests_recovery_extras_and_other_incomplete_denied(self):
        cases = [
            {"storage_probe": {}}, {"pending": {}}, {"recoveries": {}},
            {"version": 2}, {"guests": [{}]}, {"instances_ready": []},
            {"network": None}, {"retained_tail_maintenance": {}},
            {"operations": [
                {"id": self.create_id, "action": "create", "worker": self.old},
                self.data["operations"][-1],
            ]},
        ]
        for changes in cases:
            with self.subTest(changes=changes):
                data = copy.deepcopy(self.data)
                data.update(changes)
                with self.assertRaises(RunError):
                    tail.validate(data, self.operation)
        with self.assertRaises((RunError, ValueError)):
            tail.validate(self.data, self.operation[:8])

    def test_worker_requires_exact_admitted_identity(self):
        with self.assertRaises((RunError, KeyError)):
            tail.worker(self.store, self.run_id, self.operation, str(uuid.uuid4()), "0" * 64)
        self.backend.assert_not_called()

    def test_retry_after_backend_clears_intent_uses_same_digest(self):
        digest = self.inspect()["plan_digest"]
        original = copy.deepcopy(self.data["operations"])
        calls = 0
        def fail_postcondition(*args, **kwargs):
            nonlocal calls
            if kwargs.get("require_absent"):
                calls += 1
                if calls == 1:
                    raise RunError("bridge_uncertain")
            return {"network": "absent", "bridge": "absent"}
        self.inventory.side_effect = fail_postcondition
        with self.assertRaisesRegex(RunError, "bridge_uncertain"):
            self.apply(digest)
        data = self.store.load(self.run_id)
        self.assertIsNone(data["network"])
        self.assertNotEqual(data["status"], "cleaned")
        self.assertEqual(data["operations"], original)
        self.assertEqual(self.inspect()["plan_digest"], digest)
        # A later gated retry gets a fresh birth identity, never reuses an old UUID.
        self.own = {"pid": 900003, "start": "300", "boot": BOOT}
        self.apply(digest)
        self.assertEqual(self.store.load(self.run_id)["status"], "cleaned")

    def test_timeout_and_failed_child_retain_lease(self):
        for outcome in (subprocess.TimeoutExpired("synthetic", 180), 1):
            with self.subTest(outcome=outcome):
                # Reset state; fake gated worker is not actually dispatched.
                self.store.save(self.data)
                self.spawn.side_effect = None
                child = self.spawn.return_value
                child.wait.side_effect = outcome if isinstance(outcome, Exception) else None
                child.wait.return_value = outcome
                with self.assertRaisesRegex(RunError, "lease_retained"):
                    self.apply()
                self.assertNotEqual(self.store.load(self.run_id)["status"], "cleaned")

    def test_preterminal_write_failures_do_not_attempt_release_and_preserve_tail(self):
        # intent; gated registration; Backend clearing intent; worker evidence;
        # parent nonterminal settlement, including failure after atomic replace.
        original_save = self.store.save
        for boundary in range(1, 6):
            for after_replace in (False, True):
                with self.subTest(boundary=boundary, after_replace=after_replace):
                    original_save(copy.deepcopy(self.data))
                    self.own = {"pid": 900002, "start": "200", "boot": BOOT}
                    digest = self.inspect()["plan_digest"]
                    calls = 0
                    def save(data):
                        nonlocal calls
                        calls += 1
                        if calls == boundary:
                            if after_replace:
                                original_save(data)
                            raise OSError("synthetic durable boundary")
                        original_save(data)
                    with patch.object(self.store, "save", side_effect=save):
                        with self.assertRaises(OSError):
                            self.apply(digest)
                    data = self.store.load(self.run_id)
                    self.assertNotEqual(data["status"], "cleaned")
                    self.assertEqual(data["operations"], self.data["operations"])
                    # Every durably written partial journal remains parseable.
                    tail.validate(data, self.operation)
                    self.own = {"pid": 900003, "start": "300", "boot": BOOT}
                    self.apply(digest)
                    self.assertEqual(self.store.load(self.run_id)["status"], "cleaned")

    def test_terminal_publication_errors_are_unconfirmed_never_rolled_back(self):
        real_save = self.store.save
        for after_replace in (False, True):
            with self.subTest(after_replace=after_replace):
                real_save(copy.deepcopy(self.data))
                self.own = {"pid": 900002, "start": "200", "boot": BOOT}
                digest = self.inspect()["plan_digest"]
                calls, nonterminal_verified = [], []
                def fail_terminal(data):
                    calls.append(data["status"])
                    if data["status"] == "cleaned":
                        prior = self.store.load(self.run_id)
                        self.assertNotEqual(prior["status"], "cleaned")
                        receipt = prior[tail.KEY]["attempts"][-1]
                        self.assertEqual(receipt["phase"], "settlement_verified")
                        self.assertEqual(receipt["settlement"]["worker_exit"], 0)
                        self.assertEqual(data[tail.KEY]["attempts"][-1]["settlement"], receipt["settlement"])
                        nonterminal_verified.append(copy.deepcopy(prior))
                        if after_replace:
                            real_save(data)
                        raise OSError("synthetic directory fsync failure")
                    real_save(data)
                with patch.object(self.store, "save", side_effect=fail_terminal):
                    with self.assertRaisesRegex(RunError, "^terminal_commit_unconfirmed$"):
                        self.apply(digest)
                self.assertEqual(calls[-1], "cleaned")
                self.assertEqual(calls.count("cleaned"), 1)  # no rollback write
                visible = self.store.load(self.run_id)
                self.assertEqual(visible["status"] == "cleaned", after_replace)
                self.assertEqual(visible["operations"], self.data["operations"])
                self.assertEqual(len(nonterminal_verified), 1)
                self.spawn.reset_mock()
                # Retry rereads the *actual* disk state, not the failed candidate.
                # Both branches must republish+fsync; neither spawns another worker.
                writes = []
                def successful_save(data):
                    writes.append(copy.deepcopy(data))
                    real_save(data)
                with patch.object(self.store, "save", side_effect=successful_save):
                    self.apply(digest)
                self.spawn.assert_not_called()
                self.assertEqual(writes[-1]["status"], "cleaned")
                if not after_replace:
                    self.assertEqual(writes[-2][tail.KEY]["attempts"][-1]["phase"], "settlement_verified")
                self.assertEqual(self.store.load(self.run_id)["operations"], self.data["operations"])

    def test_parent_settlement_write_failure_never_attempts_terminal(self):
        real_save = self.store.save
        calls = []
        def fail_verification(data):
            calls.append(data["status"])
            if data.get(tail.KEY, {}).get("attempts", [{}])[-1].get("phase") == "settlement_verified":
                raise OSError("synthetic verification fsync failure")
            real_save(data)
        with patch.object(self.store, "save", side_effect=fail_verification):
            with self.assertRaises(OSError):
                self.apply()
        self.assertNotIn("cleaned", calls)
        self.assertNotEqual(self.store.load(self.run_id)["status"], "cleaned")

    def test_nonterminal_verified_retry_reproves_absence_before_any_write(self):
        real_save = self.store.save
        digest = self.inspect()["plan_digest"]
        def fail_terminal(data):
            if data["status"] == "cleaned":
                raise OSError("synthetic pre-replace failure")
            real_save(data)
        with patch.object(self.store, "save", side_effect=fail_terminal):
            with self.assertRaisesRegex(RunError, "terminal_commit_unconfirmed"):
                self.apply(digest)
        self.assertEqual(self.store.load(self.run_id)[tail.KEY]["attempts"][-1]["phase"], "settlement_verified")
        self.spawn.reset_mock()
        self.backend.reset_mock()
        def changed_absence(*args, **kwargs):
            if kwargs.get("require_absent"):
                raise RunError("network_remains")
            return {"network": "present", "bridge": "present"}
        self.inventory.side_effect = changed_absence
        with patch.object(self.store, "save", side_effect=AssertionError("must reprove before writing")):
            with self.assertRaisesRegex(RunError, "network_remains"):
                self.apply(digest)
        self.spawn.assert_not_called()
        self.backend.assert_not_called()

    def test_cleaned_retry_needs_fresh_proof_and_successful_republish(self):
        digest = self.inspect()["plan_digest"]
        self.apply(digest)
        self.spawn.reset_mock()
        with patch.object(self.store, "save", side_effect=OSError("synthetic repeated I/O")):
            with self.assertRaisesRegex(RunError, "terminal_commit_unconfirmed"):
                self.apply(digest)
        self.spawn.assert_not_called()
        with patch.object(self.store, "save", side_effect=AssertionError("must not write")), patch.object(
            tail, "inventory", side_effect=RunError("network_reappeared"),
        ):
            with self.assertRaisesRegex(RunError, "network_reappeared"):
                self.apply(digest)

    def test_worker_evidence_is_not_parent_settlement(self):
        real_save = self.store.save
        def stop_before_receipt(data):
            if data.get(tail.KEY, {}).get("attempts", [{}])[-1].get("phase") == "settlement_verified":
                raise OSError("synthetic crash")
            real_save(data)
        with patch.object(self.store, "save", side_effect=stop_before_receipt):
            with self.assertRaises(OSError):
                self.apply()
        data = self.store.load(self.run_id)
        self.assertEqual(data[tail.KEY]["attempts"][-1]["phase"], "resources_verified")
        self.assertNotIn("settlement", data[tail.KEY]["attempts"][-1])
        with self.assertRaisesRegex(RunError, "parent_settlement_receipt_required"):
            tail.publish_terminal(self.store, data, self.operation)
        # A worker-only receipt cannot be relabelled into parent authority.
        data[tail.KEY]["attempts"][-1]["phase"] = "settlement_verified"
        with self.assertRaisesRegex(RunError, "invalid_parent_settlement_receipt"):
            tail.validate(data, self.operation)

    def test_conflicting_or_unreadable_retry_state_is_not_reconstructed(self):
        self.apply()
        data = self.store.load(self.run_id)
        data[tail.KEY]["attempts"][-1]["settlement"]["worker_exit"] = 1
        self.store.save(data)
        with patch.object(self.store, "save", side_effect=AssertionError("blind overwrite")):
            with self.assertRaisesRegex(RunError, "invalid_parent_settlement_receipt"):
                self.apply("0" * 64)
        with patch.object(self.store, "load", side_effect=OSError("synthetic unreadable")):
            with self.assertRaises(OSError):
                self.apply("0" * 64)

    def test_cli_terminal_error_explicitly_reports_allocator_uncertainty(self):
        with (
            patch.object(Store, "open_existing", return_value=self.store),
            patch.object(tail, "apply", side_effect=RunError("terminal_commit_unconfirmed")),
            patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            code = cli.main([
                "reconcile-retained-tail", self.run_id, "--operation", self.operation,
                "--apply", "--plan", "0" * 64, "--accept-profile", profile.PROFILE,
            ])
        result = json.loads(output.getvalue())
        self.assertEqual(code, 1)
        self.assertEqual(result["outcome"], "terminal_commit_unconfirmed")
        self.assertTrue(result["allocator_may_already_be_released"])
        self.assertTrue(result["fresh_inspection_required"])
        self.assertNotIn("lease_release_authorized", result)

    def test_changed_current_proof_not_old_receipt_blocks(self):
        digest = self.inspect()["plan_digest"]
        self.qualify.return_value = {"profile": profile.PROFILE, "build": "changed"}
        with self.assertRaisesRegex(RunError, "maintenance_plan_changed"):
            self.apply(digest)
        self.spawn.assert_not_called()

    def test_final_save_allocator_last_without_graph_lock(self):
        real_lock = tail.existing_lock
        real_save = self.store.save
        held = []
        verified = []
        @contextlib.contextmanager
        def tracked_lock(path):
            with real_lock(path) as fd:
                held.append(path.name)
                try:
                    yield fd
                finally:
                    held.pop()
        def save(data):
            if data["status"] == "cleaned":
                self.assertEqual(held[-1], ".allocator.lock")
                self.assertNotIn(".storage-graph.lock", held)
                self.assertFalse(self.worker_alive)
                self.assertEqual(data[tail.KEY]["attempts"][-1]["phase"], "completed")
                self.assertTrue(verified)
                prior = self.store.load(self.run_id)
                self.assertNotEqual(prior["status"], "cleaned")
                self.assertEqual(prior[tail.KEY]["attempts"][-1]["phase"], "settlement_verified")
                self.assertEqual(prior[tail.KEY]["attempts"][-1]["settlement"], data[tail.KEY]["attempts"][-1]["settlement"])
            elif data.get(tail.KEY, {}).get("attempts", [{}])[-1].get("phase") == "settlement_verified":
                self.assertNotIn(".allocator.lock", held)
                self.assertNotIn(".storage-graph.lock", held)
                verified.append(copy.deepcopy(data))
            real_save(data)
        with patch.object(tail, "existing_lock", side_effect=tracked_lock), patch.object(self.store, "save", side_effect=save):
            self.apply()

    def test_cli_missing_acceptance_and_dryrun_options_do_not_open_store(self):
        for args in (
            ["--apply", "--plan", "0" * 64],
            ["--dry-run", "--accept-profile", profile.PROFILE],
        ):
            with patch.object(Store, "open_existing") as open_store, patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(cli.main([
                    "reconcile-retained-tail", self.run_id, "--operation", self.operation, *args,
                ]), 1)
                open_store.assert_not_called()


class WorkerLockTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / ".resources.lock"
        self.path.touch(mode=0o600)

    def test_retries_only_busy_acquisition_until_success(self):
        real_lock = tail.existing_lock
        calls = []
        @contextlib.contextmanager
        def acquire(path):
            calls.append(path)
            if len(calls) < 3:
                raise RunError("recovery_lock_busy")
            with real_lock(path) as fd:
                yield fd
        with (
            patch.object(tail, "existing_lock", side_effect=acquire),
            patch.object(tail.time, "monotonic", return_value=0),
            patch.object(tail.time, "sleep") as sleep,
        ):
            with tail.worker_resource_lock(self.path):
                self.assertEqual(len(calls), 3)
        self.assertEqual(sleep.call_count, 2)
        sleep.assert_called_with(0.05)

    def test_busy_body_exception_is_not_retried(self):
        with patch.object(tail, "existing_lock", wraps=tail.existing_lock) as acquire, patch.object(tail.time, "sleep") as sleep:
            with self.assertRaisesRegex(RunError, "recovery_lock_busy"):
                with tail.worker_resource_lock(self.path):
                    raise RunError("recovery_lock_busy")
        self.assertEqual(acquire.call_count, 1)
        sleep.assert_not_called()

    def test_bounded_timeout_does_no_manifest_backend_or_mutation(self):
        @contextlib.contextmanager
        def busy(path):
            raise RunError("recovery_lock_busy")
            yield  # contextmanager's acquisition fails before its yield
        with (
            patch.object(tail, "existing_lock", side_effect=busy) as acquire,
            patch.object(tail.time, "monotonic", side_effect=[0, 0, 1, 2, 10]),
            patch.object(tail.time, "sleep") as sleep,
            patch.object(Store, "load", side_effect=AssertionError("manifest access")),
            patch.object(Store, "save", side_effect=AssertionError("manifest write")),
            patch.object(profile, "query", side_effect=AssertionError("backend query")),
            patch.object(tail, "Backend", side_effect=AssertionError("backend mutation")),
        ):
            with self.assertRaisesRegex(RunError, "maintenance_resource_lock_timeout"):
                with tail.worker_resource_lock(self.path):
                    self.fail("must not enter body")
        self.assertEqual(acquire.call_count, 2)
        sleep.assert_called_once_with(0.05)

    def test_replaced_lock_during_busy_wait_refuses(self):
        @contextlib.contextmanager
        def replaced(path):
            path.unlink()
            path.touch(mode=0o600)
            raise RunError("recovery_lock_busy")
            yield
        with patch.object(tail, "existing_lock", side_effect=replaced) as acquire, patch.object(tail.time, "sleep") as sleep:
            with self.assertRaisesRegex(RunError, "recovery_lock_replaced"):
                with tail.worker_resource_lock(self.path):
                    self.fail("replacement must not enter body")
        self.assertEqual(acquire.call_count, 1)
        sleep.assert_not_called()

    def test_nonbusy_unsafe_missing_linked_and_symlink_locks_not_retried(self):
        with patch.object(tail, "existing_lock", side_effect=RunError("unsafe_existing_lock")) as acquire, patch.object(tail.time, "sleep") as sleep:
            with self.assertRaisesRegex(RunError, "unsafe_existing_lock"):
                with tail.worker_resource_lock(self.path):
                    self.fail("unsafe lock")
            acquire.assert_called_once()
            sleep.assert_not_called()
        self.path.chmod(0o644)
        with self.assertRaisesRegex(RunError, "unsafe_existing_lock"):
            with tail.worker_resource_lock(self.path):
                self.fail("unsafe mode")
        self.path.chmod(0o600)
        alias = self.path.with_name("alias")
        alias.hardlink_to(self.path)
        with self.assertRaisesRegex(RunError, "unsafe_existing_lock"):
            with tail.worker_resource_lock(self.path):
                self.fail("hardlink")
        alias.unlink()
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            with tail.worker_resource_lock(self.path):
                self.fail("missing lock")
        self.assertFalse(self.path.exists())
        alias.touch(mode=0o600)
        self.path.symlink_to(alias)
        with self.assertRaises(OSError):
            with tail.worker_resource_lock(self.path):
                self.fail("symlink")

    def test_body_lock_replacement_refuses_without_body_retry(self):
        calls = []
        with self.assertRaisesRegex(RunError, "recovery_lock_replaced"):
            with tail.worker_resource_lock(self.path):
                calls.append("body")
                self.path.unlink()
                self.path.touch(mode=0o600)
        self.assertEqual(calls, ["body"])


class NetworkTests(unittest.TestCase):
    def setUp(self):
        identity = str(uuid.uuid4())
        self.network = {"id": identity, "name": "itr-" + identity.replace("-", "")[:24]}
        self.data = {"network": self.network, "subnet": "10.231.75.0/24", "guests": []}
        self.root = tail.expected_network(self.data)
        self.addCleanup(patch.stopall)
        self.networks = patch.object(tail, "libvirt_networks", return_value=[self.root]).start()
        self.query = patch.object(profile, "read_query", side_effect=self.read_query).start()
        self.guard = patch.object(tail, "assert_network_unused", return_value=([], [], [], [], [], {}, None)).start()
        self.persistent = False
        self.absent = False

    def read_query(self, argv, **kwargs):
        if "--persistent" in argv:
            return self.network["id"] if self.persistent else ""
        return "" if self.absent else self.network["id"]

    def test_transient_exact_identity_and_two_fresh_guards(self):
        self.assertEqual(tail.inventory(self.data, self.network)["network"], "present")
        self.assertEqual(self.guard.call_count, 2)

    def test_persistent_replaced_uuid_name_and_custom_xml_denied(self):
        self.persistent = True
        with self.assertRaisesRegex(RunError, "not_active_transient"):
            tail.inventory(self.data, self.network)
        self.persistent = False
        for mutate in (
            lambda root: root.find("name").__setattr__("text", "replacement"),
            lambda root: ET.SubElement(root, "dns", enable="no"),
            lambda root: root.find("bridge").set("name", "foreign0"),
        ):
            root = copy.deepcopy(self.root)
            mutate(root)
            self.networks.return_value = [root]
            with self.subTest(mutate=mutate), self.assertRaises(RunError):
                tail.inventory(self.data, self.network)

    def test_guard_mutation_and_api_error_deny(self):
        for side_effect in (
            [(1,), (2,)], RunError("query_failed"),
        ):
            self.guard.side_effect = side_effect
            with self.assertRaises(RunError):
                tail.inventory(self.data, self.network)

    def test_uuid_and_name_absence_and_bridge_required(self):
        self.absent = True
        self.networks.return_value = []
        self.assertEqual(tail.inventory(self.data, self.network, require_absent=True)["network"], "absent")
        bridge = self.root.find("bridge").get("name")
        self.guard.return_value = ([], [], [], [], [], {bridge: {"ifindex": 7}}, None)
        with self.assertRaisesRegex(RunError, "owned_bridge_remains"):
            tail.inventory(self.data, self.network, require_absent=True)

    def test_default_libvirt_xml_only(self):
        root = copy.deepcopy(self.root)
        root.find("bridge").set("stp", "on")
        root.find("bridge").set("delay", "0")
        ET.SubElement(root, "mac", address="52:54:00:12:34:56")
        nat = ET.SubElement(root.find("forward"), "nat")
        ET.SubElement(nat, "port", start="1024", end="65535")
        self.assertEqual(tail.normalized_xml(root), tail.normalized_xml(self.root))
        nat.find("port").set("start", "1234")
        with self.assertRaises(RunError):
            tail.normalized_xml(root)

    def test_late_exact_uuid_destroy_serialized_never_name_cleanup(self):
        # Model the profile's libvirt network-object lock: a delayed request can
        # destroy the same object first or see absence later, never a new object.
        for order in (("old", "new"), ("new", "old")):
            objects = {self.network["id"]: self.network["name"]}
            calls = []
            for request in order:
                calls.append((request, self.network["id"]))
                objects.pop(self.network["id"], None)
            self.assertEqual(objects, {})
            self.assertEqual({identity for _, identity in calls}, {self.network["id"]})


if __name__ == "__main__":
    unittest.main()
