"""First-pass blocking findings: pure real-file regressions, no child processes."""

import contextlib
import copy
import io
import json
import os
from pathlib import Path
import runpy
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from fixture_allocator import retained_lease_directories
import test_isolated_allocator_compat as component
from isolated_runs import cli, context
from isolated_runs import lifecycle_authorization_floor as floor
from isolated_runs import lifecycle_configuration as configuration
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_lease_commit as commit
from isolated_runs import lifecycle_preparation as preparation
from isolated_runs import lifecycle_reservations as reservations
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs import lifecycle_worker_inventory as inventory
from isolated_runs.lifecycle_store import child_directory, publish, read
from isolated_runs.startup_requests import root_directory
from isolated_runs.state import RunError, Store, atomic_json, lifecycle_leases


class StaticLockOrderingTests(unittest.TestCase):
    setUp = component.AllocatorCompatibilityTests.setUp
    allocate = component.AllocatorCompatibilityTests.allocate

    def test_v1_waits_before_reading_any_mutable_authority(self):
        import fcntl

        root = reservations.create_fresh_allocator_root(self.parent / "fresh")
        pending = root / (".pending-" + reservations.HEAD)
        pending.touch(mode=0o600)
        original_flock, original_authority = fcntl.flock, reservations.authority
        acquired, ordering = [], []

        def flock(fd, operation):
            self.assertEqual(operation, fcntl.LOCK_EX)  # unchanged V1 blocking policy
            self.assertTrue(pending.exists())
            ordering.append("flock")
            # Deterministic owner-completion hook, not a concurrency proof:
            # the process fixture separately proves real kernel lock waiting.
            pending.unlink()
            result = original_flock(fd, operation)
            acquired.append(True)
            return result

        @contextlib.contextmanager
        def authority(path):
            self.assertTrue(acquired, "mutable snapshot before ALLOC")
            ordering.append("snapshot")
            with original_authority(path) as selected:
                yield selected

        with (
            patch.object(fcntl, "flock", side_effect=flock),
            patch.object(
                reservations,
                "authority",
                authority,
            ),
        ):
            result = self.allocate(Store.open_existing(root))
        self.assertEqual(result["subnet"], "10.0.0.0/24")
        self.assertEqual(ordering[0], "flock")
        self.assertIn("snapshot", ordering)

    def test_persistent_partial_after_lock_refuses_without_repair(self):
        root = reservations.create_fresh_allocator_root(self.parent / "fresh")
        selected = reservations.ReservationAuthority.open_existing(root)
        pending = root / (".pending-" + reservations.HEAD)
        pending.touch(mode=0o600)
        original = (root / ".allocator.lock").stat()
        with self.assertRaises(RunError):
            with selected.allocator_lock(blocking=True):
                self.fail("partial authority cannot be returned as empty")
        with self.assertRaises(RunError):
            self.allocate(Store.open_existing(root), lambda: self.fail("no discovery"))
        self.assertTrue(pending.exists())
        self.assertEqual(original.st_ino, (root / ".allocator.lock").stat().st_ino)


class DescriptorReviewTests(unittest.TestCase):
    setUp = component.AllocatorCompatibilityTests.setUp

    def test_retained_generation_fds_do_not_grow_with_history(self):
        original = reservations.child_directory
        peaks = []
        for count in (4, 24):
            root = reservations.create_fresh_allocator_root(self.parent / str(count))
            retained_lease_directories(root, count)
            observations = []

            @contextlib.contextmanager
            def observed(*args, **kwargs):
                with original(*args, **kwargs) as fd:
                    observations.append(len(os.listdir("/proc/self/fd")))
                    yield fd

            with patch.object(reservations, "child_directory", observed):
                self.assertEqual(len(lifecycle_leases(root)), count)
            peaks.append(max(observations))
        self.assertLessEqual(peaks[1], peaks[0] + 2, peaks)


class ResultReviewTests(unittest.TestCase):
    setUp = component.ComponentTests.setUp
    actor = component.ComponentTests.actor
    synthetic_ordinary = component.ComponentTests.synthetic_ordinary

    def test_failed_immutable_result_overrides_caller_passed(self):
        actor, ordinary, _ = self.synthetic_ordinary(code=7)
        ordinary.quiesce(self.declared)
        self.assertEqual(
            ordinary.record_result(
                self.declared,
                requested_outcome="passed",
                control_state="active",
            ),
            "failed",
        )
        receipt = actor.settle(
            "passed"
        )  # deliberately ignore the returned worker outcome
        self.assertEqual(receipt["disposition"], "cleaned")
        self.assertEqual(receipt["reason"], "execution_failed")
        inspected = runtime.inspect(
            self.slots, self.declared["nonce"], self.expected, self.adapter
        )
        self.assertTrue(inspected["consumable"])
        self.assertEqual(inspected["outcome"], "failed")
        self.assertEqual(lifecycle_leases(self.root), [])

    def test_independent_verifiers_reject_hash_consistent_forged_passed(self):
        actor, ordinary, _ = self.synthetic_ordinary(code=7)
        ordinary.quiesce(self.declared)
        ordinary.record_result(
            self.declared, requested_outcome="failed", control_state="active"
        )
        actor.settle("failed")
        receipt, evidence = self.slots.chain(actor.fd, self.declared)[-1]
        forged_receipt, forged_evidence = (
            copy.deepcopy(receipt),
            copy.deepcopy(evidence),
        )
        forged_evidence["execution_outcome"] = "passed"
        forged_receipt.update(reason=None, evidence_digest=c.digest(forged_evidence))
        with self.assertRaisesRegex(c.LifecycleError, "worker_scope_uncertain"):
            runtime.verified_terminal(
                actor.fd,
                self.declared,
                forged_receipt,
                forged_evidence,
                self.adapter,
                require_commit=False,
            )
        slot = self.slots.root / self.declared["nonce"]
        name = f"{receipt['sequence']:08d}.json"
        # Explicit synthetic corruption, keeping the complete receipt chain
        # hashes consistent so rejection must include result classification.
        atomic_json(slot / "receipts" / name, forged_receipt)
        atomic_json(slot / "evidence" / name, forged_evidence)
        atomic_json(
            slot / "head.json",
            {
                "schema": c.HEAD,
                "sequence": receipt["sequence"],
                "receipt_digest": c.digest(forged_receipt),
            },
        )
        with (
            root_directory(self.lease) as directory,
            self.assertRaisesRegex(
                c.LifecycleError,
                "worker_scope_uncertain",
            ),
        ):
            commit._facts(
                self.root, directory, read(directory, "lease.json"), receipt=True
            )
        with self.assertRaisesRegex(c.LifecycleError, "worker_scope_uncertain"):
            runtime.inspect(
                self.slots, self.declared["nonce"], self.expected, self.adapter
            )

    def test_unknown_control_result_is_failure_not_caller_success(self):
        actor, ordinary, _ = self.synthetic_ordinary()
        ordinary.quiesce(self.declared)
        ordinary.record_result(
            self.declared, requested_outcome="passed", control_state="unknown"
        )
        self.assertEqual(actor.settle("passed")["reason"], "execution_failed")
        self.assertEqual(
            runtime.inspect(
                self.slots,
                self.declared["nonce"],
                self.expected,
                self.adapter,
            )["outcome"],
            "failed",
        )

    def test_inconsistent_immutable_result_refuses_before_retirement(self):
        actor, ordinary, worker = self.synthetic_ordinary(code=7)
        ordinary.quiesce(self.declared)
        ordinary.record_result(
            self.declared, requested_outcome="failed", control_state="active"
        )
        result = json.loads((worker / "result.json").read_bytes())
        result["outcome"] = "passed"  # contradictory synthetic corruption
        atomic_json(worker / "result.json", result)
        self.assertEqual(actor.settle("passed")["disposition"], "cleanup_needed")
        self.assertTrue(self.workspace.exists())
        self.assertFalse((self.lease / "release-intent.json").exists())
        self.assertEqual(
            runtime.inspect(
                self.slots,
                self.declared["nonce"],
                self.expected,
                self.adapter,
            )["outcome"],
            "unknown",
        )

    def test_released_generation_reopened_and_replacement_refuses(self):
        actor = self.actor()
        actor.authorize_allocation()
        self.adapter.reserve(actor)
        actor.settle("passed")
        original = reservations.Authority.check
        replaced = []

        def check(selected):
            if selected.released and not replaced:
                replaced.append(True)
                self.lease.rename(self.root / "retained-original-lease")
                self.lease.mkdir(mode=0o700)
            return original(selected)

        with (
            patch.object(reservations.Authority, "check", check),
            self.assertRaises(RunError),
        ):
            lifecycle_leases(self.root)
        self.assertTrue(replaced)


class FileRefusalReviewTests(unittest.TestCase):
    setUp = component.ComponentTests.setUp

    @contextlib.contextmanager
    def nonblocking_open_required(self, leaf):
        original = os.open
        calls = []

        def opened(path, flags, *args, **kwargs):
            if str(path) == leaf:
                self.assertTrue(
                    flags & os.O_NONBLOCK, "would block before FIFO type validation"
                )
                self.assertTrue(flags & os.O_NOFOLLOW)
                calls.append(True)
            return original(path, flags, *args, **kwargs)

        with patch.object(os, "open", side_effect=opened):
            yield
        self.assertTrue(calls)

    def test_both_permit_readers_refuse_real_fifo_before_read(self):
        with (
            self.slots.open(self.declared["nonce"]) as fd,
            child_directory(fd, floor.DIRECTORY) as directory,
        ):
            floor._permit_file(directory)  # positive regular-file control
            path = (
                self.slots.root
                / self.declared["nonce"]
                / floor.DIRECTORY
                / "permit.json"
            )
            path.rename(self.root / "original-floor-permit")
            os.mkfifo(path, 0o600)
            with (
                self.nonblocking_open_required("permit.json"),
                self.assertRaises(RunError),
            ):
                floor._permit_file(directory)
        directory_path = self.root / "inventory-permit"
        directory_path.mkdir(mode=0o700)
        with root_directory(directory_path) as directory:
            publish(directory, "permit.json", {"synthetic": True})
            inventory._permit_file(directory)  # positive canonical-byte control
            (directory_path / "permit.json").unlink()
            os.mkfifo(directory_path / "permit.json", 0o600)
            with (
                self.nonblocking_open_required("permit.json"),
                self.assertRaises(RunError),
            ):
                inventory._permit_file(directory)

    def test_both_lock_inspection_readers_refuse_fifo_before_read(self):
        with self.slots.open(self.declared["nonce"]) as fd:
            path = self.slots.root / self.declared["nonce"] / ".slot.lock"
            path.rename(self.root / "original-slot-lock")
            os.mkfifo(path, 0o600)
            for inspect in (
                lambda: preparation._entries(fd),
                lambda: self.slots.declared(fd, self.declared["nonce"], self.expected),
            ):
                with (
                    self.nonblocking_open_required(".slot.lock"),
                    self.assertRaises(RunError),
                ):
                    inspect()


class GeneratedArtifactReviewTests(unittest.TestCase):
    def test_generated_dependency_artifact_itself_refuses_without_spawn_or_secret_echo(
        self,
    ):
        sentinel = "synthetic-private-environment-must-not-echo"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            script = root / "dependency"
            body = configuration._dependency_wrapper(
                "ansible", sentinel, root, root, sentinel
            )
            self.assertNotIn(sentinel, body)
            script.write_text(body)
            output, errors = io.StringIO(), io.StringIO()
            with contextlib.ExitStack() as stack:
                traps = [
                    stack.enter_context(
                        patch(name, side_effect=AssertionError("spawn forbidden"))
                    )
                    for name in (
                        "subprocess.Popen",
                        "subprocess.run",
                        "os.fork",
                        "os.execve",
                    )
                ]
                stack.enter_context(contextlib.redirect_stdout(output))
                stack.enter_context(contextlib.redirect_stderr(errors))
                with self.assertRaises(SystemExit) as caught:
                    runpy.run_path(str(script), run_name="__main__")
                self.assertEqual(
                    caught.exception.code, "prospective_configuration_refused"
                )
                for trap in traps:
                    trap.assert_not_called()
            self.assertEqual(output.getvalue() + errors.getvalue(), "")


class OrdinaryCliReviewTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)
        self.environment = patch.dict(os.environ, {}, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        passwd = patch(
            "pwd.getpwuid", return_value=SimpleNamespace(pw_dir=str(self.root))
        )
        passwd.start()
        self.addCleanup(passwd.stop)
        for name in ("subprocess.Popen", "subprocess.run", "os.fork", "os.execve"):
            trap = patch(
                name, side_effect=AssertionError("no native boundary in CLI fixture")
            )
            trap.start()
            self.addCleanup(trap.stop)
        self.config = {
            "platforms": [
                {
                    "name": "node",
                    "image": "localhost/synthetic:latest",
                    "pre_build_image": True,
                }
            ],
            "ansible": {"env": {"IDARSI_MOLECULE_BACKEND": "podman"}},
            "_idarsi_effective_role": str(self.root),
            "_idarsi_effective_scenario": "fixture",
            "_idarsi_effective_ephemeral": str(self.root / "ephemeral"),
            "_idarsi_effective_env": {
                "MOLECULE_FILE": str(self.root / "molecule/fixture/molecule.yml")
            },
            "driver": {"safe_files": [str(self.root / "ephemeral/collections/*")]},
        }

    def test_actual_main_and_run_first_second_allocation_without_default_root(self):
        root = Store.default_root()
        self.assertFalse(root.exists())
        original_lock = cli.lock
        observations = []

        @contextlib.contextmanager
        def stop_before_supervision(path, *args, **kwargs):
            if path.name == ".supervisor.lock":
                observations.append(Store.open_existing().load(path.parent.name))
                raise RunError("synthetic stop after reservation")
            with original_lock(path, *args, **kwargs) as fd:
                yield fd

        with (
            patch.object(cli, "lock", stop_before_supervision),
            patch.object(
                cli,
                "parse_configuration",
                side_effect=lambda *a, **k: copy.deepcopy(self.config),
            ),
            patch.object(cli, "managed_environment", return_value={}),
            patch.object(
                cli,
                "podman_context",
                return_value={"synthetic": True},
            ),
            patch.object(cli, "discover", return_value=[]) as discovery,
            patch.object(
                cli.shutil,
                "which",
                side_effect=lambda name: "/synthetic/" + name,
            ),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            for _ in range(2):
                self.assertEqual(
                    cli.main(
                        [
                            "run",
                            "--backend",
                            "podman",
                            "--scenario",
                            "fixture",
                            str(self.root),
                        ]
                    ),
                    1,
                )
        self.assertEqual(discovery.call_count, 2)
        self.assertEqual(
            [row["subnet"] for row in observations], ["10.0.0.0/24", "10.0.1.0/24"]
        )
        self.assertFalse(reservations.has_authority_artifacts(root))
        before = {
            path.relative_to(root): path.read_bytes()
            for path in root.rglob("*")
            if path.is_file()
        }
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(cli.main(["inspect", observations[0]["id"]]), 0)
        self.assertEqual(json.loads(output.getvalue())["id"], observations[0]["id"])
        self.assertEqual(
            before,
            {
                path.relative_to(root): path.read_bytes()
                for path in root.rglob("*")
                if path.is_file()
            },
        )

    def test_actual_help_capabilities_and_inspect_do_not_initialize_state(self):
        root = Store.default_root()
        with (
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaises(SystemExit) as caught,
        ):
            cli.main(["--help"])
        self.assertEqual(caught.exception.code, 0)
        with patch.object(
            context,
            "parse_configuration",
            side_effect=lambda *a, **k: copy.deepcopy(self.config),
        ):
            for action in ("capabilities", "inspect"):
                with contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(
                        context.main(
                            [
                                action,
                                "--backend",
                                "podman",
                                "--scenario",
                                "fixture",
                                "--role",
                                str(self.root),
                            ]
                        ),
                        0,
                    )
                self.assertEqual(json.loads(output.getvalue())["generation"], None)
                self.assertFalse(root.exists())
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["inspect", str(uuid.uuid4())]), 1)
        self.assertFalse(root.exists())
