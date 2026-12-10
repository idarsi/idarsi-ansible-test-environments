"""Bound-claim denial retention, not merely proof that subprocesses are blocked."""

import contextlib
import copy
import json
import shutil
import unittest
from unittest.mock import patch
import uuid

import test_isolated_allocator_compat as component
from isolated_runs import lifecycle_boot_media as media
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_lease_commit as commit
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs import lifecycle_workers as workers
from isolated_runs import lifecycle_claim_authority as authority
from isolated_runs.lifecycle_store import read
from isolated_runs.startup_requests import root_directory
from isolated_runs.state import RunError, lifecycle_leases


ENTRIES = (
    "adapter-provision-none",
    "backend-provision-none",
    "publish-media-none",
    "preflight-method",
    "preflight-function",
    "backend-tool",
    "worker-probe",
    "worker-command",
    "guest-control-none",
    "scope-check",
    "scope-probe",
    "ordinary-bound-none",
)


class BoundNativeRetentionTests(unittest.TestCase):
    @contextlib.contextmanager
    def fixture(self):
        fixture = component.ComponentTests()
        self.addCleanup(
            fixture.doCleanups
        )  # before setup, including partial setup failure
        try:
            fixture.setUp()
            with (
                patch("os.fork", side_effect=AssertionError("fork forbidden")),
                patch(
                    "os.execve",
                    side_effect=AssertionError("exec forbidden"),
                ),
            ):
                yield fixture
        finally:
            fixture.doCleanups()

    def entry(self, fixture, name):
        adapter = fixture.adapter
        if name == "adapter-provision-none":
            return adapter.provision(None)
        if name == "backend-provision-none":
            return adapter.backend.provision(None)
        if name == "publish-media-none":
            return adapter.publish_cold_media(None)
        if name == "preflight-method":
            return adapter.preflight_cold_media()
        if name == "preflight-function":
            return media.preflight(adapter.backend)
        if name == "backend-tool":
            return adapter.backend._run("ssh-keygen", (), None, None)
        if name == "guest-control-none":
            return adapter.guest_control(None, "node", "guest_start")
        if name == "scope-check":
            return adapter.scope._check()
        if name == "scope-probe":
            return adapter.scope._probe(("capabilities",))
        if name == "ordinary-bound-none":
            from isolated_runs.lifecycle_combined_workers import CombinedWorkers
            from isolated_runs.lifecycle_control import PREPARE
            from isolated_runs.lifecycle_molecule_workers import (
                MoleculeInvocation,
                OrdinaryWorkerRegistry,
            )
            from isolated_runs.lifecycle_worker_inventory import WorkerInventory

            invocation = MoleculeInvocation(
                c.canonical(
                    {
                        "schema": PREPARE,
                        **{
                            key: fixture.declared[key]
                            for key in (
                                "nonce",
                                "execution",
                                "admission_token",
                                "role",
                                "scenario",
                                "controller",
                            )
                        },
                    }
                ),
                c.canonical(fixture.plan["configuration"]),
                b"{}",
                c.canonical(fixture.declared["controller"]),
            )
            inventory = WorkerInventory(
                slots=fixture.slots,
                nonce=fixture.declared["nonce"],
                expected=fixture.expected,
                approval=fixture.approval,
                invocation=invocation,
            )
            ordinary = OrdinaryWorkerRegistry(
                slots=fixture.slots,
                nonce=fixture.declared["nonce"],
                expected=fixture.expected,
                invocation=invocation,
                inventory=inventory,
            )
            native = workers.WorkerRegistry(
                slots=fixture.slots,
                nonce=fixture.declared["nonce"],
                expected=fixture.expected,
                approval=fixture.approval,
                owner=adapter,
                inventory=inventory,
            )
            CombinedWorkers(native=native, ordinary=ordinary, inventory=inventory)
            return ordinary.launch(actor=None, invocation=invocation, backend=None)
        registry = workers.WorkerRegistry(
            slots=fixture.slots,
            nonce=fixture.declared["nonce"],
            expected=fixture.expected,
            approval=fixture.approval,
            owner=adapter,
        )
        if name == "worker-probe":
            return registry.require_scope("client")
        if name == "worker-command":
            return registry.run_command(None, None, None)
        self.fail("unknown native entry fixture")

    def claim(self, fixture):
        actor = fixture.actor()
        actor.authorize_allocation()
        fixture.adapter.reserve(actor)
        return actor

    def retained(self, fixture, actor):
        with self.assertRaises(RunError):
            actor.settle("passed")
        chain = fixture.slots.chain(actor.fd, fixture.declared)
        self.assertFalse(
            any(receipt["disposition"] == "cleaned" for receipt, _ in chain)
        )
        self.assertFalse(
            any(evidence["execution_outcome"] == "passed" for _, evidence in chain)
        )
        self.assertTrue(fixture.workspace.exists())
        self.assertFalse((fixture.lease / "commit.json").exists())
        self.assertEqual(len(lifecycle_leases(fixture.root)), 1)
        with root_directory(fixture.lease) as directory:
            self.assertFalse(
                commit.available(fixture.root, directory, read(directory, "lease.json"))
            )

    @staticmethod
    def files(root):
        return {
            str(path.relative_to(root)): (
                path.lstat().st_ino,
                path.lstat().st_mode,
                path.read_bytes() if path.is_file() else None,
            )
            for path in root.rglob("*")
        }

    def test_all_bound_entries_with_none_retain_claim_and_cannot_pass(self):
        for name in ENTRIES:
            with self.subTest(entry=name), self.fixture() as fixture:
                actor = self.claim(fixture)
                with self.assertRaisesRegex(c.LifecycleError, "adapter_unavailable"):
                    self.entry(fixture, name)
                fence = (
                    fixture.slots.root / fixture.declared["nonce"] / c.NATIVE_REFUSAL
                )
                self.assertEqual(
                    json.loads(fence.read_bytes()),
                    {
                        "schema": "idarsi.lifecycle-native-refusal/v1",
                        "declaration_digest": c.digest(fixture.declared),
                    },
                )
                self.retained(fixture, actor)

    def test_all_bound_entries_before_claim_refuse_without_mutation_or_poison(self):
        for name in ENTRIES:
            with self.subTest(entry=name), self.fixture() as fixture:
                before = self.files(fixture.root)
                with self.assertRaisesRegex(c.LifecycleError, "adapter_unavailable"):
                    self.entry(fixture, name)
                self.assertEqual(self.files(fixture.root), before)
                self.assertEqual(fixture.adapter._claim_gate.state, "prospective")
                fixture.adapter.verify_context(fixture.declared)
                actor = self.claim(fixture)
                self.assertEqual(actor.settle("passed")["disposition"], "cleaned")
                self.assertEqual(lifecycle_leases(fixture.root), [])

    def test_none_entries_reuse_only_live_resources_without_relocking_actor_lifetime(
        self,
    ):
        for name in ENTRIES:
            with self.subTest(entry=name), self.fixture() as fixture:
                actor = self.claim(fixture)
                with (
                    actor.resource_session(),
                    self.assertRaisesRegex(
                        c.LifecycleError,
                        "adapter_unavailable",
                    ),
                ):
                    self.entry(fixture, name)
                self.assertIsNone(runtime._current_resources(fixture.adapter))
                self.retained(fixture, actor)

    def test_fence_publication_failure_cannot_fall_back_to_positive_settlement(self):
        with self.fixture() as fixture:
            actor = self.claim(fixture)
            with (
                patch.object(
                    authority,
                    "negative_publish",
                    side_effect=OSError("before first marker"),
                ),
                self.assertRaises(OSError),
            ):
                fixture.adapter.provision(None)
            self.assertEqual(fixture.adapter._claim_gate.state, "denied")
            self.retained(fixture, actor)

    def test_busy_resources_failure_does_not_authorize_cleanup_fallback(self):
        with self.fixture() as fixture:
            actor = self.claim(fixture)
            from isolated_runs.state import existing_lock

            with existing_lock(
                fixture.slots.root / fixture.declared["nonce"] / ".resources.lock"
            ):
                with self.assertRaisesRegex(c.LifecycleError, "adapter_unavailable"):
                    fixture.adapter.provision(None)
            self.retained(fixture, actor)

    def test_replaced_slot_or_resource_inode_is_not_adopted_for_denial(self):
        for replace in ("slot", "resources"):
            with self.subTest(replace=replace), self.fixture() as fixture:
                actor = self.claim(fixture)
                slot = fixture.slots.root / fixture.declared["nonce"]
                if replace == "slot":
                    backup = fixture.root / "retained-original-slot"
                    slot.rename(backup)
                    shutil.copytree(backup, slot)
                else:
                    lock = slot / ".resources.lock"
                    lock.rename(fixture.root / "retained-original-resource-lock")
                    lock.touch(mode=0o600)
                with self.assertRaises(RunError):
                    fixture.adapter.provision(None)
                self.assertFalse((slot / c.NATIVE_REFUSAL).exists())
                self.retained(fixture, actor)

    def test_provided_actor_expected_identity_is_checked_not_used_to_select_claim(self):
        with self.fixture() as fixture:
            actor = self.claim(fixture)
            wrong = copy.copy(actor)
            wrong.nonce = uuid.uuid4().hex
            with self.assertRaisesRegex(c.LifecycleError, "ownership_unproved"):
                fixture.adapter.provision(wrong)
            self.assertTrue(
                (
                    fixture.slots.root / fixture.declared["nonce"] / c.NATIVE_REFUSAL
                ).is_file()
            )
            self.assertFalse((fixture.slots.root / wrong.nonce).exists())
            self.retained(fixture, actor)

    def test_denial_cannot_finalize_an_existing_cleaned_but_uncommitted_receipt(self):
        with self.fixture() as fixture:
            actor = self.claim(fixture)
            original = commit.publish

            def publish(fd, name, value, **kwargs):
                if name == "commit.json":
                    raise OSError("synthetic commit failure")
                return original(fd, name, value, **kwargs)

            with (
                patch.object(commit, "publish", side_effect=publish),
                self.assertRaises(OSError),
            ):
                actor.settle("passed")
            chain = fixture.slots.chain(actor.fd, fixture.declared)
            self.assertEqual(chain[-1][0]["disposition"], "cleaned")
            with self.assertRaisesRegex(c.LifecycleError, "adapter_unavailable"):
                fixture.adapter.provision(None)
            with self.assertRaises(RunError):
                actor.settle("passed")
            self.assertEqual(fixture.slots.chain(actor.fd, fixture.declared), chain)
            self.assertFalse((fixture.lease / "commit.json").exists())
            self.assertEqual(len(lifecycle_leases(fixture.root)), 1)

    def test_foreign_live_resource_boundary_is_not_borrowed_or_globally_blocked(self):
        with self.fixture() as first, self.fixture() as second:
            first_actor, second_actor = self.claim(first), self.claim(second)
            with (
                first_actor.resource_session(),
                self.assertRaisesRegex(
                    c.LifecycleError,
                    "adapter_unavailable",
                ),
            ):
                second.adapter.provision(None)
            self.retained(second, second_actor)
            self.assertFalse(
                (first.slots.root / first.declared["nonce"] / c.NATIVE_REFUSAL).exists()
            )
            self.assertEqual(first_actor.settle("passed")["disposition"], "cleaned")
            self.assertEqual(lifecycle_leases(first.root), [])
