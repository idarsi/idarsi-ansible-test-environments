"""Pure in-process compatibility and SYNTHETIC component settlement fixtures."""

import copy
import ipaddress
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

import test_isolated_lifecycle_kvm_plan as plan_fixture
import test_isolated_lifecycle_v2 as journal_fixture
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_claim_authority as claim_authority
from isolated_runs import lifecycle_kvm as kvm
from isolated_runs import lifecycle_lease_commit as commit
from isolated_runs import lifecycle_reservations as reservations
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs import state
from isolated_runs.lifecycle_store import Slots
from isolated_runs.lifecycle_transport import RuntimeApproval


REFUSALS = (state.RunError, OSError, ValueError, TypeError, KeyError)


class AllocatorCompatibilityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.parent = Path(temporary.name)

    def allocate(self, store, discover=lambda: []):
        return store.allocate("kvm", {}, discover, self.parent, "fixture")

    def test_passwd_nonexistent_default_root_first_and_second_allocation(self):
        root = self.parent / ".idarsi-test-runs"
        with patch(
            "pwd.getpwuid", return_value=SimpleNamespace(pw_dir=str(self.parent))
        ):
            self.assertFalse(root.exists())
            first = self.allocate(state.Store())
            second = self.allocate(state.Store())
        self.assertEqual(first["subnet"], "10.0.0.0/24")
        self.assertEqual(second["subnet"], "10.0.1.0/24")
        self.assertFalse(reservations.has_authority_artifacts(root))

    def test_existing_legacy_stays_unenrolled_and_factory_refuses(self):
        store = state.Store(self.parent / "legacy")
        self.allocate(store)
        with self.assertRaises(FileExistsError):
            reservations.create_fresh_allocator_root(store.root)
        self.assertFalse(reservations.has_authority_artifacts(store.root))
        empty = self.parent / "empty"
        empty.mkdir(mode=0o700)
        with self.assertRaises(FileExistsError):
            reservations.create_fresh_allocator_root(empty)

    def test_partial_artifacts_refuse_before_discovery_without_repair(self):
        for name in (
            reservations.GENESIS,
            reservations.HEAD,
            reservations.CLAIMS,
            reservations.LEASES,
            ".pending-" + reservations.GENESIS,
            ".write-" + reservations.HEAD,
        ):
            root = self.parent / uuid.uuid4().hex
            store = state.Store(root)
            (root / name).symlink_to(root / "absent")
            with (
                self.subTest(name=name),
                patch.object(
                    reservations,
                    "occupied",
                    side_effect=AssertionError("partial authority cannot look empty"),
                ),
                self.assertRaises(REFUSALS),
            ):
                self.allocate(store, lambda: self.fail("discovery must not run"))
            self.assertEqual(set(os.listdir(root)), {name})

    def test_fixed_artifact_recheck_after_ordinary_lock_acquisition(self):
        store = state.Store(self.parent / "legacy")
        original = state.lock
        from contextlib import contextmanager

        @contextmanager
        def raced(path, blocking=True):
            with original(path, blocking=blocking) as handle:
                (store.root / reservations.HEAD).touch(mode=0o600)
                yield handle

        with patch.object(state, "lock", raced), self.assertRaises(REFUSALS):
            self.allocate(
                store, lambda: self.fail("raced partial authority precedes discovery")
            )
        self.assertFalse(store.runs())

    def test_factory_holds_common_lock_before_first_authority_publication(self):
        root = self.parent / "fresh"
        original = reservations._publish_root
        observations = []

        def publish(fd, name, value, **kwargs):
            with self.assertRaises(state.RunError):
                with state.existing_lock(root / ".allocator.lock"):
                    self.fail("factory did not hold ALLOC")
            observations.append(name)
            return original(fd, name, value, **kwargs)

        with patch.object(reservations, "_publish_root", side_effect=publish):
            reservations.create_fresh_allocator_root(root)
        self.assertEqual(observations, [reservations.GENESIS, reservations.HEAD])

    def test_factory_raced_v1_entry_retains_partial_root_not_repaired(self):
        root = self.parent / "fresh"
        original = reservations._directory
        injected = []

        def raced(fd):
            if not injected:
                injected.append(True)
                (root / str(uuid.uuid4())).mkdir(mode=0o700)
            return original(fd)

        with (
            patch.object(reservations, "_directory", side_effect=raced),
            self.assertRaises(REFUSALS),
        ):
            reservations.create_fresh_allocator_root(root)
        self.assertFalse((root / reservations.GENESIS).exists())
        with self.assertRaises(FileExistsError):
            reservations.create_fresh_allocator_root(root)

    def test_authority_root_and_original_allocator_inode_are_bound(self):
        root = reservations.create_fresh_allocator_root(self.parent / "fresh")
        selected = reservations.ReservationAuthority.open_existing(root)
        original = root / ".allocator.lock"
        original.rename(root / "retained-lock")
        original.touch(mode=0o600)
        with self.assertRaises(REFUSALS):
            with selected.snapshot():
                self.fail("replaced allocator inode")
        with self.assertRaises(REFUSALS):
            self.allocate(
                state.Store.open_existing(root), lambda: self.fail("no discovery")
            )

    def test_v1_authority_contention_policy_is_blocking_and_v2_is_nonblocking(self):
        root = reservations.create_fresh_allocator_root(self.parent / "fresh")
        selected = reservations.ReservationAuthority.open_existing(root)
        import fcntl

        original = fcntl.flock
        flags = []

        def observed(fd, operation):
            flags.append(operation)
            return original(fd, operation)

        with patch.object(fcntl, "flock", side_effect=observed):
            self.allocate(state.Store.open_existing(root))
        self.assertIn(fcntl.LOCK_EX, flags)
        with selected.allocator_lock():
            with self.assertRaisesRegex(c.LifecycleError, "actor_busy"):
                with selected.allocator_lock():
                    self.fail("V2 may not block on another owner")

    def test_huge_head_sequence_checked_against_actual_inventory_first(self):
        root = reservations.create_fresh_allocator_root(self.parent / "fresh")
        with reservations.authority(root) as selected:
            head = dict(selected.head, sequence=10**100)
            reservations._publish_root(
                selected.root, reservations.HEAD, head, replace=True
            )
        with self.assertRaises(REFUSALS):
            with reservations.ReservationAuthority.open_existing(root).allocator_lock():
                self.fail("mutable HEAD must be validated under ALLOC")

    def test_more_than_128_retained_claims_are_not_a_lifetime_quota(self):
        root = reservations.create_fresh_allocator_root(self.parent / "fresh")
        # Explicit orphan-claim SYNTHETIC records: no workspace or worker ever
        # existed. Publish one contiguous inventory, not 129 simulated launches.
        with reservations.authority(root) as selected:
            previous = None
            for index in range(1, 130):
                payload = {
                    "schema": commit.LEASE,
                    "generation": str(uuid.UUID(int=index)),
                    "nonce": "a" * 32,
                    "declaration_digest": "b" * 64,
                    "resource_identity": str(uuid.UUID(int=1000 + index)),
                    "subnet": "10.0.0.0/24",
                    "release_policy": commit.POLICY,
                    "evidence_domain": commit.EVIDENCE_DOMAIN,
                    # Serialized SYNTHETIC binding only, never a live owner permit.
                    "owner_binding": {
                        "schema": claim_authority.OWNER,
                        "process": {
                            "pid": 4321,
                            "start": "123",
                            "boot": str(uuid.UUID(int=2000 + index)),
                        },
                        "session": str(uuid.UUID(int=3000 + index)),
                    },
                    "slot": {
                        "root": str(root / "synthetic-slot"),
                        "nonce": "a" * 32,
                        "root_identity": dict(
                            device=1, inode=2, uid=os.getuid(), mount=3
                        ),
                        "slot_identity": dict(
                            device=1, inode=4, uid=os.getuid(), mount=3
                        ),
                    },
                }
                record = {
                    "schema": reservations.CLAIM_SCHEMA,
                    "authority_id": selected.genesis["authority_id"],
                    "sequence": index,
                    "predecessor_digest": previous,
                    "lease_payload": payload,
                }
                reservations.publish(selected.claims, f"{index:08d}.json", record)
                previous = c.digest(record)
            reservations._publish_root(
                selected.root,
                reservations.HEAD,
                {
                    "schema": reservations.HEAD_SCHEMA,
                    "authority_id": selected.genesis["authority_id"],
                    "sequence": 129,
                    "last_claim_digest": previous,
                },
                replace=True,
            )
        self.assertEqual(len(state.lifecycle_leases(root)), 129)

    def test_shared_selector_retains_historical_three_pool_order(self):
        self.assertEqual(str(state.select_private_subnet([])), "10.0.0.0/24")
        self.assertEqual(
            str(state.select_private_subnet([ipaddress.ip_network("10.0.0.1/32")])),
            "10.0.1.0/24",
        )
        self.assertEqual(
            str(state.select_private_subnet([ipaddress.ip_network("10.0.0.0/8")])),
            "172.16.0.0/24",
        )
        occupied = [
            ipaddress.ip_network(pool) for pool in ("10.0.0.0/8", "172.16.0.0/12")
        ]
        self.assertEqual(str(state.select_private_subnet(occupied)), "192.168.0.0/24")


class SyntheticWorkers:
    """Explicit test results: no process, tool, socket, VM or native claim."""

    def require_scope(self, scope):
        raise AssertionError("native scope not permitted")

    def run_command(self, command, boundary, intent, *, stdout_sink=None):
        raise AssertionError("tool execution not permitted")

    def quiesce(self, declared):
        pass

    def terminal(self, declared):
        return {
            "schema": "idarsi.lifecycle-worker-closure/v2",
            "declaration_digest": c.digest(declared),
            "jobs": [],
        }

    def verify_worker(self, fd, declared, grant, worker):
        raise AssertionError("no synthetic worker process")

    def namespace_proof(self, declared, binding):
        raise AssertionError("no tool scratch created")

    def poll_control(self):
        pass


class ComponentTests(unittest.TestCase):
    def setUp(self):
        # Matching pure planner fixture; register cleanup BEFORE all later setup.
        plan_fixture.PlanTests.setUp(self, fresh_allocator=True)
        role = self.root / "role"
        role.mkdir(mode=0o700)
        (role / "fixture.yml").write_text("---\nfixture: synthetic\n")
        from isolated_runs.lifecycle_configuration import role_source_digest

        self.declared["role"] = str(role)
        self.declared["workload"]["source_digest"] = role_source_digest(role)
        self.configuration["_idarsi_lifecycle_role_source_digest"] = self.declared[
            "workload"
        ]["source_digest"]
        self.plan = plan_fixture.PlanTests.plan(self)
        self.declared = plan_fixture.PlanTests.bound(self, self.plan, wire_only=False)
        (self.root / "slots").mkdir(mode=0o700)
        self.slots = Slots(self.root / "slots")
        self.slots.initialize()
        journal_fixture.start_fixture(self.slots, self.declared)
        self.expected = journal_fixture.selected(self.declared)
        self.slots.prepare_with_plan(self.declared, self.expected, self.plan)
        self.authority = reservations.ReservationAuthority.open_existing(self.root)
        self.approval = RuntimeApproval(str(self.root), b"{}", b"{}", b"{}", ())
        # Explicit synthetic trust and process observations, never production
        # flags. The fixed native refusal remains active throughout these tests.
        for mock in (
            patch.object(RuntimeApproval, "verify", return_value=None),
            patch.object(
                kvm.lifecycle_identity,
                "current",
                side_effect=lambda declared: (
                    journal_fixture.FixtureAdapter.actor_process(None, declared)
                ),
            ),
            patch("subprocess.Popen", side_effect=AssertionError("no process allowed")),
            patch("subprocess.run", side_effect=AssertionError("no tool allowed")),
        ):
            mock.start()
            self.addCleanup(mock.stop)
        self.arguments = dict(
            slots=self.slots,
            nonce=self.declared["nonce"],
            expected=self.expected,
            approval=self.approval,
            allocator=state.Store.open_existing(self.root),
            reservation_authority=self.authority,
            workers=SyntheticWorkers(),
        )
        self.adapter = kvm.KvmLifecycleAdapter(**self.arguments)
        self.allocator = self.adapter.records[self.plan["allocator"]]
        self.workspace = Path(self.allocator["properties"]["workspace"])
        self.lease = Path(self.allocator["properties"]["lease"])

    def actor(self):
        actor = runtime.Actor(
            self.slots, self.declared["nonce"], self.expected, self.adapter
        ).__enter__()
        self.addCleanup(actor.__exit__, None, None, None)
        return actor

    def synthetic_ordinary(self, *, code=0):
        """Inject SYNTHETIC durable worker observations, never a launch bypass."""
        from isolated_runs import lifecycle_molecule_workers as ordinary
        from isolated_runs.lifecycle_combined_workers import CombinedWorkers
        from isolated_runs.lifecycle_control import PREPARE
        from isolated_runs.lifecycle_store import child_directory, publish
        from isolated_runs.lifecycle_worker_inventory import WorkerInventory
        from isolated_runs.lifecycle_workers import WorkerRegistry

        invocation = ordinary.MoleculeInvocation(
            c.canonical(
                {
                    "schema": PREPARE,
                    **{
                        key: self.declared[key]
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
            c.canonical(self.plan["configuration"]),
            b"{}",
            c.canonical(self.declared["controller"]),
        )
        inventory = WorkerInventory(
            slots=self.slots,
            nonce=self.declared["nonce"],
            expected=self.expected,
            approval=self.approval,
            invocation=invocation,
        )
        registry = ordinary.OrdinaryWorkerRegistry(
            slots=self.slots,
            nonce=self.declared["nonce"],
            expected=self.expected,
            invocation=invocation,
            inventory=inventory,
        )
        native = WorkerRegistry(
            slots=self.slots,
            nonce=self.declared["nonce"],
            expected=self.expected,
            approval=self.approval,
            owner=self.adapter,
            inventory=inventory,
        )
        self.adapter.workers = CombinedWorkers(
            native=native, ordinary=registry, inventory=inventory
        )
        actor = self.actor()
        actor.authorize_allocation(inventory=inventory)
        self.adapter.reserve(actor)
        worker = str(uuid.uuid4())
        intent = {
            "schema": ordinary.INTENT,
            "worker": worker,
            "declaration_digest": c.digest(self.declared),
            "actor_epoch": actor.grant["actor_epoch"],
            "invocation_digest": invocation.digest,
        }
        observed = journal_fixture.FixtureAdapter.actor_process(None, self.declared)
        process = {
            "schema": ordinary.PROCESS,
            "intent_digest": c.digest(intent),
            "process": observed,
            "pidfd": {
                "device": 1,
                "inode": 2,
                **{key: observed[key] for key in ("pid", "start", "boot")},
            },
        }
        with actor.resource_session():
            inventory.consume_permit(actor, intent)
            with child_directory(actor.fd, "workers") as parent:
                publish(parent, ordinary.ADMISSION, intent)
                os.mkdir(worker, 0o700, dir_fd=parent)
                os.fsync(parent)
                with child_directory(parent, worker) as directory:
                    publish(directory, "intent.json", intent)
                    publish(directory, "process.json", process)
                    release = {
                        "schema": ordinary.RELEASE,
                        "intent_digest": c.digest(intent),
                        "process_digest": c.digest(process),
                        "phase": "releasing",
                    }
                    publish(directory, "release-intent.json", release)
                    publish(directory, "released.json", dict(release, phase="released"))
        row = {
            "worker": worker,
            "intent_digest": c.digest(intent),
            "process_digest": c.digest(process),
            "root_returncode": code,
            "root_reaped": True,
            "descendants_closed": True,
        }
        registry._backend = SimpleNamespace(
            quiesce=lambda declared: None,
            terminal=lambda declared: {
                "schema": ordinary.CLOSURE,
                "declaration_digest": c.digest(declared),
                "workers": [row],
            },
        )
        return (
            actor,
            registry,
            self.slots.root / self.declared["nonce"] / "workers" / worker,
        )

    def test_synthetic_ordinary_closure_without_immutable_result_retains_before_retirement(
        self,
    ):
        actor, ordinary, worker = self.synthetic_ordinary()
        ordinary.quiesce(self.declared)
        self.assertTrue((worker / "closure.json").exists())
        self.assertFalse((worker / "result.json").exists())
        receipt = actor.settle("passed")
        self.assertEqual(receipt["disposition"], "cleanup_needed")
        self.assertTrue(self.workspace.exists())
        self.assertFalse((self.lease / "release-intent.json").exists())
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)

    def test_synthetic_ordinary_public_result_sequence_preserves_failure_and_releases(
        self,
    ):
        actor, ordinary, worker = self.synthetic_ordinary(code=7)
        ordinary.quiesce(self.declared)
        outcome = ordinary.record_result(
            self.declared, requested_outcome="passed", control_state="active"
        )
        self.assertEqual(outcome, "failed")
        original = (worker / "result.json").read_bytes()
        receipt = actor.settle(outcome)
        self.assertEqual(receipt["disposition"], "cleaned")
        self.assertEqual(receipt["reason"], "execution_failed")
        self.assertEqual((worker / "result.json").read_bytes(), original)
        self.assertEqual(state.lifecycle_leases(self.root), [])

    def test_required_typed_authority_missing_wrong_or_other_root_never_falls_back(
        self,
    ):
        missing = dict(self.arguments)
        missing.pop("reservation_authority")
        with self.assertRaises(TypeError):
            kvm.KvmLifecycleAdapter(**missing)
        for authority in (None, {}, self.arguments["allocator"]):
            with self.subTest(authority=type(authority)), self.assertRaises(REFUSALS):
                kvm.KvmLifecycleAdapter(
                    **dict(self.arguments, reservation_authority=authority)
                )
        other = reservations.create_fresh_allocator_root(self.root / "other")
        with self.assertRaises(REFUSALS):
            kvm.KvmLifecycleAdapter(
                **dict(
                    self.arguments,
                    reservation_authority=reservations.ReservationAuthority.open_existing(
                        other
                    ),
                )
            )
        self.assertFalse(self.workspace.exists())
        self.assertFalse(self.lease.exists())

    def test_reserve_requires_explicit_allocation_grant(self):
        actor = self.actor()
        with self.assertRaises(c.LifecycleError):
            self.adapter.reserve(actor)
        self.assertFalse(self.workspace.exists())
        self.assertFalse(state.lifecycle_leases(self.root))

    def test_reserve_excludes_existing_v1_manifest_in_same_root(self):
        v1 = state.Store.open_existing(self.root).allocate(
            "kvm", {}, lambda: [], self.root, "fixture"
        )
        actor = self.actor()
        actor.authorize_allocation()
        lease = self.adapter.reserve(actor)["lease"]
        self.assertNotEqual(v1["subnet"], lease["subnet"])

    def test_reserve_real_claim_lease_workspace_and_v1_disjoint_then_positive_commit(
        self,
    ):
        actor = self.actor()
        actor.authorize_allocation()
        result = self.adapter.reserve(actor)
        self.assertEqual(
            result["lease"]["evidence_domain"], reservations.EVIDENCE_DOMAIN
        )
        self.assertTrue(self.workspace.is_dir())
        v1 = state.Store.open_existing(self.root).allocate(
            "kvm", {}, lambda: [], self.root, "fixture"
        )
        self.assertNotEqual(v1["subnet"], result["lease"]["subnet"])
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)
        receipt = actor.settle("passed")
        self.assertEqual(receipt["disposition"], "cleaned")
        self.assertFalse(self.workspace.exists())
        self.assertTrue((self.lease / "commit.json").is_file())
        self.assertEqual(state.lifecycle_leases(self.root), [])
        self.assertTrue(
            runtime.inspect(
                self.slots, self.declared["nonce"], self.expected, self.adapter
            )["consumable"]
        )

    def test_claim_durable_before_workspace_failure_and_not_rolled_back(self):
        actor = self.actor()
        actor.authorize_allocation()
        original = os.mkdir

        def mkdir(path, *args, **kwargs):
            if str(path) == ".work":
                with self.authority.snapshot() as selected:
                    self.assertEqual(len(selected.records), 1)
                self.assertTrue((self.lease / "lease.json").exists())
                raise OSError("synthetic workspace failure")
            return original(path, *args, **kwargs)

        with (
            patch.object(kvm.os, "mkdir", side_effect=mkdir),
            self.assertRaises(OSError),
        ):
            self.adapter.reserve(actor)
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)
        # Allocation publication has started: uncertainty now invalidates the
        # original permit, rather than allowing cleanup/retry through it.
        with self.assertRaises(state.RunError):
            actor.settle("failed")
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)

    def test_missing_commit_after_cleaned_head_retains_then_original_owner_finalization(
        self,
    ):
        actor = self.actor()
        actor.authorize_allocation()
        self.adapter.reserve(actor)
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
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)
        actor.settle("passed")
        self.assertEqual(state.lifecycle_leases(self.root), [])

    def test_replaced_genesis_after_adapter_construction_cannot_publish(self):
        actor = self.actor()
        actor.authorize_allocation()
        genesis = self.root / reservations.GENESIS
        content = genesis.read_bytes()
        genesis.rename(self.root / "retained-genesis")
        genesis.write_bytes(content)
        genesis.chmod(0o600)
        with self.assertRaises(REFUSALS):
            self.adapter.reserve(actor)
        self.assertFalse(self.workspace.exists())
        self.assertFalse(self.lease.exists())

    def test_native_domain_lease_cannot_be_accepted_as_synthetic(self):
        actor = self.actor()
        actor.authorize_allocation()
        lease = self.adapter.reserve(actor)["lease"]
        native = copy.deepcopy(lease)
        native["evidence_domain"] = "native"
        with self.assertRaises(c.LifecycleError):
            commit.validate_lease(native)
        native.pop("evidence_domain")
        with self.assertRaises(c.LifecycleError):
            commit.validate_lease(native)
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)

    def test_native_launch_refusal_after_claim_is_a_permanent_negative_fence(self):
        actor = self.actor()
        actor.authorize_allocation()
        self.adapter.reserve(actor)
        with self.assertRaisesRegex(c.LifecycleError, "adapter_unavailable"):
            self.adapter.provision(actor)
        self.assertTrue(
            (self.slots.root / self.declared["nonce"] / c.NATIVE_REFUSAL).exists()
        )
        with self.assertRaisesRegex(c.LifecycleError, "backend_request_unsettled"):
            actor.settle("failed")
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)
        self.assertTrue(self.workspace.exists())
        self.assertFalse((self.lease / "commit.json").exists())

    def test_native_inspection_refusal_after_claim_also_retains_before_cleanup(self):
        actor = self.actor()
        actor.authorize_allocation()
        self.adapter.reserve(actor)
        (self.root / ".storage-graph.lock").touch(mode=0o600)
        with self.assertRaisesRegex(c.LifecycleError, "allocator_unsettled"):
            with actor.resource_session() as boundary:
                boundary._dispatch(
                    runtime._TypedOperation.make(
                        "create_network", self.plan["network"], {}
                    )
                )
        with self.assertRaisesRegex(c.LifecycleError, "backend_request_unsettled"):
            actor.settle("failed")
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)
        self.assertFalse((self.lease / "release-intent.json").exists())

    def test_compatibility_callback_api_cannot_bypass_canonical_native_boundary(self):
        actor = self.actor()
        actor.authorize_allocation()
        self.adapter.reserve(actor)
        with self.assertRaisesRegex(c.LifecycleError, "adapter_unavailable"):
            actor.mutate(
                "create_domain",
                self.plan["guests"][0]["domain"],
                lambda: self.fail("no caller validation callback"),
                lambda: self.fail("no caller RPC callback"),
            )
        with self.assertRaises(c.LifecycleError):
            actor.settle("failed")
        self.assertEqual(len(state.lifecycle_leases(self.root)), 1)


if __name__ == "__main__":
    unittest.main()
