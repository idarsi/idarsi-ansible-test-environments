"""V2 journal/fence fixtures. No libvirt, VMs, proc inspection or V1 adoption."""

import base64
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_api as api
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs import lifecycle_source as source
from isolated_runs import lifecycle_store as journal
from isolated_runs.lifecycle_supervision import (
    EarlyStop,
    MAX_BYTES,
    OutputDrain,
    TRUNCATION,
    client_lost,
    output_chunk,
    supervise,
)


def fixture_declaration():
    """Unpublished draft; runtime fixtures MUST start_fixture before validation."""
    pair = {"device": 1, "inode": 2}
    execution = str(uuid.uuid4())
    return {
        "schema": c.CONTRACT["declaration"],
        "contract": dict(c.CONTRACT),
        "cleanup_policy": c.POLICY,
        "nonce": uuid.uuid4().hex,
        "execution": execution,
        "admission_token": str(uuid.uuid4()),
        "generation": execution,
        "actor_epoch": str(uuid.uuid4()),
        "owner_uid": os.getuid(),
        "controller": {
            "profile": "ansible-current",
            "environment_bin": "/synthetic/controller/bin",
            "environment_digest": "d" * 64,
        },
        "source": {
            "installation": "/synthetic/approved",
            "manifest_digest": "a" * 64,
            "snapshot_digest": "b" * 64,
        },
        "context": {
            "backend": "kvm",
            "endpoint": "qemu:///system",
            "daemon_uuid": str(uuid.uuid4()),
            "socket": {"path": "/synthetic/libvirt.sock", "identity": dict(pair)},
            "boot": str(uuid.uuid4()),
            "namespaces": {key: dict(pair) for key in ("mnt", "net", "pid", "user")},
            "storage": {"root": "/synthetic/storage", "identity": dict(pair)},
        },
        "role": "/synthetic/role",
        "scenario": "kvm-fixture",
        "workload": {"source_digest": "e" * 64, "configuration_digest": "f" * 64},
        "resource_intents": [
            {
                "kind": "domain",
                "identity": str(uuid.uuid4()),
                "binding_digest": "c" * 64,
            }
        ],
        "allowed_cleanup": list(c.CLEANUP),
    }


def start_fixture(slots, declared):
    """Generate an ACTUAL floor before choosing/persisting the declaration digest."""
    from isolated_runs.lifecycle_control import PREPARE

    requested = {
        "schema": PREPARE,
        **{
            key: copy.deepcopy(declared[key])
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
    selection = {
        key: copy.deepcopy(declared[key])
        for key in ("source", "controller", "context", "workload")
    }
    record = slots.prep_start(requested, selection)
    declared.update(
        api.new_declaration(
            **{
                key: declared[key]
                for key in (
                    "nonce",
                    "execution",
                    "admission_token",
                    "controller",
                    "source",
                    "context",
                    "role",
                    "scenario",
                    "workload",
                    "resource_intents",
                    "generation",
                    "actor_epoch",
                )
            },
            authorization_floor=record["authorization_floor"],
        )
    )
    return record


def wire_floor_anchor():
    """Strict synthetic codec data ONLY; never runtime/filesystem authority."""
    return {
        "schema": "idarsi.lifecycle-authorization-floor-anchor/v1",
        "floor_id": str(uuid.uuid4()),
        "permit_digest": "a" * 64,
        "directory_identity": {"device": 1, "inode": 2, "mount": 3, "uid": os.getuid()},
        "permit_identity": {
            "device": 1,
            "inode": 4,
            "mount": 3,
            "uid": os.getuid(),
            "size": 100,
            "ctime_ns": 10,
        },
    }


def selected(declared):
    return {
        key: copy.deepcopy(declared[key])
        for key in ("source", "controller", "context", "workload")
    } | {
        "declaration_digest": c.digest(declared),
    }


class FixtureAdapter:
    """Local-file fixture backend, not a production authority or fallback."""

    def __init__(self, path, declared):
        self.path = Path(path)
        self.declared = copy.deepcopy(declared)
        self.unquiescent = False
        self.trace = []

    def verify_context(self, declared):
        if declared != self.declared:
            c.fail("context_changed")

    def actor_process(self, declared):
        return {
            "pid": 4321,
            "parent": 100,
            "session": 4321,
            "start": "123",
            "uid": declared["owner_uid"],
            "boot": declared["context"]["boot"],
            "namespaces": copy.deepcopy(declared["context"]["namespaces"]),
        }

    def create(self):
        self.path.write_text(c.digest(self.declared))
        return {"fixture_completed": True}

    def confirm(self, intent, result):
        self.trace.append("confirm")
        if result != {"fixture_completed": True}:
            c.fail("backend_request_unsettled")
        if intent["action"] == "create_domain" and self.path.read_text() != c.digest(
            self.declared
        ):
            c.fail("ownership_unproved")
        if intent["action"] == "remove_owned_domain" and self.path.exists():
            c.fail("backend_request_unsettled")
        return {"fixture_operation": intent["operation"]}

    def validate_operation(self, operation, boundary):
        self.verify_context(boundary.actor.declared)
        if operation.action not in ("guest_stop", "guest_start"):
            c.fail("ownership_unproved")

    def execute_operation(self, operation, boundary):
        self.trace.append(operation.action)
        return {"fixture_completed": True}

    def quiesce(self, declared):
        self.trace.append("quiesce")
        if self.unquiescent:
            c.fail("worker_scope_uncertain")

    def cleanup(self, actor):
        self.trace.append("cleanup")
        if self.path.exists():

            def validate():
                if self.path.read_text() != c.digest(actor.declared):
                    c.fail("ownership_unproved")

            def remove():
                self.path.unlink()
                return {"fixture_completed": True}

            actor.mutate(
                "remove_owned_domain",
                actor.declared["resource_intents"][0]["identity"],
                validate,
                remove,
            )

    def terminal(self, declared):
        return {"fixture_absence": c.digest(declared)}

    def verify_terminal(self, declared, evidence):
        self.trace.append("verify_terminal")
        if evidence != self.terminal(declared) or self.path.exists():
            c.fail("ownership_unproved")


class Fixture(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.root.chmod(0o700)
        self.slots = journal.Slots(self.root)
        self.slots.initialize()
        self.declared = fixture_declaration()
        start_fixture(self.slots, self.declared)
        self.expected = selected(self.declared)
        self.nonce = self.declared["nonce"]
        self.slots.prepare(self.declared, self.expected)
        self.resource = self.root / "fixture-resource"
        self.adapter = FixtureAdapter(self.resource, self.declared)

    def actor(self, **kwargs):
        return runtime.Actor(
            self.slots, self.nonce, self.expected, self.adapter, **kwargs
        )

    def inspect(self):
        return runtime.inspect(self.slots, self.nonce, self.expected, self.adapter)

    def create(self, actor):
        actor.authorize_allocation()
        return actor.mutate(
            "create_domain",
            self.declared["resource_intents"][0]["identity"],
            lambda: None,
            self.adapter.create,
        )


class ContractTests(Fixture):
    def test_unknown_contract_extra_fields_and_wrong_uid_never_publish_slot(self):
        for mutation in (
            lambda d: d["contract"].update(adapter="managed_lifecycle:v1"),
            lambda d: d.update(extra=True),
            lambda d: d.update(owner_uid=True),
            lambda d: d.update(owner_uid=os.getuid() + 1),
            lambda d: d.update(admission_token="unbound"),
            lambda d: d["context"].update(endpoint="qemu:///session"),
        ):
            declared = copy.deepcopy(self.declared)
            declared["nonce"] = uuid.uuid4().hex
            mutation(declared)
            before = set(os.listdir(self.root))
            with self.assertRaises(c.LifecycleError):
                self.slots.prepare(declared, selected(declared))
            self.assertEqual(before, set(os.listdir(self.root)))

    def test_independent_source_and_context_selection_cannot_be_substituted(self):
        for part in (
            "source",
            "controller",
            "context",
            "workload",
            "declaration_digest",
        ):
            expected = copy.deepcopy(self.expected)
            expected[part] = "synthetic-sensitive-payload"
            with (
                self.subTest(part=part),
                self.assertRaises(c.LifecycleError) as failure,
            ):
                runtime.inspect(self.slots, self.nonce, expected, self.adapter)
            self.assertNotIn("sensitive", str(failure.exception))

    def test_protected_files_duplicate_keys_symlink_hardlink_and_modes_refuse(self):
        path = self.root / self.nonce / "declaration.json"
        original = path.read_bytes()
        path.write_bytes(b'{"schema":"one","schema":"two"}')
        with self.assertRaises(c.LifecycleError):
            self.inspect()
        path.write_bytes(original)
        os.link(path, self.root / "authority-alias")
        with self.assertRaises(c.LifecycleError):
            self.inspect()
        (self.root / "authority-alias").unlink()
        path.chmod(0o644)
        with self.assertRaises(c.LifecycleError):
            self.inspect()
        path.chmod(0o600)
        path.rename(self.root / "saved")
        path.symlink_to(self.root / "saved")
        with self.assertRaises(c.LifecycleError):
            self.inspect()

    def test_no_v1_retagging_or_existing_nonce_reuse(self):
        with self.assertRaises(c.LifecycleError):
            self.slots.prepare(self.declared, self.expected)
        legacy = self.root / ("d" * 32)
        legacy.mkdir(mode=0o700)
        (legacy / "request.json").write_text('{"schema":"idarsi.startup-request/v1"}')
        with self.assertRaises(c.LifecycleError):
            runtime.inspect(self.slots, legacy.name, self.expected)

    def test_factory_does_not_alias_bindings_or_replace_invalid_supplied_identity(self):
        fields = {
            key: copy.deepcopy(self.declared[key])
            for key in (
                "nonce",
                "execution",
                "admission_token",
                "controller",
                "source",
                "context",
                "role",
                "scenario",
                "workload",
                "resource_intents",
                "authorization_floor",
            )
        }
        created = api.new_declaration(**fields)
        fields["controller"]["profile"] = "ansible-next"
        self.assertEqual(created["controller"]["profile"], "ansible-current")
        for key in ("generation", "actor_epoch"):
            with self.subTest(key=key), self.assertRaises(c.LifecycleError):
                api.new_declaration(**fields, **{key: ""})

    def test_frontend_request_response_contract_and_errors_never_echo_payloads(self):
        value = api.request("inspect-lifecycle", self.nonce, c.digest(self.declared))
        code, response = api.handle(
            value, slots=self.slots, expected=self.expected, adapter=self.adapter
        )
        self.assertEqual(code, 0)
        self.assertEqual(response["schema"], api.RESPONSE)
        self.assertFalse(response["inspection"]["consumable"])
        value["module"] = "/synthetic/private/never-import-this"
        before = set(os.listdir(self.root))
        code, response = api.handle(
            value, slots=self.slots, expected=self.expected, adapter=self.adapter
        )
        self.assertEqual(code, 2)
        self.assertEqual(
            response,
            {
                "schema": api.RESPONSE,
                "ok": False,
                "reason": "journal_uncertain",
                "inspection": None,
            },
        )
        self.assertNotIn("synthetic", json.dumps(response))
        self.assertEqual(before, set(os.listdir(self.root)))

    def test_fresh_frontend_can_reconcile_and_inspect_only_exact_latest_binding(self):
        value = api.request("reconcile-lifecycle", self.nonce, c.digest(self.declared))
        code, response = api.handle(
            value, slots=self.slots, expected=self.expected, adapter=self.adapter
        )
        self.assertEqual(code, 0)
        self.assertTrue(response["inspection"]["consumable"])
        value["command"] = "inspect-lifecycle"
        code, current = api.handle(
            value,
            slots=self.slots,
            expected=copy.deepcopy(self.expected),
            adapter=self.adapter,
        )
        self.assertEqual(current, response)
        value["declaration_digest"] = "0" * 64
        code, refused = api.handle(
            value, slots=self.slots, expected=self.expected, adapter=self.adapter
        )
        self.assertEqual(code, 2)
        self.assertIsNone(refused["inspection"])


class AuthorityTests(Fixture):
    def test_reconciler_revokes_prepared_epoch_and_delayed_launcher_cannot_allocate(
        self,
    ):
        result = runtime.reconcile(self.slots, self.nonce, self.expected, self.adapter)
        self.assertTrue(result["consumable"])
        self.assertEqual(result["disposition"], "no_allocation")
        self.assertEqual(result["resources"], "not_allocated")
        with self.assertRaises(c.LifecycleError):
            with self.actor() as actor:
                actor.authorize_allocation()
        self.assertFalse(self.resource.exists())

    def test_active_actor_busy_cancel_inbox_never_waits_for_slot(self):
        with self.actor() as actor:
            result = runtime.reconcile(
                self.slots, self.nonce, self.expected, self.adapter
            )
            self.assertEqual(result["reason"], "actor_busy")
            self.assertFalse(result["consumable"])
            self.slots.request_cancel(self.nonce, self.expected)
            with self.assertRaisesRegex(c.LifecycleError, "cancelled"):
                actor.authorize_allocation()
            actor.settle("cancelled")
        self.assertTrue(self.inspect()["consumable"])

    def test_validation_refusal_is_failed_no_dispatch_and_can_clean_created_resources(
        self,
    ):
        with self.actor() as actor:
            self.create(actor)
            rpc = Mock()
            with self.assertRaisesRegex(c.LifecycleError, "ownership_unproved"):
                actor.mutate(
                    "guest_stop",
                    self.declared["resource_intents"][0]["identity"],
                    lambda: c.fail("ownership_unproved"),
                    rpc,
                )
            rpc.assert_not_called()
            receipt = actor.settle("failed")
        result = self.inspect()
        self.assertEqual(receipt["disposition"], "cleaned")
        self.assertEqual(result["outcome"], "failed")
        self.assertTrue(result["consumable"])
        self.assertFalse(self.resource.exists())

    def test_rpc_uncertainty_never_retries_or_dispatches_cleanup(self):
        with self.actor() as actor:
            actor.authorize_allocation()

            def uncertain():
                self.adapter.create()
                raise OSError("private RPC payload")

            with self.assertRaises(OSError):
                actor.mutate(
                    "create_domain",
                    self.declared["resource_intents"][0]["identity"],
                    lambda: None,
                    uncertain,
                )
            with self.assertRaisesRegex(c.LifecycleError, "backend_request_unsettled"):
                actor.mutate(
                    "guest_start",
                    self.declared["resource_intents"][0]["identity"],
                    lambda: None,
                    Mock(),
                )
            receipt = actor.settle("failed")
        self.assertEqual(receipt["disposition"], "cleanup_needed")
        self.assertEqual(receipt["reason"], "backend_request_unsettled")
        self.assertTrue(self.resource.exists())
        self.assertNotIn("cleanup", self.adapter.trace)
        self.assertIn("quiesce", self.adapter.trace)
        retry = runtime.reconcile(self.slots, self.nonce, self.expected, self.adapter)
        self.assertFalse(retry["consumable"])
        self.assertEqual(retry["reason"], "backend_request_unsettled")

    def test_uncertain_cleanup_rpc_records_needed_and_is_never_blindly_retried(self):
        with self.actor() as actor:
            self.create(actor)

            def cleanup(cleaner):
                def uncertain_remove():
                    self.resource.unlink()
                    raise OSError("private cleanup timeout")

                cleaner.mutate(
                    "remove_owned_domain",
                    self.declared["resource_intents"][0]["identity"],
                    lambda: None,
                    uncertain_remove,
                )

            with patch.object(self.adapter, "cleanup", side_effect=cleanup):
                receipt = actor.settle("failed")
        self.assertEqual(receipt["disposition"], "cleanup_needed")
        self.assertEqual(receipt["reason"], "backend_request_unsettled")
        with patch.object(
            self.adapter, "cleanup", side_effect=AssertionError("No retry")
        ):
            result = runtime.reconcile(
                self.slots, self.nonce, self.expected, self.adapter
            )
        self.assertFalse(result["consumable"])
        self.assertEqual(result["reason"], "backend_request_unsettled")

    def test_two_reconcilers_do_not_run_two_backend_cleaners(self):
        with self.actor() as actor:
            self.create(actor)
        barrier = threading.Barrier(2)
        failures = []

        def recover():
            try:
                barrier.wait(timeout=2)
                runtime.reconcile(self.slots, self.nonce, self.expected, self.adapter)
            except c.LifecycleError as exc:
                failures.append(exc.lifecycle_reason)

        threads = [threading.Thread(target=recover, daemon=True) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
        # A concurrent reader may conservatively see a publication in progress.
        self.assertTrue(
            all(reason in ("journal_uncertain", "actor_busy") for reason in failures)
        )
        self.assertEqual(self.adapter.trace.count("cleanup"), 1)
        self.assertTrue(self.inspect()["consumable"])

    def test_cleanup_needed_can_append_a_verified_successor_never_overwrite(self):
        with self.actor() as actor:
            self.create(actor)
            self.adapter.unquiescent = True
            first = actor.settle("cancelled")
            with self.assertRaisesRegex(c.LifecycleError, "cancelled"):
                actor.mutate(
                    "guest_start",
                    self.declared["resource_intents"][0]["identity"],
                    lambda: None,
                    Mock(),
                )
        path = self.root / self.nonce / "receipts/00000001.json"
        before = path.read_bytes()
        self.adapter.unquiescent = False
        result = runtime.reconcile(self.slots, self.nonce, self.expected, self.adapter)
        self.assertTrue(result["consumable"])
        self.assertEqual(result["settlement_sequence"], 2)
        self.assertEqual(path.read_bytes(), before)
        second = json.loads((path.parent / "00000002.json").read_text())
        self.assertEqual(second["predecessor_digest"], c.digest(first))
        self.assertEqual(result["outcome"], "cancelled")
        # A fresh consumer revalidates terminal proof; old actor is not needed.
        self.assertEqual(
            runtime.inspect(
                self.slots, self.nonce, copy.deepcopy(self.expected), self.adapter
            ),
            result,
        )

    def test_partial_successor_or_stale_head_blocks_read_only_consumption(self):
        with self.actor() as actor:
            actor.settle("cancelled")
        receipt_dir = self.root / self.nonce / "receipts"
        (receipt_dir / "00000002.json").write_bytes(
            (receipt_dir / "00000001.json").read_bytes()
        )
        (receipt_dir / "00000002.json").chmod(0o600)
        with self.assertRaises(c.LifecycleError):
            self.inspect()

    def test_resource_ownership_and_context_drift_never_gain_cleanup(self):
        with self.actor() as actor:
            self.create(actor)
        self.resource.write_text("foreign ownership")
        result = runtime.reconcile(self.slots, self.nonce, self.expected, self.adapter)
        self.assertEqual(result["reason"], "ownership_unproved")
        self.assertTrue(self.resource.exists())
        self.adapter.declared["context"]["boot"] = str(uuid.uuid4())
        with self.assertRaisesRegex(c.LifecycleError, "context_changed"):
            runtime.reconcile(self.slots, self.nonce, self.expected, self.adapter)
        self.assertTrue(self.resource.exists())

    def test_terminal_states_are_irreversible_and_no_second_backend_cleanup(self):
        with self.actor() as actor:
            self.create(actor)
            actor.settle("passed")
        calls = list(self.adapter.trace)
        result = runtime.reconcile(self.slots, self.nonce, self.expected, self.adapter)
        self.assertTrue(result["consumable"])
        self.assertEqual(self.adapter.trace.count("cleanup"), calls.count("cleanup"))
        with self.assertRaises(c.LifecycleError):
            with self.actor(purpose="cleanup"):
                pass

    def test_worker_resource_fence_blocks_takeover_and_stale_queued_starts(self):
        with self.actor() as actor:
            self.create(actor)
            epoch = actor.grant["actor_epoch"]
            with runtime.worker_start_gate(
                self.slots, self.nonce, self.expected, epoch, self.adapter
            ):
                pass
        directory = self.root / self.nonce / "epochs"
        before = {p.name: p.read_bytes() for p in directory.iterdir()}
        with self.slots.open(self.nonce) as fd, journal.locked(fd, ".resources.lock"):
            with self.assertRaisesRegex(c.LifecycleError, "actor_busy"):
                with self.actor(purpose="cleanup"):
                    pass
        self.assertEqual(before, {p.name: p.read_bytes() for p in directory.iterdir()})
        with self.actor(purpose="cleanup"):
            with self.assertRaisesRegex(c.LifecycleError, "cancelled"):
                with runtime.worker_start_gate(
                    self.slots, self.nonce, self.expected, epoch, self.adapter
                ):
                    self.fail("Stale actor must not launch")

    def test_term_flag_and_client_eof_settle_cancelled_not_passed(self):
        for trigger in ("term", "eof"):
            declared = fixture_declaration()
            start_fixture(self.slots, declared)
            expected = selected(declared)
            self.slots.prepare(declared, expected)
            adapter = FixtureAdapter(self.resource, declared)
            read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
            try:
                with runtime.Actor(
                    self.slots, declared["nonce"], expected, adapter
                ) as actor:
                    actor.authorize_allocation()
                    actor.mutate(
                        "create_domain",
                        declared["resource_intents"][0]["identity"],
                        lambda: None,
                        adapter.create,
                    )
                    stop, drain, child = EarlyStop(), Mock(), Mock()
                    child.poll.return_value = None
                    if trigger == "term":
                        stop.handler(15, None)
                    else:
                        os.close(write_fd)
                        write_fd = None
                    receipt = supervise(actor, child, read_fd, stop, drain)
                    self.assertEqual(receipt["disposition"], "cleaned")
                    drain.close.assert_called_once()
                result = runtime.inspect(
                    self.slots, declared["nonce"], expected, adapter
                )
                self.assertEqual(result["outcome"], "cancelled")
                self.assertTrue(result["consumable"])
            finally:
                os.close(read_fd)
                if write_fd is not None:
                    os.close(write_fd)

    def test_durable_cancel_without_signal_or_client_eof_is_observed(self):
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            with self.actor() as actor:
                self.create(actor)
                self.slots.request_cancel(self.nonce, self.expected)
                child, drain = Mock(), Mock()
                child.poll.side_effect = [None, None, 0]
                child.returncode = 0
                receipt = supervise(actor, child, read_fd, EarlyStop(), drain)
                self.assertEqual(receipt["disposition"], "cleaned")
                self.assertEqual(self.inspect()["outcome"], "cancelled")
                self.assertFalse(self.resource.exists())
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_typed_resource_session_never_reacquires_resources_under_graph(self):
        with self.actor() as actor:
            self.create(actor)
            acquire = runtime.locked
            counts = []

            def counted(fd, name):
                counts.append(name)
                return acquire(fd, name)

            with patch.object(runtime, "locked", side_effect=counted):
                with actor.resource_session() as boundary:
                    for action in ("guest_stop", "guest_start"):
                        boundary._dispatch(
                            runtime._TypedOperation.make(
                                action,
                                self.declared["resource_intents"][0]["identity"],
                                {},
                            )
                        )
                self.assertEqual(counts, [".resources.lock"])
            with self.assertRaises(c.LifecycleError):
                boundary._dispatch(
                    runtime._TypedOperation.make(
                        "guest_start",
                        self.declared["resource_intents"][0]["identity"],
                        {},
                    )
                )

    def test_abrupt_fixture_actor_exit_after_known_settled_create_is_recoverable(self):
        program = """
import json, os, sys
from pathlib import Path
from test_isolated_lifecycle_v2 import FixtureAdapter, selected
from isolated_runs.lifecycle_store import Slots
from isolated_runs.lifecycle_runtime import Actor
root = Path(sys.argv[1])
d = json.loads((root / sys.argv[2] / 'declaration.json').read_text())
a = FixtureAdapter(root / 'fixture-resource', d)
with Actor(Slots(root), d['nonce'], selected(d), a) as actor:
    actor.authorize_allocation()
    actor.mutate('create_domain', d['resource_intents'][0]['identity'], lambda: None, a.create)
    os._exit(17)
"""
        child = subprocess.run(
            [sys.executable, "-B", "-c", program, str(self.root), self.nonce],
            env=dict(
                os.environ,
                PYTHONPATH=str(Path(__file__).parent.resolve()),
                PYTHONDONTWRITEBYTECODE="1",
            ),
            capture_output=True,
            timeout=5,
            check=False,
        )
        self.assertEqual(child.returncode, 17)
        self.assertTrue(self.resource.exists())
        result = runtime.reconcile(self.slots, self.nonce, self.expected, self.adapter)
        self.assertEqual(result["disposition"], "cleaned")
        self.assertEqual(result["outcome"], "unknown")
        self.assertFalse(self.resource.exists())


class PublicationTests(Fixture):
    def test_declaration_fsync_faults_never_allow_implicit_or_late_allocation(self):
        for failure_at in range(1, 7):
            declared = fixture_declaration()
            start_fixture(self.slots, declared)
            expected = selected(declared)
            fsync, count = os.fsync, [0]

            def fault(fd):
                count[0] += 1
                if count[0] == failure_at:
                    raise OSError("private declaration fsync failure")
                return fsync(fd)

            with (
                self.subTest(fsync=failure_at),
                patch.object(journal.os, "fsync", side_effect=fault),
            ):
                with self.assertRaises((OSError, c.LifecycleError)):
                    self.slots.prepare(declared, expected)
            adapter = FixtureAdapter(self.resource, declared)
            try:
                result = runtime.inspect(
                    self.slots, declared["nonce"], expected, adapter
                )
            except c.LifecycleError:
                continue
            self.assertFalse(result["consumable"])
            self.assertIsNone(result["generation"])
            result = runtime.reconcile(self.slots, declared["nonce"], expected, adapter)
            self.assertEqual(result["disposition"], "no_allocation")
            with self.assertRaises(c.LifecycleError):
                with runtime.Actor(
                    self.slots, declared["nonce"], expected, adapter
                ) as actor:
                    actor.authorize_allocation()

    def test_all_authorization_fsync_faults_prevent_rpc_and_no_allocation_claim(self):
        for failure_at in range(1, 7):
            with self.subTest(fsync=failure_at):
                declared = fixture_declaration()
                start_fixture(self.slots, declared)
                expected = selected(declared)
                self.slots.prepare(declared, expected)
                fsync = os.fsync
                count = [0]

                def fault(fd):
                    count[0] += 1
                    if count[0] == failure_at:
                        raise OSError("synthetic private fsync failure")
                    return fsync(fd)

                with runtime.Actor(
                    self.slots,
                    declared["nonce"],
                    expected,
                    FixtureAdapter(self.resource, declared),
                ) as actor:
                    with patch.object(journal.os, "fsync", side_effect=fault):
                        with self.assertRaises(c.LifecycleError):
                            actor.authorize_allocation()
                    with self.assertRaises(c.LifecycleError):
                        actor.settle("failed")
                    self.assertIn("quiesce", actor.adapter.trace)
                    self.assertFalse(self.resource.exists())
                # Never report no_allocation from this actor's exception.
                try:
                    result = runtime.inspect(self.slots, declared["nonce"], expected)
                except c.LifecycleError:
                    continue
                self.assertFalse(result["consumable"])
                self.assertNotEqual(result["disposition"], "no_allocation")

    def test_head_replace_failure_retains_nonconsumable_evidence(self):
        with self.actor() as actor:
            replace = os.replace

            def fault(src, dst, **kwargs):
                if dst == "head.json":
                    raise OSError("synthetic private replace error")
                return replace(src, dst, **kwargs)

            with patch.object(journal.os, "replace", side_effect=fault):
                with self.assertRaises(c.LifecycleError):
                    actor.settle("cancelled")
        before = {p: p.read_bytes() for p in (self.root / self.nonce).rglob("*.json")}
        with self.assertRaises(c.LifecycleError):
            self.inspect()
        self.assertEqual(
            before,
            {p: p.read_bytes() for p in (self.root / self.nonce).rglob("*.json")},
        )

    def test_every_revocation_receipt_and_head_fsync_fault_is_reopened_fail_closed(
        self,
    ):
        for failure_at in range(1, 31):
            declared = fixture_declaration()
            start_fixture(self.slots, declared)
            expected = selected(declared)
            self.slots.prepare(declared, expected)
            adapter = FixtureAdapter(self.resource, declared)
            fsync, count = os.fsync, [0]

            def fault(fd):
                count[0] += 1
                if count[0] == failure_at:
                    raise OSError("private settlement fsync failure")
                return fsync(fd)

            with runtime.Actor(
                self.slots, declared["nonce"], expected, adapter
            ) as actor:
                with (
                    self.subTest(fsync=failure_at),
                    patch.object(journal.os, "fsync", side_effect=fault),
                ):
                    with self.assertRaises(c.LifecycleError):
                        actor.settle("cancelled")
            try:
                result = runtime.inspect(
                    self.slots, declared["nonce"], expected, adapter
                )
            except c.LifecycleError:
                continue
            if result["consumable"]:
                # Last-marker-removal failure may leave a fully durable head.
                self.assertEqual(failure_at, 30)
                self.assertEqual(result["disposition"], "no_allocation")
                self.assertIsNotNone(result["settlement_receipt_digest"])
            else:
                self.assertIsNone(result["settlement_receipt_digest"])

    def test_inode_replacement_during_lock_is_refused_and_never_adopted(self):
        with self.slots.open(self.nonce) as fd:
            with self.assertRaises(c.LifecycleError):
                with journal.locked(fd, ".slot.lock"):
                    os.rename(
                        ".slot.lock", "original.lock", src_dir_fd=fd, dst_dir_fd=fd
                    )
                    journal._exclusive(fd, ".slot.lock", b"")


class SupervisionTests(unittest.TestCase):
    def test_early_signal_handler_sets_only_one_flag_and_performs_no_io(self):
        stop = EarlyStop()
        with (
            patch.object(os, "write", side_effect=AssertionError("signal handler IO")),
            patch.object(
                os,
                "fsync",
                side_effect=AssertionError("signal handler IO"),
            ),
        ):
            stop.handler(15, None)
            stop.handler(2, None)
        self.assertEqual(stop.reason, "cancelled")

    def test_client_pipe_eof_is_not_inherited_and_data_is_not_a_command(self):
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            self.assertFalse(client_lost(read_fd))
            self.assertFalse(os.get_inheritable(read_fd))
            os.write(write_fd, b"not a command")
            with self.assertRaises(c.LifecycleError):
                client_lost(read_fd)
            os.read(read_fd, 1024)
            os.close(write_fd)
            write_fd = None
            self.assertTrue(client_lost(read_fd))
        finally:
            os.close(read_fd)
            if write_fd is not None:
                os.close(write_fd)

    def test_output_cursor_preserves_exact_bytes_without_utf8_duplication(self):
        with tempfile.TemporaryFile() as output:
            os.fchmod(output.fileno(), 0o600)
            # TemporaryFile has nlink=0 and is deliberately not authority/spool.
            with self.assertRaises(c.LifecycleError):
                output_chunk(output.fileno(), 0)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "output"
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC, 0o600)
            try:
                content = "synthetic αβ".encode()
                os.write(fd, content)
                first = output_chunk(fd, 0, 11)
                second = output_chunk(fd, first["cursor"])
                self.assertEqual(
                    base64.b64decode(first["data_base64"])
                    + base64.b64decode(second["data_base64"]),
                    content,
                )
                self.assertTrue(second["eof"])
            finally:
                os.close(fd)

    def test_full_streams_and_broken_optional_spool_are_drained_with_bounded_storage(
        self,
    ):
        for broken in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "output"
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
                fd = os.open(path, os.O_RDONLY if broken else os.O_WRONLY)
                read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
                drain = OutputDrain((read_fd,), fd).start()
                os.close(fd)

                def produce():
                    try:
                        content = b"x" * (MAX_BYTES * 2)
                        while content:
                            content = content[os.write(write_fd, content) :]
                    finally:
                        os.close(write_fd)

                producer = threading.Thread(target=produce, daemon=True)
                producer.start()
                try:
                    producer.join(timeout=3)
                    self.assertFalse(
                        producer.is_alive(),
                        "Optional spool must not backpressure producers",
                    )
                    self.assertTrue(drain.done.wait(timeout=3))
                    drain.writer.join(timeout=3)
                    self.assertFalse(drain.writer.is_alive())
                    self.assertTrue(drain.truncated)
                    self.assertLessEqual(path.stat().st_size, MAX_BYTES)
                    if not broken:
                        self.assertTrue(path.read_bytes().endswith(TRUNCATION))
                finally:
                    drain.close()
                    os.close(read_fd)


class SourceTests(unittest.TestCase):
    def test_request_cannot_select_an_import_and_new_modules_are_in_the_manifest(self):
        root = Path(__file__).resolve().parents[1]
        approved = source.manifest(root)
        for name in (
            "lifecycle_contract",
            "lifecycle_store",
            "lifecycle_runtime",
            "lifecycle_source",
            "lifecycle_supervision",
        ):
            self.assertIn("scripts/isolated_runs/" + name + ".py", approved)
        selected_source = source.verify(root, approved)
        self.assertEqual(selected_source["manifest_digest"], c.digest(approved))
        wrong = dict(approved)
        wrong["scripts/isolated_runs/lifecycle_runtime.py"] = "0" * 64
        with self.assertRaisesRegex(c.LifecycleError, "source_changed"):
            source.verify(root, wrong)
