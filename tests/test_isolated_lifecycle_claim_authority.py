"""Pure original-owner shared-gate regressions; no native/process launch."""

import contextlib
import unittest
import copy
import uuid
import os
import contextvars
import tempfile
import threading
from pathlib import Path
from unittest.mock import patch

from test_isolated_lifecycle_native_retention import BoundNativeRetentionTests
from isolated_runs import lifecycle_claim_authority as authority
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_kvm as kvm
from isolated_runs import lifecycle_lease_commit as commit
from isolated_runs import lifecycle_reservations as reservations
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs.lifecycle_store import locked, read
from isolated_runs.startup_requests import root_directory
from isolated_runs.state import RunError, lifecycle_leases


class SharedAuthorityTests(unittest.TestCase):
    fixture = BoundNativeRetentionTests.fixture
    claim = BoundNativeRetentionTests.claim
    retained = BoundNativeRetentionTests.retained
    files = staticmethod(BoundNativeRetentionTests.files)

    def test_queued_refusal_barrier_and_resync_failure_are_unknown_not_denied(self):
        with self.fixture() as fixture:
            peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
            actor = self.claim(fixture)
            identity = fixture.lease.stat()
            original_fsync = os.fsync
            original_finalize = runtime._finalize_cleaned
            captured, failures = {}, []

            def finalize(*args, **kwargs):
                captured["lock"] = kwargs["resources_lock"]
                return original_finalize(*args, **kwargs)

            def fsync(fd):
                now = os.fstat(fd)
                if (
                    (now.st_dev, now.st_ino) == (identity.st_dev, identity.st_ino)
                    and (fixture.lease / "commit.json").exists()
                    and not (fixture.lease / ".pending-commit.json").exists()
                ):
                    if not failures:
                        with self.assertRaisesRegex(
                            c.LifecycleError, "adapter_unavailable"
                        ):
                            peer.provision(None)
                        self.assertTrue(peer._claim_gate._queued_negative)
                        with root_directory(fixture.lease) as directory:
                            lease = read(directory, "lease.json")
                            self.assertTrue(
                                commit._verified_commit(fixture.root, directory, lease)
                            )
                            self.assertFalse(
                                commit.available(fixture.root, directory, lease)
                            )
                        receipt = fixture.slots.chain(actor.fd, fixture.declared)[-1][0]
                        with self.assertRaisesRegex(
                            c.LifecycleError, "allocator_unsettled"
                        ):
                            commit.finalize(
                                fixture.slots,
                                actor.fd,
                                fixture.declared,
                                peer,
                                receipt,
                                resources_lock=captured["lock"],
                            )
                    failures.append(True)
                    raise OSError("final barrier and resync both fail")
                return original_fsync(fd)

            with (
                patch.object(runtime, "_finalize_cleaned", side_effect=finalize),
                patch("os.fsync", side_effect=fsync),
                self.assertRaises(OSError),
            ):
                actor.settle("passed")
            self.assertEqual(len(failures), 2)
            self.assertEqual(peer._claim_gate.state, "uncertain")
            self.assertFalse(
                (
                    fixture.slots.root / fixture.declared["nonce"] / c.NATIVE_REFUSAL
                ).exists()
            )
            self.assertEqual(len(lifecycle_leases(fixture.root)), 1)
            self.assertEqual(actor.settle("passed")["disposition"], "cleaned")
            self.assertEqual(peer._claim_gate.state, "completed")
            self.assertEqual(lifecycle_leases(fixture.root), [])

    def test_complete_present_recognition_read_or_resync_error_never_denies(self):
        for failure in ("read", "resync"):
            with self.subTest(failure=failure), self.fixture() as fixture:
                peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
                actor = self.claim(fixture)
                original = commit.publish
                verify = commit._verified_commit

                def publish(fd, name, value, **kwargs):
                    result = original(fd, name, value, **kwargs)
                    if name == "commit.json":
                        with self.assertRaisesRegex(
                            c.LifecycleError, "adapter_unavailable"
                        ):
                            peer.provision(None)
                    return result

                def unreadable(root, directory, lease):
                    if (fixture.lease / "commit.json").exists():
                        raise OSError("recognition read")
                    return verify(root, directory, lease)

                with (
                    patch.object(commit, "publish", side_effect=publish),
                    patch.object(commit, "_verified_commit", side_effect=unreadable),
                    self.assertRaises(OSError),
                ):
                    actor.settle("passed")
                self.assertEqual(peer._claim_gate.state, "uncertain")
                injection = (
                    patch.object(
                        commit, "_verified_commit", side_effect=OSError("read")
                    )
                    if failure == "read"
                    else patch("os.fsync", side_effect=OSError("resync"))
                )
                with injection, self.assertRaises(OSError):
                    peer.provision(None)
                self.assertEqual(peer._claim_gate.state, "uncertain")
                self.assertFalse(
                    (
                        fixture.slots.root
                        / fixture.declared["nonce"]
                        / c.NATIVE_REFUSAL
                    ).exists()
                )
                self.assertEqual(actor.settle("passed")["disposition"], "cleaned")
                self.assertEqual(peer._claim_gate.state, "completed")

    def test_never_created_after_grant_or_preclaim_refusal_and_repeated_finalize(self):
        for refuse in (False, True):
            with self.subTest(refuse=refuse), self.fixture() as fixture:
                actor = fixture.actor()
                actor.authorize_allocation()
                if refuse:
                    before = self.files(fixture.root)
                    with self.assertRaisesRegex(
                        c.LifecycleError, "adapter_unavailable"
                    ):
                        fixture.adapter.provision(None)
                    self.assertEqual(self.files(fixture.root), before)
                outcome = "failed" if refuse else "passed"
                receipt = actor.settle(outcome)
                self.assertEqual(receipt["disposition"], "cleaned")
                inspected = runtime.inspect(
                    fixture.slots,
                    fixture.declared["nonce"],
                    fixture.expected,
                    fixture.adapter,
                )
                self.assertTrue(inspected["consumable"])
                self.assertEqual(inspected["outcome"], outcome)
                with locked(actor.fd, ".resources.lock") as handle:
                    self.assertEqual(
                        commit.finalize(
                            fixture.slots,
                            actor.fd,
                            fixture.declared,
                            fixture.adapter,
                            receipt,
                            resources_lock=handle,
                        ),
                        receipt,
                    )
                self.assertEqual(actor.settle("passed"), receipt)
                self.assertFalse(fixture.lease.exists())
                self.assertFalse(fixture.workspace.exists())
                self.assertFalse(fixture.adapter._claim_gate._started)
                self.assertEqual(lifecycle_leases(fixture.root), [])

    def test_missing_after_created_is_not_never_created(self):
        with self.fixture() as fixture:
            actor = self.uncommitted(fixture)
            chain = fixture.slots.chain(actor.fd, fixture.declared)
            fixture.lease.rename(fixture.root / "retained-original-lease")
            with (
                locked(actor.fd, ".resources.lock") as handle,
                self.assertRaises((RunError, OSError)),
            ):
                commit.finalize(
                    fixture.slots,
                    actor.fd,
                    fixture.declared,
                    fixture.adapter,
                    chain[-1][0],
                    resources_lock=handle,
                )
            self.assertEqual(fixture.slots.chain(actor.fd, fixture.declared), chain)
            self.assertEqual(len(lifecycle_leases(fixture.root)), 1)

    def test_preconstructed_peers_and_later_peer_share_denial_before_first_write(self):
        for fail_write in (False, True):
            with self.subTest(fail_write=fail_write), self.fixture() as fixture:
                first = fixture.adapter
                second = kvm.KvmLifecycleAdapter(**fixture.arguments)
                self.assertIs(first._claim_gate, second._claim_gate)
                actor = self.claim(fixture)
                failure = (
                    patch.object(
                        authority,
                        "negative_publish",
                        side_effect=OSError("before marker"),
                    )
                    if fail_write
                    else contextlib.nullcontext()
                )
                with (
                    actor.resource_session(),
                    failure,
                    self.assertRaises((RunError, OSError)),
                ):
                    second.provision(None)
                self.retained(fixture, actor)
                if fail_write:
                    third = kvm.KvmLifecycleAdapter(**fixture.arguments)
                    self.assertIs(third._claim_gate, first._claim_gate)
                    self.assertEqual(third._claim_gate.state, "denied")
                    with self.assertRaises(RunError):
                        third.verify_context(fixture.declared)

    def test_reentrant_callback_denial_prevents_workspace_retirement(self):
        with self.fixture() as fixture:
            peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
            actor = self.claim(fixture)
            original = fixture.adapter.backend._release_workspace

            def callback(*args):
                with self.assertRaises(OSError):
                    with patch.object(
                        authority, "negative_publish", side_effect=OSError("no marker")
                    ):
                        peer.provision(None)
                return original(*args)

            with patch.object(
                fixture.adapter.backend, "_release_workspace", side_effect=callback
            ):
                with self.assertRaises(RunError):
                    actor.settle("passed")
            self.retained(fixture, actor)

    def test_ambiguous_claim_head_and_binding_failures_never_retry(self):
        for step in ("claim", "head", "bind"):
            with self.subTest(step=step), self.fixture() as fixture:
                actor = fixture.actor()
                actor.authorize_allocation()
                if step == "claim":
                    failure = patch.object(
                        reservations,
                        "publish",
                        side_effect=OSError("claim publication"),
                    )
                elif step == "head":
                    failure = patch.object(
                        reservations,
                        "_publish_root",
                        side_effect=OSError("head publication"),
                    )
                else:
                    failure = patch.object(
                        fixture.adapter._claim_gate,
                        "bind",
                        side_effect=OSError("binding"),
                    )
                with failure, self.assertRaises(OSError):
                    fixture.adapter.reserve(actor)
                self.assertEqual(fixture.adapter._claim_gate.state, "uncertain")
                with self.assertRaises(RunError):
                    fixture.adapter.reserve(actor)
                self.assertFalse(fixture.workspace.exists())
                self.assertFalse((fixture.lease / "commit.json").exists())

    def uncommitted(self, fixture):
        actor = self.claim(fixture)
        original = commit.publish

        def publish(fd, name, value, **kwargs):
            if name == "commit.json":
                raise OSError("uncommitted")
            return original(fd, name, value, **kwargs)

        with (
            patch.object(commit, "publish", side_effect=publish),
            self.assertRaises(OSError),
        ):
            actor.settle("passed")
        return actor

    def test_missing_registry_cannot_adopt_or_directly_finalize_or_reconcile(self):
        with self.fixture() as fixture:
            actor = self.uncommitted(fixture)
            gate = fixture.adapter._claim_gate
            with authority._registry_lock:
                authority._registry.pop(gate.key)
            # Existing objects lose positive authority too; serialized session
            # UUID cannot be used to mint a replacement permit.
            fresh = kvm.KvmLifecycleAdapter(**fixture.arguments)
            self.assertIsNone(fresh._claim_gate)
            receipt = fixture.slots.chain(actor.fd, fixture.declared)[-1][0]
            with locked(actor.fd, ".resources.lock") as handle:
                for adapter in (fixture.adapter, fresh):
                    with self.assertRaises(RunError):
                        commit.finalize(
                            fixture.slots,
                            actor.fd,
                            fixture.declared,
                            adapter,
                            receipt,
                            resources_lock=handle,
                        )
            actor.__exit__(None, None, None)
            before = self.files(fixture.root)
            observed = runtime.reconcile(
                fixture.slots, fixture.declared["nonce"], fixture.expected, fresh
            )
            self.assertFalse(observed["consumable"])
            self.assertEqual(self.files(fixture.root), before)
            self.assertEqual(len(lifecycle_leases(fixture.root)), 1)

    def test_completed_commit_readable_without_owner_and_late_denial_is_inert(self):
        with self.fixture() as fixture:
            peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
            actor = self.claim(fixture)
            actor.settle("passed")
            self.assertEqual(peer._claim_gate.state, "completed")
            before = self.files(fixture.root)
            with self.assertRaisesRegex(c.LifecycleError, "adapter_unavailable"):
                peer.provision(None)
            self.assertEqual(self.files(fixture.root), before)
            with authority._registry_lock:
                authority._registry.pop(peer._claim_gate.key)
            with root_directory(fixture.lease) as directory:
                self.assertTrue(
                    commit.available(
                        fixture.root, directory, read(directory, "lease.json")
                    )
                )
            self.assertEqual(lifecycle_leases(fixture.root), [])
            occupant = fixture.arguments["allocator"].allocate(
                "kvm", {}, lambda: [], fixture.root, "new"
            )
            self.assertEqual(occupant["subnet"], "10.0.0.0/24")
            with self.assertRaises(RunError):
                peer.provision(None)
            self.assertEqual(lifecycle_leases(fixture.root), [])

    def test_denial_wins_before_direct_finalization(self):
        with self.fixture() as fixture:
            peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
            actor = self.uncommitted(fixture)
            with patch.object(
                authority, "negative_publish", side_effect=OSError("before marker")
            ):
                with self.assertRaises(OSError):
                    peer.provision(None)
            receipt = fixture.slots.chain(actor.fd, fixture.declared)[-1][0]
            with (
                locked(actor.fd, ".resources.lock") as handle,
                self.assertRaises(RunError),
            ):
                commit.finalize(
                    fixture.slots,
                    actor.fd,
                    fixture.declared,
                    fixture.adapter,
                    receipt,
                    resources_lock=handle,
                )
            self.assertFalse((fixture.lease / "commit.json").exists())

    def test_denial_after_final_proof_callback_is_rechecked_before_commit_publication(
        self,
    ):
        with self.fixture() as fixture:
            peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
            actor = self.uncommitted(fixture)
            original = commit._facts
            denied = []

            def proof(*args, **kwargs):
                result = original(*args, **kwargs)
                if kwargs.get("receipt") and not denied:
                    denied.append(True)
                    with patch.object(
                        authority,
                        "negative_publish",
                        side_effect=OSError("before marker"),
                    ):
                        with self.assertRaises(OSError):
                            peer.provision(None)
                return result

            with (
                patch.object(commit, "_facts", side_effect=proof),
                self.assertRaises(RunError),
            ):
                actor.settle("passed")
            self.assertTrue(denied)
            self.assertFalse((fixture.lease / "commit.json").exists())
            self.assertEqual(len(lifecycle_leases(fixture.root)), 1)

    def test_independent_generation_continues_after_denial(self):
        import test_isolated_lifecycle_v2 as journal
        from isolated_runs.lifecycle_kvm_plan import prepare_plan, resource_intents

        with self.fixture() as first:
            declared = copy.deepcopy(first.declared)
            declared.update(
                nonce=uuid.uuid4().hex,
                generation=str(uuid.uuid4()),
                actor_epoch=str(uuid.uuid4()),
            )
            declared["execution"] = declared["generation"]
            configuration = copy.deepcopy(first.configuration)
            configuration["_idarsi_effective_ephemeral"] = str(
                first.root / ".work" / declared["generation"] / "ephemeral"
            )
            plan = prepare_plan(
                configuration,
                declared["generation"],
                declared["context"],
                declared["source"],
            )
            declared["resource_intents"] = resource_intents(plan)
            declared["workload"]["configuration_digest"] = c.digest(
                plan["configuration"]
            )
            journal.start_fixture(first.slots, declared)
            expected = journal.selected(declared)
            first.slots.prepare_with_plan(declared, expected, plan)
            other = kvm.KvmLifecycleAdapter(
                **dict(first.arguments, nonce=declared["nonce"], expected=expected)
            )
            first_actor = self.claim(first)
            other_actor = runtime.Actor(
                first.slots, declared["nonce"], expected, other
            ).__enter__()
            first.addCleanup(other_actor.__exit__, None, None, None)
            other_actor.authorize_allocation()
            other.reserve(other_actor)
            with first_actor.resource_session(), self.assertRaises(RunError):
                first.adapter.provision(None)
            self.assertEqual(other_actor.settle("passed")["disposition"], "cleaned")
            self.retained(first, first_actor)
            self.assertEqual(len(lifecycle_leases(first.root)), 1)

    def test_complete_disk_publication_wins_reentrant_refusal_before_memory_mark(self):
        with self.fixture() as fixture:
            peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
            actor = self.claim(fixture)
            original = commit.publish
            observed = []

            def publish(fd, name, value, **kwargs):
                result = original(fd, name, value, **kwargs)
                if name == "commit.json":
                    gate = peer._claim_gate
                    self.assertEqual(gate.state, "claimed")
                    with self.assertRaisesRegex(
                        c.LifecycleError, "adapter_unavailable"
                    ):
                        peer.provision(None)
                    self.assertTrue(gate._queued_negative)
                    self.assertEqual(gate.state, "claimed")
                    with self.assertRaises(RunError):
                        with authority.adapter_positive(peer):
                            self.fail("positive reentrancy accepted")
                    with self.assertRaises(RunError):
                        authority.checkpoint(
                            required=True
                        )  # not this terminal publication
                    observed.append(True)
                return result

            with patch.object(commit, "publish", side_effect=publish):
                self.assertEqual(actor.settle("passed")["disposition"], "cleaned")
            self.assertTrue(observed)
            self.assertEqual(peer._claim_gate.state, "completed")
            self.assertFalse(
                (
                    fixture.slots.root / fixture.declared["nonce"] / c.NATIVE_REFUSAL
                ).exists()
            )
            self.assertEqual(lifecycle_leases(fixture.root), [])

    def test_exception_after_successful_final_fsync_recognizes_complete_proof(self):
        with self.fixture() as fixture:
            actor = self.claim(fixture)
            original = commit.publish

            def publish(fd, name, value, **kwargs):
                result = original(fd, name, value, **kwargs)
                if name == "commit.json":
                    raise OSError("notification failed after durable publication")
                return result

            with patch.object(commit, "publish", side_effect=publish):
                self.assertEqual(actor.settle("passed")["disposition"], "cleaned")
            self.assertEqual(fixture.adapter._claim_gate.state, "completed")
            self.assertEqual(lifecycle_leases(fixture.root), [])

    def test_final_barrier_failure_requires_successful_bounded_original_directory_resync(
        self,
    ):
        for fail_resync in (False, True):
            with self.subTest(fail_resync=fail_resync), self.fixture() as fixture:
                actor = self.claim(fixture)
                identity = fixture.lease.stat()
                original = os.fsync
                failures = []

                def fsync(fd):
                    now = os.fstat(fd)
                    if (
                        (now.st_dev, now.st_ino) == (identity.st_dev, identity.st_ino)
                        and (fixture.lease / "commit.json").exists()
                        and not (fixture.lease / ".pending-commit.json").exists()
                        and (not failures or fail_resync)
                    ):
                        failures.append(True)
                        raise OSError("synthetic final/resync barrier failure")
                    return original(fd)

                with patch("os.fsync", side_effect=fsync):
                    if fail_resync:
                        with self.assertRaises(OSError):
                            actor.settle("passed")
                    else:
                        self.assertEqual(
                            actor.settle("passed")["disposition"], "cleaned"
                        )
                self.assertEqual(len(failures), 2 if fail_resync else 1)
                if fail_resync:
                    self.assertEqual(fixture.adapter._claim_gate.state, "uncertain")
                    self.assertEqual(len(lifecycle_leases(fixture.root)), 1)
                    # Original live owner can finish this existing full publication,
                    # not remove pending files or reconstruct a new permit.
                    peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
                    queued = []

                    def acknowledge(fd):
                        now = os.fstat(fd)
                        if (now.st_dev, now.st_ino) == (
                            identity.st_dev,
                            identity.st_ino,
                        ) and not queued:
                            queued.append(True)
                            with self.assertRaisesRegex(
                                c.LifecycleError, "adapter_unavailable"
                            ):
                                peer.provision(None)
                            self.assertTrue(peer._claim_gate._queued_negative)
                        return original(fd)

                    with patch("os.fsync", side_effect=acknowledge):
                        self.assertEqual(
                            actor.settle("passed")["disposition"], "cleaned"
                        )
                    self.assertTrue(queued)
                self.assertEqual(fixture.adapter._claim_gate.state, "completed")
                self.assertEqual(lifecycle_leases(fixture.root), [])

    def test_queued_denial_with_pending_commit_never_removes_last_uncertainty(self):
        with self.fixture() as fixture:
            actor = self.claim(fixture)
            peer = kvm.KvmLifecycleAdapter(**fixture.arguments)
            original = os.fsync
            queued = []

            def fsync(fd):
                if (
                    (fixture.lease / ".pending-commit.json").exists()
                    and (fixture.lease / "commit.json").exists()
                    and not queued
                ):
                    queued.append(True)
                    with self.assertRaisesRegex(
                        c.LifecycleError, "adapter_unavailable"
                    ):
                        peer.provision(None)
                    raise OSError("interrupt before pending marker removal")
                return original(fd)

            with patch("os.fsync", side_effect=fsync), self.assertRaises(RunError):
                actor.settle("passed")
            self.assertTrue(queued)
            self.assertEqual(peer._claim_gate.state, "denied")
            self.assertTrue((fixture.lease / ".pending-commit.json").exists())
            with authority._registry_lock:
                authority._registry.pop(peer._claim_gate.key)
            with (
                root_directory(fixture.lease) as directory,
                self.assertRaises(RunError),
            ):
                commit._verified_commit(
                    fixture.root, directory, read(directory, "lease.json")
                )
            self.assertTrue((fixture.lease / ".pending-commit.json").exists())


class InitialPublicationRevocationTests(unittest.TestCase):
    fixture = BoundNativeRetentionTests.fixture
    files = staticmethod(BoundNativeRetentionTests.files)

    def test_caught_reentrant_unknown_revokes_initial_publication_through_bind(self):
        from isolated_runs import lifecycle_store as store

        for phase in ("claim-pending", "claim-before-head", "claim-head-before-bind"):
            with self.subTest(phase=phase), self.fixture() as fixture:
                first = fixture.adapter
                second = kvm.KvmLifecycleAdapter(**fixture.arguments)
                third = kvm.KvmLifecycleAdapter(**fixture.arguments)
                gate = first._claim_gate
                actor = fixture.actor()
                actor.authorize_allocation()
                observed = []
                original_append = reservations.Authority.append
                original_publish = reservations.publish
                original_exclusive = store._exclusive

                def caught_refusal():
                    # IMPORTANT: catch the refusal and return normally. The
                    # suspended publisher must attempt to continue/bind, not
                    # merely unwind an injected callback exception.
                    token = gate._pending
                    try:
                        second.provision(None)
                    except RunError as exc:
                        reason = exc.lifecycle_reason
                    else:
                        reason = None
                    try:
                        authority.checkpoint(required=True)
                    except RunError:
                        checkpoint_refused = True
                    else:
                        checkpoint_refused = False
                    with root_directory(fixture.root) as root:
                        head = reservations._read(root, reservations.HEAD)
                    observed.append(
                        (
                            token,
                            gate._pending,
                            gate.state,
                            reason,
                            checkpoint_refused,
                            head["sequence"],
                            (
                                fixture.root / reservations.CLAIMS / "00000001.json"
                            ).exists(),
                        )
                    )

                def append(selected, payload, *, allocator_lock):
                    lease = original_append(
                        selected, payload, allocator_lock=allocator_lock
                    )
                    caught_refusal()
                    return lease  # actually resume A's real bind(lease)

                def publish(fd, name, value, **kwargs):
                    result = original_publish(fd, name, value, **kwargs)
                    if value.get("schema") == reservations.CLAIM_SCHEMA:
                        caught_refusal()
                    return result  # actually resume HEAD publication

                def exclusive(fd, name, content):
                    result = original_exclusive(fd, name, content)
                    if name == ".pending-00000001.json":
                        info = os.fstat(fd)
                        claims = (fixture.root / reservations.CLAIMS).stat()
                        if (info.st_dev, info.st_ino) == (claims.st_dev, claims.st_ino):
                            caught_refusal()
                    return result  # actually resume the immutable claim writer

                injection = {
                    "claim-pending": lambda: patch.object(
                        store, "_exclusive", side_effect=exclusive
                    ),
                    "claim-before-head": lambda: patch.object(
                        reservations, "publish", side_effect=publish
                    ),
                    "claim-head-before-bind": lambda: patch.object(
                        reservations.Authority, "append", new=append
                    ),
                }[phase]
                with injection(), self.assertRaises(RunError):
                    first.reserve(actor)
                self.assertEqual(len(observed), 1)
                (
                    token,
                    revoked,
                    state,
                    reason,
                    checkpoint_refused,
                    sequence,
                    claim_present,
                ) = observed[0]
                self.assertIsNotNone(token)
                self.assertIsNone(revoked)
                self.assertEqual(state, "uncertain")  # UNKNOWN, never forced DENIED
                self.assertIsNotNone(reason)
                self.assertTrue(checkpoint_refused)
                self.assertEqual(
                    sequence, 1 if phase == "claim-head-before-bind" else 0
                )
                self.assertEqual(claim_present, phase != "claim-pending")
                self.assertTrue(gate._started)
                self.assertIsNone(gate._pending)
                self.assertIsNone(gate._lease)
                self.assertFalse(fixture.workspace.exists())
                self.assertFalse(fixture.lease.exists())
                self.assertFalse(
                    (
                        fixture.slots.root
                        / fixture.declared["nonce"]
                        / c.NATIVE_REFUSAL
                    ).exists()
                )
                before = self.files(fixture.root)
                if phase == "claim-head-before-bind":
                    later = kvm.KvmLifecycleAdapter(**fixture.arguments)
                    self.assertIs(later._claim_gate, gate)
                    peers = (first, second, third, later)
                    self.assertEqual(len(lifecycle_leases(fixture.root)), 1)
                else:
                    peers = (first, second, third)
                    with self.assertRaises(RunError):
                        kvm.KvmLifecycleAdapter(**fixture.arguments)
                    with self.assertRaises(RunError):
                        lifecycle_leases(fixture.root)  # partial authority is not empty
                for peer in peers:
                    self.assertIs(peer._claim_gate, gate)
                    with self.assertRaises(RunError):
                        with authority.adapter_positive(peer):
                            self.fail("revoked initial capability reconstructed")
                    with self.assertRaises(RunError):
                        runtime.Actor(
                            fixture.slots,
                            fixture.declared["nonce"],
                            fixture.expected,
                            peer,
                        ).__enter__()
                with self.assertRaises(RunError):
                    first.reserve(actor)
                with self.assertRaises(RunError):
                    actor.settle("passed")
                self.assertFalse(
                    any(
                        receipt["disposition"] == "cleaned"
                        for receipt, _ in fixture.slots.chain(
                            actor.fd, fixture.declared
                        )
                    )
                )
                with authority._registry_lock:
                    authority._registry.pop(gate.key)
                if phase == "claim-head-before-bind":
                    fresh = kvm.KvmLifecycleAdapter(**fixture.arguments)
                    self.assertIsNone(fresh._claim_gate)
                    with self.assertRaises(RunError):
                        runtime.Actor(
                            fixture.slots,
                            fixture.declared["nonce"],
                            fixture.expected,
                            fresh,
                        ).__enter__()
                else:
                    with self.assertRaises(RunError):
                        kvm.KvmLifecycleAdapter(**fixture.arguments)
                self.assertEqual(self.files(fixture.root), before)


class AllocatorFdTests(unittest.TestCase):
    def test_factory_tracks_original_exclusive_fd_and_closes_after_publication_errors(
        self,
    ):
        for failure in (None, reservations.GENESIS, reservations.HEAD):
            with (
                self.subTest(failure=failure),
                tempfile.TemporaryDirectory() as temporary,
            ):
                root = Path(temporary) / "allocator"
                created, observed = [], []
                original_create = authority.AllocatorFD.create_exclusive
                original_publish = reservations._publish_root

                def create(directory):
                    with patch("os.open", wraps=os.open) as opening:
                        lifetime = original_create(directory)
                    opening.assert_called_once_with(
                        ".allocator.lock",
                        os.O_CREAT
                        | os.O_EXCL
                        | os.O_WRONLY
                        | os.O_CLOEXEC
                        | os.O_NOFOLLOW,
                        0o600,
                        dir_fd=directory,
                    )
                    created.append(
                        (lifetime, lifetime.require(), os.fstat(lifetime.require()))
                    )
                    return lifetime

                def publish(fd, name, value, **kwargs):
                    lifetime, opened, original = created[0]
                    self.assertIn(lifetime, authority._allocator_fds)
                    self.assertEqual(lifetime.require(), opened)
                    current = (root / ".allocator.lock").stat()
                    self.assertEqual(
                        (current.st_dev, current.st_ino),
                        (original.st_dev, original.st_ino),
                    )
                    result = original_publish(fd, name, value, **kwargs)
                    observed.append(name)
                    if name == failure:
                        raise OSError("factory publication interrupted")
                    return result

                with (
                    patch.object(
                        authority.AllocatorFD, "create_exclusive", side_effect=create
                    ),
                    patch.object(reservations, "_publish_root", side_effect=publish),
                    patch.object(
                        reservations.fcntl, "flock", wraps=reservations.fcntl.flock
                    ) as flock,
                ):
                    if failure:
                        with self.assertRaises(OSError):
                            reservations.create_fresh_allocator_root(root)
                    else:
                        self.assertEqual(
                            reservations.create_fresh_allocator_root(root), root
                        )
                self.assertEqual(len(created), 1)
                lifetime, opened, _ = created[0]
                flock.assert_called_once_with(
                    opened, reservations.fcntl.LOCK_EX | reservations.fcntl.LOCK_NB
                )
                self.assertIsNone(lifetime.fd)
                self.assertNotIn(lifetime, authority._allocator_fds)
                with self.assertRaises(OSError):
                    os.fstat(opened)
                self.assertEqual(
                    observed,
                    [reservations.GENESIS]
                    if failure == reservations.GENESIS
                    else [reservations.GENESIS, reservations.HEAD],
                )
                with self.assertRaises(FileExistsError):
                    reservations.create_fresh_allocator_root(root)  # never adopt/repair

    def test_factory_child_hook_invalidates_exclusive_lifetime_without_closing_reused_fd(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary) / "allocator"
            original_publish = reservations._publish_root
            reused = []
            with patch.multiple(
                authority,
                _registry={},
                _registry_lock=threading.Lock(),
                _process_capability=object(),
                _current=contextvars.ContextVar("factory_permit", default=None),
                _allocator_fds=set(),
                _fd_mutex=threading.RLock(),
            ):

                def publish(fd, name, value, **kwargs):
                    result = original_publish(fd, name, value, **kwargs)
                    if name == reservations.GENESIS:
                        self.assertEqual(len(authority._allocator_fds), 1)
                        lifetime = next(iter(authority._allocator_fds))
                        opened = lifetime.require()
                        with patch.object(
                            reservations.fcntl,
                            "flock",
                            side_effect=AssertionError(
                                "child must close, never unlock"
                            ),
                        ):
                            authority._before_fork()
                            authority._after_fork()
                        replacement = os.open(
                            root / ".allocator.lock", os.O_RDONLY | os.O_CLOEXEC
                        )
                        reused.append(replacement)
                        self.assertEqual(replacement, opened)
                        self.assertIsNone(lifetime.fd)
                    return result

                try:
                    with (
                        patch.object(
                            reservations, "_publish_root", side_effect=publish
                        ),
                        self.assertRaisesRegex(c.LifecycleError, "allocator_unsettled"),
                    ):
                        reservations.create_fresh_allocator_root(root)
                    self.assertEqual(len(reused), 1)
                    os.fstat(
                        reused[0]
                    )  # factory finally did not close the reused integer
                    self.assertFalse(authority._allocator_fds)
                    self.assertTrue((root / reservations.GENESIS).exists())
                    self.assertFalse((root / reservations.HEAD).exists())
                finally:
                    for fd in reused:
                        os.close(fd)

    def test_child_hook_closes_only_component_scopes_and_unwind_cannot_close_reused_fd(
        self,
    ):
        with tempfile.TemporaryDirectory() as temporary:
            root = reservations.create_fresh_allocator_root(
                Path(temporary) / "allocator"
            )
            selected = reservations.ReservationAuthority.open_existing(root)
            sentinel = os.open(root / ".allocator.lock", os.O_RDONLY | os.O_CLOEXEC)
            self.addCleanup(os.close, sentinel)
            # Model the child hook without running fork or touching any other
            # process's FD table. Restore parent globals after this pure case.
            with patch.multiple(
                authority,
                _registry={},
                _registry_lock=threading.Lock(),
                _process_capability=object(),
                _current=contextvars.ContextVar("test_permit"),
                _allocator_fds=set(),
                _fd_mutex=threading.RLock(),
            ):
                reused = None
                try:
                    with self.assertRaisesRegex(
                        c.LifecycleError, "allocator_unsettled"
                    ):
                        with selected.allocator_lock() as inherited:
                            self.assertEqual(len(authority._allocator_fds), 1)
                            with patch.object(
                                reservations.fcntl,
                                "flock",
                                side_effect=AssertionError("child must never unlock"),
                            ):
                                authority._before_fork()
                                authority._after_fork()
                            reused = os.open(
                                root / ".allocator.lock", os.O_RDONLY | os.O_CLOEXEC
                            )
                            self.assertEqual(reused, inherited)
                            os.fstat(
                                sentinel
                            )  # unrelated/ordinary descriptors untouched
                    os.fstat(
                        reused
                    )  # inherited scope's finally did not close the new FD
                    self.assertFalse(authority._allocator_fds)
                finally:
                    if reused is not None:
                        os.close(reused)
