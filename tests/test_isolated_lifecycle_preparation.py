"""Preparation identity/revocation fault tests: private files, no real backend."""

import copy
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from test_isolated_lifecycle_v2 import (
    FixtureAdapter,
    fixture_declaration,
    selected,
    start_fixture,
)
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_preparation as prep
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs import lifecycle_store as journal
from isolated_runs.lifecycle_control import PREPARE


class FixtureAuthority(prep.PreparationAuthority):
    """Explicit synthetic authority, never a production bootstrap fallback."""

    def __init__(self, selection):
        self.selected = copy.deepcopy(selection)
        self.calls = 0
        self.failure = None

    def verify(self, selection):
        self.calls += 1
        if self.failure:
            c.fail(self.failure)
        if selection != self.selected:
            c.fail("context_changed")


class PreparationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.slots = journal.Slots(self.root)
        self.slots.initialize()
        self.declared = fixture_declaration()
        self.expected = selected(self.declared)
        self.selected = {
            key: copy.deepcopy(self.declared[key]) for key in prep.SELECTION_FIELDS
        }
        self.requested = {
            "schema": PREPARE,
            **{
                key: copy.deepcopy(self.declared[key])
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
        self.authority = FixtureAuthority(self.selected)
        self.adapter = FixtureAdapter(self.root / "fixture-resource", self.declared)

    def snapshot(self):
        return {
            str(path.relative_to(self.root)): None
            if path.is_dir()
            else path.read_bytes()
            for path in self.root.rglob("*")
        }

    def handle(self, command):
        message = prep.request(command, self.requested, self.selected)
        status, response = prep.handle(
            message, slots=self.slots, selected=self.selected, authority=self.authority
        )
        prep.validate_response(response, self.requested, self.selected)
        return status, response

    def start(self):
        record = start_fixture(self.slots, self.declared)
        self.expected = selected(self.declared)
        self.adapter = FixtureAdapter(self.root / "fixture-resource", self.declared)
        return record

    def complete(self):
        self.start()
        self.slots.publish_declaration(self.requested, self.selected, self.declared)

    def test_missing_slot_inspection_is_pending_readonly_and_never_consumable(self):
        before = self.snapshot()
        status, response = self.handle("inspect-preparation")
        self.assertEqual(status, 0)
        self.assertEqual(response["state"], "pending")
        self.assertFalse(response["consumable"])
        self.assertIsNone(response["declaration"])
        self.assertEqual(before, self.snapshot())

    def test_skeleton_identity_is_durable_before_nonce_becomes_visible(self):
        original = prep.publish
        checked = []

        def verify_before_publication(fd, name, value):
            if name == "preparation.json":
                self.assertFalse((self.root / self.requested["nonce"]).exists())
                checked.append(True)
            return original(fd, name, value)

        with patch.object(prep, "publish", side_effect=verify_before_publication):
            record = self.slots.prep_start(self.requested, self.selected)
        self.assertTrue(checked)
        with self.slots.open(self.requested["nonce"]) as fd:
            self.assertEqual(journal.read(fd, "preparation.json"), record)
            self.assertNotIn("declaration.json", journal.names(fd))
        self.assertEqual(self.handle("inspect-preparation")[1]["state"], "pending")

    def test_lost_or_malformed_reply_does_not_lose_stored_declaration_identity(self):
        self.complete()
        # A fresh process can recover from only its durable original request and
        # independent selection; no generation or declaration is regenerated.
        original_request = json.loads(json.dumps(self.requested))
        original_selection = json.loads(json.dumps(self.selected))
        with self.assertRaises(json.JSONDecodeError):
            json.loads(b"interrupted preparation reply")
        authority = FixtureAuthority(original_selection)
        value = prep.request(
            "inspect-preparation", original_request, original_selection
        )
        _, response = prep.handle(
            value,
            slots=journal.Slots(self.root),
            selected=original_selection,
            authority=authority,
        )
        self.assertEqual(response["state"], "prepared")
        self.assertEqual(response["declaration"], self.declared)
        self.assertEqual(response["declaration_digest"], c.digest(self.declared))
        self.assertFalse(response["consumable"])

    def test_helper_exit_after_publication_before_reply_is_recovered_by_fresh_consumer(
        self,
    ):
        self.start()
        helper = """
import json, os, sys
from pathlib import Path
from isolated_runs.lifecycle_store import Slots
requested, selected, declared = json.loads(sys.argv[2])
slots = Slots(Path(sys.argv[1]))
slots.publish_declaration(requested, selected, declared)
os._exit(17)
"""
        child = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                helper,
                str(self.root),
                json.dumps([self.requested, self.selected, self.declared]),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=5,
            close_fds=True,
        )
        self.assertEqual(child.returncode, 17)
        self.assertEqual(child.stdout, b"")
        status, response = self.handle("inspect-preparation")
        self.assertEqual(status, 0)
        self.assertEqual(response["declaration"], self.declared)
        self.assertEqual(response["declaration_digest"], c.digest(self.declared))

    def test_wrong_request_or_selection_digest_refuses_before_authority_or_mutation(
        self,
    ):
        for field in ("selection_digest", "preparation_request_digest"):
            message = prep.request("revoke-preparation", self.requested, self.selected)
            message[field] = "0" * 64
            before = self.snapshot()
            with self.assertRaises(c.LifecycleError):
                prep.handle(
                    message,
                    slots=self.slots,
                    selected=self.selected,
                    authority=self.authority,
                )
            self.assertEqual(self.authority.calls, 0)
            self.assertEqual(self.snapshot(), before)

    def test_original_request_record_and_return_values_do_not_alias_caller(self):
        requested = copy.deepcopy(self.requested)
        selection = copy.deepcopy(self.selected)
        record = self.slots.prep_start(requested, selection)
        requested["scenario"] = "changed"
        selection["workload"]["source_digest"] = "0" * 64
        record["request"]["scenario"] = "another"
        with self.slots.open(self.requested["nonce"]) as fd:
            stored = journal.read(fd, "preparation.json")
        prep.validate_record(stored, self.requested, self.selected)
        self.assertNotEqual(
            stored["request"]["scenario"], record["request"]["scenario"]
        )

    def test_revoke_missing_slot_never_manufactures_virgin_floor_or_release(self):
        before = self.snapshot()
        _, response = self.handle("revoke-preparation")
        self.assertEqual(response["state"], "uncertain")
        self.assertFalse(response["consumable"])
        self.assertIsNone(response["declaration"])
        self.assertEqual(before, self.snapshot())
        _, inspected = self.handle("inspect-preparation")
        self.assertEqual(inspected["state"], "pending")
        self.assertFalse(inspected["consumable"])

    def test_prepared_entry_can_use_ordinary_no_allocation_receipt_after_prep_fence(
        self,
    ):
        self.complete()
        _, response = self.handle("revoke-preparation")
        self.assertTrue(response["consumable"])
        self.assertEqual(
            response["revocation"]["declaration_digest"], c.digest(self.declared)
        )
        before = self.snapshot()
        with self.assertRaisesRegex(c.LifecycleError, "cancelled"):
            with runtime.Actor(
                self.slots, self.requested["nonce"], self.expected, self.adapter
            ):
                self.fail("A revoked normal run must not publish an epoch")
        self.assertEqual(before, self.snapshot())
        result = runtime.reconcile(
            self.slots, self.requested["nonce"], self.expected, self.adapter
        )
        self.assertEqual(result["disposition"], "no_allocation")
        self.assertTrue(result["consumable"])
        _, proof = self.handle("inspect-preparation")
        self.assertEqual(proof["revocation_digest"], response["revocation_digest"])

    def test_existing_allocation_returns_original_declaration_not_preparation_release(
        self,
    ):
        self.complete()
        with runtime.Actor(
            self.slots, self.requested["nonce"], self.expected, self.adapter
        ) as actor:
            actor.authorize_allocation()
        before = self.snapshot()
        _, response = self.handle("revoke-preparation")
        self.assertEqual(response["state"], "prepared")
        self.assertEqual(response["declaration"], self.declared)
        self.assertFalse(response["consumable"])
        self.assertIsNone(response["revocation"])
        self.assertEqual(before, self.snapshot())

    def test_uncertain_allocation_publication_is_never_preparation_release(self):
        self.complete()
        path = self.root / self.requested["nonce"] / ".pending-allocation.json"
        path.write_text("{}")
        path.chmod(0o600)
        before = self.snapshot()
        _, response = self.handle("revoke-preparation")
        self.assertEqual(response["state"], "prepared")
        self.assertEqual(response["declaration"], self.declared)
        self.assertFalse(response["consumable"])
        self.assertEqual(before, self.snapshot())

    def test_unknown_worker_metadata_preserves_declaration_without_release(self):
        self.complete()
        path = self.root / self.requested["nonce"] / "workers" / "unknown.json"
        path.write_text("{}")
        path.chmod(0o600)
        before = self.snapshot()
        _, response = self.handle("revoke-preparation")
        self.assertEqual(response["state"], "prepared")
        self.assertEqual(response["declaration"], self.declared)
        self.assertFalse(response["consumable"])
        self.assertEqual(before, self.snapshot())

    def test_active_prepare_completion_is_not_cancelled_and_later_revocation_fences_it(
        self,
    ):
        self.start()
        reached, release = threading.Event(), threading.Event()
        failures = []
        original = prep.publish

        def held_publication(fd, name, value):
            if name == "declaration.json":
                reached.set()
                if not release.wait(3):
                    raise AssertionError("Fixture completion barrier timed out")
            return original(fd, name, value)

        def finish():
            try:
                self.slots.publish_declaration(
                    self.requested, self.selected, self.declared
                )
            except BaseException as exc:
                failures.append(exc)

        with patch.object(prep, "publish", side_effect=held_publication):
            thread = threading.Thread(target=finish, daemon=True)
            thread.start()
            try:
                self.assertTrue(reached.wait(3))
                before = self.snapshot()
                _, response = self.handle("revoke-preparation")
                self.assertEqual(response["reason"], "actor_busy")
                self.assertEqual(before, self.snapshot())
                # The index lock is not held while the completer owns SLOT.
                with (
                    self.slots.directory() as root,
                    journal.locked(root, ".index.lock"),
                ):
                    pass
            finally:
                release.set()
                thread.join(3)
            self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(self.handle("inspect-preparation")[1]["state"], "prepared")
        _, response = self.handle("revoke-preparation")
        self.assertEqual(response["state"], "revoked")
        self.assertTrue(response["consumable"])

    def test_source_is_revalidated_under_claim_before_fence_publication(self):
        self.complete()
        verify = self.authority.verify

        def change_on_claim(selection):
            verify(selection)
            if self.authority.calls >= 2:
                c.fail("source_changed")

        before = self.snapshot()
        with patch.object(self.authority, "verify", side_effect=change_on_claim):
            _, response = self.handle("revoke-preparation")
        self.assertEqual(response["state"], "uncertain")
        self.assertEqual(response["reason"], "source_changed")
        self.assertEqual(before, self.snapshot())

    def test_busy_slot_supervisor_or_resources_never_writes_existing_slot(self):
        self.complete()
        for name in journal.LOCKS:
            with (
                self.subTest(lock=name),
                self.slots.open(self.requested["nonce"]) as fd,
                journal.locked(fd, name),
            ):
                before = self.snapshot()
                _, response = self.handle("revoke-preparation")
                self.assertEqual(response["state"], "pending")
                self.assertEqual(response["reason"], "actor_busy")
                self.assertFalse(response["consumable"])
                self.assertEqual(before, self.snapshot())

    def test_changed_selection_cannot_complete_or_revoke_original_preparation(self):
        self.start()
        changed = copy.deepcopy(self.selected)
        changed["workload"]["configuration_digest"] = "0" * 64
        altered = copy.deepcopy(self.declared)
        altered["workload"] = changed["workload"]
        before = self.snapshot()
        with self.assertRaises(c.LifecycleError):
            self.slots.publish_declaration(self.requested, changed, altered)
        authority = FixtureAuthority(changed)
        message = prep.request("revoke-preparation", self.requested, changed)
        _, response = prep.handle(
            message, slots=self.slots, selected=changed, authority=authority
        )
        self.assertEqual(response["state"], "uncertain")
        self.assertFalse(response["consumable"])
        self.assertEqual(before, self.snapshot())

    def test_source_unavailable_is_nonconsumable_and_does_not_create_slot(self):
        self.authority.failure = "source_changed"
        before = self.snapshot()
        status, response = self.handle("revoke-preparation")
        self.assertEqual(status, 2)
        self.assertEqual(response["state"], "uncertain")
        self.assertFalse(response["consumable"])
        self.assertEqual(before, self.snapshot())

    def test_partial_declaration_publication_is_uncertain_not_revocable_proof(self):
        self.slots.prep_start(self.requested, self.selected)
        path = self.root / self.requested["nonce"] / ".pending-declaration.json"
        path.write_text("{}")
        path.chmod(0o600)
        self.assertEqual(self.handle("inspect-preparation")[1]["state"], "uncertain")
        _, response = self.handle("revoke-preparation")
        self.assertEqual(response["state"], "uncertain")
        self.assertFalse(response["consumable"])
        self.assertFalse((path.parent / prep.FENCE).exists())

    def test_every_fence_publication_fsync_fault_remains_nonconsumable(self):
        for failure_at in range(1, 7):
            with self.subTest(fsync=failure_at):
                self.declared = fixture_declaration()
                self.expected = selected(self.declared)
                self.selected = {
                    key: copy.deepcopy(self.declared[key])
                    for key in prep.SELECTION_FIELDS
                }
                self.requested = {
                    "schema": PREPARE,
                    **{
                        key: copy.deepcopy(self.declared[key])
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
                self.authority = FixtureAuthority(self.selected)
                self.complete()
                fsync, count = os.fsync, [0]

                def fault(fd):
                    count[0] += 1
                    if count[0] == failure_at:
                        raise OSError("synthetic preparation fence fsync failure")
                    return fsync(fd)

                with patch.object(prep.os, "fsync", side_effect=fault):
                    _, response = self.handle("revoke-preparation")
                self.assertFalse(response["consumable"])
                _, fresh = self.handle("inspect-preparation")
                self.assertEqual(fresh["state"], "uncertain")
                self.assertFalse(fresh["consumable"])

    def test_slots_missing_preparation_record_are_not_adopted(self):
        self.complete()
        (self.root / self.requested["nonce"] / "preparation.json").unlink()
        before = self.snapshot()
        _, response = self.handle("inspect-preparation")
        self.assertEqual(response["state"], "uncertain")
        with self.assertRaises(c.LifecycleError):
            runtime.inspect(
                self.slots, self.requested["nonce"], self.expected, self.adapter
            )
        self.assertEqual(before, self.snapshot())

    def test_initial_skeleton_fsync_failure_is_uncertain_even_when_nonce_is_missing(
        self,
    ):
        fsync, count = os.fsync, [0]

        def fault(fd):
            count[0] += 1
            if count[0] == 1:
                raise OSError("synthetic skeleton publication failure")
            return fsync(fd)

        with (
            patch.object(prep.os, "fsync", side_effect=fault),
            self.assertRaises(c.LifecycleError),
        ):
            self.slots.prep_start(self.requested, self.selected)
        self.assertFalse((self.root / self.requested["nonce"]).exists())
        _, response = self.handle("inspect-preparation")
        self.assertEqual(response["state"], "uncertain")
        self.assertFalse(response["consumable"])
        _, response = self.handle("revoke-preparation")
        self.assertEqual(response["state"], "uncertain")
        self.assertFalse(response["consumable"])


if __name__ == "__main__":
    unittest.main()
