"""Mandatory floor crash/lost-history checks; private stdlib fixtures only."""

import copy
import json
import os
from pathlib import Path
import shutil
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

from test_isolated_lifecycle_v2 import (
    FixtureAdapter,
    fixture_declaration,
    selected,
    start_fixture,
)
from test_isolated_lifecycle_preparation import FixtureAuthority
from isolated_runs import lifecycle_api as api
from isolated_runs import lifecycle_authorization_floor as floor
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_preparation as prep
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs import lifecycle_store as store
from isolated_runs.lifecycle_control import PREPARE


class FloorTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def draft(self):
        root = self.root / str(uuid.uuid4())
        root.mkdir(mode=0o700)
        slots = store.Slots(root)
        slots.initialize()
        declared = fixture_declaration()
        selection = {key: copy.deepcopy(declared[key]) for key in prep.SELECTION_FIELDS}
        request = {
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
        return SimpleNamespace(
            root=root,
            slots=slots,
            declared=declared,
            selection=selection,
            request=request,
        )

    def make(self, *, complete=True):
        fx = self.draft()
        fx.record = start_fixture(fx.slots, fx.declared)
        fx.expected = selected(fx.declared)
        fx.adapter = FixtureAdapter(fx.root / "resource", fx.declared)
        if complete:
            fx.slots.prepare(fx.declared, fx.expected)
        return fx

    def actor(self, fx, purpose="run"):
        return runtime.Actor(
            fx.slots, fx.declared["nonce"], fx.expected, fx.adapter, purpose=purpose
        )

    def revoke(self, fx):
        result = prep.revoke(
            fx.slots, fx.request, fx.selection, FixtureAuthority(fx.selection)
        )
        prep.validate_response(result, fx.request, fx.selection)
        return result

    def slot(self, fx):
        return fx.root / fx.declared["nonce"]

    def snapshot(self, root):
        return {
            str(p.relative_to(root)): None if p.is_dir() else p.read_bytes()
            for p in root.rglob("*")
        }

    def test_skeleton_has_actual_original_floor_before_declaration_and_fenced_revoke(
        self,
    ):
        fx = self.make(complete=False)
        with fx.slots.open(fx.declared["nonce"]) as fd:
            self.assertNotIn("declaration.json", store.names(fd))
            self.assertEqual(store.read(fd, "preparation.json"), fx.record)
            floor.require_unused(fd, fx.record, fx.selection)
            with store.child_directory(fd, floor.DIRECTORY) as directory:
                self.assertEqual(
                    set(store.read(directory, "permit.json")),
                    {
                        "schema",
                        "floor_id",
                        "nonce",
                        "execution",
                        "preparation_request_digest",
                        "selection_digest",
                        "owner_uid",
                        "boot",
                    },
                )
        response = self.revoke(fx)
        self.assertTrue(response["consumable"])
        self.assertTrue((self.slot(fx) / prep.FENCE).exists())
        self.assertTrue(
            prep.inspect(
                fx.slots, fx.request, fx.selection, FixtureAuthority(fx.selection)
            )["consumable"]
        )
        with self.assertRaises(c.LifecycleError):
            fx.slots.publish_declaration(fx.request, fx.selection, fx.declared)

    def test_fresh_declaration_original_floor_is_authoritative_inert_and_lost_floor_revokes_receipt(
        self,
    ):
        fx = self.make()
        self.assertEqual(
            fx.declared["authorization_floor"], fx.record["authorization_floor"]
        )
        with self.actor(fx) as actor:
            receipt = actor.settle("cancelled")
        self.assertEqual(receipt["disposition"], "no_allocation")
        self.assertTrue(
            runtime.inspect(fx.slots, fx.declared["nonce"], fx.expected, fx.adapter)[
                "consumable"
            ]
        )
        shutil.rmtree(self.slot(fx) / floor.DIRECTORY)
        with self.assertRaises((c.LifecycleError, OSError)):
            runtime.inspect(fx.slots, fx.declared["nonce"], fx.expected, fx.adapter)
        self.assertFalse(self.revoke(fx)["consumable"])

    def test_single_consume_is_mandatory_for_standalone_allocation(self):
        fx = self.make()
        with self.actor(fx) as actor:
            actor.authorize_allocation()
            floor.require_consumed(actor.fd, fx.declared)
            with store.child_directory(actor.fd, floor.DIRECTORY) as directory:
                self.assertEqual(store.names(directory), {"consumed.json"})
            with self.assertRaises(c.LifecycleError):
                floor.consume(actor.fd, fx.declared)
            with self.assertRaises(c.LifecycleError):
                actor.authorize_allocation()
            self.assertEqual(actor.settle("cancelled")["disposition"], "cleaned")

    def test_consume_done_allocation_publication_failure_never_starts_workload_or_proves_inert(
        self,
    ):
        fx = self.make()
        original = runtime.publish
        workload = []

        def fail_allocation(fd, name, value):
            if name == "allocation.json":
                raise OSError("private injected allocation publication failure")
            return original(fd, name, value)

        with self.actor(fx) as actor:
            with (
                patch.object(runtime, "publish", side_effect=fail_allocation),
                self.assertRaises(OSError),
            ):
                actor.authorize_allocation()
                workload.append(True)
            self.assertEqual(workload, [])
            self.assertNotIn("allocation.json", store.names(actor.fd))
            floor.require_consumed(actor.fd, fx.declared)
        before = self.snapshot(fx.root)
        with self.assertRaises(c.LifecycleError):
            with self.actor(fx, "cleanup"):
                self.fail("consumed floor was treated as inert")
        self.assertEqual(before, self.snapshot(fx.root))
        self.assertFalse(self.revoke(fx)["consumable"])

    def test_missing_allocation_and_all_other_history_cannot_erase_floor_authorization(
        self,
    ):
        fx = self.make()
        with self.actor(fx) as actor:
            actor.authorize_allocation()
        (self.slot(fx) / "allocation.json").unlink()
        # Existing actor chain remains valid. No resources are needed for this
        # proof: floor is independently mandatory even if other journals empty.
        for state in ("consumed", "consumed_erased", "entire_floor_erased"):
            with self.subTest(state=state):
                directory = self.slot(fx) / floor.DIRECTORY
                if state == "consumed_erased":
                    (directory / "consumed.json").unlink()
                elif state == "entire_floor_erased":
                    directory.rmdir()
                with self.assertRaises((c.LifecycleError, OSError)):
                    with self.actor(fx, "cleanup"):
                        self.fail("erased floor became inert startup")
                with self.assertRaises(c.LifecycleError):
                    runtime.inspect(
                        fx.slots, fx.declared["nonce"], fx.expected, fx.adapter
                    )
                self.assertFalse(self.revoke(fx)["consumable"])

    def test_deleted_declaration_with_preparation_consumed_floor_is_never_predecl_revocation(
        self,
    ):
        fx = self.make()
        with self.actor(fx) as actor:
            actor.authorize_allocation()
        (self.slot(fx) / "allocation.json").unlink()
        (self.slot(fx) / "declaration.json").unlink()
        before = self.snapshot(fx.root)
        self.assertFalse(self.revoke(fx)["consumable"])
        self.assertFalse(
            prep.inspect(
                fx.slots, fx.request, fx.selection, FixtureAuthority(fx.selection)
            )["consumable"]
        )
        self.assertEqual(before, self.snapshot(fx.root))

    def test_missing_slot_revoke_is_uncertain_nonconsumable_and_performs_no_writes(
        self,
    ):
        fx = self.draft()
        before = self.snapshot(fx.root)
        response = self.revoke(fx)
        self.assertEqual(response["state"], "uncertain")
        self.assertFalse(response["consumable"])
        self.assertEqual(before, self.snapshot(fx.root))

    def test_replacement_permit_directory_content_hardlinks_and_pending_refuse(self):
        for change in (
            "permit",
            "directory",
            "content",
            "hardlink",
            "pending",
            "consumed",
            "empty",
        ):
            with self.subTest(change=change):
                fx = self.make()
                path = self.slot(fx) / floor.DIRECTORY
                permit = path / "permit.json"
                raw = permit.read_bytes()
                if change == "permit":
                    permit.rename(path / "saved.json")
                    permit.write_bytes(raw)
                    permit.chmod(0o600)
                    (path / "saved.json").unlink()
                elif change == "directory":
                    path.rename(path.with_name("old-floor"))
                    path.mkdir(mode=0o700)
                    (path.with_name("old-floor") / "permit.json").rename(permit)
                    path.with_name("old-floor").rmdir()
                elif change == "content":
                    value = json.loads(raw)
                    value["execution"] = str(uuid.uuid4())
                    permit.write_bytes(c.canonical(value))
                elif change == "hardlink":
                    os.link(permit, fx.root / "alias")
                elif change == "pending":
                    (path / ".pending-consumed.json").write_bytes(b"{}")
                    (path / ".pending-consumed.json").chmod(0o600)
                elif change == "consumed":
                    (path / "consumed.json").write_bytes(b"{}")
                    (path / "consumed.json").chmod(0o600)
                else:
                    permit.unlink()
                with self.assertRaises((c.LifecycleError, OSError, ValueError)):
                    with self.actor(fx):
                        self.fail("nonoriginal/partial floor was accepted")
                self.assertFalse(self.revoke(fx)["consumable"])

    def test_floorless_old_v2_and_mismatched_declaration_anchor_are_explicitly_rejected(
        self,
    ):
        fx = self.make()
        for change in ("floorless", "discriminator", "anchor"):
            with self.subTest(change=change):
                declared = copy.deepcopy(fx.declared)
                if change == "floorless":
                    del declared["authorization_floor"]
                elif change == "discriminator":
                    del declared["contract"]["authorization"]
                else:
                    declared["authorization_floor"]["floor_id"] = str(uuid.uuid4())
                if change != "anchor":
                    with self.assertRaises(c.LifecycleError):
                        c.declaration(declared)
                with self.assertRaises(c.LifecycleError):
                    fx.slots.publish_declaration(fx.request, fx.selection, declared)
        fields = {
            key: fx.declared[key]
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
            )
        }
        with self.assertRaises(TypeError):
            api.new_declaration(**fields)

    def test_strict_anchor_codec_and_allocation_consumed_binding_refuse_wrong_values(
        self,
    ):
        fx = self.make()
        for change in ("extra", "uid", "boolean", "schema", "uuid"):
            anchor = copy.deepcopy(fx.record["authorization_floor"])
            if change == "extra":
                anchor["optional"] = True
            elif change == "uid":
                anchor["directory_identity"]["uid"] = os.getuid() + 1
            elif change == "boolean":
                anchor["permit_identity"]["inode"] = True
            elif change == "schema":
                anchor["schema"] = "idarsi.lifecycle-ordinary-admission-anchor/v2"
            else:
                anchor["floor_id"] = "not-a-uuid"
            with self.subTest(change=change), self.assertRaises(c.LifecycleError):
                c.authorization_floor_anchor(anchor)
        with self.actor(fx) as actor:
            actor.authorize_allocation()
            allocation = store.read(actor.fd, "allocation.json")
            path = self.slot(fx) / floor.DIRECTORY / "consumed.json"
            original = json.loads(path.read_bytes())
            for key, wrong in (
                ("floor_anchor_digest", "0" * 64),
                ("declaration_digest", "0" * 64),
                ("original_run_actor_epoch", str(uuid.uuid4())),
                ("purpose", "cleanup"),
                ("schema", "unknown"),
                ("unexpected", True),
            ):
                path.write_bytes(c.canonical(dict(original, **{key: wrong})))
                with self.subTest(key=key), self.assertRaises(c.LifecycleError):
                    store.validate_allocation(allocation, fx.declared, fd=actor.fd)

    def test_all_initialization_fsync_barriers_refuse_publication_on_failure(self):
        probe = self.draft()
        original = os.fsync
        count = [0]

        def observe(fd):
            count[0] += 1
            return original(fd)

        with patch.object(os, "fsync", side_effect=observe):
            probe.slots.prep_start(probe.request, probe.selection)
        self.assertEqual(count[0], 25)  # includes floor + skeleton exposure barriers
        for barrier in range(1, count[0] + 1):
            fx = self.draft()
            calls = [0]

            def fault(fd):
                calls[0] += 1
                if calls[0] == barrier:
                    raise OSError("private initialization fsync fault")
                return original(fd)

            with (
                self.subTest(barrier=barrier),
                patch.object(os, "fsync", side_effect=fault),
            ):
                with self.assertRaises((c.LifecycleError, OSError)):
                    fx.slots.prep_start(fx.request, fx.selection)
            self.assertFalse(self.revoke(fx)["consumable"])
            self.assertFalse(
                prep.inspect(
                    fx.slots, fx.request, fx.selection, FixtureAuthority(fx.selection)
                )["consumable"]
            )

    def test_all_consume_fsync_barriers_and_original_unlink_failure_prohibit_allocation(
        self,
    ):
        probe = self.make()
        original = os.fsync
        count = [0]

        def observe(fd):
            count[0] += 1
            return original(fd)

        with (
            probe.slots.open(probe.declared["nonce"]) as fd,
            store.locked(fd, ".resources.lock"),
        ):
            with patch.object(os, "fsync", side_effect=observe):
                floor.consume(fd, probe.declared)
        self.assertEqual(count[0], 7)  # consumed publication + original unlink
        for barrier in range(1, count[0] + 1):
            fx = self.make()
            calls = [0]

            def fault(fd):
                calls[0] += 1
                if calls[0] == barrier:
                    raise OSError("private consume fsync fault")
                return original(fd)

            with self.subTest(barrier=barrier), self.actor(fx) as actor:
                with (
                    patch.object(os, "fsync", side_effect=fault),
                    self.assertRaises((c.LifecycleError, OSError)),
                ):
                    actor.authorize_allocation()
                self.assertNotIn("allocation.json", store.names(actor.fd))
                with self.assertRaises((c.LifecycleError, OSError)):
                    store.require_no_authorization(actor.fd, fx.declared)
        fx = self.make()
        unlink = os.unlink

        def unlink_fault(name, *args, **kwargs):
            if name == "permit.json":
                raise OSError("private original unlink fault")
            return unlink(name, *args, **kwargs)

        with (
            self.actor(fx) as actor,
            patch.object(os, "unlink", side_effect=unlink_fault),
        ):
            with self.assertRaises(OSError):
                actor.authorize_allocation()
            self.assertNotIn("allocation.json", store.names(actor.fd))


if __name__ == "__main__":
    unittest.main()
