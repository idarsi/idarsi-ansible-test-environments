"""Prospective KVM identities/paths only; no real backend or ISO tools."""

import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

from test_isolated_lifecycle_v2 import (
    fixture_declaration,
    selected,
    start_fixture,
    wire_floor_anchor,
)
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_kvm_plan as planner
from isolated_runs import lifecycle_runtime as runtime
from isolated_runs.backends import validate_platforms
from isolated_runs.lifecycle_store import Slots
from isolated_runs.storage import Storage


class PlanTests(unittest.TestCase):
    def setUp(self, *, fresh_allocator=False):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        if fresh_allocator:
            from isolated_runs.lifecycle_reservations import create_fresh_allocator_root

            self.root = create_fresh_allocator_root(self.root / "allocator")
        self.iso = self.root / "fixture.iso"
        self.iso.write_bytes(b"synthetic ISO")
        self.ks = self.root / "fixture.ks"
        self.ks.write_text(
            "@@NETWORK_CONFIGURATION@@\nuser @@SSH_USER@@\nkey @@SSH_PUBLIC_KEY@@\n"
        )
        self.declared = fixture_declaration()
        self.declared["context"]["storage"]["root"] = str(self.root / "storage")
        self.configuration = {
            "platforms": validate_platforms(
                "kvm",
                [
                    {
                        "name": "node",
                        "install_source": str(self.iso),
                        "kickstart": str(self.ks),
                        "data_disks": [{"name": "data", "size_gb": 1}],
                    }
                ],
                self.root,
                cache_mode="auto",
            ),
            "_idarsi_lifecycle_allocator_root": str(self.root),
            "_idarsi_effective_ephemeral": str(
                self.root / ".work" / self.declared["generation"] / "ephemeral"
            ),
            "_idarsi_lifecycle_role_source_digest": self.declared["workload"][
                "source_digest"
            ],
        }

    def plan(self):
        return planner.prepare_plan(
            self.configuration,
            self.declared["generation"],
            self.declared["context"],
            self.declared["source"],
        )

    def bound(self, plan, *, wire_only=True):
        declared = copy.deepcopy(self.declared)
        declared["resource_intents"] = planner.resource_intents(plan)
        declared["workload"]["configuration_digest"] = c.digest(plan["configuration"])
        if wire_only:
            # Pure planner/codec data, never runtime/filesystem authority.
            declared["authorization_floor"] = wire_floor_anchor()
        return declared

    def test_all_ids_and_cold_builder_exist_without_any_warm_lookup_or_io(self):
        with (
            patch("builtins.open", side_effect=AssertionError("Planner must be pure")),
            patch(
                "isolated_runs.base_cache.BaseCache.lookup",
                side_effect=AssertionError("No warm/cold choice yet"),
            ),
        ):
            plan = self.plan()
        self.assertEqual(len(plan["guests"]), 1)
        self.assertEqual(len(plan["builders"]), 1)
        for kind in (
            "allocator",
            "network",
            "overlay",
            "artifact",
            "cache_stage",
            "cache_entry",
        ):
            self.assertTrue(
                any(record["kind"] == kind for record in plan["resources"]), kind
            )
        allocator = next(
            item for item in plan["resources"] if item["kind"] == "allocator"
        )
        self.assertEqual(allocator["properties"]["policy"], planner.POLICY)
        self.assertNotIn("subnet", allocator["properties"])
        with patch.object(
            planner,
            "_uuid",
            side_effect=AssertionError("Validation must not allocate new identities"),
        ):
            planner.validate_plan(plan, self.bound(plan))

    def test_identical_recipes_reserve_one_shared_cold_builder(self):
        second = copy.deepcopy(self.configuration["platforms"][0])
        second["name"] = "second"
        self.configuration["platforms"].append(second)
        plan = self.plan()
        self.assertEqual(len(plan["guests"]), 2)
        self.assertEqual(len(plan["builders"]), 1)
        self.assertEqual(plan["guests"][0]["recipe"], plan["guests"][1]["recipe"])

    def test_distinct_recipes_reserve_distinct_builder_stage_and_publication(self):
        self.configuration["platforms"].extend(
            validate_platforms(
                "kvm",
                [
                    {
                        "name": "larger",
                        "install_source": str(self.iso),
                        "kickstart": str(self.ks),
                        "disk_size_gb": 40,
                    }
                ],
                self.root,
                cache_mode="auto",
            )
        )
        plan = self.plan()
        self.assertEqual(len(plan["builders"]), 2)
        self.assertEqual(len({record["stage"] for record in plan["builders"]}), 2)
        self.assertEqual(len({record["entry"] for record in plan["builders"]}), 2)
        planner.validate_plan(plan, self.bound(plan))

    def test_planned_overlay_paths_match_existing_storage_publication_layout(self):
        plan = self.plan()
        storage = Storage(Path(self.declared["context"]["storage"]["root"]))
        for record in plan["resources"]:
            if record["kind"] == "overlay":
                path = record["properties"]["path"]
                self.assertEqual(
                    storage.basename({"path": path}),
                    "itr-" + record["identity"].replace("-", "") + ".qcow2",
                )
        network = next(item for item in plan["resources"] if item["kind"] == "network")
        self.assertEqual(
            network["properties"]["name"],
            "itr-" + network["identity"].replace("-", "")[:24],
        )

    def test_other_source_families_refuse_before_slot_or_backend_allocation(self):
        original = copy.deepcopy(self.configuration["platforms"][0])
        for field, value in (
            ("image_path", "/synthetic/import.qcow2"),
            ("install_source", "https://synthetic.invalid/iso"),
            ("_base_image_mode", "off"),
            ("_base_binding", None),
        ):
            self.configuration["platforms"][0] = copy.deepcopy(original)
            self.configuration["platforms"][0][field] = value
            before = set(os.listdir(self.root))
            with self.subTest(field=field), self.assertRaises(c.LifecycleError):
                self.plan()
            self.assertEqual(before, set(os.listdir(self.root)))

    def test_changed_recipe_or_missing_source_authority_refuses(self):
        for change in ("recipe", "source", "workspace"):
            configuration = copy.deepcopy(self.configuration)
            if change == "recipe":
                configuration["platforms"][0]["_base_binding"]["recipe"][
                    "disk_size_gb"
                ] += 1
            elif change == "source":
                configuration["platforms"][0]["_base_binding"]["sources"][
                    "install_source"
                ]["path"] = "/wrong/source"
            else:
                configuration["_idarsi_effective_ephemeral"] = "/unsafe/../workspace"
            with self.subTest(change=change), self.assertRaises(c.LifecycleError):
                planner.prepare_plan(
                    configuration,
                    self.declared["generation"],
                    self.declared["context"],
                    self.declared["source"],
                )

    def test_even_rebound_arbitrary_overlay_path_is_not_a_valid_typed_plan(self):
        plan = self.plan()
        overlay = next(item for item in plan["resources"] if item["kind"] == "overlay")
        overlay["properties"]["path"] = "/synthetic/unowned.qcow2"
        with self.assertRaisesRegex(c.LifecycleError, "ownership_unproved"):
            planner.validate_plan(plan, self.bound(plan))

    def test_exact_plan_to_declaration_binding_and_no_unknown_resources(self):
        plan = self.plan()
        declared = self.bound(plan)
        declared["resource_intents"][0]["binding_digest"] = "0" * 64
        with self.assertRaises(c.LifecycleError):
            planner.validate_plan(plan, declared)
        plan["resources"][0]["identity"] = str(uuid.uuid4())
        with self.assertRaises(c.LifecycleError):
            planner.validate_plan(plan, self.bound(plan))

    def test_published_plan_is_checked_when_slot_declaration_is_read(self):
        plan = self.plan()
        declared = self.bound(plan, wire_only=False)
        authority = self.root / "authority"
        authority.mkdir(mode=0o700)
        slots = Slots(authority)
        slots.initialize()
        start_fixture(slots, declared)
        slots.prepare_with_plan(declared, selected(declared), plan)
        with slots.open(declared["nonce"]) as fd:
            self.assertEqual(
                slots.declared(fd, declared["nonce"], selected(declared)), declared
            )
        before = (authority / declared["nonce"] / "plan.json").read_bytes()
        self.assertEqual(before, c.canonical(plan))

    def test_immutable_cache_entries_have_no_cleanup_dispatch_action(self):
        self.assertFalse(
            any(
                kind == "cache_entry"
                for action, kind in runtime.ACTIONS.items()
                if action in c.CLEANUP
            )
        )
        self.assertNotIn("remove_owned_cache_entry", runtime.ACTIONS)


if __name__ == "__main__":
    unittest.main()
