"""Private candidate/pure historical claim comparison; no native backend calls."""

import contextlib
import copy
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import uuid

from test_isolated_graph import GraphFixture
from isolated_runs import admission, backends, cli, cooperative_stop, managed_owned
from isolated_runs import storage_references as refs
from isolated_runs.state import RunError, lock
from isolated_runs.storage import Storage


class PrivatePendingTests(GraphFixture):
    def setUp(self):
        super().setUp()
        self.a_path.unlink()
        self.a_disk = {"path": str(self.a_path), "name": "root", "serial": "itr-root"}
        self.builder = {
            "id": str(uuid.uuid4()), "name": "itr-" + uuid.uuid4().hex, "disk": None,
            "disks": [self.a_disk], "base_build": {"phase": "domain-removed"},
        }
        self.run.update(
            status="running", mode="supervised", mutation_protocol="sealed-v1",
            admission_protocol=admission.PROTOCOL, managed_cache_owned={"protocol": managed_owned.PROTOCOL},
            guests=[self.builder],
        )
        self.storage = Storage(self.root)
        with self.storage.publish(self.a_disk, lambda: self.store.save(self.run), owner_id=self.run["id"]):
            pass
        self.guest["source_chain"] = copy.deepcopy(self.capture)
        for item in self.guest["source_chain"]["members"]:
            item["device"] = 38  # Historical recorded identity, not current FS authority.
        self.store.save(self.b)
        self.backend = backends.Backend(self.store, self.run)
        self.backend.storage = self.storage

    def check(self):
        with lock(self.store.root / ".storage-graph.lock"):
            refs.assert_private_pending_unused(
                self.store, self.context, self.run["id"], self.builder["id"], self.a_disk, self.storage,
            )

    def test_disjoint_old_device_drift_and_missing_files_do_not_open_old_storage(self):
        self.b_path.unlink()
        self.base.unlink()
        before = self.store.load(self.b["id"])
        with patch.object(managed_owned, "validate"), patch.object(
            refs, "validated_chain", side_effect=AssertionError("no old inode resolution"),
        ), patch.object(refs, "reject_reference", side_effect=AssertionError("no old path stats")):
            self.check()
        self.assertEqual(before, self.store.load(self.b["id"]))
        # Generic/legacy policy is unchanged and still refuses the stale chain.
        with self.assertRaises((RunError, FileNotFoundError)):
            refs.assert_pending_unused(self.store, self.context, self.run["id"], self.a_disk)
        self.run.pop(managed_owned.KEY)
        self.store.save(self.run)
        with patch.object(backends, "command", side_effect=AssertionError("legacy must refuse before RPC")):
            with self.assertRaises((RunError, FileNotFoundError)):
                self.backend.assert_disk_unused(self.builder, self.a_disk)

    def test_any_recorded_path_or_inode_match_denies_even_with_other_stale_members(self):
        original = copy.deepcopy(self.guest["source_chain"])
        for field in ("path", "identity"):
            self.guest["source_chain"] = copy.deepcopy(original)
            item = self.guest["source_chain"]["members"][-1]
            if field == "path":
                item["path"] = self.a_disk["path"]
            else:
                item.update(device=self.a_disk["device"], inode=self.a_disk["inode"])
            self.store.save(self.b)
            with patch.object(managed_owned, "validate"), patch.object(
                refs, "validated_chain", side_effect=AssertionError("no old resolution"),
            ), patch.object(refs, "reject_reference", side_effect=AssertionError("no old stats")):
                with self.assertRaises(refs.PendingDependencyRefusal):
                    self.check()

    def test_structural_validation_refuses_malformed_and_unsupported_context_without_fs(self):
        original = copy.deepcopy(self.guest["source_chain"])
        for change in (
            None, {}, {**original, "complete": False},
            {**original, "members": [{**original["members"][0], "path": "/old/../base"}]},
            {**original, "members": [{**original["members"][0], "device": True}]},
            {**original, "members": [{**original["members"][0], "extra": "unsupported"}]},
        ):
            self.guest["source_chain"] = change
            self.store.save(self.b)
            with patch.object(Path, "resolve", side_effect=AssertionError("no storage resolution")):
                with self.assertRaises(refs.PendingDependencyRefusal):
                    refs.private_pending_claims(self.store, self.context, self.run["id"])
        self.guest["source_chain"] = original
        self.b["context"] = {"libvirt": "qemu:///session"}
        self.store.save(self.b)
        with self.assertRaisesRegex(refs.PendingDependencyRefusal, "context"):
            refs.private_pending_claims(self.store, self.context, self.run["id"])
        self.b.update(context=self.context, backend="unsupported")
        self.store.save(self.b)
        with self.assertRaisesRegex(refs.PendingDependencyRefusal, "backend"):
            refs.private_pending_claims(self.store, self.context, self.run["id"])

    def test_candidate_replacement_provenance_and_dead_supervisor_never_gain_scoped_authority(self):
        with patch.object(managed_owned, "validate", side_effect=RunError("original supervisor ended")):
            with self.assertRaisesRegex(RunError, "supervisor ended"):
                self.check()
        original = copy.deepcopy(self.a_disk["publication"])
        self.a_disk["publication"]["policy"] = "unknown"
        self.store.save(self.run)
        with patch.object(managed_owned, "validate"):
            with self.assertRaises(RunError):
                self.check()
        self.a_disk["publication"] = original
        self.store.save(self.run)
        with patch.object(managed_owned, "validate"), patch.object(
            self.storage, "verify", return_value=SimpleNamespace(st_uid=os.getuid() + 1),
        ):
            with self.assertRaisesRegex(RunError, "owner"):
                self.check()
        self.a_path.rename(self.root / "pinned-original")
        self.a_path.touch()
        with patch.object(managed_owned, "validate"):
            with self.assertRaisesRegex(RunError, "inode changed"):
                self.check()

    def test_preallocation_preflight_refuses_malformed_claim_before_allocate(self):
        args = SimpleNamespace(role=str(self.root), scenario="validation", backend="kvm")
        config = {"platforms": [{"_base_binding": {"key": "fixture"}}]}
        self.guest["source_chain"] = {}
        self.store.save(self.b)
        with patch.object(cli.shutil, "which", return_value="/tool"), patch.object(
            cli, "managed_environment", return_value={},
        ), patch.object(cli, "parse_configuration", return_value=config), patch.object(
            cli, "validate_platforms", return_value=config["platforms"],
        ), patch.object(cli, "podman_context", return_value=self.context["podman"]), patch.object(
            managed_owned, "capture", return_value={},
        ), patch.object(managed_owned, "transport", return_value=contextlib.nullcontext()), patch.object(
            self.store, "allocate",
        ) as allocate:
            with self.assertRaises(refs.PendingDependencyRefusal):
                cli.run(args, self.store)
        allocate.assert_not_called()

    def test_central_dispatch_used_for_checks_and_cleanup(self):
        with patch.object(managed_owned, "validate"), patch.object(
            backends, "assert_pending_unused", side_effect=AssertionError("legacy dispatch"),
        ), patch.object(backends, "command", return_value=""):
            with lock(self.store.root / ".storage-graph.lock"):
                self.backend.assert_disk_unused(self.builder, self.a_disk)
        with patch.object(managed_owned, "validate"), patch.object(
            self.backend, "remove_owned_domain",
        ), patch.object(backends, "assert_private_pending_unused", wraps=refs.assert_private_pending_unused) as pending, patch.object(
            backends, "command", return_value="",
        ):
            self.backend.destroy_owned_guest(self.builder)
        pending.assert_called_once()
        self.assertFalse(self.a_path.exists())

    def test_only_deterministic_pending_checkpoint_is_typed_not_rpc_or_uncertainty(self):
        checkpoint = "builder-domain-removed-pending-claims"
        with patch.object(backends, "assert_private_pending_unused", side_effect=refs.PendingDependencyRefusal("claim")), patch.object(
            backends, "command",
        ) as rpc:
            with self.assertRaises(cooperative_stop.SettledCreateFailure) as error:
                self.backend.assert_disk_unused(self.builder, self.a_disk, settled_checkpoint=checkpoint)
        rpc.assert_not_called()
        self.assertEqual(checkpoint, error.exception.checkpoint)
        for error in (RunError("uncertain RPC"), OSError("journal write failed")):
            with patch.object(backends, "assert_private_pending_unused"), patch.object(
                backends, "command", side_effect=error,
            ):
                with self.assertRaises(type(error)) as raised:
                    self.backend.assert_disk_unused(self.builder, self.a_disk, settled_checkpoint=checkpoint)
            self.assertNotIsInstance(raised.exception, cooperative_stop.SettledCreateFailure)

    def test_relevant_dependency_still_refuses_deletion_after_a_failed_seal(self):
        self.guest["source_chain"]["members"][0]["path"] = self.a_disk["path"]
        self.store.save(self.b)
        worker = {"pid": 9999, "start": "1", "boot": "fixture"}
        operation_id = str(uuid.uuid4())
        self.run.update(workers=[worker], operations=[{"id": operation_id, "action": "create", "worker": worker}])
        self.store.save(self.run)
        with patch.object(admission, "registered_current", return_value=worker):
            cooperative_stop.seal_failed_create(
                self.store, self.run["id"], operation_id,
                cooperative_stop.SettledCreateFailure(self.run["id"], "builder-domain-removed-pending-claims"),
            )
        self.assertEqual("FAILED", self.store.load(self.run["id"])["operations"][0]["outcome"])
        with patch.object(managed_owned, "validate"):
            with self.assertRaises(refs.PendingDependencyRefusal):
                self.check()
        self.assertTrue(self.a_path.exists())

    def test_builder_checkpoint_is_after_durable_domain_removed_before_image_helpers(self):
        for fault in ("pending", "journal", "rpc"):
            self.run["network"] = {"domain_ownership": {"domains": []}}
            self.run["guests"] = []
            self.store.save(self.run)
            backend = backends.Backend(self.store, self.run)
            backend.storage = self.storage
            save = backend.save
            def save_boundary():
                if fault == "journal" and self.run["guests"][-1]["base_build"]["phase"] == "domain-removed":
                    raise OSError("domain-removed journal write failed")
                save()
            def create(builder, platform, index):
                builder["disks"] = [self.a_disk]
            with patch.object(refs, "command", side_effect=AssertionError("no image queries")), patch.object(
                backends.base_cache.BaseCache, "acquire", return_value=contextlib.nullcontext(),
            ), patch.object(backends.base_cache.BaseCache, "lookup", return_value=None), patch.object(
                cooperative_stop, "check_create_stop",
            ), patch.object(backend, "create_domain", side_effect=create), patch.object(
                backend, "owned_domain", return_value=object(),
            ), patch.object(
                backend, "remove_owned_domain", side_effect=RunError("uncertain RPC") if fault == "rpc" else None,
            ), patch.object(backend, "save", side_effect=save_boundary), patch.object(
                backends, "command", side_effect=lambda argv: "shut off" if argv[-2] == "domstate" else "",
            ), patch.object(backends, "assert_private_pending_unused", side_effect=refs.PendingDependencyRefusal("claim")) as pending, patch.object(
                backend, "disk_command",
            ) as image:
                with self.assertRaises(RunError if fault != "journal" else OSError) as raised:
                    backend.cached_platform({"_base_binding": {"key": "fixture"}, "install_timeout": 1}, 0)
            image.assert_not_called()
            self.assertEqual(fault == "pending", isinstance(raised.exception, cooperative_stop.SettledCreateFailure))
            if fault == "pending":
                self.assertEqual("domain-removed", self.store.load(self.run["id"])["guests"][-1]["base_build"]["phase"])
                pending.assert_called_once()
            else:
                pending.assert_not_called()
