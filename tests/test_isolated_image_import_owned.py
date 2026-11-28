"""Original image_path shape with prospective imports; no native commands."""

import contextlib
import copy
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isolated_runs import admission, backends, base_cache, cli, discovery, guest_control, managed_owned, storage_references as refs
from isolated_runs.state import RunError, Store, lock
from isolated_runs.storage import Storage, STORAGE


class ImportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "prepared-rocky9.qcow2"
        self.source.write_bytes(b"mock prepared qcow2")
        self.source.chmod(0o600)
        storage = self.root / "storage"
        storage.mkdir(mode=0o755)
        self.storage = Storage(storage)
        self.store = Store(self.root / "state")
        self.platform = {
            "name": "instance-idarsi-patroni", "image_path": str(self.source),
            "ssh_user": "molecule", "memory_mb": 4096, "vcpus": 2,
        }
        self.context = {"libvirt": "qemu:///system", "podman": {}}
        self.binding = {
            "protocol": managed_owned.PROTOCOL, "endpoint": {}, "view": {},
            "supervisor": {"pid": 9999, "start": "1"},
            "daemon_host_uuid": "00000000-0000-4000-8000-000000000001",
        }
        header = patch.object(refs, "image_chain", side_effect=self.chain)
        header.start()
        self.addCleanup(header.stop)
        self.headers = {}
        header = patch.object(
            managed_owned, "import_header",
            side_effect=lambda path: {"filename": str(path), "format": "qcow2", **self.headers.get(str(path), {})},
        )
        self.header_probe = header.start()
        self.addCleanup(header.stop)

    @staticmethod
    def chain(path, *, before_start=False):
        return {
            "version": 1, "complete": True, "provenance": "qemu-img-before-start",
            "members": [refs.member(Path(path), "qcow2")],
        }

    def qualify(self):
        return managed_owned.qualify_imports(self.binding, [self.platform], self.storage)

    def generation(self):
        data = self.store.allocate(
            "kvm", self.context, lambda: [], self.root, "fixture",
            managed_cache_owned=self.qualify(),
        )
        data.update(mode="supervised", status="running", mutation_protocol="sealed-v1",
                    admission_protocol=admission.PROTOCOL, operations=[])
        self.store.save(data)
        return data

    def launch_to_allocation(self):
        class Allocated(RunError):
            pass
        real_allocate = self.store.allocate
        captured = []
        def allocate(backend, context, discover, role, scenario, **kwargs):
            captured.append(real_allocate(backend, context, lambda: [], role, scenario, **kwargs))
            raise Allocated("fixture stops after allocation")
        real_storage = Storage
        def storage(root=STORAGE):
            return self.storage if root == STORAGE else real_storage(root)
        args = type("Args", (), {"role": str(self.root), "scenario": "kvm-rocky9-patroni-config", "backend": "kvm"})()
        with patch.object(cli.shutil, "which", return_value="/tool"), patch.object(
            cli, "managed_environment", return_value={},
        ), patch.object(cli, "parse_configuration", return_value={"platforms": [self.platform]}), patch.object(
            cli, "podman_context", return_value={},
        ), patch.object(managed_owned, "capture", return_value=self.binding), patch.object(
            managed_owned, "transport", return_value=contextlib.nullcontext(),
        ), patch.object(
            # Retained borrowed-import protocol fixtures, not the NEW copied
            # allocation contract (covered by test_isolated_image_import).
            managed_owned, "resolve_imports",
            side_effect=lambda binding, platforms, raw, storage: managed_owned.qualify_imports(
                binding, platforms, storage, raw_paths=raw,
            ),
        ), patch("isolated_runs.storage.Storage", side_effect=storage), patch.object(
            self.store, "allocate", side_effect=allocate,
        ) as allocator, patch.object(base_cache.BaseCache, "lookup", side_effect=AssertionError("imports are not cache bases")):
            try:
                cli.run(args, self.store)
            except Allocated:
                pass
        return captured, allocator.call_count

    def test_borrowed_import_protocol_shape_remains_compatible(self):
        original = copy.deepcopy(self.platform)
        captured, count = self.launch_to_allocation()
        self.assertEqual(1, count)
        binding = captured[0][managed_owned.KEY]
        self.assertEqual(managed_owned.IMPORT_PROTOCOL, binding["protocol"])
        self.assertEqual(str(self.source), binding["imports"][self.platform["name"]]["path"])
        self.assertNotIn("_base_binding", self.platform)
        self.assertNotIn("_base_image_mode", self.platform)
        self.assertEqual(original, self.platform)
        self.assertNotEqual(managed_owned.PROTOCOL, managed_owned.IMPORT_PROTOCOL)

    def test_bad_source_refuses_before_allocation(self):
        with patch.object(managed_owned, "import_header", side_effect=RunError("source header unavailable")):
            with patch.object(self.store, "allocate") as allocate:
                with self.assertRaisesRegex(RunError, "source header unavailable"):
                    self.launch_to_allocation()
            allocate.assert_not_called()
        self.source.chmod(0o666)
        with self.assertRaisesRegex(RunError, "trusted"):
            self.qualify()

    def test_group_writable_intermediate_ancestor_refuses_head_and_backing(self):
        shared = self.root / "shared"
        shared.mkdir()
        shared.chmod(0o770)  # Even the publisher's own group is not trusted here.
        private = shared / "private"
        private.mkdir(mode=0o700)
        source = private / "rocky9.qcow2"
        source.write_bytes(b"mock header")
        source.chmod(0o600)
        original = self.platform
        self.platform = dict(original, image_path=str(source))
        with self.assertRaisesRegex(RunError, "ancestry"):
            self.launch_to_allocation()
        self.platform = original
        self.headers[str(self.source)] = {"backing-filename": str(source)}
        try:
            with self.assertRaisesRegex(RunError, "ancestry"):
                self.launch_to_allocation()
        finally:
            self.headers.clear()
        shared.chmod(0o700)
        self.qualify()
        data = self.generation()
        # The same full-ancestry guard runs during source revalidation.
        self.root.chmod(0o770)
        with patch.object(managed_owned, "validate"):
            with self.assertRaisesRegex(RunError, "ancestry"):
                managed_owned.verify_import(data, self.platform, self.storage)

    def test_source_mutation_or_replacement_refuses_revalidation(self):
        data = self.generation()
        with patch.object(managed_owned, "validate"):
            self.assertEqual(self.chain(self.source), managed_owned.verify_import(data, self.platform, self.storage))
            self.source.write_bytes(b"changed source")
            with self.assertRaisesRegex(RunError, "changed since allocation"):
                managed_owned.verify_import(data, self.platform, self.storage)
        data = self.generation()
        self.source.rename(self.root / "original-pinned")
        self.source.write_bytes(b"changed source")
        self.source.chmod(0o600)
        with patch.object(managed_owned, "validate"):
            with self.assertRaisesRegex(RunError, "changed since allocation"):
                managed_owned.verify_import(data, self.platform, self.storage)

    def test_original_head_alias_is_not_erased_by_normalization(self):
        alias = self.root / "head-alias.qcow2"
        alias.symlink_to(self.source)
        self.platform = dict(self.platform, image_path=str(alias))
        with patch.object(self.store, "allocate") as allocate:
            with self.assertRaisesRegex(RunError, "non-symlink"):
                self.launch_to_allocation()
        allocate.assert_not_called()
        self.header_probe.assert_not_called()

    def test_raw_backing_alias_absolute_relative_and_midchain_refuse_before_allocation(self):
        base = self.root / "base.qcow2"
        mid = self.root / "mid.qcow2"
        for path in (base, mid):
            path.touch(mode=0o600)
        shared = self.root / "shared"
        shared.mkdir(mode=0o700)
        alias = shared / "alias.qcow2"
        alias.symlink_to(base)
        for writable in (False, True):
            shared.chmod(0o777 if writable else 0o700)
            for relative in (False, True):
                edge = "shared/alias.qcow2" if relative else str(alias)
                for midchain in (False, True):
                    self.header_probe.reset_mock()
                    self.headers.clear()
                    if midchain:
                        self.headers[str(self.source)] = {"backing-filename": "mid.qcow2"}
                    self.headers[str(mid if midchain else self.source)] = {
                        "backing-filename": edge, "full-backing-filename": str(base),
                    }
                    with self.subTest(writable=writable, relative=relative, midchain=midchain), patch.object(
                        self.store, "allocate",
                    ) as allocate:
                        with self.assertRaises(RunError):
                            self.launch_to_allocation()
                    allocate.assert_not_called()
                    self.assertEqual(
                        [self.source, mid] if midchain else [self.source],
                        [call.args[0] for call in self.header_probe.call_args_list],
                    )
        shared.chmod(0o700)

    def test_protected_relative_absolute_edges_and_two_heads_pass(self):
        base, mid = self.root / "base.qcow2", self.root / "mid.qcow2"
        nested = self.root / "nested"
        nested.mkdir(mode=0o700)
        head = nested / "head.qcow2"
        for path in (base, mid, head):
            path.touch(mode=0o600)
        self.headers.update({
            str(self.source): {"backing-filename": "mid.qcow2"},
            str(head): {"backing-filename": "../mid.qcow2"},
            str(mid): {"backing-filename": str(base)},
        })
        binding = managed_owned.qualify_imports(
            self.binding, [self.platform, dict(self.platform, name="second", image_path=str(head))], self.storage,
        )
        edges = binding["imports"]["second"]["raw_edges"]
        self.assertEqual("protected-local-raw-edges-v1", edges["protocol"])
        self.assertEqual([str(head), "../mid.qcow2", str(base)], [edge["raw"] for edge in edges["members"]])
        with patch.object(managed_owned, "validate"):
            managed_owned.verify_import({managed_owned.KEY: binding}, self.platform, self.storage)

    def test_raw_edge_change_with_same_canonical_target_refuses_revalidation(self):
        base = self.root / "base.qcow2"
        base.touch(mode=0o600)
        self.headers[str(self.source)] = {"backing-filename": "base.qcow2"}
        data = self.generation()
        self.headers[str(self.source)] = {"backing-filename": "./base.qcow2"}
        with patch.object(managed_owned, "validate"):
            with self.assertRaisesRegex(RunError, "changed since allocation"):
                managed_owned.verify_import(data, self.platform, self.storage)

    def test_ambiguous_head_missing_raw_edge_and_chain_cycle_refuse(self):
        for header in (
            {"filename": str(self.root / "another-head")},
            {"full-backing-filename": str(self.source)},
            {"backing-filename": str(self.source)},
        ):
            self.headers[str(self.source)] = header
            with self.subTest(header=header):
                with self.assertRaises(RunError):
                    self.launch_to_allocation()
        self.headers.clear()
        with patch.object(managed_owned, "import_header", return_value=[{"filename": str(self.source)}]):
            with self.assertRaisesRegex(RunError, "head identity"):
                self.launch_to_allocation()

    def test_changed_source_blocks_overlay_publication(self):
        data = self.generation()
        backend = backends.Backend(self.store, data)
        backend.storage = self.storage
        guest = {"id": str(uuid.uuid4()), "name": "itr-" + uuid.uuid4().hex}
        self.source.write_bytes(b"changed")
        with patch.object(managed_owned, "validate"), patch.object(
            backend, "owned_domain", return_value=None,
        ), patch.object(Storage, "publish") as publish:
            with self.assertRaisesRegex(RunError, "changed since allocation"):
                backend.create_domain(guest, self.platform, 0)
        publish.assert_not_called()

    def test_changed_source_after_customize_blocks_domain_start(self):
        data = self.generation()
        data["network"] = {"name": "itr-" + uuid.uuid4().hex[:24]}
        backend = backends.Backend(self.store, data)
        backend.storage = self.storage
        key = backend.directory / "kvm_ed25519"
        key.write_text("fixture, not a key")
        overlay = self.storage.root / ("itr-" + uuid.uuid4().hex + ".qcow2")
        overlay.touch()
        info = overlay.stat()
        disk = {"path": str(overlay), "device": info.st_dev, "inode": info.st_ino,
                "name": "root", "serial": "itr-root"}
        guest = {"id": str(uuid.uuid4()), "name": "itr-" + uuid.uuid4().hex,
                 "logical": self.platform["name"], "disks": [disk]}
        platform = dict(self.platform, install_timeout=60)
        def disk_command(record, argv, **kwargs):
            if argv[0] == "virt-customize":
                self.source.write_bytes(b"source changed after the customization helper returned")
        def command(argv, **kwargs):
            self.assertEqual("qemu-img", argv[0], "must not reach domain mutation")
            return json.dumps({"format": "qcow2"})
        with patch.object(managed_owned, "validate"), patch.object(
            backend, "disk_command", side_effect=disk_command,
        ), patch.object(backend, "verify_disk", return_value=info), patch.object(backends, "command", side_effect=command):
            with self.assertRaisesRegex(RunError, "changed since allocation"):
                backend.provision_domain(guest, platform, 0)

    def test_legacy_image_journal_is_not_adopted_and_direct_normalization_is_unchanged(self):
        data = self.store.allocate("kvm", self.context, lambda: [], self.root, "legacy")
        before = self.store.load(data["id"])
        with self.assertRaisesRegex(RunError, "absent"):
            managed_owned.verify_import(data, self.platform, self.storage)
        self.assertEqual(before, self.store.load(data["id"]))
        normalized, = backends.validate_platforms("kvm", [self.platform], self.root, cache_mode="off")
        self.assertNotIn("_base_binding", normalized)
        self.assertNotIn("_base_image_mode", normalized)
        self.assertFalse(managed_owned.is_import(data, normalized))

    def test_fresh_import_private_pending_ignores_only_disjoint_stale_claims(self):
        data = self.generation()
        disk = {"path": str(self.storage.root / ("itr-" + uuid.uuid4().hex + ".qcow2")),
                "name": "root", "serial": "itr-root"}
        guest = {"id": str(uuid.uuid4()), "name": "itr-" + uuid.uuid4().hex, "disk": None, "disks": [disk]}
        data["guests"] = [guest]
        with self.storage.publish(disk, lambda: self.store.save(data), owner_id=data["id"]):
            pass
        peer = self.store.allocate("kvm", self.context, lambda: [], self.root, "older")
        old_chain = self.chain(self.source)
        old_chain["members"][0]["device"] = 9999
        peer["guests"] = [{"source_chain": old_chain}]
        self.store.save(peer)
        with lock(self.store.root / ".storage-graph.lock"), patch.object(managed_owned, "validate"):
            # Generic/legacy proof remains deliberately stricter even when
            # this foreign stale claim is disjoint from the private candidate.
            with self.assertRaisesRegex(RunError, "inode or canonical path changed"):
                refs.assert_pending_unused(self.store, self.context, data["id"], disk)
            backend = backends.Backend(self.store, data)
            backend.storage = self.storage
            with patch.object(backends, "command", return_value=""):
                backend.assert_disk_unused(guest, disk)
            peer["guests"][0]["source_chain"]["members"][0]["path"] = disk["path"]
            self.store.save(peer)
            with self.assertRaises(refs.PendingDependencyRefusal):
                refs.assert_private_pending_unused(
                    self.store, self.context, data["id"], guest["id"], disk, self.storage,
                )
        data.pop(managed_owned.KEY)
        self.store.save(data)
        with self.assertRaisesRegex(RunError, "capability"):
            refs.assert_private_pending_unused(self.store, self.context, data["id"], guest["id"], disk, self.storage)

    def test_bad_recorded_import_structure_and_exported_private_source_refuse(self):
        binding = self.qualify()
        broken = copy.deepcopy(binding["imports"])
        broken[self.platform["name"]]["metadata"][0][1] += 1
        with self.assertRaises(RunError):
            managed_owned.validate_import_records(broken)
        private = self.storage.root / ("itr-" + uuid.uuid4().hex + ".qcow2")
        private.touch()
        with self.assertRaisesRegex(RunError, "export private"):
            managed_owned.qualify_imports(self.binding, [dict(self.platform, image_path=str(private))], self.storage)

    def test_import_family_uses_same_fixed_transport_and_dead_supervisor_refuses(self):
        binding = self.qualify()
        process = {"pid": 9999, "start": "1", "parent": 1, "uid": os.getuid()}
        caps = '<capabilities><host><uuid>' + self.binding["daemon_host_uuid"] + '</uuid></host><guest/></capabilities>'
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            self.assertEqual(["--connect", managed_owned.URI], argv[1:3])
            return type("Result", (), {"returncode": 0, "stdout": caps if argv[-1] == "capabilities" else "", "stderr": ""})()
        with patch.object(managed_owned, "socket_binding", return_value={}), patch.object(
            managed_owned, "self_view", return_value={},
        ), patch.object(os, "pidfd_open", return_value=9), patch.object(os, "close"), patch(
            "select.select", return_value=([], [], []),
        ), patch.object(managed_owned.processes, "process", return_value=process), patch.object(
            discovery.subprocess, "run", side_effect=run,
        ):
            with managed_owned.transport(binding, self.storage):
                discovery.command(discovery.VIRSH + ["list", "--all", "--uuid"])
                discovery.command(["virt-install", "--connect", "qemu:///system", "--print-xml"])
            with patch("select.select", return_value=([9], [], [])):
                with self.assertRaisesRegex(RunError, "supervisor exited"):
                    with managed_owned.transport(binding, self.storage):
                        self.fail("dead supervisor must not enter transport")
        self.assertTrue(calls)

    def test_guest_start_revalidates_import_source_before_power_rpc(self):
        data = self.generation()
        guest = {"id": str(uuid.uuid4()), "logical": self.platform["name"]}
        data.update(guests=[guest], config={"platforms": [self.platform]})
        worker = {"pid": 9999, "start": "1", "boot": "fixture"}
        args = type("Args", (), {"action": "guest-start", "guest": self.platform["name"]})()
        operation = guest_control.intent(args, guest, worker)
        self.source.write_bytes(b"changed since allocation")
        with patch.object(managed_owned, "transport", return_value=contextlib.nullcontext()), patch.object(
            managed_owned, "validate",
        ), patch.object(guest_control, "inspect_domain", return_value="shut-off"), patch.object(
            guest_control, "assert_exclusive",
        ), patch.object(guest_control, "command") as command:
            with self.assertRaisesRegex(RunError, "changed since allocation"):
                guest_control.execute(self.store, data, operation)
        command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
