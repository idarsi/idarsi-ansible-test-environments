"""Mocked one-run operator settlement: no libvirt, retained state, or native workers."""

import base64
import copy
from contextlib import contextmanager
import io
import json
import os
import stat
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isolated_runs import admission, operator_tail as tail, storage_references as refs
from isolated_runs.state import RunError, Store, atomic_json
from isolated_runs.storage import Storage
from isolated_runs.discovery import VIRSH


class SettlementTests(unittest.TestCase):
    def setUp(self):
        # Public fixtures are synthetic. Production has no target globals and
        # accepts only the separately approved, private digest-pinned profile.
        self.synthetic = {
            "version": 1, "profile": tail.PROFILE,
            "run": "11111111-1111-4111-8111-111111111111",
            "create": "22222222-2222-4222-8222-222222222222",
            "destroy": "33333333-3333-4333-8333-333333333333",
            "boot": "44444444-4444-4444-8444-444444444444",
            "domain": "55555555-5555-4555-8555-555555555555",
            "domain_name": "itr-" + "a" * 32,
            "network": "66666666-6666-4666-8666-666666666666",
            "network_name": "itr-666666666666466686666666",
            "uid": os.getuid(),
        }
        for key in ("run", "create", "destroy", "boot", "domain", "domain_name", "network", "network_name"):
            p = patch.object(tail, key.upper(), self.synthetic[key], create=True)
            p.start()
            self.addCleanup(p.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = Store(self.root / "state")
        self.directory = self.store.root / tail.RUN
        self.directory.mkdir(mode=0o700)
        storage_root = self.root / "storage"
        storage_root.mkdir(mode=0o700)
        self.storage = Storage(storage_root)
        self.disk = {"path": str(storage_root / ("itr-" + "b" * 32 + ".qcow2")),
                     "name": "root", "serial": "itr-root"}
        workers = [{"pid": 9000000 + i, "start": str(10000 + i), "boot": tail.BOOT} for i in range(5)]
        self.data = {
            "version": 1, "id": tail.RUN, "uid": os.getuid(), "backend": "kvm",
            "mode": "supervised", "status": "cleaning", "context": {"libvirt": "qemu:///system", "podman": {}},
            "mutation_protocol": "sealed-v1", "admission_protocol": admission.PROTOCOL,
            "workers": workers, "operations": [
                {"id": tail.CREATE, "action": "create", "completion": tail.CREATE, "worker": workers[2]},
                {"id": tail.DESTROY, "action": "destroy", "worker": workers[4]},
            ],
            "network": {"id": tail.NETWORK, "name": tail.NETWORK_NAME},
            "subnet": "10.14.22.0/24", "guests": [{
                "id": tail.DOMAIN, "name": tail.DOMAIN_NAME, "disk": None, "disks": [self.disk],
            }],
        }
        with self.storage.publish(self.disk, lambda: self.store.save(self.data), owner_id=tail.RUN):
            pass
        self.chain = {"version": 1, "complete": True, "provenance": "qemu-img-before-start",
                      "members": [refs.member(Path(self.disk["path"]), "qcow2")]}
        self.disk["image_chain"] = copy.deepcopy(self.chain)
        self.store.save(self.data)
        atomic_json(self.directory / "admission.json", {"version": 1, "id": tail.RUN, "state": "closed"})
        for path in (self.store.root / ".allocator.lock", self.store.root / ".storage-graph.lock",
                     self.directory / ".supervisor.lock", self.directory / ".resources.lock"):
            path.touch(mode=0o600)
        for name, value in (("UID", os.getuid()), ("DISK", self.disk["path"]),
                            ("DISK_ID", (self.disk["device"], self.disk["inode"]))):
            p = patch.object(tail, name, value, create=True)
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(refs, "image_chain", side_effect=lambda *a, **kw: copy.deepcopy(self.chain))
        p.start()
        self.addCleanup(p.stop)
        self.synthetic.update(disk=self.disk["path"], device=self.disk["device"], inode=self.disk["inode"])
        for name, value in (("STORAGE", self.storage.root), ("APPROVED_PROFILE_SHA256", tail.digest(self.synthetic))):
            p = patch.object(tail, name, value)
            p.start()
            self.addCleanup(p.stop)
        atomic_json(self.store.root / tail.AUTHORIZATION, self.synthetic)
        token = tail._authorization.set(tail.load_authorization(self.store))
        self.addCleanup(tail._authorization.reset, token)
        self.data, self.sha = tail.journal(self.store)
        self.original = (self.directory / "manifest.json").read_bytes()
        self.endpoint = Mock(binding={"socket": "fixture", "view": "fixture"}, host="fixture-host")

    def qualify(self):
        with patch.object(tail, "quiescent", return_value=[]), patch.object(tail, "observe", return_value="stable"):
            return tail.qualify(self.store, self.data, self.sha, self.endpoint, self.storage)

    def test_plan_binds_exact_snapshot_and_does_not_change_journal(self):
        plan = self.qualify()
        self.assertEqual(self.original, base64.b64decode(plan["original_manifest_base64"]))
        self.assertEqual(tail.PROFILE, plan["profile"])
        self.assertEqual(self.sha, plan["original_manifest_sha256"])
        self.assertEqual(self.original, (self.directory / "manifest.json").read_bytes())
        self.assertFalse((self.directory / tail.INTENT).exists())
        self.assertEqual(tail.digest(self.synthetic), plan["private_authorization_sha256"])

    def test_modified_private_profile_cannot_be_approved_by_plan_consent(self):
        modified = dict(self.synthetic, run="77777777-7777-4777-8777-777777777777")
        atomic_json(self.store.root / tail.AUTHORIZATION, modified)
        with patch.object(tail.Store, "open_existing", return_value=self.store), patch.object(
            tail, "_run",
        ) as apply:
            with self.assertRaisesRegex(RunError, "not_approved"):
                tail.run("apply", plan_sha=tail.digest(modified), accept_profile=tail.PROFILE)
        apply.assert_not_called()  # No target directory/path or endpoint use.

    def test_private_profile_schema_paths_and_permissions_refuse(self):
        malformed = [
            dict(self.synthetic, extra="unreviewed"),
            dict(self.synthetic, version=True),
            dict(self.synthetic, disk="/unreviewed/arbitrary-target.qcow2"),
            dict(self.synthetic, inode=True),
            dict(self.synthetic, uid=-1),
            dict(self.synthetic, network_name="unexpected"),
        ]
        for profile in malformed:
            atomic_json(self.store.root / tail.AUTHORIZATION, profile)
            # Even independently pinned synthetic malformed data must not bypass
            # lexical/closed-schema guards. Production has no pin override CLI.
            with self.subTest(profile=profile), patch.object(
                tail, "APPROVED_PROFILE_SHA256", tail.digest(profile),
            ):
                with self.assertRaises(RunError):
                    tail.load_authorization(self.store)
        atomic_json(self.store.root / tail.AUTHORIZATION, self.synthetic)
        (self.store.root / tail.AUTHORIZATION).chmod(0o644)
        with self.assertRaisesRegex(RunError, "Unsafe existing regular file"):
            tail.load_authorization(self.store)

    def test_private_profile_duplicate_keys_refuse(self):
        path = self.store.root / tail.AUTHORIZATION
        path.write_text('{"version":1,"version":1}\n')
        with self.assertRaisesRegex(RunError, "Duplicate JSON key"):
            tail.load_authorization(self.store)

    def test_private_profile_uid_is_manifest_executing_owner_not_reported_foreign_uid(self):
        self.assertEqual(self.data["uid"], tail.load_authorization(self.store).uid)
        self.assertEqual(os.getuid(), self.data["uid"])
        wrong = dict(self.synthetic, uid=os.getuid() + 1)
        atomic_json(self.store.root / tail.AUTHORIZATION, wrong)
        # Even a pinned positive foreign UID must not be mistaken for the
        # helper/manifest owner when constructing the private handoff profile.
        with patch.object(tail, "APPROVED_PROFILE_SHA256", tail.digest(wrong)):
            with self.assertRaisesRegex(RunError, "target_invalid"):
                tail.load_authorization(self.store)

    def test_identity_replacement_and_hardlink_refuse(self):
        source = Path(self.disk["path"])
        source.rename(self.root / "original-inode")
        source.touch(mode=0o600)
        with self.assertRaisesRegex(RunError, "inode changed"):
            self.qualify()
        source.unlink()
        (self.root / "original-inode").rename(source)
        os.link(source, self.root / "extra-link")
        with self.assertRaisesRegex(RunError, "hardlinks"):
            self.qualify()

    def test_concurrent_admission_or_journal_change_refuses(self):
        atomic_json(self.directory / "admission.json", {"version": 1, "id": tail.RUN, "state": "open"})
        with self.assertRaisesRegex(RunError, "not_closed"):
            self.qualify()
        atomic_json(self.directory / "admission.json", {"version": 1, "id": tail.RUN, "state": "closed"})
        self.data["unexpected"] = True
        self.store.save(self.data)
        with self.assertRaisesRegex(RunError, "journal_changed"):
            self.qualify()

    def test_structural_pending_disjoint_old_identity_but_overlap_or_malformed_denies(self):
        peer = self.store.allocate("kvm", self.data["context"], lambda: [], self.root, "fixture")
        peer["guests"] = [{"source_chain": {
            "version": 1, "complete": True, "provenance": "qemu-img-before-start",
            "members": [{"path": "/unrelated/missing-old-base.qcow2", "device": 9999, "inode": 123456789, "format": "qcow2"}],
        }}]
        self.store.save(peer)
        before = (self.store.directory(peer["id"]) / "manifest.json").read_bytes()
        tail.pending(self.store, self.data, self.disk)
        self.assertEqual(before, (self.store.directory(peer["id"]) / "manifest.json").read_bytes())
        claim = peer["guests"][0]["source_chain"]["members"][0]
        claim["path"] = self.disk["path"]
        self.store.save(peer)
        with self.assertRaisesRegex(RunError, "pending_overlap"):
            tail.pending(self.store, self.data, self.disk)
        claim.update(path="/unrelated/base", device=self.disk["device"], inode=self.disk["inode"])
        self.store.save(peer)
        with self.assertRaisesRegex(RunError, "pending_overlap"):
            tail.pending(self.store, self.data, self.disk)
        claim["device"] = "unknown"
        self.store.save(peer)
        with self.assertRaises(RunError):
            tail.pending(self.store, self.data, self.disk)

    def observation(self, *, changed=False, domain=False):
        root = tail.expected_network(self.data)
        if changed:
            root.find("ip").set("address", "10.14.22.42")
        result = [("network", tail.NETWORK, False, ET.tostring(root, encoding="unicode"))]
        if domain:
            result.append(("domain", tail.DOMAIN, False,
                           '<domain><name>' + tail.DOMAIN_NAME + '</name></domain>'))
        return result

    def test_network_drift_persistent_refusal_domain_presence_and_explicit_foreign_refs(self):
        with patch.object(tail.owned, "endpoint_observations", return_value=self.observation(changed=True)):
            with self.assertRaisesRegex(RunError, "network_xml_changed"):
                tail.observe(self.store, self.data, self.endpoint)
        with patch.object(tail.owned, "endpoint_observations", side_effect=RunError("active and transient")):
            with self.assertRaisesRegex(RunError, "transient"):
                tail.observe(self.store, self.data, self.endpoint)
        with patch.object(tail.owned, "endpoint_observations", return_value=self.observation(domain=True)):
            with self.assertRaisesRegex(RunError, "domain_still_present"):
                tail.observe(self.store, self.data, self.endpoint)
        observations = self.observation()
        observations.append(("domain", "unrelated", False, '<domain><name>peer</name></domain>'))
        with patch.object(tail.owned, "endpoint_observations", return_value=observations), patch.object(
            refs, "xml_evidence", return_value=[{"refs": [Path(self.disk["path"])], "chain": []}],
        ):
            with self.assertRaisesRegex(RunError, "referenced"):
                tail.observe(self.store, self.data, self.endpoint)

    def test_source_chain_change_refuses(self):
        self.chain["members"][0]["format"] = "raw"
        with self.assertRaisesRegex(RunError, "chain_changed"):
            self.qualify()

    def test_proc_leaderless_session_pid_reuse_and_ambiguous_client_refuse(self):
        own = {"pid": os.getpid(), "uid": os.getuid(), "session": os.getsid(0), "start": "self",
               "zombie": False, "argv": ["fixture"], "uids": [os.getuid()] * 4}
        cases = [
            dict(own, pid=12345, session=self.data["workers"][0]["pid"]),
            dict(own, pid=self.data["workers"][0]["pid"], start="reused"),
            dict(own, pid=12345, argv=["virsh", "list"]),
            dict(own, pid=12345, argv=["/usr/bin/qemu-system-x86_64", "-drive",
                                       "file=" + tail.DISK + ",format=qcow2"]),
            dict(own, pid=12345, argv=["storage-helper", "--disk=path=" + tail.DISK]),
        ]
        for other in cases:
            items = iter([own, other])
            def item(pid, *, require_absent=False):
                return None if require_absent else next(items)
            with self.subTest(other=other), patch.object(tail.recovery_system, "complete_proc_view"), patch.object(
                tail.processes, "boot_id", return_value=tail.BOOT,
            ), patch.object(tail.Path, "iterdir", return_value=[Path("/proc/12345")]), patch.object(
                tail, "proc_item", side_effect=item,
            ):
                with self.assertRaises(RunError):
                    tail.quiescent(self.data)
        with patch.object(tail.recovery_system, "complete_proc_view", side_effect=RunError("hidepid")):
            with self.assertRaisesRegex(RunError, "hidepid"):
                tail.quiescent(self.data)

    def test_recorded_pid_absence_check_precedes_foreign_uid_filter(self):
        pid = self.data["workers"][0]["pid"]
        # A successful open is enough to refuse. Even foreign or changing UID
        # status/cmdline must never be consulted and filtered to None here.
        with patch.object(tail.os, "open", return_value=17), patch.object(
            tail.os, "close",
        ) as close, patch.object(tail.os, "fdopen", side_effect=AssertionError("must not UID-filter")):
            with self.assertRaisesRegex(RunError, "pid_reused"):
                tail.proc_item(pid, require_absent=True)
        close.assert_called_once_with(17)

    def test_every_recorded_pid_checked_before_and_after_uid_filtered_scan(self):
        own = {"pid": os.getpid(), "uid": os.getuid(), "session": os.getsid(0), "start": "self",
               "zombie": False, "argv": ["fixture"], "uids": [os.getuid()] * 4}
        recorded = [worker["pid"] for worker in self.data["workers"]]
        checked = []
        scanned = []
        def entries():
            scanned.append(True)
            self.assertEqual(recorded, checked)
            # Simulate a process that the general scan filters as foreign UID.
            return [Path("/proc/" + str(recorded[-1]))]
        def item(pid, *, require_absent=False):
            if require_absent:
                checked.append(pid)
                # A credential transition/PID appearance after the first
                # pass cannot hide behind the owning-UID filter.
                if scanned and pid == recorded[-1]:
                    raise RunError("operator_tail_old_worker_present_or_pid_reused")
                return None
            return own if pid == os.getpid() else None
        with patch.object(tail.recovery_system, "complete_proc_view"), patch.object(
            tail.processes, "boot_id", return_value=tail.BOOT,
        ), patch.object(tail.Path, "iterdir", side_effect=entries), patch.object(
            tail, "proc_item", side_effect=item,
        ):
            with self.assertRaisesRegex(RunError, "pid_reused"):
                tail.quiescent(self.data)
        self.assertEqual(recorded + recorded, checked)

    def test_embedded_target_and_qemu_storage_clients_are_relevant(self):
        cases = [
            ["/usr/bin/qemu-system-x86_64", "-drive", "file=" + tail.DISK + ",format=qcow2"],
            ["/usr/bin/qemu-system-aarch64", "-nodefaults"],
            ["storage-helper", "--disk=path=" + tail.DISK + ",format=qcow2"],
            ["storage-helper", '{"driver":"file","filename":"' + tail.DISK + '"}'],
            ["storage-helper", "--network=network=" + tail.NETWORK_NAME],
            ["storage-helper", "--domain=" + tail.DOMAIN],
            ["qemu-nbd", "--connect=/dev/nbd0", "/elsewhere/source.qcow2"],
            ["qemu-io", "-r", "/elsewhere/source.qcow2"],
            ["virt-resize", "/elsewhere/source", "/elsewhere/target"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                self.assertTrue(tail.relevant_client(argv))
        self.assertFalse(tail.relevant_client(["ordinary-unrelated-process", "--idle"]))

    def test_pool_volume_sources_refuse_before_any_implicit_resolver_query(self):
        cases = [
            '<source pool="default" volume="disk"/>',
            '<source volume="disk"/>',
            '<source file="/safe/head"/><backingStore><source pool="other" volume="base"/></backingStore>',
        ]
        for source in cases:
            observations = self.observation()
            observations.append((
                "domain", "unrelated", False,
                '<domain><name>peer</name><devices><disk>' + source + '</disk></devices></domain>',
            ))
            with self.subTest(source=source), patch.object(
                tail.owned, "endpoint_observations", return_value=observations,
            ), patch.object(refs, "command", side_effect=AssertionError("implicit endpoint query")) as fallback, patch.object(
                refs, "xml_evidence", side_effect=AssertionError("resolver entered"),
            ) as resolver:
                with self.assertRaisesRegex(RunError, "unsupported_storage_source"):
                    tail.observe(self.store, self.data, self.endpoint)
            fallback.assert_not_called()
            resolver.assert_not_called()

    def test_transitive_comparison_source_change_invalidates_plan_before_mutation(self):
        controller = self.root / "controller"
        controller.mkdir()
        (controller / "operator_tail.py").write_text("# mocked current controller\n")
        transitive = controller / "direct_network_tail_plan.py"
        transitive.write_text("def canonical_bytes(value): return b'first'\n")
        with patch.object(tail, "__file__", str(controller / "operator_tail.py")):
            plan = self.qualify()
            self.assertIn("direct_network_tail_plan.py", plan["current_controller_source_sha256"])
            transitive.write_text("def canonical_bytes(value): return b'changed'\n")
            changed = self.qualify()
            self.assertNotEqual(plan["current_controller_source_sha256"], changed["current_controller_source_sha256"])
            self.assertNotEqual(tail.digest(plan), tail.digest(changed))
            with patch.object(tail, "quiescent", return_value=[]), patch.object(tail, "observe", return_value="stable"), patch.object(
                tail, "atomic_json",
            ) as write, patch.object(tail.os, "unlink") as unlink:
                with self.assertRaisesRegex(RunError, "plan_changed"):
                    tail.mutate(self.store, self.data, self.sha, plan, self.endpoint, self.storage, [])
            write.assert_not_called()
            unlink.assert_not_called()

    def test_proc_malformed_or_permission_refuses(self):
        with patch.object(tail.os, "open", side_effect=PermissionError("proc denied")):
            with self.assertRaises(PermissionError):
                tail.proc_item(12345)

    def portal_fixture(self):
        uid = os.getuid()
        child = {
            "pid": 45000, "start": "50", "parent": 44000, "session": 45000, "group": 45000,
            "uid": 0, "uids": [uid, 0, 0, 0], "zombie": False, "proc_identity": [1, 101, 0],
            "argv": ["fusermount3", "-o", "rw,nosuid,nodev,fsname=portal,auto_unmount,subtype=portal",
                     "--", "/run/user/" + str(uid) + "/doc"],
        }
        parent = {
            "pid": 44000, "start": "49", "parent": 1, "session": 44000, "group": 44000,
            "uid": uid, "uids": [uid] * 4, "zombie": False, "proc_identity": [1, 102, uid],
            "argv": [tail.PORTAL_EXECUTABLE],
            "executable": {"path": tail.PORTAL_EXECUTABLE, "identity": [1, 103, 0, 0o100755, 4096, 1, 1]},
        }
        return child, parent

    @contextmanager
    def raw_portal_proc(self, child, parent, cmdline):
        """Mock proc files, not proc_item: exercise the actual byte parser."""
        items = {child["pid"]: child, parent["pid"]: parent}
        directories = {pid: 10 * index for index, pid in enumerate(items, start=1)}
        metadata, buffers = {}, {}
        for pid, item in items.items():
            fd = directories[pid]
            metadata[fd] = SimpleNamespace(
                st_dev=item["proc_identity"][0], st_ino=item["proc_identity"][1], st_uid=item["uid"],
            )
            fields = ["S", str(item["parent"]), str(item["group"]), str(item["session"])] + ["0"] * 15 + [item["start"]]
            buffers[fd + 1] = (str(pid) + " (fixture) " + " ".join(fields)).encode()
            buffers[fd + 2] = ("Uid:\t" + "\t".join(map(str, item["uids"])) + "\n").encode()
            buffers[fd + 3] = (
                cmdline if pid == child["pid"] else b"\0".join(arg.encode() for arg in item["argv"]) + b"\0"
            )
        def open_file(path, *args, dir_fd=None):
            if dir_fd is None:
                return directories[int(Path(path).name)]
            return dir_fd + {"stat": 1, "status": 2, "cmdline": 3}[path]
        with patch.object(tail.os, "open", side_effect=open_file), patch.object(
            tail.os, "fdopen", side_effect=lambda fd, *args: io.BytesIO(buffers[fd]),
        ), patch.object(tail.os, "fstat", side_effect=lambda fd: metadata[fd]), patch.object(
            tail.os, "stat", side_effect=lambda path, **kwargs: metadata[directories[int(Path(path).name)]],
        ), patch.object(tail.os, "close"), patch.object(
            tail, "portal_executable", return_value=parent["executable"],
        ) as executable, patch.object(tail.processes, "boot_id", return_value=tail.BOOT):
            yield executable, directories[parent["pid"]]

    def test_raw_nul_terminated_portal_cmdline_parses_and_classifies(self):
        child, parent = self.portal_fixture()
        raw = b"\0".join(arg.encode() for arg in child["argv"]) + b"\0"
        with self.raw_portal_proc(child, parent, raw) as (executable, parent_fd):
            parsed = tail.proc_item(child["pid"])
            self.assertEqual(child["argv"], parsed["argv"])
            evidence = tail.classify_portal(parsed, self.data)
            self.assertEqual(child["argv"], evidence["child"]["argv"])
        self.assertEqual([parent_fd, parent_fd], [call.args[0] for call in executable.call_args_list])

    def test_raw_cmdline_preserves_genuine_empty_argument_and_rejects_missing_terminator(self):
        child, parent = self.portal_fixture()
        raw = b"\0".join(arg.encode() for arg in child["argv"]) + b"\0"
        with self.raw_portal_proc(child, parent, raw + b"\0"):
            parsed = tail.proc_item(child["pid"])
            self.assertEqual([*child["argv"], ""], parsed["argv"])
            with self.assertRaisesRegex(RunError, "not_preexisting_portal"):
                tail.classify_portal(parsed, self.data)
        with self.raw_portal_proc(child, parent, raw[:-1]):
            with self.assertRaisesRegex(RunError, "missing_terminator"):
                tail.proc_item(child["pid"])

    def test_raw_ordinary_client_cmdline_keeps_embedded_target_detection(self):
        child, parent = self.portal_fixture()
        child.update(uid=os.getuid(), uids=[os.getuid()] * 4,
                     argv=["storage-helper", "file=" + tail.DISK + ",format=qcow2", ""])
        raw = b"\0".join(arg.encode() for arg in child["argv"]) + b"\0"
        with self.raw_portal_proc(child, parent, raw):
            parsed = tail.proc_item(child["pid"])
            self.assertEqual(child["argv"], parsed["argv"])
            self.assertEqual([os.getuid()] * 4, parsed["uids"])
            self.assertTrue(tail.relevant_client(parsed["argv"]))

    def test_preexisting_portal_shape_qualifies_without_child_executable_claim(self):
        child, parent = self.portal_fixture()
        with patch.object(tail.processes, "boot_id", return_value=tail.BOOT), patch.object(
            tail, "proc_item", side_effect=[parent, child, parent],
        ) as read:
            evidence = tail.classify_portal(child, self.data)
        self.assertEqual(child, evidence["child"])
        self.assertEqual(parent, evidence["parent"])
        self.assertFalse(evidence["child_executable_authenticated"])
        self.assertEqual(
            [((parent["pid"],), {"inspect_executable": True}),
             ((child["pid"],), {}), ((parent["pid"],), {"inspect_executable": True})],
            [(call.args, call.kwargs) for call in read.call_args_list],
        )

    def test_quiescence_classifies_only_preexisting_portal_and_equal_birth_ticks_work(self):
        child, parent = self.portal_fixture()
        parent["start"] = child["start"]  # Parent/child may be born in one tick.
        own = dict(parent, pid=os.getpid(), start="20000", parent=1, group=os.getsid(0),
                   session=os.getsid(0), argv=["fixture"])
        def read(pid, *, require_absent=False, inspect_executable=False):
            if require_absent:
                return None
            if pid == os.getpid():
                return own
            if pid == child["pid"]:
                self.assertFalse(inspect_executable, "must not authenticate inaccessible child exe")
                return child
            self.assertEqual(parent["pid"], pid)
            return parent
        with patch.object(tail.recovery_system, "complete_proc_view"), patch.object(
            tail.processes, "boot_id", return_value=tail.BOOT,
        ), patch.object(tail.Path, "iterdir", return_value=[
            Path("/proc/" + str(child["pid"])), Path("/proc/" + str(parent["pid"])),
        ]), patch.object(tail, "proc_item", side_effect=read):
            evidence = tail.quiescent(self.data)
        self.assertEqual(1, len(evidence))
        self.assertEqual(child, evidence[0]["child"])
        self.assertEqual(parent, evidence[0]["parent"])

    def test_portal_worker_relationship_target_unknown_credentials_and_new_birth_refuse(self):
        child, parent = self.portal_fixture()
        bad = [
            dict(child, session=self.data["workers"][0]["pid"]),
            dict(child, parent=self.data["workers"][0]["pid"]),
            dict(child, group=self.data["workers"][0]["pid"]),
            dict(child, start=self.data["workers"][0]["start"]),
            dict(child, uids=[os.getuid(), os.getuid(), 0, 0]),
            dict(child, argv=[]),
            dict(child, argv=["qemu-system-x86_64", "-drive", "file=" + tail.DISK]),
            dict(child, argv=[*child["argv"][:-1], "--disk=path=" + tail.DISK]),
        ]
        for item in bad:
            with self.subTest(item=item), patch.object(tail.processes, "boot_id", return_value=tail.BOOT), patch.object(
                tail, "proc_item",
            ) as read:
                with self.assertRaises(RunError):
                    tail.classify_portal(item, self.data)
            read.assert_not_called()
        for key in ("session", "parent", "group"):
            unknown_parent = dict(parent, **{key: self.data["workers"][0]["pid"]})
            with self.subTest(parent_relationship=key), patch.object(
                tail.processes, "boot_id", return_value=tail.BOOT,
            ), patch.object(tail, "proc_item", return_value=unknown_parent):
                with self.assertRaises(RunError):
                    tail.classify_portal(child, self.data)

    def test_portal_child_parent_identity_credentials_and_relationship_changes_refuse(self):
        child, parent = self.portal_fixture()
        child_changes = [
            dict(child, start="51"), dict(child, parent=43000), dict(child, group=46000),
            dict(child, uids=[os.getuid()] * 4), dict(child, proc_identity=[1, 999, 0]),
        ]
        for changed in child_changes:
            with self.subTest(child=changed), patch.object(tail.processes, "boot_id", return_value=tail.BOOT), patch.object(
                tail, "proc_item", side_effect=[parent, changed],
            ):
                with self.assertRaisesRegex(RunError, "relationship_changed"):
                    tail.classify_portal(child, self.data)
        parent_changes = [
            dict(parent, start="48"), dict(parent, parent=43000),
            dict(parent, uids=[os.getuid(), 0, 0, 0]), dict(parent, proc_identity=[1, 999, os.getuid()]),
        ]
        for changed in parent_changes:
            with self.subTest(parent=changed), patch.object(tail.processes, "boot_id", return_value=tail.BOOT), patch.object(
                tail, "proc_item", side_effect=[parent, child, changed],
            ):
                with self.assertRaisesRegex(RunError, "relationship_changed"):
                    tail.classify_portal(child, self.data)
        for error in (PermissionError("parent exe unreadable"), RunError("unknown parent executable")):
            with patch.object(tail.processes, "boot_id", return_value=tail.BOOT), patch.object(
                tail, "proc_item", side_effect=error,
            ):
                with self.assertRaises((RunError, OSError)):
                    tail.classify_portal(child, self.data)
        with patch.object(tail.processes, "boot_id", return_value=tail.BOOT), patch.object(
            tail, "proc_item", return_value=dict(parent, executable={"path": "/untrusted/portal"}),
        ):
            with self.assertRaisesRegex(RunError, "parent_changed_or_unknown"):
                tail.classify_portal(child, self.data)

    def test_foreign_root_credentials_do_not_hide_recorded_worker_session(self):
        child, _ = self.portal_fixture()
        child.update(uids=[0] * 4, session=self.data["workers"][0]["pid"])
        own = dict(child, pid=os.getpid(), uid=os.getuid(), uids=[os.getuid()] * 4,
                   session=os.getsid(0), parent=1, group=os.getsid(0))
        def item(pid, *, require_absent=False):
            return None if require_absent else own if pid == os.getpid() else child
        with patch.object(tail.recovery_system, "complete_proc_view"), patch.object(
            tail.processes, "boot_id", return_value=tail.BOOT,
        ), patch.object(tail.Path, "iterdir", return_value=[Path("/proc/" + str(child["pid"]))]), patch.object(
            tail, "proc_item", side_effect=item,
        ):
            with self.assertRaisesRegex(RunError, "leaderless_session_present"):
                tail.quiescent(self.data)

    def test_foreign_proc_snapshot_preserves_relationships_before_uid_filter(self):
        worker = self.data["workers"][0]["pid"]
        fields = ["S", "1", str(worker), str(worker)] + ["0"] * 15 + ["99"]
        raw = ("12345 (foreign) " + " ".join(fields)).encode()
        values = {"stat": iter([raw, raw]), "status": iter([b"Uid:\t0\t0\t0\t0\n"] * 2)}
        info = SimpleNamespace(st_dev=1, st_ino=2, st_uid=0)
        names = {2: "stat", 3: "status"}
        def open_file(path, *args, **kwargs):
            self.assertNotEqual("cmdline", path, "unrelated foreign cmdline is outside owning-UID scope")
            return {"stat": 2, "status": 3}.get(path, 1)
        with patch.object(tail.os, "open", side_effect=open_file), patch.object(
            tail.os, "fdopen", side_effect=lambda fd, *args: io.BytesIO(next(values[names[fd]])),
        ), patch.object(tail.os, "fstat", return_value=info), patch.object(
            tail.os, "stat", return_value=info,
        ), patch.object(tail.os, "close"):
            item = tail.proc_item(12345)
        self.assertEqual([0] * 4, item["uids"])
        self.assertEqual(worker, item["session"])
        self.assertEqual(worker, item["group"])
        self.assertTrue(tail.worker_association(item, {worker}))

    def test_portal_evidence_is_bound_and_changed_settlement_refuses_before_receipt(self):
        child, parent = self.portal_fixture()
        evidence = {"child": child, "parent": parent, "classification": "synthetic"}
        with patch.object(tail, "quiescent", return_value=[evidence]), patch.object(
            tail, "observe", return_value="stable",
        ):
            plan = tail.qualify(self.store, self.data, self.sha, self.endpoint, self.storage)
        self.assertEqual([evidence], plan["preexisting_portal_helpers"])
        with patch.object(tail, "quiescent", side_effect=[[evidence], []]), patch.object(
            tail, "observe", return_value="stable",
        ):
            with self.assertRaisesRegex(RunError, "classification_changed"):
                tail.qualify(self.store, self.data, self.sha, self.endpoint, self.storage)
        with patch.object(tail, "gated_worker", return_value={"pid": 1, "start": "new", "boot": tail.BOOT}), patch.object(
            tail, "quiescent", return_value=[],
        ), patch.object(self.store, "save") as save:
            with self.assertRaisesRegex(RunError, "classification_changed"):
                tail.settle(self.store, self.data, self.sha, plan, self.endpoint, self.storage)
        save.assert_not_called()
        self.assertFalse((self.directory / tail.RECEIPT).exists())

    def test_portal_parent_executable_is_protected_readable_and_identity_checked(self):
        directory = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755)
        binary = SimpleNamespace(st_dev=1, st_ino=2, st_uid=0, st_mode=stat.S_IFREG | 0o755,
                                 st_size=4096, st_mtime_ns=1, st_ctime_ns=1)
        def open_fd(path, *args, **kwargs):
            return {"exe": 20, "/": 10, "usr": 11, "libexec": 12, "xdg-document-portal": 21}[path]
        def info(fd):
            return binary if fd in (20, 21) else directory
        with patch.object(tail.os, "readlink", return_value=tail.PORTAL_EXECUTABLE), patch.object(
            tail.os, "open", side_effect=open_fd,
        ), patch.object(tail.os, "fstat", side_effect=info), patch.object(tail.os, "close"):
            self.assertEqual(tail.PORTAL_EXECUTABLE, tail.portal_executable(99)["path"])
            with patch.object(tail.os, "readlink", side_effect=PermissionError("denied")):
                with self.assertRaises(PermissionError):
                    tail.portal_executable(99)
            with patch.object(tail.os, "readlink", return_value="/untrusted/portal"):
                with self.assertRaises(RunError):
                    tail.portal_executable(99)
            with patch.object(tail.os, "fstat", return_value=SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o775)):
                with self.assertRaisesRegex(RunError, "unprotected"):
                    tail.portal_executable(99)

    def test_pinned_proc_birth_uid_and_entry_races_refuse(self):
        uid = os.getuid()
        fields = ["S", "1", "1", "12345"] + ["0"] * 15 + ["99"]
        valid = ("12345 (fixture) " + " ".join(fields)).encode()
        def changed_field(index, value):
            copy_fields = list(fields)
            copy_fields[index] = value
            return ("12345 (fixture) " + " ".join(copy_fields)).encode()
        status = ("Uid:\t" + "\t".join([str(uid)] * 4) + "\n").encode()
        info = SimpleNamespace(st_dev=1, st_ino=2, st_uid=uid)
        changed = SimpleNamespace(st_dev=1, st_ino=3, st_uid=uid)
        cases = [
            ("birth", [valid, valid.replace(b"99", b"100")], [status, status], info, info),
            ("uid", [valid, valid], [status, b"Uid:\t1\t2\t3\t4\n"], info, info),
            ("entry", [valid, valid], [status, status], info, changed),
            ("parent", [valid, changed_field(1, "2")], [status, status], info, info),
            ("group", [valid, changed_field(2, "2")], [status, status], info, info),
            ("command", [valid, valid], [status, status], info, info),
            ("malformed", [b"bad stat", b"bad stat"], [status, status], info, info),
            ("nondumpable", [valid, valid], [status, status],
             SimpleNamespace(st_dev=1, st_ino=2, st_uid=uid + 1), info),
        ]
        for name, stats, statuses, directory, entry in cases:
            with self.subTest(name=name):
                values = {"stat": iter(stats), "status": iter(statuses),
                          "cmdline": iter([b"fixture\0", b"changed\0" if name == "command" else b"fixture\0"])}
                names = {2: "stat", 3: "status", 4: "cmdline"}
                def open_file(path, *args, **kwargs):
                    return {"stat": 2, "status": 3, "cmdline": 4}.get(path, 1)
                def stream(fd, *args):
                    return io.BytesIO(next(values[names[fd]]))
                with patch.object(tail.os, "open", side_effect=open_file), patch.object(
                    tail.os, "fdopen", side_effect=stream,
                ), patch.object(tail.os, "fstat", return_value=directory), patch.object(
                    tail.os, "stat", return_value=entry,
                ), patch.object(tail.os, "close"):
                    with self.assertRaises(RunError):
                        tail.proc_item(12345)

    def test_endpoint_socket_namespace_storage_and_daemon_change_refuse(self):
        endpoint = tail.Endpoint.__new__(tail.Endpoint)
        endpoint.storage = self.storage
        endpoint.binding = {"socket": "old", "view": "old"}
        endpoint.host = "old"
        with patch.object(tail.owned, "socket_binding", return_value="new"), patch.object(
            tail.owned, "self_view", return_value="old",
        ):
            with self.assertRaisesRegex(RunError, "endpoint_namespace_storage_changed"):
                endpoint.check()
        for socket, view in (("old", "namespace changed"), ("old", "storage changed")):
            with patch.object(tail.owned, "socket_binding", return_value=socket), patch.object(
                tail.owned, "self_view", return_value=view,
            ):
                with self.assertRaises(RunError):
                    endpoint.check()
        with patch.object(endpoint, "raw", return_value="<capabilities/>"), patch.object(
            tail.owned, "capability_uuid", return_value="new-daemon",
        ):
            with self.assertRaisesRegex(RunError, "daemon_identity_changed"):
                endpoint.query(VIRSH + ["net-destroy", tail.NETWORK])

    def test_unlink_failure_fsync_failure_and_rpc_uncertainty_keep_original(self):
        plan = self.qualify()
        for boundary in ("unlink", "fsync", "rpc"):
            with self.subTest(boundary=boundary):
                if not Path(self.disk["path"]).exists():
                    Path(self.disk["path"]).touch(mode=0o600)
                with patch.object(tail, "qualify", return_value=plan), patch.object(
                    tail, "quiescent", return_value=[],
                ), patch.object(tail, "observe"), patch.object(
                    self.storage, "verify", return_value=Path(self.disk["path"]).stat(),
                ), patch.object(tail, "atomic_json"), patch.object(
                    tail.os, "unlink", side_effect=OSError("unlink") if boundary == "unlink" else None,
                ) as unlink, patch.object(
                    tail.os, "fsync", side_effect=OSError("fsync") if boundary == "fsync" else None,
                ):
                    self.endpoint.query.side_effect = TimeoutError("uncertain RPC") if boundary == "rpc" else None
                    with self.assertRaises(OSError):
                        tail.mutate(self.store, self.data, self.sha, plan, self.endpoint, self.storage, [])
                self.assertEqual(self.original, (self.directory / "manifest.json").read_bytes())
                self.assertFalse((self.directory / tail.RECEIPT).exists())
                if boundary != "rpc":
                    self.endpoint.query.assert_not_called()
                self.endpoint.query.reset_mock()

    def test_parent_receipt_before_lease_release_original_ops_unchanged(self):
        plan = self.qualify()
        peer = self.store.allocate("kvm", self.data["context"], lambda: [], self.root, "unrelated")
        peer_path = self.store.directory(peer["id"]) / "manifest.json"
        peer_bytes = peer_path.read_bytes()
        worker = {"pid": 12345, "start": "worker", "boot": tail.BOOT}
        events = []
        def complete(*args):
            Path(self.disk["path"]).unlink()
            events.append("worker-exit")
            return worker
        real_save = self.store.save
        def save(data):
            self.assertTrue((self.directory / tail.RECEIPT).exists())
            events.append("release")
            real_save(data)
        def publish(path, value):
            events.append(path.name)
            atomic_json(path, value)
        with patch.object(tail, "gated_worker", side_effect=complete), patch.object(
            tail, "quiescent", return_value=[],
        ) as quiescence, patch.object(tail, "observe", side_effect=lambda *a, **kw: events.append("absence")), patch.object(
            tail, "atomic_json", side_effect=publish,
        ), patch.object(self.store, "save", side_effect=save):
            tail.settle(self.store, self.data, self.sha, plan, self.endpoint, self.storage)
        self.assertLess(events.index("worker-exit"), events.index(tail.RECEIPT))
        self.assertLess(events.index(tail.RECEIPT), events.index("release"))
        terminal = self.store.load(tail.RUN)
        self.assertEqual("cleaned", terminal["status"])
        self.assertEqual(self.data["operations"], terminal["operations"])
        self.assertNotIn("completion", terminal["operations"][1])
        self.assertFalse(terminal["operator_tail_settlement"]["original_destroy_completed"])
        self.assertEqual(peer_bytes, peer_path.read_bytes())
        self.assertTrue(quiescence.call_args_list)
        for call in quiescence.call_args_list:
            self.assertEqual(self.data["workers"] + [worker], call.args[0]["workers"])

    def test_parent_receipt_fsync_failure_never_releases_lease(self):
        plan = self.qualify()
        Path(self.disk["path"]).unlink()
        with patch.object(tail, "gated_worker", return_value={}), patch.object(
            tail, "quiescent", return_value=[],
        ), patch.object(tail, "observe"), patch.object(
            tail, "atomic_json", side_effect=OSError("receipt directory fsync"),
        ), patch.object(self.store, "save") as save:
            with self.assertRaisesRegex(OSError, "fsync"):
                tail.settle(self.store, self.data, self.sha, plan, self.endpoint, self.storage)
        save.assert_not_called()
        self.assertEqual(self.original, (self.directory / "manifest.json").read_bytes())

    def test_uncertain_worker_never_publishes_receipt_or_releases(self):
        with patch.object(tail, "gated_worker", side_effect=RunError("worker uncertain")), patch.object(
            self.store, "save",
        ) as save:
            with self.assertRaisesRegex(RunError, "uncertain"):
                tail.settle(self.store, self.data, self.sha, {}, self.endpoint, self.storage)
        save.assert_not_called()
        self.assertFalse((self.directory / tail.RECEIPT).exists())

    def test_terminal_publication_fsync_failure_is_not_claimed_rolled_back(self):
        plan = self.qualify()
        Path(self.disk["path"]).unlink()
        real_save = self.store.save
        def ambiguous_publication(data):
            real_save(data)  # Model rename visible, then parent fsync fails.
            raise OSError("terminal directory fsync uncertain")
        with patch.object(tail, "gated_worker", return_value={}), patch.object(
            tail, "quiescent", return_value=[],
        ), patch.object(tail, "observe"), patch.object(self.store, "save", side_effect=ambiguous_publication):
            with self.assertRaisesRegex(OSError, "uncertain"):
                tail.settle(self.store, self.data, self.sha, plan, self.endpoint, self.storage)
        self.assertTrue((self.directory / tail.RECEIPT).exists())
        terminal = self.store.load(tail.RUN)
        self.assertEqual("cleaned", terminal["status"])
        self.assertEqual(self.data["operations"], terminal["operations"])

    def test_prior_intent_blocks_blind_retry_before_qualification(self):
        atomic_json(self.directory / tail.INTENT, {"phase": "uncertain"})
        with patch.object(tail.Store, "open_existing", return_value=self.store), patch.object(
            tail, "Storage", return_value=self.storage,
        ), patch.object(tail, "Endpoint") as endpoint:
            with self.assertRaisesRegex(RunError, "no_retry"):
                tail.run("apply", plan_sha="arbitrary", accept_profile=tail.PROFILE)
        endpoint.assert_not_called()
        self.assertEqual(self.original, (self.directory / "manifest.json").read_bytes())

    def test_entrypoint_requires_saved_exact_plan_and_explicit_profile(self):
        socket = self.root / "socket-fixture"
        socket.touch(mode=0o600)  # No real socket: Endpoint itself is mocked here.
        self.endpoint.binding = {
            "socket": {"socket": tail.owned.pair(socket.stat())},
            "view": {"storage": {"identity": tail.owned.pair(self.storage.root.stat())}},
        }
        plan = {"fixture": "qualified", "profile": tail.PROFILE}
        with patch.object(tail.Store, "open_existing", return_value=self.store), patch.object(
            tail, "Storage", return_value=self.storage,
        ), patch.object(tail, "Endpoint", return_value=self.endpoint), patch.object(
            tail.owned, "SOCKET", socket,
        ), patch.object(tail, "qualify", return_value=plan), patch.object(
            tail.os, "pidfd_open", side_effect=lambda pid: os.open("/dev/null", os.O_RDONLY),
        ), patch.object(tail.select, "select", return_value=([], [], [])), patch.object(
            tail, "settle",
        ) as settle:
            sha = tail.run("plan")
            self.assertEqual(tail.digest(plan), sha)
            self.assertTrue((self.directory / tail.PLAN).exists())
            for digest, profile in (("wrong", tail.PROFILE), (sha, "not consent")):
                with self.assertRaisesRegex(RunError, "consent_required"):
                    tail.run("apply", plan_sha=digest, accept_profile=profile)
            settle.assert_not_called()
            atomic_json(self.directory / tail.PLAN, {"changed": True})
            with self.assertRaisesRegex(RunError, "saved_plan_changed"):
                tail.run("apply", plan_sha=sha, accept_profile=tail.PROFILE)
            settle.assert_not_called()
            atomic_json(self.directory / tail.PLAN, plan)
            tail.run("apply", plan_sha=sha, accept_profile=tail.PROFILE)
            settle.assert_called_once()
        self.assertEqual(self.original, (self.directory / "manifest.json").read_bytes())

    def test_gated_worker_intent_is_durable_before_gate_and_no_gate_on_failure(self):
        parent = {"pid": 1111, "start": "parent", "session": 1111, "uid": os.getuid(), "zombie": False, "parent": 1}
        child = dict(parent, pid=2222, start="child", session=2222, parent=1111)
        for failure in (False, True):
            events = []
            with self.subTest(failure=failure), patch.object(tail.os, "fork", return_value=2222), patch.object(
                tail.os, "fdopen", return_value=io.BytesIO(json.dumps(child).encode()),
            ), patch.object(tail.processes, "process", side_effect=[parent, child, None]), patch.object(
                tail.processes, "members", return_value=[],
            ), patch.object(tail.os, "waitpid", return_value=(2222, 0)), patch.object(
                tail.os, "write", side_effect=lambda *args: events.append("gate"),
            ), patch.object(
                tail, "atomic_json",
                side_effect=OSError("intent fsync") if failure else lambda *args: events.append("intent"),
            ):
                # Mock fdopen owns no real descriptor; close its ready end below.
                real_pipe = os.pipe
                pipes = [real_pipe(), real_pipe()]
                try:
                    with patch.object(tail.os, "pipe", side_effect=pipes):
                        if failure:
                            with self.assertRaisesRegex(OSError, "intent fsync"):
                                tail.gated_worker(self.store, self.data, self.sha, {}, self.endpoint, self.storage)
                        else:
                            tail.gated_worker(self.store, self.data, self.sha, {}, self.endpoint, self.storage)
                finally:
                    os.close(pipes[1][0])
            self.assertEqual([] if failure else ["intent", "gate"], events)


class FixturePortabilityTests(unittest.TestCase):
    def test_settlement_fixture_uses_default_private_temporary_directory(self):
        fixture = SettlementTests("test_plan_binds_exact_snapshot_and_does_not_change_journal")
        self.addCleanup(fixture.doCleanups)
        with patch.object(tempfile, "TemporaryDirectory", wraps=tempfile.TemporaryDirectory) as create:
            fixture.setUp()
        # No workstation-specific parent: tempfile selects its default (TMPDIR
        # when configured). Keep the real private fixture and security guards.
        create.assert_called_once_with()
        self.assertEqual(os.getuid(), fixture.root.stat().st_uid)
        self.assertEqual(0o700, stat.S_IMODE(fixture.root.stat().st_mode))


if __name__ == "__main__":
    unittest.main()
