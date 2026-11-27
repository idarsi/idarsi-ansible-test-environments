"""Shared-backing policy fixtures; no host labels, privilege or VMs are changed."""

import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from test_isolated_base_cache import CacheFixture
from isolated_runs import backends, base_cache, base_cache_security as security, cooperative_stop
from isolated_runs.state import RunError, Store


class SecurityTests(CacheFixture, unittest.TestCase):
    def test_preparation_is_never_a_managed_runtime_fallback(self):
        with patch.object(security.os, "geteuid", return_value=0), patch.dict(
            os.environ, {"IDARSI_RUN_ID": "fixture"},
        ), patch.object(security, "command") as command:
            with self.assertRaisesRegex(RunError, "outside active"):
                security.prepare(self.cache.storage, os.getuid())
        command.assert_not_called()

    def test_real_umask077_cold_and_warm_permissions(self):
        previous = os.umask(0o077)
        try:
            image = self.cache.publish(self.binding, self.sealed)
            self.assertEqual(image, self.cache.lookup(self.binding))
        finally:
            os.umask(previous)
        self.assertEqual(0o755, stat.S_IMODE(self.cache.root.stat().st_mode))
        self.assertEqual(0o555, stat.S_IMODE(image.parent.stat().st_mode))
        self.assertEqual(0o444, stat.S_IMODE(image.stat().st_mode))
        self.assertEqual(0o444, stat.S_IMODE((image.parent / "provenance.json").stat().st_mode))

    def test_missing_preparation_and_existing_wrong_mode_are_not_repaired(self):
        self.cache.root.rmdir()
        with self.assertRaisesRegex(RunError, "administrator preparation"):
            self.cache.lookup(self.binding)
        self.assertFalse(self.cache.root.exists())
        self.cache.root.mkdir(mode=0o700)
        with self.assertRaisesRegex(RunError, "mode 0755"):
            self.cache.lookup(self.binding)
        self.assertEqual(0o700, stat.S_IMODE(self.cache.root.stat().st_mode))

    def test_metadata_only_ctime_change_is_not_content_change(self):
        image = self.cache.publish(self.binding, self.sealed)
        before = image.stat()
        os.chmod(image, 0o444)  # Real metadata syscall; no SELinux operation.
        self.assertNotEqual(before.st_ctime_ns, image.stat().st_ctime_ns)
        self.assertEqual(image, self.cache.lookup(self.binding))

    def test_identical_bytes_and_mtime_do_not_authorize_inode_replacement(self):
        image = self.cache.publish(self.binding, self.sealed)
        before = image.stat()
        replacement = self.root / "replacement"
        replacement.write_bytes(image.read_bytes())
        os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
        replacement.chmod(0o444)
        image.parent.chmod(0o755)
        os.replace(replacement, image)
        image.parent.chmod(0o555)
        with self.assertRaisesRegex(RunError, "content changed"):
            self.cache.lookup(self.binding)

    def test_metadata_change_during_hash_still_refuses(self):
        image = self.cache.publish(self.binding, self.sealed)
        read = os.read
        changed = False

        def changing(fd, length):
            nonlocal changed
            block = read(fd, length)
            if not changed:
                os.fchmod(fd, 0o444)
                changed = True
            return block

        with patch.object(base_cache.os, "read", side_effect=changing):
            with self.assertRaisesRegex(RunError, "changed while reading"):
                base_cache.content_fingerprint(image)

    def test_wrong_uid_and_writable_image_refused(self):
        image = self.cache.publish(self.binding, self.sealed)
        image.chmod(0o644)
        with self.assertRaisesRegex(RunError, "Unsafe published"):
            self.cache.lookup(self.binding)
        image.chmod(0o444)
        fstat = os.fstat

        def other_owner(fd):
            info = fstat(fd)
            if Path(os.readlink("/proc/self/fd/" + str(fd))) == image:
                values = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
                values["st_uid"] = os.getuid() + 1
                return SimpleNamespace(**values)
            return info

        with patch.object(base_cache.os, "fstat", side_effect=other_owner):
            with self.assertRaisesRegex(RunError, "Unsafe published"):
                self.cache.lookup(self.binding)

    def test_wrong_type_mcs_or_missing_label_refused(self):
        image = self.cache.publish(self.binding, self.sealed)
        for context in (
            b"system_u:object_r:virt_image_t:s0",
            b"system_u:object_r:virt_content_t:s0:c1,c2",
        ):
            with self.subTest(context=context), patch.object(
                security.os, "getxattr", return_value=context,
            ), self.assertRaisesRegex(RunError, "virt_content_t:s0"):
                self.cache.lookup(self.binding)
        with patch.object(security.os, "getxattr", side_effect=OSError("no label")):
            with self.assertRaisesRegex(RunError, "preparation"):
                self.cache.lookup(self.binding)
        self.assertTrue(image.exists())

    def test_incompatible_provenance_is_explicit_not_repaired(self):
        image = self.cache.publish(self.binding, self.sealed)
        path = image.parent / "provenance.json"
        metadata = json.loads(path.read_text())
        metadata["protocol"] = "managed-base-directory-noreplace-v1"
        path.chmod(0o644)
        path.write_text(json.dumps(metadata))
        path.chmod(0o444)
        with self.assertRaisesRegex(RunError, "Incompatible"):
            self.cache.lookup(self.binding)

    def test_admin_prep_new_root_umask077_and_exact_policy_idempotence(self):
        self.cache.root.rmdir()
        calls = []
        # The privilege boundary is mocked. Only chmod/fsync on disposable
        # caller-owned fixture directories really execute; no chown or host tool.
        fstat = os.fstat

        def admin_stat(fd):
            info = fstat(fd)
            values = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
            values["st_uid"] = 0
            return SimpleNamespace(**values)

        def admin_command(argv):
            calls.append(argv)
            return ""

        previous = os.umask(0o077)
        try:
            with patch.object(security.os, "geteuid", return_value=0), patch.object(
                security.os, "fstat", side_effect=admin_stat,
            ), patch.object(security.os, "fchown") as chown, patch.object(
                security, "command", side_effect=admin_command,
            ):
                security.prepare(self.cache.storage, os.getuid())
            chown.assert_called_once()
        finally:
            os.umask(previous)
        self.assertEqual(0o755, stat.S_IMODE(self.cache.root.stat().st_mode))
        add = next(argv for argv in calls if "-a" in argv)
        self.assertEqual(["restorecon", str(self.cache.root)], calls[-1])
        expression = add[-1]
        policy = expression + " all files system_u:object_r:virt_content_t:s0\n"
        with patch.object(security.os, "geteuid", return_value=0), patch.object(
            security, "command", side_effect=lambda argv: policy if argv[:3] == ["semanage", "fcontext", "-l"] else "",
        ) as commands, patch.object(security.os, "fchmod") as chmod, patch.object(
            security.os, "fchown",
        ) as chown:
            security.prepare(self.cache.storage, os.getuid())
        self.assertFalse(any("-a" in call.args[0] for call in commands.call_args_list))
        chmod.assert_not_called()
        chown.assert_not_called()
        self.assertFalse(any("-R" in call.args[0] for call in commands.call_args_list))
        with patch.object(security.os, "geteuid", return_value=0), patch.object(
            security, "command", return_value=policy.replace("virt_content_t", "virt_image_t"),
        ) as commands, self.assertRaisesRegex(RunError, "Conflicting"):
            security.prepare(self.cache.storage, os.getuid())
        self.assertEqual(1, commands.call_count)


class AdminAuthorityTests(CacheFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.publisher = os.getuid() or 1000
        self.adopted = False
        self.foreign_path = None
        fstat = os.fstat

        def ownership(fd):
            info = fstat(fd)
            path = Path(os.readlink("/proc/self/fd/" + str(fd)))
            if path.is_relative_to(self.root):
                values = {name: getattr(info, name) for name in dir(info) if name.startswith("st_")}
                values["st_uid"] = self.publisher
                if path == self.cache.root and not self.adopted:
                    values["st_uid"] = 0  # Newly created by the simulated admin.
                if path == self.foreign_path:
                    values["st_uid"] = self.publisher + 1
                return SimpleNamespace(**values)
            return info

        for mocker in (
            patch.object(security.os, "getuid", return_value=0),
            patch.object(security.os, "geteuid", return_value=0),
            patch.object(security.os, "fstat", side_effect=ownership),
        ):
            mocker.start()
            self.addCleanup(mocker.stop)

    def test_root_preparation_authenticates_explicit_publisher_owned_parent(self):
        self.cache.root.rmdir()
        # Reproduce the actual bug: runtime Storage correctly refuses a
        # publisher-owned path when the caller is root, and stays unchanged.
        with self.assertRaisesRegex(RunError, "Untrusted storage directory owner"):
            with self.cache.storage.directory():
                self.fail("runtime policy must not acquire admin allowances")

        def adopt(fd, uid, gid):
            self.assertEqual((self.publisher, -1), (uid, gid))
            self.adopted = True

        with patch.object(security, "command", return_value="") as commands, patch.object(
            security.os, "fchown", side_effect=adopt,
        ) as chown:
            security.prepare(self.cache.storage, self.publisher)
        chown.assert_called_once()
        self.assertEqual(0o755, stat.S_IMODE(self.cache.root.stat().st_mode))
        self.assertEqual(["restorecon", str(self.cache.root)], commands.call_args_list[-1].args[0])

    def test_foreign_ancestor_or_parent_refuses_before_policy_or_namespace_changes(self):
        self.cache.root.rmdir()
        for path in (self.root, self.cache.storage.root):
            self.foreign_path = path
            with self.subTest(path=path), patch.object(
                security, "command",
            ) as command, self.assertRaisesRegex(RunError, "directory owner"):
                security.prepare(self.cache.storage, self.publisher)
            command.assert_not_called()
            self.assertFalse(self.cache.root.exists())

    def test_writable_parent_refuses_before_policy_mutation(self):
        self.cache.root.rmdir()
        self.cache.storage.root.chmod(0o775)
        with patch.object(security, "command") as command:
            with self.assertRaisesRegex(RunError, "untrusted writers"):
                security.prepare(self.cache.storage, self.publisher)
        command.assert_not_called()
        self.assertFalse(self.cache.root.exists())

    def test_symlink_parent_and_traversal_refuse_before_policy_mutation(self):
        alias = self.root / "alias"
        alias.symlink_to(self.cache.storage.root, target_is_directory=True)
        (self.cache.storage.root / "child").mkdir()
        for root in (alias, alias / "child", self.cache.storage.root / ".." / "storage"):
            with self.subTest(root=root), patch.object(security, "command") as command:
                with self.assertRaises((RunError, OSError)):
                    security.prepare(type(self.cache.storage)(root), self.publisher)
            command.assert_not_called()


class XMLTests(unittest.TestCase):
    def root(self):
        return ET.fromstring(
            "<domain><seclabel model='selinux' type='dynamic'/>"
            "<devices><disk type='file' device='disk'><source file='/overlay'/>"
            "<target dev='vda' bus='virtio'/></disk></devices></domain>",
        )

    def test_bound_source_only_in_generated_inactive_and_live_xml(self):
        root = self.root()
        security.bind_xml(root, "/overlay", "/verified/base")
        for live in (False, True):
            with self.subTest(live=live):
                observed = ET.fromstring(ET.tostring(root))
                if live:
                    observed.find("./devices/disk/backingStore").set("index", "2")
                security.validate_xml(observed, "/overlay", "/verified/base")
        self.assertIsNone(root.find("./devices/disk/readonly"))
        self.assertIsNone(root.find("./devices/disk/shareable"))
        self.assertEqual([], root.findall("./devices/disk/source/seclabel"))
        self.assertEqual("dynamic", root.find("seclabel").get("type"))

    def test_changed_base_missing_label_and_diskwide_optout_refuse(self):
        for mutation in ("path", "label", "overlay", "domain", "readonly", "chain"):
            root = self.root()
            security.bind_xml(root, "/overlay", "/verified/base")
            if mutation == "path":
                root.find("./devices/disk/backingStore/source").set("file", "/foreign")
            elif mutation == "label":
                root.find("./devices/disk/backingStore/source/seclabel").set("relabel", "yes")
            elif mutation == "overlay":
                ET.SubElement(root.find("./devices/disk/source"), "seclabel", model="dac", relabel="no")
            elif mutation == "domain":
                root.find("seclabel").set("relabel", "no")
            elif mutation == "readonly":
                ET.SubElement(root.find("./devices/disk"), "readonly")
            else:
                ET.SubElement(root.find("./devices/disk/backingStore/backingStore"), "source", file="/foreign")
            with self.subTest(mutation=mutation), self.assertRaises(RunError):
                security.validate_xml(root, "/overlay", "/verified/base")

    def test_capability_not_version_is_required(self):
        for supported in ("no", "yes"):
            with patch.object(security, "command", return_value=(
                "<domainCapabilities><features><backingStoreInput supported='"
                + supported + "'/></features></domainCapabilities>"
            )):
                if supported == "yes":
                    security.require_capability()
                else:
                    with self.assertRaisesRegex(RunError, "backingStoreInput"):
                        security.require_capability()


class ProvisionTests(CacheFixture, unittest.TestCase):
    def test_owned_domain_checks_security_in_both_live_and_inactive_xml(self):
        store = Store(self.root / "state")
        data = store.allocate("kvm", {}, lambda: [], self.root, "fixture")
        backend = backends.Backend(store, data)
        guest = {
            "id": "fixture-domain", "name": "fixture",
            "disks": [{"name": "root", "path": "/overlay", "serial": "itr-root"}],
            "managed_base": {"path": "/verified/base"},
        }
        root = ET.fromstring(
            "<domain><name>fixture</name><uuid>fixture-domain</uuid>"
            "<description>idarsi-run:" + data["id"] + "</description>"
            "<devices><disk type='file' device='disk'><source file='/overlay'/>"
            "<driver type='qcow2'/><target bus='virtio'/><serial>itr-root</serial>"
            "</disk></devices></domain>",
        )
        security.bind_xml(root, "/overlay", "/verified/base")
        valid = ET.tostring(root, encoding="unicode")
        invalid = valid.replace('model="dac" relabel="no"', 'model="dac" relabel="yes"')
        for changed in (None, "live", "inactive"):
            def command(argv):
                if "dumpxml" in argv:
                    view = "inactive" if "--inactive" in argv else "live"
                    return invalid if changed == view else valid
                return "fixture" if "--name" in argv else "fixture-domain"

            with self.subTest(changed=changed), patch.object(backends, "command", side_effect=command):
                if changed is None:
                    self.assertIsNotNone(backend.owned_domain(guest))
                else:
                    with self.assertRaisesRegex(RunError, "DAC and SELinux"):
                        backend.owned_domain(guest)

    def test_print_patch_define_start_and_integrity_after_customize(self):
        self.exercise()

    def test_customize_changed_backing_fails_before_define(self):
        self.exercise(tamper=True)

    def test_customize_changed_security_metadata_fails_before_define(self):
        self.exercise(tamper="label")

    def exercise(self, tamper=False):
        image = self.cache.publish(self.binding, self.sealed)
        store = Store(self.root / "state")
        data = store.allocate("kvm", {}, lambda: [], self.root, "fixture")
        data["network"] = {"name": "fixture-network"}
        backend = backends.Backend(store, data)
        backend.storage = self.cache.storage
        key = backend.directory / "kvm_ed25519"
        key.write_text("fixture")
        Path(str(key) + ".pub").write_text("fixture")
        overlay = self.cache.storage.root / "itr-fixture.qcow2"
        overlay.write_bytes(b"fixture overlay")
        record = {"name": "root", "path": str(overlay), "serial": "itr-root"}
        guest = {
            "name": "fixture", "logical": "requested", "id": "fixture-domain",
            "disks": [record], "managed_base": {"binding": self.binding, "path": str(image)},
        }
        data["guests"] = [guest]
        platform = dict(self.platform, image_path=str(image))
        platform.pop("install_source")
        events = []
        label_changed = False

        def label(fd, _attribute):
            if label_changed and Path(os.readlink("/proc/self/fd/" + str(fd))) == image:
                return b"system_u:object_r:svirt_image_t:s0:c1,c2"
            return b"system_u:object_r:virt_content_t:s0"

        def disk_command(_record, argv, **kwargs):
            nonlocal label_changed
            if argv[0] == "virt-customize":
                events.append("customize")
                if tamper == "label":
                    label_changed = True
                elif tamper:
                    image.chmod(0o644)
                    image.write_bytes(b"tampered")
                    image.chmod(0o444)
                else:
                    image.chmod(0o444)  # Metadata-only transition must be accepted.

        def command(argv, **kwargs):
            if argv[0] == "virt-install":
                self.assertIn("--print-xml", argv)
                events.append("print")
                return (
                    "<domain><name>fixture</name><uuid>fixture-domain</uuid>"
                    "<description>idarsi-run:" + data["id"] + "</description>"
                    "<devices><disk type='file' device='disk'><driver type='qcow2'/>"
                    "<source file='" + str(overlay) + "'/><target bus='virtio'/>"
                    "<serial>itr-root</serial></disk></devices></domain>"
                )
            if "define" in argv:
                events.append("define")
                saved = store.load(data["id"])
                self.assertIn("image_chain", saved["guests"][0]["disks"][0])
                root = ET.fromstring(Path(argv[-1]).read_text())
                security.validate_xml(root, str(overlay), str(image))
            elif "start" in argv:
                events.append("start")
            elif argv[0] == "qemu-img":
                return '{"format":"qcow2"}'
            return ""

        with patch.object(backend, "disk_command", side_effect=disk_command), patch.object(
            backend, "verify_disk",
        ), patch.object(backend, "owned_domain", return_value=object()), patch.object(
            backends, "command", side_effect=command,
        ), patch.object(backends, "image_chain", return_value=[]), patch.object(
            security, "require_capability",
        ), patch.object(cooperative_stop, "check_create_stop"), patch.object(
            security.os, "getxattr", side_effect=label,
        ):
            if tamper:
                with self.assertRaisesRegex(RunError, "virt_content_t:s0" if tamper == "label" else "content changed"):
                    backend.provision_domain(guest, platform, 0)
                self.assertEqual(["customize"], events)
            else:
                backend.provision_domain(guest, platform, 0)
                self.assertEqual(["customize", "print", "define", "start"], events)
