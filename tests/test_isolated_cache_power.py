"""Private cache power regression: synthetic files, never a native backend."""

import copy
import contextlib
import json
import os
from types import SimpleNamespace
from unittest.mock import patch
import uuid
import unittest
import xml.etree.ElementTree as ET

from test_isolated_base_cache import CacheFixture
from test_isolated_graph import GraphFixture
from isolated_runs import admission, base_cache, guest_control, managed_owned
from isolated_runs import storage_references as refs
from isolated_runs.backends import Backend, validate_platforms
from isolated_runs.state import RunError
from isolated_runs.storage import Storage

REAL_BASE_CACHE = base_cache.BaseCache


class CachePowerTests(GraphFixture):
    def setUp(self):
        super().setUp()
        self.a_path.unlink()
        self.disk = {"path": str(self.a_path), "name": "root", "serial": "itr-root"}
        self.owned_base = self.root / "published-base.qcow2"
        self.owned_base.touch()
        iso = self.root / "fixture.iso"
        iso.write_bytes(b"synthetic ISO")
        kickstart = self.root / "fixture.ks"
        kickstart.write_text("@@NETWORK_CONFIGURATION@@\nuser @@SSH_USER@@\nkey @@SSH_PUBLIC_KEY@@\n")
        self.platform = validate_platforms("kvm", [{
            "name": "database", "install_source": str(iso), "kickstart": str(kickstart),
        }], self.root, cache_mode="auto")[0]
        self.binding = self.platform["_base_binding"]
        self.selected = {
            "id": str(uuid.uuid4()), "name": "itr-" + uuid.uuid4().hex,
            "logical": "database", "disks": [self.disk],
            "managed_base": {"binding": self.binding, "path": str(self.owned_base)},
            "source_chain": {
                "version": 1, "complete": True, "provenance": "qemu-img-before-start",
                "members": [refs.member(self.owned_base, "qcow2")],
            },
        }
        self.run.update(
            status="running", mode="supervised", mutation_protocol="sealed-v1",
            admission_protocol=admission.PROTOCOL,
            managed_cache_owned={"protocol": managed_owned.PROTOCOL},
            config={"platforms": [self.platform]}, guests=[self.selected],
            instances_ready=[{"instance": "database"}],
            operations=[{"id": "created", "action": "create", "completion": "created"}],
        )
        self.storage = Storage(self.root)
        with self.storage.publish(self.disk, lambda: self.store.save(self.run), owner_id=self.run["id"]):
            pass
        self.disk["image_chain"] = {
            **copy.deepcopy(self.selected["source_chain"]),
            "members": [refs.member(self.a_path, "qcow2")] + self.selected["source_chain"]["members"],
        }
        self.store.save(self.run)
        self.backend = Backend(self.store, self.run)
        self.backend.storage = self.storage
        self.guest["source_chain"] = copy.deepcopy(self.capture)
        self.store.save(self.b)
        self.b_path.unlink()  # Unrelated historical source is now unavailable.
        self.base.unlink()
        self.calls = []
        self.addCleanup(patch.stopall)
        self.validate = patch.object(managed_owned, "validate").start()
        self.cache = patch.object(base_cache, "BaseCache").start()
        self.cache.return_value.verify_bound_image.return_value = self.owned_base
        patch.object(guest_control, "command", side_effect=self.command).start()

    def command(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        if "list" in argv:
            return self.selected["id"]
        if "destroy" in argv or "start" in argv:
            return ""
        raise AssertionError("Unexpected backend call")

    def power(self, action="guest-stop"):
        operation = {
            "id": str(uuid.uuid4()), "action": action, "protocol": guest_control.PROTOCOL,
            "guest": "database", "domain_uuid": self.selected["id"],
            "worker": {"pid": 987654, "start": "1", "boot": "fixture"},
        }
        self.run["operations"].append(operation)
        self.store.save(self.run)
        states = ["running", "shut-off"] if action == "guest-stop" else ["shut-off", "running"]
        with patch.object(guest_control, "inspect_domain", side_effect=states) as inspect:
            outcome = guest_control._execute.__wrapped__(self.backend, operation)
        self.assertEqual(inspect.call_count, 2)
        return outcome

    def no_rpc(self):
        self.assertFalse(any("destroy" in argv or "start" in argv for argv, _ in self.calls))

    def published_fixture(self, fixture):
        with patch.object(base_cache, "BaseCache", REAL_BASE_CACHE):
            CacheFixture.setUp(fixture)
        original = validate_platforms("kvm", [{
            "name": "database", "install_source": str(fixture.iso), "kickstart": str(fixture.ks),
        }], fixture.root, cache_mode="auto")[0]
        self.assertEqual(original["_base_binding"], fixture.binding)
        self.platform.clear()
        self.platform.update(original)
        self.binding = self.platform["_base_binding"]
        image = fixture.cache.publish(self.binding, fixture.sealed)
        self.selected["managed_base"] = {"path": str(image), "binding": self.binding}
        self.selected["source_chain"]["members"] = [refs.member(image, "qcow2")]
        self.disk["image_chain"]["members"] = [
            refs.member(self.a_path, "qcow2"), refs.member(image, "qcow2"),
        ]
        return image

    def test_auto_iso_original_platform_without_image_path_stops_and_starts(self):
        self.assertIn("install_source", self.platform)
        self.assertNotIn("image_path", self.platform)
        historical = self.store.directory(self.b["id"])
        before = {p.name: p.read_bytes() for p in historical.glob("*.json")}
        with patch.object(guest_control, "require_cache_private_power_target", return_value=False):
            with self.assertRaises((RunError, OSError)):
                self.power()
        self.no_rpc()
        original_local_path = refs.local_path

        def selected_only(value, *args, **kwargs):
            if value in (str(self.b_path), str(self.base)):
                raise AssertionError("Historical path resolution forbidden")
            return original_local_path(value, *args, **kwargs)

        with patch.object(refs, "local_path", side_effect=selected_only):
            for action, rpc in (("guest-stop", "destroy"), ("guest-start", "start")):
                self.calls.clear()
                self.assertTrue(self.power(action)["changed"])
                self.assertIn((guest_control.VIRSH + [rpc, self.selected["id"]], {"timeout": 60}), self.calls)
        self.assertEqual(before, {p.name: p.read_bytes() for p in historical.glob("*.json")})
        self.cache.return_value.verify_bound_image.assert_called_with(
            self.binding, str(self.owned_base), advance_label=False,
        )

    def test_recorded_path_and_inode_collisions_after_stale_member_refuse(self):
        original = copy.deepcopy(self.guest["source_chain"])
        for field in ("path", "inode"):
            self.guest["source_chain"] = copy.deepcopy(original)
            member = self.guest["source_chain"]["members"][-1]
            if field == "path":
                member["path"] = self.disk["path"]
            else:
                member.update(device=self.disk["device"], inode=self.disk["inode"])
            self.store.save(self.b)
            with self.subTest(field=field), self.assertRaisesRegex(RunError, "pending"):
                self.power()
            self.no_rpc()

    def test_cache_security_refusals_never_dispatch_or_repair(self):
        for reason in ("mutable", "publisher UID", "DAC", "SELinux", "fingerprint", "not standalone"):
            with self.subTest(reason=reason):
                self.cache.return_value.verify_bound_image.side_effect = RunError("Published base refused")
                with self.assertRaises(RunError):
                    self.power()
                self.no_rpc()
        self.assertEqual(
            {call[0] for call in self.cache.return_value.method_calls}, {"verify_bound_image"},
        )

    def test_real_cache_mutability_fingerprint_label_and_backing_fail_before_rpc(self):
        for condition in ("mutable", "fingerprint", "label", "backing"):
            fixture = unittest.TestCase()
            try:
                image = self.published_fixture(fixture)
                if condition in ("mutable", "fingerprint"):
                    image.chmod(0o644)
                    if condition == "fingerprint":
                        image.write_bytes(b"changed immutable base")
                        image.chmod(0o444)
                with contextlib.ExitStack() as stack:
                    stack.enter_context(patch.object(base_cache, "BaseCache", return_value=fixture.cache))
                    stack.enter_context(patch.object(
                        base_cache.os, "setxattr", side_effect=AssertionError("No label repair"),
                    ))
                    if condition == "label":
                        stack.enter_context(patch.object(
                            base_cache.os, "getxattr", return_value=b"system_u:object_r:virt_image_t:s0",
                        ))
                    if condition == "backing":
                        stack.enter_context(patch.object(base_cache, "command", return_value=json.dumps({
                            "format": "qcow2", "backing-filename": "/synthetic/unapproved-base",
                        })))
                    with self.subTest(condition=condition), self.assertRaises(RunError):
                        self.power()
                    self.no_rpc()
            finally:
                fixture.doCleanups()

    def test_auto_iso_warm_backend_copy_and_real_verified_publication_control(self):
        fixture = unittest.TestCase()
        try:
            image = self.published_fixture(fixture)
            original = copy.deepcopy(self.platform)
            historical = self.store.directory(self.b["id"])
            before = {p.name: p.read_bytes() for p in historical.glob("*.json")}
            with patch.object(base_cache, "BaseCache", return_value=fixture.cache), patch(
                "isolated_runs.cooperative_stop.check_create_stop",
            ):
                provisioned = self.backend.cached_platform(self.platform, 0)
                self.assertEqual(self.platform, original)
                self.assertNotIn("image_path", self.platform)
                self.assertNotIn("install_source", provisioned)
                self.assertEqual(provisioned["image_path"], str(image))
                self.assertEqual(self.selected["managed_base"]["path"], provisioned["image_path"])
                with patch.object(fixture.cache, "verify_bound_image", wraps=fixture.cache.verify_bound_image) as verify:
                    for action in ("guest-stop", "guest-start"):
                        self.assertTrue(self.power(action)["changed"])
                    self.assertEqual(verify.call_count, 2)
                    verify.assert_called_with(self.binding, str(image), advance_label=False)
            self.assertEqual(before, {p.name: p.read_bytes() for p in historical.glob("*.json")})
        finally:
            fixture.doCleanups()

    def test_explicit_image_path_remains_exact_and_contradictory_sources_refuse(self):
        install_source = self.platform.pop("install_source")
        self.platform["image_path"] = str(self.owned_base)
        for action in ("guest-stop", "guest-start"):
            self.assertTrue(self.power(action)["changed"])
        self.calls.clear()
        self.platform["image_path"] = str(self.root / "wrong-explicit-base.qcow2")
        with self.assertRaisesRegex(RunError, "base binding"):
            self.power()
        self.no_rpc()
        self.platform["image_path"] = str(self.owned_base)
        self.platform["install_source"] = install_source
        with self.assertRaisesRegex(RunError, "source kind"):
            self.power()
        self.no_rpc()

    def test_auto_iso_claimed_path_must_match_authoritative_verified_base(self):
        self.selected["managed_base"]["path"] = str(self.root / "substituted-base.qcow2")
        with self.assertRaisesRegex(RunError, "base binding"):
            self.power()
        self.no_rpc()
        self.cache.return_value.verify_bound_image.assert_called_with(
            self.binding, self.selected["managed_base"]["path"], advance_label=False,
        )

    def test_auto_iso_missing_source_binding_or_guest_path_refuses(self):
        platform = copy.deepcopy(self.platform)
        managed = copy.deepcopy(self.selected["managed_base"])
        for field in ("binding", "empty_binding", "guest_path", "empty_guest_path", "source"):
            self.platform.clear()
            self.platform.update(copy.deepcopy(platform))
            self.selected["managed_base"] = copy.deepcopy(managed)
            if field == "binding":
                self.platform.pop("_base_binding")
            elif field == "empty_binding":
                self.platform["_base_binding"] = {}
            elif field == "guest_path":
                self.selected["managed_base"].pop("path")
            elif field == "empty_guest_path":
                self.selected["managed_base"]["path"] = ""
            else:
                self.platform.pop("install_source")
            with self.subTest(field=field), self.assertRaises(RunError):
                self.power()
            self.no_rpc()

    def test_real_auto_iso_binding_and_path_substitutions_refuse_without_rpc(self):
        fixture = unittest.TestCase()
        try:
            image = self.published_fixture(fixture)
            with patch.object(base_cache, "BaseCache", return_value=fixture.cache):
                other = fixture.root / "wrong-stored-base.qcow2"
                other.write_bytes(image.read_bytes())
                original_binding = copy.deepcopy(self.binding)
                for condition in ("path", "binding", "key", "inode", "format"):
                    with contextlib.ExitStack() as stack:
                        if condition == "path":
                            self.selected["managed_base"]["path"] = str(other)
                            self.selected["source_chain"]["members"] = [refs.member(other, "qcow2")]
                            self.disk["image_chain"]["members"] = [
                                refs.member(self.a_path, "qcow2"), refs.member(other, "qcow2"),
                            ]
                        elif condition == "binding":
                            # Matching guest/platform claims cannot change the
                            # authoritative published recipe selected by lookup.
                            self.binding["recipe"]["disk_size_gb"] += 1
                        elif condition == "key":
                            self.binding["key"] = "0" * 64
                        elif condition == "inode":
                            self.selected["source_chain"]["members"][0]["inode"] += 1
                        else:
                            stack.enter_context(patch.object(base_cache, "command", return_value=json.dumps({
                                "format": "raw",
                            })))
                        with self.subTest(condition=condition), self.assertRaises(RunError):
                            self.power()
                        self.no_rpc()
                    self.binding.clear()
                    self.binding.update(copy.deepcopy(original_binding))
                    self.selected["managed_base"]["path"] = str(image)
                    self.selected["source_chain"]["members"] = [refs.member(image, "qcow2")]
                    self.disk["image_chain"]["members"] = [
                        refs.member(self.a_path, "qcow2"), refs.member(image, "qcow2"),
                    ]
        finally:
            fixture.doCleanups()

    def test_missing_publication_stays_strict_and_invalid_publication_refuses(self):
        publication = self.disk.pop("publication")
        self.store.save(self.run)
        with self.assertRaises(RunError):
            self.power()
        self.no_rpc()
        self.disk["publication"] = dict(publication, policy="unknown")
        self.store.save(self.run)
        with self.assertRaisesRegex(RunError, "publication"):
            self.power()
        self.no_rpc()

    def test_substituted_overlay_or_extra_link_refuses(self):
        os.link(self.a_path, self.root / "alias")
        with self.assertRaisesRegex(RunError, "hardlinks"):
            self.power()
        (self.root / "alias").unlink()
        self.a_path.rename(self.root / "original")
        self.a_path.touch()
        with self.assertRaisesRegex(RunError, "inode changed"):
            self.power()
        self.no_rpc()

    def test_binding_generation_and_instance_contradictions_refuse(self):
        changes = (
            ("mode", "direct"), ("mutation_protocol", "unknown"),
            ("admission_protocol", "unknown"), ("status", "cleaning"),
            ("instances_ready", []), ("operations", []),
            ("config", {"platforms": [self.platform, self.platform]}),
        )
        for key, value in changes:
            old = self.run[key]
            self.run[key] = value
            with self.subTest(key=key), self.assertRaises(RunError):
                self.power()
            self.run[key] = old
            self.no_rpc()
        self.selected["managed_base"]["binding"] = {"key": "contradictory"}
        with self.assertRaisesRegex(RunError, "base binding"):
            self.power()
        self.no_rpc()

    def test_selected_source_and_image_shape_identity_format_refuse(self):
        for location in ("source_chain", "image_chain"):
            owner = self.selected if location == "source_chain" else self.disk
            original = copy.deepcopy(owner[location])
            for change in ("device", "inode", "path", "format", "shape", "provenance"):
                owner[location] = copy.deepcopy(original)
                record = owner[location]
                member = record["members"][-1]
                if change in ("device", "inode"):
                    member[change] += 1
                elif change == "path":
                    member["path"] = str(self.root / "absent-selected")
                elif change == "format":
                    member["format"] = "raw"
                elif change == "shape":
                    record["members"].append(dict(member))
                else:
                    record["provenance"] = "unsupported"
                self.store.save(self.run)
                with self.subTest(location=location, change=change), self.assertRaises(RunError):
                    self.power()
                self.no_rpc()
            owner[location] = original

    def test_original_supervisor_validation_failure_is_fatal(self):
        self.validate.side_effect = RunError("Original managed supervisor identity changed")
        with self.assertRaisesRegex(RunError, "supervisor"):
            self.power()
        self.no_rpc()

    def test_selected_malformed_xml_refuses_before_rpc_and_keeps_intent_unsealed(self):
        operation = guest_control.intent(SimpleNamespace(action="guest-stop", guest="database"), self.selected, {
            "pid": 987654, "start": "1", "boot": "fixture",
        })
        self.run["operations"].append(operation)
        self.store.save(self.run)
        with patch.object(guest_control, "inspect_domain", side_effect=ET.ParseError("synthetic private XML")):
            with self.assertRaises(RunError) as failure:
                guest_control._execute.__wrapped__(self.backend, operation)
        self.assertNotIn("synthetic private XML", str(failure.exception))
        self.assertEqual(failure.exception.attribution["phase"], "selected_domain")
        self.assertNotIn("completion", self.store.load(self.run["id"])["operations"][-1])
        self.no_rpc()

    def test_legacy_import_copy_and_unknown_protocol_do_not_gain_cache_policy(self):
        for protocol in (None, "unknown", managed_owned.IMPORT_PROTOCOL, managed_owned.COPY_PROTOCOL):
            self.run[managed_owned.KEY] = {"protocol": protocol}
            with self.subTest(protocol=protocol):
                self.assertFalse(guest_control.require_cache_private_power_target(
                    self.backend, self.selected, self.disk,
                ))
        self.validate.assert_not_called()
        self.cache.assert_not_called()

    def test_foreign_explicit_alias_unsupported_and_disappearing_graphs_refuse(self):
        self.b_path.touch()
        alias = self.root / "foreign-alias.qcow2"
        alias.symlink_to(self.a_path)
        definitions = (
            f"<disk type='file' device='disk'><driver type='qcow2'/><source file='{self.a_path}'/></disk>",
            f"<disk type='file' device='disk'><driver type='qcow2'/><source file='{alias}'/></disk>",
            "<disk type='network' device='disk'><source protocol='rbd' name='unsupported'/></disk>",
            "<disk type='file' device='disk'><source/></disk>",
        )
        for devices in definitions:
            xml = "<domain><devices>" + devices + "</devices></domain>"

            def foreign_command(argv, **kwargs):
                if "list" in argv:
                    return self.selected["id"] + "\n" + self.guest["id"]
                if "dumpxml" in argv:
                    return xml
                return self.command(argv, **kwargs)

            with self.subTest(devices=devices), patch.object(
                guest_control, "command", side_effect=foreign_command,
            ), self.assertRaises(RunError) as failure:
                self.power()
            self.assertEqual(failure.exception.attribution["phase"], "foreign_domain_graph")
            self.no_rpc()

        def disappearing(argv, **kwargs):
            if "list" in argv:
                return self.selected["id"] + ("\n" + self.guest["id"] if "--persistent" not in argv and "--all" in argv else "")
            return self.command(argv, **kwargs)

        with patch.object(guest_control, "command", side_effect=disappearing):
            with self.assertRaisesRegex(RunError, "changed during"):
                self.power()
        self.no_rpc()

    def test_foreign_shared_immutable_base_and_omitted_unrelated_backing_stay_supported(self):
        for path in (self.owned_base, self.root / "unrelated.qcow2"):
            path.touch(exist_ok=True)
            xml = (
                "<domain><devices><disk type='file' device='disk'><driver type='qcow2'/>"
                f"<source file='{path}'/></disk></devices></domain>"
            )

            def foreign_command(argv, **kwargs):
                if "list" in argv:
                    return self.selected["id"] + "\n" + self.guest["id"]
                if "dumpxml" in argv:
                    return xml
                return self.command(argv, **kwargs)

            with self.subTest(path=path.name), patch.object(guest_control, "command", side_effect=foreign_command):
                self.assertTrue(self.power()["changed"])

    def test_dynamic_overlay_owner_is_not_publisher_uid_requirement(self):
        verify = self.storage.verify

        def dynamic_owner(*args):
            info = verify(*args)
            return SimpleNamespace(st_uid=os.getuid() + 1, st_dev=info.st_dev, st_ino=info.st_ino)

        with patch.object(self.storage, "verify", side_effect=dynamic_owner):
            self.assertTrue(self.power()["changed"])


class AttributionTests(GraphFixture):
    def test_selected_member_reasons_are_finite_and_legacy_errors_stay_plain(self):
        self.assertIsNone(RunError("legacy refusal").attribution)
        self.assertEqual(str(RunError("legacy refusal")), "legacy refusal")
        alias = self.root / "synthetic-sensitive-alias"
        alias.symlink_to(self.b_path)
        for reason in ("canonical_path", "device", "inode", "format", "shape"):
            record = copy.deepcopy(self.capture)
            member = record["members"][0]
            if reason == "canonical_path":
                member["path"] = str(alias)
            elif reason in ("device", "inode"):
                member[reason] += 1
            elif reason == "format":
                member["format"] = "unsupported"
            else:
                record["members"] = []
            with self.subTest(reason=reason), self.assertRaises(RunError) as failure:
                with guest_control.storage_attribution("selected_domain", "selected", 1):
                    refs.validated_chain(record)
            self.assertEqual(failure.exception.attribution["reason"], reason)
            self.assertNotIn(str(self.root), str(failure.exception))

    def test_pending_failure_reports_finite_owner_member_and_reason_without_payload(self):
        self.guest["source_chain"] = self.capture
        self.store.save(self.b)
        self.b_path.unlink()
        with self.assertRaises(RunError) as failure:
            refs.assert_pending_unused(self.store, self.context, self.run["id"], self.a_disk)
        self.assertEqual(failure.exception.attribution, {
            "phase": "pending_managed_source", "owner_scope": "other", "guest_index": 0,
            "member_index": 0, "reason": "unavailable",
        })
        self.assertNotIn(str(self.b_path), str(failure.exception))
        self.assertIsInstance(failure.exception.__cause__, OSError)

    def test_finite_wrappers_never_echo_oserror_or_xml_payload(self):
        sensitive = "/synthetic/private/token-01234567-89ab-cdef-0123-456789abcdef"
        for phase in ("selected_domain", "foreign_domain_graph"):
            with self.subTest(phase=phase), self.assertRaises(RunError) as failure:
                with guest_control.storage_attribution(phase, "other", 999999):
                    raise OSError(sensitive)
            self.assertNotIn(sensitive, str(failure.exception))
            self.assertEqual(failure.exception.attribution["guest_index"], 65535)
            self.assertIsInstance(failure.exception.__cause__, OSError)
