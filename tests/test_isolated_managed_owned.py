"""Mocked prospective endpoint/settled-failure contracts; no native RPCs."""

import contextlib
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isolated_runs import admission, backends, base_cache, cli, context, cooperative_stop, discovery, guest_control, managed_owned
from isolated_runs.state import RunError, Store, lock

HOST = "00000000-0000-4000-8000-000000000001"
CAPS = f"<capabilities><host><uuid>{HOST}</uuid></host><guest/></capabilities>"


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.storage = Mock()
        self.view = {"boot": "current", "storage": [3, 4], "namespaces": [1, 2]}
        self.endpoint = {"parents": [[1, 2]], "socket": [1, 3]}
        self.binding = {
            "protocol": managed_owned.PROTOCOL, "endpoint": self.endpoint, "view": self.view,
            "supervisor": {"pid": 20, "start": "100"}, "daemon_host_uuid": HOST,
        }

    def test_socket_0666_is_valid_without_systemd_daemon_or_sudo_queries(self):
        parent = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755, st_dev=1, st_ino=2)
        sock = SimpleNamespace(st_uid=0, st_mode=stat.S_IFSOCK | 0o666, st_dev=1, st_ino=3)
        with patch.object(os, "open", return_value=9), patch.object(os, "close"), patch.object(
            os, "fstat", return_value=parent,
        ), patch.object(os, "stat", return_value=sock):
            self.assertEqual([1, 3], managed_owned.socket_binding()["socket"])
            sock.st_mode = stat.S_IFLNK | 0o777
            with self.assertRaises(RunError):
                managed_owned.socket_binding()
            sock.st_mode = stat.S_IFSOCK | 0o666
            parent.st_mode |= 0o020
            with self.assertRaises(RunError):
                managed_owned.socket_binding()

    def test_view_endpoint_storage_boot_changes_refuse_before_rpc(self):
        for endpoint, view in (
            ({"socket": [1, 99]}, self.view),
            (self.endpoint, {**self.view, "boot": "new"}),
            (self.endpoint, {**self.view, "storage": [3, 99]}),
            (self.endpoint, {**self.view, "namespaces": [2, 99]}),
        ):
            with patch.object(managed_owned, "socket_binding", return_value=endpoint), patch.object(
                managed_owned, "self_view", return_value=view,
            ), patch.object(os, "pidfd_open") as pidfd:
                with self.assertRaises(RunError):
                    managed_owned.validate(self.binding, self.storage)
            pidfd.assert_not_called()

    def test_unsupported_binding_refuses_before_generation_allocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = SimpleNamespace(role=temporary, scenario="fixture", backend="kvm")
            config = {"platforms": [{"_base_binding": {"key": "fixture"}}]}
            store = Mock()
            with patch.object(cli.shutil, "which", return_value="/tool"), patch.object(
                cli, "managed_environment", return_value={},
            ), patch.object(cli, "parse_configuration", return_value=config), patch.object(
                cli, "validate_platforms", return_value=config["platforms"],
            ), patch.object(cli, "podman_context", return_value={}), patch.object(
                managed_owned, "capture", side_effect=RunError("unsupported endpoint"),
            ):
                with self.assertRaisesRegex(RunError, "unsupported endpoint"):
                    cli.run(args, store)
            store.allocate.assert_not_called()

    def test_live_origin_birth_pidfd_and_ancestry_cannot_be_adopted_by_an_old_run(self):
        process = {"pid": 20, "parent": 1, "start": "100", "uid": os.getuid()}
        for current, ready in ((process, []), ({**process, "start": "101"}, []), (process, [9])):
            with patch.object(managed_owned, "socket_binding", return_value=self.endpoint), patch.object(
                managed_owned, "self_view", return_value=self.view,
            ), patch.object(os, "pidfd_open", return_value=9), patch.object(os, "close"), patch(
                "select.select", return_value=(ready, [], []),
            ), patch.object(managed_owned.processes, "process", return_value=current):
                if current == process and not ready:
                    managed_owned.validate(self.binding, self.storage)
                else:
                    with self.assertRaises(RunError):
                        managed_owned.validate(self.binding, self.storage)
        unrelated = {**process, "pid": 30, "parent": 30}
        with patch.object(managed_owned, "socket_binding", return_value=self.endpoint), patch.object(
            managed_owned, "self_view", return_value=self.view,
        ), patch.object(os, "pidfd_open", return_value=9), patch.object(os, "close"), patch(
            "select.select", return_value=([], [], []),
        ), patch.object(managed_owned.processes, "process", side_effect=lambda pid: process if pid == 20 else unrelated):
            with self.assertRaisesRegex(RunError, "original live execution"):
                managed_owned.validate(self.binding, self.storage)

    def test_all_secondary_commands_use_explicit_legacy_unix_uri_even_with_environment_override(self):
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            self.assertNotIn(argv[0], ("sudo", "ip", "systemctl"))
            self.assertEqual(subprocess.DEVNULL, kwargs["stdin"])
            return SimpleNamespace(returncode=0, stdout=CAPS if argv[-1] == "capabilities" else "", stderr="")
        with patch.object(managed_owned, "validate"), patch.object(discovery.subprocess, "run", side_effect=run), patch.dict(
            os.environ, {"LIBVIRT_DEFAULT_URI": "qemu+ssh://untrusted/system"},
        ):
            with managed_owned.transport(self.binding, self.storage):
                discovery.command(discovery.VIRSH + ["net-destroy", str(uuid.uuid4())])
                discovery.command(["virt-install", "--connect", "qemu:///system", "--print-xml"])
                with self.assertRaisesRegex(RunError, "secondary"):
                    discovery.command(["virsh", "list"])
        self.assertTrue(calls)
        self.assertTrue(all(argv[1:3] == ["--connect", managed_owned.URI] for argv in calls))

    def test_changed_daemon_identity_refuses_mutation(self):
        with patch.object(managed_owned, "validate"), patch.object(
            discovery.subprocess, "run",
            return_value=SimpleNamespace(returncode=0, stdout=CAPS.replace(HOST, str(uuid.uuid4())), stderr=""),
        ) as run:
            with self.assertRaisesRegex(RunError, "daemon capability"):
                with managed_owned.transport(self.binding, self.storage):
                    discovery.command(discovery.VIRSH + ["net-destroy", str(uuid.uuid4())])
        self.assertEqual(1, run.call_count)  # Only read-only capabilities, never destroy.

    def test_explicit_invalid_capability_never_falls_back_to_legacy(self):
        data = {
            "context": {}, "managed_cache_owned": None, "mode": "supervised", "backend": "kvm",
            "mutation_protocol": "sealed-v1", "admission_protocol": admission.PROTOCOL,
        }
        backend = SimpleNamespace(data=data, storage=self.storage)
        action = Mock()
        guarded = managed_owned.backend_scope(action)
        with patch.object(managed_owned, "socket_binding", return_value=self.endpoint):
            with self.assertRaises(RunError):
                guarded(backend)
        action.assert_not_called()

    def test_supervised_guest_stop_start_bind_inspections_secondary_queries_and_rpc(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Mock(root=Path(temporary))
            store.directory.return_value = Path(temporary)
            guest = {"id": str(uuid.uuid4()), "logical": "node"}
            worker = {"pid": 9999, "boot": "fixture", "start": "1"}
            data = {
                "id": str(uuid.uuid4()), "context": {"libvirt": "qemu:///system"},
                "backend": "kvm", "mode": "supervised", "mutation_protocol": "sealed-v1",
                "admission_protocol": admission.PROTOCOL, managed_owned.KEY: self.binding, "guests": [guest],
            }
            for action, before, after, verb in (
                ("guest-stop", "running", "shut-off", "destroy"),
                ("guest-start", "shut-off", "running", "start"),
            ):
                operation = guest_control.intent(SimpleNamespace(action=action, guest="node"), guest, worker)
                calls, states = [], iter((before, after))
                def run(argv, **kwargs):
                    calls.append(argv)
                    self.assertEqual(["--connect", managed_owned.URI], argv[1:3])
                    return SimpleNamespace(returncode=0, stdout=CAPS if argv[-1] == "capabilities" else "", stderr="")
                def inspect(backend, target):
                    guest_control.command(discovery.VIRSH + ["domstate", target["id"]])
                    return next(states)
                def exclusive(backend, target):
                    guest_control.command(discovery.VIRSH + ["list", "--all", "--uuid"])
                with patch.object(managed_owned, "validate"), patch.object(
                    discovery.subprocess, "run", side_effect=run,
                ), patch.object(guest_control, "inspect_domain", side_effect=inspect), patch.object(
                    guest_control, "assert_exclusive", side_effect=exclusive,
                ):
                    result = guest_control.execute(store, data, operation)
                self.assertEqual(after, result["state"])
                self.assertEqual(1, sum(argv[3:] == [verb, guest["id"]] for argv in calls))
                self.assertTrue(any(argv[3] == "list" for argv in calls))
                self.assertFalse(managed_owned.active())

    def test_guest_control_changed_endpoint_or_original_supervisor_refuses_before_inspection(self):
        store = Mock()
        guest = {"id": str(uuid.uuid4()), "logical": "node"}
        operation = guest_control.intent(
            SimpleNamespace(action="guest-stop", guest="node"), guest,
            {"pid": 9999, "boot": "fixture", "start": "1"},
        )
        data = {
            "id": str(uuid.uuid4()), "context": {"libvirt": "qemu:///system"},
            "backend": "kvm", "mode": "supervised", "mutation_protocol": "sealed-v1",
            "admission_protocol": admission.PROTOCOL, managed_owned.KEY: self.binding, "guests": [guest],
        }
        for reason in ("endpoint replaced", "original supervisor exited"):
            with patch.object(managed_owned, "validate", side_effect=RunError(reason)), patch.object(
                guest_control, "inspect_domain",
            ) as inspect, patch.object(discovery.subprocess, "run") as run:
                with self.assertRaisesRegex(RunError, reason):
                    guest_control.execute(store, data, operation)
            inspect.assert_not_called()
            run.assert_not_called()

    def test_initial_endpoint_classification_refuses_before_allocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = SimpleNamespace(role=temporary, scenario="fixture", backend="kvm")
            config = {"platforms": [{"_base_binding": {"key": "fixture"}}]}
            store = Mock()
            with patch.object(cli.shutil, "which", return_value="/tool"), patch.object(
                cli, "managed_environment", return_value={},
            ), patch.object(cli, "parse_configuration", return_value=config), patch.object(
                cli, "validate_platforms", return_value=config["platforms"],
            ), patch.object(cli, "podman_context", return_value={}), patch.object(
                managed_owned, "socket_binding", return_value=self.endpoint,
            ), patch.object(managed_owned, "self_view", return_value=self.view), patch.object(
                managed_owned.processes, "process", return_value={"pid": 20, "start": "100", "uid": 1000},
            ), patch.object(os, "getuid", return_value=1000), patch.object(
                managed_owned, "validate",
            ), patch.object(discovery.subprocess, "run", return_value=SimpleNamespace(
                returncode=0, stdout=CAPS, stderr="",
            )), patch.object(
                managed_owned, "endpoint_observations", side_effect=RunError("unsupported initial attachment"),
            ) as observations:
                with self.assertRaisesRegex(RunError, "unsupported initial attachment"):
                    cli.run(args, store)
            observations.assert_called_once_with()
            store.allocate.assert_not_called()

    def test_warm_entry_validation_failure_is_before_allocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            args = SimpleNamespace(role=temporary, scenario="fixture", backend="kvm")
            config = {"platforms": [{"_base_binding": {"key": "fixture"}}]}
            store = Mock()
            with patch.object(cli.shutil, "which", return_value="/tool"), patch.object(
                cli, "managed_environment", return_value={},
            ), patch.object(cli, "parse_configuration", return_value=config), patch.object(
                cli, "validate_platforms", return_value=config["platforms"],
            ), patch.object(cli, "podman_context", return_value={}), patch.object(
                managed_owned, "capture", return_value={},
            ), patch.object(managed_owned, "transport", return_value=contextlib.nullcontext()), patch(
                "isolated_runs.storage_references.private_pending_claims", return_value=[],
            ), patch.object(base_cache.BaseCache, "lookup", side_effect=base_cache.CacheValidationFailure("bad warm entry")):
                with self.assertRaisesRegex(base_cache.CacheValidationFailure, "bad warm entry"):
                    cli.run(args, store)
            store.allocate.assert_not_called()


class EndpointTests(unittest.TestCase):
    def setUp(self):
        self.identity = str(uuid.uuid4())
        self.intent = {"id": self.identity, "name": "itr-" + self.identity.replace("-", "")[:24]}
        bridge = "it" + self.identity.replace("-", "")[:12]
        self.network = (
            f"<network><name>{self.intent['name']}</name><uuid>{self.identity}</uuid>"
            f'<bridge name="{bridge}"/><forward mode="nat"/>'
            f'<domain name="{self.intent["name"]}.test" localOnly="yes"/>'
            '<ip address="10.0.0.1" netmask="255.255.255.0"><dhcp>'
            '<range start="10.0.0.210" end="10.0.0.250"/></dhcp></ip></network>'
        )
        self.domain_id = str(uuid.uuid4())
        self.interface = ""
        self.persistent_network = False
        self.calls = []

    def query(self, argv, **kwargs):
        self.calls.append(argv)
        self.assertEqual(discovery.VIRSH, argv[:3])
        action, *flags = argv[3:]
        if action == "net-list":
            return self.identity if "--persistent" not in flags or self.persistent_network else ""
        if action == "net-dumpxml":
            return self.network
        if action == "list":
            return self.domain_id
        if action == "dumpxml":
            return f"<domain><uuid>{self.domain_id}</uuid><devices>{self.interface}</devices></domain>"
        raise AssertionError(argv)

    def observe(self):
        with patch.object(discovery, "command", side_effect=self.query):
            return managed_owned.endpoint_unused(self.intent, "10.0.0.0/24")

    def test_transient_owned_network_and_complete_active_persistent_xml_without_ip(self):
        self.assertTrue(self.observe())
        xml_calls = [argv for argv in self.calls if argv[3] == "dumpxml"]
        self.assertEqual(2, len(xml_calls))
        self.assertIn("--inactive", xml_calls[1])

    def test_owned_name_and_uuid_references_including_inactive_refuse(self):
        for reference in (self.intent["name"], self.identity):
            self.interface = f'<interface type="network"><source network="{reference}"/></interface>'
            with self.assertRaisesRegex(RunError, "referenced"):
                self.observe()

    def inactive_query(self, argv, **kwargs):
        if argv[3] == "list":
            return self.domain_id if "--all" in argv else ""
        if argv[3] == "domstate":
            return "shut off"
        return self.query(argv, **kwargs)

    def test_inactive_plain_other_literal_dangling_network_is_disjoint_and_preflight_supported(self):
        # Sanitized shape of the captured native refusal: a persistent shut-off
        # domain with only source network="itr-<24 hex>", absent from net-list.
        other = "itr-" + "f" * 24
        self.interface = (
            '<interface type="network"><mac address="52:54:00:00:00:01"/>'
            f'<source network="{other}"/><model type="virtio"/>'
            '<address type="pci" domain="0x0000" bus="0x01" slot="0x00" function="0x0"/>'
            '</interface>'
        )
        with patch.object(discovery, "command", side_effect=self.inactive_query):
            first = managed_owned.endpoint_unused(self.intent, "10.0.0.0/24")
            self.assertEqual(first, managed_owned.endpoint_unused(self.intent, "10.0.0.0/24"))
            self.assertTrue(managed_owned.endpoint_observations())
        self.assertTrue(any(row[:2] == ("state", self.domain_id) for row in first))

    def test_dangling_name_exception_never_hides_target_uuid_bridge_mixed_or_opaque_sources(self):
        other = "itr-" + "f" * 24
        bridge = "it" + self.identity.replace("-", "")[:12]
        forms = [
            f'<source network="{reference}"/>' for reference in (
                self.intent["name"], self.identity, bridge, str(uuid.uuid4()),
                "f" * 32, "bad name", "../other", "other:ambiguous",
            )
        ] + [
            f'<source network="{other}" bridge="alias"/>',
            f'<source network="{other}" portgroup="unknown"/>',
            f'<source network="{other}"><seclabel/></source>',
            f'<source network="{other}"/>opaque',
            f'<source network="{other}"/><source network="{other}"/>',
            f'<source network="{other}"/><actual type="bridge"><source bridge="alias"/></actual>',
            f'<source network="{other}"/><script path="/opaque"/>',
            f'<source network="{other}"/><target dev="alias" managed="no"/>',
        ]
        for form in forms:
            self.interface = '<interface type="network">' + form + "</interface>"
            with self.subTest(form=form), patch.object(discovery, "command", side_effect=self.inactive_query):
                with self.assertRaises(RunError):
                    managed_owned.endpoint_unused(self.intent, "10.0.0.0/24")

    def test_missing_literal_requires_shutoff_persistent_inactive_not_unknown_or_live_state(self):
        self.interface = '<interface type="network"><source network="itr-other-absent"/></interface>'
        for state in ("paused", "running", "unknown", ""):
            def query(argv, **kwargs):
                return state if argv[3] == "domstate" else self.inactive_query(argv, **kwargs)
            with self.subTest(state=state), patch.object(discovery, "command", side_effect=query):
                with self.assertRaises(RunError):
                    managed_owned.endpoint_observations()
        # Existing active-domain behavior stays strict even for the same literal.
        with patch.object(discovery, "command", side_effect=self.query):
            with self.assertRaises(RunError):
                managed_owned.endpoint_observations()

    def test_parallel_peer_on_distinct_daemon_managed_network_is_not_a_dependency(self):
        peer = str(uuid.uuid4())
        peer_name = "itr-" + peer.replace("-", "")[:24]
        peer_bridge = "it" + peer.replace("-", "")[:12]
        peer_xml = (
            f"<network><name>{peer_name}</name><uuid>{peer}</uuid>"
            f'<bridge name="{peer_bridge}"/><forward mode="nat"/></network>'
        )
        self.interface = f'<interface type="network"><source network="{peer_name}" bridge="{peer_bridge}"/></interface>'
        def query(argv, **kwargs):
            if argv[3] == "net-list":
                return "" if "--persistent" in argv else self.identity + "\n" + peer
            if argv[3:5] == ["net-dumpxml", peer]:
                return peer_xml
            return self.query(argv, **kwargs)
        with patch.object(discovery, "command", side_effect=query):
            self.assertTrue(managed_owned.endpoint_unused(self.intent, "10.0.0.0/24"))
            peer_xml = peer_xml.replace('mode="nat"', 'mode="bridge"')
            with self.assertRaisesRegex(RunError, "alias"):
                managed_owned.endpoint_unused(self.intent, "10.0.0.0/24")

    def test_unreferenced_active_and_persistent_network_definitions_are_independently_classified(self):
        peer = str(uuid.uuid4())
        plain = (
            f"<network><name>default</name><uuid>{peer}</uuid>"
            '<bridge name="virbr0" stp="on" delay="0"/><forward mode="nat">'
            '<nat><port start="1024" end="65535"/></nat></forward>'
            '<ip address="192.168.122.1" netmask="255.255.255.0"><dhcp>'
            '<range start="192.168.122.2" end="192.168.122.254"/></dhcp></ip></network>'
        )
        for inactive in (False, True):
            for unsafe in (
                plain.replace('mode="nat"', 'mode="nat" dev="alias"'),
                plain.replace("<nat>", '<interface dev="alias"/><nat>'),
                plain.replace("</network>", '<extension dev="alias"/></network>'),
                plain.replace('mode="nat"', 'mode="bridge"'),
                plain.replace("</network>", '<q:opaque xmlns:q="urn:qemu"/></network>'),
                plain.replace("<network>", '<network xmlns:q="urn:qemu" q:device="alias">'),
            ):
                def query(argv, **kwargs):
                    action, *flags = argv[3:]
                    if action == "net-list":
                        if "--persistent" in flags:
                            return peer if inactive else ""
                        if "--all" in flags:
                            return self.identity + "\n" + peer
                        return self.identity if inactive else self.identity + "\n" + peer
                    if action == "net-dumpxml" and flags[0] == peer:
                        return unsafe
                    if action == "list":
                        return ""  # No domains: the network itself is a consumer.
                    return self.query(argv, **kwargs)
                with self.subTest(inactive=inactive, unsafe=unsafe), patch.object(
                    discovery, "command", side_effect=query,
                ):
                    with self.assertRaises(RunError):
                        managed_owned.endpoint_unused(self.intent, "10.0.0.0/24")
        # The ordinary default NAT form and unrelated address-only routes are
        # deliberately supported; no kernel/interface query is needed.
        for xml in (
            plain,
            plain.replace('mode="nat"', 'mode="route"').replace(
                '<nat><port start="1024" end="65535"/></nat>', "",
            ).replace(
                "</network>", '<route address="172.16.0.0" prefix="16" gateway="192.168.122.2"/></network>',
            ),
        ):
            managed_owned.classify_network(ET.fromstring(xml), "10.0.0.0/24")
        for route in (
            '<route address="10.0.0.0" prefix="24" gateway="192.168.122.2"/>',
            '<route address="172.16.0.0" prefix="16" gateway="10.0.0.1"/>',
            '<route address="172.16.0.0" prefix="16" gateway="192.168.122.2" dev="alias"/>',
        ):
            with self.assertRaises(RunError):
                managed_owned.classify_network(ET.fromstring(plain.replace("</network>", route + "</network>")), "10.0.0.0/24")

    def test_unsupported_alias_opaque_and_unresolvable_attachments_refuse(self):
        for interface in (
            '<interface type="bridge"><source bridge="alias"/></interface>',
            '<interface type="direct"><source dev="eth0"/></interface>',
            '<interface type="network"><source network="unknown"/></interface>',
            '<hostdev mode="subsystem"/>',
            '<qemu:commandline xmlns:qemu="urn:qemu"><qemu:arg value="opaque"/></qemu:commandline>',
        ):
            self.interface = interface
            with self.assertRaises(RunError):
                self.observe()

    def test_persistent_conversion_and_incomplete_inventory_refuse(self):
        self.persistent_network = True
        with self.assertRaisesRegex(RunError, "transient"):
            self.observe()
        with patch.object(discovery, "command", side_effect=[self.identity, "", ""]):
            with self.assertRaisesRegex(RunError, "Incomplete"):
                managed_owned.inventory(discovery.command, network=True)

    def test_changing_endpoint_inventory_is_not_negative_dependency_proof(self):
        first = True
        def changing(argv, **kwargs):
            nonlocal first
            if argv[3:] == ["list", "--all", "--uuid"]:
                if not first:
                    return ""
                first = False
            return self.query(argv, **kwargs)
        with patch.object(discovery, "command", side_effect=changing):
            with self.assertRaisesRegex(RunError, "Incomplete|changed"):
                managed_owned.endpoint_unused(self.intent, "10.0.0.0/24")

    def test_endpoint_network_cleanup_is_exact_uuid_graph_locked_and_has_no_host_absence_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Store(Path(temporary) / "state")
            data = store.allocate("kvm", {}, lambda: [], Path(temporary), "fixture")
            self.intent["domain_ownership"] = {
                "version": 1, "protocol": "create-intent-v1", "generation": data["id"], "domains": [],
            }
            data.update(
                mode="supervised", mutation_protocol="sealed-v1", admission_protocol=admission.PROTOCOL,
                managed_cache_owned={"protocol": managed_owned.PROTOCOL}, network=self.intent,
            )
            store.save(data)
            backend = backends.Backend(store, data)
            def snapshot(*args):
                with self.assertRaises(RunError):
                    with lock(store.root / ".storage-graph.lock", blocking=False):
                        self.fail("endpoint observation escaped graph lock")
                return ["stable"]
            with patch.object(managed_owned, "transport", return_value=contextlib.nullcontext()), patch.object(
                managed_owned, "endpoint_unused", side_effect=snapshot,
            ) as observed, patch.object(backends, "command") as command, patch.object(
                backends, "libvirt_networks", return_value=[],
            ), patch.object(backends, "assert_network_unused", side_effect=AssertionError("legacy path")):
                backend.destroy_network()
            self.assertEqual(2, observed.call_count)
            command.assert_called_once_with(discovery.VIRSH + ["net-destroy", self.identity])
            result = store.load(data["id"])
            self.assertIsNone(result["network"])
            self.assertFalse(result["managed_cleanup_receipts"][0]["host_bridge_absence_proven"])
            # The same ordinary old record still goes through the old strict
            # resolver, never prospective endpoint-only authority.
            result.pop(managed_owned.KEY)
            result["network"] = self.intent
            store.save(result)
            with patch.object(backends, "libvirt_networks", return_value=[ET.fromstring(self.network)]), patch.object(
                backends, "assert_network_unused", side_effect=RunError("old strict refusal"),
            ), patch.object(managed_owned, "endpoint_unused") as prospective:
                with self.assertRaisesRegex(RunError, "old strict refusal"):
                    backends.Backend(store, result).destroy_network()
            prospective.assert_not_called()

    def test_prospective_network_creation_participates_in_the_same_graph_lock(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Store(Path(temporary) / "state")
            data = store.allocate(
                "kvm", {}, lambda: [], Path(temporary), "fixture",
                managed_cache_owned={"protocol": managed_owned.PROTOCOL},
            )
            backend = backends.Backend(store, data)
            def command(argv):
                self.assertEqual("net-create", argv[3])
                with self.assertRaises(RunError):
                    with lock(store.root / ".storage-graph.lock", blocking=False):
                        self.fail("prospective network writer escaped the graph lock")
            with patch.object(backend, "check_context"), patch.object(
                backend.storage, "probe",
            ), patch.object(backends, "libvirt_networks", return_value=[]), patch.object(
                backends, "command", side_effect=command,
            ):
                backend.network()
            self.assertIn("domain_ownership", store.load(data["id"])["network"])


class FailedCreateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.store = Store(Path(temporary.name) / "state")
        self.data = self.store.allocate(
            "kvm", {}, lambda: [], Path(temporary.name), "fixture",
            managed_cache_owned={"protocol": managed_owned.PROTOCOL},
        )
        self.run_id = self.data["id"]
        self.worker = {"pid": 123456, "start": "1", "boot": "fixture"}
        self.data.update(
            mode="supervised", status="running", mutation_protocol="sealed-v1",
            admission_protocol=admission.PROTOCOL, operations=[], workers=[self.worker],
            config={"platforms": []},
        )
        self.store.save(self.data)
        admission.initialize(self.store, self.run_id)

    def lifecycle(self, failure):
        @contextlib.contextmanager
        def boundary(*args, **kwargs):
            yield self.store.load(self.run_id), self.worker
        with patch.dict(os.environ, {"IDARSI_RUN_ID": self.run_id}), patch.object(
            context, "resolved",
        ), patch.object(admission, "mutation_boundary", side_effect=boundary), patch.object(
            cli, "Backend",
        ) as backend:
            backend.return_value.create.side_effect = failure
            cli.lifecycle(self.store, "create", self.run_id)

    def test_deterministic_failure_seals_failed_not_ready_and_can_drain_for_owned_cleanup(self):
        failure = cooperative_stop.SettledCreateFailure(self.run_id, "cache-publication-entry-source")
        with patch.object(admission, "registered_current", return_value=self.worker):
            with self.assertRaisesRegex(RunError, "clean only"):
                self.lifecycle(failure)
        result = self.store.load(self.run_id)
        operation = result["operations"][0]
        self.assertEqual("FAILED", operation["outcome"])
        self.assertEqual(operation["id"], operation["completion"])
        self.assertNotIn("instances_ready", result)
        self.assertNotEqual("cleaned", result["status"])
        drained = cooperative_stop.drain_mutations(self.store, self.run_id)
        self.assertEqual("FAILED", drained["operations"][0]["outcome"])
        with self.assertRaisesRegex(RunError, "cannot be retried"):
            self.lifecycle(None)

    def test_failed_create_releases_lease_only_after_owned_destroy_worker_seals(self):
        with patch.object(admission, "registered_current", return_value=self.worker):
            with self.assertRaises(RunError):
                self.lifecycle(cooperative_stop.SettledCreateFailure(self.run_id, "cache-lookup"))
        order = []
        def spawn(store, data, argv, env, cwd, operation):
            self.assertEqual("FAILED", data["operations"][0]["outcome"])
            worker = {"pid": 654321, "start": "2", "boot": "fixture"}
            operation["worker"] = worker
            data["workers"].append(worker)
            store.save(data)
            def wait():
                self.assertNotIn("completion", store.load(self.run_id)["operations"][-1])
                with patch.object(context, "members", return_value=[{"session": os.getsid(0)}]):
                    context.worker(store, self.run_id, operation["id"], "destroy")
                self.assertEqual("destroyed", store.load(self.run_id)["status"])
                return 0
            return SimpleNamespace(wait=wait)
        with patch.object(cli, "stop_workers", side_effect=lambda data: order.append("stop")), patch.object(
            cli, "spawn", side_effect=spawn,
        ), patch.object(context, "members", return_value=[]), patch.object(
            managed_owned, "validate",
        ), patch.object(context, "Backend") as backend:
            backend.return_value.destroy_guests.side_effect = lambda: order.append("owned-guests")
            backend.return_value.destroy_network.side_effect = lambda: order.append("owned-network")
            cli.cleanup(self.store, self.run_id)
        data = self.store.load(self.run_id)
        self.assertEqual("cleaned", data["status"])
        self.assertEqual(["stop", "owned-guests", "owned-network", "stop"], order)
        self.assertEqual("FAILED", data["operations"][0]["outcome"])
        self.assertTrue(all(op.get("completion") == op["id"] for op in data["operations"]))

    def test_dead_original_supervisor_refuses_cleanup_before_admission_or_signals(self):
        with patch.object(managed_owned, "validate", side_effect=RunError("original exited")), patch.object(
            admission, "close",
        ) as close, patch.object(cli, "stop_workers") as stop:
            with self.assertRaisesRegex(RunError, "original exited"):
                cli.cleanup(self.store, self.run_id)
        close.assert_not_called()
        stop.assert_not_called()

    def test_timeout_uncertain_rpc_unknown_failure_never_seals(self):
        for error in (
            RunError("uncertain RPC"), subprocess.TimeoutExpired("virsh", 1),
            OSError("journal failure"), ValueError("unknown"),
        ):
            self.data["operations"] = []
            self.store.save(self.data)
            with self.assertRaises(type(error)):
                self.lifecycle(error)
            result = self.store.load(self.run_id)
            self.assertNotIn("completion", result["operations"][0])
            with self.assertRaisesRegex(RunError, "Incomplete"):
                cooperative_stop.drain_mutations(self.store, self.run_id)

    def test_failed_completion_write_never_leaves_a_durable_seal(self):
        operation = {"id": "operation", "action": "create", "worker": self.worker}
        self.data["operations"] = [operation]
        self.store.save(self.data)
        with patch.object(admission, "registered_current", return_value=self.worker), patch.object(
            self.store, "save", side_effect=OSError("failed durable write"),
        ):
            with self.assertRaises(OSError):
                cooperative_stop.seal_failed_create(
                    self.store, self.run_id, "operation",
                    cooperative_stop.SettledCreateFailure(self.run_id, "cache-acquire-source"),
                )
        self.assertNotIn("completion", self.store.load(self.run_id)["operations"][0])

    def test_old_journal_cannot_use_a_failed_seal_or_synthesize_capability(self):
        self.data.pop(managed_owned.KEY)
        self.data["operations"] = [{
            "id": "operation", "completion": "operation", "action": "create", "worker": self.worker,
            "outcome": "FAILED", "failure_checkpoint": "cache-acquire-source",
        }]
        with self.assertRaisesRegex(RunError, "failed-create seal"):
            context.require_completed(self.data, quiescent=False)
        self.assertNotIn(managed_owned.KEY, self.data)

    def test_only_audited_source_checks_raise_settled_typed_failure(self):
        backend = backends.Backend(self.store, self.data)
        platform = {"_base_binding": {"key": "fixture"}, "install_timeout": 1}
        @contextlib.contextmanager
        def acquire(binding, checkpoint, timeout, *, source_check):
            source_check(binding)
            yield
        with patch.object(base_cache.BaseCache, "acquire", side_effect=acquire), patch.object(
            base_cache, "verify_sources", side_effect=base_cache.SourceValidationFailure("changed"),
        ), patch.object(managed_owned, "validate"):
            with self.assertRaises(cooperative_stop.SettledCreateFailure) as error:
                backend.cached_platform(platform, 0)
        self.assertEqual("cache-acquire-source", error.exception.checkpoint)
        with patch.object(base_cache.BaseCache, "acquire", side_effect=acquire), patch.object(
            base_cache, "verify_sources", side_effect=RunError("unknown failure"),
        ):
            with self.assertRaises(RunError) as error:
                backend.cached_platform(platform, 0)
        self.assertNotIsInstance(error.exception, cooperative_stop.SettledCreateFailure)

    def test_cache_lookup_deterministic_validation_failure_but_not_unknown_exception_seals(self):
        backend = backends.Backend(self.store, self.data)
        platform = {"_base_binding": {"key": "fixture"}, "install_timeout": 1}
        for error in (base_cache.CacheValidationFailure("changed cache"), RunError("uncertain qemu-img")):
            with patch.object(base_cache.BaseCache, "acquire", return_value=contextlib.nullcontext()), patch.object(
                base_cache.BaseCache, "lookup", side_effect=error,
            ), patch.object(managed_owned, "validate"):
                with self.assertRaises(RunError) as raised:
                    backend.cached_platform(platform, 0)
            self.assertEqual(
                isinstance(error, base_cache.CacheValidationFailure),
                isinstance(raised.exception, cooperative_stop.SettledCreateFailure),
            )

    def test_guest_base_checks_only_type_pure_failures_at_the_two_audited_boundaries(self):
        backend = backends.Backend(self.store, self.data)
        cache = Mock()
        for checkpoint in ("guest-base-before-publication", "guest-base-before-customize"):
            for failure in (
                base_cache.CacheValidationFailure("deterministic cache validation"),
                RunError("uncertain helper"), OSError("journal failure"),
                subprocess.TimeoutExpired("qemu-img", 1),
            ):
                cache.verify_bound_image.side_effect = failure
                expected_type = (
                    cooperative_stop.SettledCreateFailure
                    if isinstance(failure, base_cache.CacheValidationFailure) else type(failure)
                )
                with patch.object(managed_owned, "validate"):
                    with self.assertRaises(expected_type) as raised:
                        backend.verify_guest_base(cache, {}, "/fixture", checkpoint)
                self.assertEqual(
                    isinstance(failure, base_cache.CacheValidationFailure),
                    isinstance(raised.exception, cooperative_stop.SettledCreateFailure),
                )
                if isinstance(raised.exception, cooperative_stop.SettledCreateFailure):
                    self.assertEqual(checkpoint, raised.exception.checkpoint)
                self.assertEqual([], self.store.load(self.run_id)["operations"])
        with self.assertRaisesRegex(RunError, "Unsupported"):
            backend.verify_guest_base(cache, {}, "/fixture", "after-uncertain-rpc")

    def test_guest_base_failure_before_publication_cannot_allocate_an_overlay(self):
        backend = backends.Backend(self.store, self.data)
        guest = {"id": str(uuid.uuid4()), "name": "itr-" + uuid.uuid4().hex}
        with patch.object(backend, "owned_domain", return_value=None), patch.object(
            base_cache.BaseCache, "verify_bound_image", side_effect=base_cache.CacheValidationFailure("bad base"),
        ), patch.object(managed_owned, "validate"), patch.object(
            backends.Storage, "publish",
        ) as publish:
            with self.assertRaises(cooperative_stop.SettledCreateFailure) as error:
                backend.create_domain(guest, {"image_path": "/fixture", "_base_binding": {"key": "fixture"}}, 0)
        self.assertEqual("guest-base-before-publication", error.exception.checkpoint)
        publish.assert_not_called()


if __name__ == "__main__":
    unittest.main()
