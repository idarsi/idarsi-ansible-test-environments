"""Cheap in-process assembly: real controller, admission, gates, ledger, cleanup.

Native process/session observations and SSH/libvirt are simulated. SSH uses
anonymous pipes and a short local responder thread, never a network connection.
Storage contains tiny dummy files, not guest images. This is not native runtime
qualification or an installed Molecule configuration-bridge test.
"""

import contextlib
import copy
import io
import ipaddress
import json
import os
import sys
import tempfile
import threading
import unittest
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import Mock, patch

from fixture_umask import preserve_umask

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import (
    admission,
    backends,
    cli,
    context,
    guest_control,
    network_references,
    processes,
    rhsm,
    rhsm_provider,
)
from isolated_runs.state import Store, atomic_json
from isolated_runs.storage import Storage

CANARY = "DUMMY-INTEGRATION-KEY-CANARY"


class PipeSSH:
    """Only anonymous-FD I/O is real; no executable or socket is opened."""

    def __init__(self, respond):
        source, sink = os.pipe()
        output, destination = os.pipe()
        self.stdin = os.fdopen(sink, "wb", buffering=0)
        self.stdout = os.fdopen(output, "rb", buffering=0)
        self.returncode = None
        self.failed = False

        def serve():
            try:
                with os.fdopen(source, "rb") as stream:
                    request = json.loads(stream.read(16385))
                response = respond(request)
                if response is None:
                    self.returncode = 255
                else:
                    os.write(destination, json.dumps(response).encode() + b"\n")
                    self.returncode = 0
            except BaseException:  # noqa: BLE001 - never print a credential-bearing assertion
                self.failed = True
                self.returncode = 255
            finally:
                os.close(destination)

        self.thread = threading.Thread(target=serve, daemon=True)
        self.thread.start()

    def wait(self, timeout=None):
        self.thread.join(timeout or 1)
        if self.thread.is_alive():
            raise AssertionError("Mock SSH responder did not settle")
        if self.failed:
            raise AssertionError("Mock SSH responder assertion failed (redacted)")
        return self.returncode

    def poll(self):
        return self.returncode

    def kill(self):
        self.returncode = 255


class AssembledLifecycleTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="rhsm-assembly-", dir="/tmp/opencode"
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.uid = os.getuid()
        self.sid = 9999
        self.worker_active = False
        self.next_pid = 500
        self.children = []
        self.events = []
        self.requests = []
        self.consumer = str(uuid.uuid4())
        self.server_identity = None
        self.registration_lost_ack = False
        self.cleanup_unreachable = False
        self.close_on_preflight = False
        self.domain_present = True
        self.domain_running = True
        self.network_present = True
        self.role = self.root / "role"
        self.role.mkdir(mode=0o700)
        self.scenario = "kvm-rhel"
        scenario = self.role / "molecule" / self.scenario
        scenario.mkdir(parents=True)
        self.source = scenario / "molecule.yml"
        self.source.write_text("---\n")
        self.store = Store(self.root / "state")
        self.data = self.store.allocate(
            "kvm",
            {"libvirt": "qemu:///system", "podman": {}},
            list,
            self.role,
            self.scenario,
        )
        self.run_id = self.data["id"]
        self.directory = self.store.directory(self.run_id)
        self.ephemeral = self.root / "ephemeral"
        self.ephemeral.mkdir(mode=0o700)
        self.storage = Storage(self.root / "storage")
        self.storage.root.mkdir(mode=0o700)
        disk = self.storage.root / ("itr-" + uuid.uuid4().hex + ".qcow2")
        disk.write_bytes(b"dummy, not a VM image")
        info = disk.stat()
        member = {
            "path": str(disk),
            "device": info.st_dev,
            "inode": info.st_ino,
            "format": "qcow2",
        }
        self.guest = {
            "logical": "database",
            "name": "itr-" + uuid.uuid4().hex,
            "id": str(uuid.uuid4()),
            "disks": [
                {
                    **member,
                    "name": "root",
                    "serial": "itr-root",
                    "image_chain": {
                        "version": 1,
                        "complete": True,
                        "provenance": "qemu-img-before-start",
                        "members": [member],
                    },
                }
            ],
        }
        self.disk = disk
        self.network_id = str(uuid.uuid4())
        self.network_name = "itr-" + self.network_id.replace("-", "")[:24]
        self.bridge = "it" + self.network_id.replace("-", "")[:12]
        subnet = ipaddress.ip_network(self.data["subnet"])
        self.network_xml = ET.fromstring(
            f"<network><uuid>{self.network_id}</uuid><name>{self.network_name}</name>"
            f"<bridge name='{self.bridge}'/><forward mode='nat'/>"
            f"<domain name='{self.network_name}.test' localOnly='yes'/>"
            f"<ip address='{subnet[1]}' netmask='255.255.255.0'><dhcp>"
            f"<range start='{subnet[210]}' end='{subnet[250]}'/></dhcp></ip></network>"
        )
        self.domain_xml = (
            f"<domain><uuid>{self.guest['id']}</uuid><name>{self.guest['name']}</name>"
            f"<description>idarsi-run:{self.run_id}</description><devices>"
            f"<disk type='file' device='disk'><driver type='qcow2'/><source file='{disk}'/>"
            "<target bus='virtio'/><serial>itr-root</serial><backingStore/></disk>"
            f"<interface type='network'><source network='{self.network_name}'/></interface>"
            "</devices></domain>"
        )
        key = self.directory / "kvm_ed25519"
        key.write_text("DUMMY-IDENTITY-NOT-A-KEY")
        key.chmod(0o600)
        platform = backends.validate_platforms(
            "kvm",
            [{"name": "database", "image_path": str(disk), "ssh_user": "ansible"}],
            scenario,
        )[0]
        self.instance = backends.kvm_instance(platform, self.data["subnet"], 0, key)
        self.guest["rhsm_transport"] = {
            "protocol": rhsm.CAPABILITY["transport"],
            "generation": self.run_id,
            "guest_uuid": self.guest["id"],
            "host_public_key": "ssh-ed25519 AAAADUMMY",
            **{
                name: self.instance[name]
                for name in ("address", "user", "identity_file")
            },
        }
        self.outer = {"pid": 100, "start": "10", "boot": "fixture"}
        self.identities = {
            100: {
                "pid": 100,
                "parent": 1,
                "session": 100,
                "start": "10",
                "uid": self.uid,
                "zombie": False,
            },
            300: {
                "pid": 300,
                "parent": 100,
                "session": 300,
                "start": "30",
                "uid": self.uid,
                "zombie": False,
            },
        }
        self.config = {
            "platforms": [platform],
            "driver": {"safe_files": [str(self.ephemeral / "collections/*")]},
            "provisioner": {"env": {"IDARSI_MOLECULE_BACKEND": "kvm"}},
            "_idarsi_effective_scenario": self.scenario,
            "_idarsi_effective_role": str(self.role),
            "_idarsi_effective_ephemeral": str(self.ephemeral),
            "_idarsi_effective_env": {"MOLECULE_FILE": str(self.source)},
        }
        self.data.update(
            mode="direct",
            status="running",
            config=copy.deepcopy(self.config),
            workers=[self.outer],
            guests=[self.guest],
            instances_ready=[self.instance],
            operations=[
                {
                    "id": str(uuid.uuid4()),
                    "action": "create",
                    "worker": self.outer,
                }
            ],
            network={
                "id": self.network_id,
                "name": self.network_name,
                "domain_ownership": {
                    "version": 1,
                    "protocol": "create-intent-v1",
                    "generation": self.run_id,
                    "domains": [{"id": self.guest["id"], "name": self.guest["name"]}],
                },
            },
        )
        self.data["operations"][0]["completion"] = self.data["operations"][0]["id"]
        self.store.save(self.data)
        provider = self.root / "provider"
        provider.mkdir(mode=0o700)
        self.credential_file = provider / "dummy.json"
        self.credential_file.write_text(
            json.dumps(
                {
                    "schema": "idarsi.rhsm-credentials/v1",
                    "org_id": "900000000000000001",
                    "activation_key": CANARY,
                }
            )
        )
        self.credential_file.chmod(0o600)
        self.environment = {
            rhsm_provider.ENABLED: "1",
            rhsm_provider.REFERENCE: str(self.credential_file),
            "MOLECULE_EPHEMERAL_DIRECTORY": str(self.ephemeral),
            "MOLECULE_INSTANCE_CONFIG": str(self.ephemeral / "instance_config.yml"),
        }
        self.stack.enter_context(patch.dict(os.environ, self.environment, clear=True))
        store_class = self.stack.enter_context(
            patch.object(context, "Store", return_value=self.store)
        )
        store_class.open_existing.return_value = self.store
        self.parser = self.stack.enter_context(
            patch.object(
                context,
                "parse_configuration",
                side_effect=lambda *a, **k: copy.deepcopy(self.config),
            )
        )
        self.stack.enter_context(
            patch.object(backends, "Storage", return_value=self.storage)
        )
        self.stack.enter_context(
            patch.object(backends, "podman_context", return_value={})
        )
        for module in (backends, guest_control, network_references):
            self.stack.enter_context(
                patch.object(module, "command", side_effect=self.native)
            )
        for module in (backends, guest_control):
            self.stack.enter_context(
                patch.object(
                    module,
                    "libvirt_networks",
                    side_effect=lambda: (
                        [self.network_xml] if self.network_present else []
                    ),
                )
            )
        self.stack.enter_context(
            patch.object(processes.subprocess, "Popen", side_effect=self.popen)
        )
        self.stack.enter_context(
            patch.object(
                processes, "process", side_effect=lambda pid: self.identities.get(pid)
            )
        )
        self.stack.enter_context(
            patch.object(processes, "boot_id", return_value="fixture")
        )
        self.stack.enter_context(patch.object(processes, "members", return_value=[]))
        self.stack.enter_context(
            patch.object(
                context,
                "members",
                side_effect=lambda worker: (
                    [{"session": self.sid}] if self.worker_active else []
                ),
            )
        )
        self.stack.enter_context(
            patch.object(os, "getsid", side_effect=lambda pid: self.sid)
        )
        self.stack.enter_context(patch.object(os, "getpid", return_value=300))
        self.stack.enter_context(
            patch.object(
                os,
                "pidfd_open",
                side_effect=lambda pid: os.open(os.devnull, os.O_RDONLY),
            )
        )
        # Admission imports these observations separately; all policy stays real.
        self.stack.enter_context(
            patch.object(
                admission, "process", side_effect=lambda pid: self.identities.get(pid)
            )
        )
        self.stack.enter_context(
            patch.object(admission, "boot_id", return_value="fixture")
        )
        result, _ = context.resolved(self.args("rhsm-prepare"), self.store)
        pointer, identity = context.pointer_path(self.store, result)
        self.data.update(
            direct_context=result,
            direct_identity=identity,
            context_publication="published",
        )
        self.store.save(self.data)
        atomic_json(pointer, {"identity": identity, "generation": self.run_id})
        self.allocation = self.stack.enter_context(
            patch.object(
                self.store, "allocate", side_effect=AssertionError("No new generation")
            )
        )

    def args(self, action):
        return Mock(
            role=str(self.role), scenario=self.scenario, backend="kvm", action=action
        )

    def native(self, argv, **kwargs):
        if argv == ["ip", "-j", "link", "show"]:
            return json.dumps([{"ifindex": 10, "ifname": self.bridge}])
        self.assertEqual(argv[:3], backends.VIRSH)
        action = argv[3]
        if action == "list":
            if not self.domain_present:
                return ""
            return self.guest["name"] if "--name" in argv else self.guest["id"]
        if action == "net-list":
            return (
                self.network_id
                if self.network_present and "--persistent" not in argv
                else ""
            )
        if action == "dominfo":
            return "Managed save: no"
        if action == "domstate":
            return "running" if self.domain_running else "shut off"
        if action == "dumpxml":
            return self.domain_xml
        if action == "destroy":
            self.events.append("poweroff")
            self.domain_running = False
            return ""
        if action == "undefine":
            self.events.append("domain-deleted")
            self.domain_present = False
            return ""
        if action == "net-destroy":
            self.events.append("network-deleted")
            self.network_present = False
            return ""
        raise AssertionError("Unexpected native command")

    def popen(self, argv, **kwargs):
        self.assertNotIn(CANARY, json.dumps(argv))
        self.assertNotIn(CANARY, json.dumps(kwargs))
        if argv[0] == "ssh":
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("BatchMode=yes", argv)
            child = PipeSSH(self.respond)
            self.children.append(child)
            return child
        self.assertIn("_worker", argv)
        descriptor = os.dup(kwargs["pass_fds"][0])
        pid = self.next_pid
        self.next_pid += 1
        self.identities[pid] = {
            "pid": pid,
            "parent": 300,
            "session": pid,
            "start": str(pid),
            "uid": self.uid,
            "zombie": False,
        }

        def wait():
            try:
                self.assertEqual(os.read(descriptor, 1), b"G")
            finally:
                os.close(descriptor)
            saved = self.store.load(self.run_id)
            operation = saved["operations"][-1]
            self.assertEqual(operation["worker"]["pid"], pid)
            self.assertNotIn("completion", operation)
            old_sid = self.sid
            self.sid, self.worker_active = pid, True
            try:
                context.worker(self.store, *argv[-3:])
            finally:
                self.sid, self.worker_active = old_sid, False
            return 0

        return Mock(pid=pid, wait=wait)

    def respond(self, request):
        self.requests.append(request)
        action = request["action"]
        saved = self.store.load(self.run_id)
        operation = saved["operations"][-1]
        self.assertEqual(
            request["consumer_name"], "idarsi-" + self.run_id + "-database"
        )
        if action == "preflight":
            if self.close_on_preflight:
                admission.close(self.store, self.run_id)
            return {
                "status": "eligible",
                "major": "9",
                "arch": "x86_64",
                "consumer_id": self.server_identity,
            }
        record = saved["rhsm_consumers"][0]
        self.assertEqual(record["guest_uuid"], self.guest["id"])
        self.assertEqual(record["generation"], self.run_id)
        if action == "register":
            self.assertEqual(operation["action"], rhsm.ACTION)
            self.assertNotIn("completion", operation)
            self.assertEqual(record["registration"], "intent")
            self.assertEqual(record["cleanup"], "required")
            self.assertEqual(request["credentials"]["activation_key"], CANARY)
            self.assertIsNone(self.server_identity)
            self.server_identity = self.consumer
            if self.registration_lost_ack:
                return {"status": "error", "reason": "registration-uncertain"}
            return {"status": "registered", "consumer_id": self.consumer}
        self.assertNotIn("credentials", request)
        if action == "content":
            self.assertEqual(record["consumer_id"], self.consumer)
            return {"status": "ready", "consumer_id": self.consumer}
        self.assertEqual(action, "unregister")
        self.assertIn(request["consumer_id"], (None, self.consumer))
        if self.cleanup_unreachable:
            return None
        self.assertEqual(self.server_identity, self.consumer)
        self.events.append("unregister")
        self.server_identity = None
        return {"status": "unregistered", "consumer_id": self.consumer}

    @preserve_umask
    def invoke(self, action="rhsm-prepare"):
        arguments = [
            action,
            "--backend",
            "kvm",
            "--role",
            str(self.role),
            "--scenario",
            self.scenario,
        ]
        if action == "rhsm-prepare":
            arguments += ["--guest", "database"]
        with (
            contextlib.redirect_stdout(io.StringIO()) as output,
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            code = context.main(arguments)
        self.assertNotIn(CANARY, output.getvalue() + errors.getvalue())
        self.allocation.assert_not_called()
        return code, output.getvalue(), errors.getvalue()

    def supervised(self):
        self.ephemeral = self.store.ephemeral(self.run_id)
        self.ephemeral.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.config["_idarsi_effective_ephemeral"] = str(self.ephemeral)
        self.config["driver"]["safe_files"] = [str(self.ephemeral / "collections/*")]
        self.data.update(
            mode="supervised",
            config=copy.deepcopy(self.config),
            mutation_protocol="sealed-v1",
            admission_protocol=admission.PROTOCOL,
        )
        self.data.pop("direct_context")
        self.data.pop("direct_identity")
        self.store.save(self.data)
        admission.initialize(self.store, self.run_id)
        os.environ.update(
            IDARSI_RUN_ID=self.run_id,
            IDARSI_HANDOFF="v1",
            MOLECULE_EPHEMERAL_DIRECTORY=str(self.ephemeral),
            MOLECULE_INSTANCE_CONFIG=str(self.ephemeral / "instance_config.yml"),
        )
        self.sid = 300

    def assert_cleaned(self, status):
        saved = self.store.load(self.run_id)
        context.require_completed(saved)
        self.assertEqual(saved["status"], "cleaned")
        self.assertEqual(saved["guests"], [])
        self.assertIsNone(saved["network"])
        self.assertEqual(saved["rhsm_cleanup"]["status"], status)
        self.assertFalse(self.disk.exists())
        for path in self.directory.iterdir():
            if path.is_file():
                self.assertNotIn(CANARY, path.read_text())
        for child in self.children:
            self.assertFalse(child.thread.is_alive())
        return saved

    def cleanup_supervised(self):
        self.sid = 9999
        os.environ[rhsm_provider.ENABLED] = "0"
        cli.cleanup(self.store, self.run_id)

    def test_direct_controller_gate_registration_then_exact_cleanup_after_disable(self):
        code, output, _ = self.invoke()
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(output)["rhsm_credential_preflight"],
            "rhsm-credential-preflight:v1",
        )
        self.assertEqual(json.loads(output)["rhsm_bootstrap"], rhsm.CAPABILITY)
        saved = self.store.load(self.run_id)
        context.require_completed(saved)
        self.assertEqual(saved["operations"][-1]["result"]["status"], "ready")
        os.environ[rhsm_provider.ENABLED] = "0"
        self.assertEqual(self.invoke("destroy")[0], 0)
        self.assert_cleaned("complete")
        self.assertLess(self.events.index("unregister"), self.events.index("poweroff"))

    def test_supervised_real_admission_registration_then_sealed_cleanup(self):
        self.supervised()
        self.assertEqual(self.invoke()[0], 0)
        saved = self.store.load(self.run_id)
        self.assertIn({"pid": 300, "start": "30", "boot": "fixture"}, saved["workers"])
        self.cleanup_supervised()
        self.assert_cleaned("complete")
        self.assertLess(
            self.events.index("unregister"), self.events.index("domain-deleted")
        )

    def diagnostic_failure_then_cleanup(
        self, *, supervised, reason="guest-command-dnf-list-acl-timeout"
    ):
        if supervised:
            self.supervised()
        original = self.respond

        def respond(request):
            if request["action"] == "content":
                # Extra untrusted guest data must never reach manifest or CLI.
                return {"status": "error", "reason": reason, "stderr": CANARY}
            return original(request)

        with patch.object(self, "respond", side_effect=respond):
            code, output, errors = self.invoke()
        self.assertEqual(code, 1)
        self.assertEqual(output, "")
        self.assertEqual(errors, "scenario-context: RHSM " + reason + "\n")
        saved = self.store.load(self.run_id)
        context.require_completed(saved)
        self.assertEqual(saved["operations"][-1]["result"]["reason"], reason)
        self.assertEqual(saved["rhsm_consumers"][0]["registration"], "registered")
        self.assertEqual(saved["rhsm_consumers"][0]["cleanup"], "required")
        self.assertNotIn(CANARY, json.dumps(saved))
        if supervised:
            self.cleanup_supervised()
        else:
            os.environ[rhsm_provider.ENABLED] = "0"
            self.assertEqual(self.invoke("destroy")[0], 0)
        saved = self.assert_cleaned("complete")
        # Successful unregister does not erase the sealed preparation diagnosis.
        self.assertEqual(saved["operations"][-2]["result"]["reason"], reason)
        self.assertLess(self.events.index("unregister"), self.events.index("poweroff"))

    def test_direct_command_diagnosis_survives_manifest_cli_and_cleanup(self):
        self.diagnostic_failure_then_cleanup(supervised=False)

    def test_supervised_command_diagnosis_survives_manifest_cli_and_cleanup(self):
        self.diagnostic_failure_then_cleanup(supervised=True)

    def test_direct_no_repositories_report_survives_manifest_cli_and_cleanup(self):
        self.diagnostic_failure_then_cleanup(
            supervised=False, reason="guest-command-repos-enable-no-repositories"
        )

    def test_supervised_unavailable_report_survives_manifest_cli_and_cleanup(self):
        self.diagnostic_failure_then_cleanup(
            supervised=True,
            reason="guest-command-repos-enable-requested-repository-unavailable",
        )

    def test_unregister_command_diagnosis_remains_pending_after_vm_deletion(self):
        self.assertEqual(self.invoke()[0], 0)
        original = self.respond
        reason = "guest-command-unregister-nonzero"

        def respond(request):
            if request["action"] == "unregister":
                return {"status": "error", "reason": reason}
            return original(request)

        with patch.object(self, "respond", side_effect=respond):
            self.assertEqual(self.invoke("destroy")[0], 0)
        saved = self.assert_cleaned("pending")
        self.assertEqual(saved["rhsm_consumers"][0]["reason"], reason)
        self.assertEqual(
            saved["rhsm_cleanup"]["pending_consumers"][0]["reason"], reason
        )
        self.assertEqual(self.server_identity, self.consumer)

    def test_failed_registration_is_sealed_and_uncertain_consumer_cleaned(self):
        self.supervised()
        self.registration_lost_ack = True
        self.assertEqual(self.invoke()[0], 1)
        saved = self.store.load(self.run_id)
        self.assertEqual(saved["operations"][-1]["result"]["status"], "failed")
        self.assertEqual(saved["rhsm_consumers"][0]["registration"], "uncertain")
        self.cleanup_supervised()
        self.assert_cleaned("complete")
        self.assertEqual(sum(r["action"] == "register" for r in self.requests), 1)

    def test_closed_admission_during_preflight_seals_stop_without_provider_read(self):
        self.supervised()
        self.close_on_preflight = True
        with patch.object(
            rhsm_provider, "read_credentials", wraps=rhsm_provider.read_credentials
        ) as provider:
            self.assertEqual(self.invoke()[0], 1)
        provider.assert_not_called()
        saved = self.store.load(self.run_id)
        self.assertEqual(saved["operations"][-1]["result"]["status"], "stopped")
        self.cleanup_supervised()
        self.assertEqual(self.store.load(self.run_id)["status"], "cleaned")
        self.assertNotIn("unregister", self.events)

    def test_pending_consumer_survives_direct_deletion_and_exact_id_inspection(self):
        self.assertEqual(self.invoke()[0], 0)
        self.cleanup_unreachable = True
        os.environ[rhsm_provider.ENABLED] = "0"
        self.assertEqual(self.invoke("destroy")[0], 0)
        saved = self.assert_cleaned("pending")
        self.assertEqual(
            saved["rhsm_cleanup"]["pending_consumers"][0]["consumer_id"], self.consumer
        )
        with (
            patch.object(cli.Store, "open_existing", return_value=self.store),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(cli.main(["inspect", self.run_id]), 0)
        self.assertEqual(
            json.loads(output.getvalue())["rhsm_cleanup"], saved["rhsm_cleanup"]
        )
        self.assertNotIn(CANARY, output.getvalue())

    def test_alias_guard_precedes_parser_and_any_persistent_context_mutation(self):
        before = (self.directory / "manifest.json").read_bytes()
        self.parser.reset_mock()
        os.environ["RHSM_ACTIVATION_KEY"] = CANARY
        self.assertEqual(self.invoke()[0], 1)
        self.parser.assert_not_called()
        self.assertEqual((self.directory / "manifest.json").read_bytes(), before)
        self.assertEqual(self.requests, [])

    def test_partial_handoff_never_falls_back_to_direct_control(self):
        before = (self.directory / "manifest.json").read_bytes()
        os.environ["IDARSI_HANDOFF"] = "v2"
        self.assertEqual(self.invoke()[0], 1)
        self.assertEqual((self.directory / "manifest.json").read_bytes(), before)
        self.assertEqual(self.requests, [])

    def test_closed_supervised_admission_refuses_before_new_intent(self):
        self.supervised()
        admission.close(self.store, self.run_id)
        before = (self.directory / "manifest.json").read_bytes()
        self.assertEqual(self.invoke()[0], 1)
        self.assertEqual((self.directory / "manifest.json").read_bytes(), before)
        self.assertEqual(self.requests, [])

    def test_incomplete_prior_mutation_refuses_before_registration(self):
        self.data["operations"][0].pop("completion")
        self.store.save(self.data)
        before = (self.directory / "manifest.json").read_bytes()
        self.assertEqual(self.invoke()[0], 1)
        self.assertEqual((self.directory / "manifest.json").read_bytes(), before)
        self.assertEqual(self.requests, [])

    def test_supervised_pending_consumer_survives_disable_and_guest_deletion(self):
        self.supervised()
        self.assertEqual(self.invoke()[0], 0)
        self.cleanup_unreachable = True
        self.cleanup_supervised()
        self.assert_cleaned("pending")


if __name__ == "__main__":
    unittest.main()
