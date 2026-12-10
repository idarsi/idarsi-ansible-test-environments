"""Private dummy canaries only; all native/network/RHSM boundaries are mocked."""

import argparse
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import types
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch

from fixture_umask import preserve_umask

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import cli, context, rhsm, rhsm_guest, rhsm_provider
from isolated_runs.backends import Backend, kvm_instance
from isolated_runs.state import RunError, Store

DUMMY = {
    "schema": "idarsi.rhsm-credentials/v1",
    "org_id": "900000000000000001",
    "activation_key": "DUMMY-KEY-CANARY",
}


class ProviderTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="rhsm-provider-", dir="/tmp/opencode"
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / "provider.json"
        self.path.write_text(json.dumps(DUMMY))
        self.path.chmod(0o600)

    def refused(self, path=None, **kwargs):
        with self.assertRaises(RunError) as error:
            rhsm_provider.read_credentials(path or self.path, **kwargs)
        self.assertEqual(str(error.exception), "RHSM private-file provider refused")
        self.assertNotIn(DUMMY["activation_key"], str(error.exception))

    def test_reads_current_private_fd_fresh(self):
        self.assertEqual(rhsm_provider.read_credentials(self.path), DUMMY)
        value = dict(DUMMY, activation_key="DUMMY-ROTATED")
        self.path.write_text(json.dumps(value))
        self.assertEqual(rhsm_provider.read_credentials(self.path), value)

    def test_printable_unicode_is_preserved_and_controls_and_bounds_refuse(self):
        for key in (" Dummy-é🔐-鍵 ", "🔐" * 1024):
            value = dict(DUMMY, activation_key=key)
            self.path.write_text(json.dumps(value))
            self.assertEqual(
                rhsm_provider.read_credentials(self.path)["activation_key"], key
            )
        for key in (" ", "\u0085", "\x1b[0m", "\u200b", "🔐" * 1025):
            self.path.write_text(json.dumps(dict(DUMMY, activation_key=key)))
            self.refused()

    def test_excluded_double_root_and_traversal_aliases_refuse_before_open(self):
        intermediate = self.root / "intermediate"
        intermediate.mkdir(mode=0o700)
        double_root = "/" + str(self.path)
        traversal = str(intermediate / ".." / self.path.name)
        # Both aliases really address this same private non-Git file on Linux.
        self.assertEqual(Path(double_root).stat().st_ino, self.path.stat().st_ino)
        self.assertEqual(Path(traversal).stat().st_ino, self.path.stat().st_ino)
        for reference in (self.path, double_root, traversal):
            with (
                self.subTest(reference=reference),
                patch.object(
                    rhsm_provider.os,
                    "open",
                    wraps=os.open,
                ) as opened,
            ):
                self.refused(reference, excluded=(self.root,))
                opened.assert_not_called()
        # An aliased exclusion must not weaken containment either.
        with patch.object(rhsm_provider.os, "open", wraps=os.open) as opened:
            self.refused(excluded=("/" + str(self.root),))
            opened.assert_not_called()
        artifacts = self.root / "artifacts"
        artifacts.mkdir(mode=0o700)
        self.assertEqual(
            rhsm_provider.read_credentials(self.path, excluded=(artifacts,)),
            DUMMY,
        )

    def test_reference_alias_environment_refuses_before_config_capture(self):
        for reference in (
            "/" + str(self.path),
            str(self.root / "intermediate" / ".." / self.path.name),
        ):
            with (
                self.subTest(reference=reference),
                patch.object(cli, "command") as command,
                self.assertRaises(RunError),
            ):
                cli.parse_configuration(
                    self.root,
                    "dummy",
                    {
                        rhsm_provider.ENABLED: "1",
                        rhsm_provider.REFERENCE: reference,
                    },
                )
            command.assert_not_called()

    def test_owner_mismatch_and_bare_git_refuse(self):
        with patch.object(rhsm_provider.os, "getuid", return_value=os.getuid() + 1):
            self.refused()
        (self.root / "HEAD").write_text("dummy")
        (self.root / "objects").mkdir()
        (self.root / "refs").mkdir()
        self.refused()

    def test_file_mode_link_symlink_and_fifo(self):
        for mode in (0o644, 0o400, 0o660):
            self.path.chmod(mode)
            self.refused()
        self.path.chmod(0o600)
        alias = self.root / "alias"
        alias.symlink_to(self.path)
        self.refused(alias)
        alias.unlink()
        os.link(self.path, alias)
        self.refused()
        alias.unlink()
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        self.refused(fifo)

    def test_ancestor_symlink_shared_private_anchor_and_git(self):
        (self.root / ".git").write_text("dummy worktree marker")
        self.refused()
        (self.root / ".git").unlink()
        self.root.chmod(0o755)
        self.refused()
        self.root.chmod(0o700)
        link = self.root / "directory"
        link.symlink_to(self.root, target_is_directory=True)
        self.refused(link / self.path.name)

    def test_schema_duplicates_bounds_redaction_and_exclusions(self):
        for raw in (
            '{"org_id":"DUMMY-ORG-CANARY","org_id":"duplicate"}',
            json.dumps(dict(DUMMY, extra=True)),
            "invalid DUMMY-KEY-CANARY",
            json.dumps(dict(DUMMY, activation_key=3)),
            json.dumps(dict(DUMMY, activation_key="control\n")),
            " " * (rhsm_provider.LIMIT + 1),
            "[" * 2000 + "]" * 2000,
        ):
            self.path.write_text(raw)
            self.refused()
        self.path.write_text(json.dumps(DUMMY))
        self.refused(excluded=(self.root,))
        self.refused(Path("relative.json"))

    def test_environment_finite_guard_even_when_disabled(self):
        self.assertFalse(rhsm_provider.guard({}))
        self.assertFalse(rhsm_provider.guard({rhsm_provider.ENABLED: "0"}))
        self.assertTrue(rhsm_provider.guard({rhsm_provider.ENABLED: "1"}))
        for name in rhsm_provider.UNSAFE_ALIASES | {"IDARSI_TEST_RHSM_UNKNOWN"}:
            with self.subTest(name=name), self.assertRaises(RunError):
                rhsm_provider.guard({name: DUMMY["activation_key"]})
        for value in ("yes", "", "2"):
            with self.assertRaises(RunError):
                rhsm_provider.guard({rhsm_provider.ENABLED: value})

    def test_config_guard_runs_before_bridge_and_capture(self):
        with patch.object(cli, "command") as command, self.assertRaises(RunError):
            cli.parse_configuration(
                self.root, "dummy", {"RHSM_KEY": DUMMY["activation_key"]}
            )
        command.assert_not_called()

    @preserve_umask
    def test_disabled_cli_reads_no_provider_or_store(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(context, "Store") as store,
            patch.object(rhsm_provider, "read_credentials") as provider,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(context.main(["rhsm-prepare"]), 0)
            self.assertEqual(json.loads(output.getvalue())["status"], "disabled")
            provider.assert_not_called()
            store.assert_not_called()


class OwnedTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="rhsm-owned-", dir="/tmp/opencode"
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runtime = self.root / "private-runtime"
        self.runtime.mkdir(mode=0o700)
        self.store = Store(self.root / "state")
        self.data = self.store.allocate(
            "kvm",
            {"libvirt": "qemu:///system"},
            list,
            self.root / "role",
            "kvm-rhel",
        )
        self.guest = {
            "logical": "database",
            "name": "itr-" + "a" * 32,
            "id": str(uuid.uuid4()),
        }
        self.platform = {"name": "database", "ssh_user": "ansible"}
        self.worker = {"pid": 987654, "start": "1", "boot": "fixture"}
        self.directory = self.store.directory(self.data["id"])
        key = self.directory / "kvm_ed25519"
        key.write_text("DUMMY-SSH-IDENTITY-NOT-A-REAL-KEY")
        key.chmod(0o600)
        instance = kvm_instance(
            self.platform, self.data["subnet"], 0, self.directory / "kvm_ed25519"
        )
        self.data.update(
            mode="direct",
            status="running",
            guests=[self.guest],
            workers=[self.worker],
            config={
                "platforms": [self.platform],
                "_idarsi_effective_ephemeral": str(self.root / "ephemeral"),
            },
            instances_ready=[instance],
            operations=[
                {
                    "id": "create",
                    "action": "create",
                    "completion": "create",
                    "worker": self.worker,
                }
            ],
        )
        self.guest["rhsm_transport"] = {
            "protocol": rhsm.CAPABILITY["transport"],
            "generation": self.data["id"],
            "guest_uuid": self.guest["id"],
            "host_public_key": "ssh-ed25519 AAAADUMMY",
            **{key: instance[key] for key in ("address", "user", "identity_file")},
        }
        self.operation = rhsm.intent(
            argparse.Namespace(guest="database"),
            self.guest,
            self.worker,
        )
        self.data["operations"].append(self.operation)
        self.store.save(self.data)
        self.backend = Backend(self.store, self.data)
        self.consumer = str(uuid.uuid4())
        self.facts = {
            "status": "eligible",
            "major": "9",
            "arch": "x86_64",
            "consumer_id": None,
        }

    def prepare(self, responses):
        with (
            patch.object(rhsm.guest_control, "inspect_domain", return_value="running"),
            patch.object(rhsm, "exchange", side_effect=responses) as exchange,
            patch.object(
                rhsm_provider, "read_credentials", return_value=dict(DUMMY)
            ) as provider,
        ):
            result = rhsm.prepare(self.backend, self.operation)
            return result, exchange, provider

    def test_registration_intent_durable_before_private_exchange(self):
        def exchange(backend, guest, request):
            if request["action"] == "preflight":
                return self.facts
            ledger = self.store.load(self.data["id"])["rhsm_consumers"][0]
            self.assertEqual(ledger["cleanup"], "required")
            self.assertNotIn(DUMMY["activation_key"], json.dumps(ledger))
            if request["action"] == "register":
                self.assertEqual(ledger["registration"], "intent")
                self.assertEqual(request["credentials"], DUMMY)
                return {"status": "registered", "consumer_id": self.consumer}
            self.assertEqual(ledger["consumer_id"], self.consumer)
            return {"status": "ready", "consumer_id": self.consumer}

        result, calls, provider = self.prepare(exchange)
        self.assertEqual(result, "ready")
        self.assertEqual(calls.call_count, 3)
        provider.assert_called_once()
        manifest = self.store.load(self.data["id"])
        self.assertNotIn(DUMMY["activation_key"], json.dumps(manifest))
        self.assertNotIn(DUMMY["org_id"], json.dumps(manifest))

    def test_ineligible_never_reads_provider(self):
        result, calls, provider = self.prepare([{"status": "ineligible"}])
        self.assertEqual(result, "skipped")
        provider.assert_not_called()
        self.assertEqual(calls.call_count, 1)
        self.assertNotIn("rhsm_consumers", self.store.load(self.data["id"]))

    def test_foreign_identity_refused_before_provider(self):
        with patch.object(rhsm_provider, "read_credentials") as provider:
            with self.assertRaisesRegex(RunError, "foreign-consumer"):
                self.prepare([dict(self.facts, consumer_id=self.consumer)])
            provider.assert_not_called()

    def test_lost_ack_retains_intent_and_reconciles_exact_consumer(self):
        with self.assertRaisesRegex(RunError, "transport-failed"):
            self.prepare([self.facts, rhsm.RhsmError("transport-failed")])
        self.data = self.store.load(self.data["id"])
        self.assertEqual(self.data["rhsm_consumers"][0]["registration"], "uncertain")
        self.backend.data = self.data
        result, exchange, provider = self.prepare(
            [
                dict(self.facts, consumer_id=self.consumer),
                {"status": "ready", "consumer_id": self.consumer},
            ]
        )
        self.assertEqual(result, "ready")
        provider.assert_not_called()
        self.assertEqual(
            [call.args[2]["action"] for call in exchange.call_args_list],
            ["preflight", "content"],
        )

    def test_uncertain_absent_identity_does_not_blindly_reregister(self):
        record = rhsm.record_for(self.data, self.guest)
        record.update(registration="uncertain", cleanup="pending")
        rhsm.update(self.store, self.data["id"], record)
        self.backend.data = self.store.load(self.data["id"])
        with self.assertRaisesRegex(RunError, "registration-uncertain"):
            self.prepare([self.facts])
        self.assertEqual(
            self.store.load(self.data["id"])["rhsm_cleanup"]["status"], "pending"
        )

    def ledger(self):
        record = rhsm.record_for(self.data, self.guest)
        record.update(
            consumer_id=self.consumer, registration="registered", cleanup="required"
        )
        rhsm.update(self.store, self.data["id"], record)
        self.backend.data = self.store.load(self.data["id"])
        return record

    def test_cleanup_without_enable_or_key_and_independent_vm_cleaned_state(self):
        self.ledger()
        with (
            patch.dict(os.environ, {}, clear=True),
            patch.object(self.backend, "owned_domain", return_value=Mock()),
            patch.object(self.backend, "verify_attachments"),
            patch.object(
                rhsm, "exchange", side_effect=rhsm.RhsmError("transport-failed")
            ),
        ):
            rhsm.cleanup_guest(self.backend, self.guest)
        saved = self.store.load(self.data["id"])
        saved.update(guests=[], status="cleaned")
        self.store.save(saved)
        self.assertEqual(saved["rhsm_cleanup"]["status"], "pending")
        self.assertEqual(
            saved["rhsm_cleanup"]["pending_consumers"][0]["consumer_id"], self.consumer
        )
        self.assertNotIn(DUMMY["activation_key"], json.dumps(saved))

    def test_cleanup_exact_consumer_success_and_foreign_refusal(self):
        self.ledger()
        with (
            patch.object(self.backend, "owned_domain", return_value=Mock()),
            patch.object(self.backend, "verify_attachments"),
            patch.object(
                rhsm,
                "exchange",
                return_value={
                    "status": "unregistered",
                    "consumer_id": self.consumer,
                },
            ) as exchange,
        ):
            rhsm.cleanup_guest(self.backend, self.guest)
            self.assertEqual(exchange.call_args.args[2]["consumer_id"], self.consumer)
        self.assertEqual(self.backend.data["rhsm_cleanup"]["status"], "complete")
        with patch.object(rhsm, "exchange") as exchange:
            rhsm.cleanup_guest(self.backend, self.guest)
            exchange.assert_not_called()

    def test_authoritative_destroy_unregisters_before_domain_removal(self):
        calls = []
        with (
            patch.object(
                rhsm,
                "cleanup_guest",
                side_effect=lambda *args: calls.append("unregister"),
            ),
            patch.object(
                self.backend,
                "remove_owned_domain",
                side_effect=lambda *args: calls.append("remove"),
            ),
            patch.object(self.backend, "disks", return_value=[]),
        ):
            self.backend.destroy_owned_guest(self.guest)
        self.assertEqual(calls, ["unregister", "remove"])

    def test_sealed_rhsm_failure_does_not_poison_cleanup_completion(self):
        with patch.object(
            rhsm, "prepare", side_effect=rhsm.RhsmError("transport-failed")
        ):
            result = rhsm.execute(self.store, self.data, self.operation)
        self.assertEqual(result["status"], "failed")
        with patch.object(context, "members", return_value=[]):
            context.require_completed(self.store.load(self.data["id"]))

    def test_closed_admission_stops_before_provider_and_seals_for_cleanup(self):
        self.data["admission_protocol"] = rhsm.admission.PROTOCOL
        self.store.save(self.data)
        with (
            patch.object(rhsm.guest_control, "inspect_domain", return_value="running"),
            patch.object(rhsm, "exchange", return_value=self.facts),
            patch.object(rhsm_provider, "read_credentials") as provider,
            patch.object(rhsm.admission, "gate", return_value={"state": "closed"}),
        ):
            result = rhsm.execute(self.store, self.data, self.operation)
        self.assertEqual(result["status"], "stopped")
        provider.assert_not_called()
        with patch.object(context, "members", return_value=[]):
            context.require_completed(self.store.load(self.data["id"]))

    def test_stop_after_registration_persists_identity_before_cleanup(self):
        self.data["admission_protocol"] = rhsm.admission.PROTOCOL
        self.store.save(self.data)
        with (
            patch.object(rhsm.guest_control, "inspect_domain", return_value="running"),
            patch.object(
                rhsm,
                "exchange",
                side_effect=[
                    self.facts,
                    {"status": "registered", "consumer_id": self.consumer},
                ],
            ) as exchange,
            patch.object(rhsm_provider, "read_credentials", return_value=dict(DUMMY)),
            patch.object(
                rhsm.admission,
                "gate",
                side_effect=[{"state": "open"}, {"state": "closed"}],
            ),
        ):
            result = rhsm.execute(self.store, self.data, self.operation)
        self.assertEqual(result["status"], "stopped")
        self.assertEqual(exchange.call_count, 2)
        record = self.store.load(self.data["id"])["rhsm_consumers"][0]
        self.assertEqual(record["consumer_id"], self.consumer)
        self.assertEqual(record["cleanup"], "required")

    def test_private_worker_dispatch_is_distinct_from_power_and_destroy(self):
        result = {
            "mode": "direct",
            "role": self.data["role"],
            "scenario": self.data["scenario"],
            "backend": "kvm",
            "ephemeral_directory": str(self.root / "ephemeral"),
        }
        self.data["direct_context"] = result
        self.store.save(self.data)
        with (
            patch.object(context, "members", return_value=[{"session": os.getsid(0)}]),
            patch.object(rhsm, "execute") as execute,
            patch.object(context, "Backend") as backend,
        ):
            context.worker(
                self.store, self.data["id"], self.operation["id"], rhsm.ACTION
            )
        execute.assert_called_once()
        backend.assert_not_called()

    def test_pin_mismatch_and_iso_transport_fail_before_spawn(self):
        self.assertEqual(
            rhsm.transport_binding(self.backend, self.guest)["guest_uuid"],
            self.guest["id"],
        )
        for field in ("address", "generation", "guest_uuid", "user", "identity_file"):
            guest = copy.deepcopy(self.guest)
            guest["rhsm_transport"][field] = "foreign"
            with patch.object(rhsm.subprocess, "Popen") as process:
                with self.assertRaises(RunError):
                    rhsm.exchange(self.backend, guest, {})
                process.assert_not_called()
        with self.assertRaises(RunError):
            rhsm.transport_binding(self.backend, dict(self.guest, rhsm_transport=None))

    def test_transport_arguments_never_contain_canary_and_pin_is_strict(self):
        def unavailable(argv, **kwargs):
            self.assertNotIn(DUMMY["activation_key"], json.dumps(argv))
            self.assertNotIn(DUMMY["org_id"], json.dumps(argv))
            self.assertNotIn(DUMMY["activation_key"], json.dumps(kwargs))
            self.assertIn("StrictHostKeyChecking=yes", argv)
            self.assertIn("IdentityAgent=none", argv)
            self.assertIn("BatchMode=yes", argv)
            self.assertIn("-T", argv)
            raise OSError(DUMMY["activation_key"])

        with (
            patch.object(rhsm.subprocess, "Popen", side_effect=unavailable),
            self.assertRaisesRegex(RunError, "^RHSM transport-failed$"),
        ):
            rhsm.exchange(self.backend, self.guest, {"credentials": DUMMY})
        artifacts = "".join(
            path.read_text() for path in self.directory.iterdir() if path.is_file()
        )
        self.assertNotIn(DUMMY["activation_key"], artifacts)
        self.assertNotIn(DUMMY["org_id"], artifacts)

    def test_bounded_transport_success_host_mismatch_and_invalid_reply(self):
        # OS pipes simulate SSH only; no child process or native executable runs.
        for reply, code, expected in (
            (
                b'{"status":"eligible","major":"9","arch":"x86_64","consumer_id":null}',
                0,
                "eligible",
            ),
            (b"", 255, "transport-failed"),
            (b"DUMMY-KEY-CANARY", 0, "transport-failed"),
            (
                b'{"status":"error","reason":"DUMMY-KEY-CANARY"}',
                0,
                "guest-operation-failed",
            ),
            (
                b'{"status":"error","reason":"guest-command-DUMMY-KEY-CANARY-timeout"}',
                0,
                "guest-operation-failed",
            ),
            (
                b'{"status":"error","reason":"guest-command-repos-enable-not-entitled"}',
                0,
                "guest-operation-failed",
            ),
            (b'{"status":"error","reason":"guest-command"}', 0, "guest-command"),
        ) + tuple(
            (json.dumps({"status": "error", "reason": reason}).encode(), 0, reason)
            for reason in sorted(rhsm_guest.COMMAND_REASONS)
        ):
            with self.subTest(code=code, expected=expected):
                read_input, write_input = os.pipe()
                read_output, write_output = os.pipe()
                os.write(write_output, reply)
                os.close(write_output)
                child = Mock(
                    stdin=os.fdopen(write_input, "wb", buffering=0),
                    stdout=os.fdopen(read_output, "rb", buffering=0),
                )
                child.wait.return_value = code
                child.poll.return_value = code
                try:
                    with patch.object(rhsm.subprocess, "Popen", return_value=child):
                        if expected == "eligible":
                            result = rhsm.exchange(
                                self.backend, self.guest, {"credentials": DUMMY}
                            )
                            self.assertEqual(result["status"], expected)
                        else:
                            with self.assertRaisesRegex(
                                RunError, "^RHSM " + expected + "$"
                            ):
                                rhsm.exchange(
                                    self.backend, self.guest, {"credentials": DUMMY}
                                )
                    submitted = os.read(read_input, 16384)
                    self.assertIn(DUMMY["activation_key"].encode(), submitted)
                finally:
                    os.close(read_input)

    def test_customization_host_private_key_removed_on_failure(self):
        private_paths = []

        def generate(argv, **kwargs):
            key = Path(argv[-1])
            private_paths.append(key)
            key.write_text("DUMMY-HOST-PRIVATE-KEY")
            key.chmod(0o600)
            Path(str(key) + ".pub").write_text("ssh-ed25519 AAAADUMMY")

        with (
            patch.dict(os.environ, {rhsm_provider.ENABLED: "1"}, clear=True),
            patch.object(rhsm, "host_key_runtime_root", return_value=self.runtime),
            patch("isolated_runs.discovery.command", side_effect=generate),
            self.assertRaisesRegex(rhsm.RhsmError, "ownership-refused"),
            rhsm.customization(
                self.backend, self.guest, self.data["instances_ready"][0]
            ) as arguments,
        ):
            self.assertTrue(private_paths[0].exists())
            self.assertIn("--upload", arguments)
            raise RuntimeError("fixture")
        self.assertFalse(private_paths[0].exists())
        self.assertNotIn(
            "DUMMY-HOST-PRIVATE-KEY", json.dumps(self.store.load(self.data["id"]))
        )

    def test_direct_refuses_missing_context_without_allocation(self):
        args = argparse.Namespace(guest="database")
        result = {
            "mode": "direct",
            "role": self.data["role"],
            "scenario": self.data["scenario"],
            "backend": "kvm",
            "ephemeral_directory": str(self.root / "ephemeral"),
        }
        with patch.object(self.store, "allocate") as allocate:
            with self.assertRaisesRegex(RunError, "already created"):
                rhsm.control(args, self.store, result, self.data["config"])
            allocate.assert_not_called()

    def test_legacy_summary_absent(self):
        self.assertIsNone(rhsm.summary(self.data))


class GuestAdapterTests(unittest.TestCase):
    def setUp(self):
        root = patch.object(rhsm_guest.os, "geteuid", return_value=0)
        root.start()
        self.addCleanup(root.stop)

    def test_command_failures_are_finite_redacted_and_reaped(self):
        secret = "DUMMY-KEY-CANARY https://example.invalid/?token=DUMMY-TOKEN"
        for command in sorted(rhsm_guest.COMMANDS):
            for failure in sorted(rhsm_guest.COMMAND_FAILURES | {"wait-timeout"}):
                with self.subTest(command=command, failure=failure):
                    child = Mock()
                    child.stdout.fileno.return_value = 123
                    child.poll.return_value = None
                    child.wait.side_effect = (
                        [rhsm_guest.subprocess.TimeoutExpired([secret], 40, secret), 0]
                        if failure == "wait-timeout"
                        else [23 if failure == "nonzero" else 0, 0]
                    )
                    selector = Mock()
                    selector.get_map.side_effect = [True, False]
                    buffer = bytearray()
                    event = types.SimpleNamespace(fileobj=child.stdout, data=buffer)
                    selector.select.return_value = [(event, 1)] * (
                        9 if failure == "output-limit" else 1
                    )
                    source = types.SimpleNamespace(buffer=io.BytesIO(b"{}"))
                    expected = (
                        "guest-command-"
                        + command
                        + "-"
                        + ("timeout" if failure == "wait-timeout" else failure)
                    )
                    with (
                        patch.object(rhsm_guest.sys, "stdin", source),
                        patch.object(
                            rhsm_guest,
                            "execute",
                            side_effect=lambda request, command=command: rhsm_guest.run(
                                [secret], command=command
                            ),
                        ),
                        patch.object(
                            rhsm_guest.subprocess,
                            "Popen",
                            side_effect=OSError(secret) if failure == "spawn" else None,
                            return_value=child,
                        ) as spawn,
                        patch.object(
                            rhsm_guest.selectors, "DefaultSelector"
                        ) as selector_factory,
                        patch.object(rhsm_guest.os, "set_blocking"),
                        patch.object(
                            rhsm_guest.os,
                            "read",
                            return_value=(
                                (secret.encode() * 8192)[:8192]
                                if failure == "output-limit"
                                else b""
                            ),
                        ),
                        patch.object(
                            rhsm_guest.time,
                            "monotonic",
                            side_effect=[0, 41] if failure == "timeout" else [0, 0, 0],
                        ),
                        contextlib.redirect_stdout(io.StringIO()) as output,
                        contextlib.redirect_stderr(io.StringIO()) as errors,
                    ):
                        selector_factory.return_value.__enter__.return_value = selector

                        def register(stream, events, data, event=event, child=child):
                            if stream is child.stdout:
                                event.data = data

                        selector.register.side_effect = register
                        self.assertEqual(rhsm_guest.main(), 0)
                    self.assertEqual(
                        json.loads(output.getvalue()),
                        {"status": "error", "reason": expected},
                    )
                    self.assertEqual(errors.getvalue(), "")
                    self.assertNotIn(secret, output.getvalue())
                    self.assertIs(
                        spawn.call_args.kwargs["stderr"],
                        rhsm_guest.subprocess.PIPE
                        if command == "repos-enable"
                        else rhsm_guest.subprocess.DEVNULL,
                    )
                    if failure != "spawn":
                        child.kill.assert_called_once()
                        child.stdout.close.assert_called_once()
                        if command == "repos-enable":
                            child.stderr.close.assert_called_once()
                        self.assertGreaterEqual(child.wait.call_count, 1)

    def test_command_label_is_not_derived_from_argv_and_success_is_unchanged(self):
        with (
            patch.object(rhsm_guest.subprocess, "Popen") as spawn,
            self.assertRaisesRegex(rhsm_guest.Refused, "^guest-command$"),
        ):
            rhsm_guest.run(["dummy"], command=DUMMY["activation_key"])
        spawn.assert_not_called()
        child = Mock()
        child.stdout.fileno.return_value = 123
        child.wait.return_value = 0
        child.poll.return_value = 0
        selector = Mock()
        selector.get_map.side_effect = [True, True, False]
        event = types.SimpleNamespace(fileobj=child.stdout)
        selector.select.return_value = [(event, 1)]
        selector.register.side_effect = lambda stream, events, data: setattr(
            event, "data", data
        )
        with (
            patch.object(rhsm_guest.subprocess, "Popen", return_value=child),
            patch.object(rhsm_guest.selectors, "DefaultSelector") as factory,
            patch.object(rhsm_guest.os, "set_blocking"),
            patch.object(rhsm_guest.os, "read", side_effect=[b"dummy output", b""]),
        ):
            factory.return_value.__enter__.return_value = selector
            self.assertEqual(
                rhsm_guest.run(["dummy"], command="identity"), "dummy output"
            )
        child.kill.assert_not_called()
        child.stdout.close.assert_called_once()

    def test_non_rhel_never_imports_dbus_or_runs_subscription_manager(self):
        with (
            patch.object(rhsm_guest, "release", return_value=None),
            patch.object(rhsm_guest, "prerequisites") as prerequisites,
            patch.object(rhsm_guest, "identity") as identity,
        ):
            self.assertEqual(
                rhsm_guest.execute({"action": "preflight"}), {"status": "ineligible"}
            )
            prerequisites.assert_not_called()
            identity.assert_not_called()

    def test_insecure_existing_rhsm_configuration_refuses_preflight(self):
        configuration = Mock()
        configuration.read.return_value = ["/dummy/rhsm.conf"]
        configuration.getboolean.return_value = True
        with (
            patch.dict(sys.modules, {"dbus": Mock()}),
            patch.object(rhsm_guest.Path, "is_file", return_value=True),
            patch.object(
                rhsm_guest.configparser, "ConfigParser", return_value=configuration
            ),
            patch.object(rhsm_guest, "run") as run,
            self.assertRaisesRegex(rhsm_guest.Refused, "missing-prerequisites"),
        ):
            rhsm_guest.prerequisites()
        run.assert_not_called()

    def test_guest_accepts_unicode_key_without_normalization(self):
        key = " Dummy-é🔐-鍵 "
        consumer = str(uuid.uuid4())
        credentials = dict(DUMMY, activation_key=key)
        with (
            patch.object(rhsm_guest, "release", return_value=("10", "x86_64")),
            patch.object(rhsm_guest, "identity", return_value=None),
            patch.object(rhsm_guest, "prerequisites"),
            patch.object(rhsm_guest, "register", return_value=consumer) as register,
        ):
            result = rhsm_guest.execute(
                {
                    "action": "register",
                    "consumer_name": "idarsi-" + str(uuid.uuid4()) + "-database",
                    "consumer_id": None,
                    "credentials": credentials,
                }
            )
        self.assertEqual(result["consumer_id"], consumer)
        self.assertEqual(
            register.call_args.args[0]["credentials"]["activation_key"], key
        )

    def test_guest_duplicate_json_and_arbitrary_target_fields_refuse(self):
        source = types.SimpleNamespace(
            buffer=io.BytesIO(b'{"action":"preflight","action":"register"}')
        )
        with (
            patch.object(rhsm_guest.sys, "stdin", source),
            patch.object(rhsm_guest, "execute") as execute,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(rhsm_guest.main(), 0)
        execute.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["reason"], "invalid-request")
        with self.assertRaisesRegex(rhsm_guest.Refused, "invalid-request"):
            rhsm_guest.execute({"action": "preflight", "remote_host": "foreign"})

    def test_foreign_name_or_id_never_unregisters(self):
        expected = "idarsi-" + str(uuid.uuid4()) + "-database"
        consumer = str(uuid.uuid4())
        for name, consumer_id in (("foreign", consumer), (expected, str(uuid.uuid4()))):
            with (
                self.subTest(name=name),
                patch.object(rhsm_guest, "release", return_value=("9", "x86_64")),
                patch.object(rhsm_guest.Path, "exists", return_value=True),
                patch.object(
                    rhsm_guest,
                    "run",
                    return_value=(
                        "system identity: " + consumer_id + "\nname: " + name + "\n"
                    ),
                ) as run,
                self.assertRaisesRegex(rhsm_guest.Refused, "foreign-consumer"),
            ):
                rhsm_guest.execute(
                    {
                        "action": "unregister",
                        "consumer_name": expected,
                        "consumer_id": consumer,
                    }
                )
            self.assertEqual(
                run.call_args_list[0].args[0], ["subscription-manager", "identity"]
            )
            self.assertEqual(run.call_count, 1)

    def test_private_dbus_signature_el9_el10_stop_on_error_no_cli_fallback(self):
        for major in ("9", "10"):
            for fail in (False, True):
                with self.subTest(major=major, fail=fail):
                    server, private, connection, dbus = Mock(), Mock(), Mock(), Mock()
                    server.Start.return_value = "unix:path=/dummy"
                    dbus.Interface.return_value = server
                    # The second interface is on the private connection.
                    dbus.Interface.side_effect = [server, private]
                    dbus.connection.Connection.return_value = connection
                    dbus.String.side_effect = lambda value: value
                    dbus.Array.side_effect = lambda value, **kwargs: value
                    dbus.Dictionary.side_effect = lambda value, **kwargs: value
                    if fail:
                        private.RegisterWithActivationKeys.side_effect = RuntimeError(
                            DUMMY["activation_key"]
                        )
                    request = {"consumer_name": "dummy", "credentials": DUMMY}
                    with (
                        patch.object(
                            rhsm_guest, "prerequisites", return_value=(dbus, Mock())
                        ),
                        patch.object(
                            rhsm_guest, "identity", return_value="dummy-consumer"
                        ),
                        patch.object(rhsm_guest, "run") as run,
                    ):
                        if fail:
                            with self.assertRaises(RuntimeError):
                                rhsm_guest.register(request, major)
                        else:
                            self.assertEqual(
                                rhsm_guest.register(request, major), "dummy-consumer"
                            )
                        run.assert_not_called()
                    args = private.RegisterWithActivationKeys.call_args.args
                    self.assertEqual(
                        args[0:2], (DUMMY["org_id"], [DUMMY["activation_key"]])
                    )
                    self.assertEqual(args[3:5], ({}, "C"))
                    self.assertNotIn("auto_attach", args[2])
                    self.assertEqual(
                        args[2].get("enable_content"), "1" if major == "10" else None
                    )
                    server.Start.assert_called_once_with("C", timeout=10)
                    server.Stop.assert_called_once_with("C", timeout=10)
                    connection.close.assert_called_once()

    def test_content_only_authorized_repos_and_package_visibility(self):
        consumer = str(uuid.uuid4())
        for major in ("9", "10"):

            def listing(argv, *, command, requested_repos=(), major=major):
                return (
                    argv[-1] + ".x86_64 1.0 rhel-" + major + "-for-x86_64-baseos-rpms\n"
                )

            with (
                patch.object(rhsm_guest, "release", return_value=(major, "x86_64")),
                patch.object(rhsm_guest, "identity", return_value=consumer),
                patch.object(rhsm_guest, "prerequisites"),
                patch.object(rhsm_guest, "run", side_effect=listing) as run,
            ):
                response = rhsm_guest.execute(
                    {
                        "action": "content",
                        "consumer_name": "idarsi-" + str(uuid.uuid4()) + "-database",
                        "consumer_id": consumer,
                    }
                )
            self.assertEqual(response["status"], "ready")
            self.assertEqual(
                run.call_args_list[0].kwargs["requested_repos"],
                [
                    "rhel-" + major + "-for-x86_64-baseos-rpms",
                    "rhel-" + major + "-for-x86_64-appstream-rpms",
                ],
            )
            self.assertEqual(
                run.call_args_list[0].args[0],
                [
                    "subscription-manager",
                    "repos",
                    "--enable=rhel-" + major + "-for-x86_64-baseos-rpms",
                    "--enable=rhel-" + major + "-for-x86_64-appstream-rpms",
                ],
            )
            self.assertEqual(
                run.call_args_list[1].args[0],
                [
                    "dnf",
                    "-q",
                    "--disablerepo=*",
                    "--enablerepo=rhel-" + major + "-for-x86_64-baseos-rpms",
                    "--enablerepo=rhel-" + major + "-for-x86_64-appstream-rpms",
                    "list",
                    "--showduplicates",
                    "openssl",
                ],
            )
            self.assertEqual(run.call_args_list[2].args[0][-1], "acl")
            self.assertEqual(
                [call.kwargs["command"] for call in run.call_args_list],
                ["repos-enable", "dnf-list-openssl", "dnf-list-acl"],
            )

    def test_outer_boundary_redacts_arbitrary_upstream_exception(self):
        source = types.SimpleNamespace(buffer=io.BytesIO(b"{}"))
        with (
            patch.object(rhsm_guest.sys, "stdin", source),
            patch.object(
                rhsm_guest, "execute", side_effect=RuntimeError(DUMMY["activation_key"])
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(rhsm_guest.main(), 0)
        self.assertNotIn(DUMMY["activation_key"], output.getvalue())
        self.assertEqual(
            json.loads(output.getvalue())["reason"], "guest-operation-failed"
        )


if __name__ == "__main__":
    unittest.main()
