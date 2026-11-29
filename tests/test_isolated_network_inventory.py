"""Synthetic list/dump races only: no host queries, guests or real run state."""

import ipaddress
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isolated_runs import discovery as d, managed_owned
from isolated_runs.state import RunError, Store

A = "11111111-1111-4111-8111-111111111111"
B = "22222222-2222-4222-8222-222222222222"


def xml(identity=A, subnet="10.42.0.1"):
    return (f"<network><uuid>{identity}</uuid><name>fixture-{identity[:8]}</name>"
            f"<ip address='{subnet}' prefix='24'/></network>")


def missing(identity=A, *, name=False, prefix=False):
    text = f"error: Network not found: no network with matching uuid '{identity}'"
    if name:
        text += " (itr-" + identity.replace("-", "")[:24] + ")"
    if prefix:
        text = f"error: failed to get network '{identity}'\n" + text
    return d.CommandFailure(d.VIRSH + ["net-dumpxml", identity], 1, text + "\n")


class NetworkInventoryTests(unittest.TestCase):
    def test_stable_complete_pass_validates_every_uuid_and_both_lists(self):
        with patch.object(d, "command", side_effect=[B + "\n" + A, xml(A), xml(B), A + "\n" + B]) as query:
            result = d.libvirt_networks()
        self.assertEqual([A, B], [root.findtext("uuid") for root in result])
        self.assertEqual(["net-list", "net-dumpxml", "net-dumpxml", "net-list"],
                         [call.args[0][3] for call in query.call_args_list])
        for call in query.call_args_list:
            self.assertEqual("C", call.kwargs["env"]["LC_ALL"])
            self.assertEqual("C", call.kwargs["env"]["LANG"])
            self.assertLessEqual(call.kwargs["timeout"], 60)

    def test_confirmed_exact_missing_discards_all_prior_xml_and_restarts(self):
        for name, prefix in ((False, False), (True, False), (True, True)):
            with self.subTest(name=name, prefix=prefix), patch.object(
                d, "command", side_effect=[
                    A + "\n" + B, xml(A, "10.1.0.1"), missing(B, name=name, prefix=prefix),
                    A, A, xml(A, "10.2.0.1"), A,
                ],
            ) as query:
                result = d.libvirt_networks()
            self.assertEqual(1, len(result))
            self.assertEqual("10.2.0.1", result[0].find("ip").get("address"))
            self.assertEqual(["net-list", "net-dumpxml", "net-dumpxml", "net-list",
                              "net-list", "net-dumpxml", "net-list"],
                             [call.args[0][3] for call in query.call_args_list])

    def test_set_addition_or_deletion_restarts_whole_pass(self):
        for responses, expected in (
            ([A, xml(), A + "\n" + B, A + "\n" + B, xml(), xml(B), A + "\n" + B], [A, B]),
            ([A + "\n" + B, xml(), xml(B), A, A, xml(A, "10.3.0.1"), A], [A]),
        ):
            with self.subTest(expected=expected), patch.object(d, "command", side_effect=responses):
                result = d.libvirt_networks()
            self.assertEqual(expected, [root.findtext("uuid") for root in result])

    def test_unrelated_failures_never_even_confirm_later_absence(self):
        failures = [
            d.CommandFailure(d.VIRSH + ["net-dumpxml", A], 1, "error: authentication failed"),
            missing(B),
            d.CommandFailure(d.VIRSH + ["net-dumpxml", A], 2, missing().stderr),
            d.CommandFailure(["virsh", "--connect", "qemu:///other", "net-dumpxml", A], 1, missing().stderr),
            d.CommandFailure(d.VIRSH + ["net-dumpxml", A], 1, "error: Verkkoa ei löytynyt"),
            d.CommandFailure(d.VIRSH + ["net-dumpxml", A], 1, missing().stderr + "error: connection lost\n"),
            d.CommandFailure(d.VIRSH + ["net-dumpxml", A], 1,
                             missing(name=True).stderr.replace("itr-", "unrelated-")),
            RunError(missing().stderr), RunError("connection unavailable"),
            RunError("Command unavailable or timed out: virsh"),
        ]
        for failure in failures:
            with self.subTest(failure=repr(failure)), patch.object(
                d, "command", side_effect=[A, failure, ""],
            ) as query:
                with self.assertRaises(RunError):
                    d.libvirt_networks()
            self.assertEqual(2, query.call_count)

    def test_exact_error_with_present_uuid_or_failed_confirmation_is_fatal(self):
        for confirmation in (A, RunError("confirmation connection failed"), "invalid-uuid"):
            with self.subTest(confirmation=type(confirmation).__name__), patch.object(
                d, "command", side_effect=[A, missing(), confirmation],
            ) as query:
                with self.assertRaises(RunError):
                    d.libvirt_networks()
            self.assertEqual(3, query.call_count)

    def test_malformed_uuid_inventory_is_fatal_without_dump_or_retry(self):
        for identities in ("bad", "AAAAAAAA-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                           A + "\n" + A, A + "\n\n" + B):
            with self.subTest(identities=identities), patch.object(
                d, "command", return_value=identities,
            ) as query:
                with self.assertRaisesRegex(RunError, "UUID inventory"):
                    d.libvirt_networks()
            self.assertEqual(1, query.call_count)

    def test_xml_schema_identity_and_addressing_errors_are_fatal_despite_churn(self):
        invalid = (
            "<broken", xml(B), "<domain><uuid>" + A + "</uuid><name>one</name></domain>",
            "<network><uuid>" + A + "</uuid></network>",
            xml().replace("</name>", "</name><name>duplicate</name>"),
            xml().replace("fixture-11111111", " "),
            xml().replace("<uuid>", "<uuid invalid='yes'>"),
            xml().replace(" prefix='24'", ""),
            xml().replace("10.42.0.1", "invalid-address"),
            xml().replace("</network>", "<route address='10.5.0.0'/></network>"),
        )
        for text in invalid:
            with self.subTest(text=text), patch.object(d, "command", side_effect=[A, text, ""]) as query:
                with self.assertRaises((RunError, ValueError, ET.ParseError)):
                    d.libvirt_networks()
            self.assertEqual(2, query.call_count)

    def test_duplicate_xml_names_for_distinct_uuids_are_fatal(self):
        with patch.object(d, "command", side_effect=[
            A + "\n" + B, xml(), xml(B).replace("fixture-22222222", "fixture-11111111"), "",
        ]) as query:
            with self.assertRaisesRegex(RunError, "Duplicate"):
                d.libvirt_networks()
        self.assertEqual(3, query.call_count)

    def test_churn_exhaustion_publishes_no_allocator_manifest_or_run_uuid(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Store(Path(temporary) / "state")
            with patch.object(d, "command", side_effect=["", A] * d.NETWORK_ATTEMPTS) as query, patch.object(
                store, "save",
            ) as save, patch("isolated_runs.state.uuid.uuid4") as identity:
                with self.assertRaisesRegex(RunError, "changed repeatedly; allocation not performed"):
                    store.allocate("kvm", {}, d.libvirt_networks, Path(temporary), "fixture")
            self.assertEqual(2 * d.NETWORK_ATTEMPTS, query.call_count)
            identity.assert_not_called()
            save.assert_not_called()
            self.assertEqual([], store.runs())

    def test_whole_inventory_deadline_stops_even_a_successful_slow_query(self):
        clock = [0]
        def query(*args, **kwargs):
            clock[0] += d.NETWORK_SECONDS + 1
            return A
        with patch.object(d.time, "monotonic", side_effect=lambda: clock[0]), patch.object(
            d, "command", side_effect=query,
        ) as call:
            with self.assertRaisesRegex(RunError, "deadline exceeded; allocation not performed"):
                d.libvirt_networks()
        self.assertEqual(1, call.call_count)

    def test_each_default_query_caps_timeout_after_binding_and_preserves_client_env(self):
        clock = [0]
        def binding(argv):
            clock[0] += 3
            return [*argv[:2], managed_owned.URI, *argv[3:]]
        def run(argv, **kwargs):
            clock[0] += 1
            self.assertEqual(managed_owned.URI, argv[2])
            self.assertEqual("C", kwargs["env"]["LC_ALL"])
            self.assertEqual("C", kwargs["env"]["LANG"])
            self.assertEqual("/fixture/auth", kwargs["env"]["LIBVIRT_AUTH_FILE"])
            return SimpleNamespace(returncode=0, stderr="", stdout=xml() if argv[3] == "net-dumpxml" else A)
        with patch.object(d.time, "monotonic", side_effect=lambda: clock[0]), patch(
            "isolated_runs.managed_owned.command_binding", side_effect=binding,
        ) as bound, patch.object(d.subprocess, "run", side_effect=run) as subprocess_run, patch.dict(
            os.environ, {"LC_ALL": "fixture", "LANG": "fixture", "LIBVIRT_AUTH_FILE": "/fixture/auth"},
        ):
            d.libvirt_networks()
        self.assertEqual(3, bound.call_count)
        self.assertEqual([57, 53, 49], [call.kwargs["timeout"] for call in subprocess_run.call_args_list])

    def test_nested_binding_rpc_inherits_outer_deadline_and_shorter_timeout(self):
        clock = [0]
        def binding(argv):
            clock[0] += 2
            if argv[-1] != "capabilities":
                d.command(d.VIRSH + ["capabilities"], timeout=2)
            return argv
        with patch.object(d.time, "monotonic", side_effect=lambda: clock[0]), patch(
            "isolated_runs.managed_owned.command_binding", side_effect=binding,
        ), patch.object(d.subprocess, "run", return_value=SimpleNamespace(
            returncode=0, stdout="", stderr="",
        )) as run:
            d.command(d.VIRSH + ["net-list", "--all", "--uuid"], deadline=10)
        self.assertEqual([2, 6], [call.kwargs["timeout"] for call in run.call_args_list])
        # The internal deadline cannot leak into an unrelated subsequent command.
        with patch("isolated_runs.managed_owned.command_binding", side_effect=lambda argv: argv), patch.object(
            d.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout="", stderr=""),
        ) as run:
            d.command(["fixture-local"])
        self.assertEqual(60, run.call_args.kwargs["timeout"])
        self.assertNotIn("env", run.call_args.kwargs)

    def test_binding_exhausting_deadline_launches_no_subprocess(self):
        clock = [0]
        def binding(argv):
            clock[0] = 61
            return argv
        with patch.object(d.time, "monotonic", side_effect=lambda: clock[0]), patch(
            "isolated_runs.managed_owned.command_binding", side_effect=binding,
        ), patch.object(d.subprocess, "run") as run:
            with self.assertRaisesRegex(RunError, "deadline exceeded"):
                d.libvirt_networks()
        run.assert_not_called()

    def test_missing_executable_and_timeout_are_not_structured_absence(self):
        for error in (OSError("fixture missing tool"), subprocess.TimeoutExpired("fixture", 1)):
            with patch("isolated_runs.managed_owned.command_binding", side_effect=lambda argv: argv), patch.object(
                d.subprocess, "run", side_effect=error,
            ):
                with self.assertRaises(RunError) as caught:
                    d.command(d.VIRSH + ["net-dumpxml", A], timeout=1)
            self.assertNotIsInstance(caught.exception, d.CommandFailure)

    def test_typed_failure_keeps_legacy_message_but_repr_hides_private_details(self):
        error = d.CommandFailure(["fixture", "private-argument"], 1, "private backend stderr")
        self.assertIn("private backend stderr", str(error))
        self.assertNotIn("private", repr(error))
        self.assertEqual(("fixture", "private-argument"), error.argv)

    def test_every_retry_and_confirmation_uses_recorded_managed_endpoint(self):
        binding = {"daemon_host_uuid": A}
        lists = iter((A, "", "", ""))
        def run(argv, **kwargs):
            self.assertEqual(managed_owned.URI, argv[2])
            if argv[3] == "capabilities":
                return SimpleNamespace(returncode=0, stderr="", stdout=(
                    "<capabilities><host><uuid>" + A + "</uuid></host><guest/></capabilities>"
                ))
            if argv[3] == "net-list":
                return SimpleNamespace(returncode=0, stderr="", stdout=next(lists))
            return SimpleNamespace(returncode=1, stderr=missing(name=True).stderr, stdout="")
        with patch.object(managed_owned, "validate") as validate, patch.object(
            d.subprocess, "run", side_effect=run,
        ) as calls, managed_owned.transport(binding, Mock()):
            self.assertEqual([], d.libvirt_networks())
        self.assertEqual(6, calls.call_count)  # Entry probe, A, dump, confirmation, fresh A/B.
        self.assertGreaterEqual(validate.call_count, calls.call_count)

    def test_restricted_runner_keeps_argv_only_interface_and_never_reclassifies_errors(self):
        runner = Mock(side_effect=[A, xml(), A])
        self.assertEqual(1, len(d.libvirt_networks(runner=runner)))
        self.assertTrue(all(not call.kwargs for call in runner.call_args_list))
        for failure in (RunError(missing().stderr), missing()):
            runner = Mock(side_effect=[A, failure, ""])
            with self.assertRaises(RunError):
                d.libvirt_networks(runner=runner)
            self.assertEqual(2, runner.call_count)
        runner = Mock(side_effect=["", A])
        with self.assertRaisesRegex(RunError, "changed under restricted runner"):
            d.libvirt_networks(runner=runner)
        self.assertEqual(2, runner.call_count)

    def test_existing_allocator_serializes_disjoint_managed_reservations(self):
        with tempfile.TemporaryDirectory() as temporary:
            store = Store(Path(temporary) / "state")
            start = threading.Barrier(2)
            results, errors = [], []
            def occupied():
                return [network for root in d.libvirt_networks()
                        for network in d.libvirt_subnets(root)]
            def allocate():
                try:
                    start.wait(timeout=5)
                    results.append(store.allocate("kvm", {}, occupied, Path(temporary), "fixture",
                                                  managed_cache_owned={"protocol": "synthetic-fixture"}))
                except BaseException as error:
                    errors.append(error)
            with patch.object(d, "command", return_value=""):
                threads = [threading.Thread(target=allocate) for _ in range(2)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(10)
            self.assertTrue(all(not thread.is_alive() for thread in threads))
            self.assertEqual([], errors)
            self.assertEqual(2, len(results))
            self.assertFalse(ipaddress.ip_network(results[0]["subnet"]).overlaps(
                ipaddress.ip_network(results[1]["subnet"])))
            self.assertEqual(2, len(store.runs()))


if __name__ == "__main__":
    unittest.main()
