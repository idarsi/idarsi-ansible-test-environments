"""Fake journal/kernel evidence; no real daemon, journal, proc or backend probes."""

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import network_recovery as network
from isolated_runs import recovery
from isolated_runs import recovery_host as host
from isolated_runs import recovery_system as system
from isolated_runs.state import RunError, Store

OLD = "11111111-1111-4111-8111-111111111111"
NEW = "22222222-2222-4222-8222-222222222222"
MACHINE = "1234567890abcdef1234567890abcdef"


class NetworkEvidenceTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.store = Store(self.root / "state")
        self.data = self.store.allocate("kvm", {}, list, self.root, "fixture")
        self.data["network"] = {"id": OLD, "name": "itr-" + OLD.replace("-", "")[:24]}
        self.bridge = "it" + OLD.replace("-", "")[:12]
        (self.store.root / ".storage-graph.lock").touch(mode=0o600)
        self.addresses = [
            {
                "ifindex": 1,
                "ifname": "lo",
                "addr_info": [
                    {"family": "inet", "local": "127.0.0.1", "prefixlen": 8},
                ],
            }
        ]
        self.routes = [{"dst": "default", "dev": "eth0"}]
        self.rules = {"nftables": [{"metainfo": {"json_schema_version": 1}}]}
        self.iptables = ""
        self.calls = []
        self.addCleanup(patch.stopall)
        self.networks = patch.object(
            network, "libvirt_networks", return_value=[]
        ).start()
        self.references = patch.object(network, "assert_network_unused").start()
        self.helpers = patch.object(network, "helpers_absent").start()
        patch.object(network, "command", side_effect=self.command).start()

    def command(self, argv):
        self.calls.append(argv)
        if argv[:3] == ["ip", "-j", "address"]:
            return json.dumps(self.addresses)
        if argv[:3] in (["ip", "-j", "-4"], ["ip", "-j", "-6"]):
            return json.dumps(self.routes)
        if argv[0] == "nft":
            return json.dumps(self.rules)
        if argv[0] in ("iptables-save", "ip6tables-save"):
            return self.iptables
        self.fail("Unexpected command: " + repr(argv))

    def verify(self):
        return network.verify_absent(self.store, self.data)

    def test_absence_checks_os_helpers_and_canonical_references_twice(self):
        self.assertFalse(self.verify()["mutation"])
        self.assertEqual(self.networks.call_count, 2)
        self.helpers.assert_called_once()
        self.references.assert_called_once()
        self.assertTrue(self.references.call_args.kwargs["bridge_absent"])
        self.assertEqual(sum(argv[0] == "nft" for argv in self.calls), 2)
        self.assertFalse(
            any("net-destroy" in argv or "net-undefine" in argv for argv in self.calls)
        )

    def test_present_exact_network_requires_reviewed_profile_no_delete(self):
        root = network.expected_network(self.data)
        self.networks.return_value = [root]
        with self.assertRaisesRegex(RunError, "current_mutation_profile_unavailable"):
            self.verify()
        self.assertEqual(self.calls, [])
        self.networks.return_value = [ET.fromstring(ET.tostring(root))]
        self.networks.return_value[0].find("uuid").text = NEW
        with self.assertRaisesRegex(RunError, "network_replaced"):
            self.verify()

    def test_bridge_collision_and_configuration_change_refuse(self):
        root = network.expected_network(self.data)
        root.find("name").text = "unrelated"
        root.find("uuid").text = NEW
        self.networks.return_value = [root]
        with self.assertRaisesRegex(RunError, "bridge_identity_collision"):
            self.verify()
        root.find("name").text = self.data["network"]["name"]
        root.find("uuid").text = OLD
        root.find("forward").set("mode", "route")
        with self.assertRaisesRegex(RunError, "bridge/NAT configuration changed"):
            self.verify()

    def test_queries_fail_closed(self):
        with (
            patch.object(network, "command", side_effect=RunError("query unavailable")),
            self.assertRaises(RunError),
        ):
            self.verify()
        self.networks.return_value = [ET.Element("network")]
        with self.assertRaisesRegex(RunError, "network_inventory_incomplete"):
            self.verify()

    def test_bridge_address_route_and_firewall_leftovers_refuse(self):
        baseline = (
            copy.deepcopy(self.addresses),
            copy.deepcopy(self.routes),
            copy.deepcopy(self.rules),
            "",
        )
        for kind in (
            "bridge",
            "alias",
            "address",
            "route",
            "nft",
            "prefix",
            "range",
            "iptables",
            "wildcard",
        ):
            self.addresses, self.routes, self.rules, self.iptables = copy.deepcopy(
                baseline
            )
            if kind == "bridge":
                self.addresses[0]["ifname"] = self.bridge
            elif kind == "alias":
                self.addresses[0]["altnames"] = [self.bridge]
            elif kind == "address":
                self.addresses[0]["addr_info"][0]["local"] = "10.0.0.1"
                self.addresses[0]["addr_info"][0]["prefixlen"] = 24
            elif kind == "route":
                self.routes = [{"dst": self.data["subnet"]}]
            elif kind == "nft":
                self.rules["nftables"].append(
                    {
                        "rule": {
                            "family": "ip",
                            "table": "fixture",
                            "chain": "forward",
                            "expr": [
                                {
                                    "match": {
                                        "op": "==",
                                        "left": {"meta": {"key": "iifname"}},
                                        "right": self.bridge,
                                    }
                                }
                            ],
                        }
                    }
                )
            elif kind == "prefix":
                self.rules["nftables"].append(
                    {
                        "set": {
                            "family": "ip",
                            "table": "fixture",
                            "name": "fixture",
                            "type": "ipv4_addr",
                            "elem": [{"prefix": {"addr": "10.0.0.0", "len": 8}}],
                        }
                    }
                )
            elif kind == "range":
                self.rules["nftables"].append(
                    {
                        "set": {
                            "family": "ip",
                            "table": "fixture",
                            "name": "fixture",
                            "type": "ipv4_addr",
                            "elem": [{"range": ["9.0.0.0", "11.0.0.0"]}],
                        }
                    }
                )
            elif kind == "iptables":
                self.iptables = (
                    "*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -s "
                    + self.data["subnet"]
                    + " -j MASQUERADE\nCOMMIT"
                )
            elif kind == "wildcard":
                self.iptables = "*filter\n:FORWARD ACCEPT [0:0]\n-A FORWARD -i it+ -j ACCEPT\nCOMMIT"
            reason = (
                "firewall_footprint_remains"
                if kind in ("nft", "prefix", "range", "iptables", "wildcard")
                else "remains"
            )
            with self.subTest(kind=kind), self.assertRaisesRegex(RunError, reason):
                self.verify()

    def test_foreign_consumer_preserves_intent(self):
        before = copy.deepcopy(self.data)
        self.references.side_effect = RunError("foreign consumer")
        with self.assertRaises(RunError):
            self.verify()
        self.assertEqual(before, self.data)

    def test_changed_backend_after_initial_absence_refuses(self):
        self.networks.side_effect = [[], [network.expected_network(self.data)]]
        with self.assertRaisesRegex(RunError, "network_changed_during_verification"):
            self.verify()

    def test_current_helper_even_after_term_is_not_absent(self):
        # A fake proc tree only. No real process inspection or signalling.
        proc = self.root / "proc"
        process = proc / "123"
        process.mkdir(parents=True)
        (process / "comm").write_text("dnsmasq\n")
        fields = ["S"] + ["0"] * 18 + ["1234"]
        (process / "stat").write_text("123 (dnsmasq) " + " ".join(fields))
        (process / "exe").symlink_to("/usr/sbin/dnsmasq")
        (process / "cmdline").write_bytes(
            b"dnsmasq\0--conf-file=/var/lib/libvirt/dnsmasq/"
            + self.data["network"]["name"].encode()
            + b".conf\0",
        )
        # Use the original callable saved before setUp's patch installation.
        mounts = system.parse_mountinfo(
            "1 0 0:1 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        )
        with (
            patch.object(system, "mounts", return_value=mounts),
            patch.object(network, "Path", return_value=proc),
            self.assertRaisesRegex(RunError, "network_helper_association_unproven"),
        ):
            REAL_HELPERS(self.data, self.bridge)
        (process / "cmdline").write_bytes(b"")
        with (
            patch.object(system, "mounts", return_value=mounts),
            patch.object(network, "Path", return_value=proc),
            self.assertRaisesRegex(RunError, "network_helper_identity_unknown"),
        ):
            REAL_HELPERS(self.data, self.bridge)


REAL_HELPERS = network.helpers_absent


REAL_POPEN = subprocess.Popen


class JournalBootStreamTests(unittest.TestCase):
    """Only private Python children producing synthetic metadata, never journals."""

    def row(self, **changes):
        record = {
            "_BOOT_ID": OLD.replace("-", ""),
            "_MACHINE_ID": MACHINE,
            "__CURSOR": "opaque cursor",
            "__REALTIME_TIMESTAMP": "18446744073709551615",
            "__MONOTONIC_TIMESTAMP": "0",
        }
        record.update(changes)
        return (json.dumps(record, separators=(",", ":")) + "\n").encode()

    def prove(
        self, output=b"", stderr=b"", code=0, script=None, configure=None, boot=OLD
    ):
        children = []

        def launch(argv, **kwargs):
            self.assertEqual(
                argv,
                [
                    "/usr/bin/journalctl",
                    "--file",
                    "/synthetic/system.journal",
                    "--file",
                    "/synthetic/system@old.journal",
                    "--quiet",
                    "--no-pager",
                    "--output=json",
                    "--output-fields=_BOOT_ID,_MACHINE_ID",
                    "_BOOT_ID=" + boot.replace("-", ""),
                ],
            )
            self.assertEqual(
                kwargs,
                {
                    "stdout": subprocess.PIPE,
                    "stderr": subprocess.PIPE,
                    "env": {"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"},
                },
            )
            # Exact argv excludes MESSAGE, --field, --boot and all tail/line flags.
            program = script
            if program is None:
                program = (
                    "import os\n"
                    f"os.write(1, {output!r})\nos.write(2, {stderr!r})\n"
                    f"raise SystemExit({code})\n"
                )
            child = REAL_POPEN([sys.executable, "-c", program], **kwargs)
            children.append(child)
            if configure is not None:
                configure(child)
            return child

        real_read = os.read

        def read(fd, count):
            if any(
                fd in (child.stdout.fileno(), child.stderr.fileno())
                for child in children
            ):
                self.assertLessEqual(count, 4096)
            return real_read(fd, count)

        try:
            with (
                patch.object(host.subprocess, "Popen", side_effect=launch),
                patch.object(host.os, "read", side_effect=read),
            ):
                host._prove_journal_boot(
                    Path("/usr/bin/journalctl"),
                    [
                        Path("/synthetic/system.journal"),
                        Path("/synthetic/system@old.journal"),
                    ],
                    boot.replace("-", ""),
                    MACHINE,
                )
        finally:
            # A sandbox/fixture launch denial is not an application-policy PASS.
            self.assertEqual(len(children), 1, "synthetic child did not launch")
            for child in children:
                # Assert actual owned-child cleanup even when wait is mocked.
                self.assertIsNotNone(REAL_POPEN.poll(child))
                self.assertTrue(child.stdout.closed)
                self.assertTrue(child.stderr.closed)

    def refuses(self, *args, **kwargs):
        with self.assertRaisesRegex(RunError, "^historical_host_identity_unproven$"):
            self.prove(*args, **kwargs)

    def test_complete_stream_larger_than_old_capture_and_all_records_checked(self):
        output = self.row() * 100
        self.assertGreater(len(output), 8192)
        self.prove(output)
        self.prove(self.row(_BOOT_ID=NEW.replace("-", "")) * 100, boot=NEW)
        self.refuses(output + self.row(_MACHINE_ID="0" * 32))
        self.refuses(output + self.row(_BOOT_ID=NEW.replace("-", "")))

    def test_strict_record_contract(self):
        valid = self.row()
        missing = json.loads(valid)
        del missing["__CURSOR"]
        cases = [
            b"",
            b"\n",
            valid[:-1],
            b"\xff\n",
            b"{}\n",
            b"[]\n",
            b"null\n",
            b"NaN\n",
            b"Infinity\n",
            b'{"a":1e999}\n',
            valid[:-2] + b',"_BOOT_ID":"' + OLD.replace("-", "").encode() + b'"}\n',
            (json.dumps(missing) + "\n").encode(),
            self.row(MESSAGE="not allowed"),
            self.row(_BOOT_ID=NEW.replace("-", "")),
            self.row(_MACHINE_ID=MACHINE.upper()),
            self.row(_MACHINE_ID=[MACHINE]),
            self.row(_MACHINE_ID=None),
            self.row(_MACHINE_ID=True),
            self.row(__CURSOR=""),
            self.row(__CURSOR="a\nb"),
            self.row(__CURSOR="\u00e9"),
            self.row(__REALTIME_TIMESTAMP="18446744073709551616"),
            self.row(__REALTIME_TIMESTAMP="-1"),
            self.row(__MONOTONIC_TIMESTAMP="1.0"),
            self.row(__MONOTONIC_TIMESTAMP=0),
            self.row(__MONOTONIC_TIMESTAMP="1" * 21),
            self.row(__REALTIME_TIMESTAMP="\u0661"),
            self.row(__CURSOR=False),
            self.row(__CURSOR={"nested": "object"}),
            valid + b"\n",
        ]
        cases.append(self.row(_BOOT_ID="A" * 32))
        for index, output in enumerate(cases):
            with self.subTest(case=index):
                self.refuses(output)

    def test_supported_five_and_seven_key_schemas(self):
        self.prove(self.row())
        first = self.row(__SEQNUM="18446744073709551615", __SEQNUM_ID="a" * 32)
        last = self.row(__SEQNUM="0", __SEQNUM_ID="b" * 32)
        self.prove(first)
        self.prove(last)
        # Sequence addresses can decrease and IDs can change across records/files.
        self.prove(first + last)

    def test_sequence_metadata_strict_closed_contract(self):
        sequence = {"__SEQNUM": "0", "__SEQNUM_ID": "a" * 32}
        valid = self.row(**sequence)
        cases = [
            self.row(__SEQNUM="0"),
            self.row(__SEQNUM_ID="a" * 32),
            self.row(**sequence, MESSAGE="not allowed"),
            self.row(**sequence, __OTHER="not allowed"),
            self.row(__OTHER="not allowed"),
        ]
        for value in (
            "18446744073709551616",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "\u0661",
            "1.0",
            "1e1",
            "",
            "1" * 21,
            None,
            0,
            True,
            [],
            {},
        ):
            cases.append(self.row(**dict(sequence, __SEQNUM=value)))
        for value in (
            "a" * 31,
            "a" * 33,
            "A" * 32,
            OLD,
            " " + "a" * 31,
            "a" * 31 + " ",
            "g" * 32,
            None,
            0,
            True,
            [],
            {},
        ):
            cases.append(self.row(**dict(sequence, __SEQNUM_ID=value)))
        for key, value in sequence.items():
            cases.append(valid[:-2] + (',"' + key + '":"' + value + '"}\n').encode())
        for index, output in enumerate(cases):
            with self.subTest(case=index):
                self.refuses(output)

    def test_seven_key_schema_preserves_identity_for_every_record(self):
        sequence = {"__SEQNUM": "1", "__SEQNUM_ID": "a" * 32}
        valid = self.row(**sequence)
        for changes in (
            {"_BOOT_ID": NEW.replace("-", "")},
            {"_MACHINE_ID": "0" * 32},
        ):
            conflict = self.row(**sequence, **changes)
            with self.subTest(changes=changes):
                self.refuses(conflict)
                self.refuses(valid * 10 + conflict)

    def test_each_finite_budget_at_boundary_and_one_beyond(self):
        row = self.row()
        for name, boundary, good, bad in (
            ("_BOOT_STDOUT_BYTES", len(row), row, self.row(__CURSOR="opaque cursor!")),
            ("_BOOT_RECORDS", 2, row * 2, row * 3),
            ("_BOOT_RECORD_BYTES", len(row), row, self.row(__CURSOR="opaque cursor!")),
        ):
            with self.subTest(limit=name), patch.object(host, name, boundary):
                self.prove(good)
                self.refuses(bad)
        with patch.object(host, "_BOOT_STDERR_BYTES", 32):
            self.prove(row, b"x" * 32)
            self.refuses(row, b"x" * 33)
        # No LF: the limit is enforced before attempting decode.
        with patch.object(host, "_BOOT_RECORD_BYTES", 32):
            self.refuses(b"\xff" * 32)
        with (
            patch.object(host, "_BOOT_RECORDS", 0),
            patch.object(
                host.json, "loads", side_effect=AssertionError("decoded past limit")
            ),
        ):
            self.refuses(row)
        with (
            patch.object(host, "_BOOT_RECORD_BYTES", len(row) - 1),
            patch.object(
                host.json, "loads", side_effect=AssertionError("decoded past limit")
            ),
        ):
            self.refuses(row)
        size = len(self.row(__CURSOR=""))
        self.prove(self.row(__CURSOR="c" * (8192 - size)), b"x" * 8192)
        self.refuses(self.row(__CURSOR="c" * (8193 - size)))
        self.refuses(row, b"x" * 8193)

    def test_default_budgets_are_fixed(self):
        self.assertEqual(
            (
                host._BOOT_SECONDS,
                host._BOOT_STDOUT_BYTES,
                host._BOOT_RECORDS,
                host._BOOT_RECORD_BYTES,
                host._BOOT_STDERR_BYTES,
                host._BOOT_READ_BYTES,
                host._BOOT_CLEANUP_SECONDS,
            ),
            (15, 134217728, 262144, 8192, 8192, 4096, 1),
        )

    def test_interleaving_and_nonzero_exit_after_valid_records(self):
        self.prove(
            script=(
                "import os\n"
                "for i in range(100):\n"
                f" os.write(1, {self.row()!r})\n"
                " os.write(2, b'x' * 64)\n"
            )
        )
        self.refuses(self.row(), code=1)
        # Exiting does not permit skipping unread buffered bytes.
        self.refuses(self.row() * 100 + b"\n")

    def test_deadline_for_continuous_output_and_early_pipe_close(self):
        with patch.object(host, "_BOOT_SECONDS", 0.1):
            self.refuses(
                script=(f"import os\nwhile True:\n os.write(1, {self.row()!r})\n")
            )
            self.refuses(
                script=(
                    "import os, time\n"
                    f"os.write(1, {self.row()!r})\n"
                    "os.close(1)\nos.close(2)\ntime.sleep(10)\n"
                )
            )

    def test_exact_deadline_and_one_beyond(self):
        readings = [100]

        def clock():
            return readings.pop() if readings else 114.999

        with patch.object(host.time, "monotonic", side_effect=clock):
            self.prove(self.row())
        # The first monotonic call sets the deadline; the second starts reading.
        for now in (115, 116):
            with (
                self.subTest(now=now),
                patch.object(host.time, "monotonic", side_effect=[100, now]),
            ):
                self.refuses(self.row())

    def test_cancellation_cleans_up_and_propagates(self):
        with (
            patch.object(
                host.selectors, "DefaultSelector", side_effect=KeyboardInterrupt
            ),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.prove(script="import time; time.sleep(10)")
        with (
            patch.object(
                host.selectors.DefaultSelector, "select", side_effect=KeyboardInterrupt
            ),
            self.assertRaises(KeyboardInterrupt),
        ):
            self.prove(script="import time; time.sleep(10)")

    def test_reaping_failure_is_not_proof(self):
        def configure(child):
            real_wait = child.wait
            calls = []

            def wait(timeout):
                calls.append(timeout)
                result = real_wait(timeout=timeout)
                if len(calls) == 2:
                    self.assertEqual(timeout, 1)
                    raise subprocess.TimeoutExpired("synthetic", timeout)
                return result

            child.wait = wait

        self.refuses(self.row(), configure=configure)

    def test_cancellation_with_reaping_failure_preserves_original_cancellation(self):
        for cancellation_type in (KeyboardInterrupt, SystemExit, GeneratorExit):
            for cleanup_error in (
                OSError("synthetic private detail"),
                ValueError("synthetic private detail"),
                subprocess.TimeoutExpired("synthetic private detail", 1),
            ):
                cancellation = cancellation_type()

                def configure(child, cleanup_error=cleanup_error):
                    real_wait = child.wait

                    def wait(timeout):
                        self.assertEqual(timeout, 1)
                        real_wait(timeout=timeout)
                        raise cleanup_error

                    child.wait = wait

                with (
                    self.subTest(
                        cancellation=cancellation_type, cleanup=type(cleanup_error)
                    ),
                    patch.object(
                        host.selectors.DefaultSelector,
                        "select",
                        side_effect=cancellation,
                    ),
                    self.assertRaises(cancellation_type) as caught,
                ):
                    self.prove(
                        script="import time; time.sleep(10)", configure=configure
                    )
                self.assertIs(caught.exception, cancellation)
                self.assertIsInstance(cancellation.__cause__, RunError)
                self.assertEqual(
                    str(cancellation.__cause__), "historical_host_identity_unproven"
                )
                self.assertIsNone(cancellation.__cause__.__cause__)


class HostEvidenceTests(unittest.TestCase):
    def test_same_boot_block_precedes_any_host_journal_reads(self):
        with patch.object(host, "trusted_root_path") as trusted:
            with self.assertRaisesRegex(RunError, "same_boot_not_fenced"):
                host.boot_fence([{"boot": OLD}], OLD)
            trusted.assert_not_called()

    def test_trusted_paths_reject_nonroot_writable_hardlinked_or_symlink(self):
        for uid, mode, links in (
            (1, 0o100644, 1),
            (0, 0o100666, 1),
            (0, 0o100644, 2),
            (0, 0o120777, 1),
        ):
            info = SimpleNamespace(
                st_uid=uid,
                st_mode=mode,
                st_nlink=links,
                st_dev=1,
                st_ino=1,
                st_size=1,
                st_mtime_ns=1,
                st_ctime_ns=1,
            )
            with (
                self.subTest(uid=uid, mode=mode, links=links),
                patch.object(Path, "lstat", return_value=info),
                self.assertRaises(RunError),
            ):
                host.trusted_root_path(Path("/fake"))

    def test_journal_matches_all_exact_boots_and_selected_files(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        machine = root / "machine"
        machine.write_text(MACHINE + "\n")
        executable = root / "journalctl"
        executable.touch()
        journal = root / "journal"
        journal.mkdir()
        (journal / "system.journal").touch()
        real_path = Path

        def path(value):
            return {
                "/etc/machine-id": machine,
                "/usr/bin/journalctl": executable,
                "/var/log/journal": journal.parent,
                "/var/log/journal/" + MACHINE: journal,
            }.get(value, real_path(value))

        # MagicMock supplies context manager protocol, no process is launched.
        with (
            patch.object(host, "Path", side_effect=path),
            patch.object(
                host, "trusted_root_path", return_value=(1, 2, 3, 4, 5)
            ) as trusted,
            patch.object(host.subprocess, "Popen") as popen,
            patch.object(host, "_prove_journal_boot") as query,
        ):
            popen.return_value.__enter__.return_value.wait.return_value = 0
            # Constructing /var/log/journal / machine must map into fixture.
            with patch.object(host, "machine_identity", return_value=MACHINE):
                # Path("/var/log/journal") is joined inside the implementation.
                # Provide the expected child directory in this fake root.
                actual = journal.parent / MACHINE
                actual.mkdir()
                (actual / "system.journal").touch()
                (actual / "system@archived.journal").touch()
                another = "33333333-3333-4333-8333-333333333333"
                result = host.boot_fence([{"boot": OLD}, {"boot": another}], NEW)
            self.assertEqual(result["route"], "host-boot")
            self.assertEqual(result["old_boots"], [OLD, another])
            self.assertEqual(query.call_count, 2)
            for call, boot in zip(query.call_args_list, (OLD, another)):
                self.assertEqual(
                    call.args,
                    (
                        executable,
                        sorted(actual.glob("system*.journal")),
                        boot.replace("-", ""),
                        MACHINE,
                    ),
                )
            self.assertEqual(
                popen.call_args.args[0],
                [
                    str(executable),
                    "--file",
                    str(actual / "system.journal"),
                    "--file",
                    str(actual / "system@archived.journal"),
                    "--verify",
                ],
            )
            query.side_effect = RunError("historical_host_identity_unproven")
            with self.assertRaisesRegex(RunError, "historical_host_identity_unproven"):
                host.boot_fence([{"boot": OLD}], NEW)
            query.side_effect = None
            query.reset_mock()
            popen.return_value.__enter__.return_value.wait.return_value = 1
            with self.assertRaisesRegex(RunError, "historical_host_identity_unproven"):
                host.boot_fence([{"boot": OLD}], NEW)
            query.assert_not_called()
            popen.return_value.__enter__.return_value.wait.return_value = 0
            popen.return_value.__enter__.return_value.wait.side_effect = [
                subprocess.TimeoutExpired("synthetic verify", 30),
                0,
            ]
            with self.assertRaisesRegex(RunError, "historical_host_identity_unproven"):
                host.boot_fence([{"boot": OLD}], NEW)
            query.assert_not_called()
            popen.return_value.__enter__.return_value.kill.assert_called_once()
            popen.return_value.__enter__.return_value.wait.side_effect = None
            with (
                patch.object(
                    Path,
                    "glob",
                    return_value=[
                        actual / ("system" + str(index) + ".journal")
                        for index in range(257)
                    ],
                ),
                self.assertRaisesRegex(RunError, "historical_host_identity_unproven"),
            ):
                host.boot_fence([{"boot": OLD}], NEW)
            query.assert_not_called()
            # Every prerequisite and selected journal stamp must still match.
            for changed in (
                machine,
                executable,
                actual,
                *sorted(actual.glob("system*.journal")),
            ):
                counts = {}

                def stamp(path, directory=False, *, counts=counts, changed=changed):
                    counts[path] = counts.get(path, 0) + 1
                    return (
                        1,
                        2,
                        3,
                        4,
                        6 if path == changed and counts[path] > 1 else 5,
                    )

                trusted.side_effect = stamp
                with (
                    self.subTest(changed=changed),
                    self.assertRaisesRegex(
                        RunError,
                        "historical_host_identity_unproven",
                    ),
                ):
                    host.boot_fence([{"boot": OLD}], NEW)

    def test_persistent_mount_allowlist_rejects_volatile_remote_and_readonly(self):
        store = SimpleNamespace(root=Path("/fake/store"))
        for filesystem, options, accepted in (
            ("xfs", "rw", True),
            ("ext4", "rw", True),
            ("btrfs", "rw", True),
            ("tmpfs", "rw", False),
            ("nfs", "rw", False),
            ("ext4", "ro", False),
        ):
            mountinfo = (
                "1 0 8:1 / / " + options + " - " + filesystem + " /dev/fake rw\n"
            )
            with (
                self.subTest(filesystem=filesystem, options=options),
                patch.object(Path, "resolve", return_value=store.root),
                patch.object(Path, "read_text", return_value=mountinfo),
            ):
                if accepted:
                    recovery.persistent_store(store)
                else:
                    with self.assertRaisesRegex(RunError, "state_persistence_unproven"):
                        recovery.persistent_store(store)


if __name__ == "__main__":
    unittest.main()
