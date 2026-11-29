"""Private non-authority traces: synthetic failures only, no live backend/state."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import asyncio
import builtins
import copy
import hashlib
import io
import json
import marshal
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fixture_umask import current_umask

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isolated_runs import cli, discovery as d, startup_requests as s, startup_trace as t
from isolated_runs.state import RunError, Store

N = "c" * 32
A = "11111111-1111-4111-8111-111111111111"


class StartupTraceTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, current_umask())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.role = Path(temporary.name)
        self.store = Store(self.role / "state")
        self.args = SimpleNamespace(role=str(self.role), backend="kvm", scenario="fixture", startup_request=N)
        self.binding = s.binding(self.role, "kvm", "fixture")

    def capture(self, callback):
        with s.Entry(self.store, N, self.binding) as entry:
            with t.recording(entry.request, entry.directory):
                callback(entry)
            request = dict(entry.request)
        return request, t.inspect(self.store, N)

    def test_optional_trace_import_failure_preserves_allocation_and_restricted_inventory(self):
        real_import = builtins.__import__
        for index, error in enumerate((ImportError("diagnostics unavailable"),
                                       AttributeError("synthetic package"),
                                       KeyboardInterrupt("diagnostic import"), SystemExit(99))):
            def importing(name, globals=None, locals=None, fromlist=(), level=0):
                if fromlist == ("startup_trace",) and level == 1:
                    raise error
                return real_import(name, globals, locals, fromlist, level)
            args = copy.copy(self.args)
            args.startup_request = f"{index:032x}"
            def allocate(args, store):
                store.allocate("kvm", {}, lambda: [], self.role, "fixture", _startup=s.current())
                return 0
            with self.subTest(error=type(error).__name__), patch.object(
                builtins, "__import__", side_effect=importing,
            ):
                self.assertEqual(0, s.run(args, self.store, allocate))
                runner = unittest.mock.Mock(return_value="")
                self.assertEqual([], d.libvirt_networks(runner))
                self.assertEqual([unittest.mock.call(d.VIRSH + ["net-list", "--all", "--uuid"])] * 2,
                                 runner.call_args_list)
            self.assertEqual("generation", s.inspect(self.store, args.startup_request)["outcome"])
            self.assertFalse((self.store.root / ".startup-requests" / args.startup_request / "debug.json").exists())

    def test_optional_trace_import_boundary_does_not_swallow_execution_or_core_import_errors(self):
        real_import = builtins.__import__
        original = ImportError("core discovery unavailable")
        def importing(name, globals=None, locals=None, fromlist=(), level=0):
            if fromlist == ("startup_trace",) and level == 1:
                raise ImportError("diagnostics unavailable")
            if name == "isolated_runs.discovery" and fromlist == ("CommandFailure",):
                raise original
            return real_import(name, globals, locals, fromlist, level)
        def function(*args):
            from isolated_runs.discovery import CommandFailure
            return CommandFailure
        # Core import remains outside the optional diagnostic import catch.
        with patch.object(builtins, "__import__", side_effect=importing):
            with self.assertRaises(ImportError) as caught:
                s.run(self.args, self.store, function)
        self.assertIs(original, caught.exception)
        self.assertEqual("no_allocation", s.inspect(self.store, N)["outcome"])

    def test_exact_schema_private_artifact_and_no_exception_or_source_payload(self):
        def callback(entry):
            t.stage("source")
            t.failed(ValueError("password=private raw-image=/fixture/secret.qcow2"))
        request, report = self.capture(callback)
        self.assertEqual({"schema", "kind", "nonce", "binding", "generation", "producer",
                          "first_failure", "events", "dropped_events"}, set(report))
        self.assertEqual(("idarsi.startup-debug/v1", "diagnostic"), (report["schema"], report["kind"]))
        self.assertEqual({"stage": "source", "error_class": "invalid_input"}, report["first_failure"]["facts"])
        self.assertEqual(report["binding"], request["binding"])
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn("secret.qcow2", json.dumps(report))
        path = self.store.root / ".startup-requests" / N / "debug.json"
        self.assertEqual(0o600, path.stat().st_mode & 0o777)
        self.assertEqual(0o700, path.parent.stat().st_mode & 0o777)
        self.assertLessEqual(path.stat().st_size, t.LIMIT)
        # A failure trace is not a no-allocation receipt.
        self.assertEqual(("pending", False),
                         (s.inspect(self.store, N)["outcome"], s.inspect(self.store, N)["generation_absent"]))

    def test_ring_evicts_last32_and_preserves_immutable_first_failure(self):
        def callback(entry):
            t.emit("network_inventory_failed", attempt=1, reason="command_failed")
            for _ in range(40):
                t.emit("network_inventory_pass", attempt=1)
            t.stage("execution")
            t.failed(RuntimeError("second failure"))
        _, report = self.capture(callback)
        self.assertEqual(32, len(report["events"]))
        self.assertEqual(11, report["dropped_events"])
        self.assertEqual(2, report["first_failure"]["seq"])
        self.assertEqual("network_inventory_failed", report["first_failure"]["code"])
        self.assertEqual(list(range(12, 44)), [event["seq"] for event in report["events"]])

    def test_loaded_code_producer_is_cached_and_not_a_disk_or_git_hash(self):
        t.producer.cache_clear()
        with patch.object(Path, "read_bytes", return_value=b"synthetic changed disk content"):
            first = t.producer()
        with patch.object(marshal, "dumps", side_effect=AssertionError("rehashed")):
            self.assertEqual(first, t.producer())
        self.assertEqual(["helper_startup", "network_inventory"],
                         [item["label"] for item in first["functions"]])
        for item, function in zip(first["functions"], (s.run, d.libvirt_networks)):
            expected = hashlib.sha256(marshal.dumps(function.__code__, marshal.version)).hexdigest()
            self.assertEqual(expected, item["sha256"])
            self.assertNotEqual(hashlib.sha256(b"synthetic changed disk content").hexdigest(), item["sha256"])
        self.assertEqual("loaded_code_subset", first["kind"])
        self.assertEqual("marshal-code-v1", first["serialization"])

    def test_publication_failure_never_changes_original_error_or_authoritative_terminal(self):
        original = ValueError("original private validation failure")
        with patch.object(t, "publish", side_effect=OSError("synthetic full disk")):
            with self.assertRaises(ValueError) as caught:
                s.run(self.args, self.store, lambda *args: (_ for _ in ()).throw(original))
        self.assertIs(original, caught.exception)
        authority = s.inspect(self.store, N)
        self.assertEqual(("no_allocation", True), (authority["outcome"], authority["generation_absent"]))
        with self.assertRaises(RunError):
            t.inspect(self.store, N)

    def test_diagnostic_failure_never_changes_zero_or_nonzero_exit_or_manifest(self):
        def run(args, store):
            store.allocate("kvm", {}, lambda: [], self.role, "fixture", _startup=s.current())
            return code
        for index, code in enumerate((0, 7)):
            args = copy.copy(self.args)
            args.startup_request = f"{index:032x}"
            with patch.object(t, "publish", side_effect=RuntimeError("diagnostic failure")):
                self.assertEqual(code, s.run(args, self.store, run))
            self.assertEqual("generation", s.inspect(self.store, args.startup_request)["outcome"])

    def test_existing_debug_artifact_is_retained_not_replaced_or_deleted(self):
        with s.Entry(self.store, N, self.binding) as entry:
            path = self.store.root / ".startup-requests" / N / "debug.json"
            path.write_bytes(b"retained diagnostic bytes")
            path.chmod(0o600)
            with t.recording(entry.request, entry.directory):
                t.failed(ValueError())
            self.assertEqual(b"retained diagnostic bytes", path.read_bytes())
            self.assertEqual("pending", s.inspect(self.store, N)["outcome"])

    def test_real_parent_boundaries_record_without_extra_stdout_or_manifest_fields(self):
        child = SimpleNamespace(poll=lambda: 0, returncode=0, wait=lambda: 0)
        with ExitStack() as stack:
            stack.enter_context(patch.object(cli.shutil, "which", return_value="/fixture/tool"))
            stack.enter_context(patch.object(cli, "managed_environment", return_value={}))
            stack.enter_context(patch.object(cli, "parse_configuration", return_value={"platforms": []}))
            stack.enter_context(patch.object(cli, "validate_platforms", side_effect=lambda _, p, *a, **kw: p))
            stack.enter_context(patch.object(cli, "podman_context", return_value={}))
            stack.enter_context(patch.object(cli, "discover", return_value=[]))
            stack.enter_context(patch.object(cli.signal, "signal", return_value=None))
            stack.enter_context(patch.object(cli, "spawn", return_value=child))
            stack.enter_context(patch.object(cli, "cleanup_locked"))
            out = stack.enter_context(redirect_stdout(io.StringIO()))
            self.assertEqual(0, s.run(self.args, self.store, cli.run))
        report = t.inspect(self.store, N)
        self.assertIsNone(report["first_failure"])
        self.assertEqual(["startup_entered", "discovery_entered", "discovery_completed",
                          "allocation_commit_attempted", "manifest_committed", "identity_emitted"],
                         [event["code"] for event in report["events"]])
        self.assertEqual(["Run ID: " + report["generation"]], out.getvalue().splitlines())
        self.assertNotIn("debug", self.store.load(report["generation"]))

    def test_trace_record_failure_is_best_effort_not_startup_authority(self):
        with patch.object(t.Trace, "record", side_effect=RuntimeError("diagnostic failure")):
            with self.assertRaises(ValueError):
                s.run(self.args, self.store, lambda *args: (_ for _ in ()).throw(ValueError()))
        self.assertEqual("no_allocation", s.inspect(self.store, N)["outcome"])

    def test_diagnostic_baseexceptions_preserve_original_identity_and_normal_return_values(self):
        serial = 0
        for phase in ("init", "record", "publication"):
            for diagnostic_error in (KeyboardInterrupt("diagnostic only"), SystemExit(99)):
                for outcome in ("original-error", 0, 7):
                    serial += 1
                    args = copy.copy(self.args)
                    args.startup_request = f"{serial:032x}"
                    original = ValueError("specific original error")
                    def function(*args):
                        if outcome == "original-error":
                            raise original
                        return outcome
                    if phase == "init":
                        target = patch.object(t.Trace, "__init__", side_effect=diagnostic_error)
                    elif phase == "record":
                        target = patch.object(t.Trace, "record", side_effect=diagnostic_error)
                    else:
                        target = patch.object(t, "publish", side_effect=diagnostic_error)
                    with self.subTest(phase=phase, diagnostic=type(diagnostic_error).__name__, outcome=outcome), target:
                        if outcome == "original-error":
                            with self.assertRaises(ValueError) as caught:
                                s.run(args, self.store, function)
                            self.assertIs(original, caught.exception)
                        else:
                            self.assertEqual(outcome, s.run(args, self.store, function))
                    authority = s.inspect(self.store, args.startup_request)
                    self.assertEqual("pending" if outcome == 0 else "no_allocation", authority["outcome"])
        self.assertEqual([], self.store.runs())

    def test_genuine_execution_interrupt_exit_and_cancellation_propagate_even_if_publication_interrupts(self):
        for index, original in enumerate((KeyboardInterrupt("real execution"), SystemExit(130),
                                          asyncio.CancelledError("real cancellation"))):
            args = copy.copy(self.args)
            args.startup_request = f"{index:032x}"
            def interrupted(*args):
                raise original
            with patch.object(t, "publish", side_effect=KeyboardInterrupt("diagnostic publication")):
                with self.assertRaises(type(original)) as caught:
                    s.run(args, self.store, interrupted)
            self.assertIs(original, caught.exception)
            authority = s.inspect(self.store, args.startup_request)
            self.assertEqual(("pending", False), (authority["outcome"], authority["generation_absent"]))
        self.assertEqual([], self.store.runs())

    def test_failure_record_helpers_contain_only_diagnostic_baseexceptions(self):
        for error in (KeyboardInterrupt(), SystemExit(99)):
            with patch.object(t, "error_class", side_effect=error):
                t.failed(ValueError("original"))
                t.receipt_failed(OSError("original"))
            class BrokenSink:
                @property
                def stage(self):
                    raise error

                @stage.setter
                def stage(self, value):
                    raise error

                def record(self, *args):
                    raise error
            token = t._trace.set(BrokenSink())
            try:
                t.emit("startup_entered")
                t.stage("source")
                t.failed(ValueError("original"))
            finally:
                t._trace.reset(token)

    def test_receipt_failure_is_recorded_without_turning_it_into_absence(self):
        actual = s.write_json
        def write(directory, value, **kwargs):
            if kwargs.get("name", "request.json") == "request.json" and value["state"] == "failed_no_allocation":
                raise OSError("private receipt failure")
            return actual(directory, value, **kwargs)
        with patch.object(s, "write_json", side_effect=write):
            with self.assertRaises(OSError):
                s.run(self.args, self.store, lambda *args: (_ for _ in ()).throw(ValueError()))
        debug = t.inspect(self.store, N)
        self.assertEqual("startup_failed", debug["first_failure"]["code"])
        self.assertEqual("receipt_publication_failed", debug["events"][-1]["code"])
        self.assertEqual("pending", s.inspect(self.store, N)["outcome"])

    def test_reader_is_read_only_lock_free_and_does_not_inspect_authority_or_backend(self):
        self.capture(lambda entry: None)
        with patch.object(os, "mkdir", side_effect=AssertionError("write")), patch.object(
            os, "fsync", side_effect=AssertionError("write"),
        ), patch.object(os, "replace", side_effect=AssertionError("write")), patch.object(
            s.fcntl, "flock", side_effect=AssertionError("lock"),
        ), patch.object(s, "inspect", side_effect=AssertionError("authority")), patch.object(
            d, "command", side_effect=AssertionError("backend"),
        ):
            self.assertEqual("diagnostic", t.inspect(self.store, N)["kind"])
        missing = self.role / "missing-root"
        with self.assertRaises((RunError, OSError)):
            t.inspect(SimpleNamespace(root=missing), N)
        self.assertFalse(missing.exists())

    def test_debug_cli_is_manual_read_only_json_not_an_authority_response(self):
        self.capture(lambda entry: None)
        with patch.object(cli, "Store") as store, redirect_stdout(io.StringIO()) as out:
            store.open_existing.return_value = self.store
            self.assertEqual(0, cli.main(["inspect-startup-debug", N]))
        store.assert_not_called()
        result = json.loads(out.getvalue())
        self.assertEqual("diagnostic", result["kind"])
        self.assertNotIn("outcome", result)
        self.assertLessEqual(len(out.getvalue().encode("utf-8")), t.LIMIT)
        with patch.object(cli, "Store") as store, redirect_stdout(io.StringIO()) as out, \
                redirect_stderr(io.StringIO()):
            store.open_existing.return_value = self.store
            self.assertEqual(1, cli.main(["inspect-startup-debug", "d" * 32]))
        self.assertEqual("", out.getvalue())
        store.assert_not_called()

    def test_reader_rejects_unknown_keys_enums_counters_sequences_and_correlation(self):
        request, report = self.capture(lambda entry: t.failed(ValueError()))
        mutations = [
            lambda v: v.update(extra=True), lambda v: v.update(kind="authority"),
            lambda v: v.update(nonce="d" * 32), lambda v: v.update(generation=A),
            lambda v: v["binding"].update(role="/fixture/wrong"),
            lambda v: v.update(dropped_events=True), lambda v: v.update(dropped_events=-1),
            lambda v: v.update(dropped_events=2 ** 31),
            lambda v: v["events"][0].update(seq=0), lambda v: v["events"][0].update(elapsed_ms=True),
            lambda v: v["events"][0].update(code="arbitrary"),
            lambda v: v["events"][0]["facts"].update(stderr="private"),
            lambda v: v["first_failure"]["facts"].update(stage="arbitrary"),
            lambda v: v["first_failure"]["facts"].update(error_class="arbitrary"),
            lambda v: v["producer"].update(extra=True),
            lambda v: v["producer"]["functions"].reverse(),
        ]
        for mutate in mutations:
            invalid = copy.deepcopy(report)
            mutate(invalid)
            with self.assertRaises(RunError):
                t.validate(invalid, request)

    def test_reader_rejects_corrupt_nonfinite_oversized_and_unsafe_artifacts(self):
        _, report = self.capture(lambda entry: None)
        path = self.store.root / ".startup-requests" / N / "debug.json"
        raw = path.read_bytes()
        for invalid in (b"{", b" " * (t.LIMIT + 1),
                        raw.replace(b'"dropped_events": 0', b'"dropped_events": 1e999'),
                        raw.replace(b'"dropped_events": 0', b'"dropped_events": NaN'),
                        raw.replace(b'"kind": "diagnostic"', b'"kind": "diagnostic", "kind": "diagnostic"')):
            path.write_bytes(invalid)
            with self.assertRaises(RunError):
                t.inspect(self.store, N)
        path.write_bytes(raw)
        path.chmod(0o644)
        with self.assertRaises(RunError):
            t.inspect(self.store, N)
        path.chmod(0o600)
        original = os.fstat
        identity = path.stat()
        def foreign(fd):
            info = original(fd)
            if (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino):
                return SimpleNamespace(st_uid=os.getuid() + 1, st_mode=info.st_mode, st_nlink=1)
            return info
        with patch.object(os, "fstat", side_effect=foreign), self.assertRaises(RunError):
            t.inspect(self.store, N)
        alias = path.with_name("debug-alias")
        os.link(path, alias)
        with self.assertRaises(RunError):
            t.inspect(self.store, N)
        alias.unlink()
        path.unlink()
        path.symlink_to(self.role / "missing")
        with self.assertRaises(RunError):
            t.inspect(self.store, N)

    def test_utf8_writer_and_oversized_trace_are_bounded_not_ascii_expanded(self):
        with s.Entry(self.store, N, self.binding) as entry:
            trace = t.Trace(entry.request)
            trace.binding["role"] = "é" * 30000  # Synthetic binding-size stress, not a real path.
            for _ in range(40):
                trace.record("network_inventory_pass", {"attempt": 1})
            report = trace.report()
            s.write_json(entry.directory, report, name="debug.json")
            path = self.store.root / ".startup-requests" / N / "debug.json"
            self.assertLess(path.stat().st_size, t.LIMIT)
            self.assertEqual(report, json.loads(path.read_text()))
            trace.binding["role"] = "é" * 40000
            with self.assertRaises(ValueError):
                trace.report()

    def test_successful_network_retry_is_not_a_first_failure(self):
        missing = d.CommandFailure(d.VIRSH + ["net-dumpxml", A], 1,
                                  f"error: Network not found: no network with matching uuid '{A}'")
        def callback(entry):
            with patch.object(d, "command", side_effect=[A, missing, "", "", ""]):
                self.assertEqual([], d.libvirt_networks())
        _, report = self.capture(callback)
        self.assertIsNone(report["first_failure"])
        self.assertEqual(["startup_entered", "network_inventory_pass", "network_inventory_retry",
                          "network_inventory_pass"], [e["code"] for e in report["events"]])
        self.assertEqual({"attempt": 1, "reason": "listed_network_disappeared"}, report["events"][2]["facts"])

    def test_network_failure_classification_has_finite_facts_not_hidden_error_text(self):
        cases = [
            ([A, d.CommandFailure(d.VIRSH + ["net-dumpxml", A], 1, "private authentication failure")],
             "command_failed"),
            (["not-a-uuid"], "invalid_inventory"),
            ([A, "<invalid"], "invalid_inventory"),
            (["", A] * d.NETWORK_ATTEMPTS, "attempts_exhausted"),
            ([RuntimeError("private unexpected error")], "other"),
        ]
        for index, (responses, reason) in enumerate(cases):
            value = f"{index:032x}"
            with s.Entry(self.store, value, self.binding) as entry, t.recording(entry.request, entry.directory):
                with patch.object(d, "command", side_effect=responses), self.assertRaises(Exception):
                    d.libvirt_networks()
            report = t.inspect(self.store, value)
            self.assertEqual(reason, report["first_failure"]["facts"]["reason"])
            self.assertNotIn("private", json.dumps(report))
        with s.Entry(self.store, N, self.binding) as entry, t.recording(entry.request, entry.directory):
            clock = [0]
            def slow(*args, **kwargs):
                clock[0] = 61
                return ""
            with patch.object(d.time, "monotonic", side_effect=lambda: clock[0]), patch.object(
                d, "command", side_effect=slow,
            ), self.assertRaises(RunError):
                d.libvirt_networks()
        self.assertEqual("deadline", t.inspect(self.store, N)["first_failure"]["facts"]["reason"])


if __name__ == "__main__":
    unittest.main()
