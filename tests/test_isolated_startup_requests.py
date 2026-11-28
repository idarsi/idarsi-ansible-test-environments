"""Startup receipts use disposable state only; no backend/client/VM operations."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import copy
import errno
import io
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from fixture_umask import current_umask

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isolated_runs import cli, context, startup_requests as s
from isolated_runs.state import RunError, Store

N = "a" * 32


class StartupTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, current_umask())
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.role = Path(temporary.name)
        self.store = Store(self.role / "state")
        self.args = SimpleNamespace(role=str(self.role), backend="kvm", scenario="fixture", startup_request=N)
        self.identity = s.binding(self.role, "kvm", "fixture")

    def entry(self, nonce=N):
        return s.Entry(self.store, nonce, self.identity)

    def inspect(self, nonce=N):
        return s.inspect(self.store, nonce)

    def allocate(self, entry, discover=lambda: []):
        return self.store.allocate("kvm", {}, discover, self.role, "fixture", _startup=entry)

    def test_shared_fixture_freezes_exact_keys_and_pending_is_not_absence(self):
        fixture = json.loads((Path(__file__).parent / "fixtures/startup_requests_v1.json").read_text())
        self.assertEqual(["startup_requests:v1"], fixture["capabilities"]["startup_requests"])
        request_keys = {"schema", "nonce", "binding", "generation", "state", "reason"}
        self.assertEqual(request_keys, set(fixture["request"]))
        for result in fixture["inspections"]:
            self.assertEqual(request_keys | {"outcome", "generation_absent"}, set(result))
            self.assertEqual(result["outcome"] == "no_allocation", result["generation_absent"])

    def test_binding_uses_canonical_prefix_not_resolved_python_executable(self):
        self.assertEqual(str(Path(sys.prefix).resolve()), self.identity["controller_prefix"])
        self.assertEqual({"uid", "repository", "helper", "controller_prefix", "role", "backend", "scenario"},
                         set(self.identity))

    def test_nonce_and_binding_fields_cannot_be_overridden_or_adopted(self):
        for value in ("../escape", "A" * 32, "a" * 31, "", None):
            with self.assertRaises(RunError):
                self.entry(value)
        self.assertFalse((self.store.root / ".startup-requests").exists())
        with self.entry() as entry:
            path = self.store.root / ".startup-requests" / N / "request.json"
            original = copy.deepcopy(entry.request)
            for key in ("uid", "repository", "helper", "controller_prefix", "role", "backend", "scenario"):
                changed = copy.deepcopy(original)
                changed["binding"][key] = os.getuid() + 1 if key == "uid" else "/fixture/wrong"
                path.write_text(json.dumps(changed))
                with self.assertRaises(RunError):
                    self.inspect()
            path.write_text(json.dumps({**original, "reason": "arbitrary"}))
            with self.assertRaises(RunError):
                self.inspect()

    def test_context_capability_and_inspect_cli_do_not_create_state(self):
        config = {"platforms": [], "ansible": {"env": {"IDARSI_MOLECULE_BACKEND": "kvm"}},
                  "_idarsi_effective_scenario": "fixture", "_idarsi_effective_role": str(self.role),
                  "_idarsi_effective_ephemeral": str(self.role / "ephemeral"),
                  "driver": {"safe_files": [str(self.role / "ephemeral/collections/*")]}}
        with patch.dict(os.environ, {}, clear=True), patch.object(
            context, "validate_platforms", side_effect=lambda _, p, *args, **kwargs: p,
        ):
            result, _ = context.resolved(self.args, self.store, existing_config=config)
        self.assertEqual(["startup_requests:v1"], result["startup_requests"])
        with self.entry() as entry:
            entry.failed()
        with patch.object(cli, "Store") as factory, redirect_stdout(io.StringIO()) as out:
            factory.open_existing.return_value = self.store
            self.assertEqual(0, cli.main(["inspect-startup", N]))
        factory.assert_not_called()
        self.assertEqual("no_allocation", json.loads(out.getvalue())["outcome"])
        with patch.object(cli, "Store") as factory, redirect_stdout(io.StringIO()) as out, \
                redirect_stderr(io.StringIO()):
            factory.open_existing.return_value = self.store
            self.assertEqual(1, cli.main(["inspect-startup", "f" * 32]))
        factory.assert_not_called()
        self.assertEqual("", out.getvalue())

    def test_no_nonce_keeps_existing_main_dispatch_and_first_run_id_stdout(self):
        with patch.object(cli, "Store", return_value=self.store), patch.object(cli, "run", return_value=0) as run:
            self.assertEqual(0, cli.main(["run", "--backend", "kvm", "--scenario", "fixture", str(self.role)]))
        run.assert_called_once()
        self.assertIsNone(run.call_args.args[0].startup_request)
        self.assertFalse((self.store.root / ".startup-requests").exists())
        # Simulate only the post-allocation return; the journal wrapper emits nothing.
        def function(args, store):
            data = self.allocate(s.current())
            print("Run ID: " + data["id"], flush=True)
            return 0
        with redirect_stdout(io.StringIO()) as out:
            self.assertEqual(0, s.run(self.args, self.store, function))
        self.assertEqual(["Run ID: " + self.inspect()["generation"]], out.getvalue().splitlines())

    def test_real_decorated_run_receives_hook_and_keeps_first_stdout_line(self):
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
            cleanup = stack.enter_context(patch.object(cli, "cleanup_locked"))
            out = stack.enter_context(redirect_stdout(io.StringIO()))
            self.assertEqual(0, s.run(self.args, self.store, cli.run))
        result = self.inspect()
        self.assertEqual("allocated", result["state"])
        self.assertEqual(["Run ID: " + result["generation"]], out.getvalue().splitlines())
        cleanup.assert_called_once_with(self.store, result["generation"])

    def test_precommit_validation_source_and_discovery_failures_can_attest_no_allocation(self):
        for index, reason in enumerate(("validation", "source", "discovery")):
            args = copy.copy(self.args)
            args.startup_request = f"{index:032x}"
            def failing(args, store):
                if reason == "discovery":
                    return self.allocate(s.current(), discover=Mock(side_effect=RunError("synthetic discovery")))
                raise RunError("synthetic " + reason)
            with self.assertRaises(RunError):
                s.run(args, self.store, failing)
            result = self.inspect(args.startup_request)
            self.assertEqual(("no_allocation", True, "startup_failed"),
                             (result["outcome"], result["generation_absent"], result["reason"]))
        self.assertEqual([], self.store.runs())

    def test_main_journals_outside_decorated_run_before_tool_validation(self):
        with patch.object(cli, "Store", return_value=self.store), patch.object(
            cli.shutil, "which", return_value=None,
        ), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()):
            code = cli.main(["run", "--backend", "kvm", "--scenario", "fixture",
                             "--startup-request", N, str(self.role)])
        self.assertEqual(1, code)
        self.assertEqual("", out.getvalue())
        self.assertEqual("no_allocation", self.inspect()["outcome"])

    def test_commit_marker_precedes_generation_workdir_and_manifest(self):
        with self.entry() as entry:
            original = __import__("isolated_runs.state", fromlist=["private_directory"]).private_directory
            def directory(path):
                self.assertTrue(entry.commit_attempted)
                self.assertEqual("allocation_commit_started", self.inspect()["state"])
                return original(path)
            with patch("isolated_runs.state.private_directory", side_effect=directory):
                data = self.allocate(entry)
            self.assertEqual(entry.generation, data["id"])
            self.assertNotIn("startup_request", data)
            self.assertEqual("generation", self.inspect()["outcome"])
            self.assertEqual("allocated", self.inspect()["state"])

    def test_marker_write_failure_even_with_starting_visible_cannot_publish_terminal(self):
        def failing(args, store):
            with patch.object(s, "write_json", side_effect=OSError("synthetic marker failure")):
                self.allocate(s.current())
        with self.assertRaises(OSError):
            s.run(self.args, self.store, failing)
        result = self.inspect()
        self.assertEqual(("starting", "pending", False),
                         (result["state"], result["outcome"], result["generation_absent"]))
        self.assertEqual([], self.store.runs())

    def test_unattributed_baseexception_remains_pending_not_terminal(self):
        with self.assertRaises(KeyboardInterrupt):
            s.run(self.args, self.store, Mock(side_effect=KeyboardInterrupt()))
        self.assertEqual(("pending", False),
                         (self.inspect()["outcome"], self.inspect()["generation_absent"]))

    def test_marker_file_fsync_replace_and_directory_fsync_faults_abort_before_allocation(self):
        for index, point in enumerate(("file", "replace", "directory")):
            value = f"{index:032x}"
            with self.entry(value) as entry:
                actual = os.fsync
                def fsync(fd):
                    if (point == "directory" and fd == entry.directory) or (
                        point == "file" and fd != entry.directory
                    ):
                        raise OSError("synthetic marker fsync")
                    return actual(fd)
                with patch.object(os, "fsync", side_effect=fsync), patch.object(
                    os, "replace", side_effect=OSError("synthetic replace") if point == "replace" else os.replace,
                ):
                    with self.assertRaises(OSError):
                        self.allocate(entry)
                self.assertTrue(entry.commit_attempted)
                with self.assertRaises(RunError):
                    entry.failed()
                result = self.inspect(value)
                self.assertEqual("pending", result["outcome"])
                self.assertFalse((self.store.root / entry.generation).exists())

    def test_failure_after_marker_or_during_manifest_publication_is_never_no_allocation(self):
        for index, point in enumerate(("directory", "manifest-before", "manifest-after")):
            with self.entry(f"{index:032x}") as entry:
                if point == "directory":
                    target = patch("isolated_runs.state.private_directory", side_effect=OSError("synthetic mkdir"))
                else:
                    save = self.store.save
                    def failed_save(data):
                        if point == "manifest-after":
                            save(data)
                        raise OSError("synthetic manifest durability uncertainty")
                    target = patch.object(self.store, "save", side_effect=failed_save)
                with target, self.assertRaises(OSError):
                    self.allocate(entry)
                result = self.inspect(f"{index:032x}")
                self.assertEqual("generation" if point == "manifest-after" else "pending", result["outcome"])
                self.assertFalse(result["generation_absent"])

    def test_allocated_journal_failure_recovers_only_exact_committed_manifest(self):
        with self.entry() as entry:
            write = s.write_json
            def failing(directory, value):
                if value["state"] == "allocated":
                    raise OSError("synthetic lost allocated update")
                write(directory, value)
            with patch.object(s, "write_json", side_effect=failing), self.assertRaises(OSError):
                self.allocate(entry)
            result = self.inspect()
            self.assertEqual(("allocation_commit_started", "generation", entry.generation),
                             (result["state"], result["outcome"], result["generation"]))

    def test_actual_manifest_file_and_directory_fsync_uncertainty_never_attest_no_allocation(self):
        for index, point in enumerate(("file", "directory")):
            value = f"{index:032x}"
            with self.entry(value) as entry:
                directory = self.store.root / entry.generation
                actual = os.fsync
                def fail(fd):
                    path = os.readlink("/proc/self/fd/" + str(fd))
                    if (point == "file" and path.startswith(str(directory) + "/.write-")
                            or point == "directory" and path == str(directory)
                            and (directory / "manifest.json").exists()):
                        raise OSError("synthetic manifest fsync uncertainty")
                    return actual(fd)
                with patch.object(os, "fsync", side_effect=fail), self.assertRaises(OSError):
                    self.allocate(entry)
                result = self.inspect(value)
                self.assertFalse(result["generation_absent"])
                self.assertEqual("pending" if point == "file" else "generation", result["outcome"])

    def test_terminal_directory_fsync_uncertainty_has_no_authorizing_receipt(self):
        with self.entry() as entry:
            actual = os.fsync
            def fail(fd):
                if fd == entry.directory:
                    raise OSError("synthetic terminal publication uncertainty")
                return actual(fd)
            with patch.object(os, "fsync", side_effect=fail), self.assertRaises(OSError):
                entry.failed()
            with self.assertRaises(RunError):
                self.inspect()
            self.assertFalse((self.store.root / ".startup-requests" / N / "terminal.json").exists())

    def test_complete_terminal_witness_is_created_only_after_request_durability_success(self):
        with self.entry() as entry:
            events = []
            actual_write, actual_fsync = s.write_json, os.fsync
            def write(directory, value):
                actual_write(directory, value)
                events.append("terminal-request-fsync-returned")
            def fsync(fd):
                if os.readlink("/proc/self/fd/" + str(fd)).endswith("/terminal.json"):
                    self.assertEqual(["terminal-request-fsync-returned"], events)
                    raise OSError("synthetic receipt's own fsync failure")
                return actual_fsync(fd)
            with patch.object(s, "write_json", side_effect=write), patch.object(os, "fsync", side_effect=fsync):
                with self.assertRaises(OSError):
                    entry.failed()
            # The complete witness tells a true earlier postcondition, not whether
            # the witness's own final syscall returned. No commit was attempted.
            self.assertFalse(entry.commit_attempted)
            self.assertEqual("no_allocation", self.inspect()["outcome"])

    def test_new_parent_nonce_lock_and_initial_file_faults_leave_unknown_not_no_allocation(self):
        for index, point in enumerate(("mkdir", "parent-fsync", "nonce-fsync", "file-fsync", "replace")):
            root = Store(self.role / ("state-" + str(index)))
            actual_fsync = os.fsync
            def fail(fd):
                path = os.readlink("/proc/self/fd/" + str(fd))
                if (point == "parent-fsync" and path == str(root.root)
                        or point == "nonce-fsync" and path.endswith("/.startup-requests")
                        or point == "file-fsync" and "/.startup-requests/" in path):
                    raise OSError("synthetic initialization uncertainty")
                return actual_fsync(fd)
            with patch.object(os, "mkdir", side_effect=OSError("synthetic mkdir") if point == "mkdir" else os.mkdir), \
                    patch.object(os, "fsync", side_effect=fail), patch.object(
                        os, "replace", side_effect=OSError("synthetic replace") if point == "replace" else os.replace,
                    ):
                with self.assertRaises(OSError):
                    with s.Entry(root, N, self.identity):
                        self.fail("must not initialize")
            with self.assertRaises((RunError, OSError)):
                s.inspect(root, N)

    def test_nonce_replay_terminal_immutability_and_no_adjacent_generation_adoption(self):
        with self.entry() as entry:
            entry.failed()
        before = self.inspect()
        with self.assertRaises(FileExistsError):
            with self.entry():
                self.fail("nonce reused")
        self.store.allocate("kvm", {}, lambda: [], self.role, "fixture")
        self.assertEqual(before, self.inspect())
        (self.store.root / entry.generation).mkdir(mode=0o700)
        with self.assertRaises(RunError):
            self.inspect()

    def test_allocated_missing_manifest_and_identity_contradictions_are_errors(self):
        with self.entry() as entry:
            data = self.allocate(entry)
            path = self.store.directory(data["id"]) / "manifest.json"
            original = path.read_bytes()
            for key, value in (("role", "/synthetic/wrong-role"), ("uid", os.getuid() + 1),
                               ("backend", "podman"), ("scenario", "other")):
                changed = json.loads(original)
                changed[key] = value
                path.write_text(json.dumps(changed))
                with self.assertRaises(RunError):
                    self.inspect()
            path.unlink()
            with self.assertRaises(RunError):
                self.inspect()

    def test_preexisting_exact_generation_never_gets_overwritten(self):
        with self.entry() as entry:
            directory = self.store.root / entry.generation
            directory.mkdir(mode=0o700)
            sentinel = directory / "sentinel"
            sentinel.write_bytes(b"unrelated existing generation")
            with self.assertRaisesRegex(RunError, "already_exists"):
                self.allocate(entry)
            self.assertFalse(entry.commit_attempted)
            self.assertEqual(b"unrelated existing generation", sentinel.read_bytes())
            with self.assertRaises(RunError):
                entry.failed()

    def test_pending_is_not_process_death_or_absence_authority_and_inspection_is_read_only(self):
        with self.entry():
            with patch.object(os, "mkdir", side_effect=AssertionError("write")), patch.object(
                os, "fsync", side_effect=AssertionError("write"),
            ), patch.object(os, "replace", side_effect=AssertionError("write")), patch.object(
                s.fcntl, "flock", side_effect=AssertionError("lock"),
            ):
                result = self.inspect()
        self.assertEqual(("pending", False), (result["outcome"], result["generation_absent"]))
        self.assertEqual("pending", self.inspect()["outcome"])
        with self.assertRaises(RunError):
            self.inspect("b" * 32)
        self.assertFalse((self.store.root / ".startup-requests" / ("b" * 32)).exists())

    def test_unsafe_files_duplicate_keys_nonfinite_oversize_and_schema_refuse(self):
        with self.entry() as entry:
            path = self.store.root / ".startup-requests" / N / "request.json"
            original = path.read_bytes()
            for raw in (original[:-1], original.replace(b'"reason": null', b'"reason": NaN'),
                        original.replace(b'"reason": null', b'"reason": null, "reason": null'),
                        b" " * (s.LIMIT + 1), json.dumps({**entry.request, "extra": True}).encode()):
                path.write_bytes(raw)
                with self.assertRaises(RunError):
                    self.inspect()
            path.write_bytes(original)
            path.chmod(0o644)
            with self.assertRaises(RunError):
                self.inspect()
            path.chmod(0o600)
            alias = path.with_name("alias")
            os.link(path, alias)
            with self.assertRaises(RunError):
                self.inspect()
            alias.unlink()
            path.unlink()
            path.symlink_to(self.role / "not-a-journal")
            with self.assertRaises(RunError):
                self.inspect()

    def test_json_read_cap_does_not_trust_reported_stat_size(self):
        with self.entry():
            path = self.store.root / ".startup-requests" / N / "request.json"
            path.write_bytes(b" " * (s.LIMIT + 1))
            original = os.fstat
            identity = path.stat()
            def misleading(fd):
                info = original(fd)
                if (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino):
                    fields = ("st_dev", "st_ino", "st_mtime_ns", "st_uid", "st_gid", "st_mode", "st_nlink")
                    return SimpleNamespace(**{key: getattr(info, key) for key in fields}, st_size=0)
                return info
            with patch.object(os, "fstat", side_effect=misleading), self.assertRaises(RunError):
                self.inspect()

    def test_all_startup_json_read_paths_reject_nested_numeric_overflow_and_literal_nonfinites(self):
        with self.entry() as entry:
            for name in ("request.json", "terminal.json", "manifest.json"):
                path = self.store.root / ".startup-requests" / N / name
                for number in ("1e999", "-1e999", "NaN", "Infinity", "-Infinity"):
                    with self.subTest(name=name, number=number):
                        path.write_text('{"outer": [{"inner": ' + number + ' }]}')
                        path.chmod(0o600)
                        with self.assertRaisesRegex(ValueError, "nonfinite JSON"):
                            s.read_json(entry.directory, name)
                path.write_text('{"float": 1.25, "negative": -1.25e2, "large": 1e308, "integer": '
                                + str(10 ** 100) + '}')
                result = s.read_json(entry.directory, name)
                self.assertEqual(1.25, result["float"])
                self.assertEqual(-125.0, result["negative"])
                self.assertEqual(1e308, result["large"])
                self.assertIs(type(result["integer"]), int)
                self.assertEqual(10 ** 100, result["integer"])

    def test_inspection_rejects_overflow_in_nested_manifest_config_but_accepts_finite_numbers(self):
        with self.entry() as entry:
            data = self.allocate(entry)
            path = self.store.directory(data["id"]) / "manifest.json"
            data["config"] = {"nested": [{"overflow": "RAW_NUMBER"}]}
            template = json.dumps(data)
            for number in ("1e999", "-1e999", "NaN", "Infinity", "-Infinity"):
                with self.subTest(number=number):
                    path.write_text(template.replace('"RAW_NUMBER"', number))
                    with self.assertRaises(RunError):
                        self.inspect()
            for number in ("1.25", "-1e308", "123456789"):
                with self.subTest(finite=number):
                    path.write_text(template.replace('"RAW_NUMBER"', number))
                    self.assertEqual("generation", self.inspect()["outcome"])

    def test_journal_and_binding_overflow_are_rejected_before_schema_validation(self):
        with self.entry() as entry:
            path = self.store.root / ".startup-requests" / N / "request.json"
            for section in ("binding", "journal"):
                data = copy.deepcopy(entry.request)
                target = data["binding"] if section == "binding" else data
                target["nested"] = [{"overflow": "RAW_NUMBER"}]
                for number in ("1e999", "-1e999"):
                    with self.subTest(section=section, number=number):
                        path.write_text(json.dumps(data).replace('"RAW_NUMBER"', number))
                        with patch.object(s, "validate_request") as validate, self.assertRaises(RunError):
                            self.inspect()
                        validate.assert_not_called()

    def test_parent_nonce_lock_modes_symlinks_hardlinks_and_wrong_owner_refuse(self):
        with self.entry():
            parent = self.store.root / ".startup-requests"
            directory = parent / N
            lock = directory / ".lock"
            for path, restore in ((parent, 0o700), (directory, 0o700), (lock, 0o600)):
                path.chmod(0o755 if path != lock else 0o644)
                with self.assertRaises(RunError):
                    self.inspect()
                path.chmod(restore)
            original = lock.stat()
            actual = os.fstat
            def foreign(fd):
                info = actual(fd)
                if (info.st_dev, info.st_ino) == (original.st_dev, original.st_ino):
                    return SimpleNamespace(st_uid=os.getuid() + 1, st_mode=info.st_mode, st_nlink=1)
                return info
            with patch.object(os, "fstat", side_effect=foreign), self.assertRaises(RunError):
                self.inspect()
            alias = directory / "lock-alias"
            os.link(lock, alias)
            with self.assertRaises(RunError):
                self.inspect()
            alias.unlink()
        # Inspector must reject substituted nonce/parent paths, not follow them.
        moved = parent / "moved"
        directory.rename(moved)
        directory.symlink_to(moved, target_is_directory=True)
        with self.assertRaises(RunError):
            self.inspect()
        directory.unlink()
        moved.rename(directory)
        parent.rename(self.store.root / "moved-parent")
        parent.symlink_to(self.store.root / "moved-parent", target_is_directory=True)
        with self.assertRaises(RunError):
            self.inspect()

    def test_inspector_never_interprets_permission_io_or_notdirectory_as_absence(self):
        with self.entry():
            actual = os.stat
            def failing(path, *args, **kwargs):
                if kwargs.get("dir_fd") is not None and path == self.inspect_generation:
                    raise failure
                return actual(path, *args, **kwargs)
            self.inspect_generation = self.inspect()["generation"]
            for failure in (PermissionError("private"), NotADirectoryError("private"), OSError("private"),
                            FileNotFoundError(errno.EACCES, "not verified ENOENT"),
                            FileNotFoundError("unattributed absence")):
                with patch.object(os, "stat", side_effect=failing), self.assertRaises(RunError):
                    self.inspect()

    def test_entry_lock_is_stable_noninheritable_and_directories_allow_multiple_links(self):
        with self.entry() as entry:
            path = self.store.root / ".startup-requests" / N
            lock = (path / ".lock").stat()
            (path / "ordinary-subdirectory").mkdir(mode=0o700)
            self.assertEqual("pending", self.inspect()["outcome"])
            fds = [int(p.name) for p in Path("/proc/self/fd").iterdir() if p.name.isdigit()]
            found = []
            for fd in fds:
                try:
                    if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) == (lock.st_dev, lock.st_ino):
                        found.append(fd)
                except OSError:
                    pass
            self.assertEqual(1, len(found))
            self.assertFalse(os.get_inheritable(found[0]))
            child = subprocess.run([
                sys.executable, "-B", "-c",
                "import os,sys\ntry: os.fstat(int(sys.argv[1]))\n"
                "except OSError: sys.exit(0)\nelse: sys.exit(1)", str(found[0]),
            ], close_fds=False, check=False, timeout=5)
            self.assertEqual(0, child.returncode)
            self.allocate(entry)
            self.assertEqual((lock.st_dev, lock.st_ino),
                             ((path / ".lock").stat().st_dev, (path / ".lock").stat().st_ino))

    def test_replaced_lock_is_not_reopened_or_used_for_commit_or_terminal(self):
        with self.entry() as entry:
            path = self.store.root / ".startup-requests" / N / ".lock"
            path.unlink()
            path.write_bytes(b"replacement")
            path.chmod(0o600)
            with self.assertRaises(RunError):
                self.allocate(entry)
            with self.assertRaises(RunError):
                entry.failed()
            self.assertEqual("pending", self.inspect()["outcome"])

    def test_writer_does_not_repair_unsafe_or_changed_request_records(self):
        with self.entry() as entry:
            path = self.store.root / ".startup-requests" / N / "request.json"
            original = path.read_bytes()
            path.chmod(0o644)
            with self.assertRaises(RunError):
                self.allocate(entry)
            self.assertEqual(0o644, path.stat().st_mode & 0o777)
            path.chmod(0o600)
            path.write_text(json.dumps({**entry.request, "reason": "changed"}))
            changed = path.read_bytes()
            with self.assertRaises(RunError):
                entry.failed()
            self.assertEqual(changed, path.read_bytes())
            self.assertNotEqual(original, changed)

    def test_concurrent_inspector_observes_pending_then_exact_generation_without_locking(self):
        marker, proceed = threading.Event(), threading.Event()
        errors = []
        actual = s.write_json
        def paused(directory, value):
            actual(directory, value)
            if value["state"] == "allocation_commit_started":
                marker.set()
                if not proceed.wait(5):
                    raise RuntimeError("synthetic event timeout")
        def allocate():
            try:
                s.run(self.args, self.store, lambda args, store: (self.allocate(s.current()), 0)[1])
            except BaseException as error:
                errors.append(error)
        with patch.object(s, "write_json", side_effect=paused):
            thread = threading.Thread(target=allocate)
            thread.start()
            self.assertTrue(marker.wait(5))
            self.assertEqual(("pending", False),
                             (self.inspect()["outcome"], self.inspect()["generation_absent"]))
            proceed.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual([], errors)
        self.assertEqual("generation", self.inspect()["outcome"])

    def test_separate_nonce_entries_do_not_take_a_peer_lock_and_reserve_disjoint_subnets(self):
        barrier = threading.Barrier(2)
        results, errors = [], []
        def allocate(value):
            try:
                with self.entry(value) as entry:
                    barrier.wait(timeout=5)  # Both entry locks must coexist.
                    results.append(self.allocate(entry))
            except BaseException as error:
                errors.append(error)
        threads = [threading.Thread(target=allocate, args=(value * 32,)) for value in ("a", "b")]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual([], errors)
        self.assertEqual(2, len({result["subnet"] for result in results}))


if __name__ == "__main__":
    unittest.main()
