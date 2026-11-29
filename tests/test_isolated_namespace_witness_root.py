"""Root observer pure/mocked boundaries. No root, sudo or native namespace opens."""

import ast
import contextlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

SOURCE = Path(__file__).resolve().parents[1] / "scripts/namespace-witness-root.py"
spec = importlib.util.spec_from_file_location("root_observer_fixture", SOURCE)
observer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)


class ObserverTests(unittest.TestCase):
    def setUp(self):
        self.request = {
            "protocol": observer.PROTOCOL, "nonce": "a" * 64, "boot_id": str(uuid.uuid4()),
            "requester": {"pid": 4321, "start_ticks": "100"},
        }
        self.values = {
            9000: {"pid": 9000, "parent": 8000, "start_ticks": "300", "uids": (0,) * 4, "gids": (0,) * 4},
            8000: {"pid": 8000, "parent": 4321, "start_ticks": "200", "uids": (0,) * 4, "gids": (0,) * 4},
            4321: {"pid": 4321, "parent": 1, "start_ticks": "100", "uids": (1000,) * 4, "gids": (1000,) * 4},
        }

    def ancestry(self, request=None, target=1000, executable=(1, 2)):
        with patch.object(observer.os, "getpid", return_value=9000), patch.object(
            observer, "process", side_effect=lambda proc, pid, *args: copy.deepcopy(self.values[pid]),
        ), patch.object(
            observer, "pin_process", side_effect=lambda proc, pid, stack: {"value": copy.deepcopy(self.values[pid])},
        ), patch.object(observer, "exe_identity", return_value=executable), contextlib.ExitStack() as stack:
            return observer.ancestry(99, request or self.request, target, (1, 2), stack)

    def test_request_is_exact_bounded_single_document(self):
        valid = json.dumps(self.request).encode()
        self.assertEqual(self.request, observer.decode(valid))
        for raw in (
            valid + b"{}", b"\xef\xbb\xbf" + valid, b"x" * 1025,
            valid.replace(b'"requester":', b'"unknown":'),
            valid.replace(b'"pid": 4321', b'"pid": 4321, "pid": 4321'),
            valid.replace(b'"pid": 4321', b'"pid": true'),
        ):
            with self.subTest(length=len(raw)), self.assertRaises((observer.Refused, ValueError, UnicodeError)):
                observer.decode(raw)

    def test_nonroot_and_forged_sudo_identity_refuse(self):
        with patch.object(observer.os, "getuid", return_value=1000), patch.object(observer.os, "geteuid", return_value=1000):
            with self.assertRaises(observer.Refused):
                observer.installation()
        for uid in ("", "0", "+1000", "someone", "01000"):
            with self.subTest(uid=uid), patch.object(observer, "installation", return_value=(1, 2)), patch.dict(
                os.environ, {"SUDO_UID": uid},
            ), contextlib.ExitStack() as stack:
                with self.assertRaisesRegex(observer.Refused, "sudo_identity_invalid"):
                    observer.Observation(self.request, stack)
        with self.assertRaisesRegex(observer.Refused, "requester_changed"):
            self.ancestry(target=1001)

    def test_only_real_requester_through_known_bounded_sudo_ancestors(self):
        self.assertEqual([8000, 4321], [item["value"]["pid"] for item in self.ancestry()])
        wrong = copy.deepcopy(self.request)
        wrong["requester"]["pid"] = 7777
        with self.assertRaisesRegex(observer.Refused, "ancestry_unproven"):
            self.ancestry(request=wrong)
        with self.assertRaisesRegex(observer.Refused, "ancestry_unproven"):
            self.ancestry(executable=(9, 9))
        self.values[8000]["parent"] = 7000
        self.values[7000] = {**self.values[8000], "pid": 7000, "parent": 6000}
        self.values[6000] = {**self.values[8000], "pid": 6000, "parent": 4321}
        with self.assertRaisesRegex(observer.Refused, "ancestry_unproven"):
            self.ancestry()

    def test_direct_sudo_exec_parent_is_bound_not_an_arbitrary_same_uid_pid(self):
        self.values[9000]["parent"] = 4321
        self.assertEqual([4321], [item["value"]["pid"] for item in self.ancestry()])
        wrong = copy.deepcopy(self.request)
        wrong["requester"]["pid"] = 7777
        with self.assertRaises(observer.Refused):
            self.ancestry(request=wrong)

    def test_birth_credentials_and_pidfd_exit_guard_reuse(self):
        changed = copy.deepcopy(self.request)
        changed["requester"]["start_ticks"] = "101"
        with self.assertRaisesRegex(observer.Refused, "requester_changed"):
            self.ancestry(request=changed)
        self.values[4321]["uids"] = (1000, 0, 0, 0)
        with self.assertRaisesRegex(observer.Refused, "requester_changed"):
            self.ancestry()
        poller = SimpleNamespace(register=lambda *args: None, poll=lambda timeout: [(99, 1)])
        with patch.object(observer.select, "poll", return_value=poller):
            with self.assertRaisesRegex(observer.Refused, "process_changed"):
                observer.live(99)

    def test_recheck_detects_process_birth_and_credential_changes(self):
        handle = {"pidfd": 99, "directory": 88, "value": self.values[4321]}
        for changed in (
            {**self.values[4321], "start_ticks": "101"},
            {**self.values[4321], "gids": (9,) * 4},
        ):
            with patch.object(observer, "live"), patch.object(observer, "process", return_value=changed):
                with self.assertRaisesRegex(observer.Refused, "process_changed"):
                    observer.check_process(77, handle)

    def test_namespace_requires_nsfs_type_and_stable_path_to_pinned_fd(self):
        info = SimpleNamespace(st_mode=stat.S_IFREG | 0o444, st_ino=12, st_dev=4)
        with patch.object(observer.os, "fstat", return_value=info), patch.object(
            observer, "fs_type", return_value=observer.NSFS_MAGIC,
        ), patch.object(observer.fcntl, "ioctl", return_value=observer.TYPES["net"]):
            self.assertEqual({"device": 4, "inode": 12}, observer.namespace_identity(99, "net"))
        with patch.object(observer.os, "fstat", return_value=info), patch.object(
            observer, "fs_type", return_value=observer.PROC_MAGIC,
        ):
            with self.assertRaisesRegex(observer.Refused, "namespace_unproven"):
                observer.namespace_identity(99, "net")
        with patch.object(observer.os, "fstat", return_value=info), patch.object(
            observer, "fs_type", return_value=observer.NSFS_MAGIC,
        ), patch.object(observer.fcntl, "ioctl", return_value=observer.TYPES["user"]):
            with self.assertRaisesRegex(observer.Refused, "namespace_unproven"):
                observer.namespace_identity(99, "net")
        pin = {"fd": 99, "identity": {"device": 4, "inode": 12}}
        with patch.object(observer, "namespace_identity", return_value=pin["identity"]), patch.object(
            observer, "pin_namespace", return_value={"identity": {"device": 4, "inode": 13}},
        ):
            with self.assertRaisesRegex(observer.Refused, "namespace_changed"):
                observer.check_namespace({}, "net", pin)

    def test_proc_contract_rejects_hidden_subset_fake_or_duplicate_mounts(self):
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o555, st_uid=0, st_dev=os.makedev(0, 25), st_ino=1)
        line = b"12 1 0:25 / /proc rw,nosuid,nodev,noexec - proc proc rw\n"
        with patch.object(observer.os, "fstat", return_value=info), patch.object(
            observer, "fs_type", return_value=observer.PROC_MAGIC,
        ), patch.object(observer, "bounded_file", return_value=line):
            observer.proc_contract(99)
        for raw in (line.replace(b"rw\n", b"rw,hidepid=2\n"), line.replace(b"rw\n", b"rw,subset=pid\n"), line + line):
            with patch.object(observer.os, "fstat", return_value=info), patch.object(
                observer, "fs_type", return_value=observer.PROC_MAGIC,
            ), patch.object(observer, "bounded_file", return_value=raw):
                with self.assertRaisesRegex(observer.Refused, "proc_untrusted"):
                    observer.proc_contract(99)

    def test_boot_recheck_expiry_and_namespace_changes_are_non_authorizing(self):
        value = observer.Observation.__new__(observer.Observation)
        value.request = self.request
        value.deadline = 10
        with patch.object(observer.time, "monotonic", return_value=11):
            with self.assertRaisesRegex(observer.Refused, "observation_expired"):
                value.recheck()
        with patch.object(observer.time, "monotonic", return_value=0), patch.object(
            observer, "boot_id", return_value=str(uuid.uuid4()),
        ):
            with self.assertRaisesRegex(observer.Refused, "observation_expired"):
                value.recheck()

    def test_fds_stay_open_through_output_and_late_refusal_has_nonzero_exit(self):
        closed, output = [], []
        class FakeObservation:
            def __init__(self, request, stack):
                self.deadline = 100
                stack.callback(lambda: closed.append(True))
            def recheck(self):
                if closed:
                    raise AssertionError("already closed")
            def response(self):
                return {"protocol": observer.PROTOCOL, "result": "equal"}

        def write(fd, value):
            if fd == 1:
                self.assertFalse(closed)
                output.append(value)
            return len(value)

        with patch.object(observer, "installation"), patch.object(observer, "read_request", return_value=self.request), patch.object(
            observer, "Observation", FakeObservation,
        ), patch.object(observer.os, "set_blocking"), patch.object(
            observer.select, "select", return_value=([], [1], []),
        ), patch.object(observer.time, "monotonic", return_value=0), patch.object(observer.os, "write", side_effect=write):
            self.assertEqual(0, observer.main())
        self.assertEqual([True], closed)
        self.assertTrue(output)
        closed.clear()
        class LateRefusal(FakeObservation):
            count = 0
            def recheck(self):
                self.count += 1
                if self.count == 2:
                    raise observer.Refused("namespace_changed")
                super().recheck()
        with patch.object(observer, "installation"), patch.object(observer, "read_request", return_value=self.request), patch.object(
            observer, "Observation", LateRefusal,
        ), patch.object(observer.os, "set_blocking"), patch.object(
            observer.select, "select", return_value=([], [1], []),
        ), patch.object(observer.time, "monotonic", return_value=0), patch.object(observer.os, "write", side_effect=write):
            self.assertEqual(1, observer.main())

    def test_request_pipe_timeout_is_bounded_without_signals(self):
        with patch.object(observer.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFIFO)), patch.object(
            observer.select, "select", return_value=([], [], []),
        ), patch.object(observer.time, "monotonic", return_value=0), patch.object(
            observer.os, "set_blocking",
        ) as nonblocking, patch.object(observer.os, "read") as read:
            with self.assertRaisesRegex(observer.Refused, "request_timeout"):
                observer.read_request()
        nonblocking.assert_called_once_with(0, False)
        read.assert_not_called()

    def test_request_eagain_retries_only_inside_original_deadline(self):
        raw = json.dumps(self.request).encode()
        with patch.object(observer.os, "fstat", return_value=SimpleNamespace(st_mode=stat.S_IFIFO)), patch.object(
            observer.os, "set_blocking",
        ), patch.object(observer.select, "select", return_value=([0], [], [])), patch.object(
            observer.time, "monotonic", return_value=0,
        ), patch.object(observer.os, "read", side_effect=[BlockingIOError(), raw, b""]) as read:
            self.assertEqual(self.request, observer.read_request())
        self.assertEqual(3, read.call_count)

    def test_standalone_source_has_no_repository_subprocess_or_mutation_imports(self):
        tree = ast.parse(SOURCE.read_text())
        imports = {
            name.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import) for name in node.names
        }
        self.assertEqual(
            {"contextlib", "ctypes", "fcntl", "json", "os", "select", "stat", "sys", "time", "uuid"}, imports,
        )
        self.assertFalse(any(isinstance(node, ast.ImportFrom) for node in ast.walk(tree)))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(node.func.attr, {"setns", "kill", "killpg", "system", "execve", "execv", "spawn", "Popen"})


class PipeDeadlineTests(unittest.TestCase):
    bootstrap = """
import importlib.util,sys
spec=importlib.util.spec_from_file_location("observer_fixture",sys.argv[1])
observer=importlib.util.module_from_spec(spec)
spec.loader.exec_module(observer)
"""

    @staticmethod
    def stop(child):
        if child is not None:
            if child.poll() is None:
                child.kill()  # Only this disposable unprivileged test child.
            child.wait(timeout=5)
            for stream in (child.stdin, child.stdout, child.stderr):
                if stream is not None:
                    stream.close()

    def test_refusal_exits_with_a_full_unread_blocking_stderr_pipe(self):
        read_fd, write_fd = os.pipe()
        child = None
        try:
            os.set_blocking(write_fd, False)
            while True:
                try:
                    os.write(write_fd, b"x" * 4096)
                except BlockingIOError:
                    break
            while True:
                try:
                    os.write(write_fd, b"x")
                except BlockingIOError:
                    break
            os.set_blocking(write_fd, True)
            code = self.bootstrap + """
def refuse():
    raise observer.Refused("fixture")
observer.installation=refuse
raise SystemExit(observer.main())
"""
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", code, str(SOURCE)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=write_fd,
            )
            self.assertEqual(1, child.wait(timeout=3))
            self.assertEqual(b"", child.stdout.read())
        finally:
            self.stop(child)
            os.close(read_fd)
            os.close(write_fd)

    def test_competing_reader_cannot_turn_ready_input_into_blocking_read(self):
        read_fd, write_fd = os.pipe()
        go_read, go_write = os.pipe()
        child = None
        try:
            os.write(write_fd, b"x")
            code = self.bootstrap + """
import os
real_select=observer.select.select
first=True
def raced_select(readers,writers,errors,timeout):
    global first
    result=real_select(readers,writers,errors,timeout)
    if first and result[0]:
        first=False
        print("selected",flush=True)
        if os.read(int(sys.argv[2]),1)!=b"G":
            raise RuntimeError("fixture handoff failed")
    return result
observer.select.select=raced_select
clock=iter((0,0,4))
observer.time.monotonic=lambda: next(clock)
try:
    observer.read_request()
except observer.Refused as error:
    print(error.args[0],flush=True)
    print("nonblocking="+str(not os.get_blocking(0)),flush=True)
    raise SystemExit(0 if error.args==("request_timeout",) else 2)
raise SystemExit(3)
"""
            child = subprocess.Popen(
                [sys.executable, "-B", "-c", code, str(SOURCE), str(go_read)],
                stdin=read_fd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                pass_fds=(go_read,),
            )
            ready, _, _ = select.select([child.stdout], [], [], 3)
            self.assertTrue(ready, "child never observed request readiness")
            self.assertEqual(b"selected\n", child.stdout.readline())
            self.assertEqual(b"x", os.read(read_fd, 1))  # Drain after select, before child read.
            os.write(go_write, b"G")
            output, errors = child.communicate(timeout=3)
            self.assertEqual(0, child.returncode, errors.decode())
            self.assertIn(b"request_timeout\n", output)
            self.assertIn(b"nonblocking=True\n", output)
        finally:
            self.stop(child)
            for fd in (read_fd, write_fd, go_read, go_write):
                os.close(fd)


if __name__ == "__main__":
    unittest.main()
