"""Mocked witness channel and protected-file fixtures; never sudo/root execution."""

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import namespace_witness as witness
from isolated_runs.state import RunError

ROOT = Path(__file__).resolve().parents[1]


class ChannelTests(unittest.TestCase):
    def setUp(self):
        self.boot = str(uuid.uuid4())
        self.own = {"pid": 4321, "start_ticks": "12345", "uid": 1000, "gids": [1000] * 4}
        self.namespaces = {
            kind: {"fd": 10000 + n, "identity": {"device": 4, "inode": 500 + n}}
            for n, kind in enumerate(witness.TYPES)
        }
        self.requests = []

        def reply(payload):
            request = json.loads(payload)
            self.requests.append(request)
            return json.dumps(self.receipt(request)).encode()

        for mocker in (
            patch.object(witness, "installation", return_value={"sha256": witness.EXPECTED_SHA256}),
            patch.object(witness, "_boot", return_value=self.boot),
            patch.object(witness, "_requester", side_effect=lambda: copy.deepcopy(self.own)),
            patch.object(witness, "_open_namespaces", side_effect=lambda stack: copy.deepcopy(self.namespaces)),
            patch.object(witness, "_namespace", side_effect=lambda fd, kind: self.namespaces[kind]["identity"]),
            patch.object(witness, "_invoke", side_effect=reply),
        ):
            mocker.start()
            self.addCleanup(mocker.stop)

    def receipt(self, request):
        return {
            **request, "requester": {**request["requester"], "uid": self.own["uid"]},
            "observer": {"uid": 0, "euid": 0}, "pid1": {"pid": 1, "start_ticks": "1"},
            "namespaces": {
                kind: {"type": witness.TYPES[kind], "requester": value["identity"], "pid1": value["identity"]}
                for kind, value in self.namespaces.items()
            }, "result": "equal",
        }

    def test_live_fresh_nonce_bound_receipts_are_not_reused(self):
        witness.observe()
        witness.observe()
        self.assertNotEqual(self.requests[0]["nonce"], self.requests[1]["nonce"])
        self.assertEqual({"protocol", "nonce", "boot_id", "requester"}, set(self.requests[0]))
        self.assertEqual({"pid", "start_ticks"}, set(self.requests[0]["requester"]))

    def test_replayed_nonce_boot_uid_pid_birth_and_types_refuse(self):
        for field in ("nonce", "boot", "uid", "pid", "birth", "euid", "type", "unknown"):
            def forged(payload):
                request = json.loads(payload)
                value = self.receipt(request)
                if field == "nonce":
                    value["nonce"] = "0" * 64
                elif field == "boot":
                    value["boot_id"] = str(uuid.uuid4())
                elif field == "uid":
                    value["requester"]["uid"] += 1
                elif field == "pid":
                    value["requester"]["pid"] += 1
                elif field == "birth":
                    value["requester"]["start_ticks"] = "999"
                elif field == "euid":
                    value["observer"]["euid"] = False
                elif field == "type":
                    value["namespaces"]["net"]["type"] = witness.TYPES["user"]
                else:
                    value["extra"] = "ignored?"
                return json.dumps(value).encode()

            with self.subTest(field=field), patch.object(witness, "_invoke", side_effect=forged):
                with self.assertRaisesRegex(RunError, "response_invalid"):
                    witness.observe()

    def test_valid_genuine_mismatch_is_not_downgraded_or_fallback(self):
        def mismatch(payload):
            value = self.receipt(json.loads(payload))
            value["namespaces"]["net"]["pid1"] = {"device": 4, "inode": 999}
            value["result"] = "mismatch"
            return json.dumps(value).encode()

        with patch.object(witness, "_invoke", side_effect=mismatch):
            with self.assertRaisesRegex(RunError, "unsupported_controller_namespace"):
                witness.observe()

    def test_pid1_zero_boot_tick_is_valid_identity_not_an_unknown_birth(self):
        def early_init(payload):
            value = self.receipt(json.loads(payload))
            value["pid1"]["start_ticks"] = "0"
            return json.dumps(value).encode()
        with patch.object(witness, "_invoke", side_effect=early_init):
            self.assertEqual("0", witness.observe()["pid1"]["start_ticks"])

    def test_helper_replacement_credentials_and_namespace_changes_refuse(self):
        with patch.object(witness, "installation", side_effect=[{"old": 1}, {"new": 2}]):
            with self.assertRaisesRegex(RunError, "helper_changed"):
                witness.observe()
        changed = {**self.own, "uid": 1001}
        with patch.object(witness, "_requester", side_effect=[self.own, changed]):
            with self.assertRaisesRegex(RunError, "requester_changed"):
                witness.observe()
        other = copy.deepcopy(self.namespaces)
        other["net"]["identity"]["inode"] += 1
        with patch.object(witness, "_open_namespaces", side_effect=[self.namespaces, other]):
            with self.assertRaisesRegex(RunError, "requester_changed"):
                witness.observe()

    def test_unknown_malformed_duplicate_trailing_and_bom_receipts_refuse(self):
        for raw in (b"", b"{}", b"{}{}", b'{"protocol":1,"protocol":2}', b"\xef\xbb\xbf{}", b"x" * 4097):
            with self.subTest(length=len(raw)), patch.object(witness, "_invoke", return_value=raw):
                with self.assertRaises(RunError):
                    witness.observe()

    def test_only_explicit_unavailable_case_can_invoke_witness(self):
        with patch.object(witness.recovery, "namespace_context") as direct, patch.object(witness, "observe") as observer:
            witness.require_context()
            observer.assert_not_called()
            direct.side_effect = RunError("unsupported_controller_namespace")
            with self.assertRaisesRegex(RunError, "unsupported_controller_namespace"):
                witness.require_context()
            observer.assert_not_called()
            direct.side_effect = RunError("controller_namespace_unproven")
            witness.require_context()
            observer.assert_called_once_with()
            observer.side_effect = RunError("namespace_witness_prerequisite")
            with self.assertRaisesRegex(RunError, "namespace_witness_prerequisite"):
                witness.require_context()


class ProtectionTests(unittest.TestCase):
    def test_candidate_source_hash_is_exactly_pinned(self):
        self.assertEqual(
            witness.EXPECTED_SHA256, hashlib.sha256((ROOT / "scripts/namespace-witness-root.py").read_bytes()).hexdigest(),
        )

    def test_system_python_symlink_is_allowed_but_helper_symlink_and_writers_are_not(self):
        def metadata(path):
            path = str(path)
            mode = stat.S_IFLNK | 0o777 if path.endswith("python3") else (
                stat.S_IFREG | 0o755 if path.endswith("python3.14") else stat.S_IFDIR | 0o755
            )
            return SimpleNamespace(st_uid=0, st_mode=mode, st_dev=1, st_ino=2, st_nlink=1, st_size=1, st_mtime_ns=1, st_ctime_ns=1)

        with patch.object(Path, "lstat", metadata), patch.object(Path, "readlink", return_value=Path("python3.14")), patch.object(
            witness.os, "access", return_value=False,
        ):
            target, _ = witness._protected(witness.PYTHON, links=True)
            self.assertEqual(Path("/usr/bin/python3.14"), target)
            with self.assertRaisesRegex(RunError, "helper_untrusted"):
                witness._protected(witness.PYTHON, links=False)
        with patch.object(Path, "lstat", metadata), patch.object(witness.os, "access", return_value=True):
            with self.assertRaisesRegex(RunError, "tool_untrusted"):
                witness._protected(witness.PYTHON, links=True)

    def test_helper_digest_and_mode_are_checked_before_invocation(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "helper.py"
            path.write_bytes(b"fixture observer")
            path.chmod(0o644)
            original = path.stat()
            fields = {key: getattr(original, key) for key in dir(original) if key.startswith("st_")}
            fields["st_uid"] = 0
            info = SimpleNamespace(**fields)
            identity = witness._identity(info)
            tools = (1, 2, 0, stat.S_IFREG | 0o755, 1, 1, 1, 1)
            with patch.object(witness.os, "getuid", return_value=1000), patch.object(
                witness.os, "geteuid", return_value=1000,
            ), patch.object(witness, "_protected", side_effect=[
                (Path("/sudo"), tools), (Path("/python"), tools), (path, identity),
            ]), patch.object(witness.os, "access", return_value=True), patch.object(
                witness.os, "fstat", return_value=info,
            ), patch.object(Path, "lstat", return_value=info):
                with self.assertRaisesRegex(RunError, "digest_mismatch"):
                    witness.installation()
            bad = (*identity[:3], stat.S_IFREG | 0o664, *identity[4:])
            with patch.object(witness.os, "getuid", return_value=1000), patch.object(
                witness.os, "geteuid", return_value=1000,
            ), patch.object(witness, "_protected", side_effect=[
                (Path("/sudo"), tools), (Path("/python"), tools), (path, bad),
            ]), patch.object(witness.os, "access", return_value=True):
                with self.assertRaisesRegex(RunError, "helper_untrusted"):
                    witness.installation()


class TransportTests(unittest.TestCase):
    def child(self, raw, status=0):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, raw)
        os.close(write_fd)
        return SimpleNamespace(
            stdin=io.BytesIO(), stdout=os.fdopen(read_fd, "rb", buffering=0),
            wait=lambda **kwargs: status, kill=lambda: None,
        )

    def test_fixed_command_environment_and_nonzero_exit_never_authorize(self):
        child = self.child(b'{"observer":{"euid":0}}', status=1)
        with patch.object(witness.subprocess, "Popen", return_value=child) as popen:
            with self.assertRaisesRegex(RunError, "prerequisite"):
                witness._invoke(b"{}")
        self.assertEqual(
            ["/usr/bin/sudo", "-n", "--", "/usr/bin/python3", "-I", str(witness.HELPER)],
            popen.call_args.args[0],
        )
        self.assertEqual(witness.ENVIRONMENT, popen.call_args.kwargs["env"])
        self.assertEqual(witness.subprocess.DEVNULL, popen.call_args.kwargs["stderr"])
        self.assertTrue(popen.call_args.kwargs["close_fds"])

    def test_timeout_and_output_cap_are_non_authorizing(self):
        child = self.child(b"")
        selected = SimpleNamespace(
            register=lambda *args: None, select=lambda timeout: [],
            __enter__=lambda self: self, __exit__=lambda *args: None,
        )
        class Selector:
            def __enter__(self): return selected
            def __exit__(self, *args): return False
        with patch.object(witness.subprocess, "Popen", return_value=child), patch.object(
            witness.selectors, "DefaultSelector", return_value=Selector(),
        ):
            with self.assertRaisesRegex(RunError, "timeout"):
                witness._invoke(b"{}")
        child = self.child(b"x" * (witness.MAX_RESPONSE + 1))
        with patch.object(witness.subprocess, "Popen", return_value=child):
            with self.assertRaisesRegex(RunError, "response_oversized"):
                witness._invoke(b"{}")


if __name__ == "__main__":
    unittest.main()
