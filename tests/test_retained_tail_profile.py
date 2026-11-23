"""Fixed-profile qualification using synthetic package/service/procfs evidence."""

import copy
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import recovery, retained_tail as tail, retained_tail_profile as profile
from isolated_runs.state import RunError

BOOT = "11111111-1111-4111-8111-111111111111"


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.addCleanup(patch.stopall)
        self.service = dict.fromkeys(profile.PROPERTIES, "")
        self.service.update(
            ActiveState="active", SubState="running", MainPID="400",
            ExecStart="{ path=/usr/bin/virtnetworkd ; argv[]=/usr/bin/virtnetworkd ; }",
            PrivateNetwork="no", PrivateUsers="no", PrivateMounts="no",
        )
        self.metadata = f"{profile.PACKAGE}|{profile.BUILD}|{profile.SOURCE_RPM}|8"
        self.file_digest = hashlib.sha256(b"synthetic packaged file").hexdigest()
        self.namespace_link = ""
        self.daemon_version = "virtnetworkd (libvirt) 12.0.0"
        patch.object(profile.recovery_commands, "root_path", side_effect=lambda path: path).start()
        self.query = patch.object(profile, "query", side_effect=self.read_query).start()
        patch.object(Path, "read_text", return_value='ID=fedora\nVERSION_ID=44\n').start()
        patch.object(Path, "stat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_ino=7, st_dev=1)).start()
        patch.object(os, "readlink", side_effect=lambda path: self.namespace_link).start()
        self.process = patch.object(profile.processes, "process", return_value={
            "pid": 400, "uid": 0, "start": "200", "zombie": False,
        }).start()
        patch.object(profile.processes, "boot_id", return_value=BOOT).start()
        self.hooks = patch.object(profile, "hooks", return_value="unreadable-operator-assertion").start()

    def read_query(self, argv):
        if argv[0] == profile.DAEMON:
            return self.daemon_version
        if argv[0].endswith("systemctl"):
            return "\n".join(f"{key}={value}" for key, value in self.service.items())
        if "%{NAME}" in argv[-2]:
            return self.metadata
        return "\n".join(f"{path}|{self.file_digest}" for path in (profile.DAEMON, profile.DRIVER))

    def qualify(self):
        # autospec binds Path, keeping /proc cmdline distinct from package bytes.
        def contents(path):
            return b"/usr/bin/virtnetworkd\0" if path.name == "cmdline" else b"synthetic packaged file"
        with patch.object(Path, "read_bytes", autospec=True, side_effect=contents):
            return profile.qualify()

    def test_supported_build_assumptions_not_attestation_empty_ns_not_equal(self):
        result = self.qualify()
        self.assertEqual(result["namespace"], {"provenance": "operator-assertion", "measured_equal": False})
        self.assertEqual(result["assumptions"]["provenance"], "operator-accepted-profile-contract")
        self.assertEqual(result["hooks"], "unreadable-operator-assertion")
        self.assertEqual(result["files"][profile.DAEMON], self.file_digest)
        self.assertNotIn("attestation", result)

    def test_exact_version_accepts_only_basename_or_fixed_canonical_argv0(self):
        for value in (
            "virtnetworkd (libvirt) 12.0.0",
            "/usr/bin/virtnetworkd (libvirt) 12.0.0",
        ):
            with self.subTest(value=value):
                self.daemon_version = value
                self.assertEqual(self.qualify()["build"], profile.BUILD)

    def test_version_rejects_other_paths_versions_suffixes_and_whitespace(self):
        for value in (
            "/usr/local/bin/virtnetworkd (libvirt) 12.0.0",
            "/custom/virtnetworkd (libvirt) 12.0.0",
            "./virtnetworkd (libvirt) 12.0.0",
            "/usr/bin/virtnetworkd (libvirt) 12.0.1",
            "virtnetworkd (libvirt) 11.0.0",
            "virtnetworkd (libvirt) 12.0.0-3.fc44",
            "/usr/bin/virtnetworkd (libvirt) 12.0.0 trailing",
            "prefix virtnetworkd (libvirt) 12.0.0",
            "virtnetworkd  (libvirt) 12.0.0",
            "virtnetworkd\t(libvirt) 12.0.0",
            "virtnetworkd (libvirt) 12.0.0\nextra",
        ):
            with self.subTest(value=value):
                self.daemon_version = value
                with self.assertRaisesRegex(RunError, "^unsupported_teardown_version$"):
                    self.qualify()

    def test_visible_equal_namespace_is_measured_without_proc1(self):
        self.namespace_link = "net:[7]"
        result = self.qualify()
        self.assertTrue(result["namespace"]["measured_equal"])

    def test_visible_valid_namespace_mismatch_contradicts_assertion(self):
        def link(path):
            return "net:[7]" if "self" in str(path) else "net:[8]"
        def info(path):
            inode = 8 if "400/ns" in str(path) else 7
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_ino=inode, st_dev=1)
        with patch.object(os, "readlink", side_effect=link), patch.object(Path, "stat", new=info):
            with self.assertRaisesRegex(RunError, "visible_namespace_policy_contradiction"):
                self.qualify()

    def test_unsupported_build_platform_version_and_digest_fail_closed(self):
        self.metadata = self.metadata.replace("12.0.0", "12.0.1")
        with self.assertRaisesRegex(RunError, "unsupported_teardown_build"):
            self.qualify()
        self.metadata = f"{profile.PACKAGE}|{profile.BUILD}|{profile.SOURCE_RPM}|8"
        with patch.object(Path, "read_text", return_value="ID=fedora\nVERSION_ID=45\n"):
            with self.assertRaisesRegex(RunError, "unsupported_teardown_platform"):
                self.qualify()
        original_query = self.query.side_effect
        self.query.side_effect = lambda argv: "virtnetworkd (libvirt) 11.0.0" if argv[0] == profile.DAEMON else original_query(argv)
        with self.assertRaisesRegex(RunError, "unsupported_teardown_version"):
            self.qualify()
        self.query.side_effect = original_query
        self.file_digest = "0" * 64
        with self.assertRaisesRegex(RunError, "profile_package_digest_mismatch"):
            self.qualify()

    def test_sandbox_inactive_service_or_wrong_executable_refuses(self):
        original = copy.deepcopy(self.service)
        for key, value in (
            ("ActiveState", "inactive"), ("PrivateNetwork", "yes"),
            ("PrivateUsers", "yes"), ("PrivateMounts", "yes"),
            ("NetworkNamespacePath", "/custom"), ("RootImage", "/custom"),
            ("JoinsNamespaceOf", "custom.service"),
            ("ExecStart", "{ path=/custom/virtnetworkd ; }"),
        ):
            with self.subTest(key=key):
                self.service = copy.deepcopy(original)
                self.service[key] = value
                with self.assertRaisesRegex(RunError, "unsupported_teardown_service"):
                    self.qualify()

    def test_daemon_birth_change_and_hook_contradiction_refuse(self):
        self.process.side_effect = [
            {"pid": 400, "uid": 0, "start": "200", "zombie": False},
            {"pid": 400, "uid": 0, "start": "201", "zombie": False},
        ]
        with self.assertRaisesRegex(RunError, "daemon_identity_changed"):
            self.qualify()
        self.process.side_effect = None
        self.hooks.side_effect = RunError("visible_hook_policy_contradiction")
        with self.assertRaisesRegex(RunError, "visible_hook_policy_contradiction"):
            self.qualify()


class QueryTests(unittest.TestCase):
    def test_fixed_authenticated_queries_no_shell_inherited_config_or_virsh_version(self):
        with (
            patch.object(profile.recovery_commands, "root_path", side_effect=lambda path: path),
            patch.object(Path, "stat", return_value=SimpleNamespace(st_mode=stat.S_IFREG | 0o755)),
            patch.object(os, "access", return_value=True),
            patch.object(profile.subprocess, "run", return_value=SimpleNamespace(returncode=0, stdout=b"[]")) as run,
        ):
            profile.read_query(["ip", "-j", "link", "show"])
            _, kwargs = run.call_args
            self.assertEqual(kwargs["env"], profile.recovery_commands.ENVIRONMENT)
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            self.assertEqual(kwargs["cwd"], "/")
            self.assertNotIn("shell", kwargs)
            for argv in (
                ["virsh", "--connect", "qemu:///system", "version", "--daemon"],
                ["virsh", "--connect", "qemu:///system", "net-destroy", BOOT],
                ["virsh", "--connect", "qemu+ssh://remote/system", "net-list"],
                ["/custom/probe"], ["ip", "link", "delete", "foreign0"],
            ):
                with self.subTest(argv=argv), self.assertRaises(RunError):
                    profile.read_query(argv)
            self.assertEqual(run.call_count, 1)

    def test_hook_permission_is_assertion_visible_content_is_contradiction(self):
        with patch.object(profile.recovery_commands, "root_path"), patch.object(Path, "iterdir", side_effect=PermissionError):
            self.assertEqual(profile.hooks(), "unreadable-operator-assertion")
        with patch.object(profile.recovery_commands, "root_path"), patch.object(Path, "iterdir", return_value=iter([Path("network")])):
            with self.assertRaisesRegex(RunError, "visible_hook_policy_contradiction"):
                profile.hooks()


class ControllerTests(unittest.TestCase):
    def test_current_next_missing_annotations_explicit_profile_only_conflicts_refuse(self):
        data = {
            "role": "/synthetic/role", "scenario": "fixture", "context": {"libvirt": "qemu:///system"},
            "config": {
                "_idarsi_effective_role": "/synthetic/role",
                "_idarsi_effective_scenario": "fixture", "_idarsi_effective_env": {},
                "provisioner": {"playbooks": {
                    action: str(tail.REPO / "molecule/managed" / (action + ".yml"))
                    for action in ("create", "destroy")
                }},
            },
        }
        with (
            patch.object(recovery, "trusted_path", side_effect=lambda path: path),
            patch.object(Path, "read_bytes", return_value=b"synthetic source"),
            patch.dict(os.environ, {}, clear=True),
        ):
            for lane in ("ansible-current", "ansible-next"):
                with self.subTest(lane=lane), patch.object(recovery, "_executing_context", return_value={
                    "lane": lane, "root": str(tail.REPO), "prefix": "/synthetic/" + lane, "sources": {},
                }):
                    result = tail.controller(data)
                    self.assertEqual(result["missing_historical_annotations"], ["IDARSI_TEST_ENVIRONMENT", "VIRTUAL_ENV"])
                    data["config"]["_idarsi_effective_env"]["VIRTUAL_ENV"] = "/conflicting/controller"
                    with self.assertRaisesRegex(RunError, "historical_controller_environment_conflicting"):
                        tail.controller(data)
                    data["config"]["_idarsi_effective_env"] = {}

    def test_ordinary_recovery_still_enforces_init_namespace_policy(self):
        with patch.object(recovery, "_executing_context") as measured:
            recovery.executing_context()
            measured.assert_called_once_with(recovery.namespace_context)


if __name__ == "__main__":
    unittest.main()
