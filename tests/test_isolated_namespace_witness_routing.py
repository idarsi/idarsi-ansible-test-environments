"""Private shell-routing fixtures; never execute host setup, sudo or installer Python."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from test_isolated_namespace_witness_install import bootstrap

ROOT = Path(__file__).resolve().parents[1]


class RoutingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="namespace routing ")
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name)
        self.checkout = self.base / "relocated checkout with spaces"
        self.scripts = self.checkout / "scripts"
        self.scripts.mkdir(parents=True)
        self.cwd = self.base / "unrelated cwd"
        self.cwd.mkdir()
        self.log = self.base / "calls"
        self.environment = dict(os.environ, FIXTURE_LOG=str(self.log))
        self.environment.pop("IDARSI_INSTALL_NAMESPACE_WITNESS", None)
        self.environment.pop("FIXTURE_FAIL", None)
        shutil.copyfile(ROOT / "install.sh", self.checkout / "install.sh")
        for name in (
            "setup-host", "install-namespace-witness", "prepare-kvm-install-source",
            "prepare-kvm-base-images", "setup-venv",
        ):
            self.executable(self.scripts / name, """#!/usr/bin/env bash
set -eu
name=${0##*/}
printf '%s' "$name" >> "$FIXTURE_LOG"
printf ' <%s>' "$@" >> "$FIXTURE_LOG"
printf '\\n' >> "$FIXTURE_LOG"
if [[ "${FIXTURE_FAIL-}" == "$name" ]]; then exit 37; fi
""")

    @staticmethod
    def executable(path, content):
        path.write_text(content)
        path.chmod(0o755)

    def install(self, *args, value=None, fail=None):
        if self.log.exists():
            self.log.unlink()
        environment = dict(self.environment)
        if value is not None:
            environment["IDARSI_INSTALL_NAMESPACE_WITNESS"] = value
        if fail:
            environment["FIXTURE_FAIL"] = fail
        result = subprocess.run(
            ["bash", str(self.checkout / "install.sh"), *args], cwd=self.cwd,
            env=environment, text=True, capture_output=True, timeout=5, check=False,
        )
        calls = self.log.read_text().splitlines() if self.log.exists() else []
        return result, calls

    def test_default_all_and_kvm_install_never_install_root_observer(self):
        for args in ((), ("all",), ("kvm", "ansible-next")):
            with self.subTest(args=args):
                result, calls = self.install(*args)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(
                    ["setup-host", "prepare-kvm-install-source",
                     "prepare-kvm-base-images", "setup-venv", "setup-venv",
                     "setup-venv"] if len(args) != 2 else
                    ["setup-host", "prepare-kvm-install-source",
                     "prepare-kvm-base-images", "setup-venv"],
                    [line.split()[0] for line in calls],
                )
                self.assertIn("<install>", calls[0])
                self.assertEqual(
                    ["<ansible-next>"] if len(args) == 2 else
                    ["<ansible-min>", "<ansible-current>", "<ansible-next>"],
                    [line.split()[1] for line in calls if line.startswith("setup-venv")],
                )

    def test_podman_and_former_optout_never_invoke_witness(self):
        for args, value in ((("podman",), None), (("kvm",), "0"), ((), "0")):
            with self.subTest(args=args, value=value):
                result, calls = self.install(*args, value=value)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertFalse(any(line.startswith("install-namespace-witness") for line in calls))
                if args == ("podman",):
                    self.assertEqual(
                        ["setup-host", "setup-venv", "setup-venv", "setup-venv"],
                        [line.split()[0] for line in calls],
                    )

    def test_former_witness_environment_cannot_enable_privileged_installation(self):
        for value in ("", "yes", "2", " 1", "1\n"):
            for profile in ("kvm", "podman"):
                with self.subTest(value=value, profile=profile):
                    result, calls = self.install(profile, value=value)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertFalse(any(line.startswith("install-namespace-witness") for line in calls))

    def test_host_failure_propagates_without_base_or_venv_work(self):
        result, calls = self.install("kvm", fail="setup-host")
        self.assertEqual(37, result.returncode)
        self.assertEqual(["setup-host"], [line.split()[0] for line in calls])

    def test_invalid_environment_fails_before_host_setup(self):
        result, calls = self.install("all", "ansible-invalid")
        self.assertEqual(2, result.returncode)
        self.assertIn("Invalid Ansible environment", result.stderr)
        self.assertEqual([], calls)

    def launcher_fixture(self, root):
        # These substitutions exist ONLY in this private test copy. No production
        # environment/path/privilege override is added to the shipped launcher.
        text = (ROOT / "scripts/install-namespace-witness").read_text()
        self.assertIn('command=(/usr/bin/python3 -I - "$source_file")', text)
        self.assertIn('command=(/usr/bin/sudo -- "${command[@]}")', text)
        self.assertIn('if (( EUID != 0 )); then', text)
        spy = self.base / "python spy"
        sudo = self.base / "sudo spy"
        args = self.base / "argv.json"
        stdin = self.base / "stdin"
        sudo_log = self.base / "sudo-called"
        self.executable(spy, """#!/usr/bin/env python3
import json,os,sys
from pathlib import Path
Path(os.environ["FIXTURE_ARGS"]).write_text(json.dumps(sys.argv[1:]))
Path(os.environ["FIXTURE_STDIN"]).write_bytes(sys.stdin.buffer.read())
raise SystemExit(int(os.environ.get("FIXTURE_STATUS","0")))
""")
        self.executable(sudo, """#!/usr/bin/env bash
set -eu
[[ "$1" == -- ]]
printf 'called\\n' > "$FIXTURE_SUDO"
shift
exec "$@"
""")
        text = text.replace("/usr/bin/python3 -I -", f'"{spy}" -I -', 1)
        text = text.replace("/usr/bin/sudo --", f'"{sudo}" --', 1)
        text = text.replace("if (( EUID != 0 )); then", f"if (( {0 if root else 1000} != 0 )); then", 1)
        launcher = self.scripts / "install-namespace-witness"
        self.executable(launcher, text)
        environment = dict(
            self.environment, FIXTURE_ARGS=str(args), FIXTURE_STDIN=str(stdin),
            FIXTURE_SUDO=str(sudo_log),
        )
        return launcher, environment, args, stdin, sudo_log

    def test_launcher_fixed_isolated_argv_and_literal_stdin_anycwd_spaces_root_and_user(self):
        for root in (True, False):
            with self.subTest(root=root):
                launcher, environment, args, stdin, sudo_log = self.launcher_fixture(root)
                if sudo_log.exists():
                    sudo_log.unlink()
                result = subprocess.run(
                    [str(launcher)], cwd=self.cwd, env=environment, capture_output=True,
                    text=True, timeout=5, check=False,
                )
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(
                    ["-I", "-", str(self.scripts / "namespace-witness-root.py")],
                    json.loads(args.read_text()),
                )
                self.assertEqual(bootstrap() + "\n", stdin.read_text())
                self.assertEqual(not root, sudo_log.exists())
                self.assertNotIn(str(ROOT), stdin.read_text())

    def test_launcher_propagates_refusal_and_rejects_all_parameters(self):
        launcher, environment, args, _, _ = self.launcher_fixture(False)
        environment["FIXTURE_STATUS"] = "19"
        result = subprocess.run(
            [str(launcher)], cwd=self.cwd, env=environment, capture_output=True, timeout=5, check=False,
        )
        self.assertEqual(19, result.returncode)
        args.unlink()
        result = subprocess.run(
            [str(launcher), "/arbitrary-target"], cwd=self.cwd, env=environment,
            capture_output=True, timeout=5, check=False,
        )
        self.assertEqual(2, result.returncode)
        self.assertFalse(args.exists())


if __name__ == "__main__":
    unittest.main()
