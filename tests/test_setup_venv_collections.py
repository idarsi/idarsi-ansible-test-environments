"""Disposable installer stubs only: no real venv, pip or Galaxy installation."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CollectionProvisioningTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="collection installer ")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / "checkout with spaces"
        (self.repo / "scripts").mkdir(parents=True)
        (self.repo / "environments/ansible-current").mkdir(parents=True)
        for name in ("requirements.yml", "requirements.txt"):
            shutil.copyfile(ROOT / "environments/ansible-current" / name,
                            self.repo / "environments/ansible-current" / name)
        shutil.copyfile(ROOT / "versions.yml", self.repo / "versions.yml")
        shutil.copyfile(ROOT / "scripts/setup-venv", self.repo / "scripts/setup-venv")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.home = self.root / "home"
        self.home.mkdir()
        self.log = self.root / "calls"
        self.target = self.repo / ".venv/ansible-current"
        self.env = {
            **os.environ, "HOME": str(self.home), "FIXTURE_PYTHON": sys.executable,
            "FIXTURE_LOG": str(self.log), "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
        }
        self.env.pop("FIXTURE_FAULT", None)
        self.stub = self.bin / "python3.12"
        self.stub.write_text("#!" + sys.executable + "\n" + r'''
import json, os, pathlib, sys
args = sys.argv[1:]
with open(os.environ["FIXTURE_LOG"], "a") as stream:
    stream.write(json.dumps(args) + "\n")
if args[:3] == ["-m", "venv", "--clear"]:
    target = pathlib.Path(args[3])
    (target / "bin").mkdir(parents=True)
    (target / "bin/activate").write_text("# fixture activation\n")
    # The same stub handles pip (no-op), Galaxy and manifest-only Python.
    for name in ("python", "ansible-galaxy"):
        import shutil
        shutil.copyfile(__file__, target / "bin" / name)
        (target / "bin" / name).chmod(0o755)
    raise SystemExit(0)
if args[:3] == ["-m", "pip", "install"]:
    raise SystemExit(0)
if pathlib.Path(sys.argv[0]).name == "ansible-galaxy":
    assert args[:2] == ["collection", "install"]
    destination = pathlib.Path(args[args.index("--collections-path") + 1])
    requirement = pathlib.Path(args[args.index("-r") + 1])
    assert requirement.name == "requirements.yml"
    assert "checkout with spaces" in str(requirement)
    if os.environ.get("FIXTURE_FAULT") == "galaxy-failure":
        raise SystemExit(37)
    # Reproduce Galaxy's success-without-target when matching HOME copies exist.
    # --force must override that optimization, without modifying HOME copies.
    if "--force" not in args:
        raise SystemExit(0)
    for name, version in (("ansible/posix", "2.2.2"), ("containers/podman", "1.20.2")):
        fault = os.environ.get("FIXTURE_FAULT")
        if fault == "missing" or (fault == "podman-missing" and name == "containers/podman"):
            continue
        manifest = destination / "ansible_collections" / name / "MANIFEST.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        manifest.write_text(json.dumps({"collection_info": {"version": "0.0.0" if fault == "wrong" else version}}))
    raise SystemExit(0)
# Run only the installer's stdlib JSON validation, never pip/Galaxy.
assert args[0] == "-" and len(args) == 2
os.execv(os.environ["FIXTURE_PYTHON"], [os.environ["FIXTURE_PYTHON"], "-B", *args])
''')
        self.stub.chmod(0o755)
        for name, version in (("ansible/posix", "2.2.2"), ("containers/podman", "1.20.2")):
            path = self.home / ".ansible/collections/ansible_collections" / name / "MANIFEST.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({"collection_info": {"version": version}}))

    def run_install(self, fault=None):
        env = dict(self.env)
        if fault:
            env["FIXTURE_FAULT"] = fault
        return subprocess.run(
            ["bash", str(self.repo / "scripts/setup-venv"), "ansible-current"],
            cwd=self.root, env=env, text=True, capture_output=True, timeout=5, check=False,
        )

    def test_matching_home_copies_cannot_skip_venv_destination(self):
        before = {str(path): path.read_bytes() for path in self.home.rglob("MANIFEST.json")}
        result = self.run_install()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("Created ", result.stdout)
        calls = [json.loads(line) for line in self.log.read_text().splitlines()]
        galaxy = next(args for args in calls if args[:2] == ["collection", "install"])
        self.assertIn("--force", galaxy)
        self.assertEqual(str(self.target / "collections"), galaxy[galaxy.index("--collections-path") + 1])
        for name, version in (("ansible/posix", "2.2.2"), ("containers/podman", "1.20.2")):
            path = self.target / "collections/ansible_collections" / name / "MANIFEST.json"
            self.assertEqual(version, json.loads(path.read_text())["collection_info"]["version"])
        self.assertEqual(before, {str(path): path.read_bytes() for path in self.home.rglob("MANIFEST.json")})

    def test_successful_galaxy_with_missing_destination_must_fail_installer(self):
        result = self.run_install("missing")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("observed: missing", result.stderr)
        self.assertNotIn("Created ", result.stdout)

    def test_wrong_destination_version_must_fail_without_changing_pins(self):
        result = self.run_install("wrong")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("requires 2.2.2", result.stderr)
        self.assertIn("observed: 0.0.0", result.stderr)
        self.assertNotIn("Created ", result.stdout)

    def test_second_required_collection_is_also_verified(self):
        result = self.run_install("podman-missing")
        self.assertNotEqual(0, result.returncode)
        self.assertIn("containers.podman requires 1.20.2", result.stderr)
        self.assertIn("observed: missing", result.stderr)
        self.assertNotIn("Created ", result.stdout)

    def test_galaxy_failure_propagates_before_success_or_activation_hook(self):
        result = self.run_install("galaxy-failure")
        self.assertEqual(37, result.returncode)
        self.assertNotIn("Created ", result.stdout)
        self.assertEqual("# fixture activation\n", (self.target / "bin/activate").read_text())


if __name__ == "__main__":
    unittest.main()
