"""Inert source-evidence authentication; no snapshot import or host queries."""

import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import failed_create_source as source
from isolated_runs.state import RunError


class SourceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.parent = Path(temp.name)
        self.root = self.parent / ("managed-cache-native-" + uuid.uuid4().hex)
        self.root.mkdir(mode=0o700)
        self.snapshot = self.root / "producing-helper-source-v1"
        self.snapshot.mkdir(mode=0o700)
        self.text = self.snapshot / "producer.py.txt"
        self.text.write_bytes(b"raise RuntimeError('must never execute snapshot')\n")
        self.text.chmod(0o600)
        self.maps = {"producer.py": hashlib.sha256(self.text.read_bytes()).hexdigest()}
        self.data = {"id": str(uuid.uuid4()), "role": str(self.root / "role"), "scenario": "fixture"}
        sources = {
            "install_source": {"path": "/fixture.iso", "identity": [1, 2, 3, 4, 5], "sha256": "a" * 64},
            "kickstart": {"path": "/fixture.ks", "identity": [1, 3, 4, 5, 6], "sha256": "b" * 64},
        }
        self.original = {
            **self.data, "config": {"platforms": [{"_base_binding": {"sources": sources}}]},
        }
        observed = copy.deepcopy(sources)
        observed["install_source"]["identity"][4] += 1
        self.write("helper-source-before.json", self.maps)
        self.write("helper-source-after.json", self.maps)
        self.write("source-identity.json", {"helper": str(self.parent)})
        tested = b"fixture tested configuration"
        role_config = Path(self.data["role"]) / "molecule" / self.data["scenario"] / "molecule.yml"
        role_config.parent.mkdir(parents=True)
        role_config.write_bytes(tested)
        role_config.chmod(0o600)
        (self.root / "molecule-tested.yml").write_bytes(tested)
        (self.root / "molecule-tested.yml").chmod(0o600)
        self.write("role-source-before.json", {})
        self.write("role-source-after.json", {})
        self.write("config-identity.json", {
            "role_copy": self.data["role"], "scenario": self.data["scenario"],
            "tested_config_sha256": hashlib.sha256(tested).hexdigest(),
            "kickstart_sha256": sources["kickstart"]["sha256"],
        })
        self.write("failed-run-inspect.json", self.original)
        self.write("source-recheck.json", observed)
        self.write("cold-result.json", {"returncode": 2})
        (self.root / "cold.log").write_text("scenario-context: Bound ISO/kickstart changed; start a new managed generation")
        (self.root / "cold.log").chmod(0o600)
        for mocker in (
            patch.object(source, "SOURCES", ("producer.py",)),
            patch.object(source, "SOURCE_DIGEST", source.digest(self.maps)),
        ):
            mocker.start()
            self.addCleanup(mocker.stop)

    def write(self, name, value):
        path = self.root / name
        path.write_text(json.dumps(value))
        path.chmod(0o600)

    def authenticate(self):
        return source.authenticate(self.data, self.parent)

    def test_exact_profiled_bytes_are_read_not_executed(self):
        original, evidence = self.authenticate()
        self.assertEqual(self.original, original)
        self.assertEqual(source.PROFILE, evidence["profile"])
        self.assertEqual(source.SOURCE_DIGEST, evidence["source_digest"])

    def test_changing_both_artifact_maps_cannot_choose_a_new_source_profile(self):
        self.write("helper-source-before.json", {"producer.py": "c" * 64})
        self.write("helper-source-after.json", {"producer.py": "c" * 64})
        with self.assertRaisesRegex(RunError, "not_profiled"):
            self.authenticate()

    def test_missing_changed_or_symlink_snapshot_never_falls_back_to_current_code(self):
        self.text.unlink()
        with self.assertRaises(OSError):
            self.authenticate()
        target = self.parent / "foreign"
        target.write_bytes(b"unprofiled")
        self.text.symlink_to(target)
        with self.assertRaises(OSError):
            self.authenticate()
        self.text.unlink()
        self.text.write_bytes(b"unprofiled")
        self.text.chmod(0o600)
        with self.assertRaisesRegex(RunError, "snapshot_bytes_changed"):
            self.authenticate()

    def test_hardlink_unsafe_mode_fifo_and_symlink_evidence_refuse(self):
        path = self.root / "source-identity.json"
        alias = self.parent / "alias"
        os.link(path, alias)
        with self.assertRaisesRegex(RunError, "unsafe"):
            self.authenticate()
        alias.unlink()
        path.chmod(0o666)
        with self.assertRaisesRegex(RunError, "unsafe"):
            self.authenticate()
        path.unlink()
        os.mkfifo(path)
        with self.assertRaises(RunError):
            self.authenticate()

    def test_mid_read_metadata_change_refuses_without_execution(self):
        read = os.read
        changed = False

        def mutate(fd, count):
            nonlocal changed
            block = read(fd, count)
            if not changed:
                changed = True
                os.fchmod(fd, 0o600)
            return block

        with patch.object(source.os, "read", side_effect=mutate):
            with self.assertRaisesRegex(RunError, "evidence_changed"):
                source.read(self.text)

    def test_real_content_change_is_not_the_profiled_ctime_refusal(self):
        current = source.json_file(self.root / "source-recheck.json")
        current["install_source"]["sha256"] = "c" * 64
        self.write("source-recheck.json", current)
        with self.assertRaisesRegex(RunError, "source_refusal_not_profiled"):
            self.authenticate()

    def test_duplicate_json_and_conflicting_artifact_identity_refuse(self):
        (self.root / "source-identity.json").write_text('{"helper":"a","helper":"b"}')
        with self.assertRaisesRegex(RunError, "Duplicate"):
            self.authenticate()
        self.write("source-identity.json", {"helper": "/other"})
        with self.assertRaisesRegex(RunError, "artifact_identity_changed"):
            self.authenticate()


if __name__ == "__main__":
    unittest.main()
