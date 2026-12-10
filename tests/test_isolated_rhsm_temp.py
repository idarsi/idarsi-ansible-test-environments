"""Real private-filesystem placement guards; native key generation is mocked."""

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import rhsm, rhsm_provider
from isolated_runs.state import RunError


class HostKeyPlacementTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="rhsm-temp-", dir="/tmp/opencode"
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runtime = self.root / "private-runtime"
        self.role = self.root / "role"
        self.state = self.root / "state"
        self.generation = self.state / "generation"
        self.ephemeral = self.root / "ephemeral"
        self.artifacts = self.root / "artifacts"
        for directory in (
            self.runtime,
            self.role,
            self.state,
            self.generation,
            self.ephemeral,
            self.artifacts,
        ):
            directory.mkdir(mode=0o700)
        self.backend = Mock(
            data={
                "id": "dummy-generation",
                "role": str(self.role),
                "config": {"_idarsi_effective_ephemeral": str(self.ephemeral)},
            },
            directory=self.generation,
        )
        self.backend.store.root = self.state
        self.guest = {"id": "dummy-guest"}
        self.instance = {
            "address": "192.0.2.1",
            "user": "ansible",
            "identity_file": "/dummy",
        }
        self.keys = []

    def generate(self, argv, **kwargs):
        key = Path(argv[-1])
        self.keys.append(key)
        self.assertEqual(key.parent.parent, self.runtime)
        self.assertEqual(stat.S_IMODE(key.parent.stat().st_mode), 0o700)
        key.write_text("DUMMY-HOST-PRIVATE-CANARY")
        key.chmod(0o600)
        Path(str(key) + ".pub").write_text("ssh-ed25519 AAAADUMMY")

    def customize(self, root=None, tmpdir=None, generate=None):
        environment = {rhsm_provider.ENABLED: "1"}
        if tmpdir is not None:
            environment["TMPDIR"] = str(tmpdir)
        return (
            patch.dict(os.environ, environment, clear=True),
            patch.object(
                rhsm, "host_key_runtime_root", return_value=root or self.runtime
            ),
            patch(
                "isolated_runs.discovery.command", side_effect=generate or self.generate
            ),
        )

    def test_artifact_tmpdirs_relocate_outside_before_key_generation(self):
        for tmpdir in (
            self.role,
            self.generation,
            self.ephemeral,
            self.artifacts,
            rhsm.REPO,
        ):
            with self.subTest(tmpdir=tmpdir):
                environment, root, command = self.customize(tmpdir=tmpdir)
                with (
                    environment,
                    root,
                    command,
                    rhsm.customization(self.backend, self.guest, self.instance),
                ):
                    key = self.keys[-1]
                    self.assertFalse(key.is_relative_to(tmpdir))
                    for forbidden in (
                        self.role,
                        self.state,
                        self.ephemeral,
                        self.artifacts,
                        rhsm.REPO,
                    ):
                        self.assertFalse(key.is_relative_to(forbidden))
                    self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
                    self.assertEqual(
                        stat.S_IMODE(Path(str(key) + ".pub").stat().st_mode), 0o600
                    )
                self.assertFalse(key.exists())
                self.assertEqual(list(self.runtime.iterdir()), [])
        self.assertEqual(list(self.artifacts.iterdir()), [])

    def test_positive_without_tmpdir_and_exception_cleanup_before_collection(self):
        environment, root, command = self.customize()
        with (
            environment,
            root,
            command,
            self.assertRaisesRegex(rhsm.RhsmError, "ownership-refused"),
            rhsm.customization(self.backend, self.guest, self.instance),
        ):
            raise RunError("DUMMY-DO-NOT-LOG")
        self.assertEqual(list(self.runtime.iterdir()), [])
        self.assertFalse(any(self.artifacts.rglob("*")))

    def test_keygen_failure_removes_private_files_before_collection(self):
        def fail(argv, **kwargs):
            self.generate(argv)
            raise RunError("DUMMY-HOST-PRIVATE-CANARY")

        environment, root, command = self.customize(generate=fail)
        with (
            environment,
            root,
            command,
            self.assertRaisesRegex(rhsm.RhsmError, "^RHSM ownership-refused$"),
            rhsm.customization(self.backend, self.guest, self.instance),
        ):
            self.fail("key generation failed")
        self.assertEqual(list(self.runtime.iterdir()), [])

    def refuse_root(self, candidate, tmpdir=None):
        environment, root, command = self.customize(root=candidate, tmpdir=tmpdir)
        with (
            environment,
            root,
            command as keygen,
            self.assertRaisesRegex(rhsm.RhsmError, "ownership-refused"),
            rhsm.customization(self.backend, self.guest, self.instance),
        ):
            self.fail("unsafe placement admitted")
        keygen.assert_not_called()

    def test_selected_root_source_generation_ephemeral_or_collector_refuses(self):
        for candidate in (self.role, self.generation, self.ephemeral, rhsm.REPO):
            self.refuse_root(candidate)
        self.refuse_root(self.runtime, tmpdir=self.root)
        self.assertEqual(list(self.runtime.iterdir()), [])

    def test_selected_root_symlink_parent_symlink_and_file_refuse(self):
        alias = self.root / "alias"
        alias.symlink_to(self.runtime, target_is_directory=True)
        self.refuse_root(alias)
        self.refuse_root(alias / "child")
        existing = self.root / "existing-file"
        existing.write_text("KEEP")
        self.refuse_root(existing)
        self.assertEqual(existing.read_text(), "KEEP")
        self.assertTrue(alias.is_symlink())

    def test_selected_root_owner_permissions_and_git_refuse(self):
        for mode in (0o755, 0o770, 0o777):
            self.runtime.chmod(mode)
            self.refuse_root(self.runtime)
        self.runtime.chmod(0o700)
        with patch.object(rhsm_provider.os, "getuid", return_value=os.getuid() + 1):
            self.refuse_root(self.runtime)
        (self.runtime / ".git").write_text("dummy worktree marker")
        self.refuse_root(self.runtime)

    def test_unsafe_ancestor_refuses_before_keygen(self):
        parent = self.root / "unsafe-parent"
        parent.mkdir(mode=0o700)
        candidate = parent / "runtime"
        candidate.mkdir(mode=0o700)
        parent.chmod(0o777)
        self.refuse_root(candidate)
        self.assertEqual(list(candidate.iterdir()), [])

    def test_root_selection_does_not_consult_temp_or_xdg_environment(self):
        with (
            patch.dict(
                os.environ,
                {"TMPDIR": str(self.artifacts), "XDG_RUNTIME_DIR": str(self.role)},
                clear=True,
            ),
            patch.object(os, "getuid", return_value=12345),
        ):
            self.assertEqual(rhsm.host_key_runtime_root(), Path("/run/user/12345"))

    def test_double_root_or_traversal_temp_aliases_refuse_before_keygen(self):
        self.refuse_root(Path("/" + str(self.runtime)))
        self.refuse_root(self.runtime, tmpdir="/" + str(self.artifacts))
        intermediate = self.root / "intermediate"
        intermediate.mkdir(mode=0o700)
        self.refuse_root(intermediate / ".." / self.runtime.name)
        self.refuse_root(self.runtime, tmpdir=intermediate / ".." / self.artifacts.name)
        self.assertEqual(list(self.runtime.iterdir()), [])

    def test_existing_leaf_is_never_overwritten_or_removed(self):
        name = "idarsi-rhsm-host-" + "a" * 32
        existing = self.runtime / name
        existing.write_text("KEEP-EXISTING")
        with patch.object(rhsm.uuid, "uuid4", return_value=Mock(hex="a" * 32)):
            self.refuse_root(self.runtime)
        self.assertEqual(existing.read_text(), "KEEP-EXISTING")

    def test_unsafe_generated_private_file_refuses_and_cleans(self):
        def unsafe(argv, **kwargs):
            self.generate(argv)
            self.keys[-1].chmod(0o644)

        environment, root, command = self.customize(generate=unsafe)
        with (
            environment,
            root,
            command,
            self.assertRaisesRegex(rhsm.RhsmError, "ownership-refused"),
            rhsm.customization(self.backend, self.guest, self.instance),
        ):
            self.fail("unsafe key mode")
        self.assertEqual(list(self.runtime.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
