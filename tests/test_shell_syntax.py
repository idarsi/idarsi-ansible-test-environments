"""Mocked Git/Bash boundaries only; no real children or script execution."""

import contextlib
import importlib.util
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "shell_syntax",
    Path(__file__).resolve().parents[1] / "scripts/check-shell-syntax.py",
)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)


class ShellSyntaxTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.parent = Path(temporary.name)
        self.root = self.parent / "checkout"
        self.root.mkdir()

    def file(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def git_result(self, *names):
        return subprocess.CompletedProcess(
            ["git"], 0, b"".join(os.fsencode(name) + b"\0" for name in names)
        )

    def test_tracked_shell_and_extensionless_shebang_preserve_path_arguments(self):
        names = ["- odd\nname.sh", "scripts/bash", "scripts/env-bash"]
        self.file(names[0], "printf 'never executed'\n")
        self.file(names[1], "#!/bin/bash\nexit 91\n")
        self.file(names[2], "#!/usr/bin/env -S bash -eu\nexit 92\n")
        with (
            patch.object(
                checker.subprocess, "run", return_value=self.git_result(*names)
            ) as run,
            contextlib.redirect_stdout(io.StringIO()) as output,
        ):
            checker.check(self.root)
        self.assertIn("Checked 3 tracked Bash scripts", output.getvalue())
        self.assertEqual(run.call_args_list[0].args[0], ["git", "ls-files", "-z"])
        self.assertEqual(
            [call.args[0] for call in run.call_args_list[1:]],
            [["bash", "-n", str(self.root / name)] for name in names],
        )
        for call in run.call_args_list:
            self.assertEqual(call.kwargs["cwd"], self.root)
            self.assertTrue(call.kwargs["check"])

    def test_untracked_irrelevant_and_symlink_targets_are_not_checked(self):
        self.file("good.sh", "exit 93\n")
        self.file("untracked.sh", "not shell syntax (\n")
        self.file("plain.txt", "not a Bash shebang\n")
        outside = self.parent / "outside"
        outside.mkdir()
        (outside / "external.sh").write_text("exit 94\n")
        (self.root / "link.sh").symlink_to(outside / "external.sh")
        (self.root / "linked").symlink_to(outside, target_is_directory=True)
        original_open = Path.open
        reads = []

        def guarded_open(path, *args, **kwargs):
            self.assertEqual(path, self.root / "plain.txt")
            reads.append(path)
            return original_open(path, *args, **kwargs)

        with (
            patch.object(Path, "open", guarded_open),
            patch.object(
                checker.subprocess,
                "run",
                return_value=self.git_result(
                    "good.sh", "plain.txt", "link.sh", "linked/external.sh"
                ),
            ) as run,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            checker.check(self.root)
        self.assertEqual(reads, [self.root / "plain.txt"])
        self.assertEqual(run.call_count, 2)
        self.assertEqual(
            run.call_args.args[0], ["bash", "-n", str(self.root / "good.sh")]
        )

    def test_git_failure_and_empty_selection_fail_visibly(self):
        self.file("plain.txt", "irrelevant\n")
        for outcome in (
            subprocess.CalledProcessError(128, ["git"]),
            self.git_result(),
            self.git_result("plain.txt"),
        ):
            with (
                self.subTest(outcome=outcome),
                patch.object(checker, "ROOT", self.root),
                patch.object(
                    checker.subprocess,
                    "run",
                    side_effect=[outcome],
                ) as run,
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                self.assertEqual(checker.main(), 1)
                self.assertIn("Bash syntax check failed:", errors.getvalue())
                self.assertEqual(run.call_count, 1)

    def test_bash_failure_propagates_and_startup_environment_is_removed(self):
        self.file("script.sh", "exit 95\n")
        for failure in (
            subprocess.CalledProcessError(2, ["bash", "-n"]),
            FileNotFoundError("bash unavailable"),
        ):
            with (
                self.subTest(failure=failure),
                patch.dict(
                    os.environ, {"BASH_ENV": "/never/source", "GIT_DIR": "/wrong/repo"}
                ),
                patch.object(checker, "ROOT", self.root),
                patch.object(
                    checker.subprocess,
                    "run",
                    side_effect=[self.git_result("script.sh"), failure],
                ) as run,
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                self.assertEqual(checker.main(), 1)
            self.assertIn("Bash syntax check failed:", errors.getvalue())
            self.assertEqual(
                run.call_args.args[0], ["bash", "-n", str(self.root / "script.sh")]
            )
            self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
            for call in run.call_args_list:
                self.assertNotIn("BASH_ENV", call.kwargs["env"])
                self.assertNotIn("GIT_DIR", call.kwargs["env"])
            self.assertNotIn("shell", run.call_args.kwargs)


if __name__ == "__main__":
    unittest.main()
