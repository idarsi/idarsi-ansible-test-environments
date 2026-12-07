"""Standalone metadata-only probe, using private fixtures and forbidden-I/O traps."""

import contextlib
import io
import json
import os
import pwd
import socket
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import backends, cli, context, rhsm, rhsm_provider, state
from isolated_runs.state import Store

CANARY = "DUMMY-PREFLIGHT-PATH-AND-CONTENT-CANARY"


class CredentialPreflightTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="rhsm-preflight-", dir="/tmp/opencode"
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.helper = self.root / "non-git-helper"
        self.home = self.root / "passwd-home"
        self.other_home = self.root / "environment-home"
        self.provider = self.root / "private-provider"
        for directory in (self.helper, self.home, self.other_home, self.provider):
            directory.mkdir(mode=0o700)
        self.candidate = self.provider / "provider.json"
        # Deliberately not JSON: preflight must not inspect credential contents.
        self.candidate.write_text(CANARY)
        self.candidate.chmod(0o600)
        self.account = types.SimpleNamespace(pw_dir=str(self.home))

    def probe(self, reference=None, arguments=None, pwd_side_effect=None):
        if arguments is None:
            arguments = ["--credential-file", str(reference or self.candidate)]
        forbidden = []
        bad_opens = []
        real_open = os.open

        def metadata_open(path, flags, *args, **kwargs):
            if not flags & os.O_DIRECTORY or flags & (
                os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC
            ):
                bad_opens.append(True)
                raise AssertionError(
                    "Only read-only directory metadata FDs are permitted"
                )
            return real_open(path, flags, *args, **kwargs)

        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(backends, "REPO", self.helper))
            lookup = stack.enter_context(
                patch.object(
                    pwd,
                    "getpwuid",
                    return_value=self.account,
                    side_effect=pwd_side_effect,
                )
            )
            stack.enter_context(
                patch.dict(
                    os.environ,
                    {
                        "HOME": str(self.other_home),
                        "IDARSI_TEST_RHSM_ENABLED": "0",
                        "RHSM_KEY": CANARY,
                    },
                    clear=True,
                )
            )
            for target, name in (
                (Store, "__init__"),
                (Store, "open_existing"),
                (Store, "allocate"),
                (state, "private_directory"),
                (state, "lock"),
                (state, "atomic_json"),
                (context, "resolved"),
                (cli, "parse_configuration"),
                (cli, "command"),
                (rhsm_provider, "read_credentials"),
                (rhsm_provider, "guard"),
                (context.argparse, "ArgumentParser"),
                (subprocess, "Popen"),
                (subprocess, "run"),
                (socket, "socket"),
                (Path, "open"),
            ):
                forbidden.append(
                    stack.enter_context(
                        patch.object(
                            target,
                            name,
                            side_effect=AssertionError("Forbidden preflight operation"),
                        )
                    )
                )
            for name in (
                "mkdir",
                "makedirs",
                "unlink",
                "remove",
                "rename",
                "replace",
                "rmdir",
                "link",
                "symlink",
                "chmod",
                "fchmod",
                "chown",
                "fsync",
            ):
                forbidden.append(
                    stack.enter_context(
                        patch.object(
                            os,
                            name,
                            side_effect=AssertionError("Forbidden preflight write"),
                        )
                    )
                )
            stack.enter_context(patch.object(os, "open", side_effect=metadata_open))
            with (
                contextlib.redirect_stdout(io.StringIO()) as output,
                contextlib.redirect_stderr(io.StringIO()) as errors,
            ):
                code = context.main(["rhsm-preflight", *arguments])
            self.assertEqual(errors.getvalue(), "")
            self.assertNotIn(CANARY, output.getvalue())
            self.assertLessEqual(len(output.getvalue().encode()), 256)
            self.assertEqual(len(output.getvalue().splitlines()), 1)
            result = json.loads(output.getvalue())
            self.assertEqual(set(result), {"protocol", "status"})
            self.assertEqual(result["protocol"], "rhsm-credential-preflight:v1")
            self.assertIn(result["status"], ("allowed", "refused", "unavailable"))
            self.assertEqual(code, 0 if result["status"] == "allowed" else 1)
            for operation in forbidden:
                operation.assert_not_called()
            self.assertEqual(bad_opens, [])
            return result["status"], lookup.call_count

    def test_existing_outside_file_allowed_without_content_read_or_side_effects(self):
        before = sorted(
            str(path.relative_to(self.root)) for path in self.root.rglob("*")
        )
        self.assertEqual(self.probe()[0], "allowed")
        self.assertEqual(
            before,
            sorted(str(path.relative_to(self.root)) for path in self.root.rglob("*")),
        )

    def test_passwd_store_and_actual_non_git_helper_containment_refuse(self):
        store = self.home / ".idarsi-test-runs"
        for reference in (
            store,
            store / "generation" / "provider.json",
            self.helper / "provider.json",
        ):
            self.assertEqual(self.probe(reference)[0], "refused")
        prospective = self.other_home / ".idarsi-test-runs" / "provider.json"
        self.assertEqual(self.probe(prospective)[0], "allowed")
        self.assertFalse(store.exists())
        self.assertFalse(prospective.parent.exists())

    def test_missing_store_and_missing_destination_suffixes_are_prospective_only(self):
        reference = self.provider / "new" / "private" / "provider.json"
        self.assertEqual(self.probe(reference)[0], "allowed")
        self.assertFalse((self.home / ".idarsi-test-runs").exists())
        self.assertFalse(reference.parent.exists())

    def test_multiple_missing_exclusion_components_remain_protected_without_creation(
        self,
    ):
        future_home = self.root / "future-home" / "child"
        self.account.pw_dir = str(future_home)
        self.assertEqual(self.probe()[0], "allowed")
        self.assertEqual(
            self.probe(future_home / ".idarsi-test-runs" / "key.json")[0], "refused"
        )
        self.assertFalse(future_home.parent.exists())

    def test_canonical_exclusion_roots_follow_aliases_and_parent_components(self):
        alias = self.root / "home-alias"
        alias.symlink_to(self.home, target_is_directory=True)
        self.account.pw_dir = str(alias)
        self.assertEqual(
            self.probe(self.home / ".idarsi-test-runs" / "key.json")[0], "refused"
        )
        self.account.pw_dir = "/" + str(self.home)
        self.assertEqual(
            self.probe(self.home / ".idarsi-test-runs" / "key.json")[0], "refused"
        )
        self.account.pw_dir = str(self.home / ".." / self.home.name)
        self.assertEqual(
            self.probe(self.home / ".idarsi-test-runs" / "key.json")[0], "refused"
        )
        helper_alias = self.root / "helper-alias"
        helper_alias.symlink_to(self.helper, target_is_directory=True)
        with patch.object(backends, "REPO", helper_alias):
            self.assertEqual(
                rhsm_provider.credential_preflight(
                    self.helper / "key.json",
                    helper_alias,
                    self.home / ".idarsi-test-runs",
                ),
                "refused",
            )

    def test_component_containment_is_not_a_string_prefix(self):
        sibling = self.root / (self.helper.name + "-sibling")
        sibling.mkdir(mode=0o700)
        self.assertEqual(self.probe(sibling / "provider.json")[0], "allowed")

    def test_candidate_aliases_traversal_and_root_refuse(self):
        child = self.provider / "child"
        child.mkdir(mode=0o700)
        for reference in (
            "/" + str(self.candidate),
            str(child / ".." / self.candidate.name),
            "relative.json",
            "/",
            "",
        ):
            status, lookup_count = self.probe(
                arguments=["--credential-file", reference]
            )
            self.assertEqual(status, "refused")
            self.assertEqual(lookup_count, 0)
        alias = self.root / "candidate-alias"
        alias.symlink_to(self.provider, target_is_directory=True)
        self.assertEqual(self.probe(alias / self.candidate.name)[0], "refused")

    def test_fifo_symlink_links_modes_and_foreign_uid_refuse_without_open(self):
        fifo = self.provider / "fifo"
        os.mkfifo(fifo, 0o600)
        self.assertEqual(self.probe(fifo)[0], "refused")
        alias = self.provider / "alias"
        alias.symlink_to(self.candidate)
        self.assertEqual(self.probe(alias)[0], "refused")
        alias.unlink()
        os.link(self.candidate, alias)
        self.assertEqual(self.probe()[0], "refused")
        alias.unlink()
        self.candidate.chmod(0o644)
        self.assertEqual(self.probe()[0], "refused")
        self.candidate.chmod(0o600)
        uid = os.getuid()
        with (
            patch.object(os, "getuid", return_value=uid + 1),
            patch.object(os, "geteuid", return_value=uid + 1),
        ):
            self.assertEqual(self.probe()[0], "refused")

    def test_uid_mismatch_refuses_before_account_lookup(self):
        with patch.object(os, "geteuid", return_value=os.getuid() + 1):
            self.assertEqual(self.probe(), ("refused", 0))

    def test_unsafe_ancestor_and_git_refuse(self):
        self.provider.chmod(0o777)
        self.assertEqual(self.probe()[0], "refused")
        self.provider.chmod(0o700)
        (self.provider / ".git").write_text("dummy marker")
        self.assertEqual(self.probe()[0], "refused")

    def test_inaccessible_loop_and_dangling_exclusion_fail_closed(self):
        with patch.object(Path, "resolve", side_effect=PermissionError(CANARY)):
            self.assertEqual(self.probe()[0], "unavailable")
        loop = self.root / "loop"
        loop.symlink_to(loop)
        self.account.pw_dir = str(loop)
        self.assertEqual(self.probe()[0], "unavailable")
        dangling = self.root / "dangling"
        dangling.symlink_to(self.root / "does-not-exist", target_is_directory=True)
        self.account.pw_dir = str(dangling)
        self.assertNotEqual(self.probe()[0], "allowed")
        with patch.object(os, "stat", side_effect=PermissionError(CANARY)):
            self.assertEqual(self.probe()[0], "unavailable")

    def test_inaccessible_candidate_is_not_a_prospective_missing_suffix(self):
        real_stat = os.stat

        def metadata(path, *args, **kwargs):
            if path == self.provider.name and kwargs.get("dir_fd") is not None:
                raise PermissionError(CANARY)
            return real_stat(path, *args, **kwargs)

        with patch.object(os, "stat", side_effect=metadata):
            self.assertEqual(self.probe()[0], "unavailable")

    def test_malformed_arguments_and_account_errors_have_only_fixed_json(self):
        for arguments in (
            [],
            ["--help"],
            ["--credential-file"],
            ["--role", CANARY],
            ["--credential-file", str(self.candidate), "--scenario", CANARY],
            ["--credential-file", CANARY],
            ["--credential-file=" + CANARY],
            ["--credential-file", str(self.candidate), "--credential-file", CANARY],
        ):
            self.assertEqual(self.probe(arguments=arguments), ("refused", 0))
        for option in (
            "--role",
            "--scenario",
            "--guest",
            "--backend",
            "--root",
            "--enabled",
        ):
            self.assertEqual(
                self.probe(
                    arguments=["--credential-file", str(self.candidate), option, CANARY]
                ),
                ("refused", 0),
            )
        self.assertEqual(
            self.probe(pwd_side_effect=RuntimeError(CANARY))[0], "unavailable"
        )

    def test_default_root_is_pure_passwd_authority_and_reused_by_store(self):
        with (
            patch.dict(os.environ, {"HOME": str(self.other_home)}, clear=True),
            patch.object(pwd, "getpwuid", return_value=self.account) as lookup,
        ):
            self.assertEqual(Store.default_root(), self.home / ".idarsi-test-runs")
            lookup.assert_called_once_with(os.getuid())
        expected = self.root / "private-store"
        with patch.object(Store, "default_root", return_value=expected) as default:
            with patch.object(
                state, "private_directory", return_value=expected
            ) as initialize:
                self.assertEqual(Store().root, expected)
            initialize.assert_called_once_with(expected)
            default.assert_called_once_with()
        expected.mkdir(mode=0o700)
        with patch.object(Store, "default_root", return_value=expected) as default:
            self.assertEqual(Store.open_existing().root, expected)
            default.assert_called_once_with()

    def test_bootstrap_object_unchanged_and_reason_vocabulary_extended(self):
        self.assertEqual(
            rhsm.CAPABILITY,
            {
                "protocol": "rhsm-bootstrap:v1",
                "credential_providers": ["private-file-v1"],
                "transport": "pinned-ssh-private-dbus-v1",
                "cleanup": "owned-consumer-v1",
            },
        )
        legacy_reasons = {
            "registration-uncertain",
            "transport-failed",
            "invalid-response",
            "identity-absent",
            "foreign-consumer",
            "guest-command",
            "unsupported-platform",
            "missing-prerequisites",
            "private-dbus-unavailable",
            "root-required",
            "invalid-request",
            "unregister-uncertain",
            "guest-operation-failed",
            "registration-intent",
            "provider-refused",
            "ownership-refused",
            "stopped",
            "pinned-transport-required",
            "content-unavailable",
        }
        command_reasons = {
            "guest-command-release-rpm-timeout",
            "guest-command-release-rpm-nonzero",
            "guest-command-release-rpm-output-limit",
            "guest-command-release-rpm-spawn",
            "guest-command-prerequisites-rpm-timeout",
            "guest-command-prerequisites-rpm-nonzero",
            "guest-command-prerequisites-rpm-output-limit",
            "guest-command-prerequisites-rpm-spawn",
            "guest-command-identity-timeout",
            "guest-command-identity-nonzero",
            "guest-command-identity-output-limit",
            "guest-command-identity-spawn",
            "guest-command-unregister-timeout",
            "guest-command-unregister-nonzero",
            "guest-command-unregister-output-limit",
            "guest-command-unregister-spawn",
            "guest-command-repos-enable-timeout",
            "guest-command-repos-enable-nonzero",
            "guest-command-repos-enable-output-limit",
            "guest-command-repos-enable-spawn",
            "guest-command-dnf-list-openssl-timeout",
            "guest-command-dnf-list-openssl-nonzero",
            "guest-command-dnf-list-openssl-output-limit",
            "guest-command-dnf-list-openssl-spawn",
            "guest-command-dnf-list-acl-timeout",
            "guest-command-dnf-list-acl-nonzero",
            "guest-command-dnf-list-acl-output-limit",
            "guest-command-dnf-list-acl-spawn",
        }
        self.assertEqual(len(legacy_reasons), 19)
        self.assertEqual(len(command_reasons), 28)
        report_reasons = {
            "guest-command-repos-enable-no-repositories",
            "guest-command-repos-enable-requested-repository-unavailable",
        }
        self.assertEqual(
            rhsm.REASONS, legacy_reasons | command_reasons | report_reasons
        )


if __name__ == "__main__":
    unittest.main()
