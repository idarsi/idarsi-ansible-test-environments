"""Synthetic, guest-local native reports; no executable, SSH or credentials."""

import contextlib
import io
import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import rhsm_guest

REPOS = (
    "rhel-10-for-x86_64-baseos-rpms",
    "rhel-10-for-x86_64-appstream-rpms",
)
NO_REPOS = b"This system has no repositories available through subscriptions.\n"
CANARY = b"DUMMY-NATIVE-SECRET https://example.invalid/?token=DUMMY-TOKEN"


def unavailable(repo):
    return (
        "Error: '" + repo + "' does not match a valid repository ID. "
        'Use "subscription-manager repos --list" to see valid repositories.\n'
    ).encode()


class NativeReportTests(unittest.TestCase):
    def test_exact_reports_unknown_and_ambiguous_are_conservative(self):
        success = (
            "Repository '" + REPOS[1] + "' is enabled for this system.\n"
        ).encode()
        for stdout, stderr, expected in (
            (NO_REPOS, b"", "no-repositories"),
            (b"", NO_REPOS, "no-repositories"),
            (unavailable(REPOS[0]), b"", "requested-repository-unavailable"),
            (b"", unavailable(REPOS[1]), "requested-repository-unavailable"),
            (unavailable(REPOS[0]), success, "requested-repository-unavailable"),
            (
                unavailable(REPOS[0]),
                unavailable(REPOS[1]),
                "requested-repository-unavailable",
            ),
            (NO_REPOS, unavailable(REPOS[0]), "nonzero"),
            (NO_REPOS, success, "nonzero"),
            (b"", b"", "nonzero"),
            (b"no repositories available", b"", "nonzero"),
            (b"Repositories disabled by configuration.\n", b"", "nonzero"),
            (NO_REPOS, CANARY, "nonzero"),
            (CANARY, NO_REPOS, "nonzero"),
            (NO_REPOS, b"\xff", "nonzero"),
            (unavailable("rhel-9-for-x86_64-baseos-rpms"), b"", "nonzero"),
            (unavailable("arbitrary-private-repo"), b"", "nonzero"),
            (b"prefix " + NO_REPOS, b"", "nonzero"),
            (NO_REPOS.rstrip() + b" suffix\n", b"", "nonzero"),
        ):
            with self.subTest(stdout=stdout, stderr=stderr):
                self.assertEqual(
                    rhsm_guest.repos_failure(stdout, stderr, REPOS), expected
                )

    def native(self, blocks, *, code=1, timeout=False, command="repos-enable"):
        child = Mock()
        child.stdout.fileno.return_value = 101
        child.stderr.fileno.return_value = 102
        child.poll.return_value = None
        child.wait.return_value = code
        blocks = [(getattr(child, stream), block) for stream, block in blocks]
        buffers = {}
        selector = Mock()
        selector.get_map.side_effect = [True, False]

        def register(stream, events, buffer):
            buffers[stream] = buffer

        def ready(wait):
            return [
                (types.SimpleNamespace(fileobj=stream, data=buffers[stream]), 1)
                for stream, _ in blocks
            ]

        selector.register.side_effect = register
        selector.select.side_effect = ready
        source = types.SimpleNamespace(buffer=io.BytesIO(b"{}"))

        def execute(request):
            rhsm_guest.run(["dummy"], command=command, requested_repos=REPOS)
            return {"status": "ready"}

        with (
            patch.object(rhsm_guest.sys, "stdin", source),
            patch.object(
                rhsm_guest,
                "execute",
                side_effect=execute,
            ),
            patch.object(rhsm_guest.subprocess, "Popen", return_value=child),
            patch.object(rhsm_guest.selectors, "DefaultSelector") as factory,
            patch.object(rhsm_guest.os, "set_blocking"),
            patch.object(
                rhsm_guest.os, "read", side_effect=[block for _, block in blocks]
            ),
            patch.object(
                rhsm_guest.time,
                "monotonic",
                side_effect=[0, 41] if timeout else [0, 0, 0],
            ),
            contextlib.redirect_stdout(io.StringIO()) as output,
            contextlib.redirect_stderr(io.StringIO()) as errors,
        ):
            factory.return_value.__enter__.return_value = selector
            self.assertEqual(rhsm_guest.main(), 0)
        child.kill.assert_called_once()
        child.wait.assert_called()
        child.stdout.close.assert_called_once()
        if command == "repos-enable":
            child.stderr.close.assert_called_once()
            self.assertEqual(set(buffers), {child.stdout, child.stderr})
        self.assertEqual(errors.getvalue(), "")
        self.assertNotIn(CANARY.decode(), output.getvalue())
        return json.loads(output.getvalue())

    def test_nonzero_only_and_both_streams_are_private(self):
        for stdout, stderr, code, command, expected in (
            (NO_REPOS, b"", 1, "repos-enable", "no-repositories"),
            (
                b"",
                unavailable(REPOS[0]),
                1,
                "repos-enable",
                "requested-repository-unavailable",
            ),
            (CANARY, CANARY, 1, "repos-enable", "nonzero"),
            (NO_REPOS, CANARY, 1, "repos-enable", "nonzero"),
            (CANARY, NO_REPOS, 1, "repos-enable", "nonzero"),
            (NO_REPOS, b"", 1, "identity", "nonzero"),
        ):
            with self.subTest(command=command, expected=expected):
                result = self.native(
                    [("stdout", stdout), ("stderr", stderr)]
                    if command == "repos-enable"
                    else [("stdout", stdout)],
                    code=code,
                    command=command,
                )
                self.assertEqual(
                    result,
                    {
                        "status": "error",
                        "reason": "guest-command-" + command + "-" + expected,
                    },
                )
        self.assertEqual(
            self.native([("stdout", NO_REPOS), ("stderr", b"")], code=0),
            {"status": "ready"},
        )

    def test_simultaneously_ready_streams_share_limit_and_timeout_reaps(self):
        for count, expected in ((8, "nonzero"), (9, "output-limit")):
            result = self.native(
                [
                    ("stdout" if index % 2 else "stderr", CANARY.ljust(8192, b"x"))
                    for index in range(count)
                ]
            )
            self.assertEqual(result["reason"], "guest-command-repos-enable-" + expected)
        self.assertEqual(
            self.native([("stdout", CANARY), ("stderr", CANARY)], timeout=True),
            {"status": "error", "reason": "guest-command-repos-enable-timeout"},
        )
        self.assertEqual(
            self.native(
                [("stdout", NO_REPOS)] + [("stderr", CANARY.ljust(8192, b"x"))] * 8
            ),
            {"status": "error", "reason": "guest-command-repos-enable-output-limit"},
        )

    def test_real_anonymous_pipes_are_drained_and_closed_without_native_process(self):
        child = Mock()
        child.wait.return_value = 1
        child.poll.return_value = None
        for name in ("stdout", "stderr"):
            source, sink = os.pipe()
            stream = os.fdopen(source, "rb", buffering=0)
            self.addCleanup(stream.close)
            setattr(child, name, stream)
            with os.fdopen(sink, "wb", buffering=0) as writer:
                # Both pipes are readable before run, with no writer left open.
                writer.write(CANARY.ljust(4096, b"x"))
        with (
            patch.object(rhsm_guest.subprocess, "Popen", return_value=child),
            self.assertRaisesRegex(
                rhsm_guest.Refused, "^guest-command-repos-enable-nonzero$"
            ),
        ):
            rhsm_guest.run(["dummy"], command="repos-enable", requested_repos=REPOS)
        child.kill.assert_called_once()
        child.wait.assert_called()
        self.assertTrue(child.stdout.closed)
        self.assertTrue(child.stderr.closed)


if __name__ == "__main__":
    unittest.main()
