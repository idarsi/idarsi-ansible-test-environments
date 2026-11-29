"""Finite refusal wire protocol; synthetic exceptions, never native operations."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from isolated_runs import failed_create as recovery, failed_create_refusal as refusal
from isolated_runs.state import RunError

PRIVATE = "fixture-secret /private/fixture/path native-subprocess-payload"


class Unprintable(RunError):
    def __str__(self):
        raise AssertionError("must not stringify exception")

    def __repr__(self):
        raise AssertionError("must not repr exception")


class RefusalTests(unittest.TestCase):
    def test_exact_allowlisted_codes_and_context_have_fixed_wire_shape(self):
        for code in ("controller_namespace_unproven", "unsupported_controller_namespace", "failed_create_plan_changed"):
            output = io.StringIO()
            refusal.emit(Unprintable(code), "dry-run", output)
            self.assertEqual({
                "schema": refusal.SCHEMA, "code": code, "context": "dry-run",
            }, json.loads(output.getvalue()))
            self.assertLess(len(output.getvalue()), 512)

    def test_unknown_messages_native_payloads_and_paths_are_never_rendered(self):
        for error, expected in (
            (Unprintable(PRIVATE), "validation_refused"),
            (Unprintable("failed_create_" + PRIVATE), "validation_refused"),
            (OSError(13, PRIVATE, PRIVATE), "os_error"),
            (ValueError(PRIVATE), "unexpected_failure"),
            (KeyError(PRIVATE), "unexpected_failure"),
        ):
            with self.subTest(category=expected):
                output = io.StringIO()
                refusal.emit(error, PRIVATE, output)
                self.assertEqual({
                    "schema": refusal.SCHEMA, "code": expected, "context": "state-open",
                }, json.loads(output.getvalue()))
                self.assertNotIn(PRIVATE, output.getvalue())
                self.assertNotIn("Traceback", output.getvalue())

    def test_closed_diagnostic_sink_does_not_trigger_another_exception(self):
        output = io.StringIO()
        output.close()
        refusal.emit(Unprintable(PRIVATE), "worker", output)

    def test_cli_no_plan_passes_readonly_mode_and_emits_safe_namespace_reason(self):
        run_id = str(uuid.uuid4())
        store, output, errors = object(), io.StringIO(), io.StringIO()
        previous = os.umask(0o077)
        try:
            with patch.object(recovery.ExistingStore, "open_existing", return_value=store), patch.object(
                recovery, "dry_run", side_effect=Unprintable("controller_namespace_unproven"),
            ) as dry, patch.object(recovery, "apply") as apply, contextlib.redirect_stdout(
                output,
            ), contextlib.redirect_stderr(errors):
                result = recovery.main([run_id, "--dry-run", "--no-plan"])
        finally:
            os.umask(previous)
        self.assertEqual(1, result)
        self.assertEqual("", output.getvalue())
        self.assertEqual({
            "schema": refusal.SCHEMA, "code": "controller_namespace_unproven", "context": "dry-run",
        }, json.loads(errors.getvalue()))
        dry.assert_called_once_with(store, run_id, write_plan=False, use_namespace_witness=False)
        apply.assert_not_called()

    def test_no_plan_is_rejected_for_apply_before_opening_any_state(self):
        with patch.object(recovery.ExistingStore, "open_existing") as opening, contextlib.redirect_stderr(
            io.StringIO(),
        ), self.assertRaises(SystemExit) as stopped:
            recovery.main([str(uuid.uuid4()), "--apply", "--no-plan"])
        self.assertEqual(2, stopped.exception.code)
        opening.assert_not_called()

    def test_namespace_witness_requires_explicit_cli_option(self):
        run_id, store = str(uuid.uuid4()), object()
        previous = os.umask(0o077)
        try:
            with patch.object(recovery.ExistingStore, "open_existing", return_value=store), patch.object(
                recovery, "dry_run", return_value={"read_only": True},
            ) as dry, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(0, recovery.main([run_id, "--dry-run", "--no-plan", "--namespace-witness"]))
        finally:
            os.umask(previous)
        dry.assert_called_once_with(store, run_id, write_plan=False, use_namespace_witness=True)


if __name__ == "__main__":
    unittest.main()
