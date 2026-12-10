"""Pure containment checks: every process, clock and worker is synthetic."""

import ast
import contextlib
import errno
import gc
import hashlib
import os
import signal
import sys
import tempfile
import unittest
import warnings
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import fixture_image_consumer_child as helper
import test_isolated_image_import as image_fixtures


def complete_capture(mode="functional"):
    return {
        "warnings": 0,
        "unraisables": 0,
        "denials": 0,
        "thread_attempts": 0 if mode == "import-only" else 2,
        "thread_started": 0 if mode == "import-only" else 2,
        "thread_alive": 0,
        "capture_complete": True,
    }


def capture_context(stack, *, fake_threads=False):
    """Restore child-only hooks in pure tests; never install a live audit hook."""
    hooks = []
    stack.enter_context(patch.object(helper, "_ACTIVE_CAPTURE", None))
    for owner, name in (
        (warnings, "showwarning"),
        (warnings, "_showwarnmsg_impl"),
        (sys, "unraisablehook"),
        (helper._thread, "start_new_thread"),
    ):
        stack.enter_context(patch.object(owner, name, getattr(owner, name)))
    stack.enter_context(patch.object(warnings, "filters", list(warnings.filters)))
    if hasattr(helper.threading, "_start_new_thread"):
        stack.enter_context(
            patch.object(
                helper.threading,
                "_start_new_thread",
                helper.threading._start_new_thread,
            )
        )
    if fake_threads:

        def low(*args, **kwargs):
            return 12345  # No target is executed and no thread is created.

        class FakeThread:
            def __init__(self):
                self.ident = None

            def start(self):
                self.ident = helper.threading._start_new_thread(lambda: None, ())

            def join(self, timeout=None):
                pass

            def is_alive(self):
                return False

        stack.enter_context(patch.object(helper.threading, "Thread", FakeThread))
        stack.enter_context(patch.object(helper._thread, "start_new_thread", low))
        stack.enter_context(patch.object(helper.threading, "_start_new_thread", low))
    stack.enter_context(
        patch.object(helper.threading.Thread, "start", helper.threading.Thread.start)
    )
    stack.enter_context(patch.object(sys, "addaudithook", side_effect=hooks.append))

    def audit(event, *args):
        for hook in hooks:
            hook(event, args)

    stack.enter_context(patch.object(sys, "audit", audit))
    return hooks


class Clock:
    def __init__(self):
        self.now = 0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += max(1, seconds)  # Simulated scheduling delay, never real sleep.


class Handle:
    pid = 4242
    returncode = None

    def forbidden(self, *args, **kwargs):
        raise AssertionError("Popen methods are not raw-status authority")

    wait = poll = send_signal = terminate = kill = forbidden


class PureFixtureTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.clock = Clock()
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(helper, "_ACTIVE_CAPTURE", None))
        self.stack.enter_context(
            patch.object(helper.time, "monotonic", self.clock.monotonic)
        )
        self.stack.enter_context(patch.object(helper.time, "sleep", self.clock.sleep))
        self.stack.enter_context(
            patch.object(helper.signal, "pthread_sigmask", return_value=set())
        )
        self.handle = Handle()
        self.owner = helper._OwnedChild(self.handle)
        self.kills = []
        self.stack.enter_context(
            patch.object(
                helper.os, "kill", side_effect=lambda *args: self.kills.append(args)
            )
        )
        self.wait = self.stack.enter_context(
            patch.object(helper.os, "waitpid", return_value=(0, 0))
        )

    def test_raw_status_only_zero_exit_and_signal_status_are_authoritative(self):
        for raw, code in ((0, 0), (7 << 8, 7), (int(signal.SIGTERM), -signal.SIGTERM)):
            with self.subTest(raw=raw):
                handle = Handle()
                owner = helper._OwnedChild(handle)
                self.wait.return_value = (handle.pid, raw)
                self.assertTrue(owner.wait_until(5))
                self.assertEqual(helper.REAPED, owner.state)
                self.assertEqual(raw, owner.raw_status)
                self.assertEqual(code, handle.returncode)
                owner.close()
        self.assertEqual([], self.kills)

    def test_echild_unknown_error_and_unexpected_status_never_signal_or_fabricate_zero(
        self,
    ):
        for outcome in (
            ChildProcessError(errno.ECHILD, "synthetic"),
            OSError(errno.EINVAL, "synthetic"),
            (9999, 0),
            (self.handle.pid, 0x7F),
            (self.handle.pid, True),
        ):
            with self.subTest(outcome=type(outcome).__name__):
                owner = helper._OwnedChild(Handle())
                self.wait.side_effect = (
                    outcome if isinstance(outcome, BaseException) else None
                )
                self.wait.return_value = outcome
                self.assertFalse(owner.wait_until(5))
                owner.close()
                self.assertEqual(helper.UNCERTAIN, owner.state)
                self.assertIsNone(owner.handle.returncode)
                self.assertIsNone(owner.raw_status)
        self.assertEqual([], self.kills)

    def test_eintr_and_sleeps_keep_the_same_deadline(self):
        self.wait.side_effect = InterruptedError
        self.assertFalse(self.owner.wait_until(3))
        self.assertEqual(3, self.clock.now)
        self.assertTrue(all(0 <= seconds <= 0.01 for seconds in self.clock.sleeps))
        self.assertEqual(helper.OWNED_UNREAPED, self.owner.state)

    def test_esrch_requires_positive_wait_not_reaping_exception(self):
        for outcome, state in (
            ((self.handle.pid, 0), helper.REAPED),
            (ChildProcessError(), helper.UNCERTAIN),
        ):
            with self.subTest(state=state):
                owner = helper._OwnedChild(Handle())
                self.wait.side_effect = (
                    outcome if isinstance(outcome, BaseException) else None
                )
                self.wait.return_value = outcome
                with patch.object(helper.os, "kill", side_effect=ProcessLookupError):
                    owner.close()
                self.assertEqual(state, owner.state)
                self.assertEqual(
                    0 if state == helper.REAPED else None, owner.handle.returncode
                )

    def test_cancel_after_raw_reap_records_status_before_mask_restore(self):
        cancellation = KeyboardInterrupt()
        self.wait.return_value = (self.handle.pid, 0)

        def mask(action, signals):
            if action == signal.SIG_SETMASK:
                self.assertEqual(helper.REAPED, self.owner.state)
                self.assertEqual(0, self.handle.returncode)
                raise cancellation
            return set()

        with (
            patch.object(helper.signal, "pthread_sigmask", side_effect=mask),
            self.assertRaises(KeyboardInterrupt) as caught,
        ):
            self.owner.wait_until(5)
        self.assertIs(cancellation, caught.exception)
        self.owner.close()
        self.assertEqual([], self.kills)

    def test_cancel_after_kill_and_repeated_cancellation_do_not_restart_budgets(self):
        cancellation = KeyboardInterrupt()

        def mask(action, signals):
            if action == signal.SIG_SETMASK:
                self.clock.now += 1
                raise cancellation
            return set()

        with (
            patch.object(helper.signal, "pthread_sigmask", side_effect=mask),
            patch.object(self.owner, "wait_until", wraps=self.owner.wait_until) as wait,
        ):
            self.owner.close()
        self.assertEqual(
            [(self.handle.pid, signal.SIGTERM), (self.handle.pid, signal.SIGKILL)],
            self.kills,
        )
        self.assertEqual([2, 4], [call.args[0] for call in wait.call_args_list])
        # Final mask restoration delivers after both original budgets.
        self.assertEqual(5, self.clock.now)
        self.assertIs(cancellation, self.owner.cancel)
        self.assertEqual(helper.OWNED_UNREAPED, self.owner.state)
        self.assertIsNone(self.handle.returncode)

    def test_close_cancellation_during_first_and_second_deadline_initialization(self):
        for phase in (0, 1):
            with self.subTest(phase=phase):
                self.clock.now = 0
                self.kills.clear()
                owner = helper._OwnedChild(Handle())
                cancellation = KeyboardInterrupt()
                state = {"pending": 2, "blocked": set()}
                observed = []

                def mask(action, signals, state=state):
                    previous = state["blocked"].copy()
                    if action == signal.SIG_BLOCK:
                        state["blocked"] |= signals
                    else:
                        state["blocked"] = set(signals)
                    return previous

                def clock(
                    owner=owner, phase=phase, state=state, cancellation=cancellation
                ):
                    if sys._getframe(1).f_code.co_name == "close":
                        self.assertIn(signal.SIGINT, state["blocked"])
                        if len(owner.signals) == phase and state["pending"]:
                            state["pending"] -= 1
                            raise cancellation
                    return self.clock.now

                original_wait = owner.wait_until

                def wait(
                    deadline,
                    *,
                    closing=False,
                    observed=observed,
                    original_wait=original_wait,
                ):
                    observed.append(deadline)
                    return original_wait(deadline, closing=closing)

                self.wait.side_effect = lambda *args, owner=owner: (
                    (owner.pid, 0) if len(owner.signals) == 2 else (0, 0)
                )
                with (
                    patch.object(helper.signal, "pthread_sigmask", side_effect=mask),
                    patch.object(helper.time, "monotonic", clock),
                    patch.object(owner, "wait_until", side_effect=wait),
                ):
                    owner.close()
                self.assertEqual([2, 4], observed)
                self.assertEqual(0, state["pending"])
                self.assertEqual(helper.REAPED, owner.state)
                self.assertEqual(0, owner.raw_status)
                self.assertEqual(0, owner.handle.returncode)
                self.assertIs(cancellation, owner.cancel)
                self.assertEqual(
                    [(owner.pid, signal.SIGTERM), (owner.pid, signal.SIGKILL)],
                    self.kills,
                )
                self.assertEqual(set(), state["blocked"])

    def test_close_between_phase_cancellation_does_not_repeat_signal_or_budget(self):
        cancellation = KeyboardInterrupt()
        original_wait = self.owner.wait_until
        observed = []
        interrupted = False

        def wait(deadline, *, closing=False):
            nonlocal interrupted
            observed.append(deadline)
            result = original_wait(deadline, closing=closing)
            if not interrupted and len(self.owner.signals) == 1:
                interrupted = True
                raise cancellation  # TERM wait finished, before phase advancement.
            return result

        self.wait.side_effect = lambda *args: (
            (self.owner.pid, 0) if len(self.owner.signals) == 2 else (0, 0)
        )
        with patch.object(self.owner, "wait_until", side_effect=wait):
            self.owner.close()
        self.assertEqual([2, 2, 4], observed)
        self.assertEqual(
            [(self.owner.pid, signal.SIGTERM), (self.owner.pid, signal.SIGKILL)],
            self.kills,
        )
        self.assertEqual(helper.REAPED, self.owner.state)
        self.assertEqual(0, self.handle.returncode)
        self.assertIs(cancellation, self.owner.cancel)

    def test_close_outer_mask_restore_cancellation_is_after_actual_closure(self):
        cancellation = KeyboardInterrupt()
        blocked = set()
        self.wait.return_value = (self.owner.pid, 0)

        def mask(action, signals):
            nonlocal blocked
            previous = blocked.copy()
            blocked = blocked | signals if action == signal.SIG_BLOCK else set(signals)
            if action == signal.SIG_SETMASK and not blocked:
                self.assertEqual(helper.REAPED, self.owner.state)
                self.assertEqual(0, self.owner.raw_status)
                raise cancellation
            return previous

        with patch.object(helper.signal, "pthread_sigmask", side_effect=mask):
            self.owner.close()
        self.assertIs(cancellation, self.owner.cancel)
        self.assertEqual([(self.owner.pid, signal.SIGTERM)], self.kills)
        self.assertEqual(0, self.handle.returncode)

    def acquisition_mask(self, site, entry=()):
        """Model the C API applying its mask before raising, without OS signals."""
        state = {
            "blocked": set(entry),
            "queries": 2,
            "blocks": 3,
            "restores": 0,
            "first": KeyboardInterrupt("synthetic query interruption"),
            "applied": KeyboardInterrupt("synthetic post-application interruption"),
        }

        def mask(action, signals):
            previous = state["blocked"].copy()
            caller = sys._getframe(1).f_code.co_name
            actual_site = (
                sys._getframe(2).f_code.co_name if caller == "_block_sigint" else caller
            )
            if action == signal.SIG_BLOCK:
                state["blocked"] |= signals
                if actual_site == site:
                    if not signals and state["queries"]:
                        state["queries"] -= 1
                        self.assertEqual(previous, state["blocked"])
                        raise state["first"]
                    if signals and state["blocks"]:
                        state["blocks"] -= 1
                        self.assertIn(signal.SIGINT, state["blocked"])
                        raise state["applied"]
            else:
                state["blocked"] = set(signals)
                if state["restores"]:
                    state["restores"] -= 1
                    raise state["applied"]
            return previous

        return state, mask

    def test_apply_then_interrupt_acquisition_preserves_close_send_wait_entry_masks(
        self,
    ):
        for site in ("close", "send", "wait_until"):
            for entry in (set(), {signal.SIGINT, signal.SIGTERM}):
                with self.subTest(site=site, entry=entry):
                    self.clock.now = 0
                    self.kills.clear()
                    owner = helper._OwnedChild(Handle())
                    state, mask = self.acquisition_mask(site, entry)
                    self.wait.side_effect = lambda *args, owner=owner: (
                        (owner.pid, 0) if len(owner.signals) == 2 else (0, 0)
                    )
                    with (
                        patch.object(helper.signal, "pthread_sigmask", mask),
                        patch.object(
                            owner, "wait_until", wraps=owner.wait_until
                        ) as wait,
                    ):
                        owner.close()
                    self.assertEqual(entry, state["blocked"])
                    self.assertEqual(0, state["queries"])
                    self.assertEqual(0, state["blocks"])
                    self.assertEqual(
                        [2, 4], [call.args[0] for call in wait.call_args_list]
                    )
                    self.assertEqual(
                        [(owner.pid, signal.SIGTERM), (owner.pid, signal.SIGKILL)],
                        self.kills,
                    )
                    self.assertEqual(helper.REAPED, owner.state)
                    self.assertEqual(0, owner.raw_status)
                    self.assertEqual(0, owner.handle.returncode)
                    self.assertIs(state["first"], owner.cancel)

    def test_nonclosing_wait_restores_pinned_mask_before_rethrow_after_actual_reap(
        self,
    ):
        state, mask = self.acquisition_mask("wait_until")
        self.wait.return_value = (self.owner.pid, 0)
        with (
            patch.object(helper.signal, "pthread_sigmask", mask),
            self.assertRaises(KeyboardInterrupt) as caught,
        ):
            self.owner.wait_until(5)
        self.assertIs(state["first"], caught.exception)
        self.assertIs(state["first"], self.owner.cancel)
        self.assertEqual(set(), state["blocked"])
        self.assertEqual(helper.REAPED, self.owner.state)
        self.assertEqual(0, self.owner.raw_status)
        self.assertEqual(0, self.handle.returncode)
        self.assertEqual([], self.kills)
        self.wait.assert_called_once_with(self.owner.pid, os.WNOHANG)

    def test_direct_send_restores_pinned_unblocked_mask_after_acquisition_interrupts(
        self,
    ):
        state, mask = self.acquisition_mask("send")
        with patch.object(helper.signal, "pthread_sigmask", mask):
            self.owner.send(signal.SIGTERM)
        self.assertEqual(set(), state["blocked"])
        self.assertEqual([(self.owner.pid, signal.SIGTERM)], self.kills)
        self.assertIs(state["first"], self.owner.cancel)
        self.assertEqual(helper.OWNED_UNREAPED, self.owner.state)
        self.wait.assert_not_called()  # A signal is still not closure authority.

    def test_launch_acquisition_interrupt_aborts_before_popen_and_restores_entry_mask(
        self,
    ):
        state, mask = self.acquisition_mask("_run_fixture")
        state["restores"] = 1  # Restoration may also apply then deliver pending SIGINT.
        error, _, roots, launches = self.parent_run(mask=mask)
        self.assertIs(state["first"], error)
        self.assertEqual(set(), state["blocked"])
        self.assertEqual(0, state["restores"])
        self.assertEqual([], launches)
        self.assertEqual([], self.kills)
        self.wait.assert_not_called()
        self.assertTrue(all(not root.exists() for root in roots))

    def test_unexpected_kill_error_is_not_closure_but_later_wait_can_prove_it(self):
        self.wait.return_value = (self.handle.pid, int(signal.SIGKILL))
        with patch.object(helper.os, "kill", side_effect=PermissionError):
            self.owner.close()
        self.assertEqual(helper.REAPED, self.owner.state)
        self.assertEqual(-signal.SIGKILL, self.handle.returncode)

    def parent_run(
        self,
        *,
        status="passed",
        wait=None,
        mask=None,
        launch_error=None,
        launch_seconds=0,
        cleanup_error=False,
    ):
        """Real owned tiny directories/records; Popen/waitpid/kill are always fake."""
        cases, roots, launches = [], [], []
        private_envelope = helper._private_envelope

        def private(case):
            root = private_envelope(case)
            cases.append(case)
            roots.append(root)
            if cleanup_error:
                case.addCleanup(
                    Mock(side_effect=RuntimeError("synthetic cleanup error"))
                )
            return root

        def popen(argv, **kwargs):
            self.assertEqual(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    "-B",
                    str(Path(helper.__file__).resolve()),
                    "--fixture-envelopes",
                    *argv[-2:],
                ],
                argv,
            )
            private, data = map(Path, argv[-2:])
            roots.append(data)
            self.assertEqual(private, kwargs["cwd"])
            self.assertEqual(helper._environment(private, data), kwargs["env"])
            self.assertEqual(
                {"cwd", "env", "stdin", "stdout", "stderr", "close_fds"}, set(kwargs)
            )
            for name in ("stdin", "stdout", "stderr"):
                self.assertEqual(helper.subprocess.DEVNULL, kwargs[name])
            self.assertTrue(kwargs["close_fds"])
            self.assertEqual(0o700, private.stat().st_mode & 0o777)
            self.assertEqual(0o755, data.stat().st_mode & 0o777)
            self.assertNotIn(private, data.parents)
            self.assertNotIn(data, private.parents)
            record = helper._read_record(private, "launch.json", helper.RECORD_LIMIT)
            if status is not None:
                helper._write_report(
                    private,
                    record["token"],
                    record["mode"],
                    status,
                    complete_capture(record["mode"]),
                )
            launches.append(record)
            if launch_error is not None:
                raise launch_error
            self.clock.now += launch_seconds
            return self.handle

        self.wait.side_effect = wait
        self.wait.return_value = (self.handle.pid, 0)
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                patch.object(helper, "_private_envelope", side_effect=private)
            )
            stack.enter_context(
                patch.object(helper.subprocess, "Popen", side_effect=popen)
            )
            if mask is not None:
                stack.enter_context(
                    patch.object(helper.signal, "pthread_sigmask", mask)
                )
            try:
                helper.run_owned_fixture(
                    hashlib.sha256(Path(helper.__file__).read_bytes()).hexdigest()
                )
            except BaseException as error:  # noqa: BLE001 -- tests must inspect preserved cancellations
                return error, cases, roots, launches
        return None, cases, roots, launches

    def clean_retained_fake_roots(self, cases):
        # No child ever existed. Only these test-owned fake-process envelopes.
        for case in cases:
            self.assertTrue(case.doCleanups())
        helper._RETAINED_HANDLES.clear()

    def test_parent_requires_raw_zero_and_matching_success_report_then_cleans(self):
        for status, raw in (
            ("passed", 0),
            ("exception", 0),
            ("passed", int(signal.SIGTERM)),
            (None, 0),
        ):
            with self.subTest(status=status, raw=raw):
                self.handle = Handle()
                error, cases, roots, launches = self.parent_run(
                    status=status, wait=lambda *args, raw=raw: (self.handle.pid, raw)
                )
                try:
                    self.assertEqual(status == "passed" and raw == 0, error is None)
                    self.assertTrue(all(not root.exists() for root in roots))
                    self.assertEqual(1, len(launches))
                    self.assertEqual(
                        os.waitstatus_to_exitcode(raw), self.handle.returncode
                    )
                    self.assertEqual([], self.kills)
                finally:
                    self.clean_retained_fake_roots(cases)

    def test_parent_echild_retains_both_roots_without_signalling_or_synthetic_returncode(
        self,
    ):
        error, cases, roots, _ = self.parent_run(wait=ChildProcessError())
        try:
            self.assertIsInstance(error, AssertionError)
            self.assertIn("retained", str(error))
            self.assertTrue(all(root.is_dir() for root in roots))
            gc.collect()
            self.assertTrue(all(root.is_dir() for root in roots))
            self.assertEqual([], self.kills)
            self.assertIsNone(self.handle.returncode)
        finally:
            self.clean_retained_fake_roots(cases)
        self.assertTrue(all(not root.exists() for root in roots))

    def test_parent_timeout_is_failure_even_if_cleanup_collects_raw_zero(self):
        def wait(*args):
            return (self.handle.pid, 0) if self.kills else (0, 0)

        error, _, roots, _ = self.parent_run(wait=wait)
        self.assertIsInstance(error, AssertionError)
        self.assertEqual([(self.handle.pid, signal.SIGTERM)], self.kills)
        self.assertEqual(0, self.handle.returncode)
        self.assertTrue(all(not root.exists() for root in roots))
        self.assertEqual(60, self.clock.now)

    def test_parent_launch_mask_restore_cancellation_owns_handle_before_cleanup(self):
        cancellation = KeyboardInterrupt()
        restored = False

        def mask(action, signals):
            nonlocal restored
            if action == signal.SIG_SETMASK and not restored:
                restored = True
                raise cancellation
            return set()

        error, _, roots, _ = self.parent_run(mask=mask)
        self.assertIs(cancellation, error)
        self.assertEqual([(self.handle.pid, signal.SIGTERM)], self.kills)
        self.assertEqual(0, self.handle.returncode)
        self.assertTrue(all(not root.exists() for root in roots))

    def test_deadline_begins_at_popen_return_not_startup_or_mask_restore(self):
        restored = False

        def mask(action, signals):
            nonlocal restored
            if action == signal.SIG_SETMASK and not restored:
                restored = True
                self.clock.now += 3
            return set()

        def wait(*args):
            return (self.handle.pid, 0) if self.kills else (0, 0)

        error, _, roots, _ = self.parent_run(wait=wait, mask=mask, launch_seconds=250)
        self.assertIsInstance(error, AssertionError)
        self.assertEqual(310, self.clock.now)
        self.assertTrue(all(not root.exists() for root in roots))

    def test_cleanup_failure_visible_and_does_not_replace_cancellation(self):
        for cancel in (False, True):
            with self.subTest(cancel=cancel):
                self.handle = Handle()
                cancellation = KeyboardInterrupt()
                restored = False

                def mask(action, signals, cancellation=cancellation, cancel=cancel):
                    nonlocal restored
                    if cancel and action == signal.SIG_SETMASK and not restored:
                        restored = True
                        raise cancellation
                    return set()

                error, _, roots, _ = self.parent_run(mask=mask, cleanup_error=True)
                if cancel:
                    self.assertIs(cancellation, error)
                    self.assertIsInstance(error.__cause__, AssertionError)
                else:
                    self.assertIsInstance(error, AssertionError)
                    self.assertIn("cleanup failed", str(error))
                self.assertTrue(all(not root.exists() for root in roots))

    def test_launch_failure_before_handle_still_cleans_own_envelopes(self):
        error, _, roots, _ = self.parent_run(
            launch_error=OSError("synthetic spawn refusal")
        )
        self.assertIsInstance(error, OSError)
        self.assertEqual([], self.kills)
        self.assertTrue(all(not root.exists() for root in roots))

    def test_preconditions_and_hash_refuse_before_allocation(self):
        for defect in ("thread", "platform", "sigchld", "sigint", "blocked", "hash"):
            with self.subTest(defect=defect), contextlib.ExitStack() as stack:
                allocate = stack.enter_context(patch.object(helper.tempfile, "mkdtemp"))
                if defect == "thread":
                    stack.enter_context(
                        patch.object(
                            helper.threading, "current_thread", return_value=object()
                        )
                    )
                elif defect == "platform":
                    stack.enter_context(patch.object(helper.sys, "platform", "darwin"))
                elif defect in ("sigchld", "sigint"):
                    bad = signal.SIGCHLD if defect == "sigchld" else signal.SIGINT
                    original = signal.getsignal
                    stack.enter_context(
                        patch.object(
                            helper.signal,
                            "getsignal",
                            side_effect=lambda signum, bad=bad, original=original: (
                                signal.SIG_IGN if signum == bad else original(signum)
                            ),
                        )
                    )
                elif defect == "blocked":
                    stack.enter_context(
                        patch.object(
                            helper.signal,
                            "pthread_sigmask",
                            return_value={signal.SIGTERM},
                        )
                    )
                with self.assertRaises((RuntimeError, AssertionError)):
                    helper.run_owned_fixture("0" * 64)
                allocate.assert_not_called()

    def test_report_rejects_bad_type_mode_symlink_size_token_and_duplicate_keys(self):
        token = "1" * 32
        for defect in (
            "mode",
            "symlink",
            "size",
            "token",
            "version",
            "duplicate",
            "list",
            "fifo",
        ):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                helper._write_report(
                    root, token, "functional", "passed", complete_capture()
                )
                report = root / "result.json"
                if defect == "mode":
                    report.chmod(0o644)
                elif defect == "symlink":
                    report.rename(root / "saved")
                    report.symlink_to(root / "saved")
                elif defect == "size":
                    report.write_bytes(b"x" * (helper.REPORT_LIMIT + 1))
                elif defect == "token":
                    report.write_bytes(
                        helper._encoded(
                            {"version": 1, "token": "0" * 32, "status": "passed"}
                        )
                    )
                elif defect == "version":
                    report.write_bytes(
                        helper._encoded(
                            {"version": True, "token": token, "status": "passed"}
                        )
                    )
                elif defect == "duplicate":
                    report.write_bytes(b'{"version":1,"version":1}')
                elif defect == "list":
                    report.write_bytes(b"[]")
                elif defect == "fifo":
                    report.unlink()
                    os.mkfifo(report, 0o600)
                with self.assertRaises((OSError, ValueError)):
                    helper._read_report(root, token, "functional")

    def test_private_envelope_replacement_is_not_removed_even_after_gc(self):
        case = unittest.TestCase()
        self.addCleanup(case.doCleanups)
        root = helper._private_envelope(case)
        saved = root.with_name(root.name + "-original")
        root.rename(saved)
        root.mkdir(mode=0o700)
        marker = root / "dummy"
        marker.write_bytes(b"synthetic replacement only")
        cleanup, args, kwargs = case._cleanups[-1]
        try:
            with self.assertRaisesRegex(RuntimeError, "replaced"):
                cleanup(*args, **kwargs)
            gc.collect()
            self.assertEqual(b"synthetic replacement only", marker.read_bytes())
        finally:
            marker.unlink()
            root.rmdir()
            saved.rename(root)
            self.assertTrue(case.doCleanups())

    def test_source_manifest_fixed_closure_no_allocator_conversion_or_circular_pin(
        self,
    ):
        manifest = helper._source_manifest()
        self.assertEqual(set(helper.PROJECT_FILES), set(manifest))
        self.assertNotIn("tests/fixture_allocator.py", manifest)
        self.assertEqual(
            hashlib.sha256(Path(helper.__file__).read_bytes()).hexdigest(),
            image_fixtures.CONSUMER_HELPER_SHA256,
        )
        source = Path(helper.__file__).read_text()
        self.assertNotIn(manifest["tests/test_isolated_image_import.py"], source)
        tree = ast.parse(source)
        prohibited = {"wait", "poll", "send_signal", "terminate", "kill"}
        self.assertFalse(
            any(
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr in {"handle", "child"}
                and node.func.attr in prohibited
                for node in ast.walk(tree)
            )
        )

    def test_dependency_roots_deduplicate_canonical_lib64_aliases(self):
        real = self.root / "lib"
        real.mkdir(mode=0o700)
        alias = self.root / "lib64"
        alias.symlink_to(real, target_is_directory=True)
        with patch.object(
            helper.sysconfig, "get_path", side_effect=[str(real), str(alias)]
        ):
            roots = helper._dependency_roots()
        self.assertEqual(
            [{"path": str(real), "identity": helper._directory(real)}], roots
        )

    def test_bootstrap_refuses_manifest_mismatch_and_conflicting_cached_modules(self):
        record = {
            "version": 1,
            "private": [],
            "data": [],
            "sources": helper._source_manifest(),
            "dependencies": helper._dependency_roots(),
            "token": "1" * 32,
            "mode": "functional",
        }
        with self.assertRaisesRegex(ValueError, "cached"):
            helper._bootstrap(record)
        record["sources"] = {}
        with self.assertRaisesRegex(ValueError, "launch record"):
            helper._bootstrap(record)

    def test_bootstrap_record_schema_dependency_identity_and_duplicate_roots_refuse(
        self,
    ):
        baseline = {
            "version": 1,
            "private": [],
            "data": [],
            "sources": helper._source_manifest(),
            "dependencies": helper._dependency_roots(),
            "token": "1" * 32,
            "mode": "import-only",
        }
        for defect in (
            "version",
            "token",
            "mode",
            "identity",
            "bool-identity",
            "duplicate",
        ):
            record = {
                **baseline,
                "dependencies": [dict(item) for item in baseline["dependencies"]],
            }
            if defect == "version":
                record["version"] = True
            elif defect == "token":
                record["token"] = "not-a-token"
            elif defect == "mode":
                record["mode"] = "arbitrary-test"
            elif defect == "identity":
                record["dependencies"][0]["identity"] = []
            elif defect == "bool-identity":
                record["dependencies"][0]["identity"] = [
                    True,
                    *record["dependencies"][0]["identity"][1:],
                ]
            else:
                record["dependencies"] = [record["dependencies"][0]] * 2
            with (
                self.subTest(defect=defect),
                patch.dict(sys.modules, {helper.__name__: helper}, clear=True),
                self.assertRaises(ValueError),
            ):
                helper._bootstrap(record)

    def test_bootstrap_fixed_import_origin_check_before_case_construction(self):
        import builtins

        repo = Path(helper.__file__).resolve().parents[1]
        record = {
            "version": 1,
            "private": [],
            "data": [],
            "sources": helper._source_manifest(),
            "dependencies": helper._dependency_roots(),
            "token": "1" * 32,
            "mode": "import-only",
        }
        for bad in (False, True):
            with self.subTest(bad_origin=bad), contextlib.ExitStack() as stack:
                stack.enter_context(patch.object(sys, "path", list(sys.path)))
                stack.enter_context(
                    patch.dict(sys.modules, {helper.__name__: helper}, clear=True)
                )
                case_class = Mock(
                    side_effect=AssertionError("case constructed during import")
                )
                module = SimpleNamespace(
                    __file__=str(repo / "tests/test_isolated_image_import.py"),
                    ImportCopyTests=case_class,
                )
                original = builtins.__import__

                def import_fixed(
                    name, *args, module=module, bad=bad, original=original, **kwargs
                ):
                    if name == "test_isolated_image_import":
                        sys.modules[name] = module
                        sys.modules["isolated_runs"] = SimpleNamespace(
                            __file__=str(
                                repo
                                / (
                                    "tests/fixture_data.py"
                                    if bad
                                    else "scripts/isolated_runs/__init__.py"
                                )
                            )
                        )
                        return module
                    return original(name, *args, **kwargs)

                stack.enter_context(patch.object(builtins, "__import__", import_fixed))
                if bad:
                    with self.assertRaisesRegex(ValueError, "origin"):
                        helper._bootstrap(record)
                else:
                    self.assertIs(case_class, helper._bootstrap(record))
                case_class.assert_not_called()

    def test_bootstrap_shadow_origin_refuses_before_any_fixture_import(self):
        record = {
            "version": 1,
            "private": [],
            "data": [],
            "sources": helper._source_manifest(),
            "dependencies": helper._dependency_roots(),
            "token": "1" * 32,
            "mode": "import-only",
        }
        with (
            patch.dict(sys.modules, {helper.__name__: helper}, clear=True),
            patch.object(
                helper.PathFinder,
                "find_spec",
                return_value=SimpleNamespace(origin="unapproved-extension.so"),
            ),
            self.assertRaisesRegex(ValueError, "preimport"),
        ):
            helper._bootstrap(record)

    def test_child_import_only_signal_setup_and_no_case_or_worker_construction(self):
        private = self.root / "image-consumer-private-dummy"
        data = self.root / "idarsi-synthetic-data-dummy"
        private.mkdir(mode=0o700)
        data.mkdir(mode=0o755)
        data.chmod(0o755)
        token = "1" * 32
        record = {
            "private": helper._directory(private, 0o700),
            "data": helper._directory(data, 0o755),
            "token": token,
            "mode": "import-only",
        }
        helper._write_record(private, "launch.json", record, helper.RECORD_LIMIT)
        events = []
        case_class = Mock(side_effect=AssertionError("case construction"))

        def bootstrap(actual):
            self.assertEqual(record, actual)
            self.assertEqual(str(private / "bytecode-cache"), sys.pycache_prefix)
            self.assertEqual(
                [
                    (signal.SIGINT, signal.SIG_IGN),
                    (signal.SIGTERM, signal.SIG_DFL),
                    (signal.SIGCHLD, signal.SIG_DFL),
                ],
                events,
            )
            return case_class

        with contextlib.ExitStack() as stack:
            capture_context(stack)
            stack.enter_context(
                patch.object(
                    sys,
                    "argv",
                    ["fixed", "--fixture-envelopes", str(private), str(data)],
                )
            )
            stack.enter_context(patch.object(Path, "cwd", return_value=private))
            stack.enter_context(patch.object(sys, "pycache_prefix", None))
            stack.enter_context(
                patch.dict(os.environ, helper._environment(private, data), clear=True)
            )
            stack.enter_context(
                patch.object(sys, "flags", SimpleNamespace(isolated=1, no_site=1))
            )
            stack.enter_context(
                patch.object(
                    helper.signal,
                    "signal",
                    side_effect=lambda *args: events.append(args),
                )
            )
            stack.enter_context(
                patch.object(helper, "_bootstrap", side_effect=bootstrap)
            )
            self.assertEqual(0, helper._child_main())
        case_class.assert_not_called()
        self.assertEqual("passed", helper._read_report(private, token, "import-only"))

    def child_boundary(
        self,
        *,
        failure=None,
        cleanup=True,
        defect=None,
        deny=False,
        warning_stage=None,
        unraisable=False,
    ):
        """Only fake bootstrap/TestCase/drain and signal changes; never threads."""
        private = self.root / "image-consumer-private-boundary"
        data = self.root / "idarsi-synthetic-data-boundary"
        private.mkdir(mode=0o700)
        data.mkdir(mode=0o755)
        data.chmod(0o755)
        token, events, hooks = "1" * 32, [], []
        if defect == "overlap":
            data = data.rename(private / data.name)
        record = {
            "private": helper._directory(private, 0o700),
            "data": helper._directory(data, 0o755),
            "token": token,
            "mode": "functional",
        }
        if defect == "identity":
            record["private"] = []
        helper._write_record(private, "launch.json", record, helper.RECORD_LIMIT)
        environment = helper._environment(private, data)
        if defect == "env":
            environment.pop("TMPDIR")

        def setup():
            events.append("setup")
            if failure == "setup":
                raise RuntimeError("synthetic setup")

        def exercise():
            events.append("exercise")
            case._consumer_threads = [
                helper.threading.Thread(),
                helper.threading.Thread(),
            ]
            helper._register_consumers(case)
            for worker in case._consumer_threads:
                worker.start()
            if warning_stage == "exercise":
                warnings.warn("synthetic exercise warning", UserWarning)
            if unraisable:
                sys.unraisablehook(SimpleNamespace())
            if deny:
                try:
                    hooks[0]("subprocess.Popen", ())
                except AssertionError:
                    pass  # A caught launch attempt still disqualifies the report.
            if failure == "assert":
                raise AssertionError("synthetic assertion")
            if failure == "exception":
                raise RuntimeError("synthetic worker")

        def clean():
            self.assertEqual("drain", events[-1])
            events.append("cleanup")
            if warning_stage == "cleanup":
                warnings.warn("synthetic cleanup warning", UserWarning)
            return cleanup

        case = SimpleNamespace(
            setUp=setup, _exercise_two_consumers=exercise, doCleanups=clean
        )

        def bootstrap(actual):
            if warning_stage == "imports":
                warnings.warn("synthetic import warning", UserWarning)
            return Mock(return_value=case)

        bootstrap = Mock(side_effect=bootstrap)
        with contextlib.ExitStack() as stack:
            hooks = capture_context(stack, fake_threads=True)
            stack.enter_context(
                patch.object(
                    sys,
                    "argv",
                    ["fixed", "--fixture-envelopes", str(private), str(data)],
                )
            )
            stack.enter_context(patch.object(Path, "cwd", return_value=private))
            stack.enter_context(patch.object(sys, "pycache_prefix", None))
            stack.enter_context(patch.dict(os.environ, environment, clear=True))
            stack.enter_context(
                patch.object(
                    sys,
                    "flags",
                    SimpleNamespace(isolated=1, no_site=0 if defect == "flags" else 1),
                )
            )
            stack.enter_context(patch.object(helper.signal, "signal"))
            stack.enter_context(patch.object(helper, "_bootstrap", bootstrap))
            if warning_stage == "gc":
                stack.enter_context(
                    patch.object(
                        helper.gc,
                        "collect",
                        side_effect=lambda: warnings.warn(
                            "synthetic GC warning", UserWarning
                        ),
                    )
                )
            stack.enter_context(
                patch.object(
                    helper,
                    "drain_or_park",
                    side_effect=lambda threads, *args: (
                        events.append("drain"),
                        helper._ACTIVE_CAPTURE.closed(threads),
                    ),
                )
            )
            if defect:
                with self.assertRaises(ValueError):
                    helper._child_main()
                bootstrap.assert_not_called()
                return None, events
            code = helper._child_main()
        report = helper._read_record(private, "result.json", helper.REPORT_LIMIT)
        self.last_report = report
        return (code, report["status"]), events

    def test_child_setup_failure_assertion_exception_cleanup_failure_and_guard_denial(
        self,
    ):
        for options, status in (
            ({"failure": "setup"}, "exception"),
            ({"failure": "assert"}, "assertion-failed"),
            ({"failure": "exception"}, "exception"),
            ({"cleanup": False}, "exception"),
            ({"deny": True}, "exception"),
            ({}, "passed"),
        ):
            with self.subTest(options=options), tempfile.TemporaryDirectory() as name:
                self.root = Path(name)
                result, events = self.child_boundary(**options)
                self.assertEqual((0 if status == "passed" else 1, status), result)
                self.assertEqual(["drain", "cleanup"], events[-2:])

    def test_child_bad_envelope_identity_overlap_environment_and_flags_refuse_preimport(
        self,
    ):
        for defect in ("identity", "overlap", "env", "flags"):
            with self.subTest(defect=defect), tempfile.TemporaryDirectory() as name:
                self.root = Path(name)
                result, events = self.child_boundary(defect=defect)
                self.assertIsNone(result)
                self.assertEqual([], events)

    def test_child_warning_import_exercise_cleanup_gc_and_unraisable_counters_disqualify(
        self,
    ):
        for stage in ("imports", "exercise", "cleanup", "gc", "unraisable"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as name:
                self.root = Path(name)
                result, events = self.child_boundary(
                    warning_stage=stage, unraisable=stage == "unraisable"
                )
                self.assertEqual((1, "exception"), result)
                self.assertEqual(
                    1,
                    self.last_report[
                        "unraisables" if stage == "unraisable" else "warnings"
                    ],
                )
                self.assertEqual(2, self.last_report["thread_attempts"])
                self.assertEqual(2, self.last_report["thread_started"])
                self.assertEqual(0, self.last_report["thread_alive"])
                self.assertTrue(self.last_report["capture_complete"])
                self.assertEqual(["drain", "cleanup"], events[-2:])


class ObservationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(patch.object(helper.time, "monotonic", return_value=0))
        self.hooks = capture_context(self.stack, fake_threads=True)

    def observe(self, mode="functional"):
        capture = helper._Capture(mode)
        helper._ACTIVE_CAPTURE = capture
        capture.install()
        return capture

    def functional(self, capture, *, extra=None, warning=False):
        def exercise():
            case._consumer_threads = [
                helper.threading.Thread(),
                helper.threading.Thread(),
            ]
            helper._register_consumers(case)
            for worker in case._consumer_threads:
                worker.start()
            if warning:
                warnings.warn("synthetic functional warning", UserWarning)
            try:
                if extra == "third":
                    case._consumer_threads[0].start()
                elif extra == "unregistered":
                    helper.threading.Thread().start()
                elif extra == "direct-low":
                    helper._thread.start_new_thread(lambda: None, ())
            except AssertionError:
                pass  # The observed attempt remains sticky after caller recovery.

        case = SimpleNamespace(_exercise_two_consumers=exercise)
        capture.case, capture.phase = case, "setup"
        exercise()
        capture.closed(case._consumer_threads)
        return case

    def test_exact_two_registered_fake_starts_and_liveness_report(self):
        capture = self.observe()
        self.functional(capture)
        observed = capture.finish()
        self.assertEqual(complete_capture(), observed)
        helper._write_report(self.root, "1" * 32, "functional", "passed", observed)
        self.assertEqual(
            "passed", helper._read_report(self.root, "1" * 32, "functional")
        )
        for owner, name, hook, _ in capture.hooks:
            self.assertIs(hook, getattr(owner, name), "hooks remain through report")

    def test_import_high_and_both_low_level_starts_are_denied_even_if_caught(self):
        capture = self.observe("import-only")
        for start in (
            helper.threading.Thread().start,
            lambda: helper._thread.start_new_thread(lambda: None, ()),
            lambda: helper.threading._start_new_thread(lambda: None, ()),
        ):
            with self.assertRaises(AssertionError):
                start()
        observed = capture.finish()
        self.assertEqual(3, observed["thread_attempts"])
        self.assertEqual(0, observed["thread_started"])
        self.assertEqual(3, observed["denials"])
        self.assertFalse(helper._good_capture("import-only", observed))

    def test_third_unregistered_and_direct_low_attempts_disqualify_known_closed_workers(
        self,
    ):
        for extra in ("third", "unregistered", "direct-low"):
            with self.subTest(extra=extra), contextlib.ExitStack() as stack:
                capture_context(stack, fake_threads=True)
                capture = self.observe()
                self.functional(capture, extra=extra)
                observed = capture.finish()
                self.assertEqual(3, observed["thread_attempts"])
                self.assertEqual(2, observed["thread_started"])
                self.assertEqual(1, observed["denials"])
                self.assertEqual(0, observed["thread_alive"])
                self.assertFalse(helper._good_capture("functional", observed))

    def test_warning_and_unraisable_hooks_span_import_workers_cleanup_and_final_gc(
        self,
    ):
        capture = self.observe()
        warnings.warn("synthetic import warning", UserWarning)
        self.functional(capture, warning=True)
        warnings.warn("synthetic cleanup warning", UserWarning)

        def collect():
            warnings.warn("synthetic final GC warning", UserWarning)
            sys.unraisablehook(SimpleNamespace())

        with patch.object(helper.gc, "collect", side_effect=collect):
            observed = capture.finish()
        self.assertEqual(4, observed["warnings"])
        self.assertEqual(1, observed["unraisables"])
        self.assertTrue(observed["capture_complete"])
        self.assertFalse(helper._good_capture("functional", observed))
        self.assertNotIn(b"synthetic", helper._encoded(observed))

    def test_warning_hook_replacement_and_counter_failure_are_incomplete_not_zero_success(
        self,
    ):
        for defect in (
            "warning",
            "unraisable",
            "counter",
            "gc",
            "warning-error",
            "unraisable-error",
        ):
            with self.subTest(defect=defect), contextlib.ExitStack() as stack:
                capture_context(stack, fake_threads=True)
                capture = self.observe("import-only")
                if defect == "warning":
                    warnings.showwarning = lambda *args, **kwargs: None
                elif defect == "unraisable":
                    sys.unraisablehook = lambda ignored: None
                elif defect == "counter":
                    capture.counts["warnings"] = None
                    warnings.warn("synthetic failed counter", UserWarning)
                elif defect.endswith("-error"):
                    stack.enter_context(
                        patch.object(
                            capture,
                            "increment",
                            side_effect=RuntimeError("synthetic capture failure"),
                        )
                    )
                    if defect == "warning-error":
                        warnings.warn("synthetic failed hook", UserWarning)
                    else:
                        sys.unraisablehook(SimpleNamespace())
                else:
                    stack.enter_context(
                        patch.object(helper.gc, "collect", side_effect=OSError)
                    )
                observed = capture.finish()
                self.assertFalse(observed["capture_complete"])
                self.assertFalse(helper._good_capture("import-only", observed))
                if defect == "counter":
                    self.assertIsNone(observed["warnings"])

    def test_audit_installation_failure_cannot_silently_report_complete(self):
        capture = helper._Capture("import-only")
        with (
            patch.object(sys, "addaudithook"),
            self.assertRaisesRegex(AssertionError, "installation"),
        ):
            capture.install()
        self.assertFalse(capture.snapshot(complete=True)["capture_complete"])

    def test_caught_process_network_denials_sticky_but_filesystem_libc_events_allowed(
        self,
    ):
        capture = self.observe("import-only")
        capture.audit("ctypes.dlopen", (None,))
        capture.audit("ctypes.dlsym", (None, "renameat2"))
        for event in ("subprocess.Popen", "socket.__new__"):
            with self.assertRaises(AssertionError):
                capture.audit(event, ())
        observed = capture.finish()
        self.assertEqual(2, observed["denials"])
        self.assertFalse(helper._good_capture("import-only", observed))
        with (
            patch.object(capture, "increment", side_effect=RuntimeError),
            self.assertRaises(AssertionError),
        ):
            capture.audit("subprocess.Popen", ())
        self.assertFalse(capture.snapshot(complete=True)["capture_complete"])

    def test_thread_hook_failure_parks_before_unwinding_capture_or_fixture_mocks(self):
        capture = self.observe()
        case = self.functional(capture)
        helper.threading.Thread.start = lambda *args: None
        marker, cleaned = object(), Mock()

        class Parked(BaseException):
            pass

        def park(*args):
            self.assertIs(marker, image_fixtures.image_import.command)
            cleaned.assert_not_called()
            self.assertTrue(capture.thread_unknown)
            self.assertIsNone(capture.alive)
            raise Parked

        with (
            patch.object(image_fixtures.image_import, "command", marker),
            patch.object(helper, "_park", side_effect=park),
            self.assertRaises(Parked),
        ):
            helper.drain_or_park(case._consumer_threads, self.root, "1" * 32)
            cleaned()
        cleaned.assert_not_called()

    def test_unknown_or_live_registered_worker_is_not_reported_as_zero(self):
        capture = self.observe()
        case = self.functional(capture)
        for value in (None, True):
            with (
                self.subTest(value=value),
                patch.object(case._consumer_threads[0], "is_alive", return_value=value),
            ):
                with self.assertRaises(AssertionError):
                    capture.closed(case._consumer_threads)
                self.assertIsNone(capture.alive)
                self.assertFalse(capture.snapshot(complete=True)["capture_complete"])

    def test_report_v2_rejects_counter_types_schema_tampering_and_incomplete_capture(
        self,
    ):
        token = "1" * 32
        valid = {
            "version": 2,
            "token": token,
            "mode": "functional",
            "status": "passed",
            **complete_capture(),
        }
        for field, value in (
            ("version", 1),
            ("mode", "import-only"),
            ("status", "exception"),
            ("warnings", 1),
            ("warnings", False),
            ("unraisables", 1),
            ("denials", 1),
            ("thread_attempts", 1),
            ("thread_started", 3),
            ("thread_alive", 1),
            ("thread_alive", False),
            ("thread_alive", None),
            ("capture_complete", False),
            ("capture_complete", 1),
            ("extra", 0),
        ):
            with self.subTest(field=field, value=value):
                helper._write_record(
                    self.root,
                    "result.json",
                    {**valid, field: value},
                    helper.REPORT_LIMIT,
                )
                with self.assertRaises(ValueError):
                    helper._read_report(self.root, token, "functional")
        helper._write_report(
            self.root, token, "import-only", "passed", complete_capture("import-only")
        )
        self.assertEqual("passed", helper._read_report(self.root, token, "import-only"))
        self.assertLessEqual((self.root / "result.json").stat().st_size, 1024)


class WorkerFixtureTests(unittest.TestCase):
    def exercise(
        self, *, late=False, failure=False, unequal=False, start_failure=False
    ):
        """Only fake worker starts/joins; real tiny dummy files support assertions."""
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        source, image = root / "source", root / "base.qcow2"
        source.write_bytes(b"synthetic concurrent bytes")
        image.write_bytes(source.read_bytes())
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        binding = {"recipe": {"sha256": digest}}
        record = {"binding": binding, "path": str(image)}
        (root / "provenance.json").write_bytes(
            helper._encoded({"image": {"sha256": digest}})
        )
        (root / "intent.json").write_bytes(helper._encoded(binding))
        case = image_fixtures.ImportCopyTests(helper.PUBLIC_TEST)
        case._consumer_report_root, case._consumer_token = root, "1" * 32
        case.source = source
        case.cache = SimpleNamespace(publish=Mock(), lookup=lambda actual: image)
        original_publish = case.cache.publish
        case._mock_observations = []
        case.commands = [(["qemu-img"], {})]
        calls = []

        def resolve():
            case._mock_observations.append(case.cache.publish is not original_publish)
            if failure:
                raise RuntimeError("synthetic worker error")
            if not calls:
                case.cache.publish()
            calls.append(1)
            return {**record, "extra": len(calls)} if unequal else record

        case.resolve = resolve
        owner = self
        threads = []

        class Worker:
            def __init__(self, *, target):
                self.target, self.ident, self.finished = target, None, False
                self.joins = []
                threads.append(self)

            def start(self):
                owner.assertEqual(2, len(case._consumer_threads))
                self.ident = 1
                if start_failure and self is threads[-1]:
                    raise RuntimeError("synthetic partial start")

            def join(self, timeout):
                self.joins.append(timeout)
                if not self.finished and (not late or timeout != 5):
                    self.target()
                    self.finished = True

            def is_alive(self):
                return self.ident is not None and not self.finished

        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(
            patch.object(
                helper,
                "_register_consumers",
                side_effect=lambda actual: self.assertIs(case, actual),
            )
        )
        stack.enter_context(patch.object(image_fixtures.threading, "Thread", Worker))
        barrier = stack.enter_context(patch.object(image_fixtures.threading, "Barrier"))
        stack.enter_context(
            patch.object(
                image_fixtures.image_import,
                "source_file",
                side_effect=lambda *args: contextlib.nullcontext(123),
            )
        )
        stack.enter_context(
            patch.object(
                image_fixtures.image_import,
                "security",
                return_value={"exact": "synthetic"},
            )
        )
        stack.enter_context(
            patch.object(
                image_fixtures.image_import, "public_binding", return_value=binding
            )
        )
        return case, threads, barrier

    def test_timely_success_keeps_original_counts_barrier_and_joins(self):
        case, threads, barrier = self.exercise()
        case._exercise_two_consumers()
        barrier.assert_called_once_with(2)
        self.assertEqual(
            [3, 3],
            [
                call.kwargs["timeout"]
                for call in barrier.return_value.wait.call_args_list
            ],
        )
        self.assertTrue(all(thread.joins[0] == 5 for thread in threads))
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual([True, True], case._mock_observations)

    def test_late_completion_drain_does_not_convert_failure_to_success(self):
        case, threads, _ = self.exercise(late=True)
        with self.assertRaises(AssertionError):
            case._exercise_two_consumers()
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertTrue(all(len(thread.joins) == 2 for thread in threads))
        self.assertEqual([True, True], case._mock_observations)

    def test_worker_errors_unequal_results_and_partial_start_remain_failures(self):
        for options in ({"failure": True}, {"unequal": True}, {"start_failure": True}):
            with self.subTest(options=options):
                case, threads, _ = self.exercise(**options)
                with self.assertRaises((AssertionError, RuntimeError)):
                    case._exercise_two_consumers()
                self.assertTrue(all(not thread.is_alive() for thread in threads))

    def test_drain_budget_is_shared_and_exhaustion_parks_without_unwinding_mocks(self):
        threads = [Mock(ident=1), Mock(ident=2)]
        for thread in threads:
            thread.is_alive.return_value = False
        with patch.object(helper.time, "monotonic", side_effect=[100, 102, 108]):
            helper.drain_or_park(threads, Path("/unused"), "1" * 32)
        threads[0].join.assert_called_once_with(timeout=13)
        threads[1].join.assert_called_once_with(timeout=7)

        class Parked(BaseException):
            pass

        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                thread = Mock(ident=1)
                thread.is_alive.return_value = True
                if interrupted:
                    thread.join.side_effect = KeyboardInterrupt
                marker = object()

                def park(*args, marker=marker):
                    self.assertIs(marker, image_fixtures.image_import.command)
                    raise Parked

                with (
                    patch.object(image_fixtures.image_import, "command", marker),
                    patch.object(helper, "_park", side_effect=park),
                    self.assertRaises(Parked),
                ):
                    helper.drain_or_park([thread], Path("/unused"), "1" * 32)
        tree = next(
            node
            for node in ast.parse(Path(helper.__file__).read_text()).body
            if isinstance(node, ast.FunctionDef) and node.name == "_park"
        )
        self.assertFalse(
            any(isinstance(node, (ast.Raise, ast.Return)) for node in ast.walk(tree))
        )
