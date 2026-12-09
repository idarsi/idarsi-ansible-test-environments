"""Control codecs and GO/EOF tests; no backend, subprocess or live admission."""

import os
import tempfile
import unittest

from test_isolated_lifecycle_v2 import Fixture
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_control as control
from isolated_runs.lifecycle_supervision import client_lost


class MessageTests(Fixture):
    def test_prepare_and_launch_identity_are_separate_from_inspection_requests(self):
        declared = self.declared
        value = {
            "schema": control.PREPARE,
            **{
                key: declared[key]
                for key in (
                    "nonce",
                    "execution",
                    "admission_token",
                    "role",
                    "scenario",
                    "controller",
                )
            },
        }
        self.assertEqual(control.prepare_request(value, declared["controller"]), value)
        result = control.preparation_response(declared, self.inspect())
        self.assertEqual(result["declaration_digest"], c.digest(declared))
        value = {
            "schema": control.LAUNCH,
            "nonce": declared["nonce"],
            "declaration_digest": c.digest(declared),
        }
        self.assertEqual(control.launch_request(value), value)
        value["command"] = "/synthetic/untrusted-code"
        with self.assertRaises(c.LifecycleError):
            control.launch_request(value)

    def test_preparation_does_not_claim_consumable_or_already_allocated(self):
        value = self.inspect()
        for field, replacement in (
            ("consumable", True),
            ("generation", self.declared["generation"]),
            ("source", {"complete": False}),
        ):
            changed = dict(value, **{field: replacement})
            with self.subTest(field=field), self.assertRaises(c.LifecycleError):
                control.preparation_response(self.declared, changed)


class GoTests(unittest.TestCase):
    def test_exact_go_then_eof_does_not_relax_ordinary_liveness(self):
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            os.write(write_fd, b"G")
            self.assertEqual(control.await_go(read_fd, lambda: None), "go")
            self.assertFalse(client_lost(read_fd))
            os.close(write_fd)
            write_fd = None
            self.assertTrue(client_lost(read_fd))
        finally:
            os.close(read_fd)
            if write_fd is not None:
                os.close(write_fd)

    def test_before_go_eof_and_cancel_do_not_allocate_or_accept_extra_bytes(self):
        for trigger in ("eof", "cancel", "extra"):
            read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
            try:
                if trigger == "eof":
                    os.close(write_fd)
                    write_fd = None
                    self.assertEqual(
                        control.await_go(read_fd, lambda: None), "client_lost"
                    )
                elif trigger == "cancel":
                    self.assertEqual(
                        control.await_go(read_fd, lambda: "cancelled"), "cancelled"
                    )
                else:
                    os.write(write_fd, b"GG")
                    with self.assertRaises(c.LifecycleError):
                        control.await_go(read_fd, lambda: None)
            finally:
                os.close(read_fd)
                if write_fd is not None:
                    os.close(write_fd)

    def test_regular_file_or_writer_fd_is_not_a_liveness_channel(self):
        with tempfile.TemporaryFile() as stream:
            with self.assertRaises(c.LifecycleError):
                control.await_go(stream.fileno(), lambda: None)
        read_fd, write_fd = os.pipe2(os.O_CLOEXEC)
        try:
            with self.assertRaises(c.LifecycleError):
                control.await_go(write_fd, lambda: None)
        finally:
            os.close(read_fd)
            os.close(write_fd)
