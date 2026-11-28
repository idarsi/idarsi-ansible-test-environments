"""Process-mask isolation only; no environment installation or native backend."""

import os
import unittest

from fixture_umask import current_umask, preserve_umask


class UmaskIsolationTests(unittest.TestCase):
    def setUp(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)

    def test_body_can_apply_private_policy_without_leaking_to_caller(self):
        @preserve_umask
        def entrypoint_test():
            os.umask(0o077)
            self.assertEqual(0o077, current_umask())
            return "original result"

        self.assertEqual("original result", entrypoint_test())
        self.assertEqual(0o022, current_umask())

    def test_exception_restores_original_restrictive_policy_too(self):
        os.umask(0o077)

        @preserve_umask
        def entrypoint_test():
            os.umask(0o022)
            raise RuntimeError("fixture failure")

        with self.assertRaisesRegex(RuntimeError, "fixture failure"):
            entrypoint_test()
        self.assertEqual(0o077, current_umask())
