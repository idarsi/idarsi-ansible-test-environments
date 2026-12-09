"""Nested setup-failure cleanup regressions; no backend, process or thread work."""

import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

import test_isolated_direct_network_tail_standard as standard
import test_isolated_recovery_iptables as iptables
import test_isolated_recovery_package_origin as origin
import test_isolated_recovery_review as review
import test_isolated_recovery_security as security


class SyntheticSetupError(RuntimeError):
    """Fixed synthetic error whose identity must survive outer unittest handling."""


class RecordingResult(unittest.TestResult):
    def __init__(self):
        super().__init__()
        self.exceptions = []

    def addError(self, test, err):
        self.exceptions.append(err[1])
        super().addError(test, err)


class CleanupRegistrationTests(unittest.TestCase):
    def check_failure(self, outer_class, factory_module, factory_name, *, method=None):
        """Run the real outer registration site with only nested setup replaced."""
        nested = unittest.TestCase()
        events = []
        error = SyntheticSetupError("synthetic nested setup failure")

        def setup():
            events.append("setup")
            nested.addCleanup(events.append, "cleanup")
            raise error

        if method is None:
            method = unittest.defaultTestLoader.getTestCaseNames(outer_class)[0]
            body = Mock(side_effect=AssertionError("outer body must not execute"))
        else:
            body = None
        outer = outer_class(methodName=method)
        result = RecordingResult()
        with (
            patch.object(factory_module, factory_name, return_value=nested) as factory,
            patch.object(nested, "setUp", side_effect=setup) as nested_setup,
            patch.object(nested, "doCleanups", wraps=nested.doCleanups) as cleanup,
        ):
            try:
                if body is not None:
                    with patch.object(outer, method, body):
                        outer.run(result)
                    body.assert_not_called()
                else:
                    # The method-local site is reached through its real prelude;
                    # only unrelated outer setup and host measurement are stubbed.
                    def outer_setup():
                        outer.fixture = SimpleNamespace(site="synthetic plain origin")
                        outer.alias_site = "synthetic aliased origin"

                    with (
                        patch.object(outer, "setUp", side_effect=outer_setup),
                        patch.object(
                            origin.recovery,
                            "executing_context",
                            return_value={"origin": "same synthetic canonical origin"},
                        ) as measure,
                    ):
                        outer.run(result)
                    self.assertEqual(2, measure.call_count)
                    self.assertEqual(outer.alias_site, outer.fixture.site)
                self.assertEqual(1, result.testsRun)
                self.assertFalse(result.wasSuccessful())
                self.assertEqual([], result.failures)
                self.assertEqual([], result.skipped)
                self.assertEqual(1, len(result.errors))
                self.assertEqual([error], result.exceptions)
                self.assertIs(error, result.exceptions[0])
                self.assertEqual(["setup", "cleanup"], events)
                factory.assert_called_once()
                nested_setup.assert_called_once_with()
                cleanup.assert_called_once_with()
            finally:
                # On a regression, release only the synthetic pending marker,
                # after assertions have already exposed the missing registration.
                if nested._cleanups:
                    nested.doCleanups()

    def test_review_state_nested_setup_failure_cleans_once(self):
        self.check_failure(review.ReviewStateTests, review.fixtures, "RecoveryTests")

    def test_legacy_binding_nested_setup_failure_cleans_once(self):
        self.check_failure(review.LegacyBindingTests, review.fixtures, "RecoveryTests")

    def test_iptables_recovery_nested_setup_failure_cleans_once(self):
        self.check_failure(
            iptables.IptablesRecoveryTests, iptables.fixtures, "RecoveryTests"
        )

    def test_package_origin_outer_nested_setup_failure_cleans_once(self):
        self.check_failure(
            origin.PackageOriginAliasTests,
            origin.context_fixtures,
            "ExecutingContextTests",
        )

    def test_package_origin_method_nested_setup_failure_cleans_once(self):
        self.check_failure(
            origin.PackageOriginAliasTests,
            origin.fixtures,
            "RecoveryTests",
            method="test_canonical_origin_measurement_revalidates_receipt_after_fake_boot",
        )

    def test_route_recovery_nested_setup_failure_cleans_once(self):
        self.check_failure(
            security.RouteRecoveryTests, security.fixtures, "RecoveryTests"
        )

    def test_standard_lifecycle_nested_setup_failure_cleans_once(self):
        self.check_failure(
            standard.StandardLifecycleTests,
            standard.diagnostic_tests,
            "ReadOnlyDiagnosticTests",
        )

    def test_standard_network_observation_nested_setup_failure_cleans_once(self):
        self.check_failure(
            standard.StandardNetworkObservationTests,
            standard.network_tests,
            "NetworkRemovalTests",
        )
