"""Fixed V2 native refusal; all process creation APIs are traps, not test tools."""

import unittest
from unittest.mock import patch

import test_isolated_allocator_compat as component
from isolated_runs import lifecycle_configuration as configuration
from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_kvm as kvm
from isolated_runs import lifecycle_molecule_workers as ordinary
from isolated_runs import lifecycle_transport as transport
from isolated_runs import lifecycle_workers as workers


class NativeBoundaryTests(unittest.TestCase):
    setUp = component.ComponentTests.setUp

    def test_every_launch_family_refuses_before_subprocess_or_worker_selection(self):
        calls = (
            lambda: transport._run_readonly(("/synthetic/tool",)),
            lambda: workers.WorkerRegistry.require_scope(None, "client"),
            lambda: workers.WorkerRegistry.run_command(None, None, None, None),
            lambda: workers.guardian_main(None, None),
            lambda: ordinary.OrdinaryWorkerRegistry.launch(
                None, actor=None, invocation=None, backend=None
            ),
            lambda: configuration.prospective_configuration(
                None, approval=None, allocator_root=None, environment=None
            ),
            lambda: configuration.bridge_main(None),
            lambda: kvm.KvmLifecycleBackend._run(None, "ssh-keygen", (), None, None),
            lambda: self.adapter.provision(None),
            lambda: self.adapter.backend.provision(None),
            lambda: self.adapter.publish_cold_media(None),
            lambda: transport.ReadOnlyScope._check(None),
        )
        with (
            patch(
                "subprocess.Popen", side_effect=AssertionError("Popen forbidden")
            ) as popen,
            patch(
                "subprocess.run",
                side_effect=AssertionError("run forbidden"),
            ) as run,
            patch("os.fork", side_effect=AssertionError("fork forbidden")) as fork,
            patch(
                "os.execve",
                side_effect=AssertionError("exec forbidden"),
            ) as execute,
            patch.dict(
                "os.environ", {"IDARSI_ALLOW_NATIVE": "1", "allow_native": "true"}
            ),
        ):
            for index, call in enumerate(calls):
                with (
                    self.subTest(callsite=index),
                    self.assertRaisesRegex(c.LifecycleError, "adapter_unavailable"),
                ):
                    call()
            for mock in (popen, run, fork, execute):
                mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
