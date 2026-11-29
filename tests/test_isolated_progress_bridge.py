"""Synthetic Molecule call shapes only; no controller, CLI or backend execution."""

import ast
import copy
import hashlib
from contextlib import ExitStack, redirect_stdout
import io
import json
import os
from pathlib import Path
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isolated_runs import progress_bridge as p

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/progress_context_v1.json"
FROZEN_SHA = "80c6ec00f8870f215cc6e13ab8d74262b254ab3fe19e6fdb72d241095843cb0c"
HELPER = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
EXECUTION = "1" * 32


def fixture():
    return json.loads(FIXTURE.read_bytes())


def vectors():
    return {v["name"]: v["registry"] for v in fixture()["valid"]}


def apply_patch(value, operations):
    value = copy.deepcopy(value)
    for operation in operations:
        parts = operation["path"].split("/")[1:]
        node = value
        for part in parts[:-1]:
            node = node[int(part)] if isinstance(node, list) else node[part]
        key = int(parts[-1]) if isinstance(node, list) else parts[-1]
        node[key] = operation["value"]
    return value


class RegistryTests(unittest.TestCase):
    def test_frozen_canonical_fixture_and_exact_action_enum(self):
        raw = FIXTURE.read_bytes()
        self.assertEqual(FROZEN_SHA, hashlib.sha256(raw).hexdigest())
        self.assertEqual(raw, (json.dumps(fixture(), indent=2) + "\n").encode())
        self.assertEqual(sorted(p.ACTIONS), fixture()["allowed_actions"])

    def test_all_complete_valid_fixture_registries(self):
        for name, registry in vectors().items():
            with self.subTest(name=name):
                self.assertIs(registry, p.validate_registry(
                    registry, execution_token=EXECUTION, helper=HELPER, scope_id="2" * 32,
                ))

    def test_all_rejection_vectors_with_independent_binding_and_previous_latch(self):
        valid = vectors()
        for case in fixture()["reject"]:
            with self.subTest(name=case["name"]), self.assertRaises(ValueError):
                p.validate_registry(
                    apply_patch(valid[case["base"]], case["patch"]),
                    execution_token=EXECUTION, helper=HELPER, scope_id="2" * 32,
                    previous=valid[case["previous"]] if "previous" in case else None,
                )

    def test_strict_json_duplicate_nonfinite_overflow_and_byte_bounds(self):
        raw = json.dumps(vectors()["normal_converge"]).encode()
        mutations = [
            b"{", b" " * (p.MAX_BYTES + 1),
            raw.replace(b'"version": 1', b'"version": 1, "version": 1'),
        ]
        for number in (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-1e999", b"true", b"0", b"2147483648"):
            mutations.append(raw.replace(b'"sequence": 4', b'"sequence": ' + number))
        for invalid in mutations:
            with self.subTest(raw=invalid[:30]), self.assertRaises((ValueError, UnicodeError)):
                p.decode_registry(invalid, execution_token=EXECUTION, helper=HELPER)

    def test_exact_nested_keys_counter_types_and_slot_capacity(self):
        registry = vectors()["normal_converge"]
        operations = [
            ["/current/extra", None], ["/invocations/0/extra", None],
            ["/current/index", True], ["/invocations/0/slot", True],
            ["/invocations/0/occurrence", 13], ["/state", "success"],
            ["/current/state", "finished"], ["/invocations/0/kind", "phase"],
        ]
        for path, value in operations:
            invalid = apply_patch(registry, [{"path": path, "value": value}])
            with self.subTest(path=path), self.assertRaises(ValueError):
                p.validate_registry(invalid, execution_token=EXECUTION, helper=HELPER)
        invalid = copy.deepcopy(registry)
        invalid["invocations"] *= 64
        with self.assertRaises(ValueError):
            p.validate_registry(invalid, execution_token=EXECUTION, helper=HELPER)

    def test_previous_invocations_cannot_disappear_rebind_or_revive(self):
        previous = vectors()["multiple_invocations_same_occurrence"]
        for change in (
            lambda v: v["invocations"].pop(0),
            lambda v: v["invocations"][0].update(invocation_id="5" * 32),
            lambda v: v["invocations"][0].update(state="active"),
        ):
            value = copy.deepcopy(previous)
            value["sequence"] += 1
            change(value)
            with self.assertRaises(ValueError):
                p.validate_registry(value, execution_token=EXECUTION, helper=HELPER, previous=previous)

    def test_null_helper_requires_explicit_legacy_binding_not_managed_helper(self):
        registry = vectors()["normal_converge"]
        registry["helper_uuid"] = None
        p.validate_registry(registry, execution_token=EXECUTION, helper=None)
        with self.assertRaises(ValueError):
            p.validate_registry(registry, execution_token=EXECUTION, helper=HELPER)

    def test_entry_and_module_parse_with_python39_grammar(self):
        for file in (ROOT / "scripts/progress-molecule", ROOT / "scripts/isolated_runs/progress_bridge.py"):
            ast.parse(file.read_text(), filename=str(file), feature_version=(3, 9))


class PrivateFixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.root.chmod(0o700)
        self.directory = self.root / "channel"
        self.directory.mkdir(mode=0o700)
        self.callback = self.root / "callbacks"
        self.callback.mkdir(mode=0o700)
        (self.callback / "idarsi_progress.py").write_text("# trusted inert fixture\n")
        for name in ("task_progress.py", "progress_transport.py"):
            (self.root / name).write_text("# trusted inert support fixture\n")
        self.environment = {
            "IDARSI_PROGRESS_PROTOCOL": "1", "IDARSI_PROGRESS_DIRECTORY": str(self.directory),
            "IDARSI_PROGRESS_EXECUTION": EXECUTION,
            "IDARSI_PROGRESS_CALLBACK_DIRECTORY": str(self.callback),
            "IDARSI_RUN_ID": HELPER,
        }
        self.options = p.opt_in(self.environment)

    def channel(self):
        channel = p.Channel(self.directory)
        self.addCleanup(channel.close)
        return channel


class ChannelTests(PrivateFixture):
    def test_registry_reserves_zero_atomic_private_and_descriptors_noninheritable(self):
        channel = self.channel()
        self.assertFalse(os.get_inheritable(channel.fd))
        self.assertFalse(os.get_inheritable(channel.pending))
        self.assertEqual(["000.tmp"], os.listdir(self.directory))
        with self.assertRaises(ValueError):
            p.Channel(self.directory)
        value = vectors()["normal_converge"]
        channel.publish(value)
        file = self.directory / "000.json"
        self.assertEqual(["000.json"], os.listdir(self.directory))
        self.assertEqual(0o600, file.stat().st_mode & 0o777)
        self.assertEqual(value, p.decode_registry(file.read_bytes(), execution_token=EXECUTION, helper=HELPER))
        value["sequence"] += 1
        channel.publish(value)
        self.assertEqual(5, json.loads(file.read_bytes())["sequence"])

    def test_unsafe_directory_symlink_modes_and_preexisting_files_refuse(self):
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError):
            p.Channel(self.directory)
        self.directory.chmod(0o700)
        alias = self.root / "alias"
        alias.symlink_to(self.directory)
        with self.assertRaises(OSError):
            p.Channel(alias)
        for name in ("001.json", "000.tmp", "unknown.json"):
            file = self.directory / name
            file.write_text("{}")
            file.chmod(0o600)
            with self.assertRaises(ValueError):
                p.Channel(self.directory)
            file.unlink()

    def test_publication_rejects_unsafe_files_without_overwriting_them(self):
        channel = self.channel()
        file = self.directory / "001.json"
        file.write_text("{}")
        file.chmod(0o644)
        with self.assertRaises(ValueError):
            channel.publish(vectors()["normal_converge"])
        self.assertEqual("{}", file.read_text())
        file.chmod(0o600)
        os.link(file, self.directory / "002.json")
        with self.assertRaises(ValueError):
            channel.publish(vectors()["normal_converge"])

    def test_symlink_and_oversized_publication_are_rejected_without_gc(self):
        channel = self.channel()
        file = self.directory / "001.json"
        file.symlink_to(self.root / "absent")
        with self.assertRaises(ValueError):
            channel.publish(vectors()["normal_converge"])
        file.unlink()
        file.write_bytes(b" " * (p.MAX_BYTES + 1))
        file.chmod(0o600)
        with self.assertRaises(ValueError):
            channel.publish(vectors()["normal_converge"])
        self.assertTrue(file.exists())

    def test_callback_support_symlink_and_foreign_owner_are_not_trusted(self):
        support = self.root / "task_progress.py"
        support.unlink()
        support.symlink_to(self.root / "progress_transport.py")
        with self.assertRaises(ValueError):
            p.opt_in(self.environment)
        support.unlink()
        support.write_text("# inert\n")
        info = support.stat()
        real = p.os.stat
        def foreign(path, **kwargs):
            if path == "task_progress.py":
                return SimpleNamespace(st_mode=info.st_mode, st_uid=os.getuid() + 1, st_nlink=1)
            return real(path, **kwargs)
        with patch.object(p.os, "stat", side_effect=foreign), self.assertRaises(ValueError):
            p.opt_in(self.environment)

    def test_full_channel_and_late_callback_publication_never_overwrite_another_slot(self):
        channel = self.channel()
        registry = vectors()["normal_converge"]
        channel.publish(registry)
        late = self.directory / "001.json"
        late.write_bytes(b'{"sentinel":"late callback"}')
        late.chmod(0o600)
        saved = late.read_bytes()
        registry["sequence"] += 1
        registry["invocations"].append({
            "slot": 2, "invocation_id": "4" * 32, "occurrence": 7,
            "kind": "normal", "state": "active",
        })
        channel.publish(registry)
        self.assertEqual(saved, late.read_bytes())
        for slot in range(2, 64):
            for extension in ("json", "tmp"):
                file = self.directory / f"{slot:03d}.{extension}"
                file.write_bytes(b"")
                file.chmod(0o600)
        (self.directory / "001.tmp").write_bytes(b"")
        (self.directory / "001.tmp").chmod(0o600)
        # 127 files + one exclusive registry temporary = bounded 128.
        channel.publish(registry)
        self.assertEqual(127, len(os.listdir(self.directory)))
        self.assertEqual(saved, late.read_bytes())

    def test_optin_missing_or_invalid_is_not_a_managed_execution_fallback(self):
        for key in p.PARENT_KEYS:
            environment = dict(self.environment)
            environment.pop(key)
            self.assertEqual(["molecule", "test", "--scenario-name", "scenario"],
                             p.molecule_argv(environment, "scenario", ROOT))
        environment = dict(self.environment)
        environment.pop("IDARSI_RUN_ID")
        with self.assertRaises(ValueError):
            p.opt_in(environment)
        self.assertIsNone(p.opt_in(environment, legacy=True)["helper"])

    def test_controller_selection_uses_approved_lexical_python_not_symlink_realpath(self):
        prefix = self.root / "selected"
        (prefix / "bin").mkdir(parents=True)
        (prefix / "bin/python3").symlink_to(sys.executable)
        env = {**self.environment, "VIRTUAL_ENV": str(prefix)}
        with patch("isolated_runs.existing_config.approved_controller", return_value=prefix) as binding:
            self.assertEqual([str(prefix / "bin/python3"), str(ROOT / "scripts/progress-molecule"),
                              "test", "--scenario-name", "selected"],
                             p.molecule_argv(env, "selected", ROOT))
        binding.assert_called_once_with(env)
        with patch("isolated_runs.existing_config.approved_controller", side_effect=KeyboardInterrupt):
            self.assertEqual(["molecule", "test", "--scenario-name", "selected"],
                             p.molecule_argv(env, "selected", ROOT))


class EnvironmentTests(unittest.TestCase):
    def test_legitimate_config_subclasses_normalize_without_loosening_wire_types(self):
        class ConfigString(str):
            pass
        class ConfigList(list):
            pass
        effective = p.callback_environment({}, "/trusted", resolver=lambda *_: (
            ConfigString("custom"), ConfigList([ConfigString("timer")]),
            ConfigList([ConfigString("/configured"), ConfigString("/defaults")]),
        ))
        self.assertEqual({
            "ANSIBLE_STDOUT_CALLBACK": "custom", "ANSIBLE_CALLBACKS_ENABLED": "timer,idarsi_progress",
            "ANSIBLE_CALLBACK_PLUGINS": "/configured:/defaults:/trusted",
        }, effective)
        self.assertTrue(all(type(value) is str for value in effective.values()))
        registry = vectors()["normal_converge"]
        registry["execution_token"] = ConfigString(EXECUTION)
        with self.assertRaises(ValueError):
            p.validate_registry(registry, execution_token=EXECUTION, helper=HELPER)
        for malformed in ((True, [], []), ("default", [True], []), ("default", [], [1])):
            with self.assertRaises(ValueError):
                p.callback_environment({}, "/trusted", resolver=lambda *_: malformed)

    def test_effective_configuration_preserves_stdout_notifications_paths_and_every_unrelated_key(self):
        original = {"SENTINEL": "scenario-verifier-resolved", "PYTHONPATH": "/fixture/support",
                    "ANSIBLE_CONFIG": "/fixture/resolved.cfg", "ANSIBLE_STDOUT_CALLBACK": "custom",
                    "ANSIBLE_CALLBACKS_ENABLED": "timer", "ANSIBLE_CALLBACK_PLUGINS": "./relative:~/home"}
        saved = dict(original)
        resolver = Mock(return_value=("custom", ["timer", "other"], ["/absolute", "/resolved/relative", "/home/fixture"]))
        effective = p.callback_environment(original, "/trusted/callbacks", resolver=resolver, cwd="/fixture/cwd")
        resolver.assert_called_once_with(original, "/fixture/cwd")
        self.assertEqual(saved, original)
        self.assertEqual("custom", effective["ANSIBLE_STDOUT_CALLBACK"])
        self.assertEqual("timer,other,idarsi_progress", effective["ANSIBLE_CALLBACKS_ENABLED"])
        self.assertEqual("./relative:~/home:/trusted/callbacks",
                         effective["ANSIBLE_CALLBACK_PLUGINS"])
        for key in ("SENTINEL", "PYTHONPATH", "ANSIBLE_CONFIG"):
            self.assertEqual(original[key], effective[key])

    def test_default_callbacks_are_additive_and_no_duplicate_plugin_or_path(self):
        effective = p.callback_environment({}, "/trusted", resolver=lambda *_: (
            "default", ["idarsi_progress"], ["/defaults", "/trusted"],
        ))
        self.assertEqual("default", effective["ANSIBLE_STDOUT_CALLBACK"])
        self.assertEqual("idarsi_progress", effective["ANSIBLE_CALLBACKS_ENABLED"])
        self.assertEqual("/defaults:/trusted", effective["ANSIBLE_CALLBACK_PLUGINS"])

    def test_installed_api_resolver_receives_only_effective_env_and_restores_process_on_failure(self):
        manager_module = ModuleType("ansible.config.manager")
        observed = []
        class Manager:
            def __init__(self):
                observed.append(dict(os.environ))
            def get_config_value(self, key, variables=None):
                if key == "CALLBACKS_ENABLED":
                    raise KeyboardInterrupt("diagnostic resolver")
                return "default"
        manager_module.ConfigManager = Manager
        before = dict(os.environ)
        cwd = os.getcwd()
        with patch.dict(sys.modules, {"ansible.config.manager": manager_module}):
            with self.assertRaises(KeyboardInterrupt):
                p._resolved_callbacks({"ONLY_EFFECTIVE": "yes"}, cwd)
        self.assertEqual([{"ONLY_EFFECTIVE": "yes"}], observed)
        self.assertEqual(before, dict(os.environ))
        self.assertEqual(cwd, os.getcwd())


class RealConfigApiTests(unittest.TestCase):
    """Installed config API only: no Ansible/Molecule CLI or child processes."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        self.config = self.root / "ansible.cfg"
        self.config.write_text("[defaults]\nstdout_callback = custom\ncallbacks_enabled = timer,other\n")
        self.environment = {
            "HOME": str(self.home), "ANSIBLE_CONFIG": str(self.config),
            "ANSIBLE_LOCAL_TEMP": str(self.root / "local-tmp"), "SENTINEL": "resolved-child",
        }
        self.parent_environment = dict(os.environ)
        self.parent_cwd = os.getcwd()
        self.addCleanup(self.assert_parent_restored)

    def assert_parent_restored(self):
        self.assertEqual(self.parent_environment, dict(os.environ))
        self.assertEqual(self.parent_cwd, os.getcwd())

    def resolve(self, environment=None):
        environment = dict(self.environment if environment is None else environment)
        before = dict(environment)
        config_before = self.config.read_bytes()
        effective = p.callback_environment(environment, "/trusted/callbacks", cwd=str(self.root))
        self.assertEqual(before, environment)
        self.assertEqual(config_before, self.config.read_bytes())
        self.assertEqual("custom", effective["ANSIBLE_STDOUT_CALLBACK"])
        self.assertEqual("timer,other,idarsi_progress", effective["ANSIBLE_CALLBACKS_ENABLED"])
        self.assertEqual("resolved-child", effective["SENTINEL"])
        self.assertNotIn("{{", effective["ANSIBLE_CALLBACK_PLUGINS"])
        self.assertNotIn("}}", effective["ANSIBLE_CALLBACK_PLUGINS"])
        return effective

    def test_default_template_uses_effective_home_without_path_override(self):
        effective = self.resolve()
        self.assertEqual([
            str(self.home / ".ansible/plugins/callback"),
            "/usr/share/ansible/plugins/callback", "/trusted/callbacks",
        ], effective["ANSIBLE_CALLBACK_PLUGINS"].split(os.pathsep))

    def test_ansible_home_env_precedence_and_fresh_context_on_each_resolution(self):
        self.config.write_text(self.config.read_text() + "home = ./ini-home\n")
        for name in ("first-child-home", "second-child-home"):
            home = self.root / name
            effective = self.resolve({**self.environment, "ANSIBLE_HOME": str(home)})
            self.assertEqual([
                str(home / "plugins/callback"), "/usr/share/ansible/plugins/callback", "/trusted/callbacks",
            ], effective["ANSIBLE_CALLBACK_PLUGINS"].split(os.pathsep))
        # The same imported API now uses INI, not either previous env/cache.
        effective = self.resolve()
        self.assertEqual(str(self.root / "ini-home/plugins/callback"),
                         effective["ANSIBLE_CALLBACK_PLUGINS"].split(os.pathsep)[0])

    def test_configured_paths_keep_config_relative_home_and_absolute_semantics(self):
        self.config.write_text(self.config.read_text() +
                               "callback_plugins = ./relative:~/notifications:/fixture/absolute\n")
        effective = self.resolve()
        self.assertEqual([
            str(self.root / "relative"), str(self.home / "notifications"),
            "/fixture/absolute", "/trusted/callbacks",
        ], effective["ANSIBLE_CALLBACK_PLUGINS"].split(os.pathsep))

    def test_explicit_environment_path_override_keeps_literal_child_semantics(self):
        self.config.write_text(self.config.read_text() + "callback_plugins = ./not-effective\n")
        effective = self.resolve({
            **self.environment, "ANSIBLE_CALLBACK_PLUGINS": "./relative:~/notifications:/fixture/absolute",
        })
        self.assertEqual("./relative:~/notifications:/fixture/absolute:/trusted/callbacks",
                         effective["ANSIBLE_CALLBACK_PLUGINS"])

    def test_actual_modern_tagged_configuration_values_are_supported(self):
        try:
            from ansible._internal._datatag._tags import Origin
        except ImportError:
            self.skipTest("this controller predates tagged config values")
        tag = Origin(description="synthetic config boundary")
        stdout = tag.tag("custom")
        enabled = tag.tag([tag.tag("timer")])
        paths = tag.tag([tag.tag("/configured"), tag.tag("/defaults")])
        self.assertIsNot(str, type(stdout))
        self.assertIsNot(list, type(enabled))
        effective = p.callback_environment(self.environment, "/trusted", resolver=lambda *_: (
            stdout, enabled, paths,
        ))
        self.assertEqual("custom", effective["ANSIBLE_STDOUT_CALLBACK"])
        self.assertEqual("timer,idarsi_progress", effective["ANSIBLE_CALLBACKS_ENABLED"])
        self.assertEqual("/configured:/defaults:/trusted", effective["ANSIBLE_CALLBACK_PLUGINS"])
        self.assertTrue(all(type(effective[key]) is str for key in (
            "ANSIBLE_STDOUT_CALLBACK", "ANSIBLE_CALLBACKS_ENABLED", "ANSIBLE_CALLBACK_PLUGINS",
        )))

    def test_invalid_real_config_restores_environment_and_working_directory(self):
        self.config.write_text("invalid configuration with no section\n")
        with self.assertRaises(Exception):
            p._resolved_callbacks(self.environment, str(self.root))


class BridgeTests(PrivateFixture):
    def setUp(self):
        super().setUp()
        self.publications = []
        self.sink = SimpleNamespace(publish=lambda r: self.publications.append(copy.deepcopy(r)))
        self.bridge = p.Bridge(self.options, self.sink, resolver=lambda *_: (
            "default", ["timer"], ["/fixture/callbacks"],
        ))
        self.config = SimpleNamespace(scenario_path=str(self.root))
        self.scenario = SimpleNamespace(sequence=vectors()["normal_converge"]["actions"], config=self.config)
        self.observed = []
        test = self
        class Playbook:
            def __init__(self, exists=True):
                self._env = dict(test.environment, SENTINEL="effective")
                self._config = test.config
                self._playbook = "fixture.yml" if exists else None
            def execute(self, action_args=None):
                test.observed.append(dict(self._env))
                return "original output"
        self.Playbook = Playbook
        self.action_calls = []
        def execute_subcommand(config, subcommand_and_args):
            self.action_calls.append(subcommand_and_args)
            if subcommand_and_args in ("converge", "idempotence"):
                return self.Playbook().execute()
            return "no ansible"
        def execute_scenario(scenario):
            for action in scenario.sequence:
                self.base.execute_subcommand(scenario.config, action)
            return "scenario result"
        self.base = SimpleNamespace(execute_scenario=execute_scenario, execute_subcommand=execute_subcommand)

    def test_complete_plan_repeated_actions_and_skipped_no_ansible_occurrences_count(self):
        original = (self.base.execute_scenario, self.base.execute_subcommand, self.Playbook.execute)
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.assertEqual("scenario result", self.base.execute_scenario(self.scenario))
        self.assertEqual(original, (self.base.execute_scenario, self.base.execute_subcommand, self.Playbook.execute))
        self.assertEqual(self.scenario.sequence, self.action_calls)
        invocations = self.bridge.registry["invocations"]
        self.assertEqual([7, 8], [v["occurrence"] for v in invocations])
        self.assertEqual([1, 2], [v["slot"] for v in invocations])
        self.assertEqual(["returned"] * 2, [v["state"] for v in invocations])
        normal = [r["current"]["index"] for r in self.publications
                  if r["current"] and r["current"]["state"] == "active"]
        self.assertTrue(set(range(1, 13)).issubset(normal))
        for env, invocation in zip(self.observed, invocations):
            self.assertEqual(str(invocation["slot"]), env["IDARSI_PROGRESS_SLOT"])
            self.assertEqual(invocation["invocation_id"], env["IDARSI_PROGRESS_INVOCATION"])
            self.assertEqual("effective", env["SENTINEL"])
            self.assertEqual("timer,idarsi_progress", env["ANSIBLE_CALLBACKS_ENABLED"])
        p.validate_registry(self.bridge.registry, execution_token=EXECUTION, helper=HELPER)

    def test_multiple_playbooks_same_occurrence_have_distinct_nonreused_slots_and_restore_env(self):
        playbook = self.Playbook()
        original = playbook._env
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.enter_action(self.config, "dependency")
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.assertEqual("original output", playbook.execute(["--check"]))
            self.assertEqual("original output", playbook.execute())
        self.assertIs(original, playbook._env)
        invocations = self.bridge.registry["invocations"]
        self.assertEqual([1, 1], [v["occurrence"] for v in invocations])
        self.assertEqual(2, len({v["invocation_id"] for v in invocations}))

    def test_active_binding_is_published_before_any_child_telemetry_injection(self):
        def publish(registry):
            invocation = registry["invocations"][-1] if registry["invocations"] else None
            if invocation and invocation["state"] == "active":
                self.assertFalse(self.observed)
        self.sink.publish = publish
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.enter_action(self.config, "dependency")
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.Playbook().execute()

    def test_prepublication_failure_calls_original_once_with_unmodified_environment(self):
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.enter_action(self.config, "dependency")
        self.sink.publish = Mock(side_effect=KeyboardInterrupt("diagnostic"))
        playbook = self.Playbook()
        saved = dict(playbook._env)
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.assertEqual("original output", playbook.execute())
        self.assertEqual([saved], self.observed)
        self.assertTrue(self.bridge.disabled)
        self.assertEqual(2, self.bridge.next_slot)

    def test_postpublication_failure_preserves_original_exception_identity_and_env(self):
        for exception in (ValueError("original"), KeyboardInterrupt("execution"), SystemExit(9)):
            original_env = dict(self.environment)
            playbook = self.Playbook()
            playbook._env = original_env
            self.bridge = p.Bridge(self.options, self.sink, resolver=lambda *_: ("default", [], []))
            self.bridge.enter_scenario(self.scenario, False)
            self.bridge.enter_action(self.config, "dependency")
            calls = []
            def execute(instance, action_args=None):
                calls.append(1)
                self.sink.publish = Mock(side_effect=SystemExit("diagnostic publication"))
                raise exception
            self.Playbook.execute = execute
            with p.instrument(self.base, self.Playbook, self.bridge):
                with self.assertRaises(type(exception)) as caught:
                    playbook.execute()
            self.assertIs(exception, caught.exception)
            self.assertIs(original_env, playbook._env)
            self.assertEqual([1], calls)
            self.sink.publish = lambda r: None

    def test_postpublication_diagnostic_interrupt_preserves_zero_and_nonzero_returns(self):
        for code in (0, 7):
            bridge = p.Bridge(self.options, self.sink, resolver=lambda *_: ("default", [], []))
            bridge.enter_scenario(self.scenario, False)
            bridge.enter_action(self.config, "dependency")
            playbook = self.Playbook()
            original = playbook._env
            calls = []
            def execute(instance, action_args=None):
                calls.append(dict(instance._env))
                self.sink.publish = Mock(side_effect=KeyboardInterrupt("diagnostic publication"))
                return code
            self.Playbook.execute = execute
            with p.instrument(self.base, self.Playbook, bridge):
                self.assertEqual(code, playbook.execute())
            self.assertEqual(1, len(calls))
            self.assertIn("IDARSI_PROGRESS_SLOT", calls[0])
            self.assertIs(original, playbook._env)
            self.sink.publish = lambda r: None

    def test_resolver_interrupt_leaves_original_environment_and_execution_unchanged(self):
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.enter_action(self.config, "dependency")
        self.bridge.resolver = Mock(side_effect=SystemExit("diagnostic resolver"))
        playbook = self.Playbook()
        original = playbook._env
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.assertEqual("original output", playbook.execute())
        self.assertIs(original, playbook._env)
        self.assertEqual([original], self.observed)
        self.assertEqual([], self.bridge.registry["invocations"])

    def test_invalid_resolver_values_or_unresolved_template_never_partially_inject(self):
        for result in (
            ("default", ["timer"], ["{{ ANSIBLE_HOME }}/plugins/callback"]),
            ("default", [False], ["/configured"]),
        ):
            bridge = p.Bridge(self.options, self.sink, resolver=lambda *_: result)
            bridge.enter_scenario(self.scenario, False)
            bridge.enter_action(self.config, "dependency")
            playbook = self.Playbook()
            original = playbook._env
            before = len(self.observed)
            with p.instrument(self.base, self.Playbook, bridge):
                self.assertEqual("original output", playbook.execute())
            self.assertIs(original, playbook._env)
            self.assertEqual([original], self.observed[before:])
            self.assertEqual([], bridge.registry["invocations"])
            self.assertTrue(bridge.disabled)

    def test_no_playbook_no_invocation(self):
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.enter_action(self.config, "dependency")
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.Playbook(exists=False).execute()
        self.assertEqual([], self.bridge.registry["invocations"])
        self.assertNotIn("IDARSI_PROGRESS_SLOT", self.observed[0])

    def test_action_mismatch_does_not_search_forward_for_name(self):
        self.bridge.enter_scenario(self.scenario, False)
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.base.execute_subcommand(self.config, "converge")
        self.assertEqual(["converge"], self.action_calls)
        self.assertEqual("unknown", self.bridge.registry["state"])
        self.assertIsNone(self.bridge.registry["current"])
        self.assertNotIn("IDARSI_PROGRESS_SLOT", self.observed[0])

    def test_failure_cleanup_is_outside_normal_scope_never_last_plan_index(self):
        original_error = ValueError("scenario")
        def execute_scenario(scenario):
            self.base.execute_subcommand(scenario.config, "dependency")
            raise original_error
        self.base.execute_scenario = execute_scenario
        with p.instrument(self.base, self.Playbook, self.bridge):
            with self.assertRaises(ValueError) as caught:
                self.base.execute_scenario(self.scenario)
            self.base.execute_subcommand(self.config, "destroy")
            self.bridge.enter_action(self.config, "cleanup")
            self.Playbook().execute()
        self.assertIs(original_error, caught.exception)
        self.assertEqual("cleanup", self.bridge.registry["current"]["kind"])
        self.assertIsNone(self.bridge.registry["current"]["index"])
        self.assertIsNone(self.bridge.registry["invocations"][-1]["occurrence"])
        self.assertEqual("cleanup", self.bridge.registry["invocations"][-1]["kind"])

    def test_nested_or_other_thread_or_second_scope_becomes_unknown_not_serialized(self):
        for mode in ("nested", "thread", "second"):
            bridge = p.Bridge(self.options, self.sink)
            bridge.enter_scenario(self.scenario, False)
            if mode == "nested":
                bridge.enter_action(self.config, "dependency")
                bridge.enter_action(self.config, "cleanup")
            elif mode == "thread":
                with patch.object(p.threading, "get_ident", return_value=bridge.owner + 1):
                    bridge.enter_action(self.config, "dependency")
            else:
                bridge.enter_scenario(self.scenario, False)
            self.assertEqual("unknown", bridge.registry["state"])
            self.assertIsNone(bridge.registry["current"])

    def test_invalid_or_oversized_plan_disables_without_truncation(self):
        for actions in ([], ["converge"] * 33, ["unrecognized"], iter(["converge"])):
            bridge = p.Bridge(self.options, self.sink)
            bridge.enter_scenario(SimpleNamespace(sequence=actions, config=self.config), False)
            self.assertTrue(bridge.disabled)
            self.assertIsNone(bridge.registry)

    def test_nested_instrumentation_disables_both_without_replacing_or_serializing(self):
        other = p.Bridge(self.options, self.sink)
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.bridge.enter_scenario(self.scenario, False)
            outer = self.base.execute_scenario
            with p.instrument(self.base, self.Playbook, other):
                self.assertIs(outer, self.base.execute_scenario)
                self.base.execute_subcommand(self.config, "converge")
        self.assertTrue(self.bridge.disabled)
        self.assertTrue(other.disabled)
        self.assertIsNone(other.registry)
        self.assertNotIn("IDARSI_PROGRESS_SLOT", self.observed[0])
        self.assertIsNone(p._active_bridge)

    def test_keyword_calls_are_forwarded_with_original_signature_and_results(self):
        with p.instrument(self.base, self.Playbook, self.bridge):
            self.assertEqual("scenario result", self.base.execute_scenario(scenario=self.scenario))
        self.assertEqual(self.scenario.sequence, self.action_calls)
        self.assertFalse(self.bridge.disabled)

    def test_missing_coverage_shared_state_is_unknown_and_cannot_restart_scope(self):
        self.bridge.enter_scenario(self.scenario, True)
        self.bridge.enter_scenario(self.scenario, False)
        self.assertTrue(self.bridge.disabled)
        self.assertIsNone(self.bridge.registry)

    def test_finished_bridge_cannot_restart_or_assign_any_later_invocation(self):
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.finish()
        finished = copy.deepcopy(self.bridge.registry)
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.enter_action(self.config, "dependency")
        self.assertIsNone(self.bridge.prepare_playbook(self.Playbook()))
        self.assertEqual(finished, self.bridge.registry)
        self.assertEqual("finished", self.bridge.registry["state"])

    def test_invocation64_disables_and_clears_current_without_slot_reuse(self):
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.enter_action(self.config, "dependency")
        with p.instrument(self.base, self.Playbook, self.bridge):
            for _ in range(64):
                self.Playbook().execute()
        invocations = self.bridge.registry["invocations"]
        self.assertEqual(list(range(1, 64)), [v["slot"] for v in invocations])
        self.assertEqual(64, len(self.observed))
        self.assertNotIn("IDARSI_PROGRESS_SLOT", self.observed[-1])
        self.assertEqual("unknown", self.bridge.registry["state"])
        self.assertIsNone(self.bridge.registry["current"])

    def test_changed_effective_parent_binding_does_not_inject_telemetry(self):
        self.bridge.enter_scenario(self.scenario, False)
        self.bridge.enter_action(self.config, "dependency")
        playbook = self.Playbook()
        playbook._env["IDARSI_PROGRESS_EXECUTION"] = "5" * 32
        with p.instrument(self.base, self.Playbook, self.bridge):
            playbook.execute()
        self.assertNotIn("IDARSI_PROGRESS_SLOT", self.observed[0])
        self.assertTrue(self.bridge.disabled)


class DispatchTests(PrivateFixture):
    def modules(self, version="6.0.3", *, wrong_shape=False):
        molecule = ModuleType("molecule")
        shell = ModuleType("molecule.shell")
        command = ModuleType("molecule.command")
        provisioner = ModuleType("molecule.provisioner")
        playbook_module = ModuleType("molecule.provisioner.ansible_playbook")
        base = ModuleType("molecule.command.base")
        def execute_scenario(scenario):
            return None
        def modern(scenario, *, shared_state=False):
            return None
        def execute_subcommand(config, subcommand_and_args):
            return None
        def modern_sub(current_config, subcommand_and_args):
            return None
        class Playbook:
            def execute(self, action_args=None):
                return "output"
        base.execute_scenario = modern if version == "26.8.0" else execute_scenario
        base.execute_subcommand = modern_sub if version == "26.8.0" else execute_subcommand
        if wrong_shape:
            base.execute_subcommand = lambda *args: None
        command.base = base
        playbook_module.AnsiblePlaybook = Playbook
        shell.main = Mock(return_value=7)
        modules = {m.__name__: m for m in (molecule, shell, command, base, provisioner, playbook_module)}
        return modules, shell, base, Playbook

    def test_both_qualified_shapes_wrap_only_during_original_cli_dispatch(self):
        for version in ("6.0.3", "26.8.0"):
            modules, shell, base, playbook = self.modules(version)
            original = base.execute_scenario
            def cli():
                self.assertIsNot(original, base.execute_scenario)
                return 7
            shell.main.side_effect = cli
            with patch.dict(sys.modules, modules), patch.dict(os.environ, self.environment, clear=True), patch.object(
                p.importlib.metadata, "version", return_value=version,
            ), patch.object(p, "Channel") as channel:
                self.assertEqual(7, p.main())
            shell.main.assert_called_once_with()
            channel.assert_called_once_with(str(self.directory))
            self.assertIs(original, base.execute_scenario)

    def test_unknown_version_or_shape_calls_cli_once_without_channel_or_patches(self):
        for version, bad in (("99.0", False), ("6.0.3", True), ("26.8.0", True)):
            modules, shell, base, playbook = self.modules(version, wrong_shape=bad)
            original = base.execute_scenario
            with patch.dict(sys.modules, modules), patch.dict(os.environ, self.environment, clear=True), patch.object(
                p.importlib.metadata, "version", return_value=version,
            ), patch.object(p, "Channel") as channel:
                self.assertEqual(7, p.main())
            channel.assert_not_called()
            shell.main.assert_called_once_with()
            self.assertIs(original, base.execute_scenario)

    def test_genuine_cli_interrupt_is_preserved_even_if_diagnostic_finalization_fails(self):
        modules, shell, base, playbook = self.modules()
        original = base.execute_scenario
        exception = KeyboardInterrupt("actual CLI")
        shell.main.side_effect = exception
        with patch.dict(sys.modules, modules), patch.dict(os.environ, self.environment, clear=True), patch.object(
            p.importlib.metadata, "version", return_value="6.0.3",
        ), patch.object(p, "Channel") as channel, patch.object(p.Bridge, "finish", side_effect=SystemExit(99)):
            with self.assertRaises(KeyboardInterrupt) as caught:
                p.main()
        self.assertIs(exception, caught.exception)
        self.assertIs(original, base.execute_scenario)
        channel.return_value.close.assert_called_once_with()

    def test_invalid_optin_keeps_original_installed_cli_semantics(self):
        modules, shell, base, playbook = self.modules()
        with patch.dict(sys.modules, modules), patch.dict(os.environ, {}, clear=True), patch.object(p, "Channel") as channel:
            self.assertEqual(7, p.main())
        channel.assert_not_called()
        shell.main.assert_called_once_with()

    def test_instrumentation_entry_fault_does_not_prevent_original_cli(self):
        modules, shell, base, playbook = self.modules()
        with patch.dict(sys.modules, modules), patch.dict(os.environ, self.environment, clear=True), patch.object(
            p.importlib.metadata, "version", return_value="6.0.3",
        ), patch.object(p, "Channel"), patch.object(
            p.functools, "wraps", side_effect=KeyboardInterrupt("optional wrapper setup"),
        ):
            self.assertEqual(7, p.main())
        shell.main.assert_called_once_with()
        self.assertIsNone(p._active_bridge)


class ManagedDispatchTests(PrivateFixture):
    def test_cli_keeps_default_argv_or_selected_bridge_in_existing_spawn_path(self):
        from isolated_runs import cli
        from isolated_runs.state import Store
        for enabled in (False, True):
            store = Store(self.root / ("enabled-state" if enabled else "ordinary-state"))
            args = SimpleNamespace(role=str(self.root), scenario="fixture", backend="kvm")
            child = SimpleNamespace(poll=lambda: 0, returncode=0, wait=lambda: 0)
            environment = {k: v for k, v in self.environment.items() if k != "IDARSI_RUN_ID"} if enabled else {}
            selected = ["/fixture/controller/bin/python3", str(ROOT / "scripts/progress-molecule"),
                        "test", "--scenario-name", "fixture"]
            captured = []
            def spawn(store, data, command, env, cwd):
                # The real allocation/journal and early identity still precede spawn.
                self.assertEqual("running", store.load(data["id"])["status"])
                self.assertEqual(data["id"], env["IDARSI_RUN_ID"])
                self.assertEqual(["Run ID: " + data["id"]], out.getvalue().splitlines())
                captured.append(command)
                return child
            with ExitStack() as stack:
                out = stack.enter_context(redirect_stdout(io.StringIO()))
                stack.enter_context(patch.object(cli.shutil, "which", return_value="/fixture/tool"))
                stack.enter_context(patch.object(cli, "managed_environment", return_value=environment))
                stack.enter_context(patch.object(cli, "parse_configuration", return_value={"platforms": []}))
                stack.enter_context(patch.object(cli, "validate_platforms", side_effect=lambda _, platforms, *a, **kw: platforms))
                stack.enter_context(patch.object(cli, "podman_context", return_value={}))
                stack.enter_context(patch.object(cli, "discover", return_value=[]))
                stack.enter_context(patch.object(cli.signal, "signal", return_value=None))
                stack.enter_context(patch.object(cli, "spawn", side_effect=spawn))
                cleanup = stack.enter_context(patch.object(cli, "cleanup_locked"))
                selection = stack.enter_context(patch.object(p, "molecule_argv", return_value=selected))
                self.assertEqual(0, cli.run(args, store))
            self.assertEqual([selected if enabled else ["molecule", "test", "--scenario-name", "fixture"]], captured)
            self.assertEqual(int(enabled), selection.call_count)
            cleanup.assert_called_once()


if __name__ == "__main__":
    unittest.main()
