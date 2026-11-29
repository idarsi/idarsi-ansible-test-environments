"""Private version-gated progress correlation, never lifecycle authority.

Python 3.9 compatible. No TUI imports, task payloads, backend queries or alternate
Molecule action dispatcher. Diagnostic catches never enclose original execution.
"""

import contextlib
import functools
import importlib.metadata
import inspect
import json
import math
import os
from pathlib import Path
import re
import stat
import threading
import uuid

ACTIONS = frozenset({
    "dependency", "cleanup", "destroy", "syntax", "create", "prepare",
    "converge", "idempotence", "side_effect", "verify", "check",
})
MAX_BYTES = 16384
MAX_SEQUENCE = 2 ** 31 - 1
MAX_INVOCATIONS = 63
MAX_FILES = 128
MAX_CHANNEL_BYTES = 2 * 1024 * 1024
VERSIONS = {"6.0.3", "26.8.0"}
PARENT_KEYS = (
    "IDARSI_PROGRESS_PROTOCOL", "IDARSI_PROGRESS_DIRECTORY",
    "IDARSI_PROGRESS_EXECUTION", "IDARSI_PROGRESS_CALLBACK_DIRECTORY",
)
_TOKEN = re.compile(r"[0-9a-f]{32}\Z")
_active_bridge = None


def integer(value, minimum=1, maximum=MAX_SEQUENCE):
    return type(value) is int and minimum <= value <= maximum


def token(value):
    return type(value) is str and _TOKEN.fullmatch(value) is not None


def helper_uuid(value):
    return type(value) is str and str(uuid.UUID(value)) == value


def validate_registry(value, *, execution_token, helper, scope_id=None, previous=None):
    """Strict wire validation plus independently supplied ownership/latch checks."""
    fields = {"version", "execution_token", "helper_uuid", "scope_id", "sequence",
              "state", "actions", "current", "invocations"}
    if (type(value) is not dict or set(value) != fields
            or type(value["version"]) is not int or value["version"] != 1
            or not token(value["execution_token"]) or value["execution_token"] != execution_token
            or value["helper_uuid"] != helper
            or (value["helper_uuid"] is not None and not helper_uuid(value["helper_uuid"]))
            or not token(value["scope_id"]) or (scope_id is not None and value["scope_id"] != scope_id)
            or not integer(value["sequence"]) or value["state"] not in ("active", "finished", "unknown")
            or type(value["actions"]) is not list or not 1 <= len(value["actions"]) <= 32
            or any(type(a) is not str or a not in ACTIONS for a in value["actions"])
            or type(value["invocations"]) is not list or len(value["invocations"]) > MAX_INVOCATIONS):
        raise ValueError("invalid progress registry")
    current = value["current"]
    if current is not None:
        if (type(current) is not dict or set(current) != {"kind", "action", "index", "state"}
                or current["kind"] not in ("normal", "cleanup", "unknown")
                or current["state"] not in ("active", "returned", "raised")
                or (current["action"] is not None
                    and (type(current["action"]) is not str or current["action"] not in ACTIONS))):
            raise ValueError("invalid progress current")
        if current["kind"] == "normal":
            if (not integer(current["index"], maximum=len(value["actions"]))
                    or current["action"] != value["actions"][current["index"] - 1]):
                raise ValueError("invalid normal occurrence")
        elif current["index"] is not None:
            raise ValueError("non-normal occurrence")
    slots, invocations = set(), set()
    for invocation in value["invocations"]:
        if (type(invocation) is not dict or set(invocation) != {
            "slot", "invocation_id", "occurrence", "kind", "state",
        } or not integer(invocation["slot"], maximum=MAX_INVOCATIONS)
                or not token(invocation["invocation_id"])
                or invocation["kind"] not in ("normal", "cleanup", "unknown")
                or invocation["state"] not in ("active", "returned", "raised")
                or invocation["slot"] in slots or invocation["invocation_id"] in invocations):
            raise ValueError("invalid progress invocation")
        if invocation["kind"] == "normal":
            if not integer(invocation["occurrence"], maximum=len(value["actions"])):
                raise ValueError("invalid invocation occurrence")
        elif invocation["occurrence"] is not None:
            raise ValueError("non-normal invocation occurrence")
        slots.add(invocation["slot"])
        invocations.add(invocation["invocation_id"])
    if previous is not None:
        if (any(value[k] != previous[k] for k in (
            "execution_token", "helper_uuid", "scope_id", "actions",
        )) or value["sequence"] <= previous["sequence"]
                or (previous["state"] != "active" and value["state"] != previous["state"])):
            raise ValueError("progress scope cannot revive or regress")
        old = {v["slot"]: v for v in previous["invocations"]}
        new = {v["slot"]: v for v in value["invocations"]}
        for slot, invocation in old.items():
            if (slot not in new or any(new[slot][k] != invocation[k] for k in (
                "invocation_id", "occurrence", "kind",
            )) or (invocation["state"] != "active" and new[slot]["state"] != invocation["state"])):
                raise ValueError("invocation cannot disappear, rebind or revive")
    return value


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate progress key")
        result[key] = value
    return result


def _finite(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("nonfinite progress number")
    return result


def decode_registry(raw, **binding):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError("oversized progress registry")
    def nonfinite(value):
        raise ValueError("nonfinite progress number")
    return validate_registry(json.loads(
        raw, object_pairs_hook=_pairs, parse_constant=nonfinite, parse_float=_finite,
    ), **binding)


def _directory(path, private=False):
    """Pin an absolute, no-follow directory, checking every component."""
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("nonabsolute progress directory")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            sticky_root = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
            if info.st_uid not in (0, os.getuid()) or (info.st_mode & 0o022 and not sticky_root):
                raise ValueError("unsafe progress ancestor")
        info = os.fstat(fd)
        if private and (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError("unsafe progress directory")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _file(info):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > MAX_BYTES):
        raise ValueError("unsafe progress file")


def _callback_directory(path):
    """Validate a caller-selected trusted distribution, never import its code."""
    fd = _directory(path)
    try:
        info = os.stat("idarsi_progress.py", dir_fd=fd, follow_symlinks=False)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
                or info.st_mode & 0o022 or info.st_nlink != 1):
            raise ValueError("unsafe callback")
    finally:
        os.close(fd)
    parent = _directory(Path(path).parent)
    try:
        for name in ("task_progress.py", "progress_transport.py"):
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid())
                    or info.st_mode & 0o022 or info.st_nlink != 1):
                raise ValueError("unsafe callback support")
    finally:
        os.close(parent)
    return str(Path(path))


def opt_in(environment, *, legacy=False):
    """Validate opt-in only; invalid diagnostics never change managed execution."""
    if environment.get("IDARSI_PROGRESS_PROTOCOL") != "1":
        raise ValueError("progress not enabled")
    if not token(environment.get("IDARSI_PROGRESS_EXECUTION")):
        raise ValueError("invalid progress execution")
    fd = _directory(environment.get("IDARSI_PROGRESS_DIRECTORY", ""), private=True)
    os.close(fd)
    callback = _callback_directory(environment.get("IDARSI_PROGRESS_CALLBACK_DIRECTORY", ""))
    helper = environment.get("IDARSI_RUN_ID")
    if (helper is None and not legacy) or (helper is not None and not helper_uuid(helper)):
        raise ValueError("invalid helper UUID")
    return {"directory": environment["IDARSI_PROGRESS_DIRECTORY"],
            "callback": callback, "execution": environment["IDARSI_PROGRESS_EXECUTION"],
            "helper": helper}


def molecule_argv(environment, scenario, repository):
    ordinary = ["molecule", "test", "--scenario-name", scenario]
    try:
        opt_in(environment)
        from .existing_config import approved_controller
        approved_controller(environment)
        # Keep the selected lexical venv prefix, NOT the interpreter's realpath.
        python = Path(environment["VIRTUAL_ENV"]) / "bin/python3"
        if not python.is_file():
            return ordinary
        return [str(python), str(repository / "scripts/progress-molecule"),
                "test", "--scenario-name", scenario]
    except BaseException:
        return ordinary


class Channel:
    """One parent writer, registry slot 000, no slot allocation by callbacks."""

    def __init__(self, directory):
        self.fd = _directory(directory, private=True)
        self.pending = None
        try:
            count, _ = self.check()
            if count:
                raise ValueError("progress channel already used")
            self.pending = os.open(
                "000.tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600, dir_fd=self.fd,
            )
            os.fchmod(self.pending, 0o600)
        except BaseException:
            if self.pending is not None:
                os.close(self.pending)
            os.close(self.fd)
            raise

    def check(self):
        info = os.fstat(self.fd)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("unsafe progress channel")
        total, count = 0, 0
        with os.scandir(self.fd) as entries:
            for entry in entries:
                count += 1
                if count > MAX_FILES:
                    raise ValueError("progress channel capacity")
                if not re.fullmatch(r"0[0-5][0-9]\.(json|tmp)|06[0-3]\.(json|tmp)", entry.name):
                    raise ValueError("unknown progress channel file")
                info = entry.stat(follow_symlinks=False)
                _file(info)
                total += info.st_size
        if total > MAX_CHANNEL_BYTES:
            raise ValueError("progress channel byte capacity")
        return count, total

    def publish(self, value):
        validate_registry(value, execution_token=value["execution_token"], helper=value["helper_uuid"])
        content = json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(content) > MAX_BYTES:
            raise ValueError("progress publication capacity")
        count, size = self.check()
        if count >= MAX_FILES or size + len(content) > MAX_CHANNEL_BYTES:
            raise ValueError("progress channel capacity")
        fd = self.pending
        self.pending = None
        if fd is None:
            fd = os.open("000.tmp", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=self.fd)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(content)
                stream.flush()
            _file(os.fstat(fd))
            held = os.fstat(fd)
            named = os.stat("000.tmp", dir_fd=self.fd, follow_symlinks=False)
            _file(named)
            if (held.st_dev, held.st_ino) != (named.st_dev, named.st_ino):
                raise ValueError("progress temporary replaced")
            os.replace("000.tmp", "000.json", src_dir_fd=self.fd, dst_dir_fd=self.fd)
        finally:
            os.close(fd)
        # A failed publication is never repaired or garbage-collected here.

    def close(self):
        try:
            if self.pending is not None:
                os.close(self.pending)
                self.pending = None
        finally:
            os.close(self.fd)


def _resolved_callbacks(environment, cwd=None):
    """Use this controller's Ansible resolver against ONLY the effective env."""
    saved = dict(os.environ)
    directory = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
    try:
        if cwd is not None:
            os.chdir(cwd)
        os.environ.clear()
        os.environ.update(environment)
        from ansible.config.manager import ConfigManager
        manager = ConfigManager()
        # constants.py resolves these defaults with variables=vars(), where
        # ANSIBLE_HOME has already been initialized. Recreate the relevant
        # context from THIS fresh manager, never cached parent constants. Do not
        # initialize unrelated settings (some create temporary directories).
        variables = {}
        variables["ANSIBLE_HOME"] = manager.get_config_value("ANSIBLE_HOME", variables=variables)
        return (
            manager.get_config_value("DEFAULT_STDOUT_CALLBACK", variables=variables),
            manager.get_config_value("CALLBACKS_ENABLED", variables=variables),
            manager.get_config_value("DEFAULT_CALLBACK_PLUGIN_PATH", variables=variables),
        )
    finally:
        os.environ.clear()
        os.environ.update(saved)
        try:
            os.fchdir(directory)
        finally:
            os.close(directory)


def callback_environment(original, callback, *, resolver=_resolved_callbacks, cwd=None):
    """Add to fully resolved playbook env; never merge raw Molecule sections."""
    effective = dict(original)
    stdout, enabled, paths = resolver(dict(effective), cwd)
    if (not isinstance(stdout, str) or not isinstance(enabled, (list, tuple))
            or not isinstance(paths, (list, tuple))
            or any(not isinstance(v, str) for v in (*enabled, *paths))):
        raise ValueError("unsupported callback configuration")
    # Modern Ansible config values may carry str/list subclasses with tags.
    # Normalize only this API boundary; the registry/wire schema stays strict.
    stdout = str(stdout)
    enabled = [str(value) for value in enabled]
    paths = [str(value) for value in paths]
    # An explicit search-path string already has the child's cwd/HOME semantics.
    # Preserve it literally; resolver defaults/config-file paths are used only
    # when there is no effective environment override.
    raw_paths = original.get("ANSIBLE_CALLBACK_PLUGINS")
    if raw_paths:
        if not isinstance(raw_paths, str):
            raise ValueError("unsupported callback path override")
        paths = [str(value) for value in raw_paths.split(os.pathsep)]
    if any("{{" in value or "}}" in value for value in (stdout, *enabled, *paths)):
        raise ValueError("unresolved callback configuration")
    if "idarsi_progress" not in enabled:
        enabled.append("idarsi_progress")
    if callback not in paths:
        paths.append(callback)
    # Resolved path semantics are preserved, including config-file relative paths.
    effective["ANSIBLE_STDOUT_CALLBACK"] = stdout
    effective["ANSIBLE_CALLBACKS_ENABLED"] = ",".join(enabled)
    effective["ANSIBLE_CALLBACK_PLUGINS"] = os.pathsep.join(paths)
    return effective


def diagnostic(function, *args, **kwargs):
    """Catch only diagnostic-origin work, never an original execution call."""
    try:
        return function(*args, **kwargs)
    except BaseException:
        return None


class Bridge:
    def __init__(self, options, channel, *, resolver=_resolved_callbacks):
        self.options, self.channel, self.resolver = options, channel, resolver
        self.scope_id = uuid.uuid4().hex
        self.owner = threading.get_ident()
        self.registry = None
        self.config = None
        self.scenario_active = self.action_active = self.playbook_active = False
        self.started = False
        self.cursor = 0
        self.next_slot = 1
        self.disabled = False

    def publish(self):
        self.registry["sequence"] += 1
        self.channel.publish(self.registry)

    def unknown(self):
        self.disabled = True
        if self.registry is not None:
            self.registry["state"] = "unknown"
            self.registry["current"] = None
            diagnostic(self.publish)

    def update(self, function, *args):
        try:
            return function(*args)
        except BaseException:
            diagnostic(self.unknown)
            return None

    def enter_scenario(self, scenario, shared_state):
        if self.disabled:
            return
        if self.started or self.owner != threading.get_ident() or shared_state:
            self.unknown()
            return
        self.started = True
        actions = scenario.sequence
        if (type(actions) not in (list, tuple) or not 1 <= len(actions) <= 32
                or any(type(a) is not str or a not in ACTIONS for a in actions)):
            self.unknown()
            return
        self.registry = {
            "version": 1, "execution_token": self.options["execution"],
            "helper_uuid": self.options["helper"], "scope_id": self.scope_id,
            "sequence": 0, "state": "active", "actions": list(actions),
            "current": None, "invocations": [],
        }
        self.config = scenario.config
        self.scenario_active = True
        self.publish()

    def enter_action(self, config, command):
        if self.disabled or self.registry is None:
            return
        if (self.owner != threading.get_ident() or self.action_active
                or config is not self.config or type(command) is not str):
            self.unknown()
            return
        action = command.split(" ")[0]
        if self.scenario_active:
            if (self.cursor >= len(self.registry["actions"])
                    or action != self.registry["actions"][self.cursor]):
                self.unknown()
                return
            self.cursor += 1
            kind, index = "normal", self.cursor
        elif action in ("cleanup", "destroy"):
            kind, index = "cleanup", None
        else:
            self.unknown()
            return
        self.action_active = True
        self.registry["current"] = {
            "kind": kind, "action": action, "index": index, "state": "active",
        }
        self.publish()

    def leave_action(self, state):
        if not self.disabled and self.action_active:
            self.registry["current"]["state"] = state
            self.publish()
        self.action_active = False

    def prepare_playbook(self, playbook):
        if self.disabled or self.registry is None:
            return None
        if (self.owner != threading.get_ident() or self.playbook_active
                or not self.action_active or playbook._config is not self.config):
            self.unknown()
            return None
        if not playbook._playbook:
            return None
        if self.next_slot > MAX_INVOCATIONS:
            self.unknown()
            return None
        original = playbook._env
        effective = callback_environment(
            original, self.options["callback"], resolver=self.resolver,
            cwd=playbook._config.scenario_path,
        )
        if (self.options["helper"] is not None
                and effective.get("IDARSI_RUN_ID") != self.options["helper"]):
            self.unknown()
            return None
        # The resolved environment must not change this parent's channel binding.
        for key, expected in zip(PARENT_KEYS, (
            "1", self.options["directory"], self.options["execution"], self.options["callback"],
        )):
            if effective.get(key) not in (None, expected):
                self.unknown()
                return None
            effective[key] = expected
        invocation = {
            "slot": self.next_slot, "invocation_id": uuid.uuid4().hex,
            "occurrence": self.registry["current"]["index"],
            "kind": self.registry["current"]["kind"], "state": "active",
        }
        self.next_slot += 1  # Never reuse a slot, even after a failed publication.
        self.registry["invocations"].append(invocation)
        self.publish()  # Binding MUST be visible before child telemetry injection.
        effective["IDARSI_PROGRESS_INVOCATION"] = invocation["invocation_id"]
        effective["IDARSI_PROGRESS_SLOT"] = str(invocation["slot"])
        self.playbook_active = True
        return original, effective, invocation

    def leave_playbook(self, invocation, state):
        invocation["state"] = state
        self.playbook_active = False
        if not self.disabled:
            self.publish()

    def finish(self):
        if self.registry is not None and not self.disabled:
            self.registry["state"] = "finished"
            self.registry["current"] = None
            self.publish()
            self.disabled = True


def qualified(version, base, playbook_class):
    """Require exact supported public/private call shapes before any dispatch."""
    expected = {
        "6.0.3": (["scenario"], ["config", "subcommand_and_args"]),
        "26.8.0": (["scenario", "shared_state"], ["current_config", "subcommand_and_args"]),
    }
    if version not in expected:
        return False
    scenario, subcommand = expected[version]
    signatures = [inspect.signature(f) for f in (
        base.execute_scenario, base.execute_subcommand, playbook_class.execute,
    )]
    if [list(s.parameters) for s in signatures] != [scenario, subcommand, ["self", "action_args"]]:
        return False
    for signature in signatures:
        if any(p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD) for p in signature.parameters.values()):
            return False
    return (signatures[2].parameters["action_args"].default is None
            and (version != "26.8.0" or (
                signatures[0].parameters["shared_state"].kind == inspect.Parameter.KEYWORD_ONLY
                and signatures[0].parameters["shared_state"].default is False)))


@contextlib.contextmanager
def instrument(base, playbook_class, bridge):
    """Narrow wrappers around originals. No global subprocess interception."""
    global _active_bridge
    if _active_bridge is not None:
        _active_bridge.update(_active_bridge.unknown)
        bridge.update(bridge.unknown)
        yield  # Nested/concurrent instrumentation is unknown, never serialized.
        return
    scenario = base.execute_scenario
    subcommand = base.execute_subcommand
    playbook = playbook_class.execute

    @functools.wraps(scenario)
    def execute_scenario(*args, **kwargs):
        def enter():
            bound = inspect.signature(scenario).bind(*args, **kwargs)
            bridge.enter_scenario(bound.arguments["scenario"], bound.arguments.get("shared_state", False))
        bridge.update(enter)
        try:
            return scenario(*args, **kwargs)
        finally:
            diagnostic(setattr, bridge, "scenario_active", False)

    @functools.wraps(subcommand)
    def execute_subcommand(*args, **kwargs):
        def enter():
            bound = inspect.signature(subcommand).bind(*args, **kwargs)
            config_name = next(iter(inspect.signature(subcommand).parameters))
            bridge.enter_action(bound.arguments[config_name], bound.arguments["subcommand_and_args"])
        bridge.update(enter)
        state = "raised"
        try:
            result = subcommand(*args, **kwargs)
            state = "returned"
            return result
        finally:
            bridge.update(bridge.leave_action, state)

    @functools.wraps(playbook)
    def execute(*args, **kwargs):
        def prepare():
            bound = inspect.signature(playbook).bind(*args, **kwargs)
            instance = bound.arguments[next(iter(inspect.signature(playbook).parameters))]
            return instance, bridge.prepare_playbook(instance)
        preparation = bridge.update(prepare)
        instance, prepared = preparation if preparation is not None else (None, None)
        if prepared is None:
            return playbook(*args, **kwargs)
        original, effective, invocation = prepared
        def inject():
            instance._env = effective
            return True
        if diagnostic(inject) is None:
            diagnostic(setattr, instance, "_env", original)
            bridge.update(bridge.unknown)
            return playbook(*args, **kwargs)
        state = "raised"
        try:
            result = playbook(*args, **kwargs)
            state = "returned"
            return result
        finally:
            diagnostic(setattr, instance, "_env", original)
            bridge.update(bridge.leave_playbook, invocation, state)

    _active_bridge = bridge
    try:
        base.execute_scenario = execute_scenario
        base.execute_subcommand = execute_subcommand
        playbook_class.execute = execute
    except BaseException:
        # Patch installation is diagnostic work; restore before ordinary dispatch.
        diagnostic(setattr, base, "execute_scenario", scenario)
        diagnostic(setattr, base, "execute_subcommand", subcommand)
        diagnostic(setattr, playbook_class, "execute", playbook)
        bridge.update(bridge.unknown)
    try:
        yield
    finally:
        diagnostic(setattr, base, "execute_scenario", scenario)
        diagnostic(setattr, base, "execute_subcommand", subcommand)
        diagnostic(setattr, playbook_class, "execute", playbook)
        _active_bridge = None


def main():
    # This is the installed console entry point in BOTH qualified distributions.
    # Its own Click mode, argv parsing, exceptions and exit handling are unchanged.
    from molecule.shell import main as molecule_main

    channel = None
    adapter = contextlib.nullcontext()
    bridge = None
    try:
        options = opt_in(dict(os.environ))
        version = importlib.metadata.version("molecule")
        if version in VERSIONS:
            from molecule.command import base
            from molecule.provisioner.ansible_playbook import AnsiblePlaybook
            if qualified(version, base, AnsiblePlaybook):
                channel = Channel(options["directory"])
                bridge = Bridge(options, channel)
                adapter = instrument(base, AnsiblePlaybook, bridge)
    except BaseException:
        # Only instrumentation setup is optional. Never catch molecule_main().
        if channel is not None:
            diagnostic(channel.close)
        channel = None
        bridge = None
    entered = False
    try:
        adapter.__enter__()
        entered = True
    except BaseException:
        if bridge is not None:
            bridge.update(bridge.unknown)
    try:
        return molecule_main()
    finally:
        if entered:
            diagnostic(adapter.__exit__, None, None, None)
        if bridge is not None:
            bridge.update(bridge.finish)
        if channel is not None:
            diagnostic(channel.close)
