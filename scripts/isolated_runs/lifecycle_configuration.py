"""Prospective, existing-controller Molecule parsing without producer state."""

import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile

# Only the fixed, bootstrap-approved parser subprocess uses this script entry.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    __package__ = "isolated_runs"

from . import lifecycle_contract as c
from .base_cache import source_file
from .existing_config import install_guard, invocation_environment
from .lifecycle_control import prepare_request
from .lifecycle_transport import InstallationApproval, _run_readonly
from .readonly import strict_json
from .startup_requests import root_directory

REPO = Path(__file__).resolve().parents[2]
SUPPORTED = {"ansible-current": "26.8.0", "ansible-next": "26.8.0"}
MAX_ROLE_FILES = 4096
MAX_ROLE_BYTES = 64 * 1024 * 1024
MAX_SOURCE_FILE = 2 * 1024 * 1024


def role_source_digest(role):
    """One bounded no-follow content provider shared by qualify/prepare/runtime."""
    role = Path(role)
    if str(role.resolve(strict=True)) != str(role):
        c.fail("source_changed")
    pending, manifest, total, visited = [(role, 0)], {}, 0, 0
    while pending:
        directory, depth = pending.pop()
        if depth > 64:
            c.fail("source_changed")
        info = directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o022
        ):
            c.fail("source_changed")
        with os.scandir(directory) as entries:
            for entry in entries:
                if entry.name in (".git", "__pycache__", ".molecule"):
                    continue
                visited += 1
                if visited > MAX_ROLE_FILES:
                    c.fail("source_changed")
                path = directory / entry.name
                if entry.is_dir(follow_symlinks=False):
                    pending.append((path, depth + 1))
                    continue
                with source_file(path) as opened:
                    before = os.fstat(opened)
                    if (
                        before.st_uid != os.getuid()
                        or before.st_nlink != 1
                        or before.st_mode & 0o022
                        or before.st_size > MAX_SOURCE_FILE
                    ):
                        c.fail("source_changed")
                    digest, count = hashlib.sha256(), 0
                    while block := os.read(opened, 65536):
                        count += len(block)
                        total += len(block)
                        if count > MAX_SOURCE_FILE or total > MAX_ROLE_BYTES:
                            c.fail("source_changed")
                        digest.update(block)
                    fields = (
                        "st_dev",
                        "st_ino",
                        "st_mode",
                        "st_size",
                        "st_mtime_ns",
                        "st_ctime_ns",
                        "st_nlink",
                    )
                    if any(
                        getattr(before, field) != getattr(os.fstat(opened), field)
                        for field in fields
                    ):
                        c.fail("source_changed")
                    with source_file(path) as current:
                        if any(
                            getattr(before, field) != getattr(os.fstat(current), field)
                            for field in fields
                        ):
                            c.fail("source_changed")
                    manifest[str(path.relative_to(role))] = {
                        "sha256": digest.hexdigest(),
                        "mode": stat.S_IMODE(before.st_mode),
                    }
    return c.digest({"schema": "idarsi.lifecycle-role-source/v2", "files": manifest})


def _controller(controller, environment):
    c.exact(controller, {"profile", "environment_bin", "environment_digest"})
    c.hexadecimal(controller["environment_digest"])
    if controller["profile"] not in SUPPORTED:
        c.fail("adapter_unavailable")
    binary = Path(controller["environment_bin"])
    if (
        str(binary.resolve(strict=True)) != str(binary)
        or Path(sys.prefix).resolve(strict=True) / "bin" != binary
        or Path(sys.executable).absolute().parent != binary
        or Path(sys.prefix).resolve(strict=True)
        == Path(sys.base_prefix).resolve(strict=True)
        or environment.get("VIRTUAL_ENV") != str(binary.parent)
    ):
        c.fail("context_changed")
    for name in ("ansible", "ansible-config"):
        actual = shutil.which(name, path=environment.get("PATH", ""))
        if actual != str(binary / name):
            c.fail("context_changed")
        with source_file(Path(actual)) as fd:
            info = os.fstat(fd)
            if (
                info.st_uid not in (0, os.getuid())
                or info.st_mode & 0o022
                or not info.st_mode & 0o111
            ):
                c.fail("context_changed")
    return binary


def _dependency_wrapper(program, argument, binary, scratch, original_path):
    """The generated artifact itself refuses; no embedded environment or exec."""
    return 'raise SystemExit("prospective_configuration_refused")\n'


def prospective_configuration(request, *, approval, allocator_root, environment):
    """Return EXACT normalized config; create only bounded private parser scratch."""
    c.refuse_native()
    if type(approval) is not InstallationApproval:
        c.fail("source_changed")
    approval.verify()
    controller = json.loads(approval.controller_json)
    requested = json.loads(c.canonical(prepare_request(request, controller)))
    if type(environment) is not dict or any(
        type(key) is not str or type(value) is not str
        for key, value in environment.items()
    ):
        c.fail("context_changed")
    original = json.loads(c.canonical(environment))
    binary = _controller(controller, original)
    if Path(approval.installation) != REPO or original.get(
        "IDARSI_TEST_ENVIRONMENT"
    ) != str(REPO):
        c.fail("source_changed")
    root = Path(allocator_root)
    c.path(str(root))
    role = Path(requested["role"])
    if root == role or root.is_relative_to(role):
        c.fail("context_changed")
    with root_directory(root):
        pass
    future = root / ".work" / requested["execution"] / "ephemeral"
    if original.get("MOLECULE_EPHEMERAL_DIRECTORY", str(future)) != str(future):
        c.fail("context_changed")
    for key, expected in {
        "MOLECULE_PROJECT_DIRECTORY": str(role),
        "MOLECULE_SCENARIO_DIRECTORY": str(role / "molecule" / requested["scenario"]),
        "MOLECULE_SCENARIO_NAME": requested["scenario"],
    }.items():
        if key in original and original[key] != expected:
            c.fail("context_changed")
    before = role_source_digest(role)
    env_file = Path(original.get("MOLECULE_ENV_FILE", ".env.yml"))
    if not env_file.is_absolute():
        env_file = role / env_file
    c.path(str(env_file))
    if not env_file.resolve().is_relative_to(role):
        c.fail("source_changed")
    temporary_parent = Path(original.get("TMPDIR", "/tmp/opencode"))
    if str(temporary_parent.resolve(strict=True)) != str(temporary_parent):
        c.fail("context_changed")
    with tempfile.TemporaryDirectory(
        prefix="idarsi-prospective-", dir=temporary_parent
    ) as temporary:
        scratch = Path(temporary)
        (scratch / "ansible-local").mkdir(mode=0o700)
        for program, argument in (("ansible-config", "dump"), ("ansible", "--version")):
            wrapper = scratch / program
            wrapper.write_text(
                _dependency_wrapper(
                    program, argument, binary, scratch, original["PATH"]
                )
            )
            wrapper.chmod(0o700)
        semantic = {
            **original,
            "MOLECULE_EPHEMERAL_DIRECTORY": str(future),
            "MOLECULE_PROJECT_DIRECTORY": str(role),
            "MOLECULE_SCENARIO_DIRECTORY": str(
                role / "molecule" / requested["scenario"]
            ),
            "MOLECULE_SCENARIO_NAME": requested["scenario"],
        }
        protocol = scratch / "invocation.json"
        protocol.write_bytes(
            c.canonical(
                {
                    "schema": "idarsi.lifecycle-prospective-parser/v2",
                    "environment": semantic,
                    "controller": controller,
                    "scratch": str(scratch),
                    "future": str(future),
                    "source": str(
                        role / "molecule" / requested["scenario"] / "molecule.yml"
                    ),
                    "execution": requested["execution"],
                }
            )
        )
        protocol.chmod(0o600)
        processing = {
            **semantic,
            "PATH": str(scratch) + os.pathsep + semantic["PATH"],
            "TMPDIR": str(scratch),
            "ANSIBLE_LOCAL_TEMP": str(scratch / "ansible-local"),
            "ANSIBLE_LOG_PATH": str(scratch / "bridge.log"),
        }
        output = _run_readonly(
            (
                str(binary / "python"),
                "-I",
                "-B",
                str(Path(__file__)),
                "--bridge",
                str(protocol),
            ),
            maximum=c.LIMIT,
            environment=processing,
            cwd=str(role),
        )
        data = strict_json(output)
    if role_source_digest(role) != before:
        c.fail("source_changed")
    approval.verify()
    from .cli import validate_configuration
    from .backends import base_image_mode, validate_platforms

    data = validate_configuration(
        data, role / "molecule" / requested["scenario"] / "molecule.yml"
    )
    if (
        data["_idarsi_effective_ephemeral"] != str(future)
        or data["_idarsi_effective_role"] != str(role)
        or data["_idarsi_effective_scenario"] != requested["scenario"]
    ):
        c.fail("context_changed")
    for key in (
        "MOLECULE_PROJECT_DIRECTORY",
        "MOLECULE_SCENARIO_DIRECTORY",
        "MOLECULE_SCENARIO_NAME",
        "MOLECULE_EPHEMERAL_DIRECTORY",
        "MOLECULE_FILE",
        "MOLECULE_INSTANCE_CONFIG",
        "MOLECULE_STATE_FILE",
        "MOLECULE_INVENTORY_FILE",
    ):
        if key in original and original[key] != data["_idarsi_effective_env"].get(key):
            c.fail("context_changed")
    backends = [
        data.get(section, {}).get("env", {}).get("IDARSI_MOLECULE_BACKEND")
        for section in ("ansible", "provisioner")
    ]
    backends.append(original.get("IDARSI_MOLECULE_BACKEND"))
    if any(value is not None and value != "kvm" for value in backends):
        c.fail("adapter_unavailable")
    mode = base_image_mode(
        {
            **data,
            "_idarsi_effective_env": {
                **data["_idarsi_effective_env"],
                "KVM_BASE_IMAGE_MODE": original.get("KVM_BASE_IMAGE_MODE", "auto"),
            },
        }
    )
    if mode != "auto":
        c.fail("adapter_unavailable")
    data["platforms"] = validate_platforms(
        "kvm",
        data["platforms"],
        role / "molecule" / requested["scenario"],
        cache_mode="auto",
    )
    from .lifecycle_kvm_plan import _binding

    for platform in data["platforms"]:
        if (
            "image_path" in platform
            or platform.get("_base_image_mode") != "auto"
            or not isinstance(platform.get("install_source"), str)
            or not platform["install_source"].startswith("/")
            or not isinstance(platform.get("_base_binding"), dict)
        ):
            c.fail("adapter_unavailable")
        if _binding(platform)["recipe"]["arch"] != "x86_64":
            c.fail("adapter_unavailable")
    data["_idarsi_effective_ephemeral"] = str(future)
    data["_idarsi_lifecycle_allocator_root"] = str(root)
    data["_idarsi_lifecycle_role_source_digest"] = before
    # Bind the complete frozen semantic invocation without exporting credentials.
    # This is an ordinary raw config field, never stripping/rewriting exports.
    data["_idarsi_lifecycle_environment_digest"] = c.digest(original)
    if role_source_digest(role) != before:
        c.fail("source_changed")
    return json.loads(c.canonical(data))


def bridge_main(protocol_path):
    """Subprocess-only actual Molecule API bridge, independent of V1 validators."""
    c.refuse_native()
    from .readonly import read_file

    protocol = strict_json(read_file(Path(protocol_path), c.LIMIT))
    c.exact(
        protocol,
        {
            "schema",
            "environment",
            "controller",
            "scratch",
            "future",
            "source",
            "execution",
        },
    )
    if protocol["schema"] != "idarsi.lifecycle-prospective-parser/v2":
        c.fail()
    scratch, future = Path(protocol["scratch"]), Path(protocol["future"])
    if Path(protocol_path).parent != scratch or os.environ["TMPDIR"] != str(scratch):
        c.fail()
    with root_directory(scratch):
        pass
    original = protocol["environment"]
    _controller(protocol["controller"], {**original, "PATH": original["PATH"]})
    if (
        importlib.metadata.version("molecule")
        != SUPPORTED[protocol["controller"]["profile"]]
    ):
        c.fail("adapter_unavailable")
    prefix = Path(protocol["controller"]["environment_bin"]).parent
    home = Path(original.get("ANSIBLE_HOME", str(Path.home() / ".ansible")))
    candidates = (prefix / ".ansible", home, home / "roles", home / "collections")
    caches = [path for path in candidates if path.is_dir() and not path.is_symlink()]
    install_guard(scratch, caches)

    def command_guard(event, arguments):
        if event in ("socket.connect", "socket.bind"):
            c.fail("adapter_unavailable")
        if event != "subprocess.Popen":
            return
        argv = arguments[1]
        if argv == ["/sbin/ldconfig", "-p"]:
            return
        expected = {
            "ansible": (str(scratch / "ansible"), "--version"),
            "ansible-config": (str(scratch / "ansible-config"), "dump"),
        }
        if (
            not isinstance(argv, (list, tuple))
            or len(argv) != 2
            or Path(argv[0]).name not in expected
        ):
            c.fail("adapter_unavailable")
        target, argument = expected[Path(argv[0]).name]
        environment = arguments[3]
        resolved = (
            shutil.which(argv[0], path=environment.get("PATH", ""))
            if environment is not None
            else None
        )
        if resolved != target or argv[1] != argument:
            c.fail("adapter_unavailable")

    sys.addaudithook(command_guard)
    from functools import cached_property
    from molecule.config import Config
    from molecule.scenario import Scenario
    from molecule.state import State
    from molecule.shell import LOCAL_CONFIG
    from molecule import app

    if hasattr(app, "get_app"):
        app.get_app(Path())
        app.get_app(Path(original["MOLECULE_PROJECT_DIRECTORY"]))

    class ProspectiveScenario(Scenario):
        @property
        def ephemeral_directory(self):
            return str(future)

        def _setup(self):
            pass

    class ProspectiveState(State):
        def __init__(self, config):
            self._config = config
            self._state_file = self._get_state_file()
            self._data = self._default_data()
            self._data["run_uuid"] = protocol["execution"]

        def _write_state_file(self):
            c.fail("context_changed")

        def change_state(self, *args, **kwargs):
            c.fail("context_changed")

        def reset(self):
            c.fail("context_changed")

    class ProspectiveConfig(Config):
        @cached_property
        def scenario(self):
            return ProspectiveScenario(self)

        @cached_property
        def state(self):
            return ProspectiveState(self)

        def _get_config(self):
            with invocation_environment(original):
                result = super()._get_config()
            if result.get("shared_state") or result.get("scenario", {}).get(
                "shared_state"
            ):
                c.fail("adapter_unavailable")
            for section, name in (
                ("driver", "default"),
                ("dependency", "galaxy"),
                ("provisioner", "ansible"),
                ("verifier", "ansible"),
            ):
                if result.get(section, {}).get("name", name) != name:
                    c.fail("adapter_unavailable")
            return result

        def _reget_config(self):
            with invocation_environment(original):
                return super()._reget_config()

        def _apply_env_overrides(self):
            with invocation_environment(original):
                return super()._apply_env_overrides()

        def write(self):
            c.fail("context_changed")

    config = ProspectiveConfig(
        protocol["source"],
        args={
            "base_config": [LOCAL_CONFIG] if LOCAL_CONFIG else [],
            "env_file": original.get("MOLECULE_ENV_FILE", ".env.yml"),
        },
        command_args={"parallel": False},
    )
    config._run_uuid = protocol["execution"]
    if not hasattr(config, "config_data"):
        config.after_init()
        data = config.config
    else:
        data = config.config_data
    if (
        config.is_parallel
        or data.get("shared_state")
        or data.get("scenario", {}).get("shared_state")
        or data["scenario"]["test_sequence"]
        != config._get_defaults()["scenario"]["test_sequence"]
    ):
        c.fail("adapter_unavailable")
    with invocation_environment(original):
        environment = dict(config.env)
        for key in ("VIRTUAL_ENV", "IDARSI_TEST_ENVIRONMENT"):
            if key in original:
                environment[key] = original[key]
    data.update(
        _idarsi_effective_ephemeral=str(future),
        _idarsi_effective_scenario=config.scenario.name,
        _idarsi_effective_role=str(config.project_directory),
        _idarsi_effective_env=environment,
    )
    return data


def _main():
    if len(sys.argv) != 3 or sys.argv[1] != "--bridge":
        return 2
    sys.dont_write_bytecode = True
    os.umask(0o077)
    # Own protocol descriptors before the guard; dependency output cannot
    # impersonate a result or leak configuration/credentials on failure.
    with os.fdopen(os.dup(1), "w") as response, os.fdopen(os.dup(2), "w") as errors:
        sink = os.open(os.devnull, os.O_WRONLY)
        os.dup2(sink, 1)
        os.dup2(sink, 2)
        os.close(sink)
        try:
            data = bridge_main(sys.argv[2])
            response.write(c.canonical(data).decode("ascii") + "\n")
            response.flush()
            return 0
        except Exception:
            errors.write("prospective_configuration_refused\n")
            errors.flush()
            return 2


if __name__ == "__main__":
    raise SystemExit(_main())
