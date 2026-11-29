"""Current-controller authority for the distinct failed-create entry point."""

import hashlib
import importlib.metadata
import os
from pathlib import Path
import sys

from . import recovery
from .backends import REPO
from .state import RunError
from . import namespace_witness


def measure(original, *, use_namespace_witness=False):
    # A complete procfs view alone says nothing about which PID/net/mount/user
    # namespace it describes. Refuse before interpreting controller authority.
    if use_namespace_witness:
        namespace_witness.require_context()
    else:
        recovery.namespace_context()
    prefix = Path(sys.prefix)
    root = recovery.trusted_path(REPO)
    if prefix.parent != root / ".venv" or prefix.name not in recovery.CONTROLLERS:
        raise RunError("failed_create_controller_lane_unsupported")
    python, ansible, molecule = recovery.CONTROLLERS[prefix.name]
    if tuple(sys.version_info[:2]) != python or sys.prefix == sys.base_prefix:
        raise RunError("failed_create_controller_python_unsupported")
    recovery.trusted_path(prefix)
    entry = Path(sys.argv[0]).absolute()
    if entry != root / "scripts/reconcile-failed-create" or recovery.trusted_path(entry) != entry:
        raise RunError("failed_create_controller_entry_changed")
    executable = Path(sys.executable)
    if executable.parent != prefix / "bin" or executable.name not in (
        "python", "python3", "python" + ".".join(map(str, python)),
    ):
        raise RunError("failed_create_controller_interpreter_changed")
    target = recovery.trusted_path(executable, interpreter_entry=True)
    expected = {"IDARSI_TEST_ENVIRONMENT": str(root), "VIRTUAL_ENV": str(prefix)}
    if any(os.environ.get(key) != value for key, value in expected.items()):
        raise RunError("failed_create_controller_activation_required")
    if any(key in os.environ for key in (
        "IDARSI_RUN_ID", "IDARSI_HANDOFF", "PYTHONPATH", "PYTHONHOME", "LD_PRELOAD", "LD_LIBRARY_PATH",
        "LIBVIRT_DEFAULT_URI", "LIBVIRT_AUTH_FILE", "CONTAINER_HOST", "CONTAINER_CONNECTION",
    )):
        raise RunError("failed_create_controller_override_unsupported")
    for key, value in expected.items():
        if key in original["config"]["_idarsi_effective_env"] and original["config"]["_idarsi_effective_env"][key] != value:
            raise RunError("failed_create_historical_controller_conflicting")
    for action in ("create", "destroy"):
        paths = [
            original["config"].get(section, {}).get("playbooks", {}).get(action)
            for section in ("ansible", "provisioner")
            if original["config"].get(section, {}).get("playbooks", {}).get(action)
        ]
        if not paths or any(Path(value) != root / "molecule/managed" / (action + ".yml") for value in paths):
            raise RunError("failed_create_historical_playbook_changed")
    tooling = {}
    for name, version in (("ansible-core", ansible), ("molecule", molecule)):
        distribution = importlib.metadata.distribution(name)
        if distribution.version != version:
            raise RunError("failed_create_controller_tooling_changed")
        tooling[name] = str(recovery.package_origin(Path(distribution.locate_file("")), prefix, python))
    sources = {}
    package = sys.modules[__package__]
    location = root / "scripts/isolated_runs"
    if Path(package.__file__) != location / "__init__.py" or list(package.__path__) != [str(location)]:
        raise RunError("failed_create_controller_module_origin_changed")
    for path in sorted(location.glob("*.py")):
        recovery.trusted_path(path)
        module = sys.modules.get(__package__ + "." + path.stem)
        if module is not None and Path(module.__file__) != path:
            raise RunError("failed_create_controller_module_origin_changed")
        sources[str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    sources["scripts/reconcile-failed-create"] = hashlib.sha256(entry.read_bytes()).hexdigest()
    return {
        "prefix": str(prefix), "interpreter_target": str(target),
        "interpreter_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "tooling": tooling, "sources": sources,
    }
