"""Inert, exact-byte evidence for one producing failed-create implementation.

This is a NEW profile, not a refresh of any destroy-tail recovery profile.
The composite below comes from matching native before/after artifact maps.
Two missing originals were reconstructed and matched those recorded digests.
Snapshots are only read as bytes, never imported, parsed as code or executed.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import stat

from .base_cache import identity, source_file
from .readonly import directory, strict_json
from .state import RunError

PROFILE = "sealed-builder-source-refusal-v1"
SOURCE_DIGEST = "9b0e716383ec16e7a00ed74bb429ec7f9b51975611565832b547db4d0a68908d"
MODULES = (
    "__init__ admission backends base_cache base_cache_security cli context "
    "cooperative_stop direct_network_tail direct_network_tail_plan "
    "direct_network_tail_runtime direct_network_tail_source direct_network_tail_standard "
    "discovery existing_config guest_control guest_refusal guest_validation molecule_config "
    "network_recovery network_references processes readonly recovery recovery_commands "
    "recovery_host recovery_routes recovery_system state storage storage_references"
).split()
SOURCES = tuple(sorted(
    ["scripts/isolated_runs/" + name + ".py" for name in MODULES]
    + ["scripts/test-run", "scripts/scenario-context", "molecule/managed/create.yml", "molecule/managed/destroy.yml"],
))


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def read(path, limit=4 * 1024 * 1024):
    """Bounded stable no-follow reads from caller-owned evidence, no hardlinks."""
    with source_file(path) as fd:
        before = os.fstat(fd)
        if (
            before.st_uid != os.getuid() or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) not in (0o600, 0o644) or before.st_size > limit
        ):
            raise RunError("failed_create_evidence_unsafe")
        chunks, count = [], 0
        while block := os.read(fd, min(65536, limit + 1 - count)):
            chunks.append(block)
            count += len(block)
            if count > limit:
                raise RunError("failed_create_evidence_oversized")
        with source_file(path) as again:
            if identity(before) != identity(os.fstat(fd)) or identity(before) != identity(os.fstat(again)):
                raise RunError("failed_create_evidence_changed")
        return b"".join(chunks)


def json_file(path):
    return strict_json(read(path))


def authenticate(data, helper):
    root = Path(data["role"]).parent
    if not re.fullmatch(r"managed-cache-native-[a-f0-9]{32}", root.name):
        raise RunError("failed_create_artifact_binding_unavailable")
    directory(root, private=True)
    for path in root.parents:
        info = path.lstat()
        if (
            not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.getuid())
            or info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)
        ):
            raise RunError("failed_create_artifact_parent_unsafe")
    snapshot = root / "producing-helper-source-v1"
    directory(snapshot, private=True)
    before = json_file(root / "helper-source-before.json")
    after = json_file(root / "helper-source-after.json")
    selected = {name: before.get(name) for name in SOURCES}
    if before != after or digest(selected) != SOURCE_DIGEST:
        raise RunError("failed_create_producing_source_not_profiled")
    for name in SOURCES:
        if hashlib.sha256(read(snapshot / (name + ".txt"), 2 * 1024 * 1024)).hexdigest() != selected[name]:
            raise RunError("failed_create_snapshot_bytes_changed")
    source = json_file(root / "source-identity.json")
    config = json_file(root / "config-identity.json")
    original = json_file(root / "failed-run-inspect.json")
    if (
        source.get("helper") != str(helper) or config.get("role_copy") != data["role"]
        or config.get("scenario") != data["scenario"] or original["id"] != data["id"]
        or json_file(root / "cold-result.json").get("returncode") != 2
    ):
        raise RunError("failed_create_artifact_identity_changed")
    tested = read(root / "molecule-tested.yml")
    if (
        hashlib.sha256(tested).hexdigest() != config.get("tested_config_sha256")
        or read(Path(data["role"]) / "molecule" / data["scenario"] / "molecule.yml") != tested
        or json_file(root / "role-source-before.json") != json_file(root / "role-source-after.json")
    ):
        raise RunError("failed_create_role_evidence_changed")
    # Historical ctime-only ISO drift is the sole profiled refusal. No current
    # source fingerprint is refreshed and no original journal field is rewritten.
    binding = original["config"]["platforms"][0]["_base_binding"]
    if config.get("kickstart_sha256") != binding["sources"]["kickstart"]["sha256"]:
        raise RunError("failed_create_kickstart_evidence_changed")
    observed = json_file(root / "source-recheck.json")
    for name, bound in binding["sources"].items():
        current = observed[name]
        if (
            len(bound["identity"]) != 5 or len(current["identity"]) != 5
            or bound["path"] != current["path"] or bound["sha256"] != current["sha256"]
            or bound["identity"][:4] != current["identity"][:4]
        ):
            raise RunError("failed_create_source_refusal_not_profiled")
    if (
        observed["install_source"]["identity"][4] == binding["sources"]["install_source"]["identity"][4]
        or observed["kickstart"] != binding["sources"]["kickstart"]
    ):
        raise RunError("failed_create_source_refusal_not_profiled")
    log = re.sub(r"\x1b\[[0-9;]*m", "", read(root / "cold.log").decode("utf-8"))
    if not re.search(r"Bound ISO/kickstart changed; start a new managed\s+.*?generation", log, re.S):
        raise RunError("failed_create_failure_receipt_missing")
    names = (
        "helper-source-before.json", "helper-source-after.json", "source-identity.json",
        "config-identity.json", "failed-run-inspect.json", "source-recheck.json", "cold.log", "cold-result.json",
        "molecule-tested.yml", "role-source-before.json", "role-source-after.json",
    )
    return original, {
        "profile": PROFILE, "source_digest": SOURCE_DIGEST,
        "evidence": {name: hashlib.sha256(read(root / name)).hexdigest() for name in names},
    }
