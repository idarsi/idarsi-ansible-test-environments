"""Ledger-only inventory. Never infer present ownership or authorize deletion."""

import argparse
import json
import os
from pathlib import Path
import pwd
import re
import sys
import uuid

from .guest_validation import ExistingStore
from .processes import boot_id
from .state import RunError, existing_lock
from .storage import STORAGE

SCHEMA = "idarsi.retained-run-inventory/v1"


def canonical_uuid(value):
    if type(value) is not str or str(uuid.UUID(value)) != value:
        raise RunError("retained_inventory_invalid")
    return value


def inventory(store, run_id):
    """Existing private state/locks only; no backend, proc inventory or disk opens."""
    canonical_uuid(run_id)
    with existing_lock(store.directory(run_id) / ".supervisor.lock"):
        with existing_lock(store.directory(run_id) / ".resources.lock"):
            data = store.load(run_id)
            if data.get("backend") != "kvm":
                raise RunError("retained_inventory_invalid")
            disks = []
            for guest in data.get("guests", []):
                records = guest.get("disks", [guest["disk"]] if guest.get("disk") else [])
                for record in records:
                    path = Path(record["path"])
                    if path.parent != STORAGE or not re.fullmatch(r"itr-[a-f0-9]{32}\.qcow2", path.name):
                        raise RunError("retained_inventory_invalid")
                    if (
                        any(type(record.get(key)) is not int for key in ("device", "inode"))
                        or record["device"] < 0 or record["inode"] <= 0
                    ):
                        raise RunError("retained_inventory_invalid")
                    disks.append({
                        "recorded_name": path.name, "recorded_device": record["device"],
                        "recorded_inode": record["inode"], "current_identity": "not_observed",
                    })
            recorded_boots = sorted({canonical_uuid(worker["boot"]) for worker in data.get("workers", [])})
            try:
                current_boot = canonical_uuid(boot_id())
            except (OSError, ValueError, RunError):
                current_boot = None
            target = data.get("network")
            network_id = canonical_uuid(target["id"]) if target else None
            incomplete = []
            for operation in data.get("operations", []):
                canonical_uuid(operation["id"])
                if operation.get("completion") != operation["id"]:
                    incomplete.append(
                        operation["action"] if operation["action"] in ("create", "destroy", "reconcile-failed-create") else "other",
                    )
            return {
                "schema": SCHEMA, "run_id": run_id, "read_only": True,
                "deletion_authorized": False, "ownership_continuity_proven": False,
                "observations": "ledger_only", "source_history": "not_verified",
                "current_boot": current_boot, "recorded_boots": recorded_boots,
                "cross_boot": None if current_boot is None or not recorded_boots else recorded_boots != [current_boot],
                "incomplete_actions": incomplete, "disks": disks,
                "network": {"recorded_id": network_id, "current_presence": "not_observed"},
            }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_id")
    args = parser.parse_args(argv)
    try:
        run_id = canonical_uuid(args.run_id)
        store = ExistingStore.open_existing()
        expected = Path(pwd.getpwuid(os.getuid()).pw_dir) / ".idarsi-test-runs"
        if (
            store.root != expected or store.root.resolve(strict=True) != store.root
            or any(store.root == path or path in store.root.parents for path in (Path("/tmp"), Path("/var/tmp"), Path("/run")))
        ):
            raise RunError("retained_inventory_requires_durable_user_state")
        print(json.dumps(inventory(store, run_id), sort_keys=True))
        return 0
    except (RunError, OSError, ValueError, KeyError, TypeError, AttributeError):
        print('{"schema":"idarsi.retained-run-inventory/v1","code":"inventory_refused"}', file=sys.stderr)
        return 1
