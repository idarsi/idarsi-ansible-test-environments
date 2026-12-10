"""Explicit fresh allocator authority for disposable positive test fixtures."""

from pathlib import Path
import os
import uuid

from isolated_runs import lifecycle_contract as c
from isolated_runs import lifecycle_lease_commit as commit
from isolated_runs import lifecycle_reservations as reservations
from isolated_runs import lifecycle_claim_authority as authority
from isolated_runs.lifecycle_reservations import create_fresh_allocator_root
from isolated_runs.lifecycle_store import child_directory, publish
from isolated_runs.state import Store


def fresh_store(path: Path) -> Store:
    """Create a new allocator child of an existing private temporary parent.

    The path must not exist, even as an empty directory. Never repair or
    initialize existing state; subprocesses must reopen with Store.open_existing.
    """
    root = create_fresh_allocator_root(Path(path))
    return Store.open_existing(root)


def synthetic_payload(root, generation, subnet="10.0.0.0/24"):
    """Explicit synthetic orphan binding; no process or release evidence exists."""
    return {
        "schema": commit.LEASE,
        "generation": generation,
        "nonce": "a" * 32,
        "declaration_digest": "b" * 64,
        "resource_identity": str(uuid.uuid4()),
        "subnet": subnet,
        "release_policy": commit.POLICY,
        "evidence_domain": commit.EVIDENCE_DOMAIN,
        # Binding data only: this orphan fixture creates NO live local permit.
        "owner_binding": {
            "schema": authority.OWNER,
            "process": authority.process_identity(),
            "session": str(uuid.uuid4()),
        },
        "slot": {
            "root": str(root / "synthetic-slot"),
            "nonce": "a" * 32,
            "root_identity": dict(device=1, inode=2, uid=os.getuid(), mount=3),
            "slot_identity": dict(device=1, inode=4, uid=os.getuid(), mount=3),
        },
    }


def retained_lease_directories(root, count):
    """Publish actual retained lease directories, not only missing-dir claims."""
    selected = reservations.ReservationAuthority.open_existing(root)
    with selected.allocator_lock(), reservations.authority(root) as snapshot:
        # All files are new disposable fixture observations. Preserve claim/HEAD
        # ordering, but avoid repeatedly rescanning growing history during setup.
        previous = snapshot.head["last_claim_digest"]
        leases = []
        for offset in range(1, count + 1):
            index = len(snapshot.records) + offset
            payload = synthetic_payload(root, str(uuid.UUID(int=index)))
            record = {
                "schema": reservations.CLAIM_SCHEMA,
                "authority_id": snapshot.genesis["authority_id"],
                "sequence": index,
                "predecessor_digest": previous,
                "lease_payload": payload,
            }
            publish(snapshot.claims, f"{index:08d}.json", record)
            previous = c.digest(record)
            lease = dict(
                payload,
                reservation_claim={
                    "authority_id": record["authority_id"],
                    "sequence": index,
                    "claim_digest": previous,
                },
            )
            leases.append(lease)
        reservations._publish_root(
            snapshot.root,
            reservations.HEAD,
            {
                "schema": reservations.HEAD_SCHEMA,
                "authority_id": snapshot.genesis["authority_id"],
                "sequence": len(snapshot.records) + count,
                "last_claim_digest": previous,
            },
            replace=True,
        )
        for lease in leases:
            os.mkdir(lease["generation"], 0o700, dir_fd=snapshot.leases)
            with child_directory(snapshot.leases, lease["generation"]) as directory:
                publish(directory, "lease.json", lease)
            os.fsync(snapshot.leases)
