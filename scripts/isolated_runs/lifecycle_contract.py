"""Prospective V2 lifecycle records; digests bind bytes, not same-UID identity."""

import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import uuid

from .state import RunError

CONTRACT = {
    "declaration": "idarsi.lifecycle-declaration/v2",
    "adapter": "managed_lifecycle:v2",
    "cleanup": "same-context-owned-cleanup/v2",
    "authorization": "idarsi.lifecycle-authorization-floor/v1",
}
POLICY = "cancel-and-clean-exact-created-resources"
RECEIPT = "idarsi.lifecycle-settlement/v2"
HEAD = "idarsi.lifecycle-head/v2"
INSPECTION = "idarsi.lifecycle-inspection/v2"
LIMIT = 65536
MAX_RECORDS = 1024
NATIVE_REFUSAL = "native-refusal.json"
REASONS = frozenset(
    {
        "actor_busy",
        "journal_uncertain",
        "backend_request_unsettled",
        "worker_scope_uncertain",
        "context_changed",
        "source_changed",
        "ownership_unproved",
        "allocator_unsettled",
        "adapter_unavailable",
        "cancelled",
        "client_lost",
        "execution_failed",
        "startup_revoked",
    }
)
CLEANUP = [
    "stop_owned_domain",
    "remove_owned_domain",
    "remove_owned_network",
    "remove_owned_overlay",
    "release_owned_allocator",
    "remove_owned_artifact",
    "remove_owned_cache_stage",
]


class LifecycleError(RunError):
    """Finite safe refusal; never include underlying exception payloads."""

    def __init__(self, reason: str):
        if reason not in REASONS:
            raise ValueError("Invalid lifecycle reason")
        self.lifecycle_reason = reason
        super().__init__("Lifecycle refused: " + reason)


def fail(reason: str = "journal_uncertain") -> None:
    raise LifecycleError(reason)


def refuse_native() -> None:
    """Fixed component boundary. No environment, request or API can enable native work."""
    fail("adapter_unavailable")


def canonical(value) -> bytes:
    """Bounded canonical JSON shared by evidence, declarations and receipts."""
    try:
        content = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (ValueError, TypeError, RecursionError):
        fail()
    if len(content) > LIMIT:
        fail()
    return content


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def exact(value, fields) -> None:
    if type(value) is not dict or set(value) != set(fields):
        fail()


def integer(value, *, minimum=0) -> None:
    if type(value) is not int or not minimum <= value <= 2**63 - 1:
        fail()


def identifier(value) -> None:
    try:
        valid = type(value) is str and str(uuid.UUID(value)) == value
    except ValueError:
        valid = False
    if not valid:
        fail()


def hexadecimal(value, length=64) -> None:
    if (
        type(value) is not str
        or re.fullmatch("[a-f0-9]{" + str(length) + "}", value) is None
    ):
        fail()


def path(value) -> None:
    if (
        type(value) is not str
        or not value.startswith("/")
        or value.startswith("//")
        or "\0" in value
        or ".." in PurePosixPath(value).parts
        or str(PurePosixPath(value)) != value
    ):
        fail()


def pair(value) -> None:
    exact(value, {"device", "inode"})
    integer(value["device"])
    integer(value["inode"], minimum=1)


def authorization_floor_anchor(value) -> dict:
    """Mandatory prospective floor codec; structure alone is NOT authority."""
    exact(
        value,
        {
            "schema",
            "floor_id",
            "permit_digest",
            "directory_identity",
            "permit_identity",
        },
    )
    if value["schema"] != "idarsi.lifecycle-authorization-floor-anchor/v1":
        fail()
    identifier(value["floor_id"])
    hexadecimal(value["permit_digest"])
    for field, keys in (
        ("directory_identity", {"device", "inode", "mount", "uid"}),
        ("permit_identity", {"device", "inode", "mount", "uid", "size", "ctime_ns"}),
    ):
        exact(value[field], keys)
        for number in value[field].values():
            integer(number)
        integer(value[field]["inode"], minimum=1)
        integer(value[field]["mount"], minimum=1)
        if value[field]["uid"] != os.getuid():
            fail("ownership_unproved")
    return value


def context(value) -> None:
    """Same-context facts independently observed by the selected adapter."""
    exact(
        value,
        {
            "backend",
            "endpoint",
            "daemon_uuid",
            "socket",
            "boot",
            "namespaces",
            "storage",
        },
    )
    if value["backend"] != "kvm" or value["endpoint"] != "qemu:///system":
        fail("context_changed")
    identifier(value["daemon_uuid"])
    identifier(value["boot"])
    exact(value["socket"], {"path", "identity"})
    path(value["socket"]["path"])
    pair(value["socket"]["identity"])
    exact(value["namespaces"], {"mnt", "net", "pid", "user"})
    for identity in value["namespaces"].values():
        pair(identity)
    exact(value["storage"], {"root", "identity"})
    path(value["storage"]["root"])
    pair(value["storage"]["identity"])


def declaration(value) -> dict:
    """Validate the entire fixed combination before preparing even a slot."""
    exact(
        value,
        {
            "schema",
            "contract",
            "cleanup_policy",
            "nonce",
            "execution",
            "admission_token",
            "generation",
            "actor_epoch",
            "owner_uid",
            "controller",
            "source",
            "context",
            "role",
            "scenario",
            "workload",
            "resource_intents",
            "allowed_cleanup",
            "authorization_floor",
        },
    )
    if (
        value["schema"] != CONTRACT["declaration"]
        or value["contract"] != CONTRACT
        or value["cleanup_policy"] != POLICY
        or value["allowed_cleanup"] != CLEANUP
    ):
        fail("context_changed")
    hexadecimal(value["nonce"], 32)
    for key in ("execution", "admission_token", "generation", "actor_epoch"):
        identifier(value[key])
    integer(value["owner_uid"])
    if value["owner_uid"] != os.getuid():
        fail("context_changed")
    exact(value["controller"], {"profile", "environment_bin", "environment_digest"})
    if value["controller"]["profile"] not in (
        "ansible-min",
        "ansible-current",
        "ansible-next",
    ):
        fail("context_changed")
    path(value["controller"]["environment_bin"])
    hexadecimal(value["controller"]["environment_digest"])
    exact(value["source"], {"installation", "manifest_digest", "snapshot_digest"})
    path(value["source"]["installation"])
    hexadecimal(value["source"]["manifest_digest"])
    hexadecimal(value["source"]["snapshot_digest"])
    context(value["context"])
    authorization_floor_anchor(value["authorization_floor"])
    path(value["role"])
    exact(value["workload"], {"source_digest", "configuration_digest"})
    for identity in value["workload"].values():
        hexadecimal(identity)
    if (
        type(value["scenario"]) is not str
        or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", value["scenario"]) is None
    ):
        fail()
    intents = value["resource_intents"]
    if type(intents) is not list or not 1 <= len(intents) <= 64:
        fail()
    seen = set()
    for item in intents:
        exact(item, {"kind", "identity", "binding_digest"})
        if item["kind"] not in (
            "domain",
            "network",
            "overlay",
            "allocator",
            "artifact",
            "cache_stage",
            "cache_entry",
        ):
            fail()
        identifier(item["identity"])
        hexadecimal(item["binding_digest"])
        if item["identity"] in seen:
            fail()
        seen.add(item["identity"])
    canonical(value)
    return value


def settlement(value, declared, sequence, predecessor) -> dict:
    exact(
        value,
        {
            "schema",
            "sequence",
            "predecessor_digest",
            "nonce",
            "declaration_digest",
            "generation",
            "actor_epoch",
            "disposition",
            "reason",
            "evidence_digest",
        },
    )
    identifier(value["actor_epoch"])
    integer(value["sequence"], minimum=1)
    hexadecimal(value["evidence_digest"])
    if (
        value["schema"] != RECEIPT
        or value["sequence"] != sequence
        or value["predecessor_digest"] != predecessor
        or value["nonce"] != declared["nonce"]
        or value["declaration_digest"] != digest(declared)
        or value["disposition"] not in ("no_allocation", "cleaned", "cleanup_needed")
        or value["generation"]
        != (None if value["disposition"] == "no_allocation" else declared["generation"])
        or (value["reason"] is not None and value["reason"] not in REASONS)
        or (value["disposition"] == "cleanup_needed" and value["reason"] is None)
    ):
        fail()
    return value


def selection(declared: dict, expected: dict) -> None:
    """Cross-check independent caller selection, never load code from a record.

    The caller must select/validate its approved installation and controller
    BEFORE importing this module. Context is a fresh adapter observation, not
    values copied out of the declaration by an untrusted request.
    """
    exact(
        expected, {"source", "controller", "context", "workload", "declaration_digest"}
    )
    if expected["source"] != declared["source"]:
        fail("source_changed")
    if (
        expected["controller"] != declared["controller"]
        or expected["context"] != declared["context"]
        or expected["workload"] != declared["workload"]
        or expected["declaration_digest"] != digest(declared)
    ):
        fail("context_changed")
