"""Pure prospective local-ISO/auto KVM plans; no discovery or allocation here."""

from copy import deepcopy
import hashlib
import json
from pathlib import PurePosixPath
import uuid

from . import lifecycle_contract as c
from .base_cache import SOURCE_IDENTITY_PROTOCOL

SCHEMA = "idarsi.lifecycle-kvm-plan/v2"
RESOURCE_SCHEMA = "idarsi.lifecycle-kvm-resource/v2"
POLICY = "first-disjoint-private-ipv4-24-under-allocator-lock"


def _uuid() -> str:
    return str(uuid.uuid4())


def _record(kind, purpose, identity, properties):
    return {
        "schema": RESOURCE_SCHEMA,
        "kind": kind,
        "purpose": purpose,
        "identity": identity,
        "properties": properties,
    }


def _binding(platform):
    """Only already-normalized local ISO recipes, never copied/import families."""
    if (
        "image_path" in platform
        or platform.get("_base_image_mode") != "auto"
        or type(platform.get("install_source")) is not str
        or platform["install_source"].startswith(("http://", "https://"))
        or not platform.get("install_source", "").startswith("/")
    ):
        c.fail("adapter_unavailable")
    binding = platform.get("_base_binding")
    c.exact(binding, {"key", "recipe", "sources"})
    c.hexadecimal(binding["key"])
    recipe = binding["recipe"]
    c.exact(
        recipe,
        {
            "revision",
            "arch",
            "source_identity_protocol",
            "disk_size_gb",
            "ssh_user",
            "sources",
        },
    )
    c.exact(recipe["sources"], {"install_source", "kickstart"})
    if recipe["source_identity_protocol"] != SOURCE_IDENTITY_PROTOCOL:
        c.fail("adapter_unavailable")
    expected = hashlib.sha256(json.dumps(recipe, sort_keys=True).encode()).hexdigest()
    if expected != binding["key"]:
        c.fail("source_changed")
    c.exact(binding["sources"], {"install_source", "kickstart"})
    for key in ("install_source", "kickstart"):
        item = binding["sources"][key]
        c.exact(item, {"path", "identity", "sha256"})
        c.path(item["path"])
        c.hexadecimal(item["sha256"])
        if (
            type(item["identity"]) is not list
            or len(item["identity"]) != 4
            or any(type(value) is not int or value < 0 for value in item["identity"])
            or item["path"] != platform.get(key)
            or recipe["sources"].get(key) != item["sha256"]
        ):
            c.fail("source_changed")
    return binding


def prepare_plan(
    validated_configuration: dict, generation: str, context: dict, source: dict
) -> dict:
    """Reserve every possible identity/path, including unused warm-path builders.

    The canonical planner sets _idarsi_effective_ephemeral to the exact future
    generation's private workspace before calling this pure function. The real
    adapter independently checks it against its fixed allocator/store layout.
    No subnet is guessed/reserved here; actual selection is an audited
    allocator operation whose durable result precedes network construction.
    """
    return _build(validated_configuration, generation, context, source)


def _build(validated_configuration, generation, context, source, identities=None):
    c.identifier(generation)
    c.context(context)
    c.exact(source, {"installation", "manifest_digest", "snapshot_digest"})
    c.path(source["installation"])
    c.hexadecimal(source["manifest_digest"])
    c.hexadecimal(source["snapshot_digest"])
    if type(validated_configuration) is not dict:
        c.fail()
    configuration = deepcopy(validated_configuration)
    platforms = configuration.get("platforms")
    if type(platforms) is not list or not 1 <= len(platforms) <= 16:
        c.fail("adapter_unavailable")
    workspace = configuration.get("_idarsi_effective_ephemeral")
    c.path(workspace)
    c.hexadecimal(configuration.get("_idarsi_lifecycle_role_source_digest"))
    storage = PurePosixPath(context["storage"]["root"])
    private = PurePosixPath(workspace) / "lifecycle-v2"
    cache = storage / "managed-base-cache"
    resources, guests, builders, keys = [], [], [], set()

    def add(kind, purpose, properties):
        try:
            identity = _uuid() if identities is None else next(identities)
        except StopIteration:
            c.fail("ownership_unproved")
        record = _record(kind, purpose, identity, properties)
        resources.append(record)
        return record

    def overlay(purpose, disk_name):
        record = add("overlay", purpose, {"name": disk_name})
        record["properties"].update(
            path=str(
                storage / ("itr-" + record["identity"].replace("-", "") + ".qcow2")
            ),
            serial="itr-" + disk_name,
            format="qcow2",
        )
        return record["identity"]

    allocator_root = configuration.get("_idarsi_lifecycle_allocator_root")
    c.path(allocator_root)
    if (
        str(PurePosixPath(allocator_root) / ".work" / generation / "ephemeral")
        != workspace
    ):
        c.fail("context_changed")
    allocator = add(
        "allocator",
        "allocator",
        {
            "policy": POLICY,
            "generation": generation,
            "molecule_metadata_policy": "bounded-molecule-26.8-metadata/v1",
            "release_policy": "settlement-gated-retained-reservations/v2",
            "reservation_policy": "retained-reservation-claims/v1",
            "root": allocator_root,
            "lease": str(
                PurePosixPath(allocator_root) / ".lifecycle-v2-leases" / generation
            ),
            "workspace": str(PurePosixPath(allocator_root) / ".work" / generation),
        },
    )
    network = add("network", "network", {})
    net_hex = network["identity"].replace("-", "")
    network["properties"] = {
        "name": "itr-" + net_hex[:24],
        "bridge": "it" + net_hex[:12],
    }
    probe = overlay("storage-probe", "probe")
    artifacts = add(
        "artifact",
        "private-workspace",
        {
            "root": str(private),
            "directory_mode": 0o700,
            "file_mode": 0o600,
            "files": [
                "kvm_ed25519",
                "kvm_ed25519.pub",
                "keygen/key",
                "keygen/key.pub",
                "network.xml",
                "instances.json",
            ],
            "directories": [
                "tool-tmp",
                "guestfs-tmp",
                "guestfs-cache",
                "supermin",
                "home",
                "runtime",
                "keygen",
            ],
            "scratch_policy": "bounded-generation-private-tool-scratch/v2",
        },
    )
    media = add(
        "artifact",
        "boot-media",
        {
            # Never put sensitive installer initrds in the immutable shared-base
            # namespace or opt their SELinux/DAC labels out of the dynamic driver.
            "root": str(storage / ("itr-media-" + generation.replace("-", ""))),
            "directory_mode": 0o700,
            "file_mode": 0o600,
            "files": [],
            "access_policy": "generation-private-dynamic-boot-media/v2",
            "proposed_publication_directory_mode": 0o711,
        },
    )
    for index, platform in enumerate(platforms):
        if (
            type(platform) is not dict
            or type(platform.get("name")) is not str
            or platform["name"] in keys
        ):
            c.fail()
        keys.add(platform["name"])
        binding = _binding(platform)
        domain = add("domain", "guest", {"logical": platform["name"]})
        name = "itr-" + domain["identity"].replace("-", "")
        domain["properties"].update(name=name, platform_index=index)
        disks = [overlay("guest:" + platform["name"], "root")]
        for disk in platform.get("data_disks", []):
            if type(disk) is not dict or type(disk.get("name")) is not str:
                c.fail()
            disks.append(overlay("guest:" + platform["name"], disk["name"]))
        guest_files = [
            name + suffix
            for suffix in (
                ".install.xml",
                ".final.xml",
                ".ks",
                ".nmconnection",
            )
        ]
        artifacts["properties"]["files"].extend(guest_files)
        guests.append(
            {"domain": domain["identity"], "disks": disks, "recipe": binding["key"]}
        )
        if any(builder["recipe"] == binding["key"] for builder in builders):
            continue
        builder = add("domain", "builder", {"recipe": binding["key"]})
        builder_name = "itr-" + builder["identity"].replace("-", "")
        builder["properties"]["name"] = builder_name
        builder_disk = overlay("builder:" + binding["key"], "root")
        stage = add("cache_stage", "base-publication", {"recipe": binding["key"]})
        stage["properties"]["path"] = str(
            cache / (".lifecycle-stage-" + stage["identity"].replace("-", ""))
        )
        stage["properties"]["files"] = ["intent.json", "base.qcow2", "provenance.json"]
        entry = add(
            "cache_entry",
            "immutable-base",
            {
                "recipe": binding["key"],
                "path": str(cache / binding["key"]),
                "binding": binding,
            },
        )
        media_files = [
            binding["key"] + suffix
            for suffix in (
                ".iso",
                ".vmlinuz",
                ".initrd.original",
                ".inject.cpio",
                ".inject.gz",
                ".initrd",
                ".ks",
            )
        ]
        media["properties"]["files"].extend(media_files)
        inject_directory = binding["key"] + "-inject"
        artifacts["properties"]["directories"].append(inject_directory)
        artifacts["properties"]["files"].append(inject_directory + "/ks.cfg")
        artifacts["properties"]["files"].extend(
            builder_name + suffix
            for suffix in (
                ".install.xml",
                ".final.xml",
                ".ks",
            )
        )
        builders.append(
            {
                "recipe": binding["key"],
                "domain": builder["identity"],
                "disk": builder_disk,
                "stage": stage["identity"],
                "entry": entry["identity"],
                "platform_index": index,
                "media": {
                    key: str(PurePosixPath(media["properties"]["root"]) / filename)
                    for key, filename in zip(
                        (
                            "iso",
                            "kernel",
                            "original_initrd",
                            "inject_cpio",
                            "inject_gzip",
                            "initrd",
                            "kickstart",
                        ),
                        media_files,
                    )
                },
            }
        )
    if len(resources) > 64:
        c.fail("adapter_unavailable")
    if identities is not None and next(identities, None) is not None:
        c.fail("ownership_unproved")
    plan = {
        "schema": SCHEMA,
        "generation": generation,
        "context": deepcopy(context),
        "source": deepcopy(source),
        "configuration": configuration,
        "resources": resources,
        "allocator": allocator["identity"],
        "network": network["identity"],
        "storage_probe": probe,
        "artifacts": artifacts["identity"],
        "media_artifacts": media["identity"],
        "guests": guests,
        "builders": builders,
    }
    c.canonical(plan)
    return plan


def resource_intents(plan: dict) -> list:
    return [
        {
            "kind": item["kind"],
            "identity": item["identity"],
            "binding_digest": c.digest(item),
        }
        for item in plan["resources"]
    ]


def validate_plan(plan: dict, declared: dict) -> dict:
    """Validate identities, typed properties, references and exact declaration binding."""
    c.declaration(declared)
    c.exact(
        plan,
        {
            "schema",
            "generation",
            "context",
            "source",
            "configuration",
            "resources",
            "allocator",
            "network",
            "storage_probe",
            "artifacts",
            "media_artifacts",
            "guests",
            "builders",
        },
    )
    if (
        plan["schema"] != SCHEMA
        or plan["generation"] != declared["generation"]
        or plan["context"] != declared["context"]
        or plan["source"] != declared["source"]
        or c.digest(plan["configuration"])
        != declared["workload"]["configuration_digest"]
        or plan["configuration"].get("_idarsi_lifecycle_role_source_digest")
        != declared["workload"]["source_digest"]
        or type(plan["resources"]) is not list
        or len(plan["resources"]) > 64
    ):
        c.fail("context_changed")
    for record in plan["resources"]:
        c.exact(record, {"schema", "kind", "purpose", "identity", "properties"})
        c.identifier(record["identity"])
        if record["schema"] != RESOURCE_SCHEMA or type(record["purpose"]) is not str:
            c.fail()
    identities = [item["identity"] for item in plan["resources"]]
    if len(identities) != len(set(identities)):
        c.fail()
    if resource_intents(plan) != declared["resource_intents"]:
        c.fail("context_changed")
    # Rebuild with the exact reserved IDs. No filesystem reads or new choices.
    reserved = iter(identities)
    rebuilt = _build(
        plan["configuration"],
        plan["generation"],
        plan["context"],
        plan["source"],
        reserved,
    )
    if rebuilt != plan:
        c.fail("ownership_unproved")
    return plan
