"""Opt-in owned RHSM bootstrap and independent external-consumer cleanup."""

import contextlib
import json
import os
import re
import selectors
import shlex
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

from . import admission, guest_control, managed_owned, rhsm_guest, rhsm_provider
from .backends import REPO, Backend, kvm_instance
from .processes import spawn, stop_workers
from .state import RunError, atomic_json, lock

PROTOCOL = "rhsm-bootstrap:v1"
ACTION = "rhsm-prepare"
CAPABILITY = {
    "protocol": PROTOCOL,
    "credential_providers": ["private-file-v1"],
    "transport": "pinned-ssh-private-dbus-v1",
    "cleanup": "owned-consumer-v1",
}
REASONS = rhsm_guest.COMMAND_REASONS | frozenset(
    {
        "registration-uncertain",
        "transport-failed",
        "invalid-response",
        "identity-absent",
        "foreign-consumer",
        "guest-command",
        "unsupported-platform",
        "missing-prerequisites",
        "private-dbus-unavailable",
        "root-required",
        "invalid-request",
        "unregister-uncertain",
        "guest-operation-failed",
        "registration-intent",
        "provider-refused",
        "ownership-refused",
        "stopped",
        "pinned-transport-required",
        "content-unavailable",
    }
)


class RhsmError(RunError):
    def __init__(self, code):
        self.code = (
            code
            if isinstance(code, str) and code in REASONS
            else "guest-operation-failed"
        )
        super().__init__("RHSM " + self.code)


def summary(data):
    records = data.get("rhsm_consumers")
    if records is None:
        return None
    pending = [
        {
            key: record[key]
            for key in (
                "generation",
                "guest_uuid",
                "platform",
                "consumer_id",
                "consumer_name",
                "reason",
            )
        }
        for record in records
        if record["cleanup"] in ("required", "pending")
    ]
    return {
        "protocol": PROTOCOL,
        "status": "pending" if pending else "complete" if records else "not-required",
        "pending_consumers": pending,
    }


def update(store, run_id, record):
    """Caller holds resources; reload rather than overwrite backend journal data."""
    data = store.load(run_id)
    records = data.setdefault("rhsm_consumers", [])
    matches = [
        index
        for index, item in enumerate(records)
        if item["guest_uuid"] == record["guest_uuid"]
    ]
    if len(matches) > 1 or record["generation"] != run_id:
        raise RhsmError("ownership-refused")
    if matches:
        previous = records[matches[0]]
        if any(
            previous.get(key) != record.get(key)
            for key in (
                "schema",
                "generation",
                "guest_uuid",
                "platform",
                "consumer_name",
            )
        ) or (
            previous.get("consumer_id") is not None
            and previous["consumer_id"] != record.get("consumer_id")
        ):
            raise RhsmError("ownership-refused")
        records[matches[0]] = dict(record)
    else:
        records.append(dict(record))
    data["rhsm_cleanup"] = summary(data)
    store.save(data)


@contextlib.contextmanager
def host_key_directory(backend):
    """Use only the existing UID-owned Linux runtime root, never TMPDIR.

    The pure root-selection seam permits private-filesystem unit fixtures, not
    an environment override. No root initialization, fallback or orphan GC.
    """
    root = host_key_runtime_root()
    descriptor = None
    leaf = None
    leaf_fd = None
    try:
        # TMPDIR may be a collector's artifact tree. It is an exclusion, never
        # a placement hint, even when it happens to contain the OS runtime root.
        supplied = os.environ.get("TMPDIR")
        if supplied is not None:
            rhsm_provider.absolute_reference(supplied)
        root = rhsm_provider.absolute_reference(root)
        excluded = [
            rhsm_provider.absolute_reference(value).resolve()
            for value in (
                REPO,
                backend.data["role"],
                backend.store.root,
                backend.directory,
                backend.data["config"].get("_idarsi_effective_ephemeral"),
                backend.data.get("direct_context", {}).get("ephemeral_directory"),
                os.environ.get("MOLECULE_EPHEMERAL_DIRECTORY"),
                supplied,
            )
            if value
        ]
        if any(root == path or path in root.parents for path in excluded):
            raise ValueError
        descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        for component in root.parts[1:]:
            child = os.open(
                component,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=descriptor,
            )
            os.close(descriptor)
            descriptor = child
            info = rhsm_provider.checked_directory(descriptor)
        if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError
        name = "idarsi-rhsm-host-" + uuid.uuid4().hex
        temporary = root / name
        if any(
            temporary == path or path in temporary.parents or temporary in path.parents
            for path in excluded
        ):
            raise ValueError
        # mkdirat refuses an existing file/directory/symlink. Remember ownership
        # only after success, so refusal never removes a pre-existing object.
        os.mkdir(name, 0o700, dir_fd=descriptor)
        leaf = name
        leaf_fd = os.open(
            name,
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
            dir_fd=descriptor,
        )
        leaf_info = rhsm_provider.checked_directory(leaf_fd)
        if leaf_info.st_uid != os.getuid() or stat.S_IMODE(leaf_info.st_mode) != 0o700:
            raise ValueError
        current = root.lstat()
        if (current.st_dev, current.st_ino) != (info.st_dev, info.st_ino):
            raise ValueError
        yield temporary, leaf_fd
    except (OSError, ValueError, RuntimeError):
        raise RhsmError("ownership-refused") from None
    finally:
        if leaf_fd is not None:
            try:
                for filename in ("host_ed25519", "host_ed25519.pub"):
                    try:
                        os.unlink(filename, dir_fd=leaf_fd)
                    except FileNotFoundError:
                        pass
            finally:
                os.close(leaf_fd)
        if descriptor is not None:
            try:
                if leaf is not None:
                    os.rmdir(leaf, dir_fd=descriptor)
            finally:
                os.close(descriptor)


def host_key_runtime_root():
    """The logind-owned per-UID runtime root is not inherited temp configuration."""
    return Path("/run/user") / str(os.getuid())


@contextlib.contextmanager
def customization(backend, guest, instance):
    """Generate an ephemeral host private key for this owned overlay only."""
    if not rhsm_provider.guard(os.environ):
        yield []
        return
    with host_key_directory(backend) as (temporary, directory_fd):
        key = temporary / "host_ed25519"
        from .discovery import command

        command(
            ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", str(key)]
        )
        public = None
        for filename in ("host_ed25519", "host_ed25519.pub"):
            fd = os.open(
                filename,
                os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW,
                dir_fd=directory_fd,
            )
            with os.fdopen(fd) as stream:
                info = os.fstat(stream.fileno())
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != os.getuid()
                    or info.st_nlink != 1
                    or (
                        filename == "host_ed25519"
                        and stat.S_IMODE(info.st_mode) != 0o600
                    )
                    or info.st_size > 16384
                ):
                    raise RhsmError("ownership-refused")
                os.fchmod(stream.fileno(), 0o600)
                if filename.endswith(".pub"):
                    public = stream.read(16385).strip()
        if not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+", public):
            raise RhsmError("ownership-refused")
        guest["rhsm_transport"] = {
            "protocol": CAPABILITY["transport"],
            "generation": backend.data["id"],
            "guest_uuid": guest["id"],
            "address": instance["address"],
            "user": instance["user"],
            "identity_file": instance["identity_file"],
            "host_public_key": public,
        }
        backend.save()
        yield [
            "--upload",
            str(key) + ":/etc/ssh/ssh_host_ed25519_key",
            "--upload",
            str(key) + ".pub:/etc/ssh/ssh_host_ed25519_key.pub",
            "--chown",
            "0:0:/etc/ssh/ssh_host_ed25519_key",
            "--chmod",
            "0600:/etc/ssh/ssh_host_ed25519_key",
            "--chown",
            "0:0:/etc/ssh/ssh_host_ed25519_key.pub",
            "--chmod",
            "0644:/etc/ssh/ssh_host_ed25519_key.pub",
        ]
    # Normal exceptions clean up before collection; signals need not run finally.


def transport_binding(backend, guest):
    binding = guest.get("rhsm_transport")
    if binding is None:
        raise RhsmError("pinned-transport-required")
    platforms = backend.data["config"]["platforms"]
    selected = [
        (index, value)
        for index, value in enumerate(platforms)
        if value["name"] == guest["logical"]
    ]
    if len(selected) != 1:
        raise RhsmError("ownership-refused")
    index, platform = selected[0]
    expected = kvm_instance(
        platform,
        backend.data["subnet"],
        index,
        backend.directory / "kvm_ed25519",
    )
    matches = [
        item
        for item in backend.data.get("instances_ready", [])
        if item.get("instance") == guest["logical"]
    ]
    if (
        not isinstance(binding, dict)
        or binding.get("protocol") != CAPABILITY["transport"]
        or binding.get("generation") != backend.data["id"]
        or binding.get("guest_uuid") != guest["id"]
        or len(matches) != 1
        or any(
            binding.get(key) != matches[0].get(key)
            for key in ("address", "user", "identity_file")
        )
        or matches[0] != expected
        or binding["identity_file"] != str(backend.directory / "kvm_ed25519")
        or not re.fullmatch(r"[a-z_][a-z0-9_-]*", binding["user"])
        or not re.fullmatch(r"[0-9.]+", binding["address"])
        or not re.fullmatch(
            r"ssh-ed25519 [A-Za-z0-9+/=]+", binding.get("host_public_key", "")
        )
    ):
        raise RhsmError("ownership-refused")
    return binding


def exchange(backend, guest, request):
    """Bounded, redacted subprocess boundary; credentials only in SSH stdin."""
    binding = transport_binding(backend, guest)
    try:
        info = Path(binding["identity_file"]).lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise RhsmError("ownership-refused")
    except OSError:
        raise RhsmError("ownership-refused") from None
    known_hosts = backend.directory / ("rhsm-" + guest["id"] + ".known_hosts")
    # Public key only. Atomic replacement never follows a substituted symlink.
    atomic_json(backend.directory / ("rhsm-" + guest["id"] + ".public.json"), binding)
    fd, temporary = tempfile.mkstemp(prefix=".rhsm-known-", dir=backend.directory)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(binding["address"] + " " + binding["host_public_key"] + "\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, known_hosts)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    source = (REPO / "scripts/isolated_runs/rhsm_guest.py").read_text()
    remote = "sudo -n -- /usr/bin/python3 -c " + shlex.quote(source)
    argv = [
        "ssh",
        "-F",
        "/dev/null",
        "-T",
        "-i",
        binding["identity_file"],
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UserKnownHostsFile=" + str(known_hosts),
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "HostKeyAlgorithms=ssh-ed25519",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "ConnectTimeout=5",
        "-o",
        "LogLevel=ERROR",
        binding["user"] + "@" + binding["address"],
        remote,
    ]
    payload = json.dumps(request).encode()
    if len(payload) > rhsm_provider.LIMIT:
        raise RhsmError("invalid-request")
    output = bytearray()
    child = None
    try:
        child = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"PATH": os.defpath, "LANG": "C", "LC_ALL": "C"},
        )
        with selectors.DefaultSelector() as selector:
            os.set_blocking(child.stdin.fileno(), False)
            os.set_blocking(child.stdout.fileno(), False)
            selector.register(child.stdin, selectors.EVENT_WRITE)
            selector.register(child.stdout, selectors.EVENT_READ)
            deadline = time.monotonic() + 100
            offset = 0
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RhsmError("transport-failed")
                for event, _ in selector.select(min(remaining, 1)):
                    if event.fileobj is child.stdin:
                        offset += os.write(child.stdin.fileno(), payload[offset:])
                        if offset == len(payload):
                            selector.unregister(child.stdin)
                            child.stdin.close()
                    else:
                        block = os.read(child.stdout.fileno(), 8192)
                        if not block:
                            selector.unregister(child.stdout)
                        output.extend(block)
                        if len(output) > 8192:
                            raise RhsmError("invalid-response")
            if child.wait(timeout=max(0.1, deadline - time.monotonic())):
                raise RhsmError("transport-failed")
        response = json.loads(output)
        if type(response) is not dict:
            raise RhsmError("invalid-response")
        if response.get("status") == "error":
            raise RhsmError(response.get("reason"))
        # Strict response whitelist: never persist untrusted guest strings.
        if response.get("status") not in (
            "eligible",
            "ineligible",
            "registered",
            "ready",
            "unregistered",
        ):
            raise RhsmError("invalid-response")
        if set(response) - {"status", "consumer_id", "major", "arch"}:
            raise RhsmError("invalid-response")
        if response.get("consumer_id") is not None:
            value = response["consumer_id"]
            if not isinstance(value, str) or str(uuid.UUID(value)) != value:
                raise RhsmError("invalid-response")
        if response["status"] == "eligible" and (
            response.get("major") not in ("9", "10")
            or response.get("arch") not in ("x86_64", "aarch64", "ppc64le", "s390x")
        ):
            raise RhsmError("invalid-response")
        return response
    except (OSError, ValueError, subprocess.SubprocessError):
        raise RhsmError("transport-failed") from None
    finally:
        if child is not None:
            if child.poll() is None:
                child.kill()
            child.wait()
            if child.stdin is not None and not child.stdin.closed:
                child.stdin.close()
            if child.stdout is not None:
                child.stdout.close()


def request(record, action):
    return {key: record[key] for key in ("consumer_name", "consumer_id")} | {
        "action": action
    }


def record_for(data, guest):
    records = [
        item
        for item in data.get("rhsm_consumers", [])
        if item["guest_uuid"] == guest["id"]
    ]
    if len(records) > 1:
        raise RhsmError("ownership-refused")
    if records:
        record = dict(records[0])
        if (
            record.get("schema") != "idarsi.rhsm-consumer/v1"
            or record.get("generation") != data["id"]
            or record.get("platform") != guest["logical"]
            or record.get("consumer_name")
            != "idarsi-" + data["id"] + "-" + guest["logical"]
            or record.get("registration")
            not in ("intent", "registered", "uncertain", "unregistered")
            or record.get("cleanup")
            not in ("not-required", "required", "pending", "complete")
            or record.get("reason") not in REASONS
        ):
            raise RhsmError("ownership-refused")
        if (
            record.get("consumer_id") is not None
            and str(uuid.UUID(record["consumer_id"])) != record["consumer_id"]
        ):
            raise RhsmError("ownership-refused")
        return record
    return {
        "schema": "idarsi.rhsm-consumer/v1",
        "generation": data["id"],
        "guest_uuid": guest["id"],
        "platform": guest["logical"],
        "consumer_name": "idarsi-" + data["id"] + "-" + guest["logical"],
        "consumer_id": None,
        "registration": "intent",
        "cleanup": "not-required",
        "reason": "registration-intent",
    }


@managed_owned.backend_scope
def prepare(backend, operation):
    """All external effects follow ownership, guest preflight and durable intent."""
    data = backend.data
    guests = [item for item in data["guests"] if item["logical"] == operation["guest"]]
    if len(guests) != 1 or guests[0]["id"] != operation["domain_uuid"]:
        raise RhsmError("ownership-refused")
    guest = guests[0]
    # The existing proof checks exact UUID, domain descriptions, network, disks,
    # live and persistent attachments. No arbitrary remote target is accepted.
    with lock(backend.store.root / ".storage-graph.lock"):
        if guest_control.inspect_domain(backend, guest) != "running":
            raise RhsmError("ownership-refused")
    record = record_for(data, guest)
    facts = exchange(backend, guest, request(record, "preflight"))
    if facts["status"] == "ineligible":
        return "skipped"
    if facts["status"] != "eligible":
        raise RhsmError("invalid-response")
    current = facts.get("consumer_id")
    prior = any(
        item["guest_uuid"] == guest["id"] for item in data.get("rhsm_consumers", [])
    )
    if current is not None and not prior:
        raise RhsmError("foreign-consumer")
    if (
        record["consumer_id"] is not None
        and current is not None
        and record["consumer_id"] != current
    ):
        raise RhsmError("foreign-consumer")
    if (
        prior
        and record["registration"] in ("intent", "uncertain", "registered")
        and current is None
    ):
        record.update(
            registration="uncertain", cleanup="pending", reason="registration-uncertain"
        )
        update(backend.store, data["id"], record)
        raise RhsmError("registration-uncertain")
    if (
        "admission_protocol" in data
        and admission.gate(backend.store, data["id"])["state"] == "closed"
    ):
        raise RhsmError("stopped")
    if current is None:
        if (
            record["registration"] == "unregistered"
            and record["reason"] != "provider-refused"
        ):
            raise RhsmError("ownership-refused")
        record.update(
            registration="intent", cleanup="required", reason="registration-intent"
        )
        update(backend.store, data["id"], record)
        try:
            credentials = rhsm_provider.read_credentials(
                os.environ.get(rhsm_provider.REFERENCE, ""),
                excluded=(
                    REPO,
                    data["role"],
                    backend.store.root,
                    backend.directory,
                    data["config"]["_idarsi_effective_ephemeral"],
                ),
            )
        except RunError:
            record.update(
                registration="unregistered",
                cleanup="complete",
                reason="provider-refused",
            )
            update(backend.store, data["id"], record)
            raise RhsmError("provider-refused") from None
        try:
            response = exchange(
                backend,
                guest,
                dict(request(record, "register"), credentials=credentials),
            )
            if response["status"] != "registered" or not response.get("consumer_id"):
                raise RhsmError("invalid-response")
            current = response["consumer_id"]
        except RhsmError:
            record.update(
                registration="uncertain",
                cleanup="pending",
                reason="registration-uncertain",
            )
            update(backend.store, data["id"], record)
            raise
        finally:
            del credentials
    record.update(
        consumer_id=current,
        registration="registered",
        cleanup="required",
        reason="registration-intent",
    )
    update(backend.store, data["id"], record)
    if (
        "admission_protocol" in data
        and admission.gate(backend.store, data["id"])["state"] == "closed"
    ):
        raise RhsmError("stopped")
    response = exchange(backend, guest, request(record, "content"))
    if response["status"] != "ready" or response.get("consumer_id") != current:
        raise RhsmError("invalid-response")
    return "ready"


def cleanup_guest(backend, guest):
    """Before authoritative domain deletion; independent of current opt-in."""
    if not any(
        item["guest_uuid"] == guest["id"]
        for item in backend.data.get("rhsm_consumers", [])
    ):
        return
    record = record_for(backend.data, guest)
    if record["cleanup"] not in ("required", "pending"):
        return
    try:
        root = backend.owned_domain(guest)
        if root is None:
            raise RhsmError("transport-failed")
        backend.verify_attachments(guest, root)
        response = exchange(backend, guest, request(record, "unregister"))
        if response["status"] != "unregistered" or not response.get("consumer_id"):
            raise RhsmError("invalid-response")
        if (
            record["consumer_id"] is not None
            and response["consumer_id"] != record["consumer_id"]
        ):
            raise RhsmError("foreign-consumer")
        record.update(
            consumer_id=response["consumer_id"],
            registration="unregistered",
            cleanup="complete",
            reason="registration-intent",
        )
    except RhsmError as error:
        record.update(cleanup="pending", reason=error.code)
    except RunError:
        record.update(cleanup="pending", reason="ownership-refused")
    update(backend.store, backend.data["id"], record)
    backend.data = backend.store.load(backend.data["id"])


def validate_intent(operation):
    worker = operation.get("worker")
    if (
        operation.get("protocol") != PROTOCOL
        or operation.get("action") != ACTION
        or not isinstance(operation.get("guest"), str)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", operation["guest"])
        or str(uuid.UUID(operation["id"])) != operation["id"]
        or str(uuid.UUID(operation["domain_uuid"])) != operation["domain_uuid"]
        or not isinstance(worker, dict)
        or set(worker) != {"pid", "start", "boot"}
        or type(worker["pid"]) is not int
        or worker["pid"] <= 1
        or not isinstance(worker["start"], str)
        or not worker["start"]
        or not isinstance(worker["boot"], str)
        or not worker["boot"]
    ):
        raise RunError("Invalid RHSM operation intent")


def validate_operation(operation, data):
    validate_intent(operation)
    result = operation.get("result")
    if (
        operation.get("completion") != operation["id"]
        or not isinstance(result, dict)
        or set(result) - {"status", "operation", "guest", "reason"}
        or result.get("status") not in ("ready", "skipped", "failed", "stopped")
        or result.get("operation") != operation["id"]
        or result.get("guest") != operation.get("guest")
        or operation.get("worker") not in data["workers"]
        or (
            result["status"] in ("failed", "stopped")
            and result.get("reason") not in REASONS
        )
        or (result["status"] in ("ready", "skipped") and "reason" in result)
    ):
        raise RunError("Invalid completed RHSM operation")
    guests = [
        item for item in data["guests"] if item.get("logical") == operation["guest"]
    ]
    if data["guests"] and (
        len(guests) != 1 or guests[0]["id"] != operation["domain_uuid"]
    ):
        raise RunError("RHSM completed guest binding changed")


def execute(store, data, operation):
    validate_intent(operation)
    status, reason = "failed", None
    try:
        status = prepare(Backend(store, data), operation)
    except RhsmError as error:
        reason = error.code
        if reason == "stopped":
            status = "stopped"
    except (RunError, OSError, ValueError, KeyError, TypeError):
        reason = "ownership-refused"
    latest = store.load(data["id"])
    if latest["operations"][-1] != operation:
        raise RunError("RHSM mutation journal changed")
    outcome = {
        "status": status,
        "operation": operation["id"],
        "guest": operation["guest"],
    }
    if reason is not None:
        outcome["reason"] = reason
    latest["operations"][-1].update(result=outcome, completion=operation["id"])
    validate_operation(latest["operations"][-1], latest)
    store.save(latest)
    return outcome


def intent(args, guest, worker=None):
    operation = {
        "id": str(uuid.uuid4()),
        "action": ACTION,
        "protocol": PROTOCOL,
        "guest": args.guest,
        "domain_uuid": guest["id"],
    }
    if worker is not None:
        operation["worker"] = worker
    return operation


def control(args, store, result, config):
    """Distinct admitted mutation; never fall back to allocation or power RPCs."""
    from .context import existing_pointer_path, read_private, require_completed

    if result["mode"] == "supervised":
        run_id = result["generation"]
        expected = {key: result[key] for key in ("role", "scenario", "backend")}
        expected.update(id=run_id, ephemeral=result["ephemeral_directory"])
        with lock(store.directory(run_id) / ".resources.lock"):
            with admission.mutation_boundary(store, run_id, expected) as (data, worker):
                guest = guest_control.target(data, result, config, args.guest)
                operation = intent(args, guest, worker)
                data["operations"].append(operation)
                store.save(data)
            outcome = execute(store, data, operation)
    else:
        path, identity = existing_pointer_path(store, result)
        if not path.is_file() or path.is_symlink():
            raise RunError("RHSM requires an already created owned generation")
        with lock(path.with_suffix(".lock")):
            pointer = read_private(path)
            if pointer["identity"] != identity:
                raise RunError("RHSM direct context identity mismatch")
            run_id = pointer["generation"]
            result["generation"] = run_id
            with lock(store.directory(run_id) / ".supervisor.lock", blocking=False):
                stop_workers(store.load(run_id))
                with lock(store.directory(run_id) / ".resources.lock", blocking=False):
                    data = store.load(run_id)
                    require_completed(data)
                    if (
                        data.get("mode") != "direct"
                        or data.get("direct_identity") != identity
                    ):
                        raise RunError("RHSM direct generation provenance mismatch")
                    guest = guest_control.target(data, result, config, args.guest)
                    operation = intent(args, guest)
                    data["operations"].append(operation)
                    child = spawn(
                        store,
                        data,
                        [
                            sys.executable,
                            str(REPO / "scripts/scenario-context"),
                            "_worker",
                            run_id,
                            operation["id"],
                            ACTION,
                        ],
                        dict(os.environ),
                        result["role"],
                        operation=operation,
                    )
                code = child.wait()
                stop_workers(store.load(run_id))
                with lock(store.directory(run_id) / ".resources.lock", blocking=False):
                    data = store.load(run_id)
                    require_completed(data)
                    if code or data["operations"][-1]["id"] != operation["id"]:
                        raise RunError("RHSM worker failed; lease retained")
                    outcome = data["operations"][-1]["result"]
    if outcome["status"] in ("failed", "stopped"):
        raise RhsmError(outcome.get("reason"))
    return dict(result, **outcome)
