"""Static guest adapter (Python 3.9+); JSON requests only on private SSH stdin.

No controller imports: this source is transmitted verbatim, not installed.
All exception messages, subprocess output and D-Bus replies stay private.
"""

import configparser
import json
import os
import platform
import re
import selectors
import subprocess
import sys
import time
import uuid
from pathlib import Path

LIMIT = 16384
COMMANDS = frozenset(
    {
        "release-rpm",
        "prerequisites-rpm",
        "identity",
        "unregister",
        "repos-enable",
        "dnf-list-openssl",
        "dnf-list-acl",
    }
)
COMMAND_FAILURES = frozenset({"timeout", "nonzero", "output-limit", "spawn"})
COMMAND_REASONS = frozenset(
    "guest-command-" + command + "-" + failure
    for command in COMMANDS
    for failure in COMMAND_FAILURES
) | frozenset(
    {
        "guest-command-repos-enable-no-repositories",
        "guest-command-repos-enable-requested-repository-unavailable",
    }
)


class Refused(Exception):
    """Finite safe failure."""


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise Refused("invalid-request")
        value[key] = item
    return value


def repos_failure(stdout, stderr, requested_repos):
    """Classify exact C-locale reports, never infer an entitlement cause."""
    reasons = set()
    unavailable = {
        "Error: '" + repo + "' does not match a valid repository ID. "
        'Use "subscription-manager repos --list" to see valid repositories.'
        for repo in requested_repos
    }
    enabled = {
        "Repository '" + repo + "' is enabled for this system."
        for repo in requested_repos
    }
    saw_enabled = False
    for stream in (stdout, stderr):
        try:
            lines = stream.decode("utf-8").splitlines()
        except UnicodeDecodeError:
            return "nonzero"
        for line in lines:
            if not line:
                continue
            if (
                line
                == "This system has no repositories available through subscriptions."
            ):
                reasons.add("no-repositories")
            elif line in unavailable:
                reasons.add("requested-repository-unavailable")
            elif line in enabled:
                # Multiple --enable actions are not atomic.
                saw_enabled = True
            else:
                # Unknown/additional diagnostics may change the meaning.
                return "nonzero"
    if len(reasons) != 1 or (saw_enabled and "no-repositories" in reasons):
        return "nonzero"
    return next(iter(reasons))


def run(argv, *, command, requested_repos=()):
    # Native tools may print server details; do not inherit adapter descriptors.
    # Labels come only from static call sites, never argv, output or credentials.
    if command not in COMMANDS:
        raise Refused("guest-command")
    prefix = "guest-command-" + command + "-"
    try:
        child = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE if command == "repos-enable" else subprocess.DEVNULL,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"},
        )
    except OSError:
        raise Refused(prefix + "spawn") from None
    output = bytearray()
    errors = bytearray()
    try:
        with selectors.DefaultSelector() as selector:
            streams = [(child.stdout, output)]
            if command == "repos-enable":
                streams.append((child.stderr, errors))
            for stream, buffer in streams:
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, buffer)
            deadline = time.monotonic() + 40
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Refused(prefix + "timeout")
                for event, _ in selector.select(min(remaining, 1)):
                    block = os.read(event.fileobj.fileno(), 8192)
                    if not block:
                        selector.unregister(event.fileobj)
                    event.data.extend(block)
                    if len(output) + len(errors) > 65536:
                        raise Refused(prefix + "output-limit")
            if child.wait(timeout=max(0.1, deadline - time.monotonic())):
                failure = (
                    repos_failure(output, errors, requested_repos)
                    if command == "repos-enable"
                    else "nonzero"
                )
                raise Refused(prefix + failure)
        return output.decode("utf-8")
    except subprocess.TimeoutExpired:
        raise Refused(prefix + "timeout") from None
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()
        child.stdout.close()
        if command == "repos-enable":
            child.stderr.close()


def release():
    values = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key] = value.strip('"')
    if values.get("ID") != "rhel":
        return None
    major = values.get("VERSION_ID", "").split(".")[0]
    arch = platform.machine()
    if major not in ("9", "10") or arch not in (
        "x86_64",
        "aarch64",
        "ppc64le",
        "s390x",
    ):
        raise Refused("unsupported-platform")
    installed = run(
        ["rpm", "-q", "--qf", "%{NAME} %{VERSION}", "redhat-release"],
        command="release-rpm",
    ).split()
    if (
        len(installed) != 2
        or installed[0] != "redhat-release"
        or installed[1].split(".")[0] != major
    ):
        raise Refused("unsupported-platform")
    return major, arch


def identity(expected_name, expected_id):
    """Read local identity; absence is distinct from malformed/foreign identity."""
    certificate = Path("/etc/pki/consumer/cert.pem")
    if not certificate.exists():
        if Path("/etc/pki/consumer/key.pem").exists():
            raise Refused("foreign-consumer")
        return None
    text = run(["subscription-manager", "identity"], command="identity")
    ids = re.findall(r"^system identity:\s*([a-fA-F0-9-]+)\s*$", text, re.MULTILINE)
    names = re.findall(r"^name:\s*(.*?)\s*$", text, re.MULTILINE)
    if len(ids) != 1 or names != [expected_name]:
        raise Refused("foreign-consumer")
    consumer = str(uuid.UUID(ids[0]))
    if expected_id is not None and consumer != expected_id:
        raise Refused("foreign-consumer")
    return consumer


def prerequisites():
    import dbus

    if not Path("/etc/pki/tls/certs/ca-bundle.crt").is_file():
        raise Refused("missing-prerequisites")
    configuration = configparser.ConfigParser(interpolation=None)
    if not configuration.read("/etc/rhsm/rhsm.conf") or configuration.getboolean(
        "server",
        "insecure",
        fallback=False,
    ):
        raise Refused("missing-prerequisites")
    run(
        ["rpm", "-q", "subscription-manager", "python3-dbus", "ca-certificates"],
        command="prerequisites-rpm",
    )
    bus = dbus.SystemBus()
    server = dbus.Interface(
        bus.get_object("com.redhat.RHSM1", "/com/redhat/RHSM1/RegisterServer"),
        "org.freedesktop.DBus.Introspectable",
    )
    xml = str(server.Introspect(timeout=10))
    if 'name="Start"' not in xml or 'name="Stop"' not in xml:
        raise Refused("missing-prerequisites")
    return dbus, bus


def register(request, major):
    """Official RegisterServer.Start -> private connection -> Stop, no fallback."""
    dbus, bus = prerequisites()
    server = dbus.Interface(
        bus.get_object("com.redhat.RHSM1", "/com/redhat/RHSM1/RegisterServer"),
        "com.redhat.RHSM1.RegisterServer",
    )
    connection = None
    started = False
    try:
        address = server.Start("C", timeout=10)
        started = True
        if not str(address).startswith("unix:"):
            raise Refused("private-dbus-unavailable")
        connection = dbus.connection.Connection(address)
        private = dbus.Interface(
            connection.get_object(None, "/com/redhat/RHSM1/Register"),
            "com.redhat.RHSM1.Register",
        )
        options = {"name": request["consumer_name"]}
        if major == "10":
            options["enable_content"] = "1"
        # Signature sasa{sv}a{sv}s. Never system-bus registration or CLI register.
        private.RegisterWithActivationKeys(
            dbus.String(request["credentials"]["org_id"]),
            dbus.Array([request["credentials"]["activation_key"]], signature="s"),
            dbus.Dictionary(options, signature="sv"),
            dbus.Dictionary({}, signature="sv"),
            "C",
            timeout=60,
        )
    finally:
        try:
            if connection is not None:
                connection.close()
        finally:
            if started:
                server.Stop("C", timeout=10)
    consumer = identity(request["consumer_name"], None)
    if consumer is None:
        raise Refused("registration-uncertain")
    return consumer


def execute(request):
    if type(request) is not dict or request.get("action") not in (
        "preflight",
        "register",
        "content",
        "unregister",
    ):
        raise Refused("invalid-request")
    if set(request) - {"action", "consumer_name", "consumer_id", "credentials"}:
        raise Refused("invalid-request")
    if "credentials" in request and request["action"] != "register":
        raise Refused("invalid-request")
    if os.geteuid() != 0:
        raise Refused("root-required")
    facts = release()
    if facts is None:
        return {"status": "ineligible"}
    major, arch = facts
    name = request.get("consumer_name")
    if not isinstance(name, str) or not re.fullmatch(
        r"idarsi-[a-f0-9-]{36}-[A-Za-z0-9_-]{1,63}", name
    ):
        raise Refused("invalid-request")
    expected_id = request.get("consumer_id")
    if expected_id is not None and str(uuid.UUID(expected_id)) != expected_id:
        raise Refused("invalid-request")
    current = identity(name, expected_id)
    action = request["action"]
    if action == "unregister":
        # An absent identity after an uncertain registration is not proof that
        # the server never created a consumer. Keep that case pending.
        if current is None:
            raise Refused("identity-absent")
        run(["subscription-manager", "unregister"], command="unregister")
        if Path("/etc/pki/consumer/cert.pem").exists():
            raise Refused("unregister-uncertain")
        return {"status": "unregistered", "consumer_id": current}
    prerequisites()
    if action == "preflight":
        return {
            "status": "eligible",
            "major": major,
            "arch": arch,
            "consumer_id": current,
        }
    if action == "register":
        if current is not None:
            raise Refused("foreign-consumer")
        credentials = request.get("credentials")
        if (
            type(credentials) is not dict
            or set(credentials) != {"schema", "org_id", "activation_key"}
            or credentials["schema"] != "idarsi.rhsm-credentials/v1"
            or type(credentials["org_id"]) is not str
            or not credentials["org_id"]
            or len(credentials["org_id"]) > 64
            or not credentials["org_id"].isascii()
            or not credentials["org_id"].isdecimal()
            or type(credentials["activation_key"]) is not str
            or not credentials["activation_key"]
            or len(credentials["activation_key"]) > 1024
            or not credentials["activation_key"].isprintable()
            or not credentials["activation_key"].strip()
            or len(credentials["activation_key"].encode("utf-8")) > 4096
        ):
            raise Refused("invalid-request")
        return {"status": "registered", "consumer_id": register(request, major)}
    if current is None or expected_id is None:
        raise Refused("identity-absent")
    repos = [
        "rhel-" + major + "-for-" + arch + "-" + part + "-rpms"
        for part in ("baseos", "appstream")
    ]
    run(
        ["subscription-manager", "repos"] + ["--enable=" + repo for repo in repos],
        command="repos-enable",
        requested_repos=repos,
    )
    for package in ("openssl", "acl"):
        listing = run(
            [
                "dnf",
                "-q",
                "--disablerepo=*",
                *["--enablerepo=" + repo for repo in repos],
                "list",
                "--showduplicates",
                package,
            ],
            command="dnf-list-" + package,
        )
        # A zero exit for a multi-package list does not prove every package is
        # visible. Require each package from authorized content, not @System.
        if not any(
            len(fields) >= 3
            and fields[0] in (package + "." + arch, package + ".noarch")
            and fields[-1] in repos
            for fields in (line.split() for line in listing.splitlines())
        ):
            raise Refused("content-unavailable")
    return {"status": "ready", "consumer_id": current}


def main():
    try:
        raw = sys.stdin.buffer.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise Refused("invalid-request")
        result = execute(json.loads(raw, object_pairs_hook=unique_object))
    except Refused as error:
        result = {"status": "error", "reason": error.args[0]}
    except BaseException:  # noqa: BLE001 - process boundary must redact D-Bus errors
        # This is deliberately the outer process boundary, not application
        # recovery. Even dbus/JSON errors may contain credential values.
        result = {"status": "error", "reason": "guest-operation-failed"}
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
