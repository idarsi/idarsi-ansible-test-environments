"""Bounded, non-authoritative startup diagnostics; never cleanup/release proof."""

import contextlib
from contextvars import ContextVar
import errno
from functools import lru_cache
import hashlib
import json
import marshal
import os
import platform
import re
import subprocess
import time

from .state import RunError

LIMIT = 65536
MAX = 2 ** 31 - 1
STAGES = {"validation", "source", "discovery", "allocation", "identity", "execution", "unknown"}
ERRORS = {"command_failed", "timeout", "invalid_input", "io_error", "other"}
RETRIES = {"listed_network_disappeared", "identity_set_changed"}
FAILURES = {"deadline", "attempts_exhausted", "command_failed", "invalid_inventory", "other"}
FACTS = {
    "startup_entered": {}, "discovery_entered": {}, "discovery_completed": {},
    "network_inventory_pass": {"attempt": "int"},
    "network_inventory_retry": {"attempt": "int", "reason": RETRIES},
    "network_inventory_failed": {"attempt": "int", "reason": FAILURES},
    "allocation_commit_attempted": {}, "manifest_committed": {}, "identity_emitted": {},
    "startup_failed": {"stage": STAGES, "error_class": ERRORS},
    "no_allocation_published": {}, "receipt_publication_failed": {"error_class": ERRORS},
}
_trace = ContextVar("startup_diagnostic_trace", default=None)
_inventory = ContextVar("startup_diagnostic_inventory", default=None)


def integer(value, minimum=0):
    return type(value) is int and minimum <= value <= MAX


def event_valid(event):
    if (type(event) is not dict or set(event) != {"seq", "elapsed_ms", "code", "facts"}
            or not integer(event["seq"], 1) or not integer(event["elapsed_ms"])
            or type(event["code"]) is not str or event["code"] not in FACTS
            or type(event["facts"]) is not dict or set(event["facts"]) != set(FACTS[event["code"]])):
        return False
    for key, allowed in FACTS[event["code"]].items():
        value = event["facts"][key]
        if allowed == "int":
            if not integer(value, 1):
                return False
        elif type(value) is not str or value not in allowed:
            return False
    return True


@lru_cache(maxsize=1)
def producer():
    """Hash loaded code objects once; no disk, Git or repository attestation."""
    from .startup_requests import run as startup_wrapper
    from .discovery import libvirt_networks

    return {"kind": "loaded_code_subset", "python_implementation": platform.python_implementation(),
            "python_version": platform.python_version(), "marshal_version": marshal.version,
            "serialization": "marshal-code-v1",
            "functions": [{"label": label, "sha256": hashlib.sha256(
                marshal.dumps(function.__code__, marshal.version)).hexdigest()}
                for label, function in (("helper_startup", startup_wrapper),
                                        ("network_inventory", libvirt_networks))]}


def producer_valid(value):
    if (type(value) is not dict or set(value) != {
        "kind", "python_implementation", "python_version", "marshal_version", "serialization", "functions",
    } or value["kind"] != "loaded_code_subset" or value["serialization"] != "marshal-code-v1"
            or not integer(value["marshal_version"])
            or type(value["python_implementation"]) is not str
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,31}", value["python_implementation"])
            or type(value["python_version"]) is not str
            or not re.fullmatch(r"[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:(?:a|b|rc)[0-9]+)?", value["python_version"])
            or type(value["functions"]) is not list or len(value["functions"]) != 2):
        return False
    for item, label in zip(value["functions"], ("helper_startup", "network_inventory")):
        if (type(item) is not dict or set(item) != {"label", "sha256"} or item["label"] != label
                or type(item["sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", item["sha256"])):
            return False
    return True


def error_class(error):
    from .discovery import CommandFailure

    for _ in range(8):
        if isinstance(error, (subprocess.TimeoutExpired, TimeoutError)):
            return "timeout"
        if isinstance(error, CommandFailure):
            return "command_failed"
        if isinstance(error, OSError):
            return "io_error"
        if isinstance(error, (ValueError, TypeError, KeyError)):
            return "invalid_input"
        error = getattr(error, "__cause__", None)
        if error is None:
            break
    return "other"


class Trace:
    def __init__(self, request):
        self.binding = dict(request["binding"])
        self.nonce = request["nonce"]
        self.generation = request["generation"]
        self.producer = producer()
        if not producer_valid(self.producer):
            raise ValueError("invalid loaded-code producer")
        self.start = time.monotonic()
        self.stage = "unknown"
        self.seq = 0
        self.events = []
        self.dropped = 0
        self.first_failure = None

    def record(self, code, facts):
        if self.seq == MAX:
            return
        elapsed = min(MAX, max(0, int((time.monotonic() - self.start) * 1000)))
        if self.events:
            elapsed = max(elapsed, self.events[-1]["elapsed_ms"])
        event = {"seq": self.seq + 1, "elapsed_ms": elapsed, "code": code, "facts": dict(facts)}
        if not event_valid(event):
            return
        self.seq += 1
        if self.first_failure is None and code in ("network_inventory_failed", "startup_failed"):
            self.first_failure = {**event, "facts": dict(facts)}
        if len(self.events) == 32:
            self.events.pop(0)
            self.dropped += 1
        self.events.append(event)

    def report(self):
        value = {"schema": "idarsi.startup-debug/v1", "kind": "diagnostic", "nonce": self.nonce,
                 "binding": self.binding, "generation": self.generation, "producer": self.producer,
                 "first_failure": self.first_failure, "events": list(self.events),
                 "dropped_events": self.dropped}
        while len(json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")) >= LIMIT:
            if not value["events"]:
                raise ValueError("diagnostic binding exceeds budget")
            value["events"].pop(0)
            value["dropped_events"] += 1
        validate(value, {"nonce": self.nonce, "binding": self.binding, "generation": self.generation})
        return value


def emit(code, **facts):
    try:
        trace = _trace.get()
        if trace is not None:
            trace.record(code, facts)
    except BaseException:
        pass  # Diagnostics alone cannot change the authoritative result.


def stage(value):
    try:
        trace = _trace.get()
        if trace is not None and value in STAGES:
            trace.stage = value
    except BaseException:
        pass


def failed(error):
    try:
        trace = _trace.get()
        emit("startup_failed", stage=trace.stage if trace is not None else "unknown",
             error_class=error_class(error))
    except BaseException:
        pass


def receipt_failed(error):
    try:
        emit("receipt_publication_failed", error_class=error_class(error))
    except BaseException:
        pass


def deadline():
    report = _inventory.get()
    if report is not None:
        report["reason"] = "deadline"


@contextlib.contextmanager
def inventory():
    report = {"attempt": 1, "reason": "other"}
    token = _inventory.set(report)
    try:
        yield report
    except BaseException:
        emit("network_inventory_failed", **report)
        raise
    finally:
        _inventory.reset(token)


def publish(directory, report):
    from .startup_requests import protected, write_json

    protected(directory, directory=True)
    try:
        os.stat("debug.json", dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError as error:
        if error.errno != errno.ENOENT:
            raise
    else:
        raise RunError("startup_debug_already_exists")
    write_json(directory, report, name="debug.json")


@contextlib.contextmanager
def recording(request, directory):
    try:
        trace = Trace(request)
    except BaseException:
        trace = None
    token = _trace.set(trace)
    emit("startup_entered")
    try:
        yield  # Wrapped execution exceptions are NEVER caught here.
    finally:
        try:
            if trace is not None:
                publish(directory, trace.report())
        except BaseException:
            pass  # Neither authority receipts nor the original exit are altered.
        finally:
            _trace.reset(token)


def validate(value, request):
    if (type(value) is not dict or set(value) != {
        "schema", "kind", "nonce", "binding", "generation", "producer", "first_failure", "events", "dropped_events",
    } or value["schema"] != "idarsi.startup-debug/v1" or value["kind"] != "diagnostic"
            or type(value["binding"]) is not dict or type(value["binding"].get("uid")) is not int
            or any(value[key] != request[key] for key in ("nonce", "binding", "generation"))
            or not producer_valid(value["producer"]) or not integer(value["dropped_events"])
            or type(value["events"]) is not list or len(value["events"]) > 32):
        raise RunError("startup_debug_invalid")
    events = value["events"]
    dropped = value["dropped_events"]
    if dropped + len(events) > MAX:
        raise RunError("startup_debug_invalid")
    previous_ms = 0
    for seq, event in enumerate(events, dropped + 1):
        if not event_valid(event) or event["seq"] != seq or event["elapsed_ms"] < previous_ms:
            raise RunError("startup_debug_invalid")
        previous_ms = event["elapsed_ms"]
    first = value["first_failure"]
    failures = [event for event in events if event["code"] in ("network_inventory_failed", "startup_failed")]
    if first is None:
        if failures:
            raise RunError("startup_debug_invalid")
    elif (not event_valid(first) or first["code"] not in ("network_inventory_failed", "startup_failed")
          or first["seq"] > dropped + len(events)
          or (first["seq"] > dropped and (not failures or first != failures[0]))
          or any(event["seq"] < first["seq"] for event in failures)
          or any(event["seq"] > first["seq"] and event["elapsed_ms"] < first["elapsed_ms"]
                 for event in events)):
        raise RunError("startup_debug_invalid")
    return value


def inspect(store, nonce):
    """No authority inspection, process/backend query, lock, create or repair."""
    from . import startup_requests as s

    s.nonce(nonce)
    try:
        with s.root_directory(store.root) as root, s.child_directory(root, ".startup-requests") as parent, \
                s.child_directory(parent, nonce) as directory:
            fd = os.open(".lock", os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
            try:
                s.protected(fd)
                request = s.validate_request(s.read_json(directory, "request.json"), nonce)
                result = validate(s.read_json(directory, "debug.json"), request)
                for pinned in (root, parent, directory):
                    s.protected(pinned, directory=True)
                return result
            finally:
                os.close(fd)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise RunError("startup_debug_unavailable") from None
