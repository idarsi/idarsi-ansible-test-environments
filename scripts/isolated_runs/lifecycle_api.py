"""V2 frontend interop boundary; canonical installation selection is external.

No production CLI advertises or invokes this prospective protocol yet. This
handler allows independently selected canonical adapters and backend-free TUI
fixtures to share exact request/response semantics without a JSON code loader.
"""

import json
import os
import uuid

from . import lifecycle_contract as c
from . import lifecycle_runtime as runtime
from .state import RunError

REQUEST = "idarsi.lifecycle-request/v2"
RESPONSE = "idarsi.lifecycle-response/v2"
COMMANDS = ("inspect-lifecycle", "request-cancel", "reconcile-lifecycle")


def new_declaration(
    *,
    nonce,
    execution,
    admission_token,
    controller,
    source,
    context,
    role,
    scenario,
    workload,
    resource_intents,
    authorization_floor,
    generation=None,
    actor_epoch=None,
) -> dict:
    """Create, not persist, a complete new immutable declaration.

    The admission token exists BEFORE this call. No field is a selectable
    executable, Python module, recovery implementation or authority bypass.
    """
    value = {
        "schema": c.CONTRACT["declaration"],
        "contract": dict(c.CONTRACT),
        "cleanup_policy": c.POLICY,
        "nonce": nonce,
        "execution": execution,
        "admission_token": admission_token,
        "generation": generation if generation is not None else str(uuid.uuid4()),
        "actor_epoch": actor_epoch if actor_epoch is not None else str(uuid.uuid4()),
        "owner_uid": os.getuid(),
        "controller": controller,
        "source": source,
        "context": context,
        "role": role,
        "scenario": scenario,
        "workload": workload,
        "resource_intents": resource_intents,
        "allowed_cleanup": list(c.CLEANUP),
        "authorization_floor": authorization_floor,
    }
    return json.loads(c.canonical(c.declaration(value)))


def request(command: str, nonce: str, declaration_digest: str) -> dict:
    if command not in COMMANDS:
        c.fail()
    c.hexadecimal(nonce, 32)
    c.hexadecimal(declaration_digest)
    return {
        "schema": REQUEST,
        "command": command,
        "nonce": nonce,
        "declaration_digest": declaration_digest,
    }


def handle(value: dict, *, slots, expected: dict, adapter) -> tuple:
    """Return (exit status, one JSON envelope); errors never echo raw payloads.

    expected and adapter MUST come from independently selected approved caller
    settings and fresh observations, never JSON fields in value. A successful
    cancellation request is not a resource/settlement/admission-release proof.
    The TUI must still CAS its exact full ledger record, durably audit the
    accepted latest receipt, then remove only that reservation.
    """
    try:
        c.exact(value, {"schema", "command", "nonce", "declaration_digest"})
        if value["schema"] != REQUEST or value != request(
            value["command"],
            value["nonce"],
            value["declaration_digest"],
        ):
            c.fail()
        if value["declaration_digest"] != expected["declaration_digest"]:
            c.fail("context_changed")
        if adapter is None:
            c.fail("adapter_unavailable")
        if value["command"] == "request-cancel":
            slots.request_cancel(value["nonce"], expected)
        if value["command"] == "reconcile-lifecycle":
            result = runtime.reconcile(slots, value["nonce"], expected, adapter)
        else:
            result = runtime.inspect(slots, value["nonce"], expected, adapter)
        return 0, {"schema": RESPONSE, "ok": True, "reason": None, "inspection": result}
    except c.LifecycleError as exc:
        reason = exc.lifecycle_reason
    except (RunError, OSError, ValueError, TypeError, KeyError, RecursionError):
        reason = "journal_uncertain"
    return 2, {"schema": RESPONSE, "ok": False, "reason": reason, "inspection": None}
