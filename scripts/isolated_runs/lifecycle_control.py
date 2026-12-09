"""V2 control message codecs and the separate, exact one-byte GO handshake.

The trusted TUI bootstrap selects approval/root/controller before shared
imports. These messages cannot name an executable, module or recovery source.
Canonical backend preparation/launch integration is deliberately not yet
advertised by test-run.
"""

import fcntl
import os
import re
import selectors
import stat

from . import lifecycle_contract as c

PREPARE = "idarsi.lifecycle-prepare/v2"
PREPARATION = "idarsi.lifecycle-preparation/v2"
LAUNCH = "idarsi.lifecycle-launch/v2"
QUALIFICATION = "idarsi.lifecycle-qualification/v2"


def prepare_request(value: dict, selected_controller: dict) -> dict:
    c.exact(
        value,
        {
            "schema",
            "nonce",
            "execution",
            "admission_token",
            "role",
            "scenario",
            "controller",
        },
    )
    c.hexadecimal(value["nonce"], 32)
    c.identifier(value["execution"])
    c.identifier(value["admission_token"])
    c.path(value["role"])
    c.exact(value["controller"], {"profile", "environment_bin", "environment_digest"})
    c.path(value["controller"]["environment_bin"])
    c.hexadecimal(value["controller"]["environment_digest"])
    if (
        value["schema"] != PREPARE
        or value["controller"] != selected_controller
        or value["controller"]["profile"]
        not in ("ansible-min", "ansible-current", "ansible-next")
        or type(value["scenario"]) is not str
        or re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", value["scenario"]) is None
    ):
        c.fail("context_changed")
    # Full controller/scenario validation uses the existing declaration rules
    # after the canonical planner has produced all other mandatory fields.
    return value


def preparation_response(declared: dict, inspection: dict) -> dict:
    c.declaration(declared)
    if declared["generation"] != declared["execution"]:
        c.fail("context_changed")
    c.exact(
        inspection,
        {
            "schema",
            "nonce",
            "declaration_digest",
            "generation",
            "actor_epoch",
            "phase",
            "outcome",
            "settlement_sequence",
            "settlement_receipt_digest",
            "disposition",
            "reason",
            "consumable",
            "resources",
            "admission",
            "source",
        },
    )
    c.exact(inspection["source"], {"complete"})
    if (
        inspection.get("schema") != c.INSPECTION
        or inspection.get("nonce") != declared["nonce"]
        or inspection.get("declaration_digest") != c.digest(declared)
        or inspection.get("generation") is not None
        or inspection.get("consumable") is not False
        or inspection.get("settlement_sequence") is not None
        or inspection.get("settlement_receipt_digest") is not None
        or inspection["source"]["complete"] is not True
        or inspection["actor_epoch"] != declared["actor_epoch"]
        or inspection["phase"] != "starting"
        or inspection["outcome"] != "unknown"
        or inspection["disposition"] is not None
        or inspection["reason"] is not None
        or inspection["resources"] != "unknown"
        or inspection["admission"] != "held"
    ):
        c.fail()
    return {
        "schema": PREPARATION,
        "declaration": declared,
        "declaration_digest": c.digest(declared),
        "inspection": inspection,
    }


def launch_request(value: dict) -> dict:
    c.exact(value, {"schema", "nonce", "declaration_digest"})
    c.hexadecimal(value["nonce"], 32)
    c.hexadecimal(value["declaration_digest"])
    if value["schema"] != LAUNCH:
        c.fail()
    return value


def await_go(read_fd: int, stop_reason) -> str:
    """Wait before allocation; return go/cancelled/client_lost.

    Only the frontend owns writers and sends exactly b'G' AFTER committing its
    ledger record. No further bytes are valid after this stage; ordinary
    lifecycle_supervision.client_lost retains its strict EOF-only semantics.
    No lock/control/approval descriptors may be inherited by workers.
    """
    if type(read_fd) is not int or read_fd <= 2:
        c.fail("context_changed")
    info = os.fstat(read_fd)
    if (
        not stat.S_ISFIFO(info.st_mode)
        or info.st_uid != os.getuid()
        or fcntl.fcntl(read_fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY
    ):
        c.fail("context_changed")
    os.set_inheritable(read_fd, False)
    os.set_blocking(read_fd, False)
    with selectors.DefaultSelector() as selector:
        selector.register(read_fd, selectors.EVENT_READ)
        while True:
            reason = stop_reason()
            if reason:
                if reason not in ("cancelled", "client_lost"):
                    c.fail()
                return reason
            if not selector.select(0.05):
                continue
            content = os.read(read_fd, 2)
            if content == b"G":
                return "go"
            if content == b"":
                return "client_lost"
            c.fail("context_changed")


def validate_qualification(value, preparation_request, installation_selection):
    """Validate successful qualification against independent three-field trust."""
    import json
    from .lifecycle_preparation import selection

    c.exact(installation_selection, {"source", "controller", "context"})
    prepare_request(preparation_request, installation_selection["controller"])
    c.exact(value, {"schema", "preparation_request_digest", "generation", "selection"})
    selected = selection(value["selection"])
    if (
        value["schema"] != QUALIFICATION
        or value["preparation_request_digest"] != c.digest(preparation_request)
        or value["generation"] != preparation_request["execution"]
        or any(
            selected[key] != installation_selection[key]
            for key in installation_selection
        )
    ):
        c.fail("context_changed")
    return json.loads(c.canonical(value))


class CanonicalControl:
    """Actual unadvertised qualify/prepare driver selected by a trusted bootstrap.

    The constructor performs no observation, initialization or allocation.
    No argument selecting executable authority is accepted from a wire object.
    """

    def __init__(self, *, approval, allocator_root, environment, slots=None):
        import json
        from pathlib import Path
        from .lifecycle_transport import InstallationApproval

        if type(approval) is not InstallationApproval:
            c.fail("source_changed")
        c.path(str(allocator_root))
        if type(environment) is not dict or any(
            type(key) is not str or type(value) is not str
            for key, value in environment.items()
        ):
            c.fail("context_changed")
        self.approval, self.allocator_root, self.slots = (
            approval,
            Path(allocator_root),
            slots,
        )
        self._environment = c.canonical(environment)
        self._controller = json.loads(approval.controller_json)

    def _qualify(self, value):
        import json
        from .lifecycle_configuration import prospective_configuration
        from .lifecycle_transport import ReadOnlyScope

        requested = json.loads(c.canonical(prepare_request(value, self._controller)))
        source = self.approval.verify()
        scope = ReadOnlyScope(self.approval)
        configuration = prospective_configuration(
            requested,
            approval=self.approval,
            allocator_root=self.allocator_root,
            environment=json.loads(self._environment),
        )
        scope._check()
        selected = {
            "source": source,
            "controller": self._controller,
            "context": scope.context,
            "workload": {
                "source_digest": configuration["_idarsi_lifecycle_role_source_digest"],
                "configuration_digest": c.digest(configuration),
            },
        }
        result = {
            "schema": QUALIFICATION,
            "preparation_request_digest": c.digest(requested),
            "generation": requested["execution"],
            "selection": selected,
        }
        result = validate_qualification(
            result,
            requested,
            {key: selected[key] for key in ("source", "controller", "context")},
        )
        return result, configuration

    def qualify(self, value):
        """Only private parser scratch/RO observations; no slot/plan/workspace."""
        return self._qualify(value)[0]

    def prepare(self, value, *, selected):
        """Requalify exact frozen selection, publish identity, THEN plan/decl."""
        import json
        from . import lifecycle_preparation as preparation
        from .lifecycle_api import new_declaration
        from .lifecycle_kvm_plan import prepare_plan, resource_intents
        from .lifecycle_runtime import inspect

        if self.slots is None:
            c.fail("adapter_unavailable")
        selected = preparation.selection(selected)
        requested = json.loads(
            c.canonical(prepare_request(value, selected["controller"]))
        )
        qualified, configuration = self._qualify(requested)
        if qualified["selection"] != selected:
            c.fail("context_changed")
        self.slots.initialize()
        preparation_record = self.slots.prep_start(requested, selected)
        plan = prepare_plan(
            configuration,
            requested["execution"],
            selected["context"],
            selected["source"],
        )
        declared = new_declaration(
            **{
                key: requested[key]
                for key in ("nonce", "execution", "admission_token", "role", "scenario")
            },
            **selected,
            generation=requested["execution"],
            resource_intents=resource_intents(plan),
            authorization_floor=preparation_record["authorization_floor"],
        )
        self.slots.publish_declaration(requested, selected, declared, plan=plan)
        expected = {**selected, "declaration_digest": c.digest(declared)}
        return preparation_response(
            declared, inspect(self.slots, requested["nonce"], expected)
        )


def main(
    argv,
    *,
    approval,
    allocator_root,
    environment,
    slots=None,
    selected=None,
    input_stream=None,
    output_stream=None,
    error_stream=None,
):
    """Fixed bootstrap-callable entrypoint; no standalone unapproved CLI loader.

    Implemented argv: ('qualify-lifecycle',) or ('prepare-lifecycle',).
    Qualify stdin is the existing exact PREP request. Prepare uses that same
    stdin plus independently selected frozen `selected` passed by bootstrap.
    No capabilities/defaults advertise these prospective entrypoints.
    """
    import sys
    from .readonly import strict_json
    from .state import RunError

    input_stream = input_stream if input_stream is not None else sys.stdin
    output_stream = output_stream if output_stream is not None else sys.stdout
    error_stream = error_stream if error_stream is not None else sys.stderr
    try:
        if tuple(argv) not in (("qualify-lifecycle",), ("prepare-lifecycle",)):
            c.fail("adapter_unavailable")
        payload = input_stream.read(c.LIMIT + 1)
        if (
            len(payload if isinstance(payload, bytes) else payload.encode("utf-8"))
            > c.LIMIT
        ):
            c.fail()
        requested = strict_json(payload)
        control = CanonicalControl(
            approval=approval,
            allocator_root=allocator_root,
            environment=environment,
            slots=slots,
        )
        result = (
            control.qualify(requested)
            if argv[0] == "qualify-lifecycle"
            else control.prepare(requested, selected=selected)
        )
        output_stream.write(c.canonical(result).decode("ascii") + "\n")
        output_stream.flush()
        return 0
    except (RunError, OSError, ValueError, TypeError, KeyError, RecursionError):
        error_stream.write("lifecycle_control_refused\n")
        error_stream.flush()
        return 2
