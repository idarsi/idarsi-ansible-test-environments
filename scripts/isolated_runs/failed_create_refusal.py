"""Closed, nonsecret failed-create diagnostics; never render exception payloads."""

import json

from .state import RunError

SCHEMA = "idarsi.failed-create-refusal/v1"
CONTEXTS = frozenset(("state-open", "dry-run", "apply", "worker"))
REASONS = frozenset("""
controller_namespace_unproven
unsupported_controller_namespace
namespace_witness_unprivileged_required
namespace_witness_install_required
namespace_witness_tool_untrusted
namespace_witness_helper_untrusted
namespace_witness_helper_digest_mismatch
namespace_witness_helper_changed
namespace_witness_boot_unproven
namespace_witness_requester_changed
namespace_witness_request_invalid
namespace_witness_response_invalid
namespace_witness_response_oversized
namespace_witness_timeout
namespace_witness_prerequisite
failed_create_absent_disk_still_referenced
failed_create_artifact_binding_unavailable
failed_create_artifact_identity_changed
failed_create_artifact_parent_unsafe
failed_create_attempt_completion_invalid
failed_create_attempt_invalid
failed_create_attempts_invalid
failed_create_base_already_published
failed_create_builder_not_absent
failed_create_checkpoint_not_profiled
failed_create_controller_activation_required
failed_create_controller_entry_changed
failed_create_controller_interpreter_changed
failed_create_controller_lane_unsupported
failed_create_controller_module_origin_changed
failed_create_controller_override_unsupported
failed_create_controller_python_unsupported
failed_create_controller_tooling_changed
failed_create_disk_presence_changed
failed_create_disk_publication_changed
failed_create_disk_security_changed
failed_create_domain_identity_changed
failed_create_domain_inventory_changed
failed_create_domain_inventory_invalid
failed_create_domain_name_changed
failed_create_evidence_changed
failed_create_evidence_oversized
failed_create_evidence_unsafe
failed_create_existing_reconciliation_use_apply
failed_create_failure_receipt_missing
failed_create_final_journal_changed
failed_create_final_plan_changed
failed_create_foreign_plan_refused
failed_create_foreign_storage_unsupported
failed_create_historical_controller_conflicting
failed_create_historical_playbook_changed
failed_create_initial_network_not_present
failed_create_kickstart_evidence_changed
failed_create_network_disappeared_without_own_progress
failed_create_network_identity_changed
failed_create_network_ownership_changed
failed_create_network_rpc_unsettled
failed_create_original_journal_changed
failed_create_plan_changed
failed_create_producing_source_not_profiled
failed_create_recipe_not_profiled
failed_create_reconciliation_invalid
failed_create_record_not_profiled
failed_create_recorded_plan_binding_changed
failed_create_requires_closed_admission
failed_create_role_evidence_changed
failed_create_snapshot_bytes_changed
failed_create_source_binding_changed
failed_create_source_refusal_not_profiled
failed_create_staging_ambiguous
failed_create_storage_snapshot_changed
failed_create_terminal_invalid
failed_create_unrelated_operation
failed_create_uuid_invalid
failed_create_worker_incomplete_resources_and_lease_retained
failed_create_worker_journal_changed
failed_create_worker_not_verified
failed_create_worker_unbound
recovery_lock_busy
recovery_lock_replaced
unsafe_existing_lock
standard_worker_resource_lock_replaced
standard_worker_resource_lock_timeout
standard_network_destroy_uncertain
standard_profile_query_failed
standard_old_writer_not_gone
standard_writer_boot_or_identity_changed
standard_host_boot_changed
""".split())


def emit(error, context, stream):
    """Only exact allowlisted codes cross this boundary, not str/repr(error)."""
    code = "unexpected_failure"
    if isinstance(error, RunError):
        code = "validation_refused"
        args = error.args
        if type(args) is tuple and len(args) == 1 and type(args[0]) is str and args[0] in REASONS:
            code = args[0]
    elif isinstance(error, OSError):
        code = "os_error"
    value = {
        "schema": SCHEMA, "code": code,
        "context": context if type(context) is str and context in CONTEXTS else "state-open",
    }
    try:
        print(json.dumps(value, sort_keys=True), file=stream)
    except (OSError, ValueError):
        pass  # A closed diagnostic sink neither authorizes nor retries mutation.
