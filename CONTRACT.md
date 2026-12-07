# RHSM bootstrap interface (implementation review contract)

This private working-tree contract is not runtime qualification.

* Capability: `result.rhsm_bootstrap = {"protocol":"rhsm-bootstrap:v1",
  "credential_providers":["private-file-v1"],
  "transport":"pinned-ssh-private-dbus-v1","cleanup":"owned-consumer-v1"}`.
  KVM also advertises sibling
  `result.rhsm_credential_preflight = "rhsm-credential-preflight:v1"`; the
  existing bootstrap object, protocol and JSON shapes are unchanged. The reason
  vocabulary preserves all 19 legacy codes and adds 28 finite command/failure
  codes documented in [bounded command diagnostics](docs/rhsm-bootstrap.md#bounded-command-diagnostics).
  This includes two diagnostic-only nonzero `repos-enable` reports:
  `guest-command-repos-enable-no-repositories` and
  `guest-command-repos-enable-requested-repository-unavailable`. Exact native
  messages are inspected only in guest memory under a combined stdout/stderr
  size limit and deadline; ambiguous/unknown text stays generic. These reports
  do not establish an entitlement cause or alter registration/content behavior.
* Standalone metadata probe, before selection or provider creation:
  `scenario-context rhsm-preflight --credential-file ABSOLUTE_PATH`.
  It accepts no role/scenario/guest/backend/root/enablement arguments. Before
  any Store initialization, resolver or configuration loading it emits exactly
  one JSON line, at most 256 bytes:
  `{"protocol":"rhsm-credential-preflight:v1","status":"allowed"|"refused"|"unavailable"}`.
  `allowed` exits 0; the other statuses exit 1. Malformed arguments and failures
  emit no path, environment, exception or stderr detail.
* Preflight checks only the actual shared helper REPO and passwd-authoritative
  `Store.default_root()` (`pwd.getpwuid(os.getuid()).pw_dir/.idarsi-test-runs`,
  never `$HOME`). Exclusion roots strictly canonicalize existing ancestors and
  only unambiguous missing suffixes. Candidate components are metadata-only,
  no-follow directory-FD checks. Missing roots/destination suffixes may be
  allowed prospectively without creation. Existing files must meet provider
  metadata policy; FIFOs, symlinks, unsafe metadata, `//` and `..` candidates,
  and real/effective UID mismatch refuse. Inaccessible/looping/ambiguous lookup
  cannot produce `allowed`.
* This is no universal safe-credential/registration-ready claim. TUI separately
  checks its own state/history/coordination/source and selected scenario
  ephemeral roots before creation/dispatch, including after selection changes.
  No contents, writes, registry locks/allocation, config bridge, subprocess,
  guest discovery or explicit SSH/RHSM/network operations occur in the probe.
  OS passwd lookup may invoke network-backed NSS: strict-offline deployments
  require trusted local account lookup. No NSS override is introduced.
  There is no approval cache; actual registration rechecks provider/ownership
  through opened FDs. Bind-mount aliases and same-UID malicious namespace
  concurrency are not eliminated by this policy.
* Scenario declaration: `execution.rhsm_bootstrap = "rhsm-bootstrap:v1"` in
  role-test.json. The shared hook is `molecule/rhsm/prepare.yml`, imported
  before role package preparation.
* Controller command: `scenario-context rhsm-prepare --backend kvm --role ROLE
  --scenario SCENARIO --guest LOGICAL`. No implicit allocation.
* Only accepted reserved environment names: `IDARSI_TEST_RHSM_ENABLED` (`0`
  or `1`, default `0`) and `IDARSI_TEST_RHSM_CREDENTIAL_FILE` (absolute local
  reference). Unknown `IDARSI_TEST_RHSM_*` names fail closed.
* Forbidden value-bearing aliases, even when disabled: `RHSM_KEY`,
  `RHSM_ACTIVATION_KEY`, `RHSM_PASSWORD`, `IDARSI_TEST_RHSM_ORG_ID`,
  `IDARSI_TEST_RHSM_ACTIVATION_KEY`, `IDARSI_TEST_RHSM_USERNAME`,
  `IDARSI_TEST_RHSM_PASSWORD`. Guards run before configuration parsing.
* Optional inspection/cleanup field:
  `rhsm_cleanup = {"protocol":"rhsm-bootstrap:v1",
  "status":"not-required"|"complete"|"pending","pending_consumers":[
  {"generation":UUID,"guest_uuid":UUID,"platform":LOGICAL,
  "consumer_id":UUID|null,"consumer_name":NAME,"reason":CODE}]}`.
  Absence means legacy/not configured. Reasons are finite implementation codes,
  never raw SSH, D-Bus or subprocess errors.
* Consumer ledger stays in generation history after guest deletion; VM
  `cleaned` and external RHSM `pending` are independent.
  Ledger entries use schema `idarsi.rhsm-consumer/v1`, with `registration`
  (`intent`, `registered`, `uncertain`, `unregistered`) and `cleanup`
  (`not-required`, `required`, `pending`, `complete`).
* Provider schema is exactly `{"schema":"idarsi.rhsm-credentials/v1",
  "org_id":STRING,"activation_key":STRING}`. Never put its values in
  environment, arguments, Ansible variables, inventory or artifacts.
  `org_id` is 1–64 ASCII decimal digits. The activation key is nonblank
  printable Unicode, at most 1024 code points / 4096 UTF-8 bytes, preserved
  exactly (no trimming/normalization). Provider/request JSON is bounded to
  16 KiB, which accommodates the TUI writer's escaped Unicode representation.
* Host-key temporary placement now uses only existing `/run/user/UID`, checked
  with no-follow directory FDs, current-UID ownership and mode 0700. It is
  disjoint from Git, helper/role, store/generation and effective Molecule
  ephemeral trees. `TMPDIR` is an additional artifact exclusion, never a
  placement hint. Missing/unsafe runtime roots refuse; there is no fallback,
  root creation/permission repair, new environment variable or new reason code.
  Fresh exclusive leaves are 0700; host-private files are checked regular,
  single-link, current-UID and 0600 before customization. Normal exceptions
  remove files before collection. SIGTERM/SIGKILL need not execute `finally`;
  retained private leaves remain outside artifacts. No orphan GC is introduced.
* Credential references, exclusion roots and host-key root/temp references
  reject double leading slash (`//...`) and `..` aliases before containment
  checks or credential-file opening. This changes path validation only, never
  organization/key contents or their schema/bounds.

Inherited base: 75fa014cf52931ee233cdddfc89e56eb5553daf0, deliberately one
commit above local main; that inherited commit is not part of this task.
