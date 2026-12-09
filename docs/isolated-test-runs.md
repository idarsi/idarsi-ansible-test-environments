# Shared direct and supervised test runs (experimental)

The separate [same-root Python lifecycle component](lifecycle-component.md)
supports explicitly synthetic-domain reservation/settlement only. Its native
process boundary is blocked; it adds no default, TUI or cross-root activation
and does not replace the ordinary V1 execution contract below.

The optional [RHSM bootstrap contract](rhsm-bootstrap.md) adds a separate
`rhsm-prepare` mutation to existing admitted owned generations, never a new
allocation or power-control action. `rhsm_cleanup` is an optional summary
independent of VM `cleaned`: externally pending consumers remain in protected
generation history after VM/network removal. Legacy field absence is unchanged.

## Consolidated implementation contract

Older config-bridge and native-guest branch histories are retained without
reactivating superseded guest, startup, diagnostics or ownership interfaces.
Legacy retained-tail operations are history only: no command, module or profile
is introduced by consolidation. Current strict absence checks, managed ownership
and startup receipts remain authoritative; no frozen source hashes or historical
evidence are adopted or refreshed.

Config-bridge JSON failures report only an `empty`/`malformed` category and
numeric character count, zero-based parser position and one-based line/column.
Raw responses and decoder text are not emitted. Warning prefixes, extra JSON,
BOM and ANSI contamination remain errors, not repairable input. Response
stdout/stderr isolation, Run ID framing and existing validation are unchanged.
See the [protocol checks and source-qualified consolidation result](../TESTING.md#consolidated-helper-history-and-config-response-protocol):
tester-reported `make validate` passed 937 tests with two expected skips against
the baseline plus pending changes, before the documentation-only result update.
This is not clean final-commit, full Molecule, native VM or GUI qualification;
history preservation itself grants no runtime or cleanup authority.

## Optional failure diagnostics v1

`test-run run --failure-diagnostics` explicitly selects the only supported
profile, `systemd-failed-v1`; omission is fully backward compatible and default
off. No arbitrary profiles/commands or role metadata are accepted. Consumers must
require explicit risk acceptance in each immutable run preview; CLI help discloses
the privacy and KVM SSH risks. The original-role TUI plan/capability API and
controlled-runtime TUI reader/run binding have been qualified as described below;
final shared-helper publication and separate TUI pin updates remain pending.

Scenario-context advertises:

```json
{
  "failure_diagnostics": ["failure_diagnostics:v1"],
  "failure_diagnostics_profiles": {"systemd-failed-v1": "fc454ca79cb83a34d133023a8fcb9a829e1421a6cc23670e77cbd79facc9efe1"}
}
```

The profile digest is SHA256 of Python's canonical `json.dumps(POLICY,
sort_keys=True).encode()` in `isolated_runs/diagnostics.py`, matched by the
consumer's identical fixed policy. The immutable preview and persisted cell/run
context include profile/digest. Requesting collection from an old/mismatched
helper must fail before test-worker launch; do not silently fall back. Publish
the reviewed helper first, then record its final commit SHA in consumer pins;
that SHA/pin update is intentionally pending review. No role-repository edits,
new environment or dependency installation are part of this feature.

### Supervisor ordering and failure semantics

After an **ordinary nonzero** original Molecule exit (not success, signal death
or operator cancellation), the supervisor:

1. Preserves the original exit. For recorded managed-owned generations, validates
   original-live-supervisor/endpoint authority and its explicit bound daemon entry
   probe **before any admission write or worker signal**. Then closes/drains
   mutation admission and verifies sealed mutations using existing barriers.
2. Settles the original registered worker's entire local host session. Unknown
   local settlement retains the existing guards/resources/lease.
3. Snapshots durable `instances_ready`-bound owned guest IDs into the diagnostic
   request. Supervised Molecule destroy can already have cleared the disposable
   instance mapping: the final inventory is never the source of target identity.
4. Starts one separately journalled/gated **read-only** diagnostic worker using
   existing process ownership. Its authorization does **not** reopen mutation
   admission or append a fake mutation completion seal.
5. Settles every local diagnostic session/transport before normal cleanup,
   preserving all existing cleanup ownership/absence checks. Cancellation starts
   no new collector; accepted work is settled before cleanup.

No ready create means no collection. Collection/persistence failure is nonfatal
to the original failure exit and does not authorize or suppress cleanup.
Authority failure, uncertain diagnostic-worker launch or unsettled local sessions
are different: they retain resources/lease without attempting deletion. Ordinary
evidence loss still attempts ordinary authoritative cleanup, which independently
rechecks its barriers; diagnostics never manufacture completion/FAILED seals.
Remote read-only completion is separate from local settlement: timeouts are
partial, `remote_completion: unknown`, not remote quiescence claims. Once host
workers are settled, existing guarded cleanup can delete already-owned guests
without remote command exit proof. The guarantee is only **before supervisor
resource deletion**, not before every playbook/scenario cleanup action.

### Fixed collector and transport boundaries

The fixed trusted guest Python helper receives only structured stdin variables.
No `shell=True`, local shell interpolation or unit arguments embedded in remote
shell text. The SSH remote command is a fixed string; Podman receives argv.
Discovery is limited to four failed systemd services with unit names matching
`[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}\.service`. Unsupported names are skipped.
Only `Id`, `LoadState`, `ActiveState`, `SubState`, `Result`, `ExecMainCode` and
`ExecMainStatus` are read using `systemctl show`. Journals are selected-unit,
current-boot only, from validated run start through collection time, at most
100 lines/service. No `systemctl status`, Environment/ExecStart, full journals,
file tails, AVCs or PID contexts in v1.

Budgets: 64 KiB/item, 1 MiB total durable report, 30 seconds total collection,
five seconds per operation, guest `timeout --signal=TERM --kill-after=2s 5s`,
bounded local pipes/remaining deadline. Missing Python/timeout/systemd or journal
permissions produce unavailable/partial evidence, never installs, sudo,
privilege escalation or a fallback transport.

Rootless Podman validates the pinned local context, **full container ID** and
ownership label; names are not a fallback. KVM validates recorded domain UUID
and run ownership metadata, then the ready provisioning address/user/key.
It reuses existing provisioning SSH trust only:
`StrictHostKeyChecking=no`, `UserKnownHostsFile=/dev/null`. **This does NOT
authenticate the host key.** Evidence is attributed to a recorded target, not
cryptographically verified. Agent/X11 forwarding and connection sharing are
disabled, with noninteractive connection timeouts. No new host-key binding,
QEMU-agent route or host privilege is introduced.

Each execed managed diagnostic worker establishes its **own**
`managed_owned.transport(recorded_binding, Storage())`, including the explicit
daemon entry probe; parent context variables do not survive exec. Immediately
before every host diagnostics `Popen`, `managed_owned.command_binding` revalidates
the original live authority and binds libvirt to the recorded protected endpoint.
Secondary probes cannot fall back to an ambient connection. The worker verifies
its accepted profile/digest, journalled session and exact durable ready/owned
target snapshot before collection. Copied-import records are structurally
validated without reopening the original input or advancing a copy-label ledger
on this failure/uncertainty path; existing public copied-context resolution remains
copy-only. No diagnostic path changes source settings, labels or guest files.

Collection runs as the ready provisioning user, **not** Ansible become/root.
Journal restrictions or missing Python/systemd/timeout produce partial/unavailable
evidence without guest sudo, group changes, installs or escalation. An empty failed
service list is not guest-health proof. The current-boot time window is bounded;
wrong guest time/clock skew can yield invalid/unavailable or incomplete evidence.
Killing host SSH does not prove remote completion; even the guest timeout wrapper
does not prove every remote grandchild exited. Unknown remote completion of this
fixed read-only collector alone does not prevent ordinary authoritative VM cleanup,
but unknown local worker settlement remains a hard retention barrier.

### Retained evidence is never cleanup authority

Artifacts remain after guest cleanup under the private run journal:
`RUN_UUID/diagnostics/systemd-failed-v1.json` (`0700` directories, exclusive
no-follow `0600` file). Redaction and terminal sanitization precede all evidence
persistence/UI use, including failure details; raw transport stderr is discarded.
**Redaction is best effort. Journals can contain unrecognized secrets.** Opt in
only when that risk is acceptable. Artifacts remain sensitive and private even
after sanitization; there is no automatic upload.

The bounded manifest binds helper revision/tool/collector identity, fixed profile
digest, run UUID, role revision+dirty state, logical guest/exact backend ID,
timestamps, original exit, item status/truncation, transport trust
(`provisioning_ssh_unverified_host_key` or `owned_local_podman`) and remote
completion (`observed`, `unknown`, `not_started`). Unavailable Git provenance is
explicitly null, never invented. A concise worker-log artifact reference is not
an instruction to open arbitrary paths. Consumers must derive the fixed private
path, reject symlinks/traversal/nonregular/shared/oversized/malformed artifacts,
verify request/owned-target provenance, and retain a separately sanitized report
at the exact campaign/cell/execution token. Those TUI changes/pins are coordinated
separately. Reports never grant cleanup authority.
Already cleaned guest evidence is unrecoverable; this is not retrospective
collection.

Focused mocked tests and subsequent bounded native diagnostics qualification
passed. On Fedora 44, an actual original-role TUI diagnostics-on plan/capability
check agreed on the exact digest; it did not repeat the original PostgreSQL run.
A separate controlled owned-guest run passed create/prepare/converge/idempotence,
then deliberately failed verify while preserving original exit **2**. Actual
failed-unit properties and a nonsecret journal marker were retained privately
with status `ok`, observed remote completion and no truncation. Exact TUI
reader/run-binding checks passed. Supervisor cleanup was SEALED/clean, the lease
was freed, domain/network/writable overlay were absent and workers were zero.
Existing retained state/settings, original source, immutable copied base and v3
ledger were unchanged.

This qualifies the supported supervisor collection and TUI reader/binding path,
not GUI-history persistence, a full original PostgreSQL repeat, other hosts or
native Podman. Provisioning SSH still has **unverified host-key authentication**;
redaction remains best effort, not universal journal access, cryptographically
authenticated guest output or a full security/remote-quiescence proof.
The [source-qualified native record](../TESTING.md#failure-diagnostics-v1-native-acceptance-2026-11-28)
separates the tested dirty helper from the pending final commit/TUI pins and
records the tester's 799-test aggregate (two skips).

Earlier lifecycle records, including copied-import campaigns 363/364, remain
historical evidence, not diagnostics qualification by themselves. The fixed
collector bytes and policy are unchanged from the selected donor integration.
The collector SHA256 is
`36eff926b313cdad7ad332de21ae8ccd639a9e0eb17fac66a1f88aeba9a94880`.

## Interrupted network-tail recovery

Use the **original canonical helper and original activated controller**, never
a worktree alias substituted into a TUI context:

```bash
scripts/test-run recover-destroy RUN_UUID --operation DESTROY_UUID --dry-run
scripts/test-run recover-destroy RUN_UUID --operation DESTROY_UUID --prepare-maintenance
scripts/test-run recover-destroy RUN_UUID --operation DESTROY_UUID --apply
```

Exactly one mode is required. There is no force, bulk reset, caller proof JSON,
PID/URI/path override, automatic reboot or daemon restart. Dry-run validates
existing private files and temporarily acquires existing kernel locks, without
initialization, directory fsync, manifest writes, signals, gate closure or
backend mutation. Bounded JSON reports eligibility/blocker codes, not private
manifests, machine IDs, environment values or journal messages. Blocked exits
are nonzero.

Scope is supervised `sealed-v1`/`session-v1` KVM: exactly one incomplete last
`destroy`/`supervisor-cleanup`, registered worker, all earlier operations sealed,
guests **exactly `[]`**, no storage probe/pending work, and a complete generated
transient NAT network intent. The reviewed synchronous legacy backend saves
guest-empty state only after guarded storage cleanup. Original canonical
role/scenario/helper/controller, local system-libvirt context and trusted source
profile must match. Direct, Podman, create, guest-tail, unknown protocols and
foreign/replaced resources remain unsupported.

The two historical environment annotations `IDARSI_TEST_ENVIRONMENT` and
`VIRTUAL_ENV` are optional **only when absent**, not when null, empty, malformed,
nonexistent or conflicting. Their absence reports
`historical_controller_environment_unrecorded` and uses
`legacy_runtime_measured` in the current `ansible-current` lane. Original
role/scenario/local backend and both create/destroy playbooks remain mandatory.
The actual executing module/entry root must equal their common canonical root;
current controller provenance is measured from `sys.prefix`, `sys.executable`,
trusted venv entry/target and reviewed existing tooling versions, never caller
environment claims. Foreign imports, arbitrary prefixes and worktree aliases
block. Standard venv interpreter symlinks are accepted only with trusted
entry/target paths. Original environment/config fields are never backfilled.
This exception enables diagnostics, native preparation and boot-fenced
absence-only reconciliation, never same-boot recovery or teardown.

### Boot proof and maintenance preparation

Same-boot recovery requires an audited actual running daemon/loaded driver/vendor
profile **and** authoritative historical no-detaching-hook evidence. Installed
virsh version, current hook absence and operator confirmation are insufficient.
This release has no accepted historical receipt/profile; that route reports
`historical_hook_receipt_missing`, never a fictitious RPC drain.

The supported route requires the current kernel boot to differ from **every**
original worker boot, with same-host provenance. Either verified root-controlled
persistent local journals must supply matching trusted boot/machine metadata,
or a previously recorded native current-host observation must validate.
Missing/conflicting/inaccessible journal evidence blocks; a path is not proof.

`--prepare-maintenance` makes a **nonterminal private audit write** only.
Under existing supervisor/resources locks it independently measures the current
kernel boot and root-controlled machine identity, requires every original worker
boot to match, checks a supported persistent local filesystem, and durably binds
the observation to the exact original operations/workers/resources/configuration
digest. It never closes admission, signals, queries/mutates backend resources,
releases leases, acknowledges TUI admission or reboots. Identical preparation
is idempotent; changed bindings cannot overwrite the observation. It cannot
backfill proof after a reboot.

This links a measured **present** boot to present host identity, not an invented
incident-time machine ID or root-signed attestation. It uses the project's
cooperative trusted-UID/private-Store and trusted local root model: malicious
same-UID edits, copied/migrated state, cloned identity, hostile root and remote
jobs are outside that boundary. After a separately authorized later reboot,
the machine identity must match and the boot differ from the observation and
all original workers.

**Before asking for reboot:** finish review/security/fake-process checks; validate
canonical helper/controller readiness and private persistent state (not volatile,
remote, uncertain or auto-cleaned storage); perform authorized native preparation
and validate it freshly; establish that postboot read-only checks can succeed.
The filesystem allowlist alone does not certify administrator retention policy.
A reboot interrupts host-wide work and requires separate explicit approval.
Preparation and ordinary owned-test stopping do not grant it. Same-boot legacy
runs remain blocked now.

### Absence-only reconciliation and audit history

This release implements the postboot **already absent** branch. Successful
local-libvirt discovery must prove the original UUID/name absent; complete
interface/address/route, nftables and legacy iptables reads must prove the exact
generated bridge/subnet/firewall footprint absent. Canonical read-only foreign
domain/network dependency checks remain. Current associated helpers, ambiguous
process metadata, bridge replacement, foreign use, incomplete queries and
permissions failures retain the lease. Reads of `nft`, `iptables-save` and
`ip6tables-save` must already be authorized; there is no privilege escalation
or dependency installation to make proof pass.

Recovery queries do **not** use caller PATH or the ordinary lifecycle runner.
Only fixed `/usr/sbin/{ip,nft,iptables-save,ip6tables-save}` and `/usr/bin/virsh`
entry paths are supported. Every ancestor and symlink hop/target must be
root-controlled, not group/world/current-UID writable; merged-/usr and root
alternatives links are supported. The resolved target is executed explicitly,
preserving the validated alias for xtables multicall operation. Missing or
untrusted tools block; there is no PATH fallback, sudo or installation.
This follows the existing non-root controller contract.

The recovery runner permits only enumerated read-query argument forms, adds
`--readonly` to the exact `qemu:///system` virsh connection, and passes an
explicit minimal environment: C locale, root-owned binary search directories,
HOME/XDG roots `/`, and disabled virsh history. Caller loader/auth/URI/shell/
Python configuration is not inherited; stdin and stderr are discarded, cwd is
`/`, and query time/output parsing are bounded. The same runner is injected
into both libvirt inventories and all reused foreign-domain/interface guards.
Ordinary lifecycle command behavior is unchanged.

Route proof queries **both IPv4 and IPv6**, validating typed destination,
gateway, preferred/source/from addresses, supported explicit `via` family/
address objects and nexthop/multipath paths. An associated gateway/source
blocks even with a disjoint destination and `onlink`. Exact `default` is a
valid destination sentinel, not a blanket subnet overlap; its gateway, source
and interface still must be unrelated. Malformed address strings, unknown
schema, unresolved `nhid`, encapsulation and unsupported nexthop forms block
instead of becoming negative evidence. No route repair is attempted.

Firewall evaluation intentionally supports a small nft selector whitelist:
literal/prefix/range/set address equality and interface-name equality/wildcards.
Bitmask/arithmetic, inverted or unknown expressions and named-set references
are uncertainty blockers, not evidence of absence. String traversal alone is
not a semantic proof. Unsupported rules may block even when an administrator
knows them to be unrelated; no automatic firewall rewrite is provided.
Both iptables save views likewise require complete framing and a tokenized
selector whitelist: literal source/destination networks, interfaces (including
trailing `+`), basic protocols/ports, explicit conntrack/state tests and comments.
Unknown extensions/options, inversions, opaque `u32`/BPF/ipset/iprange selectors,
arbitrary chain dispatch and NAT targets block instead of relying on dotted-IP
string searches. Missing extension arguments and malformed quoting also block;
no save output is executed or printed as an error.

Helper absence additionally requires a full root procfs with unrestricted PID
visibility and readable, stable per-process birth/UID/comm/cmdline/executable
metadata (kernel threads/zombies are handled explicitly). Restricted/unknown
hidepid, subset or overlaid process views block, regardless of assumed UID/gid
privilege. This MVP has **no approved helper configuration/include parser**:
any current dnsmasq/radvd blocks, even with apparently unrelated arguments or a
foreign/default-network config path. No arbitrary config files are read and no
helper is signalled. Consequently an ordinary default libvirt network may make
the postboot branch unavailable; readiness must establish this before a reboot
is proposed. It is not permission to stop foreign helpers or escalate privileges.

No new teardown/hook executes, so a current **mutation** driver profile is not
needed for this branch. There is deliberately **no approved surviving-network
teardown profile**: a present network reports
`current_mutation_profile_unavailable`, without `net-destroy`, `net-undefine`,
name-based helper kills or ad hoc cleanup. Future teardown requires separately
reviewed driver/vendor correspondence, synchronous hook policy, pre-erasure
birth/pidfd-pinned helper ownership and actual helper/kernel/firewall termination.
API success or UUID absence alone cannot supply that evidence.

Apply independently repeats proof: supervisor authority, additive durable intent,
closed admission/final original worker journal, canonical session stopping/empty
checks, then nonblocking resources-lock revalidation. The same-host boot fence
rules out historical local workers/descendants/daemon requests; PID absence alone
never does. No resources/admission lock is held while stopping. This read-only
absence branch launches no new backend resource worker.

Manifest version remains 1. Additive `recoveries.protocol: network-tail-v1`
retains target/digest/original workers/network, optional `host_observation`
(`current-host-v1`), measured `current_context` (binding mode/missing-field names,
canonical runtime paths/source hashes) and attempt IDs/phases: `intent`, `resources_verified`,
then `reconciled`/`outcome: reconciled`. Retry repeats **all** proofs; a saved phase
is not a reusable fence. Unknown protocols block. Original operations and missing
seals are never forged. Verified absence alone permits clearing network intent
and setting `cleaned`, under allocator lock acquired last without graph-lock
overlap. Write failures retain evidence and attempt lease rollback; unrecoverable
filesystem failure is not successful cleanup.
The native host observation includes a digest of the measured current context;
later source/controller/path changes invalidate it. There is no silent receipt
rewrite or automatic compatible-source upgrade. This is a new present-time
measurement, not historical interpreter attestation.
Interpreter/activation hashes and current Python/tooling versions are included;
even a same-path interpreter replacement can invalidate maintenance preparation.

Older helpers can inspect version-1 `cleaned`; ordinary mutation guards still
reject the original incomplete operation. Reconciliation is not original normal
PASS. Only after separately authorized real apply and fresh exact-context cleaned
inspection may the TUI's existing exact-token acknowledgement be used. Never
delete TUI state or clear another lease. Unit fixtures are not runtime proof.

## Dual-mode lifecycle and helper v1

The **same managed scenario** supports ordinary `molecule test`, `create`,
`converge`, `verify`, and `destroy`, without a wrapper or TUI. Activate a
compatible controller and set `IDARSI_TEST_ENVIRONMENT` to a checkout supplying
the versioned helper below. This requirement is independent of the controller
venv's installation path. Copy the managed example's `provisioner.env` backend
setting, `driver.safe_files` collection-preservation glob, and default-driver
create/destroy playbooks. The helper validates the effective safe-files entry
`${MOLECULE_EPHEMERAL_DIRECTORY}/collections/*`; otherwise Molecule's own
post-destroy pruning could delete installed collections.
`IDARSI_TEST_ENVIRONMENT` alone never indicates supervision.

Direct commands retain guests between invocations. Their context identity is
the canonical role checkout, scenario, backend and **actual effective Molecule
ephemeral directory**. Do not concurrently use guests from the same direct
context. For isolated cooperating parallel runs, use `scripts/test-run run`
instead; it gives each full test a distinct ephemeral directory and generation.
Legacy scenarios are not automatically converted.

### Stable machine interface

```bash
scripts/scenario-context capabilities --backend podman --scenario podman-validation --role /path/to/role
scripts/scenario-context resolve --backend podman --scenario podman-validation --role /path/to/role
```

Actions are `capabilities`, `resolve`, `init`, `inspect`, `create`, and `destroy`,
plus the KVM-only owned guest controls described below.
`--backend` and `--scenario` are required; `--role` defaults to the current
directory. Success writes one JSON object to stdout; errors exit 1, write a
diagnostic to stderr, and emit no success object. Internal `_worker` is not
public API.

### Owned KVM guest power control

KVM `capabilities` and `resolve` advertise
`guest_control_protocol: owned-kvm-v1` and
`guest_control_actions: [guest-stop, guest-start]`. Callers must require this
protocol before using these actions; older helpers reject them. Neither raw
`virsh` nor inferred domain names are a compatible fallback.

```bash
scripts/scenario-context guest-stop --backend kvm --scenario kvm-example --role /path/to/role --guest database
scripts/scenario-context guest-start --backend kvm --scenario kvm-example --role /path/to/role --guest database
```

`--guest` is the exact configured logical platform name and is valid only for
these actions. Stop is abrupt poweroff, not shutdown or removal. Start boots
the same persistent domain; it never defines a replacement. Disks, mappings,
network, generation and allocation remain intact. Results retain the context
schema and identity fields, adding `action`, `guest`, `operation` (UUID),
`changed` (boolean) and `state` (`shut-off` or `running`).

Both direct and supervised invocations require an existing unchanged generation
with a successfully sealed create and no incomplete mutation. The helper
compares effective configuration after normalizing only Molecule's ephemeral
root relocation from the supervisor's temporary config parse; the actual
current root is independently bound to the generation. All other configuration
and effective-environment fields remain compared.
Standalone path values relocate only when rooted at that exact ephemeral
directory, not when the root appears inside a foreign path or suffix collision.
Paths containing a native Linux `..` component remain literal, including nested
or internally cancelling traversals; normalization never resolves filesystem paths.
For explicit shell dependency commands, only the `--ephemeral-directory` and
`--molecule-file` argument paths relocate; simple single/double/plain quoting
and space-containing roots are supported without changing any other command
text. Unsupported escaped/compound argument forms stay literal and cannot
silently broaden configuration equivalence.
It validates unique logical ownership, exact domain UUID/name/description in both
live and persistent definitions, the owned network and interface, complete disk
attachments and recorded inode/backing-chain evidence. Running images are not
opened for header inspection: complete live XML must agree with the original
authorized chain. Inactive image headers are freshly compared with that chain,
never adopted as a new baseline. Extra storage, changed graphs, foreign
consumers, ambiguous queries and unsupported power states fail closed.
Managed-save state (or uncertainty about it) is refused before power mutation;
the helper never restores, removes or bypasses a saved-state image. Unsupported
device classes, including filesystem exports, host devices and NVRAM, are
refused in either domain definition. Every interface source and any resolved
`actual` source must agree with the owned network and bridge; ambiguous,
contradictory or unsupported source evidence is refused.
Already-running starts and already-off stops are validated no-ops, not bypasses.

Direct operations use the context/supervisor locks and a gated journalled worker;
supervised operations use the admitted current session and recheck the open
admission gate immediately before persisting intent. Resource and storage-graph
locks serialize validation and bounded exact-UUID backend operations. Only
successful postchecks receive a durable completion seal. Timeout, cancellation,
query failure or failed persistence leaves an incomplete mutation and retains
resources and lease; no automatic retry, restart or recovery authority is added.
Normal cleanup accepts fully validated completed guest operations, but refuses
incomplete ones even when the domain currently appears stopped or absent.

For original supervised `managed-cache-owned-v1` generations, power control
can compare pending source claims structurally instead of reopening unrelated
historical files **only** after proving the unique root overlay's original
private publication, exact platform/base binding, immutable published standalone
base (including publisher UID, DAC, SELinux label and fingerprint), and strict
current selected chains. Cache verification is observation-only
(`advance_label=False`); it never relabels or advances provenance. Dynamic
libvirt DAC ownership of a running overlay is not a publisher-UID requirement.
Auto/ISO configurations retain `install_source` and `_base_binding` in the
original platform: their `image_path` exists only in a local provisioning copy.
For these platforms the authoritative canonical base path is returned by
`verify_bound_image` from the exact published binding and must match the guest's
recorded base and selected chains. Explicit-image platforms additionally retain
the exact original `image_path` comparison; contradictory source kinds refuse.
The original live supervisor/descendant, endpoint, namespace, boot and storage
bindings remain mandatory. Every recorded pending path or device/inode collision
with the root overlay still refuses power control; a common immutable base is
not an overlay collision. Foreign-domain explicit references and unsupported,
unresolved or contradictory evidence retain the existing private-resource
checks; omitted unrelated foreign backing metadata is not claimed complete.
These locks coordinate cooperating writers, not arbitrary external libvirt
mutators. This policy grants power control, not deletion or adoption authority.
Missing legacy publication proof stays strict; contradictory proof fails closed.
It does not unseal, reset, clean or reclaim quarantined historical generations.

Storage refusals may append finite phase (`selected_domain`,
`pending_managed_source`, `foreign_domain_graph`), owner scope, zero-based
guest/member indices and reason. Guest indices saturate at 65535; member indices
are bounded by the 64-member chain limit or absent. These fields contain no
paths, UUIDs, XML or raw exception payloads and never turn a refusal into success.
They describe newly observed failures only: historical ambiguous errors remain
unattributed. Structural pending-claim refusals need not carry attribution.

The VM-free regressions are `tests/test_isolated_guest_control.py`; they use
private temporary state and mocked backend boundaries. They do not establish
real KVM fault injection, runtime concurrency or interruption acceptance.
`tests/test_isolated_cache_power.py` adds synthetic private-publication power
and finite-attribution coverage without touching existing VM resources.

Corrected-source qualification on 2026-12-02 includes the 961-test aggregate
with two opt-in skips and fresh native hard-power campaigns 395 (current),
396 (next) and 406 (current with the final PostgreSQL role source). They proved
owned stop/start of the same domain UUID, failover/rejoin and SQL continuity
with ordinary authoritative cleanup. See [the qualification record](../TESTING.md#final-corrected-source-qualification--2026-12-02)
for exact source, controller versions and consumer scope. This is not a full
platform/protocol matrix or recovery qualification. Campaign 394 remains a
failed pre-correction run; its later administrator cleanup/admission waiver was
not normal supervisor success and did not seal its original intent. Historical
campaign 386's exact failure provenance remains unproved and unattributed.

An outstanding lease/reservation denotes unresolved lifecycle state, not proof
that a job is still running. Conversely, worker absence does not prove resource
absence or grant force-release authority. Use supported ownership-aware
resolution; this power policy introduces no new recovery mechanism.

### Read-only existing guest proof

`scripts/scenario-context validate-guest --backend kvm --role /path/to/role
--scenario kvm-example --platform database` consumes one bounded JSON object on
stdin with exactly `address`, integer `port` (22), `user`, and canonical
`identity_file`. Run it from the approved activated shared controller with
`IDARSI_TEST_ENVIRONMENT` bound to the actual helper checkout and the current
Molecule selector environment intact. It never reconstructs missing authority.

The helper opens existing private state, pointer/resource/admission locks and
the current Molecule state/inventory only. It asks installed Molecule to merge
current sources through an existing-only bridge with private temporary scratch.
It does not allocate, publish mappings, register workers, signal sessions,
connect by SSH, control power, clean resources, or migrate old generations.
Missing state, busy/unsafe locks, partial handoff, changed identity/configuration
or stale/substituted published mappings fail closed in either execution mode.
Logical platform names accept 1–63 ASCII characters under the existing
letter-first alphanumeric/underscore/hyphen policy.

A valid completed create may be followed **only** by supported completed sealed
`owned-kvm-v1` stop/start operations. Main completion and control validators
check recorded workers, domain UUID and logical guest targets; destroy,
incomplete, unsupported or malformed histories refuse. Configuration comparison
uses the main pure guest-control comparator, preserving quoting, traversal
literals and unrelated environment differences. Actual generation ephemeral
binding is validated separately. Fresh native observations must show the
selected guest running on its owned network with the exact authoritative SSH
mapping. A stopped selected guest refuses; a subsequent valid start may pass.
Another guest's valid control history does not itself invalidate the target.

Success emits exactly seven keys: `schema`
(`idarsi.scenario-context/guest-validation-v1`), `role`, `scenario`, `generation`,
`platform`, `backend` and `validated: true`. This is not peer-key attestation,
SSH authentication, a recovery approval or mutation authority.
Failure emits no stdout and a single stderr JSON object with exactly `schema`
(`idarsi.scenario-context/guest-refusal-v1`) and one finite `code`:
`LOCK_BUSY`, `NATIVE_IDENTITY`, `NETWORK_OBSERVATION`, `SSH_MAPPING`,
`READONLY_STATE`, `AUTHORITY_PARSE`, `PROCESS_SUPERVISION` or `UNKNOWN_REFUSAL`.
Private paths, configuration, connection values and raw exception text are
never included in this refusal API.

This integration does not change guest-control mutation APIs, network
creation-time domain UUID/name provenance, recovery/direct-tail profiles or
their pinned fingerprints. Changed combined backend source still refuses the
frozen recovery profile; do not repin it automatically. Bounded combined native
acceptance is recorded [below](#combined-proofcontrol-acceptance); publication,
consumer pin update and published-source CI remain pending.

### Lifecycle context identity

There is no “legacy unsupported” success classification or fallback exit code:
nonzero capability results are errors, never permission to downgrade to a
legacy/direct execution path.

Required success fields:

```json
{
  "schema": "idarsi.scenario-context/v1",
  "mode": "direct",
  "lifecycle_modes": ["direct", "supervised"],
  "effective_config_validated": true,
  "role": "/canonical/role",
  "scenario": "podman-validation",
  "backend": "podman",
  "ephemeral_directory": "/actual/molecule/ephemeral",
  "collections_directory": "/actual/molecule/ephemeral/collections",
  "generation": null
}
```

Consumers must check schema and required fields and tolerate additive fields.
`mode` is `direct` or `supervised`; `generation` is null before allocation or
after cleanup, otherwise a canonical UUID. `inspect` additionally includes
`manifest` for an existing generation in either mode; `manifest.subnet` is
the allocated subnet and `manifest.direct_identity` is the direct identity.
`capabilities` and `resolve`
validate effective installed Molecule configuration without allocating resources;
they work **before dependency installation, create, and initial destroy**.
Direct resolution honors the invocation's exported `MOLECULE_ENV_FILE`, including
a nondefault `--env-file` selection. `MOLECULE_FILE` is checked against the actual
installed Config.env export (the effective cached file), not the source scenario
filename. Role/scenario checks still use the effective canonical source identity.
Dependency bootstrap must use `collections_directory` from `resolve`, not a
guessed cache location. Existing destinations must be real directories owned
by the controller UID and not writable by other users; symlink destinations
are rejected. Create the destination if absent before Galaxy installation.
The dependency phase remains role-owned, including its collection installation
lock; the helper does not install collections or lock an installer. Use
`resolve`, not `init`, when dependency installation needs no generation.
Initial destroy changes only the instance mapping, never collections.
No arbitrary shell metadata is read.
`init` allocates a lease without mutating a backend (read-only backend discovery
is required). It is not needed for dependency bootstrap. Shared playbooks call
`create`/`destroy` with Molecule's role, scenario, instance and ephemeral binding.

Presence of any `IDARSI_RUN_ID` or `IDARSI_HANDOFF*` variable selects strict
supervised validation, even if empty. Partial/invalid handoffs fail closed.
The launcher supplies `IDARSI_HANDOFF=v1`; role, scenario, backend, ephemeral,
running manifest and journalled worker session must all match. Supervised
destroy is mapping-only: only the outer supervisor removes its resources.

### Mutation safety and recovery limits

Context pointers and authoritative manifests live under the private Store root,
outside disposable Molecule ephemeral state. A journal is allocated before its
pointer is published. Each new resource generation has a distinct UUID; cleaned
generations are never revived. Lost ephemeral files do not lose ownership.
Configuration is bound at allocation: every create, including the first after
`init`, rejects a changed effective configuration before any backend mutation.
Destroy the generation and allocate a new one rather than silently reinterpreting
an initialized generation.

A short-lived direct controller holds context then generation supervisor locks.
It stops old journalled mutation sessions **before** acquiring the resource lock.
Each host mutation runs in a separate gated session: operation ID/action and
worker boot/PID/start identity are durable before the gate opens. The worker
owns the resource lock during backend changes. Completion is sealed only after
all backend commands and journal/mapping writes succeed, never in `finally`.
After worker completion the controller reloads the manifest. Resource/graph locks
are released in order; the graph lock never overlaps the allocator lock. The
allocator lock is acquired last to release a conclusively cleaned lease.
The user's shell and Molecule session are never signalled.

**Any failed/interrupted mutation is incomplete.** Before any subsequent
destruction, sessions are quiesced and every operation must have a valid seal.
An incomplete operation means **zero deletions and no lease release**, even
after reboot or when backend queries show no object: submitted daemon requests
may finish late. Interrupted destroy also retains its lease. Recovery for such
direct generations is presently **inspection-only**; neither generic cleanup,
reap, nor a force-clear is a cancellation barrier. Preserve the journal and
escalate for backend-specific cancellation/reconciliation implementation.
Completed sealed operations with empty sessions permit ordinary identity-checked
direct destroy. No detached/controller async/host sudo mutation workers are
supported. This is conservative collision safety, not an untrusted-code sandbox.
New supervised manifests explicitly declare `mutation_protocol: sealed-v1`.
Their host create operation records intent and its admitted, journalled session
identity before issuing backend commands, and seals only after successful
backend and journal/mapping writes. Molecule process exit is **not** a seal.
A subsequent guest converge/verify failure does not invalidate a sealed host
create. Outer cleanup stops sessions before resources and requires all prior
mutation seals; it then journals a separate gated cleanup worker and seals that
cleanup before releasing the lease. An incomplete create or cleanup retains
resources and lease even if all backend queries are negative or an object
appears late. Neither reboot nor client termination proves daemon cancellation.
These ordinary cleanup guards remain unchanged. The separate
[network-tail recovery](#interrupted-network-tail-recovery) command requires
same-host boot provenance plus complete absence evidence; reboot alone is not
that proof.
Existing supervised version-1 manifests retain their original recovery path:
absence of `mutation_protocol` selects that legacy path; no operation seals or
provenance are backfilled or required for old supervised journals. An explicit
unsupported protocol version fails closed rather than selecting legacy recovery.

### Cooperative supervised stop

For `session-v1` / `sealed-v1` supervised runs, supervisor stop now closes
admission **before signalling workers**, then allows an already admitted host
mutation up to **120 seconds** to finish. The resource lock spans its backend
commands and durable completion seal. The supervisor acquires that lock and
checks every seal before stopping the journalled sessions. A helper queued at
the closed admission boundary cannot start a new mutation. Ordinary cleanup then
uses the existing separately journalled destroy worker, verifies empty sessions
and releases the allocation only after durable `cleaned` publication.

This avoids deliberately interrupting a healthy host create merely because the
user stopped a test during provisioning. Guest tasks need not finish: after the
host-mutation boundary is settled, the supervisor stops their admitted sessions
and cleans its exact owned resources. Direct/legacy generations without the
supervised admission protocol keep their previous contracts.

In particular, a KVM guest's OS installation and SSH-readiness polling are not
host RPC completion barriers. A supervised create checks the closed gate before
network creation, between guests and at each readiness-loop boundary after
successful host commands. At these checkpoints only, the original admitted
worker can seal its operation with `outcome: stopped` and the exact checkpoint.
It publishes no ready-instance mapping or `instances_ready` result and returns
an error to Molecule. This means the host mutation has settled sufficiently for
supervisor cleanup, **not** that the guest installation or test passed. A timed
out/failed libvirt call, disk/fsync failure or failed seal write cannot use this
path. Ordinary completion seals and historical incomplete operations are not
rewritten.

After those workers are quiescent, cleanup hard-powers-off each **exact owned**
running VM with `virsh destroy UUID`, undefines it, verifies/removes its private
disks and then removes its unshared run network. This is the libvirt-controlled
equivalent of a forced guest poweroff: it does not wait for guest shutdown or
send raw PID signals to an arbitrary QEMU. Shared images and foreign domains/
networks are not deletion targets. Failed ownership/dependency checks or backend
errors retain evidence and the allocation rather than claiming a clean exit.

If the drain deadline expires, no worker signals or resource deletion are
attempted by that cleanup invocation, and the allocation remains retained. The
original mutation may still finish normally. After it completes, retry
`scripts/test-run cleanup RUN_UUID` in the original approved controller/helper
context. An optional client's separate admission record may be acknowledged only
after fresh canonical inspection proves `cleaned`; process exit alone is not
that proof.
The 120-second deadline bounds resource-lock contention, not admission-lock
acquisition or kernel-blocked filesystem operations. A caller's overall
supervisor wait can still expire; it must retain the allocation and report
unconfirmed work instead of killing the supervisor to force a result.

**This is not cancellation or reconciliation of an uncertain libvirt RPC.**
A failed/interrupted mutation, missing or invalid seal, daemon timeout, storage
failure or host crash still refuses ordinary cleanup. Historical incomplete
generations are not rewritten or automatically released. The narrow existing
network-tail recovery remains separate; there is no new force-clear, arbitrary
UUID/name-based deletion or blanket recovery of incomplete creates.

Private-journal unit fixtures cover gate/lock ordering, draining and timeout,
seal/write/lock failures, peer isolation and exact-run retry. Additional private
owned-Python-session fixtures exercise actual admission, locks, sealing and
session TERM, with backend cleanup mocked. These are not real-libvirt acceptance
results; cancellation during a real create/destroy, parallel-run preservation and
backend/host faults still require tester-owned acceptance before claiming verified
runtime support.

### Supervised tool sessions and closeable admission

New supervised runs additionally declare `admission_protocol: session-v1`.
Before launching their outer worker, the supervisor creates a private durable
`admission.json` with version, run ID and state `open`. The separate
`.admission.lock` protects this file; closure never overwrites a resource
manifest that a mutation worker may be updating. A missing or invalid gate for
this protocol fails closed. Closed gates are never reopened.

Normal controller tools such as Ansible may create new task sessions themselves.
After validating the complete handoff and effective role/scenario/backend/
ephemeral binding, admission locks **resources then admission**. It proves the
helper's entire PPID ancestry to the still-live, birth-checked journalled outer
worker. Linux pidfds pin every inspected process through the journal commit;
boot, UID, PID birth, SID, PPID and liveness are checked, then the whole chain is
re-read. Every session leader must itself be alive and in that proven chain.
All new session leaders, not only the helper's, are journalled before admission
returns. Same UID or a claimed parent PID alone grants no authority. Worker
records keep their original boot/PID/start shape so mutation seals remain bound
to the exact registered identity.

Prior authorization is not a mutation permit: at the actual lifecycle boundary,
while holding resources, the helper takes admission again and reloads identity,
running status, current session registration and the open gate. Create intent
is persisted before releasing admission; long backend work holds resources only.
Mapping-only supervised destroy also refuses a closed gate.

Cleanup (including cancellation) holds the generation supervisor lock, closes
admission durably, takes its latest worker snapshot under admission, releases
admission, then drains the resource-lock/completion-seal boundary before
signalling/waiting for the registered sessions. It never holds admission while
waiting for resources or workers, nor resources while quiescing them.
A registrar already holding admission must commit before the
close snapshot; a registrar waiting on resources finds the gate closed and
cannot add a mutation afterward. After quiescence, resource locking and the
existing completion-seal barrier apply.

The supervisor's separately gated cleanup worker is the only exception to closed
scenario admission: it needs the exact journalled operation/session identity,
`purpose: supervisor-cleanup`, cleaning status and a closed gate. The start gate
is released only after that worker and operation are durable. This does not
reopen admission or permit scenario commands through the closed gate.

This supports admitted normal-tool sessions, **not generic process containment**.
An unregistered descendant must not independently mutate host backend resources
before admission. Detached/escaping host mutation workers, controller async and
host sudo workers remain unsupported. Guest-only untracked phases do not extend
this into a general containment guarantee. Historical manifests without the
admission protocol retain their original same-session authorization and recovery;
new ancestry/session provenance is never invented for old records.

One narrow orphan-allocation recovery is supported by `scripts/test-run cleanup
UUID` (also explicit reap): a direct manifest marked publication-pending whose
context pointer was never published, with no workers, operations, guests,
network, storage probe or instance mapping, may release its unused lease.
Recovery locks context before supervisor/resources and revalidates the journal
and pointer. A pointer naming this generation, any mutation history, or any
resource intent disqualifies it. A publication-pending manifest whose pointer
was written before a crash remains accessible through the normal context and
cannot use this exception. This is not reconciliation of interrupted mutations.

### Supervisor output identity

`scripts/test-run run` emits its first stdout line `Run ID: UUID`, flushed
**before any worker is started**. All pre-allocation discovery/config command
output is captured, not relayed to stdout. Consumers must accept that first
identity exactly once and never replace it with worker output, which is
untrusted and may contain spoofed `Run ID:` lines. On completion, use
`scripts/test-run inspect UUID` and validate its `id`, canonical `role`,
`scenario` and `backend` against the original request as well as its `status`.
Do not infer cleanup success from worker logs or supervisor termination.

`scripts/test-run` supervises **one full `molecule test`**, with a private
network, subnet, ephemeral directory and physical resource names. Logical
inventory names remain stable. It does not monitor CPU, RAM or storage
capacity. Bounded current-controller runtime acceptance is recorded below.
The full supported controller/OS matrix remains pending; do not interpret the
current results as unrestricted production-role migration approval.

## Prerequisites and scope

Activate an existing pinned environment as usual. The launcher itself uses
Python 3.9+ standard-library modules; a separate read-only configuration bridge
uses the active environment's installed Molecule parser, including its inherited
base configuration. No new YAML library is installed. Linux `/proc`, flock,
pidfds, `ip`, local rootless Podman, and access to local `qemu:///system` are
required. **Both backend discovery commands must work**, even when running
only one backend. Missing tools, permission errors and malformed discovery
results fail closed. Do not install another venv for this launcher.

The guarantee is for concurrent cooperating runs under **one Unix user on one
host**, including different clones and both backends. All clones use
`~/.idarsi-test-runs`, with the home directory resolved from the Unix account
database, not `$HOME` or XDG overrides. The state directory must be owned by
that UID with mode 0700. Never move/delete it to "unlock" a lease.
Do not share this directory between hosts or via a filesystem without reliable
flock/fsync semantics. Multiple runner users require a coordinator not provided
here. External tools can race allocation; do not independently allocate
overlapping networks while tests are running.

Ordinary libvirt network discovery uses a bounded **whole inventory** read:
canonical unique UUID set A, every definition with matching scalar UUID/name and
valid existing IPv4 subnet/route semantics, then UUID set B. Only A=B returns the
complete pass. Set changes discard every collected definition and restart, with
at most **three passes in 60 seconds total** and no retry sleeps. Each subprocess
is capped by the remaining deadline and the existing 60-second command timeout;
time spent revalidating command bindings (including nested probes) consumes the
same deadline. Exhaustion fails closed, before allocation publishes a run/lease.

The sole command-error retry is a structured nonzero virsh failure with the known
C-locale UUID-specific network-not-found form for the exact queried UUID, followed
by a successful fresh list independently confirming that UUID absent. That also
discards the entire pass; it never returns a partial inventory or treats errors
as empty discovery. UUID/schema/identity/addressing errors, authentication or
connection failures, missing tools, timeouts, localized/unknown errors and failed
confirmations remain fatal even if a later inventory might omit the UUID.
Only these classified calls force `LC_ALL=C`/`LANG=C`, preserving the approved client
environment and existing `command_binding` endpoint/live-authority checks on every
attempt/confirmation. Other commands retain their default locale/timeout behavior.
Typed error argv/status/stderr are private internal facts; the legacy error string
is preserved, while its representation omits private arguments/stderr.

Injected restricted recovery runners retain their authenticated argv-only
interface and existing timeout/environment policy: one strict A/dump/B pass,
no locale assumptions, error reclassification or retry. An opaque runner cannot
have its internal subprocess timeout reduced through this interface; this patch
does not claim the ordinary remaining-time subprocess cap for those runners.
Their failures or changing sets refuse, not fall back. No frozen recovery source
profile is refreshed. Ownership/cleanup callers still require complete discovery.

Equal UUID sets are a stability check, **not** an atomic global network snapshot:
external tools can change XML in place without changing UUID membership. Existing
cooperative host assumptions and allocator/manifest subnet leases still apply.
No graph lock or lock-order change is added by discovery. It grants no
NULL-reservation release, stderr-based TUI adoption or authority over an existing
admission token. Optional prospective startup receipts are a separate contract.

### Prospective startup request receipts v1

Scenario-context advertises `startup_requests: ["startup_requests:v1"]`.
`test-run run --startup-request NONCE ...` accepts only a fresh 32-lowercase-hex
nonce, never a caller-selected generation UUID. The optional wrapper durably
journals before the decorated run's validation/source/discovery. Existing default
execution and the first flushed `Run ID: ...` stdout line remain unchanged.
`test-run inspect-startup NONCE` is read-only: no initialization, locking, repair,
backend/process queries or writes. The shared API examples are
[`tests/fixtures/startup_requests_v1.json`](../tests/fixtures/startup_requests_v1.json).

Private storage is `.startup-requests/NONCE/` under the ordinary private Store
root: publisher-owned 0700 directories, exclusive no-follow 0600 `.lock` and
`request.json` files (regular files must have one link; directories need not).
The stable noninheritable entry lock is held for the invocation, never replaced,
reopened for writing or used as a peer lock. The protocol adds no graph lock.
Its allocator hook follows entry-lock -> existing allocator-lock order, never the
reverse. New parent/nonce entries are directory-fsynced; JSON uses exclusive
temporary files, file fsync, atomic replace and containing-directory fsync.
No nonce reuse, resume, GC, old-context adoption or manifest-schema change occurs.

Request JSON has exactly `schema` (`idarsi.startup-request/v1`), `nonce`, `binding`,
`generation`, `state`, `reason`. Binding is independently derived: exact current
UID, canonical helper repository and `scripts/test-run`, canonical **sys.prefix**
(not the resolved Python executable), canonical role, backend and scenario.
The generation is helper-generated before allocation. States are
`starting -> allocation_commit_started -> allocated`, or
`starting -> failed_no_allocation`; reason is null except the latter's fixed
`startup_failed`. The allocator sets in-memory uncertainty **before attempting**
the commit-marker publication, which must succeed before any generation/workdir/
manifest publication. Any failure from that attempt onward forbids a no-allocation
terminal, even if the last readable record is still `starting`.

Only synchronously attributed precommit failure after stack unwinding may publish
`failed_no_allocation`, after fresh exact-generation ENOENT. A private matching
`terminal.json` receipt is created only after terminal `request.json` directory
fsync succeeds; inspection requires it. Visible terminal JSON with a missing,
partial or invalid receipt is not absence authority. A complete receipt witnesses
the **already successful terminal-request fsync** even before its own final fsync;
if a crash loses that witness, later inspection fails closed. It does not assert
that every final receipt syscall returned successfully. Preallocation may have written shared
image-cache artifacts: the proof is **no run allocation**, not no filesystem work.
Initialization/canonicalization failure before a durable journal remains unknown.

Inspection returns the exact fixture's `idarsi.startup-inspection/v1` shape:
request identity/state/reason plus `outcome` and `generation_absent`.
`no_allocation` requires the valid terminal/receipt and fresh exact-generation
directory ENOENT (`generation_absent:true`). A valid normal manifest with matching
UUID/UID/role/backend/scenario yields `generation`, including recovery after a lost
allocated-journal update. Valid nonterminals without a committed manifest yield
`pending`. **Both generation and pending use `generation_absent:false`**; pending
does not infer process death or safe release. A concurrent inspector may read an
old complete `starting` record and then find the committed manifest: that is
`generation`, not absence. An `allocated` record with a missing manifest, terminal/
generation contradictions, unsafe entries, binding/schema mismatch, duplicate
keys, nonfinite or over-64-KiB JSON, or uncertain absence yield nonzero inspection
with no authority. ENOTDIR/EACCES/I/O errors never count as ENOENT.

All paths are descriptor-relative and no-follow with pinned ownership/mode checks.
Readers take no lock; old complete atomic snapshots may conservatively remain
pending. Trusted cooperative same-UID publishers and local reliable flock/fsync
filesystems remain assumptions, not a hostile-writer or network-filesystem
durability claim. Receipts grant no resource cleanup authority. Existing NULL
reservations, admission tokens and old generations without journals gain no new
authority; there is no stderr/PID/adjacent-generation fallback. The later bounded
native qualification below does not extend this protocol to historical journals
or reservations.

### Non-authoritative startup debug v1

An invocation using `--startup-request` also keeps a best-effort in-memory trace
and attempts one completion-time publication of private
`.startup-requests/NONCE/debug.json`. This is **diagnostic only**. Failure to record,
encode or persist it cannot change the original exit/exception, startup request,
terminal witness or admission. An existing debug artifact is not replaced.
Failure to import the optional diagnostic sink disables tracing only; core
allocation/recovery imports and authenticity validation still fail closed.
Legacy runs without a startup nonce create no debug artifact. There is no new GC,
automatic forensic deletion, upload or automatic TUI debug RPC.

`test-run inspect-startup-debug NONCE` explicitly reads the existing artifact.
It creates/repairs nothing, takes no locks and performs no backend/process or
authoritative-manifest inspection. Existing private no-follow/owner/mode/single-link
file checks apply; binding/nonce/generation must match the validated startup request.
Missing, unsafe, corrupt, mismatched or oversized data gives a nonzero result, not
a successful object. Duplicate keys and all nonfinite numbers, including numeric
overflow, refuse. The JSON artifact/output is at most **65,536 UTF-8 bytes**
(the output budget includes its newline).

The exact schema is `idarsi.startup-debug/v1`, `kind: diagnostic`, plus `nonce`,
the existing seven-field `binding`, `generation`, `producer`, `first_failure`,
`events`, `dropped_events`. No authority outcome or absence flag is added.
The ring retains at most the last **32 events**; evictions increment the dropped
counter. Sequence numbers start at 1 and increase, elapsed milliseconds are
monotonic, and counters are non-boolean integers bounded by 2^31-1. The first
observed `network_inventory_failed` or `startup_failed` event remains separately
preserved even after ring eviction. Successful network retries do not set it.
Missing events/first failure are not success, health, quiescence or absence proof.

Only fixed event codes and exact allowlisted facts are retained: startup/discovery
entry and completion, numbered network passes/retries/failures, commit attempt,
manifest commit, identity emission, startup failure, completed no-allocation
publication and receipt-publication failure. Stages and reason/error classes are
finite enums selected at explicit code boundaries or by exception type, never
parsed from error text. No stderr, exception text, environment, full argv, XML,
raw image path or serialized code bytes are retained. Paths occur only in the
existing binding. This is a parent-invocation trace, not complete worker history.

Producer metadata has exact kind `loaded_code_subset`, Python implementation/
version, `marshal.version`, serialization `marshal-code-v1`, and sorted unique
`helper_startup` / `network_inventory` function entries. Their SHA256 values hash
`marshal.dumps(function.__code__, marshal.version)` for the loaded startup wrapper
and `libvirt_networks`, cached process-locally when available. Only hashes persist.
This interpreter-specific **partial loaded-code subset** is not Git/disk HEAD
provenance, repository attestation, a full dependency/tool identity or release pin.
It adds no authority to either the trace or an existing NULL reservation.

### Optional Molecule progress context v1

This internal diagnostic adapter is opt-in, not lifecycle/admission authority or
a public cross-version Molecule hook. Ordinary managed execution still launches
exactly `molecule test --scenario-name SCENARIO`. The four opt-in settings are:

- `IDARSI_PROGRESS_PROTOCOL=1`
- `IDARSI_PROGRESS_DIRECTORY`: an existing absolute UID-owned private 0700 channel
- `IDARSI_PROGRESS_EXECUTION`: the parent's 32-lowercase-hex execution token
- `IDARSI_PROGRESS_CALLBACK_DIRECTORY`: an absolute trusted TUI-distributed
  callback directory, with protected plugin and adjacent support files

For new managed execution, `IDARSI_RUN_ID` comes from the helper's actual allocated
generation, never a telemetry-selected UUID. Null helper bindings are permitted
only by an explicit legacy reader/validator binding, not new managed opt-in.
The approved controller binding is unchanged. Valid opt-in selects its lexical
`VIRTUAL_ENV/bin/python3 scripts/progress-molecule test --scenario-name SCENARIO`
inside the existing journalled, start-gated worker. It never resolves the Python
symlink to a system interpreter. Invalid opt-in retains ordinary managed
execution, not direct fallback; telemetry is unknown. No new managed capability
is mandatory, and old helpers may simply provide no correlated telemetry.

The entry calls the installed `molecule.shell.main` once, retaining Molecule's
own CLI, sequence, results and exceptions. Instrumentation requires exact
Molecule versions **6.0.3 or 26.8.0** and qualified signatures before dispatch;
other versions/shapes run the installed CLI without hooks. Narrow wrappers
observe `execute_scenario`, `execute_subcommand` and `AnsiblePlaybook.execute`;
there is no tracing, subprocess monkeypatch, action splitting or reconstructed
Molecule sequence. Nested/concurrent instrumentation is unsupported and becomes
unknown, never serialized into invented ordinals.

The normal scope captures the actual resolved 1–32-action sequence. Duplicate
actions remain distinct occurrences; missing-playbook/no-Ansible actions still
advance the normal cursor. Each dispatch must match the **exact next action**,
not a forward name search. Failure cleanup after that scope has kind `cleanup`
with null index/occurrence, never the normal plan's final ordinal. Unknown or
oversized plans disable correlation rather than truncate a false complete plan.

The parent alone publishes registry `000.json` through exclusive `000.tmp`,
retaining a noninheritable no-follow directory descriptor. The fresh channel
must be unused; existing/unsafe artifacts are refused, not overwritten or
garbage-collected. Files are UID-owned, single-link, 0600 regular files, bounded
to 16 KiB each, 128 files and 2 MiB overall. Publication is atomic; private
metadata is diagnostic only, not a crash-durable receipt. Strict JSON rejects
duplicates, nonfinite/overflow numbers, unknown keys and oversized input.

The exact registry fields are `version:1`, `execution_token`, `helper_uuid`,
`scope_id`, `sequence`, `state`, `actions`, `current`, `invocations`. A single
32-hex scope latches the worker; sequence is a non-boolean integer from 1 through
2^31-1. State is `active`, `finished` or `unknown`; terminal scopes cannot revive.
Current is null or exactly `{kind,action,index,state}`; invocation entries are
exactly `{slot,invocation_id,occurrence,kind,state}`. Kind is `normal`, `cleanup`
or `unknown`; action is an allowlisted action or null; only normal occurrences
have a 1-based index matching `actions[index-1]`. Entry state is `active`,
`returned` or `raised`, not an assertion of task success. There are no task/host
names, paths, environment or result payloads in the registry. Canonical examples
and rejection vectors are the
[shared fixture](../tests/fixtures/progress_context_v1.json).

Before each actual Ansible playbook execution, the parent assigns a unique
32-hex invocation token and never-reused slot 001–063 and **successfully publishes
the active binding before injecting child telemetry**. Multiple invocations in
one occurrence retain separate slots/tokens. Invocation 64 and later executes
normally without telemetry; current correlation becomes unknown/null, never a
reuse of slot 63. Prepublication failure calls the original execution with its
unmodified environment. Later publication failure cannot replace an original
exception, interrupt, exit or return. Wrappers and temporary environments are
restored in `finally`; diagnostic-only failures are contained, not core execution.

The bridge copies the fully resolved `AnsiblePlaybook._env`, after Molecule's
migration/verifier overrides. It uses the selected controller's installed
Ansible config resolver against that environment and the child's effective
working directory/config. It adds the trusted callback path and `idarsi_progress`
without replacing stdout, other enabled notification callbacks, search paths or
unrelated settings. Explicit path strings retain their relative/home semantics;
config/default paths come from Ansible. Raw `provisioner.env` and `ansible.env`
are never merged by this adapter. Temporary process environment/cwd changes for
resolution are restored before original execution. No TUI application module
or arbitrary callback code is imported by the shared bridge.
Templated callback defaults receive a fresh effective `ANSIBLE_HOME` context,
not cached parent constants. Legitimate tagged config strings/lists normalize
to plain values only at this API boundary; wire validation remains strict.
Unresolved templates or invalid config values disable injection without partially
changing the original child environment.

Child additions are the four parent settings plus `IDARSI_PROGRESS_INVOCATION`
and canonical decimal `IDARSI_PROGRESS_SLOT`. There is **no phase environment**.
The separately maintained TUI callback must use its `reserve_bound` API with
that exact slot/token. Callback Snapshot V1 is unchanged: phase stays empty and
whole-phase total stays null; only a successfully correlated parent registry
may enrich the phase. No callback slot number, task identity, playbook path,
human banner or elapsed time is phase authority.

### Progress bridge qualification and remaining boundary

The tester reported **936 shared tests, zero failures/errors, two expected opt-in
skips in 27.945 seconds**, and a passing actual-controller bridge gate. The
focused bridge/config-API suite passed 51 tests and review/security passed.
The qualified versions were Minimum Python 3.9.25/Core 2.15.13/Molecule 6.0.3,
Current Python 3.12.16/Core 2.20.8/Molecule 26.8.0, and Next Python 3.14.10/
Core 2.21.3/Molecule 26.8.0. This remains an internal version-gated adapter:
ordinary managed default argv and unknown-telemetry fallback are unchanged.

Source qualification is base `af3bf019b071146ef72c7a4d00d29c1c06df8e88`
**plus seven pending bridge files**, not clean HEAD or a release pin. Gate-time
source maps were unchanged; production/test bytes also remained unchanged during
the subsequent documentation-only finalization. No historical profile hash was
refreshed.

Disposable unmanaged localhost fixtures exercised the real optional entry,
installed Molecule/Ansible dispatch and private parent correlation on all three
controllers. The actual twelve-action sequence retained duplicates and missing
playbook occurrences, with converge/idempotence correctly bound at 7/12 and
8/12; static logical completion counts were 7/5/1. Dynamic includes did not turn
a loaded prefix into an exact whole-phase total: callback estimates stayed
null/unknown. Host/loop terminal results did not prematurely increment counts.
Effective callback defaults/custom paths, legacy settings, stdout, other enabled
notifications, verifier overrides and native configuration precedence survived
additive injection. Minimum's modern-only and both-section configurations remain
unsupported: bridge and native baseline both exit 1 before dispatch.

Deliberate failures preserved native Molecule exits (Minimum 1, modern lanes 2)
and correlated failure cleanup with null ordinal, never normal phase 11/12.
Diagnostic/configuration/unsupported-context negatives preserved execution and
unknown telemetry. A Current-only verifier case exercised two real invocations
in one occurrence; bounded recorded-identity replays rejected late old-phase
replacement, not a claim of a live prior child publishing after exit.

This is **not** full-role coverage, actual managed-supervisor optional-entry/
start-gate qualification, final TUI service wiring, live history/admission
persistence, GUI visual or VM/container acceptance. Those integration checks
remain tester-owned; the separately edited TUI worker wiring is not yet finally
qualified. Earlier startup/native role evidence is separate. See the
[qualified results and limits](../TESTING.md#source-qualified-bridge-results-and-limits).

### Combined startup qualification and remaining gaps

The tester reported the shared aggregate **885 tests, PASS, two expected
skips**, plus native canonical PostgreSQL/Patroni Next and firewall states Minimum
campaigns 377/378 and one authorized confirmation pair 380/381. Each completed
sealed create/destroy cleanup with zero workers, no campaign domains/networks/
writable overlays and zero pending cleanup; fresh admission had
`operations:{}` and `blocked:false`. The shared source was base
`bda2bc4eba3c71f195370489dc99ce50329ef1b8` **plus pending changes**, and TUI base
`90c16c5` **plus pending changes**, not clean-HEAD qualification. Original role
images/configurations/bindings/security/hash settings and unrelated manifests/
source bytes were preserved; so were the firewall role's pre-existing user changes.

Disposable negative campaign 379 refused canonical validation before allocation
(`walk`, depth 2, `mode`), preserving policy exit 3 and the expected supervisor
exit 1 / FAIL. An exact fresh terminal witness and real-EOF inspection proved
generation absence and automatically settled only that operation without force.
No generation, backend resources or manifest change occurred.
`cleanup_confirmed:false` correctly distinguished no allocation from cleanup.
The separate old NULL reservation required the supported explicitly approved
force path before the pair; neither this result nor diagnostic output grants
general historical-release authority. Its risk receipt is private.

Actual debug CLI evidence retained the first failure and matched producer hashes
to loaded function code objects, not disk/Git provenance. These are headless
results, not GUI visual acceptance. Simultaneous running of two actual test VMs
remains **unproven** despite two pairs, 142 observations and supervisor overlap:
firewall guest activity preceded PostgreSQL guest activity; no third pair was run.
Read-only timing analysis established asymmetric pre-guest readiness and identified
no global VM-lifetime serialization. The exact division among image hashing,
offline customization and lock wait was not captured; this does not diagnose a
single cause for the gap or establish fixed parallel guest execution.
Native inventory used attempt 1 only; synthetic tests, not these native runs,
exercise churn/retry branches. Firewall states idempotence skipped destructive
transitions and is not whole-role idempotence; PostgreSQL's actual second run
reported `changed=0`. See the
[qualification record](../TESTING.md#combined-discovery-startup-and-debug-qualification)
for separate TUI check counts and status-source latency.

Libvirt NAT is **not a security boundary**. Guests can reach the host and
other routable networks; this tool is collision isolation, not sandboxing
untrusted code. Role playbooks and scenario configuration remain trusted.
Host backend mutation must remain in a journalled worker session. Normal tools'
new task sessions are supported only through the supervised admission protocol
above, before any host backend mutation. Detached host daemons, controller
async tasks, arbitrary host-side `setsid` mutation workers and host-side sudo
workers remain outside the contract. Guest services are unaffected; guest-only
untracked phases are not claimed to be generically contained.

## Migration

There is no automatic conversion of legacy scenarios. Existing legacy
`molecule` commands and the legacy KVM launchers keep their behavior.
Managed scenarios use the **default** driver for both backends and the shared
managed create/destroy playbooks, never the Podman plugin's destructive
name-based lifecycle.

Copy the relevant `examples/molecule-managed-{podman,kvm}/molecule.yml`
into a role's scenario directory, and retain its prepare/converge/verify
playbooks. Use the `provisioner.playbooks` mapping in the example for the
minimum line; current Molecule migrates that mapping to `ansible.playbooks`.
Do not define conflicting mappings in both places.

```bash
# From a role checkout, after activating an existing pinned environment:
/path/to/test-environments/scripts/test-run run --backend podman --scenario podman-validation
/path/to/test-environments/scripts/test-run run --backend kvm --scenario kvm-validation

# An explicit role checkout is also accepted:
/path/to/test-environments/scripts/test-run run --backend kvm --scenario kvm-validation /path/to/role
```

The launcher exports its own checkout as `IDARSI_TEST_ENVIRONMENT`.
Configuration interpolation follows the installed Molecule version.
Inherited `MOLECULE_*` CLI/environment overrides are removed, including
`MOLECULE_PARALLEL` (even the string `false` is truthy to older Molecule).
The actual effective configuration must have shared state disabled, including
top-level `shared_state` inherited from base configuration. Custom test sequences
are rejected. Do not override connection inventory variables with legacy
physical hostnames or addresses. The generated instance configuration maps
logical names to private physical names (Podman exec connection) or private
SSH addresses (KVM).

### Podman allowlist

Each platform accepts only:

- `name`, `groups`;
- `image`, with `pre_build_image: true`;
- `command` (argv list preferred; a string is split without a shell);
- `environment` (mapping of names to string values);
- `user`.

Images must already support the role's needs, including Python for Ansible
modules. Anonymous image volumes are disabled. Builds, privileged containers,
host namespaces/networking, bind mounts, volumes, capabilities, fixed or
ephemeral published ports, custom networks and arbitrary extra options are
not supported. Unknown options fail validation **before network creation**.
There are no sudo retries and no prune operation. Cleanup uses recorded
container IDs plus ownership labels, and never `network rm --force`.

Podman connections use `containers.podman.podman`, not SSH. The pinned
environment must already provide that collection. Backend context records the
UID, storage root, runtime root and network backend; cleanup refuses a context
change. Remote Podman overrides and rootful operation are rejected.

### KVM scope and cache behavior

Platforms accept `name`, `groups`, `ssh_user`, `memory_mb`, `vcpus`,
`disk_size_gb`, `install_timeout`, optional `data_disks`, and exactly one source:

- `image_path`: an existing qcow2 image with the SSH user already created.
  Completed shared base images can be used directly; they are never modified
  or deleted. Per-run overlays receive their own SSH key, hostname and static
  NetworkManager profile.
- `install_source` plus `kickstart`: direct ISO/URL installation using the
  existing `@@SSH_USER@@`, `@@SSH_PUBLIC_KEY@@` and
  `@@NETWORK_CONFIGURATION@@` template contract.

Managed local-ISO installations now use the separately prepared
[managed cache](#managed-local-iso-base-cache) by default. Its builder is an
ordinary tracked owned guest, not the legacy builder. `KVM_BASE_IMAGE_MODE=off`
retains direct ISO installation; URL/tree sources remain direct.
Managed invocation of the legacy builder is explicitly refused.

Optional owned data disks use this deliberately narrow interface:

```yaml
data_disks:
  - name: "osd1"
    size_gb: 20
```

Names must be unique, lowercase safe identifiers of at most 16 characters;
`root` is reserved. Sizes are positive integers, not booleans. Up to 25 data
disks are supported. Every disk is qcow2/virtio with a stable serial such as
`itr-osd1` (`itr-root` for the root disk), and an independently journalled,
unique host filename. Caller host paths, backing images and arbitrary options
are forbidden for data disks. Complete live and persistent attachment sets
are checked without depending on XML order. Changed attachments, serials,
formats or file identities prevent automatic cleanup. Root-only version-1
manifests remain recoverable.
Before unlink, other domains' live and persistent storage definitions are also
checked. Explicit local backing chains and libvirt pool/volume paths are
resolved using checked backend queries. Explicit
live and persistent references are compared first, independently: XML can
override an image header. File/inode aliases count as references.

Complete authorized **live** libvirt XML can prove a local chain without
opening another run's qemu-owned 0600 disk. An explicit `<backingStore/>`
terminates qcow2; omission is unknown. Explicit raw format on an ordinary
local file may terminate without that element. Mirrors, dataStore/external
data, unsupported storage types/formats and malformed chains are rejected.

New managed disks have a complete header-chain capture after formatting and
customization, before domain startup: canonical paths, device/inode identities
and formats, with provenance. Omitted persistent backing metadata can be
supplemented **only** by a private validated manifest matching complete live
evidence. Validation includes the run UID, directory/file ownership and modes,
backend/context, domain UUID/name/description, exact attachments/serials,
every explicit live/persistent reference and all current chain inode identities.
Legacy, missing or incomplete records never become an authorization shortcut.
For generic or legacy cleanup targets, unknown inactive domains require fresh
readable evidence. When evidence is
otherwise incomplete, unprivileged `qemu-img info --backing-chain` is used;
permission errors retain resources safely. There is no sudo, chmod/chown repair
or `--force-share` retry.

### Managed storage-graph contract

Fresh exclusively published managed UUID disks are **private, non-export
lifecycle resources** under `supervisor-private-nonexport-v1`. Do not export
them to unmanaged consumers, aliases, backing chains or snapshots. Out-of-band
rebase, block jobs, external-data features and backing changes are unsupported.
Guest filesystem writes remain supported. Cooperating managed consumers must
register dependencies under the graph lock before preparation.

Eligibility is not a filename convention or a user bypass flag. It requires
the trusted owning run journal, context and domain identity, canonical path,
policy/protocol version, and matching actual single-link regular inode.
Publication durably records `intent`, then `inode-journalled`, then `published`
after exclusive O_TMPFILE/linkat publication and directory fsync. Intent alone
never authorizes cleanup. Recovery of `inode-journalled` requires reconciliation
with the actual named object; it does not upgrade or rewrite provenance.
Hardlinks or inode substitution block deletion, including final revalidation.

Only for eligible private cleanup targets, **omitted** foreign backing metadata
is outside the supported lifecycle guarantee. Cleanup does not open unrelated
foreign image headers with qemu-img, label omissions complete, or catch-ignore
permission errors. Every observed explicit live/persistent, backing,
pool-resolved and inode/path-alias reference still blocks deletion, as do
malformed, unsupported or unresolved sources, query failures and registered
managed dependencies. This is **not a universal host graph guarantee** or a
claim of safety for invisible unauthorized consumers or out-of-band changes.

Existing journals without explicit policy/publication provenance remain strict,
even if originally created using O_TMPFILE. No automatic policy retrofit,
silent adoption or recovery bypass is provided. In particular, the two retained
pre-policy test runs cannot qualify automatically; independently confirmed
original provenance/non-export evidence would require a separately reviewed,
explicit recovery route. Their manifests must not be backfilled.

A short cross-run `.storage-graph.lock` serializes managed source claims,
final chain capture/start, managed restart, and the final dependency check plus
unlink. Lock ordering is this run's resource lock, then the shared graph lock.
No other run's lifetime/resource lock is acquired: private manifests are read
atomically. Pending backing dependencies are journalled before preparation, so
cleanup cannot race a guest that has not started yet. Image customization,
installation and SSH waits do not hold the shared lock. Initial definition/start
is bounded to 60 seconds (including virt-install media preparation); slow media
preparation can fail this bound and requires explicit recovery, not a longer
shared-lock hold. ISO installation is polled outside the lock, with one
identity-checked final boot after its install-phase shutdown.
For direct ISO installation with data disks, the adapter adds a root-serial
`ignoredisk` directive so automatic partitioning cannot consume data disks.
Such templates must not supply a second `ignoredisk` directive.

Additional NICs, arbitrary guest disk attachment changes, firmware options and
nested-VM launcher features remain unsupported.

Remove legacy `network`, `libvirt_uri`, `ipv4_address`, `gateway`, `netmask`
and `nameserver` fields: managed mode rejects them rather than silently
retaining fixed addresses. Networks are transient, have predetermined UUIDs,
short bridge names, and no autostart. Gateway/DNS is `.1`, static guest
addresses are `.10`–`.209`, DHCP is `.210`–`.250`. Static profiles require
NetworkManager, matching the repository's supported image convention.

Network teardown first verifies the recorded UUID/name and the generated
bridge, NAT, gateway and DHCP configuration. It then checks **both live and
persistent** foreign interface definitions, including resolved `actual`
interfaces. Network names/UUIDs, other libvirt network definitions sharing the
bridge, kernel alternative interface names and direct-device bridge masters
all count as dependencies. Unresolvable or unsupported interface source forms
fail closed. A same-name replacement or changed network configuration is never
treated as permission to destroy a bridge.

## State, cancellation and recovery

### Forward normal-network cleanup and inactive dangling references

Normal owned-network cleanup has one narrow unresolved-reference exception:
explicit inactive XML of a confirmed persistent, non-active foreign domain
whose C-locale `domstate` is exactly `shut off`, with a name-only
`<source network='...'>`, no source children/extra attributes and no `actual`
anywhere in the domain. The name must differ from the validated target
name/UUID and have zero name **and** UUID matches in a complete fresh network
inventory. Known owned-domain identities and generation ownership descriptions
remain ineligible, including after the guest journal has been cleared.
For new generations, `network.domain_ownership` is initialized with network
intent and durably accumulates every guest's original UUID **and name** before
domain creation. Guest removal never clears this evidence; both dependency
snapshots exclude either original identity independently of current descriptions.
The evidence is versioned, generation-bound and checked for ambiguity.
Historical manifests lacking creation-time evidence retain strict unresolved
reference refusal: cleanup never reconstructs or backfills an empty guest list.
Missing or duplicate domain names cannot prove foreign ownership.
Libvirt resolves this source by name; UUID matches are conservative collision
guards, not an alternative lookup rule. All later interfaces are still checked.
Active domains' inactive XML, unknown/paused/transitional states, missing
context, ambiguous or malformed inventories and resolved networks lacking an
unambiguous bridge deny.

Before normal `net-destroy`, two independent full read-only snapshots must agree:
domain/network inventories, active/persistent membership, exact domain states,
live/persistent XML, target configuration and fresh kernel-link facts. Failure
or change denies destruction. The supported host baseline remains native
distribution libvirt on Rocky Linux 10 and Fedora 43/44 (no alternate repository
or tool upgrade): it must provide plain `virsh domstate`, UUID list filters and
inactive domain/network XML, as documented by the
[upstream virsh manual](https://www.libvirt.org/manpages/virsh.html#domstate).
The helper uses `LC_ALL=C` and does not depend on `domstate --reason`.
Unsupported commands fail closed; host-lane runtime verification remains
tester-owned.

The shared graph lock coordinates cooperating helpers only. Two snapshots are
not an atomic libvirt transaction: trusted external administrators must keep
domain/network definitions and host links quiescent across discovery and
destruction. This is not sandboxing or protection against malicious same-UID
actors. Recovery callers do **not** opt into this exception; incomplete-operation
guards and recovery policy are unchanged. These source fixes authorize no
historical retry and claim no cleanup of retained resources.

### Existing inspection and recovery commands

#### Read-only direct network-tail diagnosis

The default direct diagnostic is deliberately refusal-only:

```bash
MOLECULE_EPHEMERAL_DIRECTORY=/path/to/current/ephemeral \
  scripts/scenario-context recover-network-tail --backend kvm \
  --scenario kvm-example --role /path/to/role \
  --operation ORIGINAL_DESTROY_OPERATION_UUID --dry-run
```

Use the actual existing direct ephemeral binding, not an invented directory.
The helper opens existing state and locks only. It does not initialize state,
run Molecule configuration, register or signal workers, query backends, create a
plan, or write an audit record. Missing/unsafe pointers, locks, bindings,
unsupported journals and supervised handoffs produce a bounded `eligible: false`
diagnostic. No `--apply`, `--force`, profile acceptance or mutation path is
available under this default contract.

The optional `--producing-source-root /path/to/approved/producing/source`
locates **bytes only**. The reader verifies exactly 13 fixed relative paths,
lengths and SHA-256 fingerprints against the embedded reviewed composite
`4f4af9b019ca41ea238b3c581ed8e6b80ab89eba97a27a556189fa9a790642c0`.
The root, descendants and files are descriptor-bound and no-follow;
unsafe ownership/permissions, links, nonregular files, changed bytes or unstable
reads block verification. Only the approved root-owned sticky `/tmp` ancestor
for the `/tmp/opencode` subtree is exempted from the ordinary non-writable
ancestor rule. The subtree itself must remain UID-owned and not group/world
writable. Nothing from the snapshot is executed, imported or used as
configuration. The location is not historical execution attribution, target
identity or digest authority. No default location or environment fallback
exists; a missing/unavailable source is explicitly reported, and public output
does not disclose its root path.

Successful byte verification still grants no eligibility. The historical
checkpoint profile and terminal-check contract are not enabled by this option.
Required independent forensic runtime, firewall and network-helper qualification
is unavailable under the default contract, so that diagnostic reports
`runtime_visibility_unavailable`, `firewall_visibility_unavailable` and
`helper_visibility_unavailable`, explicitly labelled as unavailable required
measurements, **not** a live permission probe or an absence assertion. No plan
digest, profile acceptance or apply route is exposed by the default diagnostic
or by source-byte verification alone.

When the exact final incomplete destroy and recorded empty guest checkpoint are
validated, but the original resource identity ledger is unavailable, the result
includes:

```json
{
  "eligible": false,
  "blockers": ["original_resource_identity_ledger_unavailable"],
  "network_only_scope_insufficient_for_terminal_cleanup": true,
  "apply_authorized": false,
  "lease_release_authorized": false,
  "audit_written": false
}
```

Audited producing-source ordering can support the *historical* interpretation
that a durable `guests: []` checkpoint followed completed guest/disk removal,
conditional on explicit source attribution. It does not identify the original
resources or freshly measure their absence. This default diagnostic accepts no
replacement proof contract and claims no terminal cleanup. Acceptance logs,
stale instance mappings and copied manifests are not adoption authority; no
historical ownership is reconstructed or backfilled. Neither reboot nor blind
ordinary destroy retry repairs missing proof. The original operation, context
pointer, network intent and lease remain unchanged. The separately reviewed
opt-in standard profile below changes that historical-proof contract explicitly.
Pure draft history/binding functions for
`direct-empty-checkpoint-network-tail-v1` are intentionally disconnected from
CLI eligibility: they require exactly one sealed create, then sealed guest
controls, then the sole incomplete destroy, and preserve exact JSON type/content
bindings. They never grant eligibility alone; the separate standard profile below
supplies its explicitly narrower runtime and settlement contract.

#### Opt-in standard-libvirt network-tail reconciliation

`direct-standard-libvirt-network-tail-v1` is a separate, rootless trust contract,
not a relaxation of the default forensic diagnostic or ordinary destroy:

```bash
MOLECULE_EPHEMERAL_DIRECTORY=/path/to/current/ephemeral \
  scripts/scenario-context recover-network-tail --backend kvm \
  --scenario kvm-example --role /path/to/role \
  --operation ORIGINAL_DESTROY_OPERATION_UUID --dry-run \
  --profile direct-standard-libvirt-network-tail-v1 \
  --producing-source-root /path/to/approved/producing/source
```

Activate an existing approved controller and its actual
`VIRTUAL_ENV`/`IDARSI_TEST_ENVIRONMENT` bindings first. The profile currently
requires Fedora 44's installed `libvirt-daemon-driver-network` build
`12.0.0-3.fc44`, source RPM `libvirt-12.0.0-3.fc44.src.rpm`. It measures installed
daemon/driver digests, version, service properties, PID/birth, fixed tools,
current controller/interpreter/helper sources, and the separately approved
producing-byte subset. Installed bytes are **not** loaded-image attestation.
There is no sudo, privileged collector, hook/config parser or forensic fallback.
The service must use the RPM-matching packaged `virtnetworkd.service` fragment.
The sole permitted drop-in is Fedora's exact
`/usr/lib/systemd/system/service.d/10-timeout-abort.conf`, owned by the reviewed
`systemd` build `259.8-1.fc44` with matching source RPM, RPM SHA-256 inventory,
596-byte content and fixed digest
`ae6b234f92bc22f1201a7572b59b454c9809f33c80d13f361b9674e1801acc37`.
The file is opened no-follow, root-owned/non-writable and checked stable;
`TimeoutStopFailureMode=abort` must also be the effective service property.
Its package/content/effective-property receipt is bound into the runtime plan.
Unknown, additional, altered or unreadable drop-ins refuse qualification.
No drop-ins is supported only with effective `TimeoutStopFailureMode=terminate`.
The single known `$VIRTNETWORKD_ARGS` representation is allowed
only with a pidfd-pinned, birth-rechecked read of actual `/proc/PID/cmdline`:
exact daemon argv, optionally `--timeout 120` or `--timeout=120`. No other
variable, expansion, option or configuration path is accepted. Unreadable,
truncated, oversized or changing argv remains unknown and blocks qualification;
environment files are neither parsed nor presumed empty.

Eligibility requires the exact existing direct context/pointer and original
history: one sealed create, only strictly sealed guest controls afterward, and
the final sole incomplete destroy. It accepts the durable empty guest checkpoint
as *historical* removal evidence conditional on explicit cooperative source
attribution—not fresh absence of original identities, log adoption or ownership
backfill. Every old recorded writer/session must be gone in the same boot, with
complete procfs visibility and no ambiguous PID reuse. Current generated network
XML and two fresh complete domain/network/kernel snapshots must agree. Only a
matching active transient generated network, or its independently verified
absence, is eligible; persistent/replaced/foreign-dependent networks refuse.
The narrow bare inactive foreign dangling-reference rule is separately applied
under this contract without manufacturing the missing old ownership ledger.
For comparison only, address `valid_life_time`/`preferred_life_time` accept
validated uint32 seconds or literal `forever` (`4294967295` has the same infinite
meaning). Positive finite counters may count down; increases, finite/infinite
changes and transitions through zero refuse. Preferred lifetime cannot exceed
valid lifetime, and partial/malformed lifetime pairs refuse. Only these numeric
countdowns are normalized: raw observations remain unchanged, while address,
prefix, scope, flags/deprecation, interface/name/master, inventory, route, link
and all other field changes still refuse. Unknown fields are never discarded.
No retry or sleep bypasses the two-snapshot guard.

A dry-run never writes state, registers/signals workers or mutates the backend.
`eligible: true` is **not** apply authorization. Review the exact plan digest,
target, observations, claims and assumptions, then obtain separate explicit
operator approval before invoking any apply. Source root identity is privately
bound into the plan, not published as a location. Apply requires the same
arguments with `--apply`, `--plan APPROVED_SHA256`, and
`--accept-profile direct-standard-libvirt-network-tail-v1`; dry-run rejects apply
acceptance options, and default/no-profile apply is rejected.

The accepted assumptions explicitly trust the standard running packaged
libvirt driver to perform its normal firewall/helper teardown, just as ordinary
backend cleanup does. They also exclude detaching hooks, untracked writers,
external automation/recreation, historical UUID/name/bridge reuse and filtered
host views. These are operator-accepted assumptions, not hidden measurements.
The resulting claim is `normal-libvirt-api-teardown-reconciliation` with
`original_destroy_completed: false`, independent firewall/helper verification
`unverified`, and loaded-image attestation `unverified`. It claims neither
universal host cleanup nor generic RPC draining.

Apply requalifies the exact plan before writing additive recovery intent. A
gated measured-interpreter worker is journalled before it may run; its sole
mutation grammar is synchronous `net-destroy` of the exact UUID—never guest,
disk, foreign-network, define/undefine, firewall or service mutation. It repeats
source/controller/runtime/writer/target proofs and fresh dependency snapshots.
The parent must actually observe successful child exit and independently prove
all recorded sessions empty plus fresh API UUID/name absence and kernel
bridge/address/subnet-route absence. A durable parent settlement receipt precedes
allocator-last terminal publication. The original incomplete operation and its
missing seal remain untouched; stale mappings are cleared only at terminal
settlement.

Timeout, query/mutation uncertainty, source/runtime/plan drift or failed
settlement persistence retains the nonterminal record and does not automatically
retry or signal anything. Intent/worker-only receipts require operator review;
they cannot be adopted as parent success. An uncertain terminal replace/fsync
reports `terminal_commit_unconfirmed`,
`allocator_may_already_be_released: true`, and `fresh_inspection_required: true`,
without speculative rollback. Explicit reconfirmation requires current proofs
again, not trust in a saved absence receipt. Terminal reconfirmation never
revives a cleaned generation.

#### General supervised commands

```bash
scripts/test-run list
scripts/test-run inspect RUN_ID
scripts/test-run cleanup RUN_ID
scripts/test-run reap --dry-run
scripts/test-run reap --apply
```

Allocation holds one cross-backend lock while discovering host addresses,
all nondefault IPv4 routes in all tables, active **and inactive** libvirt
networks, Podman networks and outstanding leases. It selects a disjoint /24
from RFC1918 space. An atomic, fsynced manifest is the lease; there is no
separate lease file that can diverge from the resource journal.
New run-directory entries and state-root ancestors are fsynced before resource
allocation. Disposable Molecule state is under `.work/RUN_ID/ephemeral`,
separate from `RUN_ID/manifest.json` and its locks. Molecule deleting the
ephemeral directory's parent cannot delete the ownership journal.

Every backend create has durable intent first. Libvirt UUIDs are predetermined;
Podman labels allow matching creation intent to actual IDs after an interrupted
create. Existing same-name foreign resources are never adopted, started or
deleted. Linux `O_TMPFILE` disk inodes are fsynced and their device/inode
identities durably journalled **before** publication through a no-overwrite
`/proc/self/fd` link. The open descriptor is retained through provisioning;
inode checks before and after disk tools also run on failure. Before creating
the KVM network, a journalled probe verifies this exact protocol, directory
fsync and collision refusal on the configured storage filesystem. Unsupported
filesystems fail closed; no capability or permission changes are attempted.
Trusted ancestors are traversed using pinned Linux `O_PATH` descriptors, so
root-owned search-only directories (such as mode 0711) need not be readable.
Only the validated target directory is reopened for reading and directory
fsync; symlink, ownership and writable-ancestor checks remain enforced.
Unlink is followed by directory fsync before lease release.
The lease and run journal already exist when this probe runs. It creates and
removes only its journalled temporary probe inode, before any backend network,
guest, or guest-disk creation.
Replacement identities, ambiguous discovery and cleanup failures retain the
manifest and subnet.

Normal completion and SIGINT/SIGTERM stop remaining controller workers, then
remove owned guests, owned disks, the private network and finally release the
lease. Controller cancellation uses bounded TERM/KILL waits and Linux pidfds.
A failed test remains failed; cleanup failure makes an otherwise successful
test fail. Do not send SIGKILL expecting immediate cleanup.

Molecule's managed `destroy` playbook only clears its disposable instance
mapping. **All resource removal is deferred to the outer supervisor**, including
normal final destroy and failed-create destroy. A provisioning command timeout
or nonzero exit may leave libguestfs/QEMU descendants in the worker session;
killing its immediate subprocess is not proof of quiescence. The supervisor
stops the complete journalled session before acquiring the resource lock and
deleting anything. In-session destruction never attempts to kill its own
Molecule supervisor. Uncertain session ownership or surviving workers retain
all resource ownership records. This remains a full supervised `test` interface,
not a standalone retained-environment create/destroy interface.

After SIGKILL/power loss, explicitly invoke `cleanup RUN_ID` or inspect
`reap --dry-run` before `reap --apply`. Recovery requires the supervisor lock,
the recorded UID/backend context, the boot identity and a full inspection of
the recorded worker session, including descendants whose leader has exited.
It stops surviving workers before acquiring the resource lock, then reloads the
journal before any status write or backend deletion. PID reuse is uncertainty,
not permission to signal an unrelated process. Neither age nor a missing PID
alone makes a run stale. Active supervisors are refused, not disrupted.
Transient networks missing after reboot are allowed when guest cleanup is
otherwise proven.

Manifests and ephemeral diagnostics remain private after cleanup, with status
`cleaned`; the lease is reusable. Inspect output can include platform environment
values: do not paste it publicly without reviewing it for secrets.
Before publication, a killed worker's unnamed inode is automatically reclaimed.
After publication, its inode identity is already journalled for explicit
recovery. Legacy ambiguous disk records and replacements still fail closed;
the tool never adopts a file merely because its name matches.

## Verification

### Combined proof/control acceptance

On **2026-11-25**, the reviewed combined helper implementation passed the bounded
matrix below with Python **3.12.16**, Ansible Core **2.20.8** and Molecule
**26.8.0** in the actual approved current controller. Tested helper source was
base `db87dc508c16d9bc68c85f5045e3ab0529cf388c` plus **24 uncommitted integration
files**, not a later publication commit. The Podman consumer likewise used its
existing **43-entry uncommitted task diff**. Source maps were frozen before
execution and matched exactly after the final barrier; this subsequent update
changes documentation only, not the accepted implementation or tests.

| Scope | Observed result |
| --- | --- |
| Direct helper `kvm-native`, one Rocky Linux 9 guest, root overlay plus 1-GiB data disk | Create/converge/verify/destroy passed; running proof, sealed stop, stopped-target `NATIVE_IDENTITY` refusal, stop no-op, sealed start, running proof and start no-op passed. Retained verify repeated proof without controls. |
| Supervised helper, same fixture, default full sequence | Same proof/control gates passed through genuine task ancestry and new child sessions. Repeated sealed histories passed; read-only proof did not register workers or change admission. Ordinary supervisor cleanup passed. |
| Podman role whole `default`, **KVM backend**, Rocky Linux 9 **and** 10, retained direct commands | Create/converge/idempotence/verify/destroy all exited zero, retaining one generation through the phases. Both guests passed native proof gates; idempotence and verify reported `changed=0` on each host. |
| Same whole two-OS consumer, canonical `test-run run --backend kvm --scenario default` | Full unchanged default sequence exited zero with fresh native proof gates on both guests; each host reported idempotence and verify `changed=0`. |

All four exact new generations were authoritatively `cleaned`, with every
mutation sealed and every recorded worker birth quiescent. Independent exact
owned domain/network identity, bridge and overlay absence checks passed; both
supervised admission gates were closed. Final supported admission inspection
was unblocked with no operations. Source-image full hashes/metadata, foreign
resource fingerprints and frozen source maps remained unchanged. No foreign
cleanup, recovery, manual seals, forced termination, dependency installation or
source-image preparation was used. The authorized window ended **08:33:28 UTC**
after the final barrier; no further allocation is authorized by this record.

Proof snapshots preserved existing run/Molecule state, mappings, workers,
admission and native domain/network XML. Direct pointer metadata outside those
snapshot roots was not independently sampled in native execution; pointer
validation and read-only behavior also have unit coverage. Power-control
receipts independently established real transitions and no-ops. The helper
fixture deliberately repeats controls during its supervised idempotence phase;
that is repeated-history coverage, **not power-operation idempotence**. The
consumer's two-host zero-change idempotence is a separate result.

Portable source qualification (SHA-256 of compact, key-sorted UTF-8 JSON mapping
relative source paths to their file SHA-256, excluding the environment alias):

| Accepted source set | Files | Map SHA-256 |
| --- | --- | --- |
| Combined helper tracked/nonignored-new regular files under `scripts/` and `tests/` | 106 | `30062d59c6cc45bcf22f10347e9b4babcd911e9f81e4eeaa9143a29e6c1154ef` |
| Podman consumer tracked/nonignored-new source map | 145 | `01d0333e07e1603b25f6bfc714be568bed71aecdf8c91a8878d10dbde7f67618` |

The same combined source passed `make validate` (424 discovered Python tests,
422 executed, two opt-in skips, zero failures/errors) and `yamllint .`; both
installed-bridge opt-in requirements separately passed, including genuine
min/current/next lane parsing and the current read-only bridge check. The
portable no-controller-layout parser regressions also passed. Ruff was
unavailable and is not claimed as passing.

These are local, source-qualified results, **not a release or CI/publication
claim**. Helper publication, consumer pin update and CI against the published
source remain pending. This does not rerun or extend the historical 12-entry
role matrix, all-controller native matrix, PostgreSQL HA, destructive production
fixtures, cryptographic SSH peer attestation, daemon interruption or host
recovery. Protected guest-control/network algorithms and recovery/direct-tail
profiles/fingerprints remain unchanged; combined backend bytes still refuse the
frozen recovery source profile. Earlier acceptance records below retain their
own source qualifications.

### Recorded runtime acceptance

The following bounded results were recorded on 2026-11-19 with Python 3.12.16,
Ansible Core 2.20.8 and Molecule 26.8.0 in the current controller environment,
using Rocky Linux 10 guests. The lifecycle remains experimental outside this
verified scope. No wrapper or orchestrator is required for direct commands.

| Mode and scenario | Observed result |
| --- | --- |
| Direct Podman smoke | Full implemented test lifecycle passed, including initial destroy, syntax, create, converge, idempotence, verify and final destroy. |
| Direct retained Podman | Separate create/converge/verify/destroy commands passed; the generation stayed stable through retained use, and the next create allocated a new generation. |
| Direct KVM smoke | Full implemented test lifecycle passed. |
| Supervised KVM smoke | Full implemented lifecycle with a fresh guest passed; real helper inspect from guest phases verified the supervised context, and outer cleanup completed with sealed operations. |
| Concurrent supervised Podman | Two runs of the same fixture had distinct generations, subnets, networks and guest identities. Cancellation after sealed host create returned 130 and cleaned that run; its peer completed the implemented lifecycle with exit 0 and cleaned successfully. |
| Direct three-node Ceph | Private Galaxy ansible.posix 2.1.0 installation, initial destroy, lifecycle, idempotence (`changed=0` on all three hosts), role verification and final sealed cleanup passed. The private collection remained installed through final destroy/pruning. |

Only implemented fixture phases are counted; optional missing playbooks are not
reported as passed. The concurrent supervised fixtures were small Podman
scenarios, **not concurrent Ceph clusters**. No full supervised Ceph acceptance
is claimed, nor a separately repeated direct/supervised overlap after the
admission fix.

Cancellation was tested **after completed, sealed host create**, not during a
host-daemon mutation. Actual daemon interruption, delayed completion and
destructive crash/reboot recovery remain unverified; conservative incomplete-
operation refusal is supported by mocked tests, not actual-daemon cancellation
proof. Other guest OS versions and minimum/next controller runtime lanes remain
outside this acceptance record.

The corresponding backend-free record includes 159 passing Python tests and a
passing earlier shell-check run; the affected overlay-cleanup fixture passed
separately after its mock repair. Dependency-pin
validation remains a separate requirement and is not implied by runtime success.

### Recorded guest-control and network-tail acceptance

On 2026-11-23, direct guest-control checks passed but final network cleanup was
blocked by foreign domains referencing an absent network. On 2026-11-24, the
tester recorded the following subsequent, separately scoped results:

| Mode / generation | Observed result |
| --- | --- |
| Approved rootless reconciliation / `a95147c2-8114-4cd9-9f88-f0faf3a49c73` | Standard-libvirt reconciliation passed and released the allocation. The original destroy remains unsealed and its history is preserved; this is not an ordinary destroy pass or independent firewall/helper attestation. |
| Fresh direct `kvm-forward` / `c109cc44-ee1a-4578-b910-d9cb416285af` | Molecule create/verify/destroy passed; ordinary cleanup was sealed and cleaned, with creation-time ownership provenance. |
| Fresh supervised `kvm-supervised-control` / `95f5eef2-ad1f-4332-b029-eefb2f864c35` | `test-run run --backend kvm` passed the full implemented standard sequence, stop/start, SSH and 1 GiB data-disk checks. Cleanup was sealed and cleaned; all recorded sessions were empty. |

The existing current controller used Python 3.12.16, Ansible Core 2.20.8 and
Molecule 26.8.0 with an existing Rocky Linux 9 qcow2 image. No image
build/download, sudo or dependency installation was needed. The tested source
was `9c2cabe6430439035c322efdaf93754e4da1a5cf` **plus uncommitted helper changes**,
before this documentation update—not a subsequently created commit.
Recorded code SHA-256 fingerprints were:

| Relative source | Tested SHA-256 |
| --- | --- |
| `scripts/isolated_runs/guest_control.py` | `1819e9607868b9a6f346aad3fdcf476a949ecb827bb0052505dfdd872e59176d` |
| `scripts/isolated_runs/backends.py` | `28aad734ea07457021b05a8877a1519b96cc6ba3d6e2f353618e239dbf760c93` |
| `scripts/isolated_runs/network_references.py` | `bc47dbd4aa0007ea30bea51cb115bffdb013f97641da9ae736f8661a21b34d7e` |

Portable invocation shapes, with the existing current controller activated:

```bash
# From the fixture role:
molecule create -s kvm-forward
molecule verify -s kvm-forward
molecule destroy -s kvm-forward

# From this helper checkout:
scripts/test-run run --backend kvm --scenario kvm-supervised-control /path/to/fixture-role
```

Reconciliation used the separately approved
[standard-libvirt profile](#opt-in-standard-libvirt-network-tail-reconciliation),
not a blind destroy retry. These results establish only the bounded helper
scope above. Host-mutation interruption/cancellation, broader OS/controller
coverage, GUI sessions and PostgreSQL role acceptance remain unverified by
this record. Raw runtime artifacts and fixture keys are not repository content.

### Quoted dependency hard-failure acceptance

On 2026-11-24, the tester recorded exit 0 for PostgreSQL
`kvm-hard-patroni-failure` with Core 2.20.8, Molecule 26.8.0 and three ephemeral
Rocky Linux 9 guests installed from an existing ISO.

| Generation | Observed result |
| --- | --- |
| `bc20d375-46a0-454e-b4fa-718dad6fff91` | Create/prepare/converge/idempotence (all `changed=0` on the idempotence pass)/verify/destroy passed. Leader `pg01` was abruptly stopped (`changed=true`, `shut-off`), and `pg03` was promoted. Restart returned `changed=true`, `running` for the same domain UUID `d2e1f3db-1947-4552-963b-cde5d8efcd4e`; the old leader rejoined as a replica. Before/after SQL markers were verified. Create/stop/start/destroy were sealed, the generation was authoritatively cleaned and all eight sessions were gone. No force, recovery or sudo was used. |

Tested helper source was `f9f0b7bd1af671035eb5e6fb5959826392acac4f`
**plus the uncommitted normalizer fix**; `guest_control.py` SHA-256 was
`c948843e33dfb78d6eae6328bbaac65fe91a2e7dffd8ea4f6a081c6720f4c998`.
Tested role source was `45f3547` plus uncommitted role changes. This evidence
precedes this documentation/follow-up commit; it does not claim execution at a
later commit, broader role/OS/GUI coverage or host-mutation cancellation safety.
The historical producing-source qualification and rootless reconciliation
profile remain unchanged; no snapshot fingerprints were updated for this fix.

Cheap unit checks:

```bash
python3 -m unittest discover -s tests -p 'test_isolated*.py' -v
bash -n scripts/kvm-vm scripts/kvm-base-image
git diff --check
```

The tester owns the remaining full runtime matrix on each supported pinned
line and relevant guest OS. Extend the bounded evidence above with:

1. Run two identical scenarios concurrently for each backend. Confirm distinct
   networks/subnets, guest/container IDs, disks/SSH keys and ephemeral state,
   with stable logical inventory names. For Podman verify exec connectivity.
2. Fail/interrupt one run; verify that the other continues unchanged.
3. Confirm successful cleanup and no lease release on forced cleanup failure.
4. Kill the supervisor, inspect surviving worker sessions, and explicitly
   recover. Repeat across a host reboot for transient-network disappearance.
5. Replace an owned resource's name with a foreign identity and confirm cleanup
   refuses it. Verify cached base images and unrelated guests remain untouched.

The table records only the demonstrated subset. The complete matrix, including
host-mutation interruption, crash/reboot recovery, replacement refusal and
concurrent KVM acceptance, is not established by those bounded results.
## Managed local-ISO base cache

Managed KVM `install_source` platforms now default to one cold ISO installation
per content-addressed recipe, followed by private per-test qcow2 COW overlays.
The builder is an ordinary journalled, generation-owned guest on the run's
network. It has no requested data disks. After SSH readiness it must shut down
cleanly, have its exact stopped domain/attachments verified and be undefined
with confirmed absence before offline sealing. Sealing removes builder SSH
credentials, machine identity and NetworkManager profiles. The builder disk
and temporary guest record are retired before requested instances can succeed;
only the requested guests appear in instance mappings. Requested data disks
remain independently allocated blank disks.

For new **supervised** generations, `KVM_BASE_IMAGE_MODE=auto` (default) enables cold build/warm reuse for regular
local ISO files; `off` preserves the direct installation path. Set it in the
controller environment or consistently in the scenario's Ansible environment.
Unknown modes and contradictory scenario settings fail before allocation.
URLs and local installation trees still install directly: no reliable complete
content identity is available. Explicit `image_path` remains an import, not an
ISO install. Source content, inode or mtime changes after configuration binding
require a new generation, not an automatic refresh of provenance.
New direct generations with local-ISO managed-cache bindings refuse before
allocation. Direct Molecule execution must use `KVM_BASE_IMAGE_MODE=off` for
ISO installation or an explicit `image_path` import; neither opts into the
prospective supervised-cache cleanup capability.

The separate `managed-base-cache/` child of prepared libvirt storage is owned
by one trusted writer UID (0755, with private 0600 stable key locks). The parent
must not be group/world writable. An administrator must first run, outside
active runs:

```bash
sudo scripts/prepare-managed-kvm-base-cache --owner <publisher-account>
```

This explicit setup requires existing `semanage`/`restorecon` tooling. It adds
the narrow persistent fcontext rule `managed-base-cache(/.*)?` with type/range
`virt_content_t:s0`, creates a new root with exact selected ownership/0755,
and restores **only the root**. An identical rule is idempotent; an exact
conflicting rule or existing wrong owner/mode refuses rather than repairing.
Administrator path validation trusts only root and the explicitly selected
publisher UID, with no symlink traversal or group-based ownership allowances.
This is separate from the unchanged runtime caller-UID storage policy.
Preexisting descendants require deliberate maintenance with all consumers
accounted for; setup never recursively repairs labels or permissions.
The command above is an operator prerequisite, not authorization to mutate
this host. A cache root absent at initial implementation was a preparation
blocker, not a reason to bypass policy. The
[bounded acceptance record](../TESTING.md#bounded-managed-cache-acceptance-2026-11-27)
used separately authorized prepared storage; other deployments still require
that prerequisite.

The rootless runtime checks actual directory and final-file SELinux type/range
(never assumed inheritance), exact publisher UID, modes and links. Missing
preparation, different ownership, writable images, nonshared labels or MCS
categories fail with an actionable error; there is no runtime sudo, relabeling,
ownership repair, non-SELinux fallback or disabled-security workaround.
Supported hosts must provide SELinux shared-read-only `virt_content_t:s0`
policy and libvirt's **`backingStoreInput` capability**, not just a version
number. Each recipe includes
full ISO and Kickstart SHA-256 digests, architecture, disk size, SSH account and
the managed sealing-recipe revision. Full source identities and sealed image
identity accompany the published image. Symlinks, source mutation, nonstandalone
qcow2 images and changed published bytes fail closed.
The versioned `managed-source-content-v1` source identity binds canonical path,
device/inode, size, mtime and full SHA-256. Libvirt may change ISO security
metadata/ctime across installation without changing those values. Ctime remains
a mandatory descriptor/path stability guard during each individual hash read,
but is not persisted as source content authority. The protocol is part of the
recipe/cache key; old source bindings are not silently converted or refreshed.
Effective-versus-journal configuration comparisons remain exact, with no
source-field filtering. This metadata allowance applies to ISO/Kickstart source
identity, not to the separate strict published-base DAC/SELinux requirements.

Cooperating runs hold their resource lock, then the stable recipe lock, then
only short storage-graph locks. Key waits are bounded and check cooperative
stop; ISO installation, SSH waits, copying and sealing never hold the graph
lock. Complete image/provenance directories are fsynced and published by Linux
`renameat2(RENAME_NOREPLACE)`; no final entry is ever replaced or deleted.
A concurrent publisher validates the existing winner. Bases are read-only
0444 in read/search-only 0555 directories; libvirt must be able to traverse
them. New object permissions are explicitly set through verified descriptors
and fsynced, including under the production umask 077; existing objects remain
strictly validated rather than repaired.

Only the verified managed root backing source is emitted with model-specific
`dac` and `selinux` `relabel='no'` source labels. The root overlay is neither
read-only nor shareable; overlay/domain security stays dynamic. The adapter
prints virt-install XML without starting, patches that exact backing source,
then journals/captures chains before `virsh define`/owned verification/start.
Live and persistent attachment checks require the same bound backing/security
policy. Explicit external `image_path` imports do not receive this opt-out.
Libguestfs customization is a separate path: the base's complete integrity,
DAC and label are checked both before and after customization, including
failure paths.

Published image integrity persists canonical path, device/inode, size, mtime
and full SHA-256. Ctime is additionally checked during each read and pathname
recheck, but is not a persistent content identity: safe metadata-only updates
must not invalidate unchanged bytes. This does **not** permit arbitrary
security changes: exact publisher ownership/0444 and shared-read-only labels
are independently required. Version-1 provenance is incompatible and fails
explicitly; it is never silently upgraded or adopted.

Published immutable base reads alone have a fixed **three-attempt** budget for
ctime-only instability. The interrupted hash is discarded, never accepted.
A pinned original inode, exact provenance device/inode/size/mtime, unchanged
UID/GID/mode/link count/full SELinux context and a fresh fully stable read
matching the **original provenance SHA-256** are mandatory. Ctime-only change
does not prove unchanged bytes: the fresh hash rejects even same-size writes
with restored mtime. Path replacement, mtime/size changes, security drift and
I/O errors do not qualify for a metadata retry. Persistent ctime churn fails closed after
the budget. ISO/Kickstart and unpublished builder/source reads retain their
strict within-read guard without this retry. Changed-field errors report only
finite labels (`device`, `inode`, `size`, `mtime`, `ctime`), not paths or values.

Existing warm entries are fully checked before generation allocation; absence
still permits a cold build. They are freshly verified again before overlay
publication and customization. Only pure classified cache-validation failures
at the audited `guest-base-before-publication` and
`guest-base-before-customize` boundaries may produce prospective `FAILED`
completion after preceding helpers and ownership writes settle. Unknown errors,
RPC/helper timeouts, journal failures and verification in an uncertain
customization `finally` path are not converted into these seals. No verification
change grants authority to resume a retained unsealed create or dead supervisor.

This is a trusted local cache, **not** protection against malicious code
running as the owning UID. Bases contain installed OS/template content and
are locally readable; never embed secrets in Kickstart templates.

Legacy shell-cache names contain only truncated digests and no authoritative
full recipe/architecture/sealing provenance. They cannot prove exact compatible
import, so managed mode builds a local-ISO base instead; it never uses a mutable
legacy image as its backing file. No legacy writer is invoked.

Normal owned cleanup handles interrupted builder guests/disks and keeps peers,
networks and published cache entries separate. Uncertain subprocess/RPC outcomes
remain incomplete and retain resources/leases under the existing cancellation
contract. Private `.staging-*` publication directories are retained on failure
for inspection; there is intentionally no automatic adoption, replacement,
deletion or garbage collection. Do not remove or alter published bases while
any overlay may depend on them. Frozen recovery source profiles are not updated
by this feature and continue to refuse changed source bytes.

VM-free unit checks are documented in `TESTING.md`. The
[2026-11-27 bounded tester record](../TESTING.md#bounded-managed-cache-acceptance-2026-11-27)
qualifies earlier cold/PostgreSQL functional phases separately from their
cleanup failure, and the final successful warm-pair isolation, enforcing-SELinux
and sealed-cleanup checks. It uses preserved dirty producing sources, not a
clean pinned release. It does not establish the complete cold/off/fault or
role/platform matrix. Earlier historical runtime records keep their original
source and scope qualifications.

## Profiled failed-create reconciliation

`scripts/reconcile-failed-create RUN_ID --dry-run` and `--apply` are a distinct
explicit interface, not force options to ordinary cleanup and not a refresh of
any frozen destroy-tail recovery profile.

The initial `sealed-builder-source-refusal-v1` profile permits only one supervised
KVM create with one sealed temporary builder/root disk, no requested guests or
published instances, matching original ownership and no final base or ambiguous
staging. It authenticates 35 exact producing source files against equal native
before/after maps and a frozen composite. Two missing originals were
reconstructed and matched the recorded hashes exactly. Texts under the
journal-bound artifact directory's `producing-helper-source-v1/` use the original
relative filenames with `.txt` appended. They are read as inert bytes, never
imported or executed; missing bytes never fall back to current code.
No source path/hash, resource path or force flag is accepted from the caller.

The historical inspection, failure receipt, tested role configuration and source
recheck must bind the same run. Only the recorded ctime-only source refusal is
profiled. Reviewed producing ordering places `sealed` after successful command
returns and source verification before staging/any subsequent image subprocess.
No final/staging plus this exact refusal cannot stand in for a timeout,
uncertain RPC or failed checkpoint write.

Use the original approved activated controller as the publisher UID, not sudo:

```bash
scripts/reconcile-failed-create RUN_ID --dry-run
# Review the private plan before separately authorized apply:
scripts/reconcile-failed-create RUN_ID --apply
```

For strictly read-only qualification without writing even a private plan, use
`--dry-run --no-plan`. It runs the same authority/proof checks, does not close
admission or write state, and cannot authorize apply without a subsequent normal
dry-run. Operational refusals emit a bounded JSON record on stderr with schema
`idarsi.failed-create-refusal/v1`, an exact allowlisted code and finite context.
Unknown failures use generic categories; exception messages, paths, subprocess
output and tracebacks are never included.

`controller_namespace_unproven` is a real safety blocker. Empty PID-1 namespace
link targets or directory metadata are not valid namespace handles and cannot
establish either equality or a legitimate namespace mismatch. Obtain a verified
host procfs/namespace view through separately reviewed operator measures; do not
disable the guard, substitute identifiers or run recovery with sudo.
For historical recovery only, an optional, explicitly selected
[root namespace witness](namespace-witness.md) can replace unavailable direct
observation after separately reviewed installation/authorization. It is not
needed by prospective managed-cache owned execution and replaces no historical
source/boot/resource guard or orphan settlement authority. The same document
describes the separate ledger-only inventory interface.
Historical plan/apply requirements continue under
[historical reconciliation](#historical-reconciliation-plan-and-apply), not in
the prospective lifecycle below.

## Prospective managed-cache owned execution

New **supervised** KVM generations with managed ISO bindings record
`managed-cache-owned-v1` at generation creation, before owned allocation. This
is a supported cooperative lifecycle, not a new orphan-recovery mechanism.
Direct managed-cache generations must use supervision instead; they cannot
silently fall back to an unqualified cleanup mode. Existing journals are never
upgraded by cleanup, a witness, or current source. The original retained run
and frozen historical recovery profiles keep their old refusals.
Direct `off` ISO installation and explicit image imports retain their separate
existing lifecycle contract; they do not acquire this capability.

### Supported boundary

- The original supervisor must remain alive with its recorded birth identity;
  its namespace FDs stay pinned during execution. Workers must still descend
  from it, with admitted/gated, journalled sessions and settled synchronous
  helper commands. Existing session scans/pidfd signalling concern those owned
  workers, not a proof of global `/proc` visibility or host process absence.
- The owning UID and participating managed writers are cooperative; root,
  libvirt daemon and tools are trusted. Resources are private/non-exported;
  unmanaged consumers and hostile same-UID writers are outside this contract.
  Pending managed source claims, exact publication inode/link/owner and backing
  dependency checks still deny unsafe disk cleanup. Shared cache bases are
  never deleted by run cleanup. Storage stays traversable for QEMU (not 0700).
  Non-export also excludes later symlink retargeting, pathname rebinding,
  bind-mount exports and unregistered backing attachments. Single-link status
  does not prove those absent; they are outside this cooperative contract.
- Initial deployment is the intended **native host**, with existing
  noninteractive libvirt authorization and complete, unfiltered domain/network
  inventories. Neither self namespace equality nor a protected socket attests
  physical-host mount/network equivalence from an arbitrary container.
  A policy-filtered view is unsupported even if its internally consistent
  omission cannot be detected. No host settings or privileges are auto-enabled.

### Explicit endpoint and continuity

The logical context remains `qemu:///system`; the separate recorded capability
binds the transport to the root-owned compatibility socket
`/run/libvirt/libvirt-sock` and protected canonical root-owned ancestors.
Socket mode 0666 is normal: libvirt authentication authorizes access.
All virsh and virt-install calls in the capability's scope, including cache
producers and secondary storage/security queries, use the internally constructed:

```text
qemu+unix:///system?socket=/run/libvirt/libvirt-sock&mode=legacy
```

Monolithic libvirtd or the virtproxyd compatibility endpoint is supported;
direct-only modular socket layouts refuse, without auto-enabling services.
Socket activation is allowed; no daemon PID, enabled-unit or sudo probe is
required. Before allocation the code queries domain capabilities and all/active/
persistent domain and network inventories through that endpoint. Environment
URI defaults cannot redirect it.
The same closed-profile network/domain XML classifier runs twice before
allocation, so unsupported existing attachments fail before a new generation
allocates resources. Target-specific identity/dependency checks still run
fresh under the graph lock at teardown.

Parent/socket device+inode, daemon capability host UUID, boot, self net/mnt/pid/
user namespace identities and the storage root identity are captured and
revalidated. Every scoped command rechecks continuity; libvirt mutations also
recheck daemon capability identity. Changed endpoints/views/storage or a dead
original supervisor retain resources rather than adopting them. Host UUID is a
daemon-reported continuity discriminator, not global host attestation.

### Failed create and cleanup

Only audited deterministic source/cache validation checkpoints may raise the
typed settled-create failure after all preceding helper/RPC calls and ownership
writes have returned. These produce `completion=id`, `outcome=FAILED` and an
allowlisted checkpoint, with no `instances_ready`. This is neither successful
create nor retry authority: start a new generation after cleanup.
`CreateStopped` remains independent. Timeout, uncertain RPC, unknown exception,
late publication failure or failed journal write stays unsealed and retains
resources/lease. Current code cannot fabricate completion for an old operation.

Under the shared storage graph lock, the new network tail validates the exact
owned active **transient** network UUID/configuration and two stable endpoint
observations of all active/persistent domain and network XML. Explicit references
by name/UUID, opaque XML, unresolved forms outside the narrow literal-name case
below, unexpected persistence, shared bridges
or forms requiring kernel alias resolution refuse. There is no local `ip`
alias lookup or claim of global host-network absence in this cleanup path.
Ordinary allocation still uses its existing subnet discovery.
Every network definition is independently classified even with no domains:
plain libvirt-managed isolated/NAT/route/open bridges are supported, including
ordinary default NAT and unrelated address-only routes. Explicit egress devices,
forward/interface devices, existing-bridge/macvtap/OVS forms and opaque
extensions require unsupported alias knowledge and refuse in either view.

One narrowly typed missing-definition case is disjoint: a persistent domain
absent from the active inventory, freshly reporting `shut off`, whose inactive
XML has an ordinary `interface type='network'` with a plain
`source network='OTHER_LITERAL_NAME'` and no resolved/mixed/opaque source.
That attribute is a literal network name at the bound daemon, not a kernel
interface alias. A different well-formed non-UUID-looking literal does not name
the exact owned target, even if its old network definition is gone. Exact owned
name/UUID/bridge references still deny cleanup; UUID-like missing names, active
or uncertain domain state, extra source attributes, actual/bridge/direct
attachments and opaque forms still refuse. This neither validates nor cleans
the old domain/network and does not relax the generic legacy resolver.

Deletion addresses only the exact UUID. The receipt confirms object absence
**at the bound endpoint only**, explicitly not bridge/routes/host absence.
Only after owned cleanup and the destroy worker's durable seal does the
supervisor release its cooperative lease. Generic network dependency checks and
historical recovery observation remain unchanged.
Prospective private-disk eligibility requires the original live publication
inode: missing disks refuse. The legacy fsync-absence branch does not grant
retry authority after an unsealed unlink or failed journal write.

For these live prospective private candidates only, pending source claims are
checked structurally from their serialized capture without resolving/statting
unrelated old files. Preallocation rejects malformed claims or unsupported
contexts; the graph-locked candidate check repeats that validation and denies
**any** recorded member matching its canonical recorded path **or** device/inode,
even if the match might be coincidental. Well-formed disjoint claims do not
assert that the old chain is currently valid or recoverable. Distinct-inode
reflinks alone are not backing dependencies.

Eligibility independently requires the current original supervisor capability
and original unnamed-inode → durable journal → exclusive publication provenance,
with the exact live candidate path/inode/owner/single link. Random names alone
do not qualify. Generic/legacy pending checks and explicit live libvirt
reference checks remain strict and unchanged.

Only immediately after the builder's domain removal has returned and
`domain-removed` is durably saved, a deterministic pending-claim refusal can
produce the allowlisted `builder-domain-removed-pending-claims` `FAILED` seal.
The catch covers only the pending check, not backend RPCs, timeouts or journal
writes. A relevant dependency still denies deletion after that seal and keeps
the lease/resources; it does not become cleanup or retry authority. A retained
generation whose original supervisor ended cannot use this prospective path.

No sudo namespace witness, installation or NOPASSWD grant is required here.
Normal installation no longer installs the separate optional historical helper;
an existing installed helper is deliberately left alone. Runtime acceptance of
cold/warm/parallel cache use is separate tester evidence, not implied by this
contract or mocked tests. See the
[bounded native acceptance and open limits](../TESTING.md#bounded-managed-cache-acceptance-2026-11-27):
the production unlocked admission read boundary remains unresolved, and no
historical unsealed operation gains cleanup authority from the successful pair.

## Prospective supervised local-image imports

New qualified **supervised** local `image_path` allocations use
`supervised-image-import-owned-v3`: a content-bound **copy**, resolved before
`Store.allocate`, is the runtime backing. The normalized role/TUI `image_path`,
selected OS and original file are not changed. Direct Molecule keeps its original
in-place import semantics. The `managed_cache_owned` manifest key is retained,
but its explicit protocol distinguishes copied imports from ISO builds and
earlier borrowed-import records. No old journal is upgraded or adopted.

`image_import.py` captures the original RAW selected path and checks every
component with no-follow pinned directory descriptors **before** canonicalization,
header probing or hashing. Ancestors are protected root/publisher-owned and
non-group/world-writable (only protected root sticky intermediates are exempt).
The readable input must be a regular single-link file, non-group/world-writable,
already `virt_content_t:s0`, owned by root, the publisher or the explicitly named
local NSS `qemu` account. There is no UID-range heuristic, guessed distribution
account, caller-supplied UID allowlist, new package, policy installation or repair.
Missing `qemu` is not an error for root/publisher input; it cannot authorize another
owner. Accepting this file as **read input** does not authorize foreign-owned
mutable runtime backing. Private run overlays and recursive cache imports refuse.

Automatic copies enter a shared 0444 cache, not a confidentiality-preserving
store. The input must already grant **read to owner, group and other** (0444 read
bits), and **every original ancestor must grant search to every class** (0111).
Private 0600/group-only files and 0700/group-restricted ancestors refuse before
allocation even for root/publisher-owned inputs. No source permission is changed
and selection/copy consent is not treated as secret-disclosure consent.
Only supported local POSIX filesystems (ext2/3/4, XFS, Btrfs, tmpfs, overlay) qualify.
Access ACLs and directory default ACLs are conservatively refused, including named
denials; unreadable/unsupported ACL evidence fails closed. Default/inherited ACLs
are never evidence that everybody can read. This policy does not support arbitrary
NFS/CIFS/FUSE ACL semantics.

Search-only directory namespaces are supported: source listing permission is
not inferred or granted. Original paths, raw spelling, owner IDs and security/
ancestor evidence stay in the private generation record. Shared intent/provenance
contains only the public recipe's opaque path digest, content SHA/size, sharing
policy and cache-object identity; it does **not** disclose the input pathname.
Cache contents/selection are discoverable and this is not a path-obscurity or
selection-confidentiality service. Confidential image inputs are not supported;
use private file/directory permissions to prevent shared import.

Header inspection and read-only checking use explicit `-f qcow2`, an inherited
read-only FD and `/proc/self/fd/N`, never a canonical-path reopen or repair mode.
Backing chains, external data, encryption and unsupported descriptors refuse
before allocation. A full SHA256 is read over exactly the captured size, with
short/growth detection and strict FD/path identity, UID/GID/mode/link/SELinux,
mtime and ctime checks. `managed-image-import-source-v3` records this raw-path
qualification, sharing policy and strict ancestor identity/security snapshots.
The canonical JSON `managed-image-import-v3`
recipe keys the selected normalized path, size and full SHA256; it is not a fake
`_base_binding` or an assertion that a legacy image was an immutable ISO base.

Resolution reuses the existing `BaseCache` key lock **outside the graph lock**.
A hit verifies recipe, published security and full content identity against the
selected source SHA/size. A miss copies exactly the captured byte count to a new
same-filesystem private staging inode: no conversion, builder, guest, sysprep or
source metadata mutation. The copy-stream hash and a separate bounded destination
read must both equal the original bound SHA256. Strict original FD/path/security
checks before/after copy reject replacement, truncation, growth and concurrent
modification. Source callback/kind dispatch is honored at both publication
boundaries; ISO source policy is unchanged.
Sharing, ancestor identity/mode/ACL and file security are rechecked during reads,
after copying and immediately before publication. A warm generation must freshly
qualify the original **before** cache lookup; an old public cache entry cannot
authorize a now-private input. The source/recipe/copied-capability v3 revisions
bind sharing and label policies; v1/v2 copied-import bindings refuse rather than
get reclassified. Existing v2 cache entries are not enrolled, mutated or removed.
ISO and earlier in-place borrowed protocols are not renamed.

Ancestor **directory** ctime is captured and schema-validated as diagnostic
evidence, not an unchanged-security/topology condition. Creating or removing an
unrelated sibling changes directory ctime without changing the selected image.
Both expected-snapshot and pinned-read comparisons instead require exact
device/inode, UID, GID, mode, ACL absence and supported local filesystem
classification. Every raw component remains protected, pinned with
`O_PATH|O_DIRECTORY|O_NOFOLLOW`, checked before/after reading and freshly rewalked
without symlinks; the immediate source parent still has no sticky-directory
exception. The final raw walk must match the pinned ancestry and leaf identity.
Refusals report finite changed-field names, zero-based ancestor depth and phase,
not actual paths, owner IDs or metadata values.

This relevance correction keeps the existing v3 evidence schema, source/recipe
revisions and cache keys: no migration, old-record rewrite, automatic adoption,
new cache format or forced recopy. Ancestor ctime remains in private records;
previously resolved generations still use only their authenticated immutable copy.
The **source file** retains full strict identity/security, including ctime,
UID/GID/mode/links/full label, SHA and FD/path checks. ISO rules and the copied-base
label ledger's mid-read context/ctime rules are not relaxed.

Security boundary: root/publisher writers and the mount namespace remain trusted
and cooperative. Persistent or observed UID/GID/mode/ACL/filesystem/topology drift
refuses. A fully restored ancestor chmod/ACL ABA between checks is **not guaranteed
detected** once directory ctime is diagnostic; this is not proof against transient
permission relaxation or hostile trusted writers. Privileged bind-mount aliases
with stable device/inode are not fully attested; arbitrary mount-namespace changes
remain outside this contract.

The subsequent [ancestor-fixed headless pair](../TESTING.md#ancestor-fixed-headless-pair-acceptance-2026-11-28)
passed both actual role lifecycles: PostgreSQL Patroni/Ansible Next (campaign 373)
and firewall idempotence/Ansible Current (campaign 374), each with supervisor/
aggregate exit 0 and sealed authoritative cleanup. Bound domain/network and
writable overlays were absent, workers gone, leases freed and admission empty.
The actual owned supervisors overlapped, but simultaneous running of both test
VMs was **not established** by the event-triggered observations. This is headless
execution/status evidence, not full visual GUI or simultaneous-two-VM acceptance.
The source-qualified record identifies the dirty helper, preserved dirty firewall
checkout and tester's 810-test aggregate (two expected opt-in skips).
The old campaign 371 changed field/actor remains unproven despite the deterministic
reproduction and corrected pair's success. Retained admission was released only
under separate explicit authorization; other old orphans were not touched.

Publication uses the already prepared shared-read-only cache namespace. Actual
labels on staging directories, image and metadata are checked rather than
inferred from pathname policy. Files become publisher-owned 0444, the published
directory 0555, with fsync after final metadata and on the no-replace publication
parent. A competing winner must verify; nothing is replaced, deleted, garbage
collected or silently adopted from unfinished staging. Copy/durability failures
before allocation cannot leave a newly allocated VM/network generation.

Resolved records live in the capability, not normalized platform configuration.
Only the backend's ephemeral platform selects the verified copy, with distinct
import binding in `guest.managed_base`. Existing backing-source-only DAC and
SELinux `relabel=no` XML applies to that verified copy; overlays and domain
security remain dynamic. Copy identity/security is verified before publication,
before/after customization and after start. Once resolution succeeds, source
changes or disappearance do **not** invalidate that generation: customization,
guest restart, transport and cleanup do not reopen the original. A later
generation freshly qualifies/hashes the selected source and chooses its own key.
Run cleanup removes only its owned resources, never the shared copied base.
After valid publication, changing the original's permissions does not revoke an
already shared copy or retroactively privatize those bytes. No automatic GC or
confidential-copy mode is provided.

#### Narrow copied-base SELinux normalization (v3)

Only a verified **published copied-import** canonical `base.qcow2` can progress
from `unconfined_u:object_r:virt_content_t:s0` to
`system_u:object_r:virt_content_t:s0`. Unchanged contexts are allowed; the reverse
is forbidden, even when publication originally captured `unconfined_u`.
Full-context parsing permits exactly these users, role `object_r`, type
`virt_content_t`, range `s0`, no categories or malformed/missing components.
This is not a universal SELinux-user equivalence. ISO bases, original inputs,
overlays, directories and provenance metadata acquire no normalization authority.
Original-source captured full security remains exact.

Every observation freshly checks enforcing SELinux, active **targeted** policy,
and the default context of the actual canonical published pathname, which must be
exactly `system_u:object_r:virt_content_t:s0`. Existing root-controlled host
`getenforce`, `sestatus` and `matchpathcon` tools are verified before/after use;
missing tools, unsupported policy/platform or uncertainty refuse. No dependency,
privilege, `chcon`, `restorecon` or in-place base mutation is introduced.

A separate publisher-owned 0700 `.copied-labels-v3/<key>/` sidecar holds a 0600
ledger. A unique epoch and ledger device/inode are bound into immutable public
provenance, and the private header binds that provenance digest, canonical image
identity/hash and full initial DAC/ACL/security. Enrollment is durable before
the no-replace publication becomes discoverable. Orphan epochs are retained;
missing/replaced/mismatched ledgers never reset or silently re-enroll.
The ledger itself supplies a per-object lock, held across fresh policy checks,
the full stable fingerprint, descriptor checks and durable monotonic update.
Parallel/stale consumers must consult the latest locked state, not their earlier
publication snapshot. No graph lock is added for this observation protocol.
Interrupted updates retain an uncertainty marker and refuse subsequent use;
write/fsync failures cannot report lifecycle success. There is no automatic
repair, epoch downgrade, ledger GC or hostile-publisher security boundary.

Across audited settled phases only, the one-way transition may advance the
ledger. A helper-failure/uncertain path may verify without advancing; it cannot
authenticate a new context or produce a completion seal. Within any fingerprint
the **complete context must remain unchanged**. The existing finite three-attempt
published-base ctime-only retry remains, but only when the full label and all
security are unchanged; label changes never qualify for that retry. Full SHA,
device/inode/size/mtime, UID/GID/mode/links and absent ACLs remain exact.
Public context/lifecycle/control resolution also follows this boundary: only
after handoff/admission authorization and original-live-supervisor validation,
the recorded copied capability supplies the verified cache path for ordinary
platform validation. The logical original path is restored and the entire
normalized effective configuration must match the recorded generation (using
the existing ephemeral-relocation comparison). No original-path resolve/stat,
user ignore flag or arbitrary replacement authority is involved. Missing/rebound
originals are harmless to that authenticated generation; changed configuration,
invalid copy provenance, unauthenticated claims, direct use and new allocation
do not gain this exception.

Reads can update original atime; there is no atime-preservation promise.
Original bytes, owner, mode, mtime/ctime and label are not intentionally changed.
This is not a consistency guarantee for a live guest disk, cryptographic proof
of the selected image's author, or protection against hostile root/QEMU/publisher
writers. It is bounded stable-input copying under the existing cooperative
native-host trust model. Existing label/capability prerequisites refuse rather
than install policy or request additional privilege.

Campaign **363** completed the actual original-source TUI scenario successfully
and was cleaned up. This is Fedora 44 host runtime evidence only, not Rocky 10
or Fedora 43 acceptance. Its durable raw `copy_unchanged:false` remains unchanged.
The qualified facts are `content_DAC_unchanged:true`,
`approvednormalizationobserved:true`, `fullcontextunchanged:false`; this was not
a zero-relabel observation. Original source file checks were unchanged, but a
captured ancestor ctime changed: do not infer complete ancestor metadata stability.
The actor/timing of the copied-base label change is unproven. Backing-source-only
`relabel=no` XML was correct; customization before that XML is plausible, not
proven attribution. Campaign 363 alone does not qualify the v3 epoch/ledger code.

Subsequent campaign **364** passed the actual original PostgreSQL TUI path with
v3 copied backing and current-only diagnostics off: create, prepare, converge,
idempotence (`changed=0`), verify and destroy, followed by SEALED supervisor cleanup.
The lease was freed, domain/network/writable overlay were absent, worker sessions
were zero and admission was clear. Copy content/DAC remained unchanged, while
full SELinux context did not: the approved one-way normalization advanced the
**same epoch** ledger during runtime before the final observer, with no further
advance during postruntime verification. Original source-file facts/settings
were unchanged (atime excluded); this is not a claim of all-ancestor ctime stability.
The [source-qualified acceptance record](../TESTING.md#original-image-tui-v3-acceptance-2026-11-28)
identifies the pending producing working tree and opaque evidence digest.
This is Fedora 44 host evidence, not a release pin, separate native power-RPC
qualification or RHEL/Rocky 10/Fedora 43 platform acceptance.

### Earlier borrowed-import family compatibility

`supervised-local-image-owned-v1` records retain their original semantics below.
New CLI allocations use the copied family above, not this in-place family.
`managed-cache-owned-v1` ISO records and their recorded field shape are unchanged.
No inspection or cleanup path inserts capabilities into an old journal.

This applies to the original role/TUI `image_path` shape without adding a fake
`_base_binding`, changing canonical image variables, switching OS/source to ISO,
or tagging a legacy image as an immutable managed base. The same protected local
Unix endpoint, complete-view network preflight, original live supervisor,
self-namespace/storage continuity, graph locks and private non-export policy
described above apply. Guest power control and cleanup share that transport.
Direct Molecule image imports retain their existing behavior and journal shape.

Qualification requires a readable complete local file chain with a qcow2 head
and supported qcow2/raw backing members. Source files and parents must meet the
trusted root/publisher ownership and non-group/world-writable policy; sources
must remain stable for the lifetime of consumers. Private run-overlay exports,
explicit imports into the managed-cache namespace, external-data/unsupported
chains and unqualified mixed installation sources refuse before allocation.
No permissions, labels, source files or host configuration are repaired.
Import qualification traverses **every** source ancestor, not just its immediate
parent, and rejects shared group-writable intermediates even when the group is
the publisher's. The sole shared-ancestor exception is a root-owned sticky
intermediate (such as `/tmp`) followed by checked root/publisher-owned directories;
the immediate source parent is never exempt. The same traversal is repeated for
head and backing members at each pre-mutation source check. Generic legacy
`Storage` traversal is unchanged.

Import evidence also records `protected-local-raw-edges-v1`: the original head
spelling and every raw `backing-filename`, its parent and verified canonical
target. Qualification reads one header at a time without `--backing-chain`.
Before each header probe it walks the **original** edge with pinned no-follow
directory descriptors, checking every component (including those before `..`)
and the regular, non-symlink leaf; only then may it canonicalize. A trusted
resolved target does not excuse an unsafe raw alias. `full-backing-filename`
cannot substitute for missing raw evidence. Relative and absolute protected
edges work; symlink aliases, untrusted raw ancestry, cycles and inconsistent
head identities refuse before allocation. Raw-edge evidence is checked again
before overlay source use/customization, define/start and guest restart.
This is new-import-only; generic `image_chain` and direct/legacy semantics are
unchanged, and no old journal receives raw-edge evidence retroactively.

Two fresh header/metadata captures bind canonical paths, formats, device/inode,
size and mtime before allocation. The captured chain is verified again before
exclusive overlay publication and immediately before define/start. Chain,
pathname or metadata changes refuse; unknown helper/I/O failures are not
converted into cache-validation completion seals. This is metadata/chain
continuity under trusted cooperative writers, **not cryptographic content
immutability** of imported mutable images. No published-base retry/hash policy
is applied to imports, and out-of-band writers or later path/symlink/bind-mount
rebinding remain outside the non-export contract.

Only independently eligible new private overlay publications use the existing
relevance-scoped pending guard. A disjoint stale historical source claim is
structurally checked but not statted; any recorded candidate path or device/inode
match still denies deletion. Current candidate chains and explicit live/persistent
backend references remain strict. Imported bases are never deleted by run cleanup.

This prospective applicability extension does not authorize replay, profile
adoption, supervisor revival or completion of an old unsealed DESTROY. Retained
disk/network-tail recovery is a separate reviewed operator-authority task.
Earlier bounded ISO/cache acceptance did not qualify the original-image TUI path.
Campaign 364 subsequently verified that unchanged path without disposable-ISO
substitution under the **v3 copied** profile above; it does not retroactively
qualify the earlier borrowed family or grant authority to retained journals.

## One-run operator-authorized current-object settlement

`isolated_runs.operator_tail` is a separate narrow operator-authority entry point
for the single separately approved private authorization scope only. It is **not** the
prospective capability, historical recovery, supervisor revival, a generic
force-cleanup mechanism or authority for other retained runs. Its fixed profile
is `operator-current-private-tail-v1`; no target, URI, source hash, force,
sudo or namespace-witness options exist. It requires the original boot, ordinary
owning UID, sealed CREATE, still-unsealed exact DESTROY, already-closed admission,
exact original private publication and current disk/network identities. Missing
historical executed-module hashes/checkpoints are not authority prerequisites:
the authority is explicit operator consent for the qualified **current** objects.
Git availability and historical error messages are not execution attestation.

After code/security review, the tester/operator may use the approved environment:

```bash
PYTHONPATH=scripts python -B -m isolated_runs.operator_tail plan
# Inspect the private saved plan and its assumptions before granting consent.
PYTHONPATH=scripts python -B -m isolated_runs.operator_tail apply \
  --plan <printed-sha256> \
  --accept-profile operator-current-private-tail-v1
```

Neither command has been run against the retained generation by the developer.
Before those commands, the tester/operator must provision
`.operator-tail-authorization.json` in the existing private allocator state root,
outside this repository (root directory 0700, profile regular single-link file
0600 owned by the ordinary operator UID). No profile pathname or replacement
approval digest can be passed on the CLI. The loader reads that fixed private
location, verifies the **code-pinned opaque approval SHA256** before using any
target path, and validates the closed schema and lexical storage namespace.
Changed/malformed profiles refuse; arbitrary target JSON is not cleanup authority.
Changing that approval requires a separately reviewed code change and operator
authorization, not a force flag. Profile and plan digests are separate: accepting
a plan does not approve a different target profile.

The private profile has exactly `version: 1`, the generic `profile` string above,
canonical UUID strings `run`, `create`, `destroy`, `boot`, `domain`, `network`,
owned `domain_name` and derived `network_name`, numeric `uid`, `device`, `inode`,
and absolute owned-overlay `disk`. The tester constructs it **privately** from
the already authorized run's manifest/target selection, reviews it against the
explicit operator consent, and compares its canonical JSON digest (sorted keys,
compact comma/colon separators, UTF-8) with `APPROVED_PROFILE_SHA256`. Do not
silently change either side to make a mismatch pass. `uid` is the original
manifest/helper's executing UID, not a reported disk owner from another view.
Provisioning private authorization is a separate explicitly authorized handoff;
it is not permission to execute plan/apply. Do not put real UUIDs, boot IDs, UID/inode values,
private profiles, plans or receipts in code, docs, tests or Git. Ignore patterns
provide an additional accidental-publication guard; they are not confidentiality
controls. Public test profiles are synthetic.

`plan` qualifies current prerequisites without changing resources or the manifest;
it durably writes a private `operator-tail-plan.json` in the existing run
directory (never `/tmp`). This contains the exact original journal bytes as
base64 and their SHA256, original operation digest, current chain/file metadata,
network XML/dependency observations, daemon capability UUID, protected socket
identity, boot and pinned self namespace/storage identities. Treat it as private
operator evidence, not a public artifact. Apply requalifies the exact saved plan
and requires both its digest and the explicit fixed profile acceptance.
Current controller/helper source-byte hashes are also bound so code changes
require a new plan/review. These are current source measurements, not a claim
about historical execution or a replacement for operator consent.
The binding covers the entire local Python helper package, a conservative
superset of the relevant transitive module closure, including
`direct_network_tail_plan.canonical_bytes` used by network XML comparison.

Both paths take existing nonblocking supervisor/resource/graph locks, never
reopen admission and never refresh an old capability. Full owning-UID proc
visibility, native self/PID-view agreement, original worker births and all
recorded sessions are checked repeatedly, including leaderless sessions. Reused
PIDs, surviving members, identifiable lifecycle/storage/libvirt clients,
unclassifiable owning-UID processes, unreadable/malformed/inconsistent proc data,
hidden proc mounts or changed namespaces/storage/endpoint refuse. This is a
cooperative-UID launch fence under closed admission and locks, **not** proof that
no process ever escaped with `setsid`, no daemon queue ever existed, or no process
exists anywhere on a physical host. The operator accepts native-host trust,
cooperative non-detaching workers/tools, exclusive writers and private non-export.
An actually identified unsettled client remains a refusal.
Every recorded PID is checked for absence independently before and after the
owning-UID scan: a foreign-UID reused PID or credential transition is not
filtered into absence. Recognizable qemu/storage clients and target substrings
inside standard `file=...`, `--disk=path=...`, JSON filename and UUID/name
arguments also refuse, even outside recorded sessions. Conservative false
positives require inspection; this is still not universal consumer discovery.

This operator-only profile has one narrow credential exception:
`preexisting-document-portal-helper-v1`. All processes' PID birth, PPID, process
group, SID, UID tuple and pinned proc-directory identity are read/rechecked
**before** the credential filter; recorded worker PID/session/group/parent
relationships always refuse, even with root/foreign credentials. The ordinary
homogeneous owning-UID path is unchanged. Unknown mixed credentials still refuse.

The exception requires exactly an owning-real-UID/root-effective-saved-filesystem
UID tuple, root-owned proc entry, a live self-session/self-process-group helper,
and stable readable `fusermount3 -o` document-portal arguments: the closed
`rw,nosuid,nodev,fsname=portal,auto_unmount,subtype=portal` option set and
`-- /run/user/<operator-uid>/doc`. Child and parent births must predate **every**
recorded run worker in the same boot; neither may have a recorded-worker
relationship or recognizable target/client argument. A stable ordinary-UID
parent must have a readable actual `/proc/<parent>/exe` matching the protected,
root-owned, non-writable `/usr/libexec/xdg-document-portal` file, with no symlink
ancestry. Parent and child birth, relationships, credentials, command lines and
proc identities are rechecked around that observation.

The exact classification evidence, including current parent executable identity,
is bound into the private plan and revalidated during apply, worker settlement,
independent parent checks and allocator publication. Any unknown/unreadable
evidence, change or disappearance refuses; changed source code requires a new
plan as usual. No child executable or namespace probe, signal, extra privilege
or installed-helper setuid-bit inference is used. The classification does
**not authenticate the child's actual executable**: it establishes bounded
preexisting non-run provenance under the accepted cooperative-UID/native-host
assumptions, not universal consumer absence or permission for other mixed-UID
processes. The private target authorization and opaque approval pin are unchanged.

Complete stable active/persistent endpoint inventories require absence of both
owned domain UUID and name, no explicit disk/network references, exact active
**transient** network XML/subnet and stable dependency views. Unsupported or
unresolvable explicit references refuse. All outstanding managed source claims
are structurally checked; recorded path **or** device/inode overlap denies deletion.
Disjoint stale historical paths are not opened or upgraded. There is no kernel
route/bridge absence claim, physical-host attestation or immutable imported-base
claim.
Pool/volume, protocol and device source forms (including nested backing sources)
are rejected before the generic XML storage resolver. That resolver is never
allowed to issue implicit-endpoint volume queries from this profile.

Apply forks a new session behind a gate. The parent durably writes an additive
intent with exact worker birth and plan digest **before** opening the gate.
The worker inherits held lock/namespace descriptors, independently requalifies,
pins the candidate file and directory, checks its single-link original identity,
then rechecks the directory entry immediately before relative unlink and parent
directory fsync. Linux has no inode-conditional unlink; cooperative exclusive
writers are essential. It renews network dependencies, durably records
`network-removing` and destroys only the exact network UUID. Socket/view/daemon
binding is checked around RPCs. No installation, permissions or host settings
are changed.

The parent waits for worker exit and full session absence, independently checks
current disk/network/domain absence, then fsyncs a separate parent receipt.
Only afterward, under the allocator lock and renewed checks, `Store.save`
atomically publishes `cleaned` to release the manifest lease **last**. The
receipt states `original_destroy_completed: false` and
`current_objects_removed: true`, with endpoint-only scope and explicit operator
authority. Original CREATE/DESTROY objects are unchanged; the exact previous
manifest is retained in the saved plan. No TUI database/history is edited or
failed test relabelled PASS; the separate receipt is the cleanup evidence.

Any existing attempt intent/progress/receipt blocks another plan/apply, including
crashes, lost gate/parent, uncertain RPC, unexpected absence/replacement, unlink,
fsync or publication failures. There is **no automatic retry/adoption**.
Nonterminal failure retains the manifest lease. A terminal rename followed by
directory-fsync failure is reported as visible publication ambiguity—not a
promise of rollback or a safe retry. Reinspection and separately reviewed
authority are required after any partial attempt.

The one specifically authorized retained run has been **SETTLED** through this
supported operator acknowledgement and separate receipt, not manual database
edits. Its original operation bytes and receipt remain preserved; this does not
complete or relabel the original incomplete operation. All other old orphan runs
remain untouched. See the [acceptance record](../TESTING.md#original-image-tui-v3-acceptance-2026-11-28).
The separate known production admission-read boundary remains open, not introduced
by this change. Optional witness deployment is not a default requirement and
does not imply a `NOPASSWD` grant.

## Historical reconciliation plan and apply

**Only the profiled historical failed-create interface above uses the following
plan, source-authentication and controller/PID-1 requirements. They are not
requirements or instructions for prospective supervised-cache execution.**

Dry-run requires already closed admission and writes only a private
`failed-create-plan.json`, never the manifest, backend resources or lease.
Existing supervisor/resource/cache-key locks are required; no cache lock is
created. Apply uses supported admission closure and binds exact journal,
source, boot, controller and measured runtime authority. It appends a **new**
reconciliation operation; the original incomplete create remains unchanged.

Complete same-boot worker/session quiescence, absent builder UUID/name
inventories, exact disk inode/UID/0600/single-link publication, pending/foreign
reference guards and agreeing dependency observations are mandatory. The host
must first prove matching controller/PID-1 net, mount, PID and user namespaces;
a complete procfs view alone is insufficient. Namespace checks apply before
planning, admission changes, worker mutation and parent settlement.
The host
must separately qualify for the existing rootless standard-libvirt runtime
measurement; unsupported hooks, packages, visibility or storage forms refuse.
This reuses authenticated fixed-tool queries and exact UUID network destruction,
not direct-generation eligibility or the old frozen source guard.

A gated worker is journalled before mutation. Pure owned-inode unlink/fsync and
network destruction have separate durable progress. The parent waits for its
worker to exit, freshly verifies resources absent and publishes the distinct
`failed-create-reconciled` receipt under the allocator lock last. That receipt
explicitly has `successful_create: false`.
The child uses the bounded inode-pinned resource-lock handoff wait because its
gate may open before the parent releases that lock; ordinary callers remain
fail-fast. Final network references, exact destroy and absence observation
share one storage-graph lock, preventing cooperative peer attachment races.

Retries accept only this operation's durable progress and fresh absence.
Interrupted pure unlink can be reconciled without adopting replacement files.
An unsettled `network-removing` RPC is never retried or inferred complete from
an empty session/negative query; its lease remains held pending separate
authority. No original completion seal is fabricated, and no generic create
exception becomes cleanup authority. Peers and published caches remain untouched.

Only mocked/private-fixture verification is recorded. Reviewer, security and
tester approval must precede native dry-run/apply against retained resources.
These instructions grant no native mutation authorization.
