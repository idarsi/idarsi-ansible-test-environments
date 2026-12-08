# Shared-store concurrency-preserving administrative subnet release

**DRAFT PROPOSAL / NOT IMPLEMENTED / NOT APPROVED FOR ACTIVATION**

This design supersedes the earlier separate administrative storage-profile
proposal. The filename is retained as a historical reference, not a profile
interface. Multiple independent repository TUI tests **must run concurrently**.
That is a user-approved requirement, not operational approval of the remaining
architecture. This document changes no production, tests, TUI code, CLI,
configuration, runtime or environment. It introduces no audit feature or command.

All new coordination, fence, receipt and state concepts below are proposals,
not implemented interfaces or claims of complete existing coverage.

## Concurrency requirement and superseded choices

Use the **existing shared `Store` default root**, derived from the real UID,
and its common `.allocator.lock` across repositories and independent generations.
Ordinary v1 allocation, capacity, admission and RHSM semantics remain unchanged.
There is no v2 store, separate root, storage-profile protocol/option, bootstrap,
migration, automatic adoption or proposed single-active-namespace policy.

Administrative release concerns **one exact target generation only**. It may
refuse itself as `BUSY` or `UNSUPPORTED_COORDINATION` (proposed outcomes). It
must not require other campaigns to stop, drain, serialize or surrender capacity.
No global idle/testing pause, global maintenance lock, empty TUI ledger or
exclusive allocation namespace is part of this design. Target exclusion is not
permission to suspend unrelated tests.

Existing behavior remains governed by [isolated test runs](isolated-test-runs.md),
[historical boot journal compatibility](historical-boot-journal-compatibility.md)
and [RHSM bootstrap](rhsm-bootstrap.md). This packet grants no cleanup authority
and reopens none of the consolidated S/J/test work or RHSM implementation.

## Unresolved design and activation gates

The following are **OPEN DECISION** and block implementation/activation claims:

1. Existing-lock first enrollment and durable authority binding: how original
   object identity is proved when no trustworthy original stamp exists.
2. Complete target-worker lifetime coverage and positive settlement evidence,
   including GO, fork/exec, parent loss, uncertain launch and descendants.
3. Mixed-helper compatibility: proving that every cooperating path able to
   mutate this target observes the target fence and exclusion boundary.
4. Fresh native proof with changing inventories: which relevant overlap inputs
   can be captured and cheaply revalidated without freezing unrelated work.
5. A bounded, short allocator commit protocol: exact validation, durable
   additive publication and conservative partial-publication interpretation.
6. TUI per-target token/coordination scope, acknowledgement validity and
   revalidation rules that do not depend on global ledger idleness.

The concurrency requirement is settled. These remaining choices are not.
Earlier review of the superseded profile proposal does not approve this design.

## Existing shared authority; no initialization by administration

The administrator opens **existing** shared-store and exact-target authority.
It validates trusted path traversal, owner, private permissions, expected type,
link count and device/inode identity, including an original stamp if known.
For lock objects, expected private regular-file ownership, mode and single-link
checks do not by themselves establish that an unknown inode is the original.
An unexplained replacement cannot be enrolled merely because it looks safe.

No administrative path initializes, repairs, recreates missing locks, migrates
state or adopts an unbound root/generation. Existing first-enrollment and
authority-binding rules are unresolved. Missing or unexplained authority makes
the **administrative attempt refuse**, while ordinary campaigns continue under
their unchanged contracts. Administrative failure must not install a global
interlock or change their capacity/admission policy.

Legacy generations in the default root are **not categorically excluded**.
Eligibility requires actual historical proof, validated binding, proven target
exclusion and a fence-capable mutation boundary. Where those cannot be
established, this operation refuses; it does not manufacture evidence or require
a global helper upgrade to proceed.

| Authority condition | Proposed administrative interpretation |
| --- | --- |
| Existing objects, valid binding and known original identities | Continue to exact-target exclusion/proof checks |
| Missing lock, malformed authority or unexplained replacement | Refuse without initialize/repair/adoption |
| Owner/mode/link-count checks pass but original identity is unproved | Refuse; first-enrollment remains OPEN DECISION |
| Legacy target with all required proof and coordination established | May be evaluated; default-root history alone is neither approval nor exclusion |
| A target mutation path can bypass exclusion/fence | `UNSUPPORTED_COORDINATION`; unrelated campaigns continue |

Threat model: trusted local host and backend with cooperating tools and private
UID-owned state. Advisory `flock` and inode checks do not mechanically fence
arbitrary malicious same-UID activity or complete hostile rollback. No new
package, service, privilege, network configuration or filesystem relocation is
proposed.

## Exact-target TUI and worker coordination

A future TUI protocol must own only the selected target and its exact token.
Unrelated ledger changes are not automatically stale-preview events. The
target/token, authority and relevant proof inputs must be checked, not an empty
ledger or an unchanged global campaign snapshot. If the available TUI protocol
can establish only global idle, administration returns `BUSY` or
`UNSUPPORTED_COORDINATION`; it must not instruct operators to stop other jobs.

A helper subnet waiver does not release TUI admission, mark the target cleaned,
complete an original operation or transfer campaign ownership.

Target mutation exclusion must use proven existing target supervisor,
resources and admission locks, acquired nonblocking in the reviewed order.
Complete existing coverage is **not claimed**. Actual worker lifetime must be
bound to validated inherited descriptors across GO, fork and exec. Register
durable target activity before GO; a worker validates the exact target/context
and passed lock descriptors before work, retaining the required lifetime until
positive settlement. Ordinary unrelated workers need no new global gate.

After fork, discard an inherited lock reference by **closing**, not `LOCK_UN`
on the shared open file description. Parent death, descriptor closure, missing
PID, age or acquisition of an apparently free lock is not positive settlement.
Orphan/uncertain activity on the target blocks this administration attempt.
Positive previous-boot journal proof must cover **all target workers**; final
settlement predicates and complete propagation coverage remain OPEN DECISION.

| Proposed target condition | Result; unrelated campaigns remain unaffected |
| --- | --- |
| Target token or target lock busy | Refuse `BUSY`; no drain/cancel/wait loop |
| Target exclusion/fence coverage unproved | Refuse `UNSUPPORTED_COORDINATION` |
| GO not issued but launch state uncertain | Refuse; do not infer settlement |
| Worker/PID/parent/FD absent without positive proof | Refuse; retain reservation |
| Exact previous-local-boot worker proof complete | Continue only with all other target eligibility checks |
| Any target worker belongs to current boot | Refuse administrative release |

### Lock/proof ordering (proposed)

```text
existing ordinary operation:
  unchanged existing lock/admission order

exact-target administration:
  validate existing authority
    -> target-only TUI token/exclusion
    -> nonblocking target supervisor -> resources -> admission
    -> target proof preparation and fresh native observations
       (outside global allocator lock)
    -> short EXCLUSIVE .allocator.lock commit (nonblocking acquisition)
       -> revalidate exact reservation + relevant overlap inputs
       -> additive fence/receipt publication -> release allocator lock
```

This is a required ordering to validate against existing paths, not a declaration
that these steps are implemented. Preserve existing resource-before-child-wait
release discipline; never hold a resource lock while waiting for a child needing
it. Do not introduce a lock upgrade or target/allocator inversion. Any additional
graph/reference locking must be justified within the reviewed DAG without
turning proof preparation into a global critical section.

Expensive boot-journal and native proofs occur **outside** `.allocator.lock`.
Shared/common allocator means common authority, not `LOCK_SH`: reservation and
publication commit require exclusive mutual exclusion under the existing
allocator lock; administration acquires it nonblocking. The critical section
must be short: no journal reads, subprocess waits, guest operations, full
inventories or retries inside it. Nonblocking acquisition does not bound fsync
or filesystem latency and does not promise zero allocation contention. The short
commit performance gate must explicitly address I/O latency without
campaign-lifetime global exclusion or capacity reduction.
If relevant inputs changed or cannot be cheaply proven stable, release/refuse
administration rather than hold global capacity hostage. Defining those inputs
and safe publication bounds is OPEN DECISION; a broad scan under the allocator
lock is not an acceptable fallback.

## Mixed entrypoints and target-boundary review

These are current source names, not completed integrations. Review paths capable
of touching the target and propagate exact-target authority where needed; do
not add a storage-profile option or require unrelated campaigns to participate.

| Current path | Required future target-boundary evidence |
| --- | --- |
| `scripts/test-run`: `run`, `cleanup`, `reap`, `_lifecycle` | Supervisor/lifecycle exclusion and fence checks before target resumption or mutation; retain ordinary admission/capacity |
| `test-run list`, `inspect`, `inspect-startup`, `inspect-startup-debug` | Preserve existing reads and receipts; no new global idle authority |
| `test-run recover-destroy`, `recovery.py` and recovery workers | Exact historical target, exclusion, inherited lifetime and existing recovery proof remain bound |
| `scripts/scenario-context`: `resolve`, `init`, `create`, `destroy`, `inspect`, `capabilities`, `_worker` | Identify every target mutation/delegation and capability gap without changing unrelated direct execution |
| `scenario-context recover-network-tail`, `_network-tail-worker`; `direct_network_tail_standard.py`, `direct_network_tail_runtime.py` | Prove applicable target fences/exclusion across recovery launches; no waiver becomes deletion authority |
| `scenario-context guest-stop`, `guest-start`; `guest_control.py`, `guest_validation.py` | Preserve owned power semantics; prove applicable target boundary rather than globally block guest operations |
| `scenario-context rhsm-prepare`; `rhsm.py`, `rhsm_provider.py` and provider/guest children | Preserve RHSM capacity, mutation admission and independent cleanup history; review target lifetime |
| `test-run _diagnostics`, `diagnostics.py` and transports | Account for target workers and local settlement; do not strengthen remote-completion claims |
| `python -m isolated_runs.operator_tail plan/apply` | Existing private approval is not release approval; unsupported target coordination blocks administration |
| `processes.py`, `backends.py`, nested Molecule/shared helpers and TUI launches | Trace all target descendants, descriptor passing and GO boundaries; verify per-target token scope |

An old allocator that ignores the additive waiver remains conservative by
continuing to reserve the subnet. That is different from an old helper that can
mutate/resume the **target** while ignoring its fence: the latter makes
administration unsupported. Neither case justifies serializing unrelated jobs
or assuming a global upgrade/quiescence policy.

## Original administrative subnet-release semantics

This is an **allocator-only subnet waiver**, not resource cleanup. It does not
delete domains, networks or disks; rewrite original status/history/operations;
alter storage claims; forge completion; or mark the generation `cleaned`.

The future operation requires:

1. Existing validated authority and proven exact-target TUI/worker exclusion,
   without requiring other campaigns to be idle.
2. Positive historical proof for the previous **local** boot and every target
   worker. Reject current-boot targets; a fresh observation is not historical
   host proof.
3. Fresh native proof from a qualified source, bound to the exact target,
   endpoint and relevant overlap observations. Prior source names/test results
   do not qualify a changed implementation.
4. A private immutable preview and explicit acknowledgement of its exact digest,
   binding target/token, authority, historical/native evidence and proposed
   waiver. Unrelated ledger churn alone does not invalidate the target plan.
5. Recheck target exclusion and relevant proof before publication. In a short
   nonblocking allocator commit, revalidate the exact reservation and relevant
   overlap inputs, then publish the additive fence and matching receipt.

Preview validity, changing-inventory proof, complete target lifetime and the
crash-safe fence/receipt commit protocol remain OPEN DECISION. No final schema
or new command syntax is approved. A partial or invalid fenced release remains
reserved; no failure permits target resumption across a valid fence.

| Proposed release state/evidence | Allocator and target interpretation |
| --- | --- |
| Preview only; acknowledgement absent | Reserved; no waiver |
| Target busy, unsupported coordination, authority gap or current-boot worker | Administration refuses; no unrelated effects |
| Relevant reservation/overlap inputs changed before commit | Refuse; no retries/work inside global critical section |
| Fence or receipt incomplete, invalid or mismatched | Fenced/reserved; no waiver and no unsafe target resumption |
| Complete validated additive fence and receipt after recheck | Exact-target subnet waiver only; original history/status/operations/storage claims unchanged |
| Old allocator ignores complete waiver | Conservative reservation; no forced adoption |

## Future acceptance matrix — NOT EXECUTED

This is test design only. No new tests or runtime qualification accompany this
packet. Retain existing S/J/test names, consolidated behavior and RHSM history;
do not relabel old passes as evidence for this design.

| Phase | Required future acceptance evidence |
| --- | --- |
| 1 — shared authority | Existing default real-UID root/common allocator across repositories; no bootstrap/adoption; missing/replaced/unbound lock makes only administration refuse; ordinary v1 capacity unchanged |
| 2 — target lifetime | Nonblocking exact-target locks/token; inherited validated FDs across GO/fork/exec; fork-close not unlock; parent loss/orphans/uncertain launch refuse; mixed target mutators without fence coverage refuse |
| 3a — concurrent successful commit (REQUIRED) | Eligible retained target A successfully commits its administrative waiver while B/C actively test from different repositories with unchanged progress/capacity; no cancel, drain, serialization, unrelated ledger invalidation or storage/history effects |
| 3b — concurrent refusal (REQUIRED) | Busy/unsupported target A refuses administration while B/C actively test from different repositories with unchanged progress/capacity and no unrelated effects; an always-refuse implementation does not complete this feature |
| 4 — proof and short commit | Previous-local-boot/all-target-worker proof and current-boot rejection; changing native inventories; allocation-versus-waiver race revalidates exact reservation/overlaps; no expensive/global-lock work or retry loop |
| 5 — fence and compatibility | Target resume-versus-fence race; lock replacement; crash/partial publication stays fenced/reserved; old allocators conservative; waiver never frees TUI admission or changes original cleanup/status/claims |
| 6 — qualification | Focused source-qualified native/TUI verification, RHSM and S/J regression coverage; unrelated ledger churn tolerated when target inputs remain valid; global-idle-only TUI makes administration refuse rather than stop B/C |

Review gates are focused architecture, Linux, reviewer, security and tester
acceptance of this proposal record. Any future implementation needs separate
authorization and resolution of the open contracts above. Only cheap
documentation whitespace/link/privacy checks are appropriate now; no project,
backend, Molecule or full-suite tests are needed for this document change.
