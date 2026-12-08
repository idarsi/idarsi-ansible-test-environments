# Admin subnet storage profile v1 — design proposal

**DRAFT PROPOSAL / NOT IMPLEMENTED / NOT APPROVED FOR ACTIVATION**

This is the next design packet for the original administrative subnet-release
feature, not an implementation, activation procedure or operational approval.
All new option, schema, protocol, record and state names below are **proposed**,
not current interfaces. No production, test, CLI, configuration, `Store` or
runtime behavior changes accompany this document. It introduces no dormant
feature or new audit command.

## Approval gates and limits

Autonomous continuation authorizes preparation of this design, not operational
policy choices. In particular, the user has **not** approved an exclusive
allocation policy, retirement of old tooling, or activation on a live endpoint.
The following decisions block activation and remain **OPEN DECISION**:

1. Approve or reject the proposed single ACTIVE allocation namespace per
   UID/backend endpoint, including how operators establish and maintain
   quiescence/exclusion of legacy and other unselected tools.
2. Define acceptable process/activity settlement evidence, including uncertain
   launch and descendant cases. Define any exact-target previous-boot exception
   separately; do not infer one from this packet.
3. Approve the release proof/source-qualification policy, preview validity and
   explicit acknowledgement contract, and interrupted fence/receipt handling.
4. Approve the bootstrap provisioning location/procedure and a separately
   designed response to interrupted bootstrap. There is no automatic repair.

No separate profile makes subnet ranges disjoint. Disjoint pools or a shared
allocator across profiles are deferred, not silently selected alternatives.
Until the namespace/exclusion decision is approved and implemented, this design
must not be activated. The new profile does **not** mechanically prevent an old
default helper from launching without the new selection.

## Scope and compatibility boundary

The selected design is a new, separate, explicitly selected administrative
storage profile. The default legacy v1 store and its interfaces stay unchanged.
There is no v2 store, conversion, existing-root adoption, historical evidence
refresh, or migration of generations into release eligibility. Legacy
generations are initially **NOT RELEASABLE** through this proposed feature.

The profile is a metadata/authority namespace; it does not relocate qcow2
storage or change backend ownership, endpoint binding, RHSM, guest power,
diagnostics, normal cleanup or resource-deletion authority.

Threat model: cooperating tools on a trusted local Linux host and endpoint,
with private UID-owned state and validated filesystem objects. Advisory locks
are cooperation, not a security boundary against arbitrary same-UID programs.
Complete hostile same-UID rollback of the binding, root and authority is outside
the guarantee. Device/inode checks are not cryptographic rollback protection.
No new package source, package, service, privilege, network configuration or
environment installation is proposed.

Current behavior is documented in [isolated test runs](isolated-test-runs.md),
[historical boot journal compatibility](historical-boot-journal-compatibility.md)
and [RHSM bootstrap](rhsm-bootstrap.md). Those contracts remain authoritative
until separately reviewed implementation changes them.

## Explicit selection and authority

Proposed required selection for every profile-aware entry and child:

```text
--storage-profile admin-subnet/v1:PROFILE_ID
```

This syntax is not executable today. `PROFILE_ID` identifies a private binding,
not a caller-supplied root path. There is no environment variable, ambient
default, parent-directory search, legacy fallback or automatic profile creation.
Omitting selection continues legacy behavior only at the unchanged legacy
entrypoints; it cannot enter this proposed profile. A profile-aware child must
receive explicit profile context as well as the selected descriptor.

The binding lives **outside** the selected store root so replacing that root
does not redefine its authority. Exact locations and serialization are not
final. Proposed minimum bindings are:

| Object | Proposed required content or identity | Validation consequence |
| --- | --- | --- |
| Outside-root private binding | Schema discriminator, profile ID, store UUID, owning UID, backend endpoint identity, bootstrap state, original canonical root and its device/inode, permanent lock device/inode, authority identity | Missing, malformed, conflicting or replaced objects fail closed |
| Root authority record | Matching schema/store UUID/profile/UID/endpoint and original root/lock identities, cross-reference to the outside binding | A copied or relocated root is not adopted |
| Permanent maintenance lock | Original private regular object pinned by descriptor and device/inode | Never unlink/recreate it as recovery or after use |
| Durable activity inventory | Bound to the same authority, with exact admitted activity and worker identities | Lock availability alone cannot establish quiescence |

Validation includes trusted ancestors, ownership, private permissions, expected
types, no-follow lookup and cross-binding checks. Open descriptors must still
match the selected authority; pathname equality alone is insufficient. Neither
an empty root nor a missing inventory permits initialization during ordinary
entry. No record containing real host identifiers or private paths is published
as an example here.

### Bootstrap protocol (proposed)

Bootstrap is an explicit, exclusive provisioning operation, not a side effect
of `Store()` or an ordinary command:

1. Exclusively create a previously nonexistent outside-root profile record in
   `initializing` state. Reject an existing profile, even if incomplete.
2. Exclusively create a new, previously nonexistent root. Never adopt an
   existing empty directory or legacy root.
3. Establish the permanent maintenance lock, authority record and activity
   inventory with private ownership/permissions and measured object identities.
4. Cross-bind the outside record and root authority to their original objects.
   Fsync durable files and affected directories in the reviewed publication
   order before publishing `ready`.
5. Revalidate the complete binding before ordinary entry can use it.

Exact crash-safe write ordering requires implementation review; the safety
requirement is fixed: interruption at any point fails closed. There is no
automatic resume, repair, adoption, lock replacement or re-bootstrap. An
operator recovery procedure for incomplete bootstrap is **OPEN DECISION**.

| Proposed bootstrap state | Ordinary admission | Administrative release |
| --- | --- | --- |
| Absent | Refuse selected-profile entry; bootstrap only | Refuse |
| `initializing` or interrupted/ambiguous | Refuse; no auto-resume | Refuse |
| `ready`, every cross-binding valid | Continue to maintenance/activity checks | Continue to exclusive checks |
| Missing/replaced/mismatched object | Refuse without fallback or repair | Refuse |

## Process admission, lock lifetime and activity

After read-only selection/authority validation, an ordinary participant acquires
shared maintenance **before any other operational lock**. It revalidates the
binding under that lock. Before allowing work through its GO gate it durably
registers activity bound to the profile, store, boot and exact worker context.
There is no unregistered work interval before GO.

The parent explicitly passes the selected maintenance descriptor and profile
context to each participating worker. The worker validates the descriptor's
object identity and the context before GO and retains the shared-lock lifetime
through settlement. Every exec/fork/delegation boundary needs explicit review;
an environment value alone is not authority.

Linux `flock` lifetime follows the open file description. After fork, a process
discarding its inherited reference must **close**, not issue `LOCK_UN` on a
shared description that another participant still relies on. Descriptor passing,
close-on-exec exceptions and worker ownership must be deliberate. No parent
death, closed descriptor, missing PID, expired time or available exclusive lock
is by itself settlement evidence. Existing session/admission/ownership barriers
remain in force; this proposal does not replace them.

An exclusive administrator checks durable activity after acquiring maintenance.
Unknown activity blocks administrative action even if no shared holder remains.
Any exception would require separately designed positive journal proof for the
exact target from a previous boot; it is not a general orphan-clearing rule.

| Proposed activity condition | Admission/administrative consequence |
| --- | --- |
| Registered, GO not issued | Work must remain gated; interrupted-launch settlement is OPEN DECISION |
| GO issued, worker participating | Retain shared lifetime; admin cannot proceed |
| Parent lost, FD closed or PID absent | Not settled; durable uncertainty blocks admin |
| Exact activity positively settled | Final evidence predicate and publication ordering are OPEN DECISION |
| Previous-boot activity | Block; no automatic boot/age exception |
| Invalid/incomplete activity inventory | Fail closed; do not clear or reconstruct implicitly |

### Lock DAG (proposed)

```text
ordinary:
  selection/authority validation -> SH maintenance -> existing lock order

administrative release:
  TUI exclusion -> EX maintenance -> supervisor -> resources
    -> admission -> graph -> allocator
```

Validation here is not permission to acquire existing operational locks first.
The DAG is an implementation constraint, not a claim that current code has the
new lock. Preserve the existing resource-before-child-wait release discipline:
do not retain a resource lock while waiting for a child needing that lock, or
introduce a shared-to-exclusive maintenance upgrade. TUI exclusion is necessary
but does not exclude old CLI/default tooling by itself.

### Entrypoint and child propagation coverage

These are actual source names to cover, **not completed integrations**. Every
selected-profile store open, read, mutation, worker launch and nested backend
invocation must be inventoried; this table is the minimum review matrix.

| Current entry/path | Required future profile propagation and lifetime review |
| --- | --- |
| `scripts/test-run`: `run`, `list`, `inspect`, `cleanup`, `reap` | Explicit selection, selected store, ordinary shared maintenance; cleanup/reap retain existing authority |
| `test-run inspect-startup`, `inspect-startup-debug` | Bind receipt/debug reads to the selected authority; no default-store fallback |
| `test-run _lifecycle`, `_diagnostics` | Parent-to-exec descriptor/context validation, durable admission and settlement |
| `test-run recover-destroy` (`--dry-run`, `--prepare-maintenance`, `--apply`) | Selected authority through `recovery.py` and recovery worker launch; do not change existing recovery proof |
| `scripts/scenario-context`: `resolve`, `init`, `create`, `destroy`, `inspect`, `capabilities` | Profile-bound context/capability negotiation and nested lifecycle calls |
| `scenario-context _worker`, `_network-tail-worker`, `recover-network-tail` | Cover direct and supervised workers and `direct_network_tail_standard.py` / `direct_network_tail_runtime.py` launch paths |
| `scenario-context guest-stop`, `guest-start`; guest validation path | Preserve `guest_control.py` / `guest_validation.py` ownership and power semantics, with explicit selected context |
| `scenario-context rhsm-prepare` | Cover `rhsm.py`, `rhsm_provider.py`, guest/provider subprocesses; retain RHSM admission and independent cleanup history |
| Failure diagnostics in `diagnostics.py` | Include read-only collector and local transport lifetime; retain existing remote-completion limitations |
| `python -m isolated_runs.operator_tail plan/apply` | Explicit selection or refusal before selected-profile access; no reuse of its private approval as this feature's authorization |
| `processes.py`, `backends.py`, nested Molecule/shared helpers, TUI launches | Trace all descendants, selected store opens and GO gates, not just public parser arguments |

Legacy direct Molecule execution remains available under its current contract.
The proposed active-namespace policy therefore still needs an approved
operational exclusion mechanism; updating this matrix cannot fence old binaries.

## Future original administrative subnet release

Release is an **allocator-only waiver**, never resource cleanup. It does not
delete domains, networks, disks or history; change historical status/storage;
forge operation completion; or turn a retained generation into `cleaned`.
Existing cleanup authority remains separate.

The proposed future flow requires all of the following:

1. Explicit selected ready profile, approved namespace/exclusion prerequisites
   and TUI exclusion; acquire the administrative lock DAG.
2. Check all activity for positive settlement. Refuse uncertain activity.
3. Establish positive historical host proof for the exact target. Refuse
   current-boot targets; a new observation is not historical host proof.
4. Perform a fresh native audit using a source-qualified implementation and
   exact bound endpoint/target. Historical source names or earlier test passes
   do not qualify a new implementation.
5. Produce a private immutable preview plan binding authority, exact target,
   proof inputs, source qualification and proposed waiver. Require explicit
   acknowledgement of its exact digest; no broad profile approval substitutes.
6. Under exclusion, recheck the complete authority, activity, target, proof and
   audit inputs immediately before additive fence/receipt publication.
7. Publish the additive release fence and matching receipt durably. The
   allocator may honor only the complete validated pair for that exact target.

No release command syntax, final schema or source allowlist is approved here.
Preview expiry/revalidation details, settlement predicates and crash-safe
fence/receipt publication/retry rules are **OPEN DECISION**. Failure cannot
broaden eligibility or rewrite historical facts.

| Proposed release condition | Allocator interpretation |
| --- | --- |
| Legacy generation, missing eligibility proof or current-boot target | Reserved; not releasable |
| Eligible preview only, or digest not explicitly acknowledged | Reserved |
| Changed inputs, uncertain activity or failed fresh audit | Reserved; refuse apply |
| Fence without valid complete matching receipt, or malformed/incomplete evidence | Fenced subnet remains reserved; no waiver |
| Complete validated additive fence and receipt after recheck | Exact-target allocator waiver only; history/status/storage unchanged |

## Acceptance matrix and phased implementation gates

This is a future acceptance plan, not new tests or a report of passing checks.
The already consolidated S/J/test work and names, and the RHSM contract, are
retained unchanged. This packet does not reopen those implementation steps,
rename historical evidence or claim earlier qualification covers this profile.

| Phase | Required acceptance evidence before advancing |
| --- | --- |
| 1 — authority/bootstrap | Exclusive fresh creation; existing-root refusal; cross-binding substitution/missing-object refusal; crash points around every fsync/publication; legacy default unchanged |
| 2 — propagation | Every matrix entry and child receives exact selection/descriptor; missing or conflicting context refuses before work; startup/recovery/diagnostic/RHSM/operator-tail paths included |
| 3 — lifetime/activity | Durable registration before GO; worker validation; fork-close semantics; parent death/exec/uncertain launch/descendant cases block admin; preserve lock DAG and child-wait release discipline |
| 4 — release proof | Positive historical host binding; current-boot refusal; qualified fresh native audit; exact preview digest acknowledgement and recheck; incomplete fence/receipt never frees a subnet; allocator-only waiver |
| 5 — qualification | Tester-owned targeted native lifecycle, interruption and concurrency qualification on explicitly approved scope; source-qualified results and TUI integration; no activation while approvals remain unresolved |

Cheap implementation-time checks should stay focused. Full suites, backend
lifecycle/native qualification and resource-intensive testing belong to the
tester. No Molecule, libvirt, Podman, cluster or full-suite run is required for
this documentation-only packet, and no existing runtime result is a pass for
the proposed feature.
