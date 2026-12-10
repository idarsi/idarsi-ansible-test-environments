# Experimental same-root lifecycle component

This is an opt-in **Python component**, not a new `test-run` mode, TUI backend,
native launcher, default-root migration, or deployment approval. Ordinary V1,
direct Molecule, RHSM, startup receipts and existing supervisor contracts remain
the public execution paths. Concurrent multi-repository campaigns remain a
requirement for any later activation qualification; this packet does not claim
that qualification.

## Scoped acceptance and limits

The agreed tester gate is **PASS** on Current **Python 3.12.16** for this
experimental same-root Python component and minimal fixture-safe default-cache
compatibility. Six unique process methods passed in source-qualified combined
V11/V12 evidence (26/26 inner and 6/6 support expected-zero statuses, six positive
ECHILD observations, zero guard denials). Two cache methods passed under V15
zero-child execution (2/2 root and 2/2 support expected-zero statuses, two
positive ECHILD observations, no project children, denials, resource warnings
or timeouts). Three negative cache metadata cases are subcases of one method,
not additional methods. No real image tool, backend or entitlement operation
is qualified by those mocked-command/private-byte fixtures.

The tested source is tree `3041723cf1a33e1ff85bdcdcbef1cc34dafa61a7` at HEAD
`8cf5093`; this evidence-only documentation update leaves its code/test bytes
unchanged. The reviewed fixture argument-lifetime fix was test-only; production
code did not change. See the [latest testing summary](../TESTING.md#latest-scoped-tester-acceptance-current)
for all eight method names, stable code/test content digests, source/harness
qualification and the external report references. Earlier BLOCK results remain
historical BLOCKs; overlapping developer counts are not a global test total.

Prior S/J/RHSM and Store/CLI evidence is reused; RHSM assembly was **not rerun**.
This is not full-suite, Next/Minimum/Python-matrix, native/default V2, cross-root,
default TUI-concurrency, recovery activation or complete guardian/interruption
qualification. Ordinary V1 and its parallel-operation requirements are preserved;
no quota or global job serialization is added. Native entry points still
refuse, owner loss permanently retains UNCOMMITTED claims, and independently
valid completed commits remain readable. Final documentation review/security
and explicit commit authorization remain separate from this scoped tester PASS.

## Reservation boundary

`Store(root)`, `Store.open_existing`, `Store.default_root` and V1 allocation
arguments remain unchanged. Ordinary first use creates the passwd-derived root
and allocator lock as before, and a second ordinary allocation needs no V2
enrolment. No environment-driven mode inference or new global capacity limit
is introduced.

Only the explicit `create_fresh_allocator_root(path)` factory creates V2
authority. Its parent must already exist and satisfy the protected-ancestry
checks. **Any existing target, including an empty or legacy directory, refuses.**
The factory exclusively creates and flocks the common `.allocator.lock` before
publishing genesis/HEAD. Unexpected raced entries or interrupted publication
are not adopted, repaired or resumed.

`ReservationAuthority.open_existing(root)` independently binds the canonical
root, device/inode, immutable genesis publication and original allocator-lock
inode. It retains no descriptors between operations. `snapshot()` reopens and
revalidates that binding. `open_existing()` and pre-flock validation inspect
only immutable root/genesis/original-lock identity, not mutable HEAD or claim
inventory. After acquiring ALLOC, `allocator_lock()` requires the complete
mutable snapshot before returning control. A legitimate pending writer therefore
does not make blocking V1 readers fail before they can wait; persistent partial
state after acquisition still refuses, without repair or lock recreation.
The adapter requires this typed authority, an actual
same-root `Store`, independently selected slots/nonce/expected bindings,
`RuntimeApproval`, and a worker registry. There is no `None` default,
auto-enrolment or V1 fallback for authority.

V1 examines fixed genesis/HEAD, their pending/write names, claims and lease
directory entries without following their final symlinks. If **any** exist,
allocation requires complete existing authority; partial/corrupt state is not
empty. The check is repeated under the common allocator lock before discovery.
Ordinary V1 retains its blocking lock policy; V2 uses existing-only nonblocking
acquisition. Recovery's existing lock helper is unchanged.

`actor.authorize_allocation(...)` must be called explicitly before
`adapter.reserve(actor)`. The latter performs the real typed allocation operation
inside `actor.resource_session()`, returning its decoded observation. Both
allocators use the same three-pool first-disjoint-/24 selector and exclude
outstanding V1 manifests plus retained V2 claims **under the same root and
common lock**. No campaign-lifetime allocator lock, another campaign's locks,
backend cleanup, or read-side repair is involved.

The claim and claim HEAD are durable **before** the lease generation and
workspace. The planned lease/workspace containment and existing ancestors are
checked; newly created workspace identities are recorded only after creation.
Publication failure never rolls back a claim. Lost, renamed or incomplete lease
metadata does not turn its claim into availability.

There is no 128-claim lifetime quota or lease-generation inventory cap.
Actual contiguous claim inventory is compared with HEAD's sequence before
sequence-driven traversal; a huge sequence cannot cause an initial
`range(sequence)` allocation. Per-record and per-run worker/journal/scratch
bounds remain. Retained history still grows with actual inventory: no GC,
compaction or unbounded-history performance qualification is provided. Live
generation descriptors do not accumulate with history: each lease directory is
closed before the next, including released generations. Final verification
independently reopens generations and compares original identities and unchanged
publication/slot observations, then revalidates availability rather than a cached
boolean. History still consumes time and memory, and repeated independent
verification can multiply that cost; bounded simultaneous FDs are not a new
capacity policy.

## Native execution is unavailable

All new V2 native process/tool/worker entry points have a fixed production
refusal, including read-only native inspection, parser/dependency processes,
scope probes, guardians, ordinary worker staging, provision, key generation,
media extraction and native cleanup commands. There is no environment variable,
caller flag, production bypass API or fallback to V1. Existing V1 execution is
not routed through these guards.
Generated prospective dependency artifacts themselves contain only a constant
Python refusal: no executable routing metadata, environment embedding or
`execve` remains in the emitted artifact. Guarded callers alone are not its proof.

The supported component operation is private-filesystem reservation,
inspection and settlement. It does **not** inspect host routes, libvirt or image
state during reservation and makes no host-network/native safety claim.
Native actor entry after a claim or native validation refusal records a durable
`native-refusal.json` negative fence; an already authorized tool refusal also
leaves its mutation unsettled. These prevent subsequent cleanup/availability.
The fence is never positive evidence or an operator force-release mechanism;
there is no recovery/removal API for it in this packet.

Denial retention is selected from the adapter's independently bound immutable
claim, **not** from an optional actor argument. `provision(None)` on either
adapter/backend, `publish_cold_media(None)`, both cold-media preflight entries,
owned worker probe/command entries, backend tool dispatch and guest control
cannot bypass that retention. The adapter's native-inspection scope and an
explicitly selected composite's ordinary registry carry the same independently
selected owner, so their direct entry points cannot lose retention either.
Supplied actors must still match the selected
slots, nonce, expected declaration, original slot identity and live epoch.
Original slot-root, slot and permanent resources-lock inode identities are
bound at construction and rechecked with the claim's original slot locator.

### Continuous original-owner authority (superseding earlier recovery promises)

This packet accepts a **same-root, nonnative, synthetic-component-only**
continuous-original-owner limitation. Earlier promises of finalizing an
uncommitted claim after owner loss are superseded: owner loss, fork, replacement,
or a missing original registry permanently retains that uncommitted claim in
this packet. Fresh consumers may inspect evidence but cannot reconstruct a
positive permit. A completed valid commit remains independently readable.

An internal process-local registry shares one gate between preconstructed A/B
and later C for the exact immutable allocator root/genesis, slot root/inode,
declaration digest, generation and allocator resource. Claim publication binds
that gate to the exact authority ID, sequence and digest. The synthetic payload
persists original PID/start/boot and a session UUID **before** claim publication;
these are binding data, never a serializable capability. The original process
also needs its live unforgeable local session capability and registry membership.
Missing registry plus existing claim/history cannot create a new prospective
gate. Fork replaces registry/context/synchronization without acquiring inherited
locks; inherited gates fail identity/capability checks before touching a mutex.
All component ALLOC scopes, including exclusive factory creation, constructor/
join and gate scopes, also use explicitly tracked FD lifetimes. The factory
registers its original `O_CREAT|O_EXCL` descriptor without reopening or adopting
an inode, and closes that lifetime on success, publication failure or interruption.
A separate bounded FD mutex
serializes open/register and close with the at-fork prepare snapshot. The parent
releases that mutex; the child replaces synchronization, invalidates lifetimes,
and **closes only** those inherited component FDs. It never uses `LOCK_UN` on
the parent's shared open file description, and stale child scope unwind cannot
close a reused FD number. Existing ordinary V1 blocking scopes and unrelated
descriptors are not registered or closed by this mechanism.

The short registry mutex performs lookup/creation only, without I/O or callbacks.
Each binding has its own reentrant mutex and prospective/claimed/denied/uncertain/
completed states. Positive mutation follows existing SLOT/SUP/RES -> claim gate
-> ALLOC order. A resource session alone holds no claim gate; its typed dispatch
holds the gate through validation, mutation and settlement publication. No RES
is acquired inside a claim gate. Availability/inventory readers acquire no
other claim gate. An existing pinned ALLOC descriptor may be reused only by a
reentrant operation on that same gate.

Owner-authorized native denial first checks backend-free complete disk proof
under the exact gate -> ALLOC. Full independently valid completed publication
wins before any later in-memory COMPLETED assignment; that assignment is only
a cache. A positively established **incomplete** publication may change the gate
irreversibly to DENIED **before**
actor validation or negative publication (including publication failure).
An inability to determine completion (read, identity or resync error) instead
leaves UNCERTAIN, without a negative fence or irreversible denial. Queued refusal
is undecided, so even queued refusal plus final-barrier/resync failure remains
UNCERTAIN and can later recognize unchanged complete proof under the original
owner's bounded resync. Existing DENIED is never cleared.
An already denied gate cannot be cleared by a later write. Denial never acquires
or borrows RES, including B while A holds RES. Its fixed negative publisher uses
claim gate -> ALLOC and independently rechecks original slot/lock bindings.
Marker failure still invalidates all same-owner adapters/actors. Unauthorized
foreign-process refusal has no mutating authority and is **not trusted denial
IPC**; a failed write does not communicate anything to another process.

Every positive workspace/metadata retirement, release intent/prepared journal,
cleaned receipt and uncommitted public finalize/reconcile requires the original
live gate, held through mutation/publication. Publication/deletion checkpoints
repeat validation after callbacks. Reentrant denial therefore invalidates
ongoing positive work. Ambiguous claim/HEAD/binding publication remains uncertain,
never prospective/retryable. Claim publication precedes workspace exposure.

Initial publication's expected UNCERTAIN state alone is **not** permission to
publish or bind. Only its one live, process-local pending token authorizes that
uninterrupted initial operation. The token is installed before entering that
state and is never reminted during the operation. Every external uncertainty
transition revokes it, including a reentrant native-refusal/recognition error
before the exact claim is bound. A callback catching that error cannot restore
authority: its suspended publisher still holds an obsolete token, so subsequent
publication checkpoints and `bind()` refuse. A/B and later C share that same
revocation. The claim/pending evidence is retained, no workspace is exposed,
and registry loss cannot adopt existing claims or partial publications. UNKNOWN
stays UNCERTAIN rather than becoming an irreversible DENIED decision. This
initial token is distinct from the original-owner session capability used to
acknowledge an already bound claim's independently complete terminal proof;
terminal resync and normal nonmutating preclaim refusal are unchanged.

Completion independently verifies the full exact claim/lease, commit, receipt,
execution result, worker closure and slot HEAD, with stable original directory/
publication identities and no pending/write/negative fence. The internal disk
predicate has **no registry dependency**. Public availability adds a known local
denied/uncertain-gate veto without acquiring another claim gate. File presence,
a cleaned receipt, the memory state, or an exception alone is never proof.

The terminal publication section coalesces reentrant native refusals into one
bounded exact-claim pending-negative event. Native execution is refused
immediately, without waiting or allowing positive reentrancy. That queued event
has not won denial linearization: the outer publisher resolves full disk proof
first: COMPLETE wins harmlessly; positively established INCOMPLETE after the
publisher stops permits queued denial; UNKNOWN retains uncertainty even if a
refusal was queued. While terminal resolution is active, local public
availability is false and public finalize cannot take its completed fast path.
The internal disk verifier remains independent and may observe complete bytes
for the outer resolver without exposing premature public success.
Outside that section denial first prevents positive publication, and publication
checkpoints never remove its last uncertainty marker after authority is lost.

The existing publisher fsyncs pending/temp publications, links the target and
unlinks temp, fsyncs the directory, unlinks pending, then fsyncs the directory
again. Pending/write files mean incomplete publication, never repairable here.
Successful final fsync plus independent proof acknowledges durable completion.
If an exception leaves unchanged complete present proof, only the original
owner under gate -> ALLOC may perform **one bounded fsync of the existing pinned
publication directory**, bracketed by stable complete proof, and acknowledge it.
A failed barrier remains uncertain; no marker is removed or new file created by
this path. Reentrant refusals during that acknowledgment use the same queue.

An allocation grant with no reservation ever published remains a distinct,
positively verified never-created case. Under the original prospective gate,
finalization verifies the unchanged source/plan/root, empty allocator history,
absence of claim/workspace/lease publications and exact cleaned terminal proof;
it never opens a nonexistent lease directory or invents a claim. Repeated
finalization returns that same receipt/outcome. Missing state after creation is
not this exemption and cannot release an unproved claim.

Ordinary readers stay read-only: after owner loss they can accept independently
valid **complete present** evidence, not acknowledge a failed durability barrier,
finish incomplete publication or reconstruct a permit. Denial first prevents
completion; completed publication first makes late native refusal nonmutating,
so it cannot poison an old released claim or reused subnet. This is not
crash/guardian qualification or a recovery/GC protocol. Live permits remain
synthetic-only, never worker closure, native absence or real native authority.

Before any claim, normal native refusals remain nonmutating and do not poison
subsequent component reservation/settlement. Existing cleaned-but-uncommitted
receipts remain immutable after denial, but cannot become committed/available.
Raw parser, transport and guardian guards without an independently selected
allocator owner remain permanent refusals; they do not infer authority from
request data. No native guard can be enabled by flags or private APIs.

Authority genesis/policy and lease payloads explicitly bind evidence domain
`synthetic-component/v1`. Old candidate/native/unknown-domain records refuse,
not migrate. This domain cannot authorize release of real native claims.
Tests inject distinctly synthetic context, worker and result observations;
the production native refusal remains active in component tests. This is
trusted cooperating Python code, not authentication against malicious code
running under the same UID.

## Settlement is not process absence

Positive worker closure **and immutable ordinary execution result**, when an
ordinary worker was admitted, precede resource retirement. The sequence remains:

1. Close admission and positively drain/verify worker scopes.
2. Verify immutable execution results; preserve failures.
3. Journal release intent and prepared resource observations.
4. Settle the authorized mutation.
5. Publish the cleaned receipt/evidence and durable slot HEAD.
6. Publish the allocator commit and independently revalidate availability.

Missing or contradictory evidence retains the claim. Closure alone does not
permit metadata/workspace retirement. A cleaned receipt with a missing commit
is still reserved/unconsumable; only the continuous original owner can finalize
it after the unchanged positive proof is independently verified. No serialized
owner/session record reconstructs that permit. An uncertain authorized
operation is not retried or upgraded from process absence.
Settlement independently reconciles immutable ordinary results with the caller's
requested outcome. A failed result cannot become a passed cleaned receipt even
when the caller requests `passed`; valid failed cleanup may still release the
claim. Consumer receipt verification and backend-free allocator availability
repeat that classification check. Contradictory/unknown worker evidence cannot
authorize success or retirement.

Ordinary CLI help, capability resolution and inspection do not initialize the
passwd-derived state root, create context directories, or create read-side lock
files. Existing supervised inspection still loads its exact protected generation.
Actual ordinary `main`/`run` first and second allocation remain unenrolled V1.

## Deliberately deferred

`lifecycle_launch`, `lifecycle_molecule_bridge`, `lifecycle_ordinary_backend`,
`lifecycle_warm_launch` and warm-worker-profile activation are not imported.
No administrative feature, role maturity change, credentials/configuration
migration, environment installation or frozen-source hash refresh is included.
The supervision helper is included only for its matching journal/control tests.

Different allocator roots **do not share exclusion**. Native/default/cross-root
activation, complete crash/guardian/process qualification and genuine concurrent
multi-repository/TUI campaigns require separate design, approval and tester
evidence. Earlier fixture, native, Current/Next or consumer results are not
qualification for this component. See [focused checks](../TESTING.md#experimental-same-root-lifecycle-component).
