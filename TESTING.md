# Testing

## Portable GitHub Actions gate

GitHub Actions runs YAML linting, `make check-scripts-ci check-dependencies`,
then `make check-python-ci` on Python 3.12 without installing Molecule or Ansible.
The shell CI target runs four mocked checker unit methods, then checks only
tracked regular `*.sh` files and recognized Bash shebangs with `bash -n`.
It uses working-checkout contents, does not follow symlink files/ancestors,
removes `BASH_ENV`, and never executes script bodies. Git/read/launch/syntax
errors and an empty selection fail the check.
The Makefile's explicit `PYTHON_CI_TESTS` allowlist initially contains seven
classes and 38 methods: logical names, config protocol, progress registry and
environment handling, checkpoint drafts, synthetic RHSM repository reports,
and guest-validation wire parsing. These use stdlib, mocks, temporary files and
anonymous pipes; the synthetic RHSM reports need no subscription or native tool.

This Python gate excludes real child processes, signals/peer coordination,
image-consumer/dependency-ownership workloads, ACL/platform-specific checks,
installed controllers/effective configuration, RHSM private placement/runtime
tooling, and native/backend, VM, Podman, libvirt and SSH execution. The separate
syntax checker launches only read-only Git listing and Bash syntax checks.
Full shell/controller, rendering, stub and process fixtures remain local-only
under the unchanged `make check-scripts` target.

All local tests remain present. `make check-python` still performs full local
discovery, and `make validate` still includes that full target. Broader-suite
lifecycle-preparation subprocess and RHSM scratch-portability limitations are
not resolved or qualified by this CI change. The allowlist is a scope definition,
not a full-suite passing claim; historical scoped evidence below is unchanged.

## Synthetic image-import fixture checks

The test-only [data helper](tests/fixture_data.py) creates new owned `0755`
directories containing **dummy synthetic bytes only**. The
[import fixtures](tests/test_isolated_image_import.py) keep their original V1
Store and ephemeral directories under a separate private `0700` root.

`TEST_DATA_PARENT` is optional test-only configuration: its parent must already
exist, be absolute and canonical, and pass ownership/searchability checks.
The portable Linux default is `/tmp`; explicit empty or unsafe values refuse
without fallback. Parents and ancestors are never created or chmodded.
For local checks, an already qualified parent may be selected explicitly.
Cleanup restores owner-write only on owned sealed `0555`/`0500` directories
inside the identity-bound dummy root, then uses symlink-resistant removal.
Files, symlink targets and external paths are never chmodded. Mounted fixture
subtrees and malicious-same-UID isolation are outside this cooperative contract.

Source-qualified developer evidence covers the same **25 selected methods**
on Current Python **3.12.16** and Minimum Python **3.9.25**: all 22
[helper regressions](tests/test_isolated_fixture_data.py) and the three authorized
ImportCopy checks for caller umask, unchanged original bytes/security, and
private/group-only input refusal. Each runtime removed **53/53** allocations.
Independent Current acceptance passed **five overlapping helper edge cases**,
with zero skips, warnings, launch-guard denials or children; **10/10** allocations
and **2/2** envelopes were removed, with positive no-child observations.
These counts overlap; neither 30 nor 50 unique methods are claimed.
The tested code packet remains unchanged; this documentation update reruns no
tests and adds no full-suite, broader image-import concurrency, native/backend
or process-workload qualification.

## Contained concurrent image-import fixture

The [fixed child helper](tests/fixture_image_consumer_child.py) contains the
original two-consumer test-only workload. Select this exact method from the
[import fixtures](tests/test_isolated_image_import.py), not the whole module:
`test_isolated_image_import.ImportCopyTests.test_two_consumers_serialize_to_one_publication_without_builder`.
Ordinary CI needs no new CLI/configuration; the preceding data/private policy
still applies. The trusted-checkout manifest establishes parent/child source
consistency, not independent qualification or a sandbox.

The parent requires Linux's main thread, default SIGCHLD/default Python SIGINT
handlers, unblocked SIGINT/SIGTERM/SIGCHLD, and exclusive child reaping (no
competing generic reaper). Parent death and malicious-same-UID behavior have no
cleanup/containment guarantee. Capture ends after fixture cleanup and final GC,
before report publication and interpreter shutdown.

**Scoped independent runtime gate: PASS**, on Current Python **3.12.16** and
Minimum Python **3.9.25**. Each ran import-only, functional and one-SIGINT
cancellation checks: **six commands**, once each, without retries.
Import reports had all-zero counters; functional reports had **two attempts,
two starts, zero alive workers**, and zero warnings/unraisables/denials, with
the real filesystem assertions intact. Cancellation collected raw SIGTERM
status **15** and joined the senders; child capture was **unavailable**, not zero.
Parent warnings/unraisables/denials were zero. There were **six controller and
six outer ECHILD observations**; **12/12** outer envelopes and **16/16** tracked
allocations were removed. All **70** source hashes remained stable.

This qualifies neither the full suite nor native-image/backend execution.
Repeated-SIGINT handling has pure-test evidence only, not real multi-SIGINT
qualification. This documentation update reruns no tests.

## Nested fixture cleanup and lock sentinel

The [eight cleanup regressions](tests/test_isolated_fixture_cleanup.py) register
nested cleanup before `setUp`, preserving setup errors and exactly-once cleanup.
The exact [`test_isolated_runs.StoreTests.test_symlink_lock_refused`](tests/test_isolated_runs.py)
uses a private owned sentinel, requires `ELOOP`, and checks content/security
metadata nonmutation before the final read; atime is excluded.

Developer evidence covers the same **nine selectors** on Current **3.12.16** and
Minimum **3.9.25**, not 18 unique tests. Independent Current ran the same nine
once: **PASS**, inner/outer statuses **0/0**, zero errors/failures/skips/denials,
warnings (including bootstrap) or unraisables, complete final GC and positive
ECHILD. The private `0700` root and fixture temporary directory were removed;
all **78** source hashes and the data file remained unchanged.

This is test-only: producing-source ancestry policy, V1 and production behavior
are unchanged. It qualifies no full suite, native/backend, VM, SSH or RHSM work.
No additional real-process gate is needed for this ordering packet. No tests
are rerun here; unchanged F841/F401 baselines are not a Ruff-clean claim.

## Experimental same-root lifecycle component

The [component contract](docs/lifecycle-component.md) is not native/default,
TUI or cross-root activation. The production boundary refuses every new V2
process/tool/worker launch. Claims and leases use evidence domain
`synthetic-component/v1`; native/old-domain authority refuses without migration.
Ordinary V1 fixtures and execution paths are not converted to `fresh_store`.

### Latest scoped tester acceptance (Current)

**Scoped tester gate: PASS**, on Current **Python 3.12.16**, for the experimental
same-root Python component and minimal default-cache compatibility only.
Tested HEAD: `8cf5093`; tested tree:
`3041723cf1a33e1ff85bdcdcbef1cc34dafa61a7`; tested staged SHA-256:
`b53f5aa35d8afdbd9028ad786c62ea623db34cb500c1e571d2cb2724099f7c94`.
This subsequent documentation-only update changes packet/tree digests, not the
tested code/test bytes. No passing test was repeated for this update.

The six unique process methods below are **source-qualified combined evidence**:
the first four passed under reviewed V11 execution, the last two under reviewed
V12 targeted execution. They were not rerun together under V15. Module prefix:
`test_isolated_lifecycle_peer_processes.`.

| Exact method | Qualified successful execution |
|---|---|
| `PeerProcessTests.test_retained_v2_claim_does_not_require_global_idle_for_v1_peers` | V11, PASS |
| `PeerProcessTests.test_v1_is_a_kernel_waiter_during_pending_v2_head_then_progresses_once` | V11, PASS |
| `PeerProcessTests.test_retained_lease_directories_exceed_reduced_descriptor_limit` | V11, PASS |
| `PeerProcessTests.test_real_fifo_readers_refuse_in_bounded_independent_process` | V11, PASS |
| `OriginalOwnerProcesses.test_fork_and_fresh_process_cannot_recover_uncommitted_original_permit` | V12, PASS; fork/spawn modes |
| `ForkAllocatorFdTests.test_forked_child_cannot_keep_or_unlock_parent_allocator_lock` | V12, PASS; existing/factory subtests |

These selected executions reconciled **26/26 inner statuses and 6/6 support
statuses**, all expected zero, with **six positive ECHILD observations and zero
guard denials**. They exercise same-root peer progress, a positive kernel waiter,
bounded descriptors, FIFO refusal, original-owner refusal and inherited ALLOC
FD handling; they are not native workload or complete interruption qualification.

The two minimal cache methods then passed once each under reviewed V15
zero-child execution:

| Exact method | Result |
|---|---|
| `test_isolated_base_cache.CacheTests.test_cold_publish_and_warm_lookup` | PASS |
| `test_isolated_base_cache.CacheTests.test_backing_external_data_or_invalid_qcow_refused` | PASS |

Cache evidence reconciled **2/2 root and 2/2 support statuses**, all expected zero,
with **two positive ECHILD observations**, zero project children, guard denials,
resource warnings or timeouts. The second method covers raw format, backing
filename and external data-file metadata: **three negative subcases of one
method**, not three additional methods. Tiny private fixture bytes and the
mocked command boundary were used; independent launch guards remained active.
Normal fixture cleanup completed without a cleanup/permission workaround.
This is fixture-safe cache compatibility, not real image-tool/backend execution
or an entitlement test.

The reviewed fixture-only parent-argument lifetime fix retains child arguments
through registered join/cleanup, including failure paths. Relative to preceding
developer tree `7908fbcee37fd02cc6a31c97134c9073c2684832`, the sole code/test file
change was `tests/test_isolated_lifecycle_peer_processes.py`; production code
did not change. Its tested SHA-256 is
`b96fd7e5d9a559529ddb3cb07ae68a65bf9b2e06a8dc413efaf5249be2445bf0`.
Current bytes match the tested tree and sealed tester evidence.

Stable packet content digests exclude documentation. For each group below,
sort the packet's repository-relative paths, form UTF-8 lines
`<file-content-sha256><two spaces><path><newline>`, and SHA-256 those lines:

| Tested packet group | Files | Content-manifest SHA-256 |
|---|---:|---|
| `scripts/` | 30 | `2db835b27cc2e91fee4e404beba4e6693d14289420f5ad48b068d0fe76926657` |
| `tests/` | 16 | `3feb2459c38c74b0cde04f8f477f1afb31d0c03a40f6a6f0165dc12ec2425a85` |

All 46 packet code/test files match the tested tree. Before this update, all 90
V15 sealed project content records matched the candidate. Only the two authorized
documentation records now differ; the other 88, including cache fixture source,
still match. Shared V12 records match V15. This is not a new whole-seal approval
for edited documentation. The sealed subset contains all 30 packet script files and
14 of its 16 test files. `tests/test_isolated_context.py` and
`tests/test_isolated_rhsm_integration.py` are unchanged in the tested tree but
outside that process/cache seal; their accepted prior evidence is reused, not
relabelled as current execution.

External private evidence is retained as `FINAL-SCOPED-TESTER-PASS.md` and
`TARGETED-AND-COMBINED-PASS.md`; raw launch procedures, ownership ledgers and
identity records are deliberately not published here. Historical V10
fixture-lifetime, V11 fifth-case fork-admission and V13 cache-cleanup **BLOCK**
results remain BLOCK. Later source/harness-qualified successes neither convert
those attempts to PASS nor reconstruct an unlogged historical FD identity.
Earlier overlapping developer pure-test counts remain source-qualified records,
not numbers to add into a global test total.

Accepted prior S/J/RHSM evidence and default Store/actual-CLI/nonmutation checks
are reused. **The two RHSM assembly tests were not rerun**; no new RHSM runtime
or entitlement acceptance is claimed. Ordinary V1 remains unchanged. V2 native
entry points still refuse; original-owner loss permanently retains UNCOMMITTED
claims, while independently valid completed commits remain readable. No quota
or global job serialization is introduced.

This PASS does **not** qualify the full suite, Next/Minimum or a Python/platform
matrix, native/default V2, cross-root exclusion, default TUI concurrency,
multi-host/cluster, recovery activation, or a full guardian/interruption matrix.
Concurrent multi-repository operation remains a requirement for later activation,
not a claim proved by these same-root fixtures. Existing build/safety exceptions
and S/J contracts below are unchanged. Final documentation review/security and
explicit commit authorization remain separate gates; no commit/push is implied.

### Historical developer checks and cutpoints

The following source-qualified records preserve their original developer
cutpoints. Their then-unrun/pending process labels are historical, superseded
only by the scoped acceptance above, not retroactively converted into passes.

The focused developer selectors below use private real files, locks, claim and
slot journals, workspace creation/retirement, receipts and allocator commits.
Process/context/approval/ordinary execution observations are explicitly
**synthetic**, and subprocess APIs are traps in component tests. The native
guard is not disabled to obtain a pass. These checks cover nonexistent
passwd-default first/second V1 allocation, unenrolled legacy roots, authority
rechecks, factory exclusivity/races, original inode binding, both directions
of same-root V1/V2 exclusion, claim-before-workspace failure retention, more
than 128 retained claims, huge-sequence refusal, required typed authority,
native-after-claim retention, missing commit and original-owner finalization,
ordinary closure without immutable result, and failed-result preservation.
The matching pure planner/resource/control fixtures are imported without
old broad V1 fixture conversion. `fixture_allocator` is for explicitly V2
fixtures only.

Use the existing approved Current controller; install nothing:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" .venv/ansible-current/bin/python -B -m unittest -v \
  test_isolated_allocator_compat test_isolated_lifecycle_native_boundary \
  test_isolated_lifecycle_kvm_plan test_isolated_lifecycle_resources \
  test_isolated_lifecycle_control \
  test_isolated_runs.StoreTests.test_discovery_failure_allocates_nothing \
  test_isolated_runs.StoreTests.test_route_and_outstanding_lease_excluded \
  test_isolated_runs.StoreTests.test_cleaned_lease_can_be_reused \
  test_isolated_runs.DiscoveryTests
```

For current scoped acceptance see the summary above. Broader aggregate,
guardian/interruption matrix and Current/Next compatibility qualification remain
outside that acceptance. Do not select whole candidate closure modules
merely because their names say “fixture”: some start processes. No native VM,
Molecule, Podman, libvirt, multi-host or cluster execution is authorized by this
packet. Full native safety and multi-repository concurrency are explicitly
**not verified**, and previous approval/results do not fill those gaps.

### First-pass blocking correction checks

The correction packet's developer check uses
`test_isolated_lifecycle_review_fixes` plus six affected allocator/settlement
selectors, the existing native-refusal test, and two affected context inspection
selectors: **22 pure in-process tests passed** on Python 3.12.16 in 6.510s.
This is not a repeat or extension of the earlier full 53-selector result.
After final fixture claim/HEAD-before-lease ordering and narrow CLI inspection
scope adjustments, the three affected FD/CLI selectors were rechecked:
**3 passed in 0.496s** (not three additional unique tests).
The exact command was:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" .venv/ansible-current/bin/python -B -m unittest -v \
  test_isolated_lifecycle_review_fixes \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_huge_head_sequence_checked_against_actual_inventory_first \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_partial_artifacts_refuse_before_discovery_without_repair \
  test_isolated_allocator_compat.ComponentTests.test_reserve_real_claim_lease_workspace_and_v1_disjoint_then_positive_commit \
  test_isolated_allocator_compat.ComponentTests.test_missing_commit_after_cleaned_head_retains_then_original_owner_finalization \
  test_isolated_allocator_compat.ComponentTests.test_synthetic_ordinary_closure_without_immutable_result_retains_before_retirement \
  test_isolated_allocator_compat.ComponentTests.test_synthetic_ordinary_public_result_sequence_preserves_failure_and_releases \
  test_isolated_lifecycle_native_boundary \
  test_isolated_context.DirectContextTests.test_supervised_inspect_includes_manifest_as_single_json_object \
  test_isolated_context.DirectContextTests.test_inspection_and_capabilities_never_query_or_create_backend
```

The final affected-selector recheck was:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" .venv/ansible-current/bin/python -B -m unittest -v \
  test_isolated_lifecycle_review_fixes.DescriptorReviewTests \
  test_isolated_lifecycle_review_fixes.OrdinaryCliReviewTests
```

New pure cases establish static-before-flock ordering using an explicit owner
completion hook, persistent partial refusal after acquisition, bounded observed
FD use with 4 versus 24 **actual retained lease directories**, and released
generation replacement refusal. Result cases deliberately ignore the worker's
returned failure when calling `settle("passed")`, reject hash-consistent forged
success in both independent verifiers, and cover contradictory/unknown results.
Real FIFO permit/lock substitutions must use no-follow nonblocking opens before
type validation; flag traps make an incorrect blocking implementation fail the
unit assertion rather than hang a thread. Positive regular controls remain.
The generated dependency artifact is executed with `runpy` in process while
Popen/run/fork/execve are trapped; its refusal and output are constant and
secret-safe. Actual ordinary CLI `main` and `run` reach real first/second
allocation under a nonexistent passwd-derived root, then an injected supervisor
boundary refuses before native work. Actual help/capabilities/inspection paths
are separately checked for nonmutation. Discovery/parser/host boundaries are
explicitly synthetic.

`test_isolated_lifecycle_peer_processes` is **authored and statically inspected,
not executed by the developer**. Tester-owned selectors cover:

- Two ordinary V1 process peers progressing disjointly while an initial
  synthetic V2 claim stays retained, without campaign-lifetime/global-idle locks.
- A real V2 pending HEAD publication held under ALLOC. V1 must become an actual
  kernel `/proc/locks` waiter before the barrier releases the writer, then
  allocate exactly once with discovery only after acquisition. No caller retries
  or elapsed-time-only blocking assertion is used.
- 80 real retained lease directories read in a child with `RLIMIT_NOFILE=64`.
  This limit applies to that test child only, never V1 contention or production
  capacity policy.
- Independent real FIFO reader refusal within a bounded child process, without
  flag mocks or potentially hung helper threads.

All process cleanup is registered before start; explicit release barriers,
bounded joins and exact child exit-status checks cover assertion failure.
These unrun fixtures do not qualify native execution, TUI integration,
cross-root exclusion or a complete process/guardian interruption matrix.

### Actor-independent native denial retention correction

Historical instance-level correction; superseded by the shared-authority
contract and final-source verification below. Its old results do not qualify
the current source, and its selector spelling below reflects the owner-only API.

The security workflow correction is tested with real bound adapters and claims,
not only calls on unbound `None` receivers or mocked subprocess traps.
`test_isolated_lifecycle_native_retention` checks twelve owned entry variants:
adapter/backend `provision(None)`, `publish_cold_media(None)`, method/function
cold-media preflight, backend tool dispatch, native worker probe/command and
guest control with no actor, owned inspection-scope check/probe, and explicitly
composite-bound ordinary launch with no actor. For each, the production guard remains enabled:

- Before a claim, refusal leaves the complete private file inventory unchanged
  and subsequent component reservation/settlement still succeeds.
- After a claim, a durable native-refusal fence prevents `settle("passed")`,
  cleaned/success evidence and independent allocator availability.
- The same checks inside an already live RES scope do not reacquire the actor's
  lifetime locks or leak a resource context.

Other pure cases cover negative-fence publication failure, busy/replaced
resource locks, replaced slot inodes, incorrect supplied actor identity,
unchanged cleaned-but-uncommitted receipts that cannot finalize after denial,
and refusal to borrow a foreign adapter's live resource boundary while its
unrelated generation still completes. Publication/locking failure invalidates
the bound adapter rather than permitting positive cleanup fallback. These are
in-process failure observations, not crash/restart or inter-process proof.

With the existing Current controller (Python 3.12.16, Ruff 0.17.6), the exact
focused command below passed **17 tests in 14.569s**. Matrix iterations are
subtests, not additional independently counted tests:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" .venv/ansible-current/bin/python -B -m unittest -v \
  test_isolated_lifecycle_native_retention test_isolated_lifecycle_native_boundary \
  test_isolated_allocator_compat.ComponentTests.test_native_launch_refusal_after_claim_is_a_permanent_negative_fence \
  test_isolated_allocator_compat.ComponentTests.test_native_inspection_refusal_after_claim_also_retains_before_cleanup \
  test_isolated_allocator_compat.ComponentTests.test_compatibility_callback_api_cannot_bypass_canonical_native_boundary \
  test_isolated_allocator_compat.ComponentTests.test_reserve_real_claim_lease_workspace_and_v1_disjoint_then_positive_commit \
  test_isolated_allocator_compat.ComponentTests.test_missing_commit_after_cleaned_head_retains_then_original_owner_finalization \
  test_isolated_allocator_compat.ComponentTests.test_synthetic_ordinary_public_result_sequence_preserves_failure_and_releases \
  test_isolated_allocator_compat.ComponentTests.test_synthetic_ordinary_closure_without_immutable_result_retains_before_retirement
```

Independent focused review/security approval is still required. The four
tester-owned process selectors above remain **unrun**. No full suite, guardian,
VM, native tool, SSH/RHSM, environment installation or native/default/cross-root
activation is qualified by this correction.

### Shared claim authority and completed-publication linearization

Previous frozen-packet evidence; the four-blocker correction and final-source
selector results below supersede its 34-test qualification.

The [continuous original-owner contract](docs/lifecycle-component.md) supersedes
all earlier promises of post-owner-loss **uncommitted** finalization. A serialized
owner/session binding is not a permit. Completed independently valid publication
wins before the later memory cache assignment; no new completed marker exists.
Independent readers observe complete present evidence, never acknowledge a
failed barrier or repair pending publication. Only the original owner can
acknowledge unchanged complete evidence with one pinned-directory resync.

Final-source focused verification: **34 pure tests passed in 24.830s** using
the existing Current controller. Earlier intermediate/partial results are not
qualification. Native guards remained enabled; subprocess/fork/exec traps in
the component fixtures remained active. Exact command:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" .venv/ansible-current/bin/python -B -m unittest -v \
  test_isolated_lifecycle_claim_authority.SharedAuthorityTests \
  test_isolated_lifecycle_native_retention.BoundNativeRetentionTests \
  test_isolated_lifecycle_native_boundary \
  test_isolated_allocator_compat.ComponentTests.test_reserve_real_claim_lease_workspace_and_v1_disjoint_then_positive_commit \
  test_isolated_allocator_compat.ComponentTests.test_missing_commit_after_cleaned_head_retains_then_original_owner_finalization \
  test_isolated_allocator_compat.ComponentTests.test_claim_durable_before_workspace_failure_and_not_rolled_back \
  test_isolated_allocator_compat.ComponentTests.test_synthetic_ordinary_public_result_sequence_preserves_failure_and_releases \
  test_isolated_allocator_compat.ComponentTests.test_synthetic_ordinary_closure_without_immutable_result_retains_before_retirement \
  test_isolated_allocator_compat.ComponentTests.test_native_launch_refusal_after_claim_is_a_permanent_negative_fence \
  test_isolated_allocator_compat.ComponentTests.test_native_inspection_refusal_after_claim_also_retains_before_cleanup \
  test_isolated_allocator_compat.ComponentTests.test_compatibility_callback_api_cannot_bypass_canonical_native_boundary \
  test_isolated_lifecycle_review_fixes.DescriptorReviewTests \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_passwd_nonexistent_default_root_first_and_second_allocation \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_authority_root_and_original_allocator_inode_are_bound \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_shared_selector_retains_historical_three_pool_order
```

Authority coverage (matrix iterations are subtests, not extra test counts):

| Boundary | Required authority / evidence | Focused coverage |
|---|---|---|
| Reserve and workspace exposure | Original process/session capability, registry membership, per-binding gate -> ALLOC; durable owner binding and exact claim bind first | Preconstructed A/B; ambiguous claim, HEAD and bind failures; workspace failure retains; no retry |
| Native denial | Independent exact-claim gate; complete disk proof first; otherwise irreversible shared denial before negative write | Twelve entry variants before/after claim and inside RES; B refusal inside A's RES; failure before first marker; later C; actor/slot/lock substitutions |
| Metadata/workspace retirement and release preparation | Original live non-denied gate held through mutation/publication; callback checkpoints | Reentrant denial blocks retirement; missing result blocks retirement; failed immutable result preserved |
| Cleaned receipt and direct finalize/reconcile | Original live gate for uncommitted mutations; independent full exact proof for completed reads | Missing registry cannot adopt; direct public finalize refuses; reconcile remains nonconsumable and nonmutating |
| Terminal publication / acknowledgment | One bounded queued-negative event; no positive reentrancy; independent disk proof before cache marking | Complete publication then refusal before memory mark; denial before publication; pending marker preserved after queued refusal; exception after successful final fsync; failed/successful resync, including reentrant refusal during acknowledgment |
| Availability / inventory | Full backend-free proof; no cross-claim gate acquisition or live-permit reconstruction | Completed proof readable with registry absent; old completed refusal does not poison reused subnet; unrelated generation in the **same root** completes |
| Ordinary compatibility | Existing V1 allocator and mandatory retained authority; no native/default/TUI activation | First/second default-root V1 allocation, original allocator inode binding, historical subnet order, bounded retained-lease FD use |

Cheap static commands (12 affected Python files; no dependencies installed):

```bash
.venv/ansible-current/bin/ruff check --isolated --select E9,F \
  scripts/isolated_runs/lifecycle_claim_authority.py \
  scripts/isolated_runs/lifecycle_{kvm,lease_commit,molecule_metadata,reservations,runtime,store}.py \
  tests/test_isolated_lifecycle_{claim_authority,native_retention,peer_processes}.py \
  tests/fixture_allocator.py tests/test_isolated_allocator_compat.py
.venv/ansible-current/bin/ruff format --check --isolated \
  scripts/isolated_runs/lifecycle_claim_authority.py \
  scripts/isolated_runs/lifecycle_{kvm,lease_commit,molecule_metadata,reservations,runtime,store}.py \
  tests/test_isolated_lifecycle_{claim_authority,native_retention,peer_processes}.py \
  tests/fixture_allocator.py tests/test_isolated_allocator_compat.py
git diff --check
git diff --cached --check
env -u GITLEAKS_CONFIG -u GITLEAKS_CONFIG_TOML gitleaks git --staged --redact --no-banner
sha256sum versions.yml environments/*/requirements.txt
```

Static results: Ruff E9/F passed; format check passed for all 12 affected Python
files; `git diff --check` and `git diff --cached --check` passed.
`gitleaks git --staged --redact --no-banner` (with both Gitleaks configuration
environment overrides unset as shown above) reported **no leaks found**.
The exact packet syntax/artifact audit below
passed for **46 Python files / 49 regular `0644` task files**, without execution
or bytecode output, and found no local-data/private-key/token-pattern candidates:

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/ansible-current/bin/python -B - <<'PY'
import ast
from pathlib import Path
import re
import stat
import subprocess
names = set(filter(None, (subprocess.check_output(['git', 'diff', '--name-only', 'HEAD', '-z']).decode() + subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '-z']).decode()).split('\0')))
count = 0
for name in sorted(names):
    path = Path(name)
    info = path.lstat()
    assert stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o644, name
    text = path.read_text()
    if name.endswith('.py'):
        ast.parse(text, filename=name, feature_version=(3, 9))
        compile(text, name, 'exec')
        count += 1
    for pattern in (r'/home/[A-Za-z0-9_-]+(?:/|\b)', r'/Users/[A-Za-z0-9_-]+(?:/|\b)', r'-----BEGIN (?:OPENSSH|RSA|EC|DSA) PRIVATE KEY-----', r'gh[pousr]_[A-Za-z0-9]{20,}', r'AKIA[A-Z0-9]{16}'):
        assert re.search(pattern, text) is None, f'Sensitive/local-data candidate: {name}'
print(f'PASS: {count} Python files AST (3.9 grammar) + current compile; {len(names)} task files regular 0644 and local-data pattern review clean')
PY
```

Protected dependency SHA-256 values were verified unchanged:

```text
versions.yml: a491c44bc1ef912d429306e1400d6373dadf06fb66cc99af2731f9ae1eb96bf8
Current requirements: 4e5bbf45730dc4a9d73d3599acb73f1b5bef35b5d3b91ec5ee4bc0955a6f3ea0
Minimum requirements: 3ff70e6f1cc087726eaeea50624959c648d0bccee8c7e996361bdb042f250a10
Next requirements: 67abe971e6b1303641fd21fd27d00a1eea6b75aa398b0bff93ec327ae014627d
```

**AUTHORED, UNRUN:** all four existing `PeerProcessTests` selectors and the new
`OriginalOwnerProcesses.test_fork_and_fresh_process_cannot_recover_uncommitted_original_permit`
(fork and spawn modes). Cleanup is registered before child start. Existing raw
orphan-claim fixtures now include synthetic owner **binding data only**, not
recreated permits. The new child may not adopt an existing uncommitted claim or
mutate a foreign owner's authority; its refused call is not trusted denial IPC.
No process fixture, multiprocessing, guardian, full suite, VM, SSH/RHSM, native
tool, installation or environment change ran. Focused independent review/security
approval and tester-owned process verification remain pending.

### Four-blocker focused correction

Against frozen staged tree `36b43fd7b6aba99bba4f9104b462d399625d2831`
(staged SHA-256 `8dba82224fe7838ce89b91f7ddf90bfa6a06b619964a65df9f9b36dbd5e81ff2`),
the final corrected source passed **35 cheap pure tests in 27.656s**. These
selectors are deliberately reverified because they cover the changed authority,
publication, FD and never-created paths; this is not a full-suite or process pass.
The exact command was:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" .venv/ansible-current/bin/python -B -m unittest -v \
  test_isolated_lifecycle_claim_authority.SharedAuthorityTests \
  test_isolated_lifecycle_claim_authority.AllocatorFdTests \
  test_isolated_lifecycle_native_retention.BoundNativeRetentionTests \
  test_isolated_lifecycle_native_boundary \
  test_isolated_allocator_compat.ComponentTests.test_reserve_real_claim_lease_workspace_and_v1_disjoint_then_positive_commit \
  test_isolated_allocator_compat.ComponentTests.test_missing_commit_after_cleaned_head_retains_then_original_owner_finalization \
  test_isolated_allocator_compat.ComponentTests.test_claim_durable_before_workspace_failure_and_not_rolled_back \
  test_isolated_allocator_compat.ComponentTests.test_synthetic_ordinary_public_result_sequence_preserves_failure_and_releases \
  test_isolated_allocator_compat.ComponentTests.test_synthetic_ordinary_closure_without_immutable_result_retains_before_retirement \
  test_isolated_lifecycle_review_fixes.DescriptorReviewTests \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_v1_authority_contention_policy_is_blocking_and_v2_is_nonblocking \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_authority_root_and_original_allocator_inode_are_bound
```

| Blocker | Final-source pure regression evidence |
|---|---|
| Tri-state resolution | Queued refusal plus final-fsync and resync failure stays UNCERTAIN, never DENIED/fenced; complete-present recognition read/resync errors stay uncertain; later unchanged-proof resync completes. Proven incomplete pending publication still permits denial, and existing denial is irreversible. |
| Inherited ALLOC descriptors | Child-hook simulation closes only tracked component FDs, performs no flock/unlock, invalidates scope lifetime, and leaves a reused FD number and unrelated sentinel open on scope unwind. Bounded descriptor and original-lock/V1 blocking-policy checks remain. |
| Premature public completion | Final-fsync callback observes complete bytes only through the internal verifier; public availability is false and direct finalize refuses. Forced barrier/resync failure does not release; later successful acknowledgment and independent completed reads still work. |
| Never-created allocator | Grant without reserve and fixed preclaim refusal settle without a lease/workspace, preserve honest outcome and support repeated finalization. Missing-after-created is retained, not reclassified unused. |

Static commands for the **six changed Python files**:

```bash
.venv/ansible-current/bin/ruff check --isolated --select E9,F \
  scripts/isolated_runs/lifecycle_{claim_authority,kvm,lease_commit,reservations}.py \
  tests/test_isolated_lifecycle_{claim_authority,peer_processes}.py
.venv/ansible-current/bin/ruff format --check --isolated \
  scripts/isolated_runs/lifecycle_{claim_authority,kvm,lease_commit,reservations}.py \
  tests/test_isolated_lifecycle_{claim_authority,peer_processes}.py
git diff --check
git diff --cached --check
env -u GITLEAKS_CONFIG -u GITLEAKS_CONFIG_TOML gitleaks git --staged --redact --no-banner
sha256sum versions.yml environments/*/requirements.txt
```

The same exact packet AST/current-compile, regular-0644 and local-data pattern
audit shown above is used; source closure remains 46 Python / 49 task files.
Final static results: Ruff E9/F passed; all six changed Python files passed
format checking; all 46 Python files passed 3.9-grammar AST/current compilation;
all 49 task files were regular `0644` with no local-data pattern candidates.
Both diff checks passed, and the staged Gitleaks scan reported **no leaks found**.
No native guard or worker-closure/result proof is weakened. Protected dependency
hashes remain the four values recorded above.

**Six process selectors AUTHORED, UNRUN:** the four `PeerProcessTests` selectors,
`OriginalOwnerProcesses.test_fork_and_fresh_process_cannot_recover_uncommitted_original_permit`,
and the new
`ForkAllocatorFdTests.test_forked_child_cannot_keep_or_unlock_parent_allocator_lock`.
The latter keeps a forked child alive while an independent contender verifies
that the original lock inode stays locked until the parent releases it, then
becomes acquirable without child exit. All owned children have bounded cleanup
registered before start. Developers did **not** run fork, multiprocessing,
guardians, full suites, native tools, VM, SSH/RHSM, installs or environment changes.
Focused reviewer/security gates and tester-owned process execution remain pending.

### Factory exclusive-creation FD correction

The final remaining factory-FD correction is scoped against tree
`24707f63c27767e0a4bbd4950f531f29a776a197` / staged SHA-256
`9e73ca692154a4eb0e7ee4b37c1da0ae7be223af3ec71b07c42a11d003058091`.
It does not change the already reviewed tri-state, terminal public veto,
never-created proof or constructor/join/gate lifetime contracts. The original
factory `O_CREAT|O_EXCL|O_WRONLY|O_CLOEXEC|O_NOFOLLOW` open is now registered
through the same fork-safe lifetime, without a second open/adoption or acquired
lock replacement. Child handling remains close-only, never `LOCK_UN`.

**Final affected pure verification: 7 tests passed in 0.505s.** The previous
35-test run is historical evidence for the preceding correction, not a repeat
on this source. Exact minimal affected command:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" .venv/ansible-current/bin/python -B -m unittest -v \
  test_isolated_lifecycle_claim_authority.AllocatorFdTests \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_factory_holds_common_lock_before_first_authority_publication \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_factory_raced_v1_entry_retains_partial_root_not_repaired \
  test_isolated_allocator_compat.AllocatorCompatibilityTests.test_existing_legacy_stays_unenrolled_and_factory_refuses \
  test_isolated_lifecycle_review_fixes.DescriptorReviewTests
```

Pure instrumentation verifies the exact exclusive open flags/mode, registration
of the same FD across both factory publications, a single flock on that FD,
and lifetime cleanup on success and exceptions after genesis/HEAD publication.
Synthetic child-hook/FD-reuse coverage verifies invalidation, no unlock, no
stale close on factory unwind, and no subsequent HEAD publication in that child
scope. Existing factory lock-before-publication, V1 race, existing-root refusal
and bounded-descriptor controls remain asserted.

Static commands for the **four affected Python files**:

```bash
.venv/ansible-current/bin/ruff check --isolated --select E9,F \
  scripts/isolated_runs/lifecycle_{claim_authority,reservations}.py \
  tests/test_isolated_lifecycle_{claim_authority,peer_processes}.py
.venv/ansible-current/bin/ruff format --check --isolated \
  scripts/isolated_runs/lifecycle_{claim_authority,reservations}.py \
  tests/test_isolated_lifecycle_{claim_authority,peer_processes}.py
git diff --check
git diff --cached --check
env -u GITLEAKS_CONFIG -u GITLEAKS_CONFIG_TOML gitleaks git --staged --redact --no-banner
sha256sum versions.yml environments/*/requirements.txt
```

The exact packet AST/current-compile, regular-0644 and local-data pattern audit
above applies unchanged: 46 Python / 49 task files, with no new source file.
Results: Ruff E9/F and four-file format checks passed; all 46 Python files
passed AST/current compile; all 49 task files passed regular-0644/local-data
checks. Both diff checks passed; staged Gitleaks found no leaks. The four
protected dependency hashes remained unchanged.

The same **six process selectors remain AUTHORED, UNRUN**, all in
`test_isolated_lifecycle_peer_processes`:

- `PeerProcessTests.test_retained_v2_claim_does_not_require_global_idle_for_v1_peers`
- `PeerProcessTests.test_v1_is_a_kernel_waiter_during_pending_v2_head_then_progresses_once`
- `PeerProcessTests.test_retained_lease_directories_exceed_reduced_descriptor_limit`
- `PeerProcessTests.test_real_fifo_readers_refuse_in_bounded_independent_process`
- `OriginalOwnerProcesses.test_fork_and_fresh_process_cannot_recover_uncommitted_original_permit`
- `ForkAllocatorFdTests.test_forked_child_cannot_keep_or_unlock_parent_allocator_lock`

The last selector now has **existing-lock and factory-held subtests**, not an
additional process-test method. At completed HEAD publication but before factory
return, the factory subtest forks the surviving child and positively verifies an
independent contender is busy. After the parent returns/releases, an independent
contender must acquire that same original lock inode while the child remains
alive. Events and actual lock outcomes, not elapsed timing alone, are evidence;
cleanup is registered before every child start. No process/fork, full-suite,
native, VM, SSH/RHSM, install or environment execution was performed by developers.
Focused reviewer/Linux verification of this gap and security review of the full
new claim-fix delta remain pending; this evidence does not substitute for them.

### Initial-publication capability revocation correction

This focused security correction uses frozen tree
`47052ada07499642f08920a6d5a1605361b483f8` / staged SHA-256
`0b5e42d3bf0397211dae3a511f8cb35919542e35cda83c9af103cb8b812b8499`
as its baseline. **Final source: 9 targeted pure tests passed in 13.003s**.
The exact command was:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" .venv/ansible-current/bin/python -B -m unittest -v \
  test_isolated_lifecycle_claim_authority.InitialPublicationRevocationTests \
  test_isolated_lifecycle_claim_authority.SharedAuthorityTests.test_ambiguous_claim_head_and_binding_failures_never_retry \
  test_isolated_lifecycle_claim_authority.SharedAuthorityTests.test_preconstructed_peers_and_later_peer_share_denial_before_first_write \
  test_isolated_lifecycle_claim_authority.SharedAuthorityTests.test_queued_refusal_barrier_and_resync_failure_are_unknown_not_denied \
  test_isolated_lifecycle_claim_authority.SharedAuthorityTests.test_complete_present_recognition_read_or_resync_error_never_denies \
  test_isolated_lifecycle_claim_authority.SharedAuthorityTests.test_never_created_after_grant_or_preclaim_refusal_and_repeated_finalize \
  test_isolated_lifecycle_claim_authority.SharedAuthorityTests.test_completed_commit_readable_without_owner_and_late_denial_is_inert \
  test_isolated_lifecycle_native_retention.BoundNativeRetentionTests.test_all_bound_entries_before_claim_refuse_without_mutation_or_poison \
  test_isolated_allocator_compat.ComponentTests.test_reserve_real_claim_lease_workspace_and_v1_disjoint_then_positive_commit
```

The new regression has three subtests: durable pending claim, immutable claim
before HEAD, and real immutable claim + HEAD before binding. In each, B's native
entry is invoked reentrantly and its refusal is **caught**; the callback returns
normally so A really attempts to resume publication/binding. UNKNOWN revokes
the initial pending token, but stays UNCERTAIN (no forced denial/fence).
Checkpoints and bind cannot promote that interrupted operation to CLAIMED.
No workspace, lease generation, positive settlement or commit is exposed;
A/B/preconstructed C and later C cannot retry. A fresh registry cannot adopt
the complete claim or partial authority, and file inventories remain unchanged
through attempted settlement/reconstruction. Native guards and tool traps stay
enabled. No fake live permit or serialized-token reconstruction is used.

The live pending token, not UNCERTAIN state alone, distinguishes uninterrupted
initial publication from external uncertainty. A single shared transition now
revokes that token at all external uncertainty sites, while preserving DENIED
irreversibility and the distinct original-owner terminal acknowledgment path.
Affected selectors reverify normal reservation, nonmutating preclaim refusal,
never-created settlement, UNKNOWN terminal failures/resync and independently
readable completed evidence. Prior broader counts are not rerun qualification.

Static commands for the **four affected Python files**:

```bash
.venv/ansible-current/bin/ruff check --isolated --select E9,F \
  scripts/isolated_runs/lifecycle_{claim_authority,kvm,lease_commit}.py \
  tests/test_isolated_lifecycle_claim_authority.py
.venv/ansible-current/bin/ruff format --check --isolated \
  scripts/isolated_runs/lifecycle_{claim_authority,kvm,lease_commit}.py \
  tests/test_isolated_lifecycle_claim_authority.py
git diff --check
git diff --cached --check
env -u GITLEAKS_CONFIG -u GITLEAKS_CONFIG_TOML gitleaks git --staged --redact --no-banner
sha256sum versions.yml environments/*/requirements.txt
```

The exact packet AST/current-compile, regular-0644 and local-data pattern audit
above is unchanged (46 Python / 49 task files; no new file).
Final static results: Ruff E9/F and four-file format checks passed; all 46
Python files passed AST/current compilation; all 49 task files passed
regular-0644/local-data checks. Both diff checks passed, staged Gitleaks found
no leaks, and all four protected dependency hashes remained unchanged.

At this developer cutpoint, the six process selectors were unchanged,
**AUTHORED AND UNRUN**, including the existing/factory subtests of the child-alive
allocator test. Pure registry-loss checks covered this finding without adding
or executing a process fixture. No actual fork/multiprocessing, full suite,
native/runtime activation, VM, SSH/RHSM, installation or environment change ran
in that developer check. Subsequent code/security review and scoped tester
acceptance are recorded in the latest summary above; that does not alter this
historical execution boundary.

## Opt-in RHSM bootstrap (unit/static qualification only)

The new [RHSM contract](docs/rhsm-bootstrap.md) is not native runtime
qualification. `tests/test_isolated_rhsm.py` uses private dummy canaries and
mocked native/SSH/RHSM/network boundaries. It covers finite environment guards,
private FD-based provider validation, duplicate keys, permissions/links,
redaction, pinned guest bindings, D-Bus options/stop for EL9 versus EL10,
content scope, foreign identities, uncertain acknowledgement reconciliation,
sealed failure and authoritative cleanup/pending retention.
Run only the focused unit module in an existing approved environment:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  python -m unittest discover -s tests -p 'test_isolated_rhsm*.py' -v
```

The focused set also includes actual private-filesystem temp-placement tests
(`test_isolated_rhsm_temp.py`) and cheap in-process assembly tests
(`test_isolated_rhsm_integration.py`). The latter exercise real
`context.main`/resolution, direct spawn gate and worker dispatch, supervised
admission/session policy, registration intent/ledger writes and authoritative
guest/network cleanup. Only the installed configuration bridge, native
process/session observations, SSH responses and libvirt/kernel commands are
simulated; private Store/Storage files, locks, pipe I/O and cleanup are real.
They prove no new RHSM allocation, alias rejection before parser/persistence,
sealed failure/Stop behavior, exact consumer cleanup after disable, and
pending metadata surviving both direct and supervised guest deletion.
Synthetic command diagnostics cover every allowlisted command/failure pair,
both timeout paths, subprocess reaping, unchanged successful output, and private
exception/output/URL sentinels. Pipe-based controller tests retain each new code
and legacy `guest-command`, while rejecting credential-bearing invented reasons.
Direct and supervised assembly tests verify manifest-to-CLI propagation,
cleanup after content failure, and pending unregister diagnostics after VM
deletion. These tests do not identify the cause of earlier native failures.
`test_isolated_rhsm_repos.py` adds synthetic exact upstream repository reports,
unknown/conflicting text, unrequested IDs, partial multi-enable success,
zero-exit nonclassification, private canaries in both streams, simultaneously
ready stream events, combined 64-KiB boundaries, deadline and reaping checks.
The controller's independent exact vocabulary retains all 19 legacy and 28
command-failure reasons and adds only two repos-enable reports; invented
entitlement reasons are rejected. Both new reports also pass through sealed
manifest/CLI assembly tests with authoritative cleanup preserved.
Private-filesystem provider cases also prove canonical excluded paths and their
Linux `//...` / `..` aliases refuse before any file open, while a valid provider
outside the exclusion still works. Host-private-key placement applies the same
alias refusal before key generation.
`test_isolated_rhsm_preflight.py` tests the standalone, fixed-response metadata
probe with actual private files/directories and traps forbidding credential
contents, writes, Store initialization/allocation, resolver/config bridge,
subprocesses and sockets. It covers passwd-home versus `$HOME`, non-Git helper
containment, canonical exclusion aliases, prospective missing suffixes,
inaccessible/loop/dangling cases, unsafe existing metadata, FIFOs/symlinks,
real/effective UID mismatch, and malformed-argument/error redaction. OS NSS is
mocked; these tests do not claim that a deployment's configured NSS is offline.
They do **not** qualify actual OS ancestry, SSH cryptographic host verification,
libvirt/image operations, remote D-Bus/CDN behavior, guest logs or signal
termination. Reuse unchanged previously passing admission/lifecycle closures;
do not rerun the full suite merely for this scoped correction.

Separately authorized tester runtime must cover image-backed genuine RHEL 9/10,
actual pinned SSH host-key mismatch rejection, prerequisite failures,
registration/idempotence, package visibility, cooperative Stop and direct
destroy, lost acknowledgement/unreachable cleanup, and private canary absence
across process arguments/environments, configuration, manifests, diagnostics
and logs. No real credentials, registration, VM creation or resource-heavy
tests are authorized by unit/static implementation review.

## Bounded V1 cooperative-stop gate observation

Only the create checkpoint reader may discard an otherwise private regular
gate descriptor whose link count has become zero during atomic closure. It
opens at most one different, currently named replacement, requiring the same
run generation, strict metadata, stable named/descriptor identity, and a
**closed** state. It never uses the unlinked contents or accepts a replacement
open gate. The strict authorization/cleanup gate reader and lock order are
unchanged; no new settlement or cleanup authority is introduced.

`test_isolated_checkpoint_gate` uses private real files and a module-local OS
proxy to force this interleaving, including FIFO, hardlink, mode, generation,
open-replacement and second-replacement refusal. Positive ownership/mode/link
observations are real. Foreign-UID and contradictory same-inode negative
observations are explicitly synthetic (no global OS or UID patch).
`test_isolated_create_stop` also exercises the actual CLI stopped-create seal
through this production checkpoint and verifies subsequent admission refusal.
These are focused regressions, not native backend or general interruption-safe
cleanup qualification. Prior uncaptured failures are not retroactively
attributed to this interleaving.

Use the existing pinned controller's Python with this checkout's `scripts`
and `tests` on `PYTHONPATH`, without activating or installing the checkout:

```bash
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode \
  PYTHONPATH="$PWD/scripts:$PWD/tests" /path/to/approved/controller/bin/python \
  -m unittest -v test_isolated_checkpoint_gate test_isolated_create_stop \
  test_isolated_admission test_isolated_cooperative_stop
```

## Cache-owned private-overlay power checks

### Native campaign 394 regression and correction boundary

The 2026-12-02 native campaign exposed a helper regression in the pending
cache-power patch: `kvm-rocky9-hard-patroni-failure` on `ansible-current`
failed its first `guest-stop` with `Cache-owned control base binding changed`
(`selected_domain`, selected guest index 0). This was the helper's incorrect
source-shape assumption, not incorrect user bindings. The original normalized
auto/ISO platform has `install_source` and `_base_binding`, **not** `image_path`;
the backend adds the latter only to its local provisioning copy. The original
unit fixture invented that field and missed the native shape. The pre-correction
pending `guest_control.py` SHA-256 was
`be4745e28955863e58a33995dd0534cf77afbde8a21cb9aa0b608e4672fcf0ea`.

The attempted subsequent start was refused by the incomplete-mutation barrier.
This failure does not establish VM absence, authorize recovery, or justify
retroactive intent completion or frozen-source changes. The campaign's retained
resources were subsequently removed through separate administrator cleanup
(three VMs and their network), with an operator admission waiver. That was not
ordinary successful supervisor cleanup: its original unsealed intent remains
unchanged. This correction was not applied to its frozen execution snapshot.

The same campaign's `kvm-rocky9-etcd-tls-member` cells on `ansible-current`
and `ansible-next` passed their native sequences. Those are scoped TLS results,
not hard-power qualification. The other fifteen campaign cells are reported
`NOT_RUN`, not passes. The previously reported 956-test aggregate pass and
static review were insufficient to catch this native helper regression.

The corrected fixtures now use real `validate_platforms(..., cache_mode="auto")`
output without adding `image_path`. A synthetic published cache and the real
warm `Backend.cached_platform` conversion prove that the original stays
unchanged while the provisioning copy gets the verified image. Power authority
comes from the canonical base returned by `verify_bound_image`, with label
advancement disabled, not from trusting a guest-provided path. Explicit-image
paths remain exact; contradictory source kinds and substituted bindings,
paths, inodes or formats refuse before RPC.

Campaign 394 remains a **native failure**. The corrected helper was qualified
on fresh generations as described below, not by relabelling that failed run.
The exact historical caller/provenance of campaign 386's earlier image-chain
failure remains unproved; this change does not retrospectively attribute its
phase or cause. That older quarantined generation was not touched.

### Final corrected-source qualification — 2026-12-02

Focused implementation review and security gates passed. The tester's approved
`ansible-current` aggregate passed with **961 tests, two explicit opt-in skips,
zero failures/errors**, and exit status 0. Unit-test discovery took 27.155s;
the complete validation command took 106.23s elapsed. Versions were Python
3.12.16, ansible-core 2.20.8 and Molecule 26.8.0. Both skips required the explicit
installed-controller opt-in; they are not reported as executed passes.
The reproducible command from the repository root was:

```bash
source .venv/ansible-current/bin/activate
umask 022
PYTHONDONTWRITEBYTECODE=1 TMPDIR=/tmp/opencode timeout --signal=TERM --kill-after=15s 600s \
  env -u IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10 \
      -u IDARSI_TEST_KVM_INSTALL_SOURCE_FEDORA44 \
      -u IDARSI_TEST_KVM_INSTALL_SOURCE_FEDORA45 make validate
```

Qualification assessed base commit
`56ba796e33a647ad8676365ed5196257a628ffd6` plus the six-file pending helper
change, whose pre-documentation-update diff SHA-256 was
`d5612aecacf0abeef9151fca641250cd044fe1be590d033f4bcfa41e6843a418`.
The corrected `scripts/isolated_runs/guest_control.py` SHA-256 was
`eb01cf0131cf32298828021d29448ab368eedbee19de19fe6f684599bd6d7941`.
The final qualification record confirmed source files unchanged. This
documentation-only result update changes the assessed diff's documentation,
not any of the four implementation/test files; the digest is not a claim
about a subsequent clean commit or rewritten frozen execution profile.

Fresh native `kvm-rocky9-hard-patroni-failure` campaigns **395**
(`ansible-current`) and **396** (`ansible-next`, ansible-core 2.21.3) passed
with the corrected helper, before the later PostgreSQL role identity changes.
Campaign **406** repeated the hard-power scenario successfully against the
final PostgreSQL role source on `ansible-current`. These runs exercised
owned abrupt stop/start of the same domain UUID, failover, rejoin and SQL
continuity, followed by authoritative ordinary cleanup.

The final six-cell PostgreSQL consumer series completed **6/6 passed**:

| Campaigns | Scenario | Approved lanes |
|---|---|---|
| 401, 402 | `kvm-rocky9-patroni-membership` | current, next |
| 403, 404 | `kvm-rocky9-patroni-failover` | current, next |
| 405 | `kvm-rocky9-etcd-tls-member` | current |
| 406 | `kvm-rocky9-hard-patroni-failure` | current |

All six recorded successful verification, zero-change host idempotence,
confirmed persistence and cleanup state `cleaned`. Final qualification recorded
admission unblocked with zero admission operations and the native series
complete. These observations qualify the new eligible cache-owned power guard
and these consumer scenarios, not a full OS/controller matrix, RHEL/Fedora
source assets, other protocols or new recovery authority.

A retained lease or reservation indicates unresolved lifecycle/cleanup state,
not necessarily an active job. Determine that state through supported,
ownership-aware procedures; absence of a worker alone does not prove VM or
network absence. This helper adds no blanket force-release, retroactive seal,
adoption or cancellation-barrier mechanism.

### Focused checks

With the existing approved `.venv/ansible-current` controller:

```bash
TMPDIR=/tmp/opencode .venv/ansible-current/bin/python -B -m unittest discover -s tests -p 'test_isolated_cache_power.py' -v
```

These are private synthetic fixtures and mocked RPCs, not native KVM evidence.
The regression first forces the old strict pending-source path and observes a
refusal from an unrelated missing historical source, then proves eligible
cache-owned stop/start without resolving that source or changing its manifest
bytes. Recorded path/inode collisions after a stale member still refuse.
Selected chain drift, missing/contradictory publication, hardlinks, substituted
overlays, generation/instance/binding drift, foreign explicit references and
unsupported graphs refuse before the power RPC. Real cache fixtures exercise
mutable images, fingerprint drift, wrong labels and non-standalone bases;
verification delegates with label advancement disabled and no label repair.
Legacy/import/copied protocols do not gain the cache-only policy. Existing
legacy stale-chain, copied-image, cleanup and deletion tests remain unchanged.

Finite refusal context is tested without disclosing synthetic private path or
exception payloads. Timeout/postcheck and intent-sealing coverage remains in
`test_isolated_guest_control.py`. No test in this change authorizes old-resource
adoption, quarantine cleanup or historical source-profile hash refresh.
The review/security, aggregate and fresh native results above are separate
from these developer-focused synthetic checks. No old generation is
reclassified as new eligible ownership.

## Portable operator settlement fixtures

`tests/test_isolated_operator_tail.py` uses `tempfile.TemporaryDirectory()`:
the existing configured `TMPDIR` (or Python's platform default) selects the
parent, without requiring a workstation-specific directory. Its regression
records the real fixture allocation and checks the default call and private
0700 ownership; the original settlement/security checks are unchanged.
No shared temporary directory is removed or renamed.

With the existing approved controller activated:

```bash
python -B -m unittest discover -s tests -p 'test_isolated_operator_tail.py' -v
```

These are synthetic, backend-free checks, not native settlement qualification.

## Controller collection provisioning

`tests/test_setup_venv_collections.py` runs only a copied installer with
disposable Python/venv/pip/Galaxy stubs. Matching collections in a fixture HOME
must not satisfy the required venv-local destination: setup forces the pinned
requirements into that destination and checks both resulting manifest versions.
Missing/wrong manifests and Galaxy failures prevent an installer success report.
No real environment or dependency is installed or repaired by these tests.

```bash
python -B -m unittest discover -s tests -p 'test_setup_venv_collections.py' -v
bash tests/test-setup-venv-refresh.sh
```

## Consolidated helper history and config-response protocol

The response-isolation portion of commit
`7fc510d05cfce04e6dc60d70285e8ed9eee725e5` was backported explicitly for the
managed-cache work. History-only integration of the older config-bridge and
native-guest branches preserves their commits without replacing current guest,
startup, diagnostics, ownership or cache implementations. The only selected
runtime addition is numeric JSON parser context: category (`empty` or
`malformed`), character count, zero-based position and one-based line/column.
Messages never include raw responses or decoder exception text. Empty,
warning-prefixed, trailing, BOM and ANSI responses still fail without salvage.
The existing CLI error boundary suppresses response tracebacks.

Legacy retained-tail operations remain history only, not supported commands,
modules or profiles. Current strict absence checks, managed ownership and startup
receipts are unchanged; integration grants no historical evidence or cleanup
authority and refreshes no frozen source-profile hashes.

Dependency imports/configuration/shutdown keep
ordinary stdout/stderr on a sink; only one fully serialized response uses the
private non-inheritable descriptor. Parent imports and existing-only dispatch
retain their separate behavior, including Run ID framing. Protocol tests retain
their umask-restoration guard.

```bash
python -B -m unittest discover -s tests -p 'test_isolated_config_stdout.py' -v
python -B -m unittest discover -s tests -p 'test_isolated_config_protocol.py' -v
python -B -m unittest discover -s tests -p 'test_isolated_parser_portability.py' -v
```

Use the existing approved `.venv/ansible-current` environment; these focused
checks install nothing. Aggregate and native qualification belong to the tester;
the historical acceptance sections below are not new consolidation evidence.

Tester-reported consolidation validation on 2026-11-29:

```bash
source .venv/ansible-current/bin/activate
umask 022
make validate
```

**PASS: 937 tests in 26.489 seconds, zero failures/errors, two expected skips.**
The tested source was baseline
`b5fbf685bd15662f1f67ad7eea35df08a3d78527` plus the four pending task files
(`TESTING.md`, `docs/isolated-test-runs.md`, `scripts/isolated_runs/cli.py`,
`tests/test_isolated_config_protocol.py`), before this documentation-only result
update. The pending history-only merge retained both older branch tips; this is
not evidence for a clean final merge commit. Runtime code and test bytes are
unchanged by the result update. This aggregate does not qualify full Molecule,
native VM execution, GUI behavior or consumer pin updates.

The synthetic protocol matrix covers buffered/unbuffered streams, color,
Python/OS writes, child output, stream replacement, atexit chatter, serialization
failure, broken pipes and descriptor non-inheritance. It installs nothing and
starts no backend. The observed aggregate malformed-JSON response was not
preserved, so its exact payload/cause is not claimed proven. These regressions
establish and fix a framing vulnerability, not a retrospective payload diagnosis.
Failed-create producing-source profiles still authenticate the original frozen
bytes; this backport neither refreshes their hashes nor executes their snapshots.

## Read-only libvirt network inventory races

With the approved existing controller activated:

```bash
TMPDIR=/tmp/opencode python -B -m unittest discover -s tests -p 'test_isolated_network_inventory.py' -q
TMPDIR=/tmp/opencode python -B -m unittest discover -s tests -p 'test_isolated_network.py' -q
TMPDIR=/tmp/opencode python -B -m unittest discover -s tests -p 'test_isolated_recovery_security.py' -q
```

Synthetic list/dump interleavings cover a peer deletion between UUID listing and
definition read, exact structured C-locale not-found plus independent absence
confirmation, whole-pass discard/restart, additions/deletions across A/B and finite
churn/deadline exhaustion before any run UUID/manifest is published. Negative
cases retain fatal authentication, connection, timeout, missing-tool, unrelated/
localized/wrong-UUID errors, failed confirmations and malformed UUID/XML identity/
addressing. Every retry remains endpoint-bound; inherited client environment,
per-subprocess remaining-time caps and nested binding-probe deadlines are checked.
Two synthetic managed reservations remain disjoint under the existing allocator
lock. No backend, VM, actual admission, source image or host settings are touched.

The restricted-runner fixture keeps its existing authenticated argv-only grammar:
one complete A/dump/B pass, opaque errors and set churn fatal, no added retry or
claimed internal timeout resizing. Its ordinary mock XML gains the required name
and final set observation; frozen recovery source hashes are not refreshed.
See the [discovery contract and limits](docs/isolated-test-runs.md#prerequisites-and-scope).

The reported native campaign 375 failed before allocation when a listed network
disappeared while peer campaign 376 completed cleanup. These deterministic
fixtures target that list/dump race; they are not a new native qualification or
proof of atomic host inventory. These discovery checks grant no startup receipt or
authority over the existing NULL TUI reservation/admission. Any release still requires
separate supported authority; no automatic stderr parsing/adoption is added.

## Prospective startup request receipts v1

```bash
TMPDIR=/tmp/opencode python -B -m unittest discover -s tests -p 'test_isolated_startup_requests.py' -q
```

Disposable private stores and synthetic failures exercise the outer wrapper before
decorated validation, precommit source/discovery refusal, marker-before-publication
ordering, mkdir/file-fsync/replace/directory-fsync/manifest uncertainty, exact
generation recovery after a lost allocated update, and no false no-allocation
after any commit-marker attempt. Terminal inspection requires the matching
post-directory-fsync receipt and fresh exact-generation absence. Replay, unsafe
file/parent modes, foreign ownership, symlinks/hardlinks, duplicate/nonfinite or
oversized JSON, binding/manifest mismatch and contradictory terminal state refuse.
Read-only inspection takes no locks and creates/repairs nothing. Event-driven
concurrent reads can see old complete pending snapshots or the exact generation;
separate nonce entry locks coexist, while reservations use the existing allocator.
The stable lock descriptor is noninheritable, including a tiny Python child check.

The cross-repository API fixture is
[`tests/fixtures/startup_requests_v1.json`](tests/fixtures/startup_requests_v1.json).
It freezes request/inspection schemas and all three outcomes. In particular,
pending has `generation_absent:false`, including a stopped helper; no process-death
or adjacent-generation inference is accepted. The capability and legacy no-nonce
dispatch/first Run ID line are covered. Existing manifest schemas/cleanup ownership
and frozen recovery source profiles are not upgraded.

These unit fixtures alone are not native supervisor/TUI admission-release
qualification. The previous 828-test Root A result predates this opt-in feature;
do not reuse it as Root B evidence. Later tester-owned qualification is recorded
[below](#combined-discovery-startup-and-debug-qualification).

## Non-authoritative startup trace checks

```bash
TMPDIR=/tmp/opencode python -B -m unittest discover -s tests -p 'test_isolated_startup_trace.py' -q
```

Temporary private stores and synthetic inventory interleavings cover the exact
debug schema/facts, 32-event ring and immutable first failure, UTF-8 byte budgets,
producer code-object hashing/caching without disk/Git attestation, read-only manual
inspection, strict corrupt/nonfinite/oversized data refusal, unsafe files and
request correlation. Injected trace/persistence faults leave the original result
and authoritative startup receipt unchanged. Successful retries remain nonfailure
events; command/schema/deadline/attempt-limit failures retain finite classifications.
The Root A network inventory and Root B receipt tests remain independent authority
regressions; their six-case API fixture is unchanged. No old frozen profile hash
is refreshed. Later aggregate and native evidence is bounded as recorded below;
the diagnostic itself grants no cleanup or admission authority.
See the [non-authority contract](docs/isolated-test-runs.md#non-authoritative-startup-debug-v1).

## Combined discovery, startup and debug qualification

Tester-reported shared aggregate: **885 tests, PASS, two expected skips**.
This supersedes the earlier failing 883-test aggregate; it is not a developer
rerun. The qualified shared source was base
`bda2bc4eba3c71f195370489dc99ce50329ef1b8` **plus the pending Root A+B+debug
changes**, not clean HEAD or a subsequently committed tree. The TUI source was
base `90c16c5` **plus pending changes**; these results are not clean-HEAD claims.

Native canonical-role campaigns 377 (PostgreSQL/Patroni, Next) and 378 (firewall
states, Minimum) passed, followed by exactly one authorized confirmation pair,
380 and 381 respectively. All four completed sealed create/destroy cleanup:
zero workers, no remaining campaign domains, networks or writable overlays, and
zero pending cleanup. Fresh admission was empty (`operations:{}`, `blocked:false`).
The original role images, configurations, bindings, security/hash settings and
unrelated manifests/source bytes were unchanged. PostgreSQL remained at `f7a244e`;
the firewall role's pre-existing user-dirty changes were preserved.

Negative campaign 379 used a disposable private fixture and failed canonical
validation before allocation: phase `walk`, depth 2, field `mode`. The expected
supervisor result was exit 1 / FAIL; policy exit 3 was preserved. Its fresh exact
nonce had a terminal witness and `generation_absent:true`; real-EOF inspection
settled and automatically removed only its own operation, without force. It
created no generation/backend resources and changed no manifest.
`cleanup_confirmed:false` was correct: **no allocation is not cleaned**.
Separately, the pre-existing NULL reservation was handled before the pair only
through the supported, explicitly approved force path; its risk receipt remains
private. This is not automatic historical-reservation settlement authority.

Actual diagnostic CLI inspection preserved the first failure, and the producer
function hashes matched the loaded code objects. All status sources completed,
with reported maximum latency **11.71 ms**. Cross-repository TUI evidence is
headless: the prior 745-test/seven-skip result was superseded for affected paths by
266 tests plus one additional test, all seven previously covered fixtures,
two OS-pipe tests and six cross-repository tests passing. These are separate
results, **not an arithmetically combined full-suite count**.

Qualification limits:

- Simultaneous running of both actual test VMs is **not proven**, despite 142
  observations, two pairs and supervisor overlap. Firewall guest activity was
  earlier and PostgreSQL guest activity later; no third pair was run.
  Read-only timing analysis established asymmetric pre-guest readiness, not a
  diagnosed global VM-lifetime mutex. PostgreSQL had collection downloads,
  initial destroy/syntax checks and base-image hashing, copied-image verification
  and offline customization before VM creation. The exact split among hashing,
  customization and lock wait was not captured; do not attribute the whole gap
  to any one step or claim parallel guest execution was fixed.
- Native inventory observed only attempt 1. Churn/retry branches are proven by
  synthetic tests, not natively exercised by these campaigns.
- The firewall states lifecycle's idempotence action passed but skipped
  destructive transitions; this is **not whole-role idempotence**. PostgreSQL's
  actual second run reported `changed=0`.
- Headless execution is **not an actual GUI visual test**.

## Optional Molecule action/invocation progress bridge

```bash
TMPDIR=/tmp/opencode python -B -m unittest discover -s tests -p 'test_isolated_progress_bridge.py' -q
```

These cheap tests use mock Molecule calls and the installed Ansible config API
against disposable configuration fixtures. They cover the frozen
[`progress_context_v1.json`](tests/fixtures/progress_context_v1.json) registry
vectors, strict bounded JSON, private channel safety, parent-assigned slots,
repeated/skipped action occurrences, multiple playbooks in one occurrence,
failure cleanup outside the normal plan, nested/concurrent-context refusal,
capacity exhaustion, environment/configuration preservation, and restoration
after diagnostic or execution exceptions. Both qualified Molecule API shapes
and ordinary fallback use synthetic modules. Real config-API checks cover fresh
effective `ANSIBLE_HOME`, templated default paths, INI/env precedence, custom
paths, modern tagged values, plain-value normalization and process-state
restoration. No installed Molecule CLI or Ansible execution/controller matrix is
run by these tests. Python 3.9 grammar checks
are not actual Minimum controller qualification.

The bridge is internal, optional, version-gated diagnostic instrumentation, not
a public cross-version Molecule hook or execution/cleanup authority. Default
managed argv stays exactly `molecule test --scenario-name SCENARIO`. The opt-in
entry is invoked by the approved controller's lexical `bin/python3`, not its
system-interpreter symlink target. Invalid opt-in or an unknown version/API shape
keeps ordinary **managed** execution, with unknown telemetry, never direct-mode
fallback. The existing journal/start gate, first Run ID and cleanup path remain.
Callback V1 still carries an empty phase and null whole-phase estimate; only the
parent correlates a slot to a registry occurrence.

### Source-qualified bridge results and limits

Tester-reported shared aggregate: **936 tests, zero failures/errors, two expected
opt-in skips, 27.945 seconds**. The focused bridge/config-API suite passed 51
tests; review and publication-security checks passed. These results supersede
the earlier bridge-only mock evidence, not the scope of historical role runs.
No developer rerun of the aggregate or controller gate was performed.

The tester's actual installed-controller Molecule gate passed:

| Lane | Python | ansible-core | Molecule |
|---|---|---|---|
| Minimum | 3.9.25 | 2.15.13 | 6.0.3 |
| Current | 3.12.16 | 2.20.8 | 26.8.0 |
| Next | 3.14.10 | 2.21.3 | 26.8.0 |

The producing shared source was `af3bf019b071146ef72c7a4d00d29c1c06df8e88`
**plus the seven pending bridge files**, not clean HEAD or a release pin.
Production/test bytes remained unchanged during qualification and this later
documentation-only finalization. Both repositories' gate-time source maps were
unchanged before/after; the separately edited TUI service wiring is not yet
finally qualified. No dependency installation was required.

Disposable unmanaged localhost fixtures exercised the real optional entry,
Molecule dispatch, Ansible execution, transport and dormant parent correlation.
The actual full sequence retained all twelve occurrences: dependency, cleanup,
destroy, syntax, create, prepare, converge, idempotence, side_effect, verify,
cleanup, destroy. Converge/idempotence correlated to 7/12 and 8/12 even when they
shared a playbook. Static completed-task counts were 7/5/1 for converge/
idempotence/verify. Dynamic includes worked; host/loop terminals did not cause
premature increments. Callback whole-phase totals stayed **unknown**, including
when only a loaded include prefix was observed; no fake exact total was added.

Effective config/default paths, legacy settings, stdout/notification callbacks,
verifier overrides and native migration precedence were preserved. Minimum's
modern-only and both-section configurations remain **unsupported**: ordinary
Molecule and the bridge both returned 1 before dispatch, not a bridge regression
or a successful compatibility case. Deliberate failure preserved native exits
(Minimum 1, Current/Next 2) and used null-ordinal out-of-scope cleanup.
Publication/import/lost-event and unsupported-context negatives remained unknown
without changing execution results. A Current-only two-invocation verifier case
aggregated distinct slots within one occurrence; bounded replays using recorded
identities rejected late old-phase replacement. This is not proof of a live
prior child publishing after exit.

**Remaining boundary:** these are finite local controller integration cases,
not full-role coverage, actual managed-supervisor start-gate/optional-entry
qualification, end-to-end TUI service activation, live history/admission
persistence, GUI visuals or VM/container acceptance. The actual managed
supervisor optional-entry check and final service-wiring tests remain
tester-owned. The earlier shared 885-test/native role evidence does not extend
those claims to this bridge.

Prospective source evidence must include `scripts/progress-molecule` and
`scripts/isolated_runs/progress_bridge.py`; current package-glob source capture
already includes the new module. No historical producing-source profile/hash
is refreshed, and this feature grants no old-generation adoption or release.
See the [bridge contract](docs/isolated-test-runs.md#optional-molecule-progress-context-v1).

## Managed ISO base-cache checks

With the existing approved current controller activated:

```bash
python -B -m unittest discover -s tests -p 'test_isolated_base_cache*.py' -v
bash tests/test-prepare-kvm-base-images.sh
```

These use disposable filesystem fixtures and mocked qemu/libvirt/guestfs
commands, never guests or host changes. They cover cold publication/warm reuse,
off/URL/tree selection, invalid/conflicting modes, full source mutation and
symlink refusal, invalid/external-data/backed qcow2 refusal, stable private
locks, concurrent no-replace publication and winner preservation on failure,
builder intent before allocation, no builder data disks, retirement before
success, and uncertain-build journal retention. Existing graph tests remain
the overlay source-dependency/ownership checks. Interrupted cache staging is
deliberately retained and no published-base GC is implemented.

Security fixtures additionally cover real umask-077 cold/warm publication,
mocked administrator preparation without privilege or host tools, exact-policy
idempotence/conflict refusal, metadata-only ctime changes versus mid-read
mutation, wrong UID/modes/type/MCS refusal, missing setup and incompatible
provenance, capability gating, source-only security XML in live/persistent
forms, print/patch/define/start ordering, and integrity after libguestfs
customization. SELinux xattr observations and native command boundaries are
mocked; actual labels are never changed by these tests.
Administrator authority regressions simulate root real/effective UIDs with a
publisher-owned storage parent, while requiring unchanged runtime refusal and
pre-policy rejection of foreign owners, writable parents and symlink/traversal
paths. Simulated chown never changes fixture or host ownership.
Explicit-image normalization retains its pre-cache journal shape. Guest-proof
regressions require unchanged read-only authority under auto/off and still
reject unexpected cache fields in the journal; comparisons are not filtered.
Source-authority regressions additionally require exact normalized-config
equality after ctime-only ISO/Kickstart metadata changes and successful builder
publication after an ISO metadata transition. Changed bytes (even with restored
mtime), inode replacement, mtime-only drift, symlink substitution and metadata
mutation during hashing still refuse. Older source-identity protocols are
explicitly incompatible, never refreshed into an existing generation.

Tester-owned acceptance targets separately exercise PostgreSQL with a local ISO:
cold build then full role lifecycle, warm reuse with no builder, `off` direct
install, concurrent same-recipe runs with distinct overlays, clean final owned
cleanup with peer/base preservation, cooperative cancellation and uncertainty.
Verify SELinux/libvirt traversal of the new managed namespace and compare ISO,
Kickstart and published-base fingerprints. Do not infer native cache acceptance
from historical image-import records below. Aggregate tests and native backend
operations are not developer checks.
Enforcing-SELinux cold/warm/concurrent acceptance additionally requires separately
authorized administrator preparation of the cache root. The bounded acceptance
below used prepared storage; this is not automatic installation/repair authority.
Verify `virt_content_t:s0`, exact publisher UID/0444, source-only relabel opt-outs
and unchanged base content/inode across customization, start, peer cleanup and
final cleanup. No automatic DAC ownership transitions are supported.

## Bounded managed-cache acceptance (2026-11-27)

This is a **tester-owned, source-qualified acceptance record**, not a release
qualification or a developer rerun. The helper source was based on
`637048aba1418f3e9ef9e7e51e98440d0310943f` plus uncommitted changes; PostgreSQL
source context was based on `bfe279176956a7e7a4978b390ef84fc68a5aea21` plus
uncommitted changes. Full producing source snapshots and exact fixture commands
are retained privately. Neither base commit alone identifies the tested bytes,
and a later documentation/commit ref does not retroactively become the producer.

The final private evidence manifest SHA-256 is:

```text
295c1aee67588fab94d81bea4fed210f4c983bfb15c88f5f462461f2e1ff7f05
```

Only this public summary/digest is recorded here: no private evidence, machine
identifiers, connection details or generated guest artifacts are copied into
the repository.

| Check | Recorded result and boundary |
| --- | --- |
| Final `make validate` | Passed: 658 tests, zero failures/errors, two skips, plus shell/dependency checks. This helper aggregate is not the full role/backend/platform suite. |
| Earlier cold local-ISO path | ISO → immutable base → COW guest; temporary builder retired; CREATE sealed. PostgreSQL prepare, converge, changed=0 idempotence and original verify passed. Its subsequent network cleanup failed: that earlier overall run remains a cleanup failure, not a retroactive end-to-end pass. |
| Earlier PostgreSQL warm consumer | Reused the published base without a builder; PostgreSQL prepare/converge/changed=0/original verify passed. Peer failure caused the coordination barrier timeout; one consumer's ordinary cleanup sealed successfully. This was not a successful paired acceptance. |
| Final bounded warm pair | Two concurrent supervised single-node Rocky 9 consumer fixtures exited 0, selected the existing same-recipe base and created no builders. These were bounded marker-writing fixtures, **not another full PostgreSQL lifecycle execution**. |
| Isolation and peer survival | Distinct domain identities, overlay inodes, guest keys, networks and addresses; independent writes verified. After the first consumer cleaned up, the peer remained reachable and its writes survived. |
| Final ownership/cleanup | Both CREATE and DESTROY operations sealed; both generations cleaned and cooperative leases released; all recorded worker sessions empty. Separate read-only absence checks confirmed the owned objects removed. |
| Enforcing SELinux | Shared backing and dynamic overlay label/XML policy checks passed with SELinux enforcing. No witness/escalation was needed for the prospective runtime. |
| Published base invariance | SHA-256, device/inode, size/mtime, publisher ownership/group, mode and SELinux context unchanged across parallel use and both cleanups. Passive monitoring observed three distinct ctime values; events can coalesce and do not attribute changes to a particular reader/process. |
| Preservation | Older journals and foreign backend XML remained unchanged. Their resources were not cleaned or adopted. |

The unchanged published-base SHA-256 was:

```text
7a082af358777731989a8c40c137da1843843eed68314a6737d9841b6c05d722
```

The final warm checks exercised the ordinary
`scripts/test-run run --backend kvm --scenario <acceptance-scenario> <consumer-fixture>`
interface with tester-generated fixtures. Exact invocations and producing
fixture bytes remain in the digest-identified private bundle, not as new supported
repository scenarios. No full cold rebuild was repeated for the final pair.

### Open limits after acceptance

- The pre-existing production unlocked admission/ledger-read boundary remains
  unresolved; it was not introduced by this cache work.
  It can race atomic manifest replacement; fixture start/close acknowledgements
  stabilize the process tests but are **not a production fix**. Native success
  does not remove that known limitation.
- The earlier failed warm peer's exact changed identity field/writer remains
  unproven: its snapshots omitted ctime. The final run demonstrates successful
  use across observed metadata transitions, not retrospective causal attribution.
- Older retained resources and unsealed operations remain retained. Empty
  workers, preserved sources and this new pass do not authorize historical
  cleanup, supervisor continuity substitution or frozen-profile refresh.
- This does not qualify the full cold/off/cancellation/fault-injection,
  controller/OS matrix, PostgreSQL scenario suite, GUI path or clean pinned
  release. No maturity/production-readiness promotion is inferred.
- Optional historical namespace-witness deployment/authorization is separate;
  an already installed helper is left untouched. Final documentation/security
  review and explicit commit authorization remain separate from test acceptance.

## Profiled failed-create reconciliation checks

```bash
python -B -m unittest discover -s tests -p 'test_isolated_failed_create*.py' -v
```

Private temporary journals/files and mocked process/native boundaries cover
original-create preservation, plan-only dry-run, gated-worker intent, journal/
plan drift, cache/staging refusal, inode/mode/reference guards, pure unlink
retry, uncertain RPC refusal, failed final-write lease retention, worker-before-
allocator ordering and distinct terminal receipts. Inert source fixtures cover
exact byte profiles, changed maps/bytes, no current-code fallback, symlinks,
hardlinks/FIFO/mode guards, mid-read mutation, duplicate JSON and source drift.
Test-only definitions cannot authorize a production source hash or path.

Separately, all 35 reconstructed/preserved native producing texts matched the
recorded digest-map entries in a read-only check. That is source-authentication
evidence, not host qualification, live-resource proof or recovery acceptance.
No retained-run manifest/admission/resource mutation was performed. The tester
owns native read-only qualification and separately authorized apply after
reviewer/security approval. Existing destroy-tail profiles remain frozen.
Focused recovery regressions additionally assert graph-lock exclusion through
final network observation/destroy/absence, namespace refusal before control or
resource changes (including worker and parent settlement), and a real disposable
Python child's early start while its parent still holds the resource lock.
The child proves bounded handoff waiting before acquisition; all backend work
remains mocked or absent, with no VM or retained-run mutation.
Refusal-wire tests require exact closed codes/context, no stringification of
exceptions, no private/native payload leakage, safe closed sinks and CLI
forwarding of read-only `--dry-run --no-plan`. A successful no-plan fixture
forbids manifest, plan and admission writes and preserves every existing file.
Native read-only diagnosis can use that same supported no-plan path; unproven
PID-1 namespace handles remain blockers, not fixture or fingerprint exceptions.

## Optional namespace-witness and ledger inventory checks

```bash
python -B -m unittest discover -s tests -p 'test_isolated_namespace_witness*.py' -v
python -B -m unittest discover -s tests -p 'test_isolated_retained_inventory.py' -v
python -B -m unittest discover -s tests -p 'test_isolated_failed_create*.py' -v
```

The root observer is imported only as inert function definitions in tests; all
root/proc/nsfs/sudo boundaries are mocked. No helper installation, sudo execution,
root call, namespace mutation or backend observation occurs. Tests cover forged
sudo identity, arbitrary requester/unknown ancestry, reused process births,
credentials, pidfd exits, nsfs type/path drift, boot/nonce replay, malformed and
oversized protocol, helper replacement/digest/modes, timeouts, exact fixed argv/
environment, genuine mismatch without fallback and fresh explicit worker/parent
policy binding. Source-pin checks bind the candidate to its documented SHA,
not to an approved host deployment.

Ledger-only tests preserve all existing files, forbid host-disk access/writes,
refuse missing locks/temporary CLI state roots, and report missing history,
unobserved identity and cross-boot/unknown evidence without deletion authority.
The developer does not repeat the tester's live orphan inventory. Root/security
review and explicit installation/invocation approval remain prerequisites to any
real witness use; there are no automatic privileged updates or sudoers changes.
Pipe-deadline regressions use disposable unprivileged Python children: one exits
while stderr is a full unread blocking pipe; another has its ready stdin drained
by a competing reader and must expire rather than block. A separate mocked
EAGAIN case verifies retry without resetting the original request deadline.

`test_isolated_namespace_witness_install.py` extracts the shipped launcher's literal
bootstrap and executes its definitions only against private temporary fixtures.
Destination constants and ownership are injected by tests only, never exposed
as production arguments or environment overrides. Tests cover stable-source
hashing, symlinks, unsafe owners/modes/hardlinks, directory rebinding, no-replace
publication races, fsync/sealing order, identical inode-preserving reruns and
post-publication durability failure. No sudo or privileged installation occurs;
actual host deployment still needs administrator and security review.

`test_isolated_namespace_witness_routing.py` uses relocated checkout paths with
spaces and unrelated working directories. Host/base/venv steps are stubs;
launcher sudo/Python commands and privilege branching are substituted only in
private fixture copies. Tests cover default-all/KVM/Podman never installing the
observer, obsolete environment values having no authority, host failure
propagation, and the separate opt-in launcher's fixed isolated
system-Python argv and literal stdin bootstrap without executing it as root.
The routing tests and launcher Bash syntax check are registered in
`scripts/test-scripts`; focused execution is:

```bash
python -B -m unittest discover -s tests -p 'test_isolated_namespace_witness*.py' -v
```

Normal installation is `./install.sh kvm` or `make install PROFILE=kvm`, without
the observer. Separate opt-in installation is `scripts/install-namespace-witness`.
Uninstall retains any machine-wide helper.
No test grants sudoers/runtime NOPASSWD authority or performs actual installation.

## Prospective managed-cache owned-resource checks

Published-base hash regressions in `test_isolated_base_cache.py` use a
deterministic two-thread barrier and real no-op chmod on a disposable 0444 base:
only ctime changes during the interrupted read, while inode/size/mtime and bytes
stay identical. Acceptance requires a second full stable expected hash. Other
fixtures reject same-size byte mutation with restored mtime, inode replacement,
mtime/security changes, read errors and unlimited metadata churn; mutable ISO
reads remain strict. No real libvirt/customization is run.

This reproduces a possible mechanism for the saved warm-peer failure, not its
unrecorded native field/writer. Saved before/after snapshots omit ctime, and the
producing guard did not report changed fields. Native causal attribution remains
unproven; no expensive PostgreSQL/native retry is developer evidence here.

`test_isolated_managed_owned.py` tests only mocked endpoint/process boundaries
and private disposable ledgers. It covers protected 0666 compatibility sockets,
explicit Unix legacy transport despite URI environment overrides, live original
supervisor birth/pidfd ancestry, boot/namespace/storage/socket changes, daemon
capability identity, active and persistent domain/network inventories, exact
UUID references, unsupported/opaque/alias-dependent attachments, transient-only
network deletion and endpoint-only receipts. Audited deterministic source/cache
failures may seal `FAILED`; timeout, uncertain RPC, unknown exception and failed
journal writes may not. Failed creates have no ready mapping or retry authority.
Old generations cannot acquire this capability through cleanup.

```bash
python -B -m unittest discover -s tests -p 'test_isolated_managed_owned.py' -v
```

The developer does not invoke native libvirt, sudo, installers or aggregate
tests. Cold-cache, warm-cache and parallel native acceptance remain the tester's
responsibility; mocked checks are not host/platform qualification. Initial
deployment assumes native-host execution and complete unfiltered authorized
inventories through the multiplexed compatibility socket. Direct-only modular
daemons and filtered authorization views are unsupported, not auto-configured.
These mocked checks establish no runtime qualification for other platform or
controller lanes. The bounded native record above separately identifies the
actual guest/workload scope; it is not a complete host/guest platform matrix.

Focused reviewer regressions also cover supervised guest-stop/start: the
entire inspection/exclusivity/power-RPC sequence uses the recorded transport,
and changed endpoint/original-supervisor bindings refuse before any inspection.
All active and persistent network definitions are classified even with **no
domains**; explicit forwarding devices, interface devices, opaque extensions and
alias-dependent bridge modes refuse independently. Ordinary default NAT and
unrelated address-only routes have positive fixtures. The closed XML profile
does not claim support for arbitrary advanced DNS/NAT/portgroup extensions.
Additional mocked regressions use a sanitized form of the recorded inactive
`source network="itr-<24 hex>"` refusal: a shut-off persistent domain's plain
different literal name may be disjoint without resolving a missing definition.
Exact owned name/UUID/bridge, UUID-looking/invalid names, mixed or opaque sources,
active/uncertain state and unsupported attachment forms still refuse. The same
classifier runs before allocation and at teardown. These checks neither query
native resources nor authorize rerunning a retained unsealed destroy.

`test_isolated_private_pending.py` uses disposable private publications and
ledger fixtures only. It covers disjoint stale/missing historical files without
old-chain resolution, exact recorded path/device-inode denials, structural and
preallocation refusals, changed candidate/publication or dead-supervisor
refusals, shared builder/cleanup dispatch, and the narrow settled builder pending
checkpoint. Generic stale-chain checks remain strict; a `FAILED` seal never
overrides a relevant dependency. RPC or journal failures are not typed as
settled pending refusals.

```bash
python -B -m unittest discover -s tests -p 'test_isolated_private_pending.py' -v
```

## Prospective original-image import regressions

```bash
python -B -m unittest discover -s tests -p 'test_isolated_image_import.py' -v
```

Copied-import tests use temporary bytes and mocked QEMU/libvirt/SELinux boundaries,
never actual selected images. They cover the original normalized `image_path`
shape, distinct persisted copied capability and unchanged role input; explicit
NSS QEMU ownership as input only; raw alias/ancestor/owner/link/label/format/
encryption refusal before allocation; inherited read-only descriptor probing;
strict bounded copy, mutation/replacement/short/growth/corruption refusal;
independent destination and hit digest checks; single-publication two-consumer
locking and verified no-replace winners; source callback consistency; source,
staging/image/metadata label and fsync errors; immutable publisher modes; backing
only XML security; no original dependency after resolution; fresh source/new-key
selection in a later generation; no run cleanup/shared-base GC. The developer
must not copy actual source images or run native TUI/VM acceptance.
Public context resolution, lifecycle create and guest-start fixtures also delete
and rebind the original after resolution without bypassing the platform parser.
Only authenticated existing copied generations qualify: admission/live-scope,
whole effective-config and cache-provenance failures refuse, while new allocation
and unauthenticated/direct resolution still require the actual original input.
Sharing-policy regressions reject 0600, group-only and group-denied readable files,
private/non-searchable ancestors, access/default ACLs, unreadable ACL evidence,
unsupported remote filesystems, and permission revocation before publication or
warm lookup. Search-only namespaces qualify without publishing input paths or
private source provenance; v1/v2 copied-import records cannot be reclassified as v3.
The v3 copied-cache epoch additionally tests strict full SELinux contexts,
one-way monotonic observations (including parallel stale consumers), absent/
replaced/reset or unsafe private ledgers, failed durable publication/update,
unchanged-label ctime-only retry and mid-read label-change refusal. Original-source
security, SHA and DAC remain strict. No real cache ledger is initialized by tests.
Ancestor-directory relevance regressions create/remove unrelated sibling entries
between qualification walks and during pinned reads and bounded fixture copying.
Two event-synchronized source qualifiers share a protected parent without sleeps.
The four causal fixtures first failed against the prior code (three errors and
one failure), reproducing the exact ancestry sharing/identity refusal; they pass
with directory ctime retained only as diagnostic evidence. These are disposable
temporary bytes, not actual source images or native cache copies.
Counterexamples still refuse ancestor inode replacement, raw symlink rebinding,
UID/GID/mode or access/default ACL drift, unreadable ACL evidence, filesystem
classification changes, and source-file changes including restored mtime or
ctime-only drift. Diagnostics expose only field names, ancestor depth and phase.
The schema/revisions remain v3; existing copied records/cache entries and frozen
recovery evidence are not rewritten. Fully restored ancestor chmod/ACL ABA between
checks and privileged stable-device/inode mount aliases are outside the cooperative
trusted-writer/namespace guarantee; leaf and copied-base ledger rules stay strict.

The earlier native pair's campaign 371 captured the ancestry refusal before any
helper Run ID; campaign 372 passed its functional lifecycle and authoritative
cleanup. Supervisor overlap was observed, but two-VM overlap was not established.
The exact native changed component/field and actor were not captured: the
deterministic sibling-ctime reproduction is consistent with that failure, not
proof of its exact native cause or any other historical failure. The subsequent
corrected pair below does not retroactively establish that missing field/actor.

### Ancestor-fixed headless pair acceptance (2026-11-28)

After separately authorized retained-admission release, **one** refreshed pair
passed through canonical headless TUI execution with the actual roles:

| Campaign | Scenario/controller | Functional result |
|---|---|---|
| 373, PostgreSQL Patroni | `kvm-rocky9-patroni-config`, Ansible Next | Create/prepare/converge/idempotence/verify/destroy passed; supervisor and aggregate exit 0. |
| 374, firewall | `kvm-rocky9-idempotence`, Ansible Current | Create/converge/idempotence/verify/destroy passed; no prepare phase; supervisor and aggregate exit 0. |

Both creates/destroys were sealed and helper generations cleaned: guests empty,
network null, domain/network absent at the bound endpoint, writable overlays absent,
workers/supervisors absent and leases freed. The admission gate was empty
(`operations: {}`, `blocked: false`), canonical inspection exited 0, and TUI shutdown
resolved with zero pending tasks. The preceding admission release had specific
user authorization and a separate private receipt; this fix does not automatically
release admission. All other old orphans remained untouched.

The owned **supervisors overlapped**. Simultaneous running of both test VMs was
**not established**: 20 event-triggered observations did not capture both.
All 13 status snapshots were complete, with no observer errors and maximum query
latency **10.94 ms**. This qualifies the two actual role lifecycles through the
headless execution path, not simultaneous-two-VM acceptance or a full visual GUI
test; the existing user GUI was left alone.

The producing helper was the dirty four-file ancestor-fix working tree based on
`ced76d9d2db4a1782d114bd71be8268bfdd0bc52`, with exact producing-source hash agreement.
The preceding tester aggregate on that same implementation ran **810 tests, no
failures/errors and two expected opt-in skips**. TUI source was clean at `ac2d300`;
the PostgreSQL role was clean at `f7a244e`. The firewall role was based on `b63aebd`
with pre-existing user changes **preserved**, not a clean checkout. Producing source
bytes, original image SHA/security, settings and prior helper manifests were
unchanged through the pair; atime is excluded from image preservation guarantees.
Evidence/provenance remain private. These are source-snapshot-qualified results,
not qualification of the base commit alone or a future clean helper commit.
This documentation-only finalization reruns no tests or native attempts.

Campaign 363's original-source TUI PASS/cleanup is Fedora 44 host evidence:
raw `copy_unchanged:false` is preserved, with `content_DAC_unchanged:true`,
`approvednormalizationobserved:true`, `fullcontextunchanged:false`. Actor/timing
of normalization and complete ancestor metadata stability are not proven.
The subsequent [campaign 364 v3 acceptance](#original-image-tui-v3-acceptance-2026-11-28)
qualifies the actual original-image TUI path; campaign 363 remains historical v2
evidence, not v3 ledger qualification.

The following fixtures preserve the earlier **borrowed** import protocol contract,
not the new CLI copied-import publication route:

```bash
python -B -m unittest discover -s tests -p 'test_isolated_image_import_owned.py' -v
```

These fixtures keep the original normalized `image_path` platform shape with
no `_base_binding`. They cover creation-time import capability, source refusal
before allocation, fresh source checks before publication/start, no old-journal
adoption, unchanged direct normalization, private pending relevance with stale
historical device claims, and fixed transport/dead-supervisor refusal. All
qemu/libvirt boundaries are mocked; no native guest, retained state or dependency
is changed. Native replay must use the actual original role/TUI image scenario,
not the earlier ISO-derived cache fixtures. The recorded 2026-11-27 cache-pair
pass does not qualify this subsequently extended import family.

The import regression also rejects group-writable intermediate ancestry for
both head and backing sources before allocation and during revalidation.
Raw-edge fixtures cover original head aliases despite normalization, absolute/
relative backing aliases initially resolving to trusted files, unsafe mid-chain
aliases, protected multi-head chains, raw-edge spelling changes with unchanged
canonical targets, missing raw evidence, cycles and inconsistent header identity.
All header probes are mocked; there is no native image or source substitution.

## Original-image TUI v3 acceptance (2026-11-28)

Tester campaign **364** passed the actual original PostgreSQL TUI `image_path`
scenario on the Fedora 44 controller, with current-only diagnostics **off**.
The selected source, OS, role settings and original TUI path were not substituted
with disposable ISO fixtures. Create, prepare, converge, idempotence (`changed=0`),
verify and destroy passed. Supervisor cleanup was **SEALED**, the allocator lease
was freed, domain/network/writable overlay were absent, worker sessions were zero,
and TUI admission was clear.

The tester's preceding aggregate on the **same implementation** ran 765 tests
with no failures/errors and two skips. No aggregate or runtime tests were rerun
for this documentation update. This is source-snapshot-qualified acceptance:
the helper was the pending `update/managed-kvm-base-cache` working tree based on
`27ba25d52dc7a6a851cedf5f6ae218620d9cf79d`, not that base commit alone or a release
pin. Full producing-source bytes/maps were preserved privately. The role remained
clean at `f7a244e`; a future commit must not be retroactively labelled the producing
reference. The private independent final-checks document has SHA256
`fd482fb68fc3f3bcaefc8cdd54c468c13a234d24d9fb3bd3c502a6bbf29e086d`.

Copy facts are reported separately: `content_DAC_unchanged:true`,
`approvednormalizationobserved:true`, `fullcontextunchanged:false`. The same v3
epoch's ledger advanced during runtime, **before** the final observer; postruntime
verification did not advance it further. The one-way `unconfined_u` to `system_u`
normalization was observed, not a zero-context-change copy. Its actor/exact timing
is unproven. Original source-file SHA, identity, DAC, full context, mtime and ctime
checks were unchanged; atime is excluded. This does not claim every ancestor ctime
was unchanged. Source facts/settings and unrelated retained runs were unchanged.

The earlier, specifically authorized retained run was separately **SETTLED**
through the supported operator acknowledgement/receipt, not manual database edits.
Its receipt and literal original operations remain preserved; the original
incomplete operation is not relabelled complete or PASS. All other old orphan
runs remain untouched. The separately known production admission-read boundary
remains open and was not introduced by this change. A namespace witness remains
optional, not a default runtime prerequisite; no `NOPASSWD` grant is required.

Bounds: no separate native power-RPC qualification, RHEL platform claim, Rocky 10
or Fedora 43 acceptance, or release pin follows from this run. Campaign 363's full
lifecycle PASS and raw v2 `copy_unchanged:false` retain their historical qualified
meaning. Earlier ISO/cache evidence alone did not qualify the original TUI path;
campaign 364 now does, within the bounds above.

## One-run current-object settlement regressions

```bash
python -B -m unittest discover -s tests -p 'test_isolated_operator_tail.py' -v
```

These use disposable temporary file/journal fixtures and mocked proc/libvirt/
worker boundaries, not the retained run. Coverage includes exact snapshot and
target binding, replacement/hardlink/source-chain refusal, closed admission,
structural stale/disjoint versus overlapping/malformed claims, leaderless
sessions/PID reuse/proc visibility, changed endpoint/namespace/storage/daemon,
domain/reference/network XML refusal, durable intent-before-gate, unlink/fsync/
RPC uncertainty, receipt-before-lease ordering, unchanged original operations
and unrelated journals. They are not native plan/apply acceptance. The tester
owns reviewed native qualification and application under the documented
cooperative/native-host assumptions; no developer resource operations are used.
The specifically authorized native settlement has since completed with its
separate supported receipt; see the [bounded acceptance record](#original-image-tui-v3-acceptance-2026-11-28).
Review regressions additionally forbid implicit pool/volume resolver queries,
check recorded PID reuse independently of UID filtering, detect embedded target
arguments/qemu-storage clients, and invalidate plans on transitive comparison
module changes before any mutation intent.
Private authorization fixtures are synthetic, digest-pinned and kept in
temporary private state. Modified, malformed, duplicate-key, unsafe-path and
non-private profiles refuse; plan consent cannot approve another target.
Synthetic portal-helper fixtures cover stable pre-run child/parent provenance
and equal birth ticks, protected readable parent-executable checks, unconditional
worker relationships despite root credentials, target/client/unknown-credential
refusals, changed birth/parent/UID/proc identity and unreadable evidence. The
classification is bound into the plan; drift refuses qualification/settlement
before a parent receipt or lease release. Tests never inspect or signal a live
portal helper and do not assert that its child executable is authenticated.

## Failure diagnostics v1 focused regressions

With the existing approved current controller, the focused developer check is:

```sh
.venv/ansible-current/bin/python -B -m unittest discover -s tests \
  -p 'test_isolated_failure_diagnostics.py' -v
```

It mocks all backend, guest, process/signal and collection boundaries. Private
disposable state checks cover ordering, sealed admission, original-exit
preservation, skip/cancel paths, durable ready multihost targets, exact Podman/KVM
ownership and transport arguments, bounded hanging/output cases, sanitization
before private artifact writes and unchanged cleanup delegation.
Integration regressions additionally pin the exact capability/profile digest and
unchanged guest collector, verify default-off/success/signal paths and early Run ID
stdout, reject mismatched capability requests before allocation, and require live
managed authority before admission writes/signals. An execed worker establishes
its own recorded transport; every raw diagnostics subprocess is immediately bound,
including secondary libvirt probes. Endpoint/supervisor changes refuse without
ambient fallback. Unsealed creates are never sealed for diagnostics; completed
FAILED creates without ready instances skip collection. Local session uncertainty
retains resources, while ordinary evidence/persistence errors preserve the original
exit and still attempt authoritative cleanup. No frozen producing-source profile
is refreshed. The v3 import/label ledger and existing stdout bridge are unchanged.
These mocked tests alone do not establish native/backend acceptance. No new
environments or dependencies are installed; the tester owns broader matrices.
See the [v1 contract](docs/isolated-test-runs.md#optional-failure-diagnostics-v1).

### Failure diagnostics v1 native acceptance (2026-11-28)

The tester's final aggregate ran **799 tests with no failures/errors and two
skips** on the same helper implementation subsequently qualified at runtime.
No aggregate or native tests were rerun for this documentation update.

Two distinct checks passed:

- The actual original-role TUI plan with diagnostics **on**, for clean role
  `f7a244e` and scenario `kvm-rocky9-patroni-config`, plus capability API agreement
  on the exact profile digest. This did **not** repeat the full original
  PostgreSQL lifecycle.
- A controlled disposable owned-guest run through the supported `test-run`
  interface: create, prepare, converge and idempotence passed; verify then
  **deliberately failed**, preserving original exit **2**. Actual failed-unit
  properties and a nonsecret journal marker were collected with status `ok`,
  `remote_completion: observed` and no truncation. The artifact was private and
  bounded, and the exact TUI reader/run-binding checks passed.

Supervisor cleanup was **SEALED/clean**: lease freed, domain/network/writable
overlay absent, worker sessions zero. Existing retained state/settings, original
source, immutable copied base and v3 label ledger were unchanged. Fixture setup,
not the read-only collector, supplied the controlled failed service.

The producing helper was the dirty `update/managed-kvm-base-cache` working tree
based on `97002cfc3ebe0b4371028b6cecbf2ef4fc97e12d`, including the eight diagnostics
integration files; the base commit alone is not the tested reference. Producing
source/provenance and controlled runtime evidence remain private. Subsequent
documentation-only provenance updates do not create a new runtime result or
retroactively qualify a future shared-helper commit. The final shared-helper
commit and separate TUI pin updates are still pending.

Pins remain exact: profile `systemd-failed-v1`, capability
`failure_diagnostics:v1`, policy digest
`fc454ca79cb83a34d133023a8fcb9a829e1421a6cc23670e77cbd79facc9efe1`,
collector SHA256
`36eff926b313cdad7ad332de21ae8ccd639a9e0eb17fac66a1f88aeba9a94880`.

Bounds: Fedora 44 host only; no other-host or native Podman acceptance, GUI-history
persistence claim, or full original PostgreSQL repeat. The supported supervisor
collector plus TUI reader/binding path is qualified, not an entire GUI workflow.
Provisioning SSH host-key authentication remains **unverified**; exact recorded
domain/address ownership is not cryptographic guest-output authentication.
Redaction remains best effort and artifacts remain sensitive; this is neither
universal journal access nor a full security/remote-quiescence proof.
Restricted journals/missing tools, timeout/unknown completion and local-worker
uncertainty retain their documented partial/unavailable or retention semantics;
this successful controlled run is not native acceptance of every negative case.

## Existing-generation guest proof

With an already activated approved controller and this checkout's helper binding:

```bash
python -B -m unittest discover -s tests -p 'test_isolated_existing_config.py' -v
python -B -m unittest discover -s tests -p 'test_isolated_guest_validation.py' -v
python -B -m unittest discover -s tests -p 'test_isolated_guest_proof_control.py' -v
python -B -m unittest discover -s tests -p 'test_isolated_logical_names.py' -v
```

These tests use private disposable state and mocked native observations, never
VM/backend mutation or SSH. They cover completed create followed only by sealed
owned-KVM stop/start operations, native stopped-target refusal and running-target
success, no-ops/other-guest history, malformed seals/workers/targets/order,
unchanged direct and supervised published mappings, quoted relocation using the
main guest-control comparator, finite confidential refusals, and byte/metadata
preservation including workers and admission. Names remain ASCII with the
existing character policy, now accepting 1–63 characters.

The installed-controller bridge tests are opt-in:
`IDARSI_TEST_INSTALLED_CONTROLLERS=1` requires all three existing approved lanes;
missing lanes are blockers, not installation requests. Without this flag those
two tests skip. No new environment or dependency installation is needed.
Portable CI parser regressions still run whenever Molecule is installed, even
without controller activation or a repository `.venv` layout. Their test-only
child fixture substitutes only the pure controller policy function, leaving
Molecule parsing, configuration guards and relocation comparisons real. It does
not spoof `sys.prefix` or `VIRTUAL_ENV` or add a production override. The
isolated-layout regression additionally proves the unmodified production bridge
still refuses missing authority. Explicit installed-lane fixtures exercise real
supervised policy acceptance and missing-activation refusal on each lane, without
the portable substitution. Run the portable layout check alone with:
`python -B -m unittest discover -s tests -p 'test_isolated_parser_portability.py' -v`.
The source-qualified historical role/direct acceptance records below are not
combined helper runtime evidence. The subsequent bounded combined acceptance is
recorded separately below; it does not extend native coverage to every controller.
Network provenance and recovery profile tests remain authoritative: changed
combined backend bytes must still refuse the frozen recovery source profile.
No source fingerprint is automatically updated to make a check pass.

## Combined-source acceptance — 2026-11-25

The reviewed combined implementation on base
`db87dc508c16d9bc68c85f5045e3ab0529cf388c` plus 24 uncommitted integration files
passed `make validate` and `yamllint .`. Full discovery reported **424 tests:
422 executed, two explicit installed-controller opt-in skips, zero failures or
errors**. Both opt-in requirements have separate passing evidence: the genuine
min/current/next installed bridge method and the current-controller read-only
bridge test. The shell target's two auxiliary four-test suites also passed;
they are not included in the 424 count. Ruff was unavailable, not installed or
represented as passing.

Subsequent explicitly authorized native acceptance passed on Python 3.12.16,
Ansible Core 2.20.8 and Molecule 26.8.0:

| Native scope | Result |
| --- | --- |
| Helper KVM, direct and supervised; Rocky Linux 9, one guest with root overlay and one 1-GiB data disk | Running proof, sealed stop, finite stopped-target refusal, stop no-op, sealed start, running proof and start no-op passed; ordinary cleanup sealed and cleaned. |
| Podman role whole `default`, KVM backend; Rocky Linux 9 **and** 10, retained direct lifecycle | Create/converge/idempotence/verify/destroy passed with the same retained generation; both hosts had idempotence `changed=0`. |
| Same whole two-OS consumer, canonical supervised full default lifecycle | Fresh native proofs and the full unchanged sequence passed; both hosts had idempotence `changed=0`; ordinary supervised cleanup passed. |

All four new generations were authoritatively cleaned, mutations sealed and
recorded worker births quiescent; exact owned resources were absent and both
supervised gates closed. The final supported admission check was clear.
Source maps, source-image bytes/metadata and foreign resource fingerprints were
unchanged. Proof snapshots preserved state/mapping/admission and native XML;
the helper fixture's repeated power controls are not a claim of power-operation
idempotence. The native window ended **08:33:28 UTC**; this record grants no
further execution authorization.

See the [source-qualified matrix and limits](docs/isolated-test-runs.md#combined-proofcontrol-acceptance)
for exact source-map fingerprints and remaining coverage. These results predate
this documentation-only update and any publication commit. Helper publication,
consumer pin update and CI against the published source remain pending; no
release-readiness or unpublished-pin CI claim is made.

## Cooperative supervised stop checks

With an existing approved controller, run:

```bash
python -B -m unittest discover -s tests -p 'test_isolated_cooperative_stop*.py' -v
```

The private temporary-journal unit fixtures invoke no backend tools or processes.
They verify admission closure before a busy resource-lock wait, completion seal
before any worker signal, missing/invalid seal refusal, timeout without signals
or deletion, failed gate/unsafe lock refusal, peer preservation and retry after
the original mutation seals. Existing admission and supervised-seal tests remain
regressions for denied late lifecycle entry, actual cleanup sealing and retained
uncertain operations.

`test_isolated_cooperative_stop_processes.py` adds tester-owned fixtures with
only disposable Python sessions: real admission/resource locks, durable seal
before actual session TERM, queued admission refusal, timeout without signals,
and missing-seal refusal. Their backend cleanup is mocked; all exact child
processes are terminated/reaped in `finally`. They require Linux pidfd support.
Real KVM stop-during-create/destroy plus concurrent-peer acceptance remains
tester-owned and unverified; these fixtures are not a backend cancellation barrier.

`test_isolated_create_stop.py` checks closed-gate create checkpoints and the
worker-bound `outcome: stopped` seal with fake backends. Ready instances are not
published; mismatched identity/checkpoint/worker, open gate, uncertain host RPC
and completion-write failure remain incomplete. A mocked KVM provisioner check
closes admission just after successful `virt-install` and verifies cancellation
before SSH polling; a start timeout never becomes a stopped-create seal.
`test_isolated_create_stop_processes.py` exercises the checkpoint-to-cleanup
path with real disposable Python sessions, gated cleanup worker and journal:
the stopped seal precedes session termination, guest/network cleanup and
`cleaned` publication. A second fixture executes the real backend teardown
method against mocked libvirt queries and a private temporary disk, asserting
exact-UUID hard destroy before undefine/unlink and preservation of a foreign
peer. Neither fixture starts or signals a real VM.

```bash
python -B -m unittest discover -s tests -p 'test_isolated_create_stop*.py' -v
```

The combined `test_isolated_guest_proof_control.py` private fixtures additionally
verify that every stopped-create checkpoint remains drainable but is never a
successful-create proof, even with stale ready mappings. Interrupted creates
with absent resource intents still refuse drain/proof rather than becoming
clean. Closed admission after completed create/guest-control history also
refuses proof. These checks preserve manifest, mapping, admission, worker lists
and filesystem metadata; they invoke no backend processes. Earlier native
acceptance above does not cover this cooperative-stop integration.

## Interrupted network-tail recovery checks

Use an already activated approved shared controller; do not create a worktree
venv:

```bash
python -B -m unittest discover -s tests -p 'test_isolated_recovery*.py' -v
```

These stdlib tests use temporary private Stores and fake host/backend evidence.
They cover non-writing dry-run, current-host observation, all-worker boot
matching, changed host/digest rejection, postboot absence reconciliation,
missing-seal preservation, strict ordinary cleanup, unknown protocols,
private existing locks/hardlinks, interrupted phases/retry, allocator-last
ordering and failed final-write rollback. Resource fixtures reject replaced
networks, bridge/interface/route/firewall leftovers, helper uncertainty,
foreign consumers, query failure and network reappearance. Journal fixtures
query exact-boot unique machine metadata without messages.
Review regressions additionally cover enclosing nft bitmask/unknown-expression
refusal, semantic literal/prefix/range/set selectors, full procfs visibility
(hidepid and unreadable metadata refuse), unknown helper configurations/includes,
escaped nested volatile mounts, bounded malformed XML in either inventory pass,
and absent-only legacy environment compatibility with measured runtime/source
receipts. Interpreter fixtures verify approved lane/pins, module origins and
normal trusted venv symlinks without using an actual controller/host probe.
Namespace fixtures distinguish unreadable/missing or invalid procfs identities
(including an empty link with a directory stat result) from validated namespace
mismatches. Both block recovery; equal valid identities pass only this guard.
These mocked checks neither identify the cause of a host anomaly nor establish
that recovery is unblocked.
Legacy firewall regressions exercise the exact hexadecimal `u32` enclosing-network
case, unknown extensions/options and malformed save syntax. Fake postboot apply
tests inject opaque selectors into either iptables view and require retained
lease/network intent, original missing seal and no resources_verified phase.
Security regressions additionally intercept the subprocess boundary (never
executing a tool) to verify authenticated fixed paths, root symlink/ACL policy,
multicall aliases, explicit restricted environment and read-only query grammar.
Reused network/domain/interface guards are exercised through that same runner.
Route fixtures cover gateway/source/via association, both address families,
explicit multipath, malformed destinations/unresolved references and corruption
during repeated verification, including original-seal/lease preservation and
bounded CLI errors.

There is **no approved teardown-driver profile**. Present networks always block;
these tests do not claim RPC cancellation, helper termination or real recovery.
Review and security review precede any real dry-run or maintenance preparation.
Before requesting a host reboot, the tester must establish persistent state,
fresh native observation validity and a viable postboot read-only check path,
including permissions for `nft`, `iptables-save` and `ip6tables-save`. Surviving
resources remain blocked. The current helper-association implementation also
requires a fully visible/readable procfs and **no current dnsmasq/radvd at all**;
even an unrelated default-network helper blocks because no config/include
association parser is approved. This may make postboot readiness unavailable,
and must be determined before requesting maintenance, not worked around by
stopping foreign services. Preparation authorizes neither reboot nor apply.
Readiness must also validate the fixed root-owned tool entry/target paths and
ability to query with the restricted environment and read-only virsh connection.
Caller wrappers, user configuration and PATH substitutions cannot make proof pass.
Full `make validate`, `yamllint .`, small owned-process crash fixtures and any
separately authorized runtime acceptance remain tester-owned.
See the [operator contract](docs/isolated-test-runs.md#interrupted-network-tail-recovery).

## Recorded bounded acceptance

On 2026-11-19, runtime acceptance passed with Python 3.12.16, Ansible Core
2.20.8 and Molecule 26.8.0 on the current controller, using Rocky Linux 10
guests: direct Podman/KVM full implemented lifecycles, retained direct Podman
commands and a new generation after destroy, supervised KVM smoke, and two
concurrent same-scenario supervised Podman runs. Cancellation after sealed
host create cleaned the selected run while its peer completed successfully.
A direct three-node Ceph run also passed idempotence and role verification,
preserving its context-private ansible.posix 2.1.0 through final cleanup.
This is not supervised Ceph cluster acceptance.

The tester also recorded 159 passing Python tests and a passing earlier
shell-check run; the affected overlay-cleanup fixture passed separately after
its mock repair. Dependency-pin
validation is a separate gate; these results do not imply it passed.
See the [technical acceptance table](docs/isolated-test-runs.md#verification)
for the exact scope and remaining matrix. Actual host-daemon mutation
interruption/late completion, crash/reboot recovery and all OS/controller lanes
are not established by this record; incomplete-operation safeguards have
mocked-suite evidence only.

## Dual-mode helper checks

`python -B -m unittest discover -s tests -p 'test_isolated_direct_network_tail.py' -v`
uses only disposable fixture state. It checks refusal-only direct network-tail
diagnosis, original-journal preservation, no state creation/writes/backend
queries/signals, existing-pointer and lock failures, context/operation/handoff
mismatches, malformed or incomplete earlier guest operations, and rejection of
apply/force options. It establishes neither live resource absence nor recovery
eligibility. The default diagnostic grants no mutation or lease-release authority.
The same focused pattern `test_isolated_direct_network_tail*.py` also includes
pure historical-checkpoint bindings and bounded producing-source readers.
Byte-reader tests patch only the approved fingerprint definition for disposable
fixture bytes; a separate test verifies the real embedded 13-file composite.
They cover traversal, file/directory symlinks, hardlinks, FIFO, unsafe ownership
and permissions, replacement, late mutation and changed bytes/definitions.
No snapshot code is imported/executed and no runtime/backend query runs.
`test_isolated_direct_network_tail_standard.py` separately exercises the opt-in
rootless standard-libvirt profile with fake runtime/API/process boundaries:
private plan binding, exact acceptance and drift refusal, gated-worker intent
ordering, original-history preservation, independent parent settlement,
same-boot/session/visibility guards, kernel address/multipath-route leftovers,
two-snapshot churn, mutation uncertainty without retry, settlement-fsync failure
and explicit uncertain terminal publication/reconfirmation. Installed-runtime
fixtures distinguish measured package bytes/service birth from unverified loaded
images, hooks, firewall and helpers. No actual profile dry-run or apply is run by
these tests; tester-owned read-only qualification and separate operator apply
approval remain required.
Packaged-service argv regressions cover the actual systemd
`$VIRTNETWORKD_ARGS` representation using measured actual argv, rejecting unknown
variables/options, nonpackaged fragments, drop-ins, literal/actual conflicts,
unreadable/truncated/oversized cmdline and changed daemon birth before/after read.
The procfs/pidfd boundary is mocked; these tests do not read a host daemon.
The actual Fedora global timeout-abort drop-in has an exact byte fixture.
Qualification tests require its fixed package/build/source-RPM/hash/length,
safe root-owned file metadata and effective `TimeoutStopFailureMode=abort`;
unknown/additional paths, mismatched metadata/content/effective properties,
unsafe permissions and unreadable files refuse. No arbitrary override is ignored.
Address snapshot regressions accept ordinary `5301 -> 5300` valid/preferred
lifetime countdowns and canonical forever representations while rejecting
renewals, zero/deprecation or finite/infinite transitions, malformed values,
IP/prefix/scope/flag/interface/master/inventory changes and independent route/link
changes. Raw fixture observations are asserted unchanged. Independent tester
reads motivated this case; these mocked checks do not identify the exact
unpublished pair that caused an earlier CLI snapshot refusal.

On 2026-11-23, the tester recorded direct owned guest-control acceptance with
one Rocky Linux guest and one 1 GiB data disk: create, abrupt stop, stopped
no-op, start, running no-op and fixture verification passed. Initial destroy
was blocked: network-reference discovery refused foreign domains
referencing an absent network. The owned guest/disks were removed, but the
network and allocation were retained with an incomplete destroy operation.
On 2026-11-24, separately approved rootless standard-libvirt reconciliation
passed and released that allocation while preserving the original unsealed
destroy and history. This was reconciliation, not completion of the old destroy.

Fresh direct `kvm-forward` create/verify/destroy then passed with ordinary sealed
cleanup and creation-time ownership provenance. Fresh supervised
`kvm-supervised-control` passed the full implemented standard sequence, stop/start,
SSH and the 1 GiB data-disk checks; cleanup was sealed and every recorded session
was empty. These bounded checks used Python 3.12.16, Core 2.20.8, Molecule 26.8.0
and an existing Rocky Linux 9 qcow2 image, without image builds/downloads, sudo
or dependency installation. Tested source was `9c2cabe` plus uncommitted helper
changes, not a later documentation commit. Exact generations and code fingerprints
are recorded in the [technical acceptance record](docs/isolated-test-runs.md#recorded-guest-control-and-network-tail-acceptance).
Interruption/cancellation, broader OS/controller lanes, GUI and PostgreSQL role
acceptance are not established by these helper checks.

`python -B -m unittest discover -s tests -p 'test_isolated_network.py' -v`
checks the narrow confirmed-inactive foreign name-only dangling-reference
exception, strict default/recovery behavior, fresh complete inventories and two
matching dependency snapshots. Active or generation-owned domains, target
names/UUIDs, aliases/masters, resolved `actual` sources, embellished sources,
malformed discovery and between-snapshot churn still refuse destruction.
All backend/kernel operations in these tests are mocked.
Creation-time UUID/name evidence is also checked before guest definition and
after guest-journal clearing. Changed UUIDs retaining owned names, original
UUIDs with missing/changed descriptions, missing/ambiguous ownership provenance
and missing/duplicate observed domain names deny the dangling exception.

`python -B -m unittest discover -s tests -p 'test_isolated_guest_control.py' -v`
checks owned KVM guest control using private temporary state and mocked backend
commands: unsupported dispatch, CLI restrictions, existing-generation authority,
logical uniqueness, durable intent ordering, closed admission, result/seal
validation, exact-UUID transitions and no-ops, timeout/write-failure retention,
live/persistent identity, interface and backing-chain refusal. Active-image
headers are never opened; inactive headers must match the captured chain.
No guest or host-daemon operation is executed by these unit tests. Bounded
dual-mode runtime results are recorded above; wider interruption/cancellation
and platform acceptance remain tester-owned.
Additional review regressions compare two real installed Molecule config parses
(temporary supervisor root versus actual generation root), reject managed-save
state, filesystem/host-device exports and contradictory or ambiguous interface
sources in either XML definition. The real backend attachment guard is exercised
for changed bus, serial, format and extra disks.
The quoted-dependency regression also performs real supervisor-planning and
execution parses with space-containing ephemeral roots and the explicit shell
dependency command template. It covers command/environment fields together,
rejecting prefix collisions, foreign roots and unrelated context changes.
Standalone and both explicit dependency arguments also retain traversal-bearing
paths literally, including nested or internally cancelling `..` components.
Single/double/plain token tests preserve command spelling; unsupported escaped
forms stay literal rather than being reinterpreted. This is configuration-only
unit coverage. Separately, on 2026-11-24 the tester's three-guest PostgreSQL
`kvm-hard-patroni-failure` lifecycle passed with exit 0, including real leader
poweroff, promotion, same-domain restart, replica rejoin and SQL markers.
All four operations were sealed, the generation was cleaned and all eight
sessions were gone. The tested helper was `f9f0b7b` plus the uncommitted normalizer
fix, not a later follow-up commit; see the [qualified runtime evidence](docs/isolated-test-runs.md#quoted-dependency-hard-failure-acceptance).

`python3 -m unittest discover -s tests -p 'test_isolated_context.py' -v`
checks incomplete-operation refusal even with empty sessions, sealed-session
quiescence requirements, generic cleanup refusal for direct generations,
non-revival of cleaned generations and fail-closed partial handoffs. All backend
calls are absent or mocked. These checks do not establish runtime acceptance.
The same managed scenario is tested directly (including initial destroy,
dependency bootstrap, retained create/converge/verify and destroy) and through
the supervised launcher. Runtime interruption, late daemon completion, persistent
child session and interrupted cleanup acceptance remains tester-owned.
See [the technical contract](docs/isolated-test-runs.md).

The focused context regressions use the real installed `Config.env` exports
(including cached `MOLECULE_FILE`) for direct resolution/mapping and supervised
mapping-only destroy. Default and custom `MOLECULE_ENV_FILE` fixtures exercise
actual effective config without creating backend resources. Additional fixtures
reject stale initialized configuration and constrain unpublished-allocation
lease recovery.
`python3 -m unittest discover -s tests -p 'test_isolated_supervised_seals.py' -v`
checks incomplete create/cleanup refusal (including negative queries and late
objects), sealed-create cleanup after guest failure, cleanup seals before lease
release and unchanged legacy recovery. Backend commands are mocked throughout.

`python3 -m unittest discover -s tests -p 'test_isolated_admission.py' -v`
checks close-before-register and register-before-close races, the mutation-boundary
recheck, missing/invalid gates, unrelated/stale/reparented/inconsistent ancestry,
all-session registration and the closed-gate cleanup exception. A cheap fixture
uses actual `Config.env` plus two tiny Python child sessions and a mocked backend
to assert that every session and create intent is journalled before mutation.
Cancellation fixtures require the admission gate to be closed before stopping
workers. These are not backend acceptance or generic containment tests.

`test_isolated_private.py` checks private non-export publication states, actual
object recovery reconciliation, strict legacy fallback, Netbox-shaped omitted
metadata without foreign header reads, explicit references and query failures,
provenance mismatches, hardlinks, inode substitution and pending dependencies.
Backend queries are mocked; these checks do not replace runtime acceptance.

## Isolated-run launcher

The experimental `scripts/test-run` contract and runtime acceptance matrix are
documented in [isolated test runs](docs/isolated-test-runs.md). Its cheap tests
use temporary state and mocked backend commands:

```bash
make check-python
```

They cover concurrent allocator processes, discovery failures, inactive-network
and route conflicts, resource replacement, retained leases after cleanup
failure, worker start journaling/session recovery, and managed/legacy guards.
They do not demonstrate real Podman/KVM or all pinned Molecule compatibility.
The repository-checks workflow runs these unit tests on pull requests and its
weekly schedule, using Python 3.12 and no backend services. CI runs the same
`check-scripts`, `check-dependencies`, and `check-python` targets as
`make validate`, but installs pinned Molecule before `make check-python` so
effective-config cases run. The isolated-run suite runs only once per CI job.
Actual effective-config smoke tests run when an existing Molecule installation
is active (otherwise only those cases are explicitly skipped, not the stdlib
suite). Local minimum/current checks cover
inherited parallel and shared-state configuration. Filesystem fault-boundary
tests use only private temporary directories, never the real KVM storage
directory. They cover unnamed-inode publication, EEXIST, replacement refusal,
directory-fsync ordering, independent data disks and journal-write interleaving.
`StorageTraversalTests` additionally exercises search-only ancestors as an
unprivileged user, target-directory read/fsync requirements, symlink refusal
and unchanged trust checks. Its permission-denial cases explicitly skip under
root; all permission changes are confined to temporary test fixtures.
Focused `test_isolated_lifecycle.py` regressions launch only tiny local Python
processes in journalled test sessions: a writer survives its parent's timeout
or nonzero exit, in-session destroy defers removal, and supervisor cleanup stops
the writer before simulated deletion. Foreign-storage tests mock all backend
queries and cover nested backing stores, image chains missing from inactive
XML, pool/volume paths, inode aliases, query failures and partial disk-cleanup
retry. No real libvirt, Podman, guestfs or QEMU processes are used by these tests.
`test_isolated_graph.py` adds metadata-only concurrent cleanup evidence:
complete live XML without image opens, matching private managed captures for
inaccessible active disks, raw omission versus explicit qcow2 termination,
independent persistent references, rejected forged/stale/incomplete records,
pending dependency claims, and shared-lock/capture-before-start ordering.
Its backend queries are mocked; this is not concurrent VM runtime evidence.
`test_isolated_network.py` covers network teardown against direct bridges,
network names/UUIDs, network/kernel aliases, resolved actual interfaces and
divergent live/persistent definitions. It asserts no `net-destroy` on a
dependency, configuration mismatch or uncertain query, and retains successful
cleanup for proven-unrelated interfaces. Every backend and kernel-network query
in these tests is mocked.
The tester owns the remaining runtime matrix and crash-recovery acceptance.
The bounded same-scenario concurrency and post-create cancellation results above
do not establish interruption safety during a host-daemon mutation. No roles
have been migrated automatically.

## Existing environment checks

`bash tests/test-shared-shell-helpers.sh` is a VM-free regression check for
installer state paths and legacy KVM domain identities, included in
`make check-scripts`. Fixed legacy hash prefixes cover long, literal-special,
space-containing and non-normalized paths; account lookup mocks cover
`SUDO_USER`, `USER`, `id -un`, home fallback and empty/explicit `XDG_STATE_HOME`.
The checks also cover base/launcher naming agreement and 63-character
truncation, without creating state directories or querying a backend.

This repository prepares a reusable Rocky Linux 10 or Fedora 43/44/45 host for
Molecule tests in Idarsi Ansible role repositories. Host support is distinct
from guest verification: Fedora 45 KVM smoke tooling exists, but its guest
installation and role behavior remain unverified pending a manual KVM run.
The shared controller venv supports two
target backends: Podman for fast tests and KVM + Kickstart for full virtual
machines. Role-specific scenarios and tests remain in each role repository.

Run `bash tests/test-kvm-image-cache.sh` from an activated shared environment
for VM-free image-cache selection tests. It invokes the real create playbook
with isolated launcher mocks and checks empty-path fallback, explicit-path
precedence, effective guest account and instance configuration, missing cache
and invalid metadata rejection before any VM actions, and ISO compatibility.
It also checks deterministic real cache lookup using temporary file fixtures
and is included in `make check-scripts`.
`bash tests/test-kvm-ssh-user-forwarding.sh` covers explicit-image account
forwarding. These focused checks do not replace runtime KVM/SELinux verification.

| Ansible environment | ansible-core | ansible-lint | Python | Typical use |
| --- | --- | --- | --- | --- |
| `ansible-min` | 2.15.13 | 6.22.2 | 3.9 | Minimum supported line |
| `ansible-current` | 2.20.8 | 26.8.0 | 3.12 | Default development baseline |
| `ansible-next` | 2.21.3 | 26.8.0 | 3.14 | Forward compatibility |

Host support does not imply every controller line supports every guest Python.
Historical Fedora 44-specific note: `ansible-min` (Core 2.15) cannot target
Fedora 44's default Python 3.14; use a compatible controller line for that
guest. This is an old-version compatibility note, not Fedora 45 guest
acceptance. Pins remain environment-specific.

Run `./install.sh [podman|kvm|all] [ansible-min|ansible-current|ansible-next]`
to prepare the host and selected venv. Activate the venv before running the
role's Molecule scenario. For KVM, the host also needs firmware virtualization
enabled and access to `/dev/kvm`; a new login is required if the installer adds
the user to the `libvirt` group.

The shared environments also provide Ansible Lint for role checks. Run
`ansible-lint --profile production` from the role repository; its repository
configuration and any justified exceptions remain role-owned.

Before submitting repository changes, run `make validate` and `yamllint .`.
`make validate` includes the shell/nested fixture checks, dependency-pin checks,
and `make check-python` isolated-run unittest discovery. It starts no real
Podman, KVM or nested-KVM backends and installs no dependencies. For local
effective-config coverage, activate an existing pinned Molecule environment
before running it.
The setup-script checks include an isolated RHEL install-source functional test
for versioned ISO discovery, explicit overrides, and `setup-venv` activation;
it uses temporary files and mocked environment-creation commands, without
network access or libvirt. KVM base-image sealing ownership and permission
checks are also VM-free and use mocked commands. Role behavior is verified by
each role's own Molecule scenarios.

The KVM diagnostic smoke tests include Rocky 10 and Fedora 44/45. A focused
launcher mapping test mocks tmux and host checks; it verifies Rocky's default
mapping and the explicit Fedora mappings without starting KVM. Fedora 44/45
wrappers require an official Fedora Server DVD ISO filename and disable base
image reuse to ensure the supplied ISO is actually tested. It permits a
7200-second installation and remains a manual KVM check, not part of
`make validate`. Fedora 45 is supported as a native controller host; choose an
Ansible environment whose Python pin matches an installed interpreter.
The VM-free `bash tests/test-prepare-kvm-base-images.sh` fixture verifies all
six OS source/template mappings with mocked base-image and host-permission
commands; it does not prepare images or alter host directories. Fedora 44
smoke results elsewhere in this document are historical Fedora 44 evidence
only, not Fedora 45 acceptance.
To repair an existing environment's Fedora 44 activation hook without rebuilding
it or installing dependencies, run:

```bash
scripts/setup-venv --refresh-activation ansible-current
source .venv/ansible-current/bin/activate
```

The same command accepts `ansible-min` and `ansible-next`. It requires an
existing regular, non-symlink `bin/activate` and updates only its delimited
Fedora block, preserving everything outside it (including local integration
exports). Missing activation files and malformed or duplicate markers fail
without modification. Repeated refreshes are byte-for-byte idempotent.
Updates use an atomic rename and preserve activation-file permissions.
Activation reads the Fedora 44 and 45 source files as literal single-line data
(including spaces and a missing final newline), only when the corresponding
environment variable is unset or empty; explicit nonempty overrides win.
Normal environment creation installs the same hook.

The VM-free `bash tests/test-setup-venv-refresh.sh` fixture check covers all
three profiles, preservation, idempotence, replacement, literal data and
overrides, and invalid-file/marker rejection without touching real `.venv`
directories. It is also included in `make check-scripts`. Real activation and
TUI-equivalent KVM verification remain separate runtime checks.

VM-free cleanup fixtures (`test-kvm-destroy-overlay.sh`,
`test-kvm-explicit-disk.sh`, `test-kvm-overlay-cleanup.sh`, and
`test-kvm-base-image-ownership.sh` under `tests/`) cover paused guests and
preservation of storage on libvirt query, stop, or undefine failures. Cleanup
requires matching UUID ownership and verified removal before deleting storage;
uncertain failures retain storage and recovery files for manual inspection.

An explicit manual nested-KVM integration test is available on a capable KVM
host (not part of regular tests). After `./install.sh kvm` and configuring the
Rocky 10 ISO and the KVM role checkout, run
`IDARSI_RUN_NESTED_KVM_TEST=1 scripts/test-nested-kvm` (or pass the ISO path).
Provide the role checkout with `KVM_NESTED_ROLE_PATH=/path/to/ansible-iac-roles-kvm`
or `--role-path /path/to/ansible-iac-roles-kvm` (also supports
`--role-path=...`); there is no machine-specific default. The generated guest
blueprint selects the repository-created `idarsi-test` network, matching the
Kickstart network and lease polling.
It creates a uniquely named outer guest with host-passthrough CPU, installs this
checkout's KVM host setup inside it, then runs the selected role on that outer
guest to provision and install the inner Rocky guest from ISO. After checking
the ISO guest's Rocky OS, hostname, static address, SSH access, and second-run
idempotence, the harness discovers and validates the active NetworkManager
profile UUID and NIC device name, disables autoconnect on the static profile,
and adds an autoconnecting DHCP profile bound to that NIC (`ipv4.method=auto`,
`ipv6.method=disabled`). It reboots (tolerating the expected SSH disconnect)
and requires a DHCP lease matching the source NIC MAC plus SSH before gracefully
shutting down and preserving that qcow2 disk.
It then provisions a uniquely named clone using `source.type: image` and that
preconfigured disk, checks importing/booting the image and second-run
idempotence (`changed=0`), and verifies the clone has a lease matching its
libvirt NIC MAC, accepts SSH, boots Rocky, retains the inherited hostname, and
has the leased IPv4 address. This nested image-source integration test passed:
the ISO guest was converted from static networking to DHCP and rebooted
successfully, then its qcow2 disk was imported and booted as a clone with the
checks above. On failure, the harness prints libvirt domain, interface, and
lease diagnostics before cleanup. The image
path tests importing and booting a preconfigured ISO-installed Rocky image, not
arbitrary external/cloud image customization; its blueprint omits network
configuration because the image already carries its hostname and a DHCP
profile. The source guest stays shut off while the clone obtains its own lease
on `idarsi-test`. This manual run is runtime evidence for this nested host and
Rocky image workflow, not a general claim that arbitrary qcow2 images can be
customized. The outer test VM is
created only by manual harness invocation; the role is not run on the physical
host and cannot create a host-side role-managed VM. Role files are transferred
as a filtered tar archive without `.git`, tests, secret/credential-named files,
or local configuration. Ansible Core, Lorax, and the role's pinned collection
requirements are installed/resolved on the disposable outer guest only.
The VM-free `tests/test-nested-kvm-renderer.sh` checks exact rendered state and
purge options. Run it with `make check-scripts`; lifecycle runtime checks remain
manual and must operate only inside the disposable outer guest.
The nested harness additionally validates `state: validate` in check mode and
requires `install`, `vm_present`, `vm_absent`, and `absent` to fail closed in
check mode. It checks ISO removal without purge (including a no-op repeat),
image removal with manifest-scoped purge, refusal to remove a same-name
unmanaged sentinel domain, and refusal of `state: absent` while any domain is
defined. Only after those refusal checks does the harness undefine its exact
sentinel fixture; it then verifies `state: absent` removes the role's explicit
KVM package set and that a second run succeeds idempotently. Runtime evidence
remains pending until run on a nested-KVM-capable host.
Missing nested virtualization support is reported as `SKIP`; once opted in,
missing prerequisites or test failures are `FAIL`.
The prerequisite check requires readable CPU flags exposing `vmx` with an
active `kvm_intel` module reporting `nested=1`, or `svm` with active
`kvm_amd` reporting `nested=1`. Libvirt capability XML is not used because it
does not consistently advertise these CPU flags as named features. Run
`bash tests/test-nested-kvm-capability.sh` for VM-free detector coverage. The
inner guest exists only
inside the outer guest, so host-side destruction of the uniquely named outer
VM (including its disk) is ultimate cleanup even if SSH is unavailable. Inner
cleanup over SSH is best effort; failure to destroy the outer VM is reported.
Private temporary artifacts are removed on exit; no host-wide uninstall runs.
Allow at least 8 GiB RAM and four CPUs for the outer guest, in addition to the
inner guest resources.
The ISO blueprint requests 2048 MB, 2 vCPUs, and a 10 GB disk; the image-clone
blueprint requests 1024 MB, 1 vCPU, and a 10 GB disk. The harness verifies
libvirt `dominfo` memory/CPU and `domblkinfo` capacity against these declared
values for both guests. `tests/test_nested_kvm_resources.py` covers parser
success, resource mismatch, and missing fields without requiring a VM. The
role-owned `kvm-lifecycle` Molecule scenario invokes this harness and is a
manual, expensive integration check, not PR CI. Its one Rocky 10 host/guest
result and preconfigured ISO-derived image source are the limits of current
integration evidence.
The generated blueprint statically configures the inner guest at
`192.168.250.210/24` on the repository-created `idarsi-test` network, with
gateway and nameserver `192.168.250.1`. This address is outside the DHCP pool
`.100-.199`; the test asserts that the guest has the expected address over SSH.
The harness transfers only `config/idarsi-test-network.xml`, `scripts/setup-host`,
its sourced `scripts/installer-state.sh`, `scripts/kvm-base-dir`, and the role's
`defaults`, `tasks`, `templates`, and `requirements.yml` (not repository
inventory, SSH keys, Git metadata, or local
configuration). It installs host automation directly, without invoking the
general-purpose `install.sh kvm` image-cache preparation. Run
`bash tests/test-nested-kvm-cli.sh` for VM-free role-path CLI coverage.
The inner-guest SSH private key is stored mode `0600` under the `molecule`
user's home directory.
