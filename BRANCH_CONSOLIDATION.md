# Branch consolidation accounting

## Baseline and accepted packets

This records selective integration into `update/cache-owned-power-claims`, not
wholesale acceptance of experimental worktrees. At accounting baseline
`6dd52578fa819d8d409a4eac7afbea915b44a36a`, these three source branch heads were
all `75fa014cf52931ee233cdddfc89e56eb5553daf0`, an ancestor of the integration
branch:

- `update/interruption-safe-lifecycle`
- `update/legacy-subnet-admin-release`
- `update/lifecycle-approved-fixture-compat`

Their dirty tracked and untracked candidates are distinct from those committed
heads. Matching filenames do not establish matching contents or acceptance.
The integration branch also retains its intervening RHSM and other committed
history; a file absent from an older source is not a request to delete it.

| Accepted commit | Scope |
| --- | --- |
| `1c2bc13` | Closed-gate atomic replacement at create checkpoints. |
| `f6c39c2` | Bounded historical boot-journal five/seven-field JSON compatibility; see [journal contract](docs/historical-boot-journal-compatibility.md). |
| `8e1461f` | Namespace-witness installer fixtures isolated from global OS state. |
| `ef1ded2`, revised by `8cf5093` | Administrative release **design only**, with concurrent independent repository/TUI campaigns mandatory; see [draft](docs/admin-subnet-storage-profile-v1.md). |
| `a230a3c` | Experimental **same-root, synthetic Python lifecycle component only**; see [component authority and limits](docs/lifecycle-component.md). |
| `b8a8b3f` | Synthetic public image fixture separated from private V1 state. |
| `e4b47d9` | Concurrent image consumers contained in a fixed owned Python child. |
| `6dd5257` | Nested fixture cleanup registered before `setUp`, with lock-sentinel coverage. |

Native V2 dispatch remains **disabled**, including native inspection and cold
media execution. Uncommitted positive lifecycle settlement requires the
original live process-local owner capability; owner loss does not reconstruct
that capability. Independently valid completed commits remain readable.
Ordinary V1 first use and its blocking allocator lock remain supported.
Different allocator roots do not share exclusion.

Existing evidence is recorded in [TESTING.md](TESTING.md), especially
[scoped component acceptance](TESTING.md#latest-scoped-tester-acceptance-current)
and the three fixture sections at its start. Counts retain their original
source, harness and method/subcase boundaries. This accounting reruns none of
that evidence and grants no full-suite, native/default V2, cross-root, TUI
concurrency, or real runtime warm-launch qualification.

## Source path-group disposition

The following groups cover the inspected source-only and differing paths.
Paths are project-relative; glob notation groups related files rather than
publishing private recovery inventories. “Deferred” means preserved as
historical candidates, **not implemented completion**.

| Source / path group | Disposition |
| --- | --- |
| Lifecycle and fixture sources: `scripts/isolated_runs/lifecycle_*.py` | Accepted names only at the reviewed `a230a3c` integration contents, including newer claim authority/refusal fixes absent from older candidates. Do not copy older implementations wholesale. Source-only launchers below remain deferred. |
| Same sources: `scripts/isolated_runs/lifecycle_launch.py`, `lifecycle_molecule_bridge.py`, `lifecycle_ordinary_backend.py`, `lifecycle_warm_launch.py` | Deferred native launch, Molecule bridge, ordinary backend and warm adapter. Readiness/worker-profile and cold-media extensions outside the accepted authority/refusal boundary are dormant or blocked, not activation-ready. |
| Same sources: `scripts/isolated_runs/state.py`, `base_cache.py` | Retain accepted ordinary-V1 compatibility and component-only changes. Defer old mandatory V2 `fresh_store` / `Store.open_existing` enrollment and the fixture candidate's 30-second bounded allocator wait: they conflict with ordinary first use and blocking V1 locking. |
| Same sources: `docs/interruption-safe-lifecycle-v2.md`, `docs/lifecycle-{lease-commit,molecule-bridge,molecule-metadata,reservations,warm-launch}.md` | Historical candidate contracts deferred; they do not supersede `docs/lifecycle-component.md`. |
| Same sources: `tests/test_isolated_lifecycle_*.py`, `tests/test_isolated_allocator_wait.py` | Only reviewed integration tests are accepted. Source-only native-dependent, older-authority and bounded-wait tests remain historical, not evidence for the accepted component. |
| Fixture source: `tests/fixture_*.py`, `tests/test_isolated_*.py` outside the preceding lifecycle group | Selective fixture acceptance only as recorded above: synthetic/private separation, owned child containment, namespace isolation and cleanup/sentinel corrections. Broad older fixture rewrites, allocator assumptions and remaining consumer adaptations are deferred, not copied wholesale. |
| Admin source: `scripts/isolated_runs/admin_subnet_io.py`, `admin_subnet_release.py`, `maintenance.py` | Experimental administrative release deferred; no administrative command or release authority accepted. |
| Admin source: `scripts/isolated_runs/{admission,backends,cli,context,cooperative_stop,diagnostics,direct_network_tail_standard,failed_create,guest_control,operator_tail,processes,recovery,recovery_commands,startup_requests,state}.py` | Defer lifetime mutation wrappers and global maintenance interlock; retain reviewed integration behavior, including the separately accepted stop checkpoint fix. |
| Admin source: `tests/test_isolated_{admin_subnet_release,admission,cooperative_stop,cooperative_stop_processes,failure_diagnostics,lifecycle,managed_owned,recovery,runs,safety}.py` | Experimental release/wrapper assertions remain historical; no admin runtime qualification accepted. |
| All sources: `README.md`, `TESTING.md`; older tracked differences in `docs/{isolated-test-runs,kvm-molecule,role-integration}.md` and ordinary `scripts/isolated_runs/*.py` / `tests/test_isolated_*.py` | Preserve integration history and scoped evidence. Older descriptions, missing later fixes and source claims are not replacements for the accepted contracts or qualification. |
| Integration-only `CONTRACT.md`, RHSM documentation/modules/tests and `molecule/rhsm/prepare.yml`, plus accepted component/journal/admin/fixture additions missing from older sources | Retain committed integration content. Their absence in source inventories is baseline lag, not deferred deletion. |
| Fixture source mode-only changes: `install.sh`, `uninstall.sh`, `verify-install-kvm.sh`, tracked executable helpers under `scripts/`, and `tests/test-*.sh` | All 41 executable-bit losses are historical artifacts to preserve privately, not changes to copy. No executable modes change through this accounting. |

The old administrative experiment's `global.maintenance.lock` and
campaign-lifetime mutation wrappers conflict with mandatory unrelated-repository
TUI campaign concurrency. Authority enrollment, complete target lifetime,
mixed-tool coordination and durable publication are still unresolved. The
revised draft accepts none of that experimental implementation.

## Preservation policy and future activation

Source branch-name cleanup is conditional on a separate preservation gate:
fresh private recovery snapshots must be verified, dirty worktrees retained,
and those worktrees detached before deleting their branch names. This document
does **not** attest that those steps have already happened. Exact recovery
inventories and archive locations stay private. Deleting source branch names
does not activate their candidates or authorize discarding dirty worktrees or
verified recovery snapshots.

Future activation needs a separately reviewed authority/lifetime design,
conservative refusal and partial-publication behavior, compatible ordinary V1
operation, and source-qualified tester evidence for the intended native,
cross-root, recovery and warm paths. Administrative activation additionally
needs the draft's open enrollment, target-worker, mixed-tool and publication
decisions resolved. Genuine concurrent independent repository/TUI campaigns
must be demonstrated: no global idle requirement, unrelated-campaign drain or
campaign-lifetime allocator/maintenance lock can substitute for target-scoped
coordination. Historical candidate tests and branch deletion satisfy none of
these gates.
