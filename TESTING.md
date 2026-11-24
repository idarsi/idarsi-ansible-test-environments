# Testing

## Finite guest refusal diagnostics

This change has only resource-free focused fixtures, not a new native runtime
pass. The seven-key success proof and all existing validation/locking/admission
guards remain; no retries, throttling or recovery-source pin changes are made.
Each category is exercised at its owning boundary with private synthetic state
and mocked native observations, not merely by constructing the diagnostic type.
The real private fixture resource lock is held to distinguish busy acquisition
from unsafe mode/replaced inode; body exceptions cannot impersonate lock busy.
Unknown exceptions with unsafe `__str__` and secret canaries never enter output.

The existing-only child is launched only against private malformed fixture
protocols to prove category round-trip and bytecode/source immutability. Process
launch/timeout/signal/output-bound cases are mocked. One active installed-lane
success fixture compares real ordinary/existing-only config JSON and snapshots
private files; it does not execute Molecule/backend lifecycle or use global state.

Use the already approved environment and opt in explicitly to that single
installed-lane fixture (not the older whole installed matrix):

```bash
PYTHONDONTWRITEBYTECODE=1 IDARSI_TEST_INSTALLED_CONTROLLERS=1 PYTHONPATH=tests \
python -B -m unittest \
  test_isolated_existing_config.InstalledBridgeTests.test_refusal_amendment_preserves_active_installed_bridge_success_and_source
```

The implementation handoff records exact focused selectors and minimum/current/
next results. No new environment, dependency or CI/runtime/publication claim
follows from these checks.

## Existing KVM guest target validation checks

Resource-free focused checks, from the existing approved controller:

```bash
PYTHONPATH=tests python -B -m unittest \
  test_isolated_guest_validation test_isolated_existing_config -v
```

Synthetic private generations exercise the four-field bounded input and fixed
seven-field output, direct published context, supervised live-worker ancestry
without registration, closed/stale/foreign admission refusal, missing/busy
locks, connection overrides, changed configuration, incomplete create history,
unsafe key/pointer/instance artifacts, foreign domains/networks/interfaces and
controller-address aliases. All native backend observations are mocked; helper
allocation/save/mkdir/resource-mutation/worker-stop paths are forbidden during
those fixtures.

Bridge fixtures deliberately omit `linkinfo` from ordinary `ip -j link show`.
Guest validation separately queries only its owned bridge with `ip -d -j link
show dev BRIDGE`, requires bridge kind, and matches its exact name/index/MAC to
ordinary discovery. Missing/ambiguous/malformed or replaced observations refuse.
Ordinary network cleanup snapshots retain their existing nondetailed query.

The opt-in installed-config fixture uses existing minimum/current/next interpreters,
with private role/base/.env/cache/state fixtures. It compares ordinary and
existing-only installed parser results (including original PATH/TMPDIR/
ANSIBLE_LOCAL_TEMP/ANSIBLE_LOG_PATH interpolation and `.env` overrides), observes source/base/env
changes and refuses selector mismatches or missing state/inventory/cache paths.
Before/after snapshots compare file bytes/modes/mtime and directory membership/
modes outside transient scratch; directory timestamps and read atime are not
forensic invariants. Existing external invocation/`.env` log sentinels stay
unchanged; processing/dependency logs are confined to private scratch. Scratch
cleanup (including logs on success/error), private child-log mode and fixed
wrapper-argument rejection have separate focused tests. No VM, backend inventory, real retained Store, installs
or shared-controller environment changes are involved.

These checks are not runtime target/SSH identity acceptance; see
the [action contract](docs/isolated-test-runs.md#existing-kvm-guest-target-validation-experimental).
Full suites, concurrency, crash boundaries and authorized fresh-resource
native acceptance remain tester-owned after review.

The installed three-lane fixture is **explicit opt-in**, separate from portable
units and wire-protocol tests:

```bash
IDARSI_TEST_INSTALLED_CONTROLLERS=1 PYTHONPATH=tests python -B -m unittest \
  test_isolated_existing_config.InstalledBridgeTests -v
```

It requires all three already installed approved controller lanes. Explicitly
requested missing/incompatible lanes fail with `BLOCKER/MISSING` or
`BLOCKER/INCOMPATIBLE`; no tools are installed and real controller binding is
not bypassed. Default discovery skips only this declared integration class.
The clean-layout regression runs portable scratch/input-schema tests without
any repository `.venv`, and checks that opting in there fails rather than skips.
GitHub CI installs current Molecule globally for its ordinary effective-config
cases; it does **not** provision or claim the three approved controller lanes.
Its default checks retain portable coverage, not installed-lane acceptance.
Use an existing approved `TMPDIR` when local workspace policy requires one;
these commands do not require a workspace-specific temporary directory.

The installed minimum-lane fixture lets ordinary Molecule create `state.yml`
under umask 022 and verifies its genuine 0644 file is accepted unchanged.
Separate tests cover finite safe Molecule-state modes (0600/0640/0644), unsafe
modes, aliases, hardlinks, foreign ownership and size limits, without relaxing
private helper/key file requirements. The public executable is also exercised
without `-B` or bytecode environment flags in a cache-free source copy, on both
refusal and a valid private mocked-config capabilities path.

## Controller binding with an existing environment alias

The supervised config bridge compares canonical approved lane paths with the
actual activated interpreter prefix. A helper worktree may therefore reference
an already approved environment through a local `.venv` directory symlink;
this is a tooling alias, not a new environment or dependency installation.
Never commit that alias or its machine-local target. Activate the original
environment normally and explicitly bind `IDARSI_TEST_ENVIRONMENT` to the
source checkout being tested; do not override `VIRTUAL_ENV` or `sys.prefix`.
Missing/broken lane candidates approve nothing, without requiring unrelated
lanes to be installed. Recovery's separate executing-context checks are unchanged.

Focused mocked binding checks (no backend or real Molecule config execution):

```bash
PYTHONPATH=tests /path/to/approved-controller/bin/python -B -m unittest \
  test_isolated_config_protocol.BridgeBindingTests -v
```

Fixtures cover ordinary and aliased lanes, real-prefix equality, wrong helper
roots, missing activation, unapproved prefixes, system Python, missing/broken
aliases, unrelated uninstalled lanes and executable-parent/file refusal.
Actual supervised config cases on each controller lane remain tester-owned.

## Logical platform-name compatibility checks

Use the existing approved controller interpreter, without installs:

```bash
PYTHONPATH=tests /path/to/approved-controller/bin/python -B -m unittest \
  test_isolated_runs.ValidationTests test_isolated_runs.LongNameBackendTests \
  test_isolated_recovery_review.ExecutingContextTests -v
```

These focused fixtures cover both backends' 1-63 ASCII logical names,
40/41/45/63 boundaries, the existing experimental names, 64-character and
unsafe-input refusal, unchanged count/duplicate/option/data-disk constraints,
validation before allocation in both entry paths, exact inventory/hostname
arguments and UUID physical identities, and exact recovery source-pin refusal
after source modification. Backend commands are mocked; private temporary
Store files are not real generations or runtime hostname interoperability
acceptance. Full suites and authorized runtime verification remain tester-owned.

## Retained empty network-tail profile checks

Use the existing approved controller, without installs:

```bash
.venv/ansible-current/bin/python -B -m unittest discover -s tests -p 'test_retained_tail*.py' -v
```

Synthetic private Stores and mocked driver/package/service/procfs fixtures cover
non-writing dry-run, explicit acceptance/plan binding, exact same-boot empty-tail
eligibility, missing current/next historical annotations, writer/PID-reuse/
session/gate refusal, transient generated XML and repeated dependency guards,
UUID/name/bridge absence, profile/version/service/hook contradictions,
gated worker admission, acquisition-only bounded lock waiting, lock replacement/
timeout/body-error refusal, five preterminal write boundaries (before and after
replace), and the separate terminal-publication boundary. Tests require a
successful parent-authored nonterminal `settlement_verified` save before a
terminal candidate containing the same evidence. Terminal-save failure reports
`terminal_commit_unconfirmed`, with no rollback or promise of a retained lease;
replace-visible `cleaned` is allowed. Retry tests reread both actual states,
reprove current settlement and require successful terminal republish/fsync,
including no-worker finalization from a parent-verified attempt. Further cases
cover backend-cleared intent, unchanged original operation history/missing seal,
unreadable/conflicting retry refusal and native cleaned inspection compatibility. A small
serialized exact-UUID model documents why a delayed old destruction cannot
create/reuse a network; it is **not live libvirt concurrency acceptance**.

`exact-uuid-destroy-v1` is implemented only for the fixed Fedora 44/libvirt
`12.0.0-3.fc44` profile and requires two **operator assumptions**, not measured
historical hook/namespace attestation. No real dry-run, backend call, retained
state read, signal, recovery/apply or TUI acknowledgement belongs to developer
verification. Review/security review and tester-owned authorized runtime
qualification remain required. This profile is for the four separately selected
known empty network tails, not the three other disk/guest/create tails or an
all-seven cleanup claim. See the
[profile contract](docs/isolated-test-runs.md#retained-empty-network-tail-maintenance).

The actual-child handoff fixture is **tester-owned** and skipped by default:

```bash
IDARSI_TEST_RETAINED_CHILD_HANDOFF=1 .venv/ansible-current/bin/python -B \
  -m unittest discover -s tests -p 'test_retained_tail_handoff.py' -v
```

It uses only a real gated owned child and private temporary lock/marker files,
not libvirt or retained user resources. The readiness marker records actual lock
acquisition entry while the parent still holds the lock, not merely child startup.
The opt-in `test_retained_tail_process.py` suite additionally uses private
synthetic Stores for a real ten-second busy deadline, unsafe/replaced inode and
body-exception refusal, SIGKILL after terminal replace before directory fsync,
and two consecutive terminal directory-fsync I/O errors with independent
concurrent allocator readers. It verifies prior parent-authored nonterminal
settlement, honest uncertainty, fresh retry proof and successful republish/fsync.
Run all opt-in retained-tail cases with the same environment variable and
`-p 'test_retained_tail*.py'`. These are process-death and injected I/O boundaries,
not power-loss, host-filesystem corruption or live libvirt concurrency proof.
The tester owns this acceptance after reviews.

## Future controller-binding and normal network-reference checks

From the existing approved controller (no installs or new venv):

```bash
source .venv/ansible-current/bin/activate
python -B -m unittest discover -s tests -p 'test_isolated_config_protocol.py' -v
python -B -m unittest discover -s tests -p 'test_isolated_network.py' -v
```

Bridge fixtures mock Molecule's filtered exports and actual process bindings:
current/next capture, scenario override refusal, unrelated-secret omission,
normal interpreter symlinks, missing/conflicting supervised activation before
allocation/workers, and direct missing-key compatibility. Network fixtures mock
all backend/kernel queries: two persistent shutoff dangling names across four
distinct target networks, denied live/active-inactive/unknown-state/actual/extra
source forms, later owned references, collisions/duplicates/missing bridges,
and two independently fresh snapshots with changed facts or query failures.
These are source-level tests, not backend acceptance or historical cleanup.
The tester owns full suites, native libvirt feature-baseline checks on supported
host lanes, and any separately authorized fresh-resource runtime validation.
No historical manifests or retained resources need to be read or modified.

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

`recover-destroy` has **no teardown-driver profile**. Present networks always block;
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

This repository prepares a reusable Rocky Linux 10 or Fedora 43/44 host for Molecule tests in
Idarsi Ansible role repositories. The shared controller venv supports two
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
In particular, `ansible-min` (Core 2.15) cannot target Fedora 44's default
Python 3.14; use a compatible controller line for that guest. Pins remain
environment-specific.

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

The KVM diagnostic smoke tests include Rocky 10 and Fedora 44. A focused
launcher mapping test mocks tmux and host checks; it verifies Rocky's default
mapping and the explicit Fedora 44 mapping without starting KVM. The Fedora 44
wrapper requires an official Fedora Server DVD ISO filename and disables base
image reuse to ensure the supplied ISO is actually tested. It permits a
7200-second installation and remains a manual KVM check, not part of
`make validate`.
The VM-free `bash tests/test-prepare-kvm-base-images.sh` fixture verifies all
five OS source/template mappings with mocked base-image and host-permission
commands; it does not prepare images or alter host directories.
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
Activation reads `.kvm-install-source-fedora44` as literal single-line data
(including spaces and a missing final newline), only when
`IDARSI_TEST_KVM_INSTALL_SOURCE_FEDORA44` is unset or empty; explicit nonempty
overrides win. Normal environment creation installs the same hook.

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
