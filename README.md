IDARSI-ANSIBLE-TEST-ENVIRONMENTS
================================
**COPYRIGHT** 2026 ^(ida|arsi)$ collective  
**LICENSE** MIT Licence [LICENCE](LICENCE)  
**AUTHORS**  
- Arsi Atomi <arsi@atomi.sh>
- Ida Atomi

Overview
--------

Shared host setup, pinned Ansible controller environments, and Molecule backend
tooling for Idarsi role repositories. This is **not an Ansible role**: each role
owns its scenarios, converge/verify playbooks, target OS choices, and additional
collection requirements.

This repository provides:

- Reusable host setup and three pinned Ansible controller environments.
- **Podman** for fast container-based configuration tests.
- **KVM + Kickstart** for full virtual machines, including SELinux and firewall
  behavior that containers cannot provide.
- Backend smoke scenarios and opt-in managed lifecycle helpers.

It does not manage:

- Role-specific tests, blueprints, or additional collection requirements.
- A containerized Ansible controller.
- RHEL subscription registration, credentials, or guest repository access.

Supported platforms
-------------------

| Controller operating system | Supported versions | Automated test coverage |
| --- | --- | --- |
| Rocky Linux | 10 | Shared backend-free fixtures, not a native host matrix in CI. |
| Fedora | 43, 44, 45 | Shared backend-free fixtures; bounded native Fedora 44 evidence in [TESTING.md](TESTING.md), not a full version matrix. |

Host support does not imply guest or role compatibility. In particular, Fedora
45 KVM tooling and a smoke scenario are present, but guest installation and role
behavior still require runtime validation. Recorded results and their source,
controller, and workload limits are in [TESTING.md](TESTING.md).

Repository CI runs definition and backend-free checks on Ubuntu; that runner is
not a supported installation host. Native results are separately source-qualified.

Quick start
-----------

Run the installer as your regular user on a supported host. It uses `sudo` for
host administration. For a single Podman controller environment:

```bash
git clone https://github.com/idarsi/idarsi-ansible-test-environments.git
cd idarsi-ansible-test-environments
./install.sh podman ansible-current
source .venv/ansible-current/bin/activate
cd /path/to/ansible-role
ansible-lint --profile production
molecule test -s SCENARIO
```

Replace the role path and scenario with those documented by the role. Activate
the selected shared environment before running lint or Molecule; do not create
another controller venv in the role repository. Direct Molecule execution does
not require a TUI or supervisor.

Requirements
------------

Controller host

- One of the supported operating systems above and `sudo` access for host setup.
- Git to clone the repository and access to required RPM, PyPI, and Galaxy sources.
- The selected Python interpreter from the controller table below.
- For KVM: hardware virtualization enabled and a readable/writable `/dev/kvm`.
  Log out and back in if setup adds `libvirt` group membership.

Test targets

- The role's documented container image or KVM install source/base image.
- Role-specific dependencies and collection requirements, owned by that role.
- Trusted KVM image inputs; see the isolation limitations below.

Installation and controller environments
----------------------------------------

```bash
./install.sh                         # Both backends, all three environments
./install.sh kvm ansible-current     # KVM, one environment
./install.sh podman ansible-min      # Podman, Minimum controller
./install.sh all ansible-next        # Both backends, Next controller
```

`make install` has the same defaults. Select a backend with `PROFILE=kvm`
(or `podman`) and a controller with `ENVIRONMENT=ansible-current` (or another
line). `make setup-venv` is a single-environment operation and defaults to
`ansible-current`; it does not prepare the host.

The installer prints activation commands. Each controller has its own directory
under `.venv/`; source its `bin/activate` to switch environments.
[versions.yml](versions.yml) is the authoritative dependency source:

| Environment | Python | Ansible Core | Ansible Lint | Molecule |
| --- | --- | --- | --- | --- |
| `ansible-min` | 3.9 | 2.15.13 | 6.22.2 | 6.0.3 |
| `ansible-current` | 3.12 | 2.20.8 | 26.8.0 | 26.8.0 |
| `ansible-next` | 3.14 | 2.21.3 | 26.8.0 | 26.8.0 |

These are shared test-controller pins, not a declaration of every role's
supported Ansible range. `ansible-min` requires Python 3.9: the installer provides
the parallel `python3.9` RPM on Fedora 43/44/45 without replacing system Python.
Rocky Linux 10 does not provide that RPM. Supply a compatible Python 3.9
interpreter separately there, or select Current/Next instead of the default
all-environments install. This project installs neither a third-party repository
nor a custom interpreter.

Activation exports `IDARSI_TEST_ENVIRONMENT`, the selected controller line, shared
collection paths, and configured KVM install sources. Shared collections are
`ansible.posix` and `containers.podman`; role-specific collections belong in the
role's own Galaxy requirements and Molecule dependency phase. See
[role integration](docs/role-integration.md) and the
[dependency policy](docs/dependency_policy.md).

KVM host preparation and install sources
---------------------------------------

KVM needs hardware virtualization enabled and a readable/writable `/dev/kvm`.
Setup installs QEMU/KVM and libvirt, enables `libvirtd`, prepares networks and a
base-image storage pool, and adds the invoking user to the `libvirt` group if
needed. **Log out and back in after a group membership change.** Nested KVM is
optional and off by default; see the [KVM guide](docs/kvm-molecule.md).

Legacy scenarios can use the reusable `idarsi-test` NAT network at
`192.168.250.1/24`, with DHCP addresses `.100`–`.199` and space for static guest
addresses. Managed scenarios instead use private per-generation networking.
Conflicting shared network or storage-pool definitions are refused, not replaced.

The installer reuses configured sources or looks in `/var/lib/libvirt/boot` for
Rocky Linux 9 and 10 Minimal ISOs. For missing images it displays sizes and asks
about each download before starting transfers. Accepted downloads run in parallel
and are checked against official SHA256 checksums. Either may be declined; then
configure the source needed by your scenario.

| Guest media | Activated source variable |
| --- | --- |
| Rocky Linux 9 | `IDARSI_TEST_KVM_INSTALL_SOURCE` |
| Rocky Linux 10 | `IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10` |
| RHEL 9 | `IDARSI_TEST_KVM_INSTALL_SOURCE_RHEL9` |
| RHEL 10 | `IDARSI_TEST_KVM_INSTALL_SOURCE_RHEL10` |

Existing RHEL 9/10 DVD ISOs are discovered but never downloaded. RHEL registration,
subscription credentials, and repository access are not configured by this
tooling. Fedora sources and matching Kickstarts require the preparation described
in the [KVM guide](docs/kvm-molecule.md).

After source selection, installation prepares reusable sealed OS-only qcow2 bases
under `/var/lib/libvirt/images/idarsi-test-bases`. Compatible bases skip repeated
ISO prompts and installation. Legacy Molecule guests use disposable copy-on-write
overlays with their own hostname, SSH key, and optional static address; a missing
base can also be built on the first scenario run. `KVM_BASE_IMAGE_MODE=off`
selects full ISO installation, and `KVM_BASE_IMAGE_REVISION` invalidates old bases.
The experimental managed cache has a
[separate storage and preparation contract](docs/isolated-test-runs.md#managed-local-iso-base-cache).

Base sealing and private staging-overlay customization run libguestfs
`virt-sysprep`/`virt-customize` with the direct backend. This is scoped to those
commands; VM lifecycle operations still use libvirt. Direct mode runs QEMU as the
invoking user **without sVirt confinement**, so use trusted image inputs. Staging
images remain private during customization; published bases have separately
configured libvirt-readable permissions.

Role scenarios and smoke tests
------------------------------

For new managed scenarios, start with `examples/molecule-managed-podman` or
`examples/molecule-managed-kvm` and follow the
[role integration guide](docs/role-integration.md) and
[dual-mode lifecycle contract](docs/isolated-test-runs.md#dual-mode-lifecycle-and-helper-v1).
Legacy backend guidance remains available for
[Podman](docs/podman-molecule.md) and [KVM + Kickstart](docs/kvm-molecule.md).

To exercise this repository's smoke scenarios, run from this checkout after
installing and activating the appropriate environment:

```bash
molecule test -s podman-smoke
molecule test -s kvm-smoke
```

The default KVM smoke target is Rocky Linux 10 and needs a configured install
source or compatible base. The optional tmux/serial-console wrapper is:

```bash
./verify-install-kvm.sh [rocky10|fedora44|fedora45] [/path/to/install.iso]
```

It defaults to Rocky 10, closes the tmux session on success, and retains it on
failure for diagnostics. See the [smoke guide](docs/kvm-molecule.md#test-this-repositorys-kvm-setup)
for source selection, logs, and the one-smoke-run-at-a-time limitation.

The KVM role's `kvm-lifecycle` scenario uses `scripts/test-nested-kvm` for manual,
expensive nested integration coverage of ISO and preconfigured-image blueprints.
It is not PR CI or a platform matrix; [TESTING.md](TESTING.md) records its command,
resource assertions, and limits.

Experimental managed and supervised runs
----------------------------------------

Managed scenarios support direct `molecule test/create/converge/verify/destroy`
and opt-in cooperative isolated full tests:

```bash
# From a compatible role checkout, with a pinned environment active:
"$IDARSI_TEST_ENVIRONMENT/scripts/test-run" run \
  --backend kvm --scenario MANAGED_SCENARIO
```

The helper must provide `idarsi.scenario-context/v1`, independently of the venv
location. Preserve the example environment mapping, safe collection paths, and
playbook mapping. Dependency bootstrap must resolve the validated collections
directory, not guess an ephemeral path. Legacy commands remain unchanged;
same-context concurrent direct guest use is unsupported.

Read the [full lifecycle, trust, and recovery contract](docs/isolated-test-runs.md)
before migration:

- Per-run resources and identity-checked cleanup are cooperative isolation, not
  authority to adopt old generations or delete unrelated resources.
- [Supervised Stop](docs/isolated-test-runs.md#cooperative-supervised-stop)
  drains active sealed host mutations before signalling workers. Its lock drain
  is bounded at 120 seconds; uncertainty retains the allocation. A stopped-create
  seal is not test success.
- [Existing guest proof](docs/isolated-test-runs.md#read-only-existing-guest-proof)
  is read-only, not SSH authentication or permission to mutate a guest.
- [Managed cache ownership](docs/isolated-test-runs.md#prospective-managed-cache-owned-execution)
  depends on ordinary libvirt authorization, the protected compatibility socket,
  original live supervision, and private non-exported resources. Qualified
  [local-image imports](docs/isolated-test-runs.md#prospective-supervised-local-image-imports)
  use verified immutable copies, not the original as runtime backing. Private
  inputs refuse shared copying; v3's narrow one-way SELinux label normalization
  does not imply an unchanged full security context.
- Incomplete operations can retain resources and leases. Use only supported,
  explicitly scoped [recovery procedures](docs/isolated-test-runs.md#state-cancellation-and-recovery).
  Interrupted [network-tail recovery](docs/isolated-test-runs.md#interrupted-network-tail-recovery)
  preserves the original missing seal; it is not force cleanup or general
  surviving-resource teardown.

Optional failure diagnostics are **off by default**. Add `--failure-diagnostics`
to a supervised run to request the fixed `systemd-failed-v1` profile. It collects
bounded failed-service properties and current-boot journal excerpts before
supervisor-owned deletion, not before every scenario cleanup action. It preserves
the original failure exit and grants no cleanup authority. **Best-effort redaction
is not a secrecy guarantee; KVM provisioning SSH does not authenticate host keys.**
See the [diagnostics contract](docs/isolated-test-runs.md#optional-failure-diagnostics-v1).

Normal installation does **not** install a root namespace witness or grant new
sudoers permissions. The separate
[optional historical witness](docs/namespace-witness.md) is neither a prospective
cache prerequisite nor general orphan-recovery authority.

Bounded native, headless TUI, and controller integration results are recorded in
[TESTING.md](TESTING.md) and the
[verification matrix](docs/isolated-test-runs.md#verification). They are qualified
to their producing source snapshots and workloads, not every OS/controller lane,
simultaneous guest execution, GUI visuals, consumer pin state, or release readiness.

Uninstall
---------

Destroy guests through their role scenarios before uninstalling.

```bash
./uninstall.sh
./uninstall.sh --remove-host-packages  # Optional: remove recorded installed RPMs
```

Uninstall removes the venvs and `libvirt` group membership added by this installer.
Libvirt networks remain available to other role repositories. RPMs remain unless
the explicit removal option is used; that option removes only packages recorded
as installed by this repository. An installed machine-wide namespace observer is
left in place for other users/checkouts, not automatically deleted or downgraded.
Installer state lives outside the clone under
`${XDG_STATE_HOME:-~/.local/state}/idarsi-ansible-test-environments/`.

Contributing and dependency maintenance
--------------------------------------

Update pins in `versions.yml`, regenerate requirements, and review the generated
changes:

```bash
scripts/update-dependencies
make validate
yamllint .
```

`make validate` runs shell/nested fixtures, dependency-pin checks, and lightweight
isolated-run Python tests; it starts no real backends and installs no dependencies.
`make check-python` runs that Python suite alone. Activate an existing pinned
Molecule environment to include effective-config cases; without Molecule only
those cases explicitly skip. Backend smoke tests and affected role scenarios are
separate runtime checks, not implied by these validations.

See [CONTRIBUTING.md](CONTRIBUTING.md), [TESTING.md](TESTING.md),
[dependency policy](docs/dependency_policy.md), and [SECURITY.md](SECURITY.md).
The [architecture overview](docs/architecture.md) describes the shared setup.

License
-------

This project is licensed under the [MIT](LICENCE) license.
