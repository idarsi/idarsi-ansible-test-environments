# Idarsi Ansible Test Environments

Optional supervised failure diagnostics are **default off**:
`scripts/test-run run --backend kvm --scenario example --failure-diagnostics ROLE`.
The fixed `systemd-failed-v1` profile retains bounded failed-service properties
and current-boot journal excerpts **before supervisor-owned deletion**, not
before every scenario cleanup action. It never changes the original failure
exit or grants cleanup authority. No role metadata, installation or privilege
fallback is needed. **Best-effort redaction is not a secrecy guarantee; KVM
provisioning SSH does not authenticate host keys.**
See the [v1 capability, lifecycle, trust and artifact contract](docs/isolated-test-runs.md#optional-failure-diagnostics-v1).
Bounded native diagnostics qualification passed on Fedora 44: a controlled
post-readiness verify failure preserved exit 2, retained private failed-service
evidence and completed SEALED supervisor cleanup. The original-role TUI plan/
capability check also passed; this was not another full PostgreSQL run or GUI
history-persistence proof. See the [acceptance and source bounds](TESTING.md#failure-diagnostics-v1-native-acceptance-2026-11-28).
The final shared-helper commit and separate TUI consumer pin updates remain
pending; earlier lifecycle acceptance alone does not qualify diagnostics.

Experimental concurrent-run isolation is available through
[`scripts/test-run`](docs/isolated-test-runs.md). It uses per-run networks,
subnets and identity-checked cleanup. It is opt-in; legacy commands are
unchanged. Direct Podman/KVM and bounded supervised isolation/cancellation
acceptance have passed on the current controller with Rocky Linux 10 guests.
See the [recorded scope and remaining matrix](docs/isolated-test-runs.md#verification)
before migrating scenarios; this is not acceptance of every supported OS or
controller line.

An existing-generation KVM target can also be checked with
[`scenario-context validate-guest`](docs/isolated-test-runs.md#read-only-existing-guest-proof).
This read-only receipt is not SSH authentication or permission to mutate a guest.
Combined proof/control passed bounded direct/supervised native KVM acceptance
on the current controller, including the Podman role's whole Rocky Linux 9/10
default scenario. See the [source-qualified matrix](docs/isolated-test-runs.md#combined-proofcontrol-acceptance).
Helper publication, consumer pin update and published-source CI remain pending;
this is not a release-readiness claim.

Interrupted supervised KVM **network-tail** destroys have an explicit
[`recover-destroy` procedure](docs/isolated-test-runs.md#interrupted-network-tail-recovery).
It preserves the original missing seal. Same-boot legacy recovery and teardown
of surviving resources remain blocked; there is no force or automatic reboot.
Maintenance preparation writes audit metadata, not cleanup.
Missing historical controller-environment annotations use a restricted measured
current-context path; conflicting recorded values still block.

This repository prepares a Rocky Linux 10 or Fedora 43/44/45 host for running
Molecule tests in Idarsi Ansible role repositories. Fedora 45 host support does
not by itself verify guest compatibility: Fedora 45 KVM tooling and a smoke
scenario are provided, but guest installation and role behavior still require
runtime validation. Molecule scenarios stay in each role and
choose one of two target backends:

- **Podman** for fast container-based tests.
- **KVM + Kickstart** for full virtual machines, including SELinux and firewall
  behavior.

The same host setup and pinned Ansible environments can be reused across role
repositories. The KVM profile prepares a reusable NAT network at
`192.168.250.1/24`, including a DHCP pool and room for scenario-assigned static
addresses. This repository does not contain role tests or an alternate
containerized Ansible controller.

## Install

Clone this repository on Rocky Linux 10 or Fedora 43/44/45 and run the
installer as your regular user. It uses `sudo` when installing host packages or writing the shared KVM
ISO into libvirt's boot directory. By default, it
prepares both backends once and installs all three Ansible venvs:

The `ansible-min` environment requires Python 3.9. The installer installs the
`python3.9` RPM on Fedora 43/44/45 without replacing the system `python3`.
Rocky Linux 10 does not provide that RPM; to install all environments there,
provide a compatible `python3.9` interpreter separately before running the
installer. No third-party repository or custom interpreter is installed by
this project.

```bash
./install.sh
source .venv/ansible-current/bin/activate
git clone https://github.com/idarsi/ansible-iac-role-postgresql.git
cd ansible-iac-role-postgresql
ansible-lint --profile production
molecule test
```

The installer reports activation commands for `ansible-min`, `ansible-current`,
and `ansible-next`. Choose an environment by sourcing its activation script.
Install only one backend or choose a single Ansible line with:

```bash
./install.sh podman ansible-min
./install.sh kvm ansible-next
```

`make install` uses the same all-environments default. Set
`ENVIRONMENT=ansible-next` (or another supported line) to install only one
environment; `make setup-venv` remains a single-environment operation and
defaults to `ansible-current`.

Normal KVM installation (`./install.sh kvm` or `make install PROFILE=kvm`) does
**not** install a root namespace witness. New supervised managed-cache generations
use the prospective [cooperative owned-resource contract](docs/isolated-test-runs.md#prospective-managed-cache-owned-execution):
ordinary libvirt authorization, the protected local compatibility socket,
original live supervision and private non-exported owned resources. No sudo
witness or new sudoers grant is required for that execution path.
New supervised qualified local `image_path` imports use a
[distinct copied-import profile](docs/isolated-test-runs.md#prospective-supervised-local-image-imports):
the selected standalone image is copied byte-for-byte into the prepared immutable
cache before allocation. The original image, role input and selected OS are unchanged;
only the verified copy becomes the runtime backing. This is not ISO-build provenance.
Automatic shared copying requires already-readable input and searchable ancestors
for every POSIX permission class, with no access/default ACLs. Private images refuse;
original paths/security provenance remain private, not in shared cache metadata.
Copied-cache v3 permits only an enforcing-targeted, fresh-path-policy-verified
one-way SELinux user normalization on the published copied base. A private
monotonic epoch ledger prevents reversal; old entries are not silently enrolled.
The actual original PostgreSQL TUI path passed bounded v3 campaign 364, including
SEALED cleanup, on the Fedora 44 controller. See the
[source-qualified acceptance and limits](TESTING.md#original-image-tui-v3-acceptance-2026-11-28);
approved label normalization is distinguished from unchanged copy content/DAC.
Ordinary direct image imports retain their existing lifecycle.
The separate [optional historical namespace witness](docs/namespace-witness.md)
is not a cache prerequisite or general orphan-recovery authority.

For the KVM profile, the installer reuses configured install sources or
searches `/var/lib/libvirt/boot` for Rocky Linux 9 and 10 Minimal ISOs. If any
are missing, it displays all missing image sizes and asks about each one
before starting downloads. Accepted images download in parallel, are checked
against their official SHA256 checksums, and are stored in
`/var/lib/libvirt/boot`. The selected sources are exported when you activate
the venv: `IDARSI_TEST_KVM_INSTALL_SOURCE` for Rocky 9 and
`IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10` for Rocky 10. Either image can be
declined; set its corresponding variable before running a scenario that needs
it. After selecting an ISO, `install.sh` performs the one-time installation
and saves a sealed OS base qcow2 under
`/var/lib/libvirt/images/idarsi-test-bases`. If a compatible base is already
there, the ISO prompt and installation are skipped. The installer prepares
that directory for the invoking user, so Molecule can create and remove guest
overlays without an interactive `sudo` prompt.
During base-image sealing and per-VM private staging-overlay preparation,
libguestfs' `virt-sysprep` and `virt-customize` commands use the direct backend.
The backend setting is scoped to those commands; it keeps private images away
from the system QEMU service account and avoids libvirt appliance networking.
Direct mode runs QEMU as the invoking user, without sVirt confinement, so these
operations have less host-level isolation and rely on trusted image inputs.
VM lifecycle operations continue to use libvirt without inheriting the
libguestfs backend setting. The base-image staging file is mode 0600 during
customization and sysprep; afterward, the published base image receives its
separately configured libvirt-readable permissions. VM overlays are created
inside a private temporary directory.

RHEL 9 and 10 DVD ISOs already present in `/var/lib/libvirt/boot` are also
detected (for example, `rhel-9.8-x86_64-dvd.iso` and
`rhel-10.2-x86_64-dvd.iso`). Their paths are exported as
`IDARSI_TEST_KVM_INSTALL_SOURCE_RHEL9` and
`IDARSI_TEST_KVM_INSTALL_SOURCE_RHEL10`; these images are not downloaded by the
installer. Set either variable explicitly to use media elsewhere. RHEL
subscription registration and repository access are not configured by this
tooling, so use a role-appropriate Kickstart and provide any required guest
subscription or repository access yourself.

Molecule creates a small copy-on-write qcow2 overlay per VM from that base,
then sets the VM hostname, SSH key, and optional static address in the overlay.
Tests therefore start from the same clean OS state without reinstalling the
OS. If only an ISO is available, the first Molecule run builds the base before
creating its guests. Set `KVM_BASE_IMAGE_MODE=off` to use the legacy full ISO
installation path. Set `KVM_BASE_IMAGE_REVISION` to a new value when you need
to invalidate old base images.

The available Ansible Core and Ansible Lint versions are pinned in
[versions.yml](versions.yml):
`ansible-min` (Ansible Core 2.15.13, Ansible Lint 6.22.2),
`ansible-current` (Ansible Core 2.20.8, Ansible Lint 26.8.0), and
`ansible-next` (Ansible Core 2.21.3, Ansible Lint 26.8.0). Each has a separate
`.venv/` directory. Activate the chosen venv before running Molecule; activation
exports the shared tooling path and collection path to the role's scenario.

Role repositories must define their Molecule scenarios to use the desired
backend. See [role integration](docs/role-integration.md), the
[Podman guidance](docs/podman-molecule.md), and the
[KVM + Kickstart guide](docs/kvm-molecule.md).

The KVM role's `kvm-lifecycle` scenario invokes this repository's
`scripts/test-nested-kvm` harness. It exercises ISO and preconfigured-image
blueprints and verifies requested memory, vCPUs, and disk capacity from
libvirt: 2048 MB/2 vCPUs/10 GB for ISO and 1024 MB/1 vCPU/10 GB for the
preconfigured image clone. This is manual, expensive nested integration coverage (one Rocky 10
host/guest combination), not PR CI or a platform matrix; see
[TESTING.md](TESTING.md) for the exact role command and limitations.

This repository also has standalone smoke scenarios: run
`molecule test -s podman-smoke` for Podman, or
run `molecule test -s kvm-smoke` for KVM after `install.sh kvm`. The first KVM
setup creates the base image; later tests boot disposable overlays and start
much faster.

## Uninstall

Run `./uninstall.sh` to remove the venvs and any `libvirt` group membership
added by the installer. Libvirt networks remain available for other role
repositories. RPM packages remain installed unless you explicitly
run `./uninstall.sh --remove-host-packages`; that option removes only packages
recorded as installed by this repository. Destroy KVM guests from their role
scenarios before uninstalling.

Uninstall leaves the machine-wide namespace observer in place for other
users/checkouts; it is not automatically deleted or downgraded.

Installer state is stored outside the clone under
`${XDG_STATE_HOME:-~/.local/state}/idarsi-ansible-test-environments/`.

## Maintain dependency pins

`versions.yml` is the source for the Ansible, Python, Ansible Lint, Molecule,
and shared collection pins. Update the generated environment requirements with:

```bash
scripts/update-dependencies
make validate
```

Role-specific collections belong in the role's own Galaxy requirements file;
they are not installed globally by this repository. Repository checks run with
`make validate` and `yamllint .`.

## Managed scenario lifecycle

Managed examples support both direct `molecule test/create/converge/verify/destroy`
and isolated cooperative parallel full tests through `scripts/test-run run`.
Direct use requires neither a wrapper nor TUI. Use a checkout providing
`scripts/scenario-context` schema `idarsi.scenario-context/v1`, independently of
the controller venv layout. See [the lifecycle contract](docs/isolated-test-runs.md)
for setup, dependency bootstrap, preflight JSON and incomplete-operation recovery
limitations. Legacy scenarios retain their existing behavior.

Supervised Stop closes admission and lets an active sealed host mutation finish
before signalling worker sessions, rather than interrupting a healthy create.
The resource-lock drain is bounded at 120 seconds; timeout or missing completion
proof retains the allocation. See [cooperative supervised stop](docs/isolated-test-runs.md#cooperative-supervised-stop)
for exact-run retry and the remaining backend recovery limitations.
KVM guest installation/SSH polling can stop at a completed-host-command boundary;
cleanup then uses exact-UUID `virsh destroy` for forced guest poweroff before
private disk/network removal. A stopped-create seal is not test success.

## License

This project is licensed under the [MIT](LICENCE) license.
