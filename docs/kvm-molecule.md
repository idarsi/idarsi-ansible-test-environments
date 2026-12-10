# KVM + Kickstart Molecule tests

Image-backed genuine RHEL 9/10 tests may explicitly opt into the
[owned RHSM bootstrap](rhsm-bootstrap.md). This requires pinned per-guest SSH
and a private-file provider; ordinary provisioning SSH is not credential
transport. Default-off and legacy KVM behavior remain unchanged.

The shared KVM lifecycle uses Molecule's built-in managed (default) driver and libvirt's
`virt-install` and `virsh` commands. Molecule still owns the scenario sequence:
it runs the shared create playbook, role converge and verify playbooks, then
the shared destroy playbook. No KVM driver plugin is required.

## Prepare the host (Rocky Linux 10 or Fedora 43/44/45)

Host support does not imply guest support. Fedora 45 Kickstart and smoke
scenario plumbing are present, but Fedora 45 guest installation and role
behavior remain unverified until the manual KVM smoke flow succeeds.

```bash
./install.sh kvm ansible-current
source .venv/ansible-current/bin/activate
```

This installs QEMU/KVM, libvirt, `virt-install`, SSH tools, `tmux`, and starts
the default and shared `idarsi-test` libvirt networks. The shared network uses
`192.168.250.1/24`, NAT, and a DHCP pool of `.100` through `.199`; scenarios can
assign stable addresses outside that pool. The host needs hardware
virtualization enabled and a readable/writable `/dev/kvm`. Setup adds the
invoking user to the `libvirt` group; log out and back in for that membership
to take effect. Setup creates and enables the `idarsi-test-bases` directory
storage pool at `/var/lib/libvirt/images/idarsi-test-bases` for reusable base
images. The shared `idarsi-test` network schema and the storage-pool type/target
are validated before installation; conflicting definitions are refused, never
replaced. The default network is only required to exist, be active, and have
autostart enabled; its XML schema is managed by libvirt and is not constrained
by this setup. Installation starts and enables valid existing resources as
needed. `scripts/setup-host check kvm` is
read-only and reports missing requirements. Nested virtualization is optional
and off by default. Set `IDARSI_ENABLE_NESTED_KVM=1` when running `install.sh
kvm` (or `scripts/setup-host install kvm`) to configure `nested=1` for the
detected Intel or AMD KVM module. Unsupported vendors are skipped. Existing
conflicting `/etc/modprobe.d/idarsi-nested-kvm.conf` files are preserved and
reported. This is install-only; modules are never unloaded or reloaded, so the
setting applies on a future module load. The `check` action remains read-only.
`IDARSI_TEST_KVM_BASE_DIR` is
accepted only when exactly equal to the canonical default path; custom paths
and symlink-based alternatives are unsupported to keep privileged directory
operations confined. Check the host before running Molecule:

```bash
scripts/setup-host check kvm
virsh --connect qemu:///system net-info idarsi-test
virsh --connect qemu:///system pool-info idarsi-test-bases
```

The installer reuses configured sources and searches `/var/lib/libvirt/boot`
for Rocky Linux 9 and 10 Minimal ISOs. It displays the sizes of all missing
images and collects every download decision before starting any transfer.
Accepted downloads run in parallel and each ISO is verified against its
official SHA256 checksum. Rocky 9 is exported as
`IDARSI_TEST_KVM_INSTALL_SOURCE`; Rocky 10 uses
`IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10`.

It also detects existing RHEL 9 and 10 DVD ISOs in that directory, including
versioned filenames such as `rhel-9.8-x86_64-dvd.iso` and
`rhel-10.2-x86_64-dvd.iso`. Their paths are exported as
`IDARSI_TEST_KVM_INSTALL_SOURCE_RHEL9` and
`IDARSI_TEST_KVM_INSTALL_SOURCE_RHEL10`. RHEL media is not downloaded; set
these variables to override discovery or use media at another path. Explicit
paths and URLs must end in the matching `rhel-<major>[.<minor>]-x86_64-dvd.iso`
basename; invalid overrides fail setup rather than reusing cached state. For
example, set `install_source: "${IDARSI_TEST_KVM_INSTALL_SOURCE_RHEL9}"` in a
RHEL 9 platform entry. Use a
Kickstart suited to the RHEL release. This tooling does not register guests or
provide subscription credentials/repository access; configure those as needed
for the role under test. When an ISO is discovered in the libvirt boot
directory, setup adds only missing group/other traverse bits to that directory
and group/other read bits to the ISO so an unprivileged QEMU process can open
it regardless of its group membership.

After ISO selection, `install.sh` creates a reusable OS-only base image in
`/var/lib/libvirt/images/idarsi-test-bases`. It skips the ISO prompts when a
compatible base already exists. Molecule creates a per-VM copy-on-write
overlay from the base and sets the hostname, SSH key, and optional static
network connection in that overlay. An ISO can also create the base lazily
during the first Molecule run. Set `KVM_BASE_IMAGE_MODE=off` to force the
original full ISO install path, or change `KVM_BASE_IMAGE_REVISION` to build a
fresh base after changing OS preparation. The installer prepares the
base-image directory so Molecule does not need an interactive sudo prompt.

Fedora 44 images use `.kvm-install-source-fedora44` (set up by the Fedora 44
source preparation flow) and the Fedora 44 Kickstart. To prepare the image
before running Molecule, run `scripts/prepare-kvm-base-images` from an
interactive terminal after source setup. This one-time command may prompt for
sudo credentials while fixing ownership and permissions; subsequent Molecule
runs reuse the prepared base image without prompting. The helper prepares
Rocky and RHEL images with the Rocky Kickstart, and Fedora 44 and 45 images
with their matching Fedora Kickstarts.

Fedora 45 images use `.kvm-install-source-fedora45` and
`examples/molecule-kvm/fedora-45.ks.tmpl`; set the source file to a readable
local Fedora 45 Server DVD ISO before running `scripts/prepare-kvm-base-images`.
The smoke wrapper intentionally disables base reuse to exercise the supplied ISO.

## Add the shared scenario

Copy the example files into the role repository and edit the ISO path. Use the
Kickstart template matching the guest distribution:

```text
examples/molecule-kvm/molecule.yml       -> role/molecule/kvm/molecule.yml
examples/molecule-kvm/rocky9-10.ks.tmpl  -> role/molecule/kvm/rocky9-10.ks.tmpl
examples/molecule-kvm/fedora-43.ks.tmpl  -> role/molecule/kvm/fedora-43.ks.tmpl
examples/molecule-kvm/fedora-44.ks.tmpl  -> role/molecule/kvm/fedora-44.ks.tmpl
examples/molecule-kvm/fedora-45.ks.tmpl  -> role/molecule/kvm/fedora-45.ks.tmpl
```

The Fedora 44 Kickstart uses the `@core` package group, which is available on
the Fedora Server DVD. Do not substitute `@^minimal-environment`: that
environment group is absent from the DVD repository metadata and causes
Anaconda's package selection to stall. The template explicitly adds
`openssh-server`, `sudo`, and `python3` for Molecule access and provisioning.

The KVM scenario also needs the role's existing converge and verify playbooks.
Copy those from its current Molecule scenario, or set their paths in the KVM
scenario's `ansible.playbooks` section. This keeps the same role tests running
against the new VM target.

The example config points `ansible.playbooks.create` and `destroy` at this
repository's shared playbooks. The activated venv sets
`IDARSI_TEST_ENVIRONMENT` and exposes its pinned collections, so Molecule can
run directly from the role repository:

```bash
cd /path/to/role
molecule test -s kvm
```

Each platform entry in `molecule.yml` defines:

| Key | Meaning | Default |
| --- | --- | --- |
| `install_source` | Local installer ISO or HTTP(S) install tree; optional if a compatible cached base exists | From activated venv |
| `kickstart` | Kickstart template path, relative to the scenario | Required |
| `memory_mb` | Guest memory in MiB | 4096 |
| `vcpus` | Virtual CPU count | 2 |
| `disk_size_gb` | Base and overlay qcow2 virtual disk size | 30 |
| `install_timeout` | Total seconds allowed for installation and SSH readiness | 3600 |
| `ssh_user` | Temporary guest account | `molecule` |
| `network` | Existing libvirt network | `default` |
| `ipv4_address` | Static guest address; omit to use DHCP | unset |
| `gateway` | Guest gateway when `ipv4_address` is set | `192.168.250.1` |
| `netmask` | Guest IPv4 netmask when static | `255.255.255.0` |
| `nameserver` | Guest DNS server when static | `192.168.250.1` |
| `libvirt_uri` | libvirt connection URI | `qemu:///system` |

The Kickstart template must use `@@SSH_USER@@`, `@@SSH_PUBLIC_KEY@@`, and
`@@NETWORK_CONFIGURATION@@`. The shared template selects DHCP while the base
image is installed. For each VM, the create helper generates a temporary
Ed25519 key in Molecule's ephemeral directory and injects it into a writable
overlay. It also sets that VM's hostname and, when requested, writes an
individual NetworkManager connection for its static IPv4 address. It then
waits until SSH is ready. The guest user has passwordless sudo. The example
Kickstart keeps SELinux enforcing and the firewall enabled with SSH allowed,
so roles can exercise host security settings in a real VM.

The destroy playbook removes each named libvirt guest and its managed disk. VM
names are scoped by a hash of the Molecule ephemeral directory so different
role scenarios do not collide. If a run is interrupted, `molecule destroy -s
kvm` invokes the same cleanup path. A private UUID ownership marker in that
ephemeral directory guards stop, start, and destroy against same-name foreign
domains. Existing VMs created before ownership markers were introduced are
intentionally not auto-removed; remove those legacy domains and overlays
manually after verifying their ownership.

Use a role-specific Kickstart when the target needs a different package set,
partition layout, subscription registration, or installation source. For
RHEL, provide installation media or a repository the host and guest can
access; this tooling does not store subscription credentials.

## Test this repository's KVM setup

The `kvm-smoke` scenario is a Rocky Linux 10 smoke test. RHEL install sources
are intended for role-specific scenarios; this launcher does not dynamically
switch the smoke scenario to RHEL. The scenario exercises the shared VM
lifecycle, SSH connection, Ansible converge and verify, SELinux enforcing mode,
and guest cleanup. It is configured for a Rocky Linux 10 installation ISO
available to libvirt:

```bash
source .venv/ansible-current/bin/activate
export IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=/path/to/Rocky-10-x86_64-dvd.iso
molecule test -s kvm-smoke
```

Replace the example path with an ISO that already exists on the host, or run
`install.sh kvm` and accept the Rocky 10 Minimal image download.
The smoke scenario defaults to Rocky Linux 10. Fedora 44 and 45 can also be
selected explicitly for their corresponding KVM smoke scenarios.

To run the smoke test with verbose output and watch the guest's serial console
at the same time, use the tmux wrapper:

```bash
./verify-install-kvm.sh [rocky10|fedora44|fedora45] [/path/to/install.iso]
```

The platform defaults to `rocky10`; the ISO argument is optional and follows
the platform when one is specified. When omitted
for Rocky 10, the wrapper uses
`IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10`, then the saved
`.kvm-install-source-rocky10` value. If neither is configured, it selects
`base-only:rocky10` to use an existing cached base image; if no cache exists,
configure an ISO using the argument or either source setting.
For backward compatibility, a single ISO path may still be supplied without a
platform, and it selects Rocky 10.

The upper pane runs `molecule --debug test -s kvm-smoke` with Ansible verbosity
set to level 3; the lower pane waits for the new smoke-test guest and attaches
to `virsh console`. Use
`Ctrl+]` to detach from the guest console, and `Ctrl+b` then `d` to detach from
tmux. On success, the launcher closes the tmux session and returns to the
invoking shell. If Molecule fails, the session remains open for diagnostics;
the console pane's shell remains available if its wait helper times out.
Molecule and serial-console logs remain available at the
paths printed by the launcher. The wrapper expects an installed `.venv` for the
selected Ansible environment. A local ISO source must be readable; configured
Rocky 10 HTTP(S) install sources are passed through unchanged. It saves plain
text Molecule output under
`/tmp/idarsi-ansible-test-environments/molecule-logs/` and prints the exact log
path. The serial console output is saved under
`/tmp/idarsi-ansible-test-environments/kvm-logs/`; the console pane prints its
path. Both log types older than seven days are removed at the next run. Run one
KVM smoke test at a time so the new guest can be identified unambiguously.
### Imported qcow2 guests

Platforms may use `image_path` instead of ISO `install_source`/`kickstart`.
The source must be a readable qcow2 image with an existing `KVM_SSH_USER`
account and DHCP-capable NetworkManager networking (default user: `molecule`).
The launcher validates the source, creates an owned copy-on-write overlay in
the managed base directory, customizes only that overlay (hostname and SSH
public key), and boots it with `virt-install --import`. The source image is
never modified or removed. Do not combine `image_path` with a nonempty
`install_source`. This import path is opt-in/manual; it does not replace ISO
installation coverage.

For a diagnostic Fedora 44 installation, select its scenario through the
shared wrapper (the ISO path is passed explicitly, without relying on
activation-hook state):

```bash
source .venv/ansible-current/bin/activate
./verify-install-kvm.sh fedora44 "$(cat .kvm-install-source-fedora44)"
```

Use the official Fedora Server DVD x86_64 ISO named
`Fedora-Server-dvd-x86_64-44-*.iso` (for example, the release ISO from
`https://getfedora.org/server/`). The wrapper rejects other filenames; this
filename check is a guard against accidentally installing a different distro,
not cryptographic provenance verification. Verify the ISO checksum/signature
against Fedora's published release metadata before use.

This uses `molecule/kvm-smoke-fedora44`, Fedora 44 Kickstart and the same
shared KVM create/destroy, converge, tmux, logging, and serial-console flow.
Its install timeout is 7200 seconds to allow observing the longer Fedora
installer; Rocky remains at 3600 seconds. Fedora's tmux-launched Molecule
command sets `KVM_BASE_IMAGE_MODE=off`, forcing installation from the supplied
ISO rather than reusing cached base images. With base images disabled,
`kvm-vm` does not infer an OS key from the Kickstart basename. The wrapper
requires a readable local ISO, and the scenario verifies Fedora 44 and
enforcing SELinux.

Fedora 45 follows the same manual smoke flow with
`./verify-install-kvm.sh fedora45 "$(cat .kvm-install-source-fedora45)"`,
the `molecule/kvm-smoke-fedora45` scenario and
`examples/molecule-kvm/fedora-45.ks.tmpl`. Use the official Fedora Server DVD
x86_64 ISO named `Fedora-Server-dvd-x86_64-45-*.iso`, and verify its published
checksum/signature before use. The Fedora 45 scenario verifies version 45 and
enforcing SELinux, and disables base-image reuse.

For Fedora 45, use the shared wrapper and official Fedora Server DVD x86_64
ISO named `Fedora-Server-dvd-x86_64-45-*.iso`:

```bash
source .venv/ansible-current/bin/activate
./verify-install-kvm.sh fedora45 /path/to/Fedora-Server-dvd-x86_64-45-1.1.iso
```

This is the manual verification path for `molecule/kvm-smoke-fedora45`, using
the Fedora 45 Kickstart and shared KVM/serial-console flow; until it passes,
Fedora 45 guest behavior is unverified. The filename check is not cryptographic
provenance verification; verify the ISO checksum/signature against Fedora's
published release metadata. Fedora 45 package-group and Kickstart package
availability should be confirmed by running the guest installation.
For an existing prepared base, an optional platform `image_cache` mapping
enables read-only lookup when `image_path` is omitted or empty:

```yaml
platforms:
  - name: rocky9-image
    image_path: "${MOLECULE_KVM_IMAGE_PATH:-}"
    image_cache:
      os_key: "rocky9"
      kickstart: "${IDARSI_TEST_ENVIRONMENT}/examples/molecule-kvm/rocky9-10.ks.tmpl"
      ssh_user: "molecule"
      disk_size_gb: 30
```

All four cache identity fields are required; relative Kickstart paths resolve
against the scenario directory. Lookup uses `kvm-base-image find` with argv,
the template hash and current cache revision, selecting the first readable,
nonempty regular match in C-locale filename order. It never builds, ensures,
repairs, or downloads an image. Missing templates or compatible images fail
before any VM actions; prepare the cache separately. All platform image inputs
are resolved before provisioning begins.

A nonempty explicit `image_path` always wins and retains platform `ssh_user`
(default `molecule`); invalid explicit paths fail without cache fallback.
Cache-selected images instead use `image_cache.ssh_user` for customization,
SSH readiness, and Molecule connection details, even when platform `ssh_user`
differs. Do not combine either image selector with a nonempty `install_source`.
An empty `image_path` without cache metadata fails clearly. Existing ISO-only
platforms remain unchanged. Molecule (including direct TUI invocation) performs
this resolution itself; no TUI-side cache preparation is needed.
## Managed dual-mode scenarios

For managed KVM use `examples/molecule-managed-kvm` and the
[versioned lifecycle contract](isolated-test-runs.md). The same default-driver
scenario runs directly with Molecule using `KVM_BASE_IMAGE_MODE=off` or explicit
`image_path` imports (no TUI/wrapper), or under `scripts/test-run
run --backend kvm --scenario kvm-validation` for isolated cooperative parallel
full tests. Keep its backend environment mapping. Helper v1 is required
independently of venv location; dependency bootstrap resolves the real ephemeral
collections directory before create. Direct retained guests are not safe for
same-context concurrent use. Incomplete mutations retain resources and leases
with inspection-only recovery. The legacy launcher guidance below is unchanged.

For ordinary supervised Stop, the helper first closes admission and waits up to
120 seconds for an active host mutation to finish and seal before signalling
workers. This prevents cancellation itself from cutting a healthy create short.
It does not repair an already incomplete mutation or prove cancellation of a
libvirt daemon request. See [cooperative supervised stop](isolated-test-runs.md#cooperative-supervised-stop)
for timeout, exact-run retry and verification limits.

Guest OS installation/SSH polling is cooperatively stoppable after the host
commands have completed. The worker seals `outcome: stopped` (not a ready guest
or passed test); the supervisor then stops workers and hard-powers-off exact
owned VMs through `virsh destroy UUID` before deleting their private disks and
network. It does not kill the supervisor or signal unrelated QEMU processes.
Failed/uncertain host commands remain blocked, not converted into stop seals.
## Managed ISO caching

For **supervised** managed scenarios, regular local ISO sources default to a
managed cold-build/warm-reuse base cache and per-test COW root disks. New direct
generations with managed local-ISO cache bindings refuse before allocation:
use `scripts/test-run run --backend kvm --scenario <scenario>` instead, or set
`KVM_BASE_IMAGE_MODE=off` for ordinary direct Molecule ISO installation.
URL sources and
local installation trees retain direct installation in either mode. Explicit
`image_path` keeps its existing import behavior. Managed cache entries are
separate from the legacy shell cache: truncated legacy filenames cannot prove
the full managed recipe and are not imported or used as mutable backing files.
See the [managed cache contract](isolated-test-runs.md#managed-local-iso-base-cache)
for trusted-owner permissions, immutable publication, concurrency and cleanup.
Managed caching requires separately authorized administrator preparation with
`scripts/prepare-managed-kvm-base-cache --owner <publisher-account>`, persistent
shared-read-only `virt_content_t:s0` policy and libvirt `backingStoreInput`
capability. Runtime checks actual labels, exact publisher UID and read-only
modes; it never repairs them or disables SELinux. Only the managed backing
source disables automatic DAC/SELinux relabeling; overlays remain dynamic.
This changes managed execution only; ordinary legacy launcher behavior remains.
For new **supervised** explicit `image_path` imports, the separate
[local-image owned-overlay profile](isolated-test-runs.md#prospective-supervised-local-image-imports)
qualifies and copies the original standalone image into an already prepared
publisher-owned immutable cache before allocation. It does not switch OS/source
to an ISO, fabricate ISO-build provenance or repair the original image's metadata.
Original canonical role configuration remains unchanged; execution uses the
verified copy with backing-only DAC/SELinux relabel exclusions. Root, publisher
or the explicit local NSS `qemu` account may own the read-only input, but only the
publisher-owned sealed copy is runtime backing authority. Source reads may update
atime. Direct image imports are unchanged; existing retained imports do not acquire
new authority. Earlier ISO/cache acceptance alone does not qualify this
copied-import family; see the bounded campaigns 363/364 evidence below.
This automatic copy is shared, not confidential: inputs must already permit
every POSIX class to read, and all ancestors must permit every class to search.
Private/group-restricted inputs and access/default ACLs refuse before allocation.
Search-only namespaces are permitted, but source names/paths/security details are
kept out of world-readable cache provenance. See the contract for local-filesystem
limits and the versioned sharing qualification; there is no permission repair.
Copied-cache v3 has a private publisher-owned monotonic label ledger. Only the
published copied `base.qcow2` can undergo the narrowly verified one-way
`unconfined_u` to `system_u` normalization under enforcing targeted policy and
exact fresh default path context. Full contexts remain stable within each read;
original source and other object policies are unchanged. Campaign 363's Fedora
44 original-source TUI PASS/cleanup did observe normalization, not a zero-label-
change copy (`copy_unchanged:false` stays raw). It does not validate v3 ledger code
or claim Rocky 10/Fedora 43 runtime acceptance.
Subsequent campaign **364** passed the actual original PostgreSQL TUI path using
v3, with current-only diagnostics off: create/prepare/converge/idempotence (`changed=0`)/verify/
destroy and SEALED supervisor cleanup. Lease release, absent domain/network/
writable overlay, zero workers and clear admission were independently checked.
Content/DAC remained unchanged, but full SELinux context changed through approved
one-way normalization; the same epoch ledger advanced during runtime before the
final observer, not during postruntime verification. Original source-file facts
and settings were unchanged, excluding atime; no all-ancestor ctime claim follows.
See the [source-snapshot-qualified record](../TESTING.md#original-image-tui-v3-acceptance-2026-11-28):
this is Fedora 44 evidence, not separate native power-RPC, RHEL/Rocky 10/Fedora 43
acceptance or a release pin.
Native PostgreSQL and concurrent-run verification remains tester-owned. The
[2026-11-27 bounded acceptance](../TESTING.md#bounded-managed-cache-acceptance-2026-11-27)
records earlier cold/PostgreSQL functional phases with their cleanup limitation,
then successful two-consumer warm isolation, peer survival, enforcing-SELinux
policy and sealed final cleanup. The final pair used marker-writing fixtures,
not a repeated full PostgreSQL or cold-build suite. Evidence is tied to preserved
dirty sources rather than a pinned release; the known production admission-read
race remains open. One specifically authorized retained run was separately settled
with the supported operator receipt and preserved original operations; all other
old orphans remain untouched.
