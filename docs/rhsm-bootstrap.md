# Opt-in RHEL test registration

This is a test-only, default-off extension to the existing owned-generation
KVM lifecycle, not production subscription management. It is implemented for
image-backed genuine RHEL 9 and 10; runtime qualification requires separate
operator permission. Rocky Linux and Fedora never register or read the provider.
No new Galaxy collection or controller Python dependency is required.

## Prerequisites and integration

The image must already contain a working system D-Bus, `subscription-manager`,
`python3-dbus`, Python 3, CA certificates, SSH with an Ed25519 host key, and
noninteractive root access via `sudo -n`. Prepare these dependencies through
authorized Red Hat installation media or already-authorized Red Hat content.
The helper does not bootstrap packages from an unregistered CDN or add alternate
repositories. It does not weaken TLS, package signatures, SELinux or firewalls;
preflight also refuses an existing insecure RHSM TLS configuration.
ISO-only guests without an injected per-guest public-key binding refuse RHSM
delivery; they do not downgrade to ordinary provisioning SSH.

An opted-in role imports this shared task file **before package preparation**:

```yaml
- name: "Prepare authorized RHEL test content"
  ansible.builtin.include_tasks: "{{ lookup('env', 'IDARSI_TEST_ENVIRONMENT') }}/molecule/rhsm/prepare.yml"
```

The task uses gathered `ansible_facts.distribution == 'RedHat'`, major 9 or 10,
`inventory_hostname`, and the ordinary activated Molecule environment:
`IDARSI_TEST_ENVIRONMENT`, `MOLECULE_PROJECT_DIRECTORY`, and
`MOLECULE_SCENARIO_NAME`. There are no custom task variables. It delegates the
secret-free controller command to localhost with `become: false`; root access
occurs only inside the owned guest. Check mode skips the command entirely.
The controller independently checks the real guest release package and facts.

Direct Molecule execution remains supported, without TUI:

```bash
export IDARSI_TEST_RHSM_ENABLED=1
export IDARSI_TEST_RHSM_CREDENTIAL_FILE=/private/operator-controlled/rhsm.json
molecule test -s kvm-rhel9-rhel10-tests
```

Use an actual role-owned scenario name and the existing pinned environment.
Enable the feature **before create** so that the image-backed guest receives a
fresh pinned SSH host key. Enabling only at converge refuses older guests.
The command behind the task is:

```text
scenario-context rhsm-prepare --backend kvm --role ROLE --scenario SCENARIO --guest LOGICAL
```

It requires an already-created, unchanged owned generation and the existing
direct or supervised handoff/session provenance. It never allocates a generation,
starts a stopped guest, falls back from an invalid handoff, or adopts a remote
host from request data.

Supervised consumers may require `result.rhsm_bootstrap` to equal:

```json
{"protocol":"rhsm-bootstrap:v1","credential_providers":["private-file-v1"],"transport":"pinned-ssh-private-dbus-v1","cleanup":"owned-consumer-v1"}
```

Opted-in TUI scenarios declare `execution.rhsm_bootstrap: "rhsm-bootstrap:v1"`
in their role-test metadata and must validate the matching helper before
allocation. Ordinary CLI execution uses the same shared hook.

## Credential provider

### Standalone shared-root preflight

Before selection or credential-file creation, callers can probe the helper's
authoritative exclusions without resolving a role or initializing run state:

```text
scenario-context rhsm-preflight --credential-file ABSOLUTE_PATH
```

No role, scenario, guest, backend, root override or enablement argument is
accepted. The command branches before Store initialization, configuration
resolution or the Molecule bridge. It emits one exact-key JSON line of at most
256 bytes, including malformed arguments and failures:

```text
{"protocol":"rhsm-credential-preflight:v1","status":"allowed"|"refused"|"unavailable"}
```

`allowed` exits 0; `refused` and `unavailable` exit 1. No path, environment,
exception or stderr detail is emitted. KVM capabilities advertise the sibling
`rhsm_credential_preflight: "rhsm-credential-preflight:v1"`; the existing
`rhsm_bootstrap` object, protocol and JSON shapes are unchanged. The reason
vocabulary preserves all 19 legacy codes and adds 28 finite command/failure
codes described under [bounded command diagnostics](#bounded-command-diagnostics).

The probe checks the actual shared-helper source root and
`Store.default_root()`, derived from the current real UID's passwd home plus
`.idarsi-test-runs`, **not** `$HOME`. Exclusion roots canonicalize existing
ancestors strictly, including aliases; only verified unambiguous missing
suffixes are treated prospectively. Permission errors, dangling symlinks and
loops are not treated as missing directories. Candidate paths reject `//` and
`..`, and existing components/destination are checked through no-follow
directory-FD metadata operations. Existing destinations must be UID-owned,
regular, mode 0600 and single-link, with safe provider ancestors; FIFOs and
symlinks refuse without opening them. Real/effective UID mismatch also refuses.
Missing store roots or destination directory suffixes may be allowed without
creating anything or promising future creation permissions.

There are no credential-content reads, writes, directory creation, registry
locks/allocation, configuration parsing, subprocesses, guest discovery, or
explicit SSH/RHSM/network operations in this probe. The required passwd lookup
can invoke network-backed OS NSS; strict-offline deployments must provide
trusted local account lookup (and local metadata paths). The helper adds no NSS
override, account framework, package, service or host security-policy change.

`allowed` means only that the shared helper's known-root/metadata policy passed
at that instant. It does not validate JSON contents, credentials, subscription
readiness, every application artifact root, bind-mount aliases or malicious
same-UID namespace concurrency. TUI owns checks for its state, history,
coordination/source and selected role/scenario ephemeral roots before creation
and dispatch, and must recheck after selection changes. There is no approval
cache. Registration still checks role/store/generation/effective-ephemeral
exclusions and reads the provider through validated opened FDs.

Only these reserved environment names are accepted:

* `IDARSI_TEST_RHSM_ENABLED`: exactly `0` or `1`, default `0`.
* `IDARSI_TEST_RHSM_CREDENTIAL_FILE`: absolute local reference, not file contents.

The operator supplies the provider later; implementation and unit tests never
read existing operator credentials. The file's exact JSON shape is:

```json
{"schema":"idarsi.rhsm-credentials/v1","org_id":"900000000000000001","activation_key":"KEY_PLACEHOLDER"}
```

The file must be owned by the controller UID, mode 0600, regular, singly linked,
bounded to 16 KiB, without duplicate keys, symlink components, extra fields or
control characters. Filesystem references and exclusion roots reject double
leading slash forms (`//...`) and `..` traversal components before containment
checks; Linux aliases cannot turn a path inside an excluded artifact tree into
an accepted provider. This also applies to host-private-key root/temp references.
The organization ID is 1–64 ASCII decimal digits; the
numeric example above is a dummy, not an operator organization. Activation keys
are nonblank printable Unicode, at most 1024 code points / 4096 UTF-8 bytes.
Values are never normalized, trimmed or rewritten. Its ancestors must be
trusted, with a private owned 0700
anchor; a root-owned sticky temporary ancestor is accepted only with that private
anchor below it. The provider must be outside all Git repositories, role/helper
trees, authoritative run state, ephemeral directories and generation artifacts.
Opened directory/file descriptors, not a validate-then-open pathname, enforce
the boundary. Registration reads it fresh only after guest eligibility,
ownership and prerequisite checks. Opt-out, non-RHEL and Ansible check mode do
not read it.

The following finite unsafe aliases are rejected even when disabled, before
Molecule configuration capture: `RHSM_KEY`, `RHSM_ACTIVATION_KEY`,
`RHSM_PASSWORD`, `IDARSI_TEST_RHSM_ORG_ID`,
`IDARSI_TEST_RHSM_ACTIVATION_KEY`, `IDARSI_TEST_RHSM_USERNAME`, and
`IDARSI_TEST_RHSM_PASSWORD`. Unknown `IDARSI_TEST_RHSM_*` names also fail closed.
This is not a promise to sanitize arbitrary unrelated legacy environment values.
Never put organization/key values in environment, CLI arguments, inventory,
Ansible task variables, TUI configuration, manifests, diagnostics or logs.

## Transport and content scope

Before boot, the helper generates a fresh per-guest host key and injects it
through the existing `virt-customize` operation into only the owned overlay.
Host-private-key placement ignores inherited `TMPDIR`: only the existing
standard Linux runtime root `/run/user/UID` is considered. It must already be
owned by that UID and mode 0700, with trusted no-follow ancestors. The helper
does not create/repair that root, trust `XDG_RUNTIME_DIR`, or fall back to another
temporary location if it is missing or unsafe. This is an opt-in prerequisite;
default-off provisioning is unchanged.

Before key generation the selected root and fresh private leaf are checked
against Git/bare-Git ancestors, helper/role trees, authoritative state,
generation directories and effective Molecule ephemeral paths. Inherited
`TMPDIR` is treated as an additional possible artifact/collector exclusion,
not as a placement hint. If it contains the selected runtime location, delivery
refuses instead of choosing an unchecked fallback. Runtime collection must not
include this private OS runtime root. Each leaf is exclusively created mode
0700; generated host-private material must be regular, singly linked, UID-owned
and mode 0600. The public file is also made mode 0600 on the controller.
Existing files/directories/symlinks are never adopted or overwritten.

Normal returns and exceptions remove the generated host-key files in `finally`
before artifact collection. **SIGTERM and SIGKILL do not guarantee Python
`finally` execution.** A hard termination may therefore leave a private runtime
leaf: the safety boundary is its checked location outside source/run/artifact
trees and its private ownership/permissions, not a promise of signal cleanup.
There is no orphan-GC framework. Same-UID malicious mutation, root compromise,
and collectors deliberately reading outside their declared artifact trees are
not isolation boundaries provided by these permissions.

Only the expected public key,
guest UUID and owned SSH address/user/identity binding persist. RHSM transport
uses an explicit private per-run known_hosts file, `StrictHostKeyChecking=yes`,
Ed25519, batch mode, no agent/forwarding and no PTY. It never uses ssh-keyscan,
TOFU or disabled host-key checks. Legacy non-RHSM provisioning SSH is unchanged
and is **not** credential transport.

A static Python adapter receives bounded JSON only on SSH stdin. Registration
uses the official RHSM `RegisterServer.Start("C")`, private Unix-socket D-Bus
connection, `RegisterWithActivationKeys` (`sasa{sv}a{sv}s`), and
`RegisterServer.Stop("C")` in `finally`. There is no CLI-register fallback,
upstream-module fallback, monkeypatch, auto-attach or pool selection.
RHEL 10 requests `enable_content: "1"`; RHEL 9 does not assume that option.
This is content-only registration: no rhc connect, analytics or remote management.

Only the matching `rhel-MAJOR-for-ARCH-baseos-rpms` and
`rhel-MAJOR-for-ARCH-appstream-rpms` are enabled, for x86_64, aarch64, ppc64le or
s390x. The content check requires actual package visibility for `openssl` and
`acl` individually from those authorized repositories (installed-only
`@System` entries are insufficient); it does not treat SCA's disabled overall
subscription status as failure.
Native output, D-Bus replies and exceptions are never forwarded; errors are
finite safe codes.

### Bounded command diagnostics

The existing `reason` field additionally accepts
`guest-command-COMMAND-FAILURE`, with these exact allowlisted components:

* `COMMAND`: `release-rpm`, `prerequisites-rpm`, `identity`, `unregister`,
  `repos-enable`, `dnf-list-openssl`, or `dnf-list-acl`.
* `FAILURE`: `timeout` (including waiting after captured streams close), `nonzero`,
  `output-limit`, or `spawn` (the native process could not be started).

Only a nonzero `repos-enable` additionally accepts these exact safe codes:

* `guest-command-repos-enable-no-repositories`: the tool reports
  `This system has no repositories available through subscriptions.`
* `guest-command-repos-enable-requested-repository-unavailable`: the tool reports
  `Error: '<repoid>' does not match a valid repository ID. Use "subscription-manager repos --list" to see valid repositories.`
  for one or both of the two statically requested platform repository IDs.

These C-locale templates are validated against upstream
[`ReposCommand._set_repo_status`](https://github.com/candlepin/subscription-manager/blob/5e094e3d9d00f6935405127f4a2c2f85e8adc8b7/src/subscription_manager/cli_command/repos.py),
not proof of an installed downstream version's behavior. They classify a
tool/service-reported condition, not an entitlement diagnosis. Unknown,
malformed or conflicting reports retain `guest-command-repos-enable-nonzero`.
Exact requested-repository success lines may accompany the unavailable report
because multiple enable actions are not atomic; this still fails preparation.
Other additional text, including a different repository ID, remains generic.
No native text is exported. A zero exit is never classified by these templates.

Labels identify fixed adapter call sites and allowlisted conditions; they never
embed argv, credentials, package output, exception messages or server responses. No raw exit
code, stdout, stderr, URL or native exception detail is exposed. For example,
`scenario-context: RHSM guest-command-dnf-list-acl-timeout` identifies a failed
package-list command, but does not prove a CDN, entitlement or network cause.
The existing 40-second per-command deadline is unchanged. For `repos-enable`
only, stdout and stderr are drained concurrently with a **combined** 64-KiB
limit and retained only in guest memory; other commands still discard stderr
and bound stdout to 64 KiB. Limit/timeout failures take precedence over message
classification; children are killed if necessary and reaped on every path.
There are no retries or registration behavior changes. Such reports may require
organization/Satellite content-access or content-view administrator action;
they never authorize automatic attach, refresh, re-registration or weaker TLS/GPG.

The controller accepts only this finite vocabulary plus the existing reasons.
It retains preparation failures in the sealed operation result in the private
generation manifest and emits the same bounded reason through the CLI. Successful
later consumer cleanup does not erase that operation result. An unregister
failure instead retains the reason in the pending consumer ledger and
`rhsm_cleanup` summary; it never becomes evidence of successful unregistration.
Uncertain registration still uses the existing conservative cleanup ledger state,
independently of the more specific sealed operation reason.

This is an additive reason-vocabulary extension, not a JSON/schema or capability
change: `rhsm-bootstrap:v1`, field shapes, and all legacy reason codes (including
`guest-command`) remain supported. Unknown guest reasons still become
`guest-operation-failed`; failures outside the classified subprocess paths retain
their existing finite reasons. Consumers using a closed reason enum must accept
the additional codes before relying on these diagnostics. No previous runtime
failure is retrospectively attributed to a particular command.

## Ownership and cleanup

The private generation manifest retains a secret-free
`idarsi.rhsm-consumer/v1` ledger: generation, guest UUID, logical platform,
unique generation/platform consumer name, nullable consumer ID, registration
(`intent`, `registered`, `uncertain`, `unregistered`) and cleanup
(`not-required`, `required`, `pending`, `complete`).
Durable intent precedes registration. Existing foreign identities, including
cloned base consumers, are refused without force-register. A lost acknowledgement
is reconciled only against the exact intended name in the same pinned owned guest;
absence after uncertain intent never triggers blind re-registration.

Authoritative backend destroy attempts unregister **before** stopping/removing
the guest, including direct destroy, failed preparation/convergence and
supervisor Stop. Unregister uses the exact owned identity, not an activation key.
Turning off the feature later does not skip existing consumer cleanup.
No guest is rebooted just for cleanup.

An unreachable guest or uncertain registration leaves durable, discoverable
external cleanup metadata even after proven VM/network deletion and subnet
release. Existing VM `cleaned` semantics are unchanged. Inspection and cleanup
expose the optional stable summary:

```text
rhsm_cleanup = {
  "protocol": "rhsm-bootstrap:v1",
  "status": "not-required" | "complete" | "pending",
  "pending_consumers": [
    {"generation": UUID, "guest_uuid": UUID, "platform": LOGICAL,
     "consumer_id": UUID_OR_NULL, "consumer_name": NAME, "reason": FINITE_CODE}
  ]
}
```

Legacy absence means not configured, not an implicit migration.
`test-run inspect GENERATION` reads the retained record even when the direct
context moves to a later generation. `test-run list` displays `rhsm=pending`;
direct destroy and explicit cleanup return the summary, and normal supervised
cleanup prints it. `scenario-context inspect` also returns a cleaned direct
generation's summary and `rhsm_generation` while that pointer remains current.

For `pending`, the operator must inspect the exact consumer ID/name in the Red
Hat portal and manually remove the owned test consumer. This first version
assumes no server-side cleanup API permission, does not delete foreign consumers,
and does not automatically relabel a pending ledger complete after a portal
operation. Retain the record and operator evidence; VM absence is not evidence
of server-side deletion.

The Developer Individual subscription's system limit (commonly 16) remains the
operator's responsibility across all machines and concurrent runs. The helper
does not query quota or imply that successful VM cleanup releases a subscription.

## Qualification boundary

Focused unit/static checks use private dummy canaries and mocked VM, SSH,
registration and network boundaries. They cover provider validation/redaction,
private D-Bus options and stop, pinned binding, ownership, lost acknowledgements
and pending cleanup. They are not actual RHEL/RHSM runtime qualification.
The tester owns separately authorized native tests and must independently
qualify host-key mismatch rejection, both RHEL majors, idempotence, Stop,
registration/converge failure, unreachable cleanup and absence of canaries in
arguments, environments, configuration, artifacts, manifests and logs.
