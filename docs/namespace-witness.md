# Optional root namespace witness and ledger-only inventory

**Candidate implementation: root/security review is required before privileged
deployment. Installation is an explicit administrator action, not authorization
for orphan deletion, settlement or privileged observation.**

The ordinary namespace guard remains the default. An explicit
`--namespace-witness` option allows a fresh root observer only when that guard
reports `controller_namespace_unproven`. A genuine mismatch or other refusal
does not trigger escalation or fallback. A successful witness establishes only
the current requester/PID-1 namespace equality, not recoverability of an old run.
Producing-source, boot, session visibility, admission, inode/reference and
allocation guards are unchanged.

## Installation

This is a separate, optional historical-recovery aid, **not** the rootless
prospective managed-cache execution contract. Normal `./install.sh kvm` /
`make install PROFILE=kvm` (and default `all`) no longer installs this helper.
The former `IDARSI_INSTALL_NAMESPACE_WITNESS` routing variable has no effect.
An already installed helper is left alone, not uninstalled or upgraded.

Only after separate review and installation authorization, as your regular user
from a reviewed checkout:

```bash
scripts/install-namespace-witness
```

For an existing installation, or from any working directory, invoke the
launcher by its checkout path (quote paths containing spaces):

```bash
scripts/install-namespace-witness
# From elsewhere: "/path/to/checkout/scripts/install-namespace-witness"
```

It derives the physical source directory from its own Bash script location,
not a username, workspace layout or current directory. No arguments are
accepted. Not installing it does not relax historical recovery guards.
Uninstall leaves this machine-wide
helper in place for other checkouts/users; there is no automatic removal,
upgrade, replacement or repair.

## Administrative trust and transaction

Review **both the launcher and its literal quoted Python heredoc** in
`scripts/install-namespace-witness` before authorizing elevation. The
administrator authorizes these bootstrap bytes. Hashing the observer does
**not** authenticate a malicious bootstrap or checkout. The launcher runs
`/usr/bin/python3 -I - "$source"` when root, otherwise
`/usr/bin/sudo -- /usr/bin/python3 -I - "$source"`, with the bootstrap on stdin.
Installation sudo may prompt normally; no password is captured by repository
code. Root never executes/imports the repository observer or another repository
Python module during installation.

The standalone stdlib-only observer source is `scripts/namespace-witness-root.py`.
It imports no repository code, launches no subprocess or caller command, and
does not signal processes, change namespaces, write procfs or touch backends.
Its fixed reviewed SHA-256, pinned in bootstrap and client, is:

```text
01b68bd9198705924514868c01bf57d6a2b6a42cddffffba426451c7f687c1a0
```

The bootstrap reads this candidate as bounded data through nofollow descriptors,
checking stable metadata/content and the exact digest before creating anything.
There are no destination, digest, user or replacement options. It validates
root-owned, non-symlink, non-group/world-writable, searchable ancestors and uses
only this fixed target:

```text
/usr/local/libexec/idarsi-test-environments/namespace-witness.py
```

Only missing `libexec` and `idarsi-test-environments` directories may be created.
New directories are root-owned 0755; the final directory must already be exactly
root:root 0755 if present. Existing directories are never repaired. The private
same-filesystem `O_TMPFILE` staging inode is root:root, sealed 0444 for hash
verification, then set to the existing observer/client contract's **0644**
(Python reads it; no execute bit is needed). The transaction fsyncs it and
publishes via no-replace hardlink, then syncs and rechecks the directory/target.
Linux `O_TMPFILE` and `/proc/self/fd` hardlink publication must work; no weaker
fallback exists.

An existing identical single-link root:root 0644 target is verified and left
unchanged, including its inode. A different version, unsafe owner/mode, symlink
or hardlink refuses, even if left by an older installation. A concurrent
publisher must pass the same checks. The transaction never deletes or replaces
a committed target, including after a durability/check failure; inspection and
separate maintenance authorization are required, not an automatic retry upgrade.

After installation, verify:

```bash
sha256sum scripts/namespace-witness-root.py \
  /usr/local/libexec/idarsi-test-environments/namespace-witness.py
```

Both must equal the fixed digest above. System Python must be the protected
`/usr/bin/python3` (normal protected system symlink and target are supported).
The client separately authenticates `/usr/bin/sudo` and the helper, including
exact helper bytes before and after every call.

## Runtime authorization is separate

Installation does **not** change sudoers or grant NOPASSWD/runtime privileges.
The only observer invocation is:

```text
/usr/bin/sudo -n -- /usr/bin/python3 -I /usr/local/libexec/idarsi-test-environments/namespace-witness.py
```

Existing noninteractive sudo authority must already permit this exact command.
A successful installation or interactive sudo authentication does not guarantee
that a later noninteractive invocation works: timestamps, TTY/session rules and
policy still apply. We cannot authenticate a user's password on their behalf.
Optional sudoers changes are not authorized or supplied here.

The client supplies fixed minimal environment/search paths and a bounded stdin
request, never a command, PID option, path, saved receipt or caller environment
override. Missing authorization, timestamp/TTY restrictions or observer refusal
produce the finite `namespace_witness_prerequisite` error: there is no password
capture, prompt, alternate root command or weakened proof.

## Observation contract and limits

Protocol `idarsi.namespace-witness/v1` has an exact single-document request:
`protocol`, fresh 256-bit `nonce`, canonical `boot_id`, and `requester` containing
only the current client's `pid` and `start_ticks`. Unknown/duplicate fields,
oversize/BOM/trailing input and invalid values refuse.

The root observer requires real/effective root credentials and `SUDO_UID` for
the non-root target UID. It finds that requester as the actual closest
unprivileged ancestor, through direct sudo exec or at most two authenticated
root sudo monitors. Unknown intermediates, arbitrary same-UID PIDs, changed
births/credentials or exited pidfds refuse. Supported direct exec/monitor
layouts are deliberately bounded; unsupported sudo wrappers do not gain an
exception.

The independent procfs contract requires an actual protected root-owned procfs
at `/proc`, mounted at its root without hidden/subset views. Requester and PID 1
are pinned; all eight namespace descriptors (`net`, `mnt`, `pid`, `user`) must
be regular nsfs objects with the expected `NS_GET_NSTYPE`. Device/inode equality
is checked. Boot, process birth/UID/GID credentials, proc mount, namespace paths
versus pinned FDs and sudo ancestry are rechecked, including after output while
FDs remain open.

The exact bounded response binds nonce/boot/requester UID, PID and birth,
root observer credentials, PID-1 birth and four typed namespace pairs, with a
finite equal/mismatch result. The client accepts only successful exit over its
own live pipe, exact binding and schema, unchanged protected helper/tool
identities, and unchanged client namespace/process identities. No receipt file,
environment receipt, replay or user-selected requester is accepted. Each
recovery parent and worker makes its own fresh invocation; private plans bind
only the selected policy and observer digest, never reusable receipts.

Root-owned host installation and this direct invocation are the trust anchor.
Equality with the observed PID 1 is **not global host attestation from an
arbitrary container**. Deployment must first be reviewed as the intended host
execution context. Root inspection is not a general proxy for procfs, credentials
or arbitrary processes.

The client bounds output and elapsed time. On failure it may terminate only its
own invocation, never issue a privileged kill or signal a process group. A
privileged read-only observer that outlives a timed-out call does not authorize
anything: late receipts are discarded. This is not an RPC cancellation or
resource-cleanup barrier.
The observer's request pipe is nonblocking; readiness lost to another reader
retries only within the original deadline. Refusal produces a nonzero exit
without stderr writes, so a full unread error pipe cannot retain the privileged
observer. Partial output or any nonzero exit is never authority.

After review, installation and separately authorized observation, the read-only
qualification command is:

```bash
scripts/reconcile-failed-create RUN_ID --dry-run --no-plan --namespace-witness
```

This does not authorize apply, orphan cleanup, changed-device adoption,
historical source reconstruction or allocation settlement.

## Ledger-only inventory

```bash
scripts/inspect-retained-run RUN_ID
```

This separate command reads only the existing canonical private per-user
`~/.idarsi-test-runs` ledger and existing supervisor/resource locks. It accepts
no state/resource path, creates no locks or plans, closes no gate and performs
no backend or live-disk queries. Temporary `/tmp`, `/var/tmp` and `/run` state
roots are refused by the CLI. Output is not automatically written anywhere.

Its response explicitly has `read_only: true`, `deletion_authorized: false`
and `ownership_continuity_proven: false`. Resource names/device/inode values
are labelled **recorded**, current resource identity/presence is **not observed**,
and producing history is **not verified**. Different or unreadable boot evidence
is reported as cross-boot or unknown, never continuity. Missing history or a
changed device number cannot be repaired by a namespace witness. The tester's
separate live orphan inventory and any future deletion/settlement proposal
require their own review and authorization.
