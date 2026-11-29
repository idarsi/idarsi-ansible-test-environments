#!/usr/bin/env bash
set -euo pipefail
unset LIBGUESTFS_BACKEND

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/scenario/scripts" "$tmp/ephemeral" "$tmp/bases"
cp "$root/scripts/kvm-vm" "$tmp/scenario/scripts/kvm-vm"
cp "$root/scripts/kvm-domain.sh" "$tmp/scenario/scripts/"
cat >"$tmp/scenario/scripts/kvm-base-dir" <<EOF
#!/usr/bin/env bash
printf '%s\\n' '$tmp/bases'
EOF
chmod +x "$tmp/scenario/scripts/kvm-base-dir"
cat >"$tmp/scenario/scripts/kvm-base-image" <<EOF
#!/usr/bin/env bash
printf '%s\\n' '$tmp/source.qcow2'
EOF
chmod +x "$tmp/scenario/scripts/kvm-base-image"
cat >"$tmp/bin/virsh" <<'SH'
#!/usr/bin/env bash
[[ ! ${LIBGUESTFS_BACKEND+x} ]] || exit 91
case "$*" in *dominfo*) exit 1;; *net-info*) echo 'Active: yes';; esac
SH
cat >"$tmp/bin/qemu-img" <<'SH'
#!/usr/bin/env bash
if [[ $1 == info ]]; then echo '{"format":"qcow2"}'; exit 0; fi
printf 'create\n' >>"$CALL_LOG"
: >"${@: -1}"
if [[ ${OVERLAY_COLLISION:-0} == 1 ]]; then printf 'foreign overlay\n' >"$OVERLAY_PATH"; fi
[[ ${QEMU_FAIL:-0} != 1 ]]
SH
cat >"$tmp/bin/ssh-keygen" <<'SH'
#!/usr/bin/env bash
while (($#)); do if [[ $1 == -f ]]; then key=$2; shift 2; else shift; fi; done
echo private >"$key"; echo public >"$key.pub"
SH
cat >"$tmp/bin/virt-customize" <<'SH'
#!/usr/bin/env bash
printf 'virt-customize backend=%s\n' "${LIBGUESTFS_BACKEND:-}" >>"$CALL_LOG"
[[ ${LIBGUESTFS_BACKEND:-} == direct ]] || exit 90
exit 1
SH
printf '#!/usr/bin/env bash\nexit 90\n' >"$tmp/bin/virt-install"
cat >"$tmp/bin/virt-sysprep" <<'SH'
#!/usr/bin/env bash
printf 'virt-sysprep backend=%s\n' "${LIBGUESTFS_BACKEND:-}" >>"$CALL_LOG"
[[ ${LIBGUESTFS_BACKEND:-} == direct ]]
SH
chmod +x "$tmp/bin"/*
cat >"$tmp/bin/ln" <<'SH'
#!/usr/bin/env bash
/usr/bin/ln "$@" || exit
if [[ ${SIGNAL_AFTER_LINK:-0} == 1 && ${*: -1} == "$OVERLAY_PATH" ]]; then
  kill -TERM "$PPID"
fi
SH
chmod +x "$tmp/bin/ln"
export PATH="$tmp/bin:$PATH" CALL_LOG="$tmp/calls" MOLECULE_EPHEMERAL_DIRECTORY="$tmp/ephemeral"
export KVM_LIBVIRT_URI=qemu:///session KVM_NETWORK=default KVM_INSTALL_TIMEOUT=60
source="$tmp/source.qcow2"; : >"$source"
iso="$tmp/installer.iso"; : >"$iso"
kickstart="$tmp/test.ks"; printf '@@SSH_USER@@ @@SSH_PUBLIC_KEY@@ @@NETWORK_CONFIGURATION@@\n' >"$kickstart"
run_image() {
  "$tmp/scenario/scripts/kvm-vm" create-image image-test "$source" >"$tmp/out" 2>&1
}

# A partial qemu-img output is owned and removed on command failure.
export QEMU_FAIL=1
if run_image; then echo 'Expected qemu-img failure' >&2; exit 1; fi
overlay="$tmp/bases/molecule-image-test-$(printf '%s' "$tmp/ephemeral" | sha256sum | cut -c1-8).qcow2"
[[ ! -e $overlay ]]
unset QEMU_FAIL

# A file appearing after preflight but before publication must remain untouched.
export OVERLAY_COLLISION=1 OVERLAY_PATH="$overlay"
if run_image; then echo 'Expected atomic overlay publication collision' >&2; exit 1; fi
[[ $(cat "$overlay") == 'foreign overlay' ]]
[[ -z $(find "$tmp/bases" -maxdepth 2 -name overlay.qcow2 -print -quit) ]]
rm -f "$overlay"
unset OVERLAY_COLLISION OVERLAY_PATH

# Customization failure occurs before virt-install but must still clean overlay.
: >"$CALL_LOG"
if run_image; then echo 'Expected virt-customize failure' >&2; exit 1; fi
grep -q '^virt-customize backend=direct$' "$CALL_LOG"
[[ ! -e $overlay ]]
! grep -q '^virt-install' "$tmp/calls" 2>/dev/null

# A dangling overlay symlink is rejected before qemu-img and left untouched.
ln -s "$tmp/nonexistent-target" "$overlay"
: >"$tmp/calls"
if run_image; then echo 'Expected dangling overlay rejection' >&2; exit 1; fi
grep -q 'overlay already exists' "$tmp/out"
[[ -L $overlay && $(readlink "$overlay") == "$tmp/nonexistent-target" ]]
[[ ! -s $tmp/calls ]]
rm -f "$overlay"

# The regular create (base-image) route also cleans a failed partial overlay.
export KVM_BASE_IMAGE_MODE=auto OVERLAY_COLLISION=1 OVERLAY_PATH="$overlay"
if "$tmp/scenario/scripts/kvm-vm" create image-test "$iso" "$kickstart" >"$tmp/out" 2>&1; then
  echo 'Expected auto-mode atomic overlay publication collision' >&2; exit 1
fi
[[ $(cat "$overlay") == 'foreign overlay' ]]
rm -f "$overlay"
unset OVERLAY_COLLISION OVERLAY_PATH

# Auto-mode overlay sysprep must use the direct backend; a later customization
# failure confirms that sysprep succeeded and cleanup still owns the overlay.
export KVM_BASE_IMAGE_MODE=auto
: >"$CALL_LOG"
if "$tmp/scenario/scripts/kvm-vm" create image-test "$iso" "$kickstart" >"$tmp/out" 2>&1; then
  echo 'Expected virt-customize failure after overlay sysprep' >&2; exit 1
fi
grep -q '^virt-sysprep backend=direct$' "$CALL_LOG"
grep -q '^virt-customize backend=direct$' "$CALL_LOG"
[[ ! -e $overlay ]]

# Deliver TERM after link(2) publishes the overlay but before its ownership
# flag is set. The still-present staging hard link lets cleanup prove identity.
export SIGNAL_AFTER_LINK=1 OVERLAY_PATH="$overlay"
if run_image; then echo 'Expected signal during overlay publication' >&2; exit 1; fi
[[ ! -e $overlay ]]
[[ -z $(find "$tmp/bases" -maxdepth 2 -name overlay.qcow2 -print -quit) ]]
unset SIGNAL_AFTER_LINK OVERLAY_PATH
export QEMU_FAIL=1
if "$tmp/scenario/scripts/kvm-vm" create image-test "$iso" "$kickstart" >"$tmp/out" 2>&1; then
  echo 'Expected create-path qemu-img failure' >&2; exit 1
fi
[[ ! -e $overlay ]]
unset QEMU_FAIL

# Once virt-install has attempted a domain, libvirt failures must preserve its
# overlay rather than treating the failed installation as proof of absence.
cat >"$tmp/bin/virt-customize" <<'SH'
#!/usr/bin/env bash
printf 'virt-customize backend=%s\n' "${LIBGUESTFS_BACKEND:-}" >>"$CALL_LOG"
[[ ${LIBGUESTFS_BACKEND:-} == direct ]]
SH
cat >"$tmp/bin/virt-install" <<'SH'
#!/usr/bin/env bash
printf 'virt-install backend=%s\n' "${LIBGUESTFS_BACKEND:-}" >>"$CALL_LOG"
while (($#)); do
  if [[ $1 == --uuid ]]; then echo "$2" >"$CALL_LOG.uuid"; break; fi
  shift
done
exit 1
SH
cat >"$tmp/bin/virsh" <<'SH'
#!/usr/bin/env bash
[[ ! ${LIBGUESTFS_BACKEND+x} ]] || exit 91
printf '%s\n' "$*" >>"$CALL_LOG.virsh"
case "$*" in
  *list*)
    [[ $FAILURE != query ]] || exit 1
    if [[ ${*: -1} == --uuid ]]; then cat "$CALL_LOG.uuid"; else echo retained-domain; fi ;;
  *dominfo*) exit 1 ;;
  *net-info*) echo 'Active: yes' ;;
  *domuuid*) [[ $FAILURE != query ]] || exit 1; cat "$CALL_LOG.uuid" ;;
  *domstate*) echo paused ;;
  *destroy*) exit 1 ;;
  *undefine*) exit 99 ;;
esac
SH
printf '#!/usr/bin/env bash\n/usr/bin/sleep 0.05\n' >"$tmp/bin/sleep"
chmod +x "$tmp/bin/sleep"
for FAILURE in query destroy; do
  export FAILURE
  : >"$CALL_LOG.virsh"
  if run_image; then echo 'Expected failed installation' >&2; exit 1; fi
  [[ -e $overlay ]]
  grep -q '^virt-customize backend=direct$' "$CALL_LOG"
  grep -q '^virt-install backend=$' "$CALL_LOG"
  grep -q 'preserving storage' "$tmp/out"
  if [[ $FAILURE == query ]]; then
    grep -q ' list --all --name$' "$CALL_LOG.virsh"
    if grep -Eq ' (destroy|undefine) ' "$CALL_LOG.virsh"; then
      echo 'Unexpected domain destruction after failed query' >&2
      exit 1
    fi
  else
    grep -q ' destroy ' "$CALL_LOG.virsh"
  fi
  rm "$overlay"
done
echo 'KVM overlay cleanup checks passed.'
