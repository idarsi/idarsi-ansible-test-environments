#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/fixture/scripts" "$tmp/fixture/.venv/ansible-current/bin" "$tmp/logs"
# Exercise the unmodified launcher with fake dependencies outside the checkout.
cp "$repo_root/scripts/kvm-smoke-tmux" "$tmp/fixture/scripts/kvm-smoke-tmux"
launcher="$tmp/fixture/scripts/kvm-smoke-tmux"
cat >"$tmp/fixture/.venv/ansible-current/bin/molecule" <<'EOF'
#!/usr/bin/env bash
printf 'The mapping test must not execute Molecule.\n' >&2
exit 1
EOF
chmod +x "$tmp/fixture/.venv/ansible-current/bin/molecule"
touch "$tmp/Rocky-10.iso" "$tmp/Fedora-Server-dvd-x86_64-44-1.2.iso"
touch "$tmp/Fedora-Server-dvd-x86_64-45-1.2.iso"
touch "$tmp/configured-rocky.iso" "$tmp/override-rocky.iso"
cat >"$tmp/bin/virsh" <<'EOF'
#!/usr/bin/env bash
if [[ $* == *' list --all --name' ]]; then exit 0; fi
if [[ $* == *'dominfo'* ]]; then exit 0; fi
exit 0
EOF
cat >"$tmp/bin/tmux" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$@" >>"$TMUX_CAPTURE"
EOF
chmod +x "$tmp/bin/virsh" "$tmp/bin/tmux"
export PATH="$tmp/bin:$PATH" TMUX_CAPTURE="$tmp/tmux.log"
export TMPDIR="$tmp/logs"
export IDARSI_KVM_SMOKE_SETUP_HOST=/bin/true
for platform in rocky10 fedora44 fedora45; do
  : >"$TMUX_CAPTURE"
  case $platform in
    rocky10) iso="$tmp/Rocky-10.iso" ;;
    fedora44) iso="$tmp/Fedora-Server-dvd-x86_64-44-1.2.iso" ;;
    fedora45) iso="$tmp/Fedora-Server-dvd-x86_64-45-1.2.iso" ;;
  esac
  "$launcher" ansible-current "$iso" "$platform" >/dev/null
  command=$(grep '^export PATH=' "$TMUX_CAPTURE" | head -n1)
  if [[ $platform == rocky10 ]]; then
    [[ $command == *"IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=$(printf '%q' "$(realpath "$iso")")"* && $command == *'-s kvm-smoke '* && $command != *'KVM_BASE_IMAGE_MODE=off'* ]]
  elif [[ $platform == fedora44 ]]; then
    [[ $command == *"IDARSI_TEST_KVM_INSTALL_SOURCE_FEDORA44=$(printf '%q' "$(realpath "$iso")")"* && $command == *'-s kvm-smoke-fedora44 '* && $command == *'KVM_BASE_IMAGE_MODE=off'* ]]
  else
    [[ $command == *"IDARSI_TEST_KVM_INSTALL_SOURCE_FEDORA45=$(printf '%q' "$(realpath "$iso")")"* && $command == *'-s kvm-smoke-fedora45 '* && $command == *'KVM_BASE_IMAGE_MODE=off'* ]]
  fi
done
: >"$TMUX_CAPTURE"
printf '%s\n' "$tmp/configured-rocky.iso" >"$tmp/fixture/.kvm-install-source-rocky10"
"$launcher" ansible-current >/dev/null
command=$(grep '^export PATH=' "$TMUX_CAPTURE" | head -n1)
[[ $command == *"IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=$(printf '%q' "$(realpath "$tmp/configured-rocky.iso")")"* ]]
: >"$TMUX_CAPTURE"
IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10="$tmp/configured-rocky.iso" "$launcher" ansible-current >/dev/null
command=$(grep '^export PATH=' "$TMUX_CAPTURE" | head -n1)
[[ $command == *"IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=$(printf '%q' "$(realpath "$tmp/configured-rocky.iso")")"* ]]
: >"$TMUX_CAPTURE"
IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=https://example.invalid/Rocky-10.iso "$launcher" ansible-current >/dev/null
command=$(grep '^export PATH=' "$TMUX_CAPTURE" | head -n1)
[[ $command == *"IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=https://example.invalid/Rocky-10.iso"* ]]
: >"$TMUX_CAPTURE"
IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10="$tmp/configured-rocky.iso" "$launcher" ansible-current "$tmp/override-rocky.iso" >/dev/null
command=$(grep '^export PATH=' "$TMUX_CAPTURE" | head -n1)
[[ $command == *"IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=$(printf '%q' "$(realpath "$tmp/override-rocky.iso")")"* ]]
: >"$TMUX_CAPTURE"
rm "$tmp/fixture/.kvm-install-source-rocky10"
env -u IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10 "$launcher" ansible-current >/dev/null
command=$(grep '^export PATH=' "$TMUX_CAPTURE" | head -n1)
[[ $command == *"IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=base-only:rocky10"* ]]
: >"$TMUX_CAPTURE"
if IDARSI_TEST_KVM_INSTALL_SOURCE_ROCKY10=base-only:other "$launcher" ansible-current >/dev/null 2>"$tmp/invalid-source.log"; then
  printf 'Invalid base-only install source was accepted.\n' >&2
  exit 1
fi
grep -q 'Unsupported base-only install source for rocky10: base-only:other' "$tmp/invalid-source.log"
[[ ! -s "$TMUX_CAPTURE" ]]
touch "$tmp/not-a-fedora.iso"
: >"$TMUX_CAPTURE"
if "$launcher" ansible-current "$tmp/not-a-fedora.iso" fedora44 >/dev/null 2>&1; then
  printf 'Invalid Fedora ISO basename was accepted.\n' >&2
  exit 1
fi
[[ ! -s "$TMUX_CAPTURE" ]]
rm "$tmp/fixture/.venv/ansible-current/bin/molecule"
if "$launcher" ansible-current "$tmp/Rocky-10.iso" rocky10 >"$tmp/missing.log" 2>&1; then
  printf 'Missing Molecule executable was accepted.\n' >&2
  exit 1
fi
grep -q 'Molecule environment not found:' "$tmp/missing.log"
[[ ! -s "$TMUX_CAPTURE" ]]
printf 'KVM smoke launcher mapping tests passed.\n'
