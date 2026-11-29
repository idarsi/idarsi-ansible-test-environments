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
touch "$tmp/Fedora-Server-dvd-x86_64-44-2.0.iso" "$tmp/Fedora-Server-dvd-x86_64-45-2.0.iso"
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
  grep -qFx 'remain-on-exit' "$TMUX_CAPTURE"
  grep -qFx 'on' "$TMUX_CAPTURE"
  [[ $command == *'if (( molecule_status == 0 )); then tmux kill-session -t '* ]]
  [[ $command == *'; fi; exit "$molecule_status"'* ]]
  console_command=$(grep -F "$(printf '%s' "$tmp/fixture/scripts/kvm-console-wait")" "$TMUX_CAPTURE")
  [[ $console_command != *'kill-session'* ]]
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
for platform in fedora44 fedora45; do
  case $platform in
    fedora44)
      source_var=IDARSI_TEST_KVM_INSTALL_SOURCE_FEDORA44
      source_file=.kvm-install-source-fedora44
      env_iso="$tmp/Fedora-Server-dvd-x86_64-44-2.0.iso"
      saved_iso="$tmp/Fedora-Server-dvd-x86_64-44-1.2.iso"
      ;;
    fedora45)
      source_var=IDARSI_TEST_KVM_INSTALL_SOURCE_FEDORA45
      source_file=.kvm-install-source-fedora45
      env_iso="$tmp/Fedora-Server-dvd-x86_64-45-2.0.iso"
      saved_iso="$tmp/Fedora-Server-dvd-x86_64-45-1.2.iso"
      ;;
  esac
  printf '%s\n' "$saved_iso" >"$tmp/fixture/$source_file"
  : >"$TMUX_CAPTURE"
  env "$source_var=$env_iso" "$launcher" ansible-current "$platform" >/dev/null
  command=$(grep '^export PATH=' "$TMUX_CAPTURE" | head -n1)
  [[ $command == *"$source_var=$(printf '%q' "$(realpath "$env_iso")")"* ]]

  : >"$TMUX_CAPTURE"
  env -u "$source_var" "$launcher" ansible-current "$platform" >/dev/null
  command=$(grep '^export PATH=' "$TMUX_CAPTURE" | head -n1)
  [[ $command == *"$source_var=$(printf '%q' "$(realpath "$saved_iso")")"* ]]
  rm "$tmp/fixture/$source_file"

  : >"$TMUX_CAPTURE"
  if env -u "$source_var" "$launcher" ansible-current "$platform" >"$tmp/missing-$platform.log" 2>&1; then
    printf 'Missing Fedora source was accepted for %s.\n' "$platform" >&2
    exit 1
  fi
  grep -q "No ISO source configured for $platform" "$tmp/missing-$platform.log"
  grep -q "$source_var" "$tmp/missing-$platform.log"
  [[ ! -s "$TMUX_CAPTURE" ]]
done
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
