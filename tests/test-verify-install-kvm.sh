#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/repo/scripts"
cp "$repo_root/verify-install-kvm.sh" "$tmp/repo/"
cat >"$tmp/repo/scripts/kvm-smoke-tmux" <<'MOCK'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$CAPTURE"
MOCK
chmod +x "$tmp/repo/scripts/kvm-smoke-tmux"
export CAPTURE="$tmp/capture"
wrapper="$tmp/repo/verify-install-kvm.sh"

assert_args() {
  local expected=$1
  [[ $(cat "$CAPTURE") == "$expected" ]] || {
    printf 'Expected arguments: %s\nGot: %s\n' "$expected" "$(cat "$CAPTURE")" >&2
    exit 1
  }
}

"$wrapper"
assert_args 'ansible-current rocky10'
"$wrapper" fedora44
assert_args 'ansible-current fedora44'
"$wrapper" fedora45 /tmp/Fedora-Server-dvd-x86_64-45-1.1.iso
assert_args 'ansible-current /tmp/Fedora-Server-dvd-x86_64-45-1.1.iso fedora45'
"$wrapper" /tmp/Rocky-10.iso
assert_args 'ansible-current /tmp/Rocky-10.iso rocky10'
touch "$tmp/repo/Rocky-install-source"
(
  cd "$tmp/repo"
  ./verify-install-kvm.sh Rocky-install-source
)
assert_args 'ansible-current Rocky-install-source rocky10'

if output=$("$wrapper" unsupported 2>&1); then
  printf 'Invalid platform unexpectedly succeeded.\n' >&2
  exit 1
fi
[[ "$output" == *'Unsupported platform: unsupported'* ]]
printf 'KVM verification wrapper CLI checks passed.\n'
