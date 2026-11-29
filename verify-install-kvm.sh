#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

usage() {
  printf 'Usage: %s [rocky10|fedora44|fedora45] [local-install.iso]\n' "$0" >&2
  printf 'An ISO may also be supplied alone for the default Rocky 10 scenario.\n' >&2
  printf 'Starts the KVM installation test and guest console side by side in tmux.\n' >&2
}

if [[ $# -gt 2 ]]; then
  usage
  exit 2
fi

scenario=rocky10
iso=
if [[ $# -ge 1 ]]; then
  case "$1" in
    rocky10|fedora44|fedora45)
      scenario=$1
      iso=${2:-}
      ;;
    */*|*.iso)
      [[ $# -eq 1 ]] || { usage; exit 2; }
      iso=$1
      ;;
    *)
      if [[ $# -eq 1 && -f "$1" ]]; then
        iso=$1
      else
        usage
        printf 'Unsupported platform: %s\n' "$1" >&2
        exit 2
      fi
      ;;
  esac
fi

if [[ -n "$iso" ]]; then
  exec "$repo_root/scripts/kvm-smoke-tmux" ansible-current "$iso" "$scenario"
fi
exec "$repo_root/scripts/kvm-smoke-tmux" ansible-current "$scenario"
