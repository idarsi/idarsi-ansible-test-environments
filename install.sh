#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
profile=${1:-all}
environment=${2:-}
installed_environments=(ansible-min ansible-current ansible-next)

if [[ $# -gt 2 ]]; then
  printf 'Usage: %s [podman|kvm|all] [ansible-min|ansible-current|ansible-next]\n' "$0" >&2
  exit 2
fi

if [[ -n "$environment" ]]; then
  case "$environment" in
    ansible-min|ansible-current|ansible-next)
      installed_environments=("$environment")
      ;;
    *)
      printf 'Invalid Ansible environment: %s\n' "$environment" >&2
      exit 2
      ;;
  esac
fi

"$repo_root/scripts/setup-host" install "$profile"
if [[ "$profile" == kvm || "$profile" == all ]]; then
  "$repo_root/scripts/prepare-kvm-install-source"
  "$repo_root/scripts/prepare-kvm-base-images"
fi
for installed_environment in "${installed_environments[@]}"; do
  "$repo_root/scripts/setup-venv" "$installed_environment"
done

printf '\nHost setup is ready. Available Ansible environments:\n'
for installed_environment in "${installed_environments[@]}"; do
  printf '  source %q\n' "$repo_root/.venv/$installed_environment/bin/activate"
done
printf '  cd /path/to/ansible-role\n'
printf '  molecule test -s <scenario>\n'
