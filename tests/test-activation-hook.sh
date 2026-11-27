#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/idarsi-activation-hook.XXXXXXXX")
[[ -n $tmp && -d $tmp && $tmp == "${TMPDIR:-/tmp}"/idarsi-activation-hook.* ]] || {
  printf 'Refusing unsafe temporary directory: %s\n' "$tmp" >&2
  exit 1
}
trap 'rm -rf -- "$tmp"' EXIT
# setup-venv writes under its repository root. Give it a disposable fixture so
# this test never mutates the shared repository .venv.
fixture="$tmp/repository"
mkdir -p "$fixture/scripts" "$fixture/environments"
cp "$repo_root/scripts/setup-venv" "$fixture/scripts/setup-venv"
cp "$repo_root/versions.yml" "$fixture/versions.yml"
for environment in ansible-min ansible-current ansible-next; do
  mkdir -p "$fixture/environments/$environment"
  cp "$repo_root/environments/$environment/requirements.txt" "$fixture/environments/$environment/requirements.txt"
  cp "$repo_root/environments/$environment/requirements.yml" "$fixture/environments/$environment/requirements.yml"
done
mkdir -p "$tmp/bin" "$tmp/helpers"
# Keep real tooling out of the simulated venv/pip/Galaxy path. Only the
# installer's stdlib manifest reader executes under the approved interpreter.
export FIXTURE_PYTHON
FIXTURE_PYTHON=$(command -v python3)
export FIXTURE_REPO="$fixture" FIXTURE_HELPERS="$tmp/helpers"
cat >"$tmp/helpers/python" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
if [[ ${1:-} == -m && ${2:-} == pip && ${3:-} == install ]]; then
  exit 0
fi
[[ $# == 2 && $1 == - && $2 == "$FIXTURE_REPO"/.venv/ansible-*/collections/ansible_collections/*/MANIFEST.json ]]
exec "$FIXTURE_PYTHON" -B "$@"
MOCK
cat >"$tmp/helpers/ansible-galaxy" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ ${1:-} == collection && ${2:-} == install ]]
shift 2
force=false destination='' requirements=''
while (( $# )); do
  case "$1" in
    --force) force=true; shift ;;
    --collections-path) destination=$2; shift 2 ;;
    -r) requirements=$2; shift 2 ;;
    *) exit 2 ;;
  esac
done
$force
[[ $destination == "$FIXTURE_REPO"/.venv/ansible-*/collections ]]
[[ $requirements == "$FIXTURE_REPO"/environments/ansible-*/requirements.yml ]]
# Model the output of collection provisioning, including the min/current/next
# version differences, rather than merely returning a successful exit status.
while read -r collection version; do
  [[ $collection == ansible.posix || $collection == containers.podman ]]
  [[ $version =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]]
  directory="$destination/ansible_collections/${collection/./\/}"
  mkdir -p "$directory"
  printf '{"collection_info":{"version":"%s"}}\n' "$version" >"$directory/MANIFEST.json"
done < <(awk -F'"' '/^  - name:/ { name=$2; getline; print name, $2 }' "$requirements")
MOCK
cat >"$tmp/bin/python3.9" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
[[ $# == 4 && $1 == -m && $2 == venv && $3 == --clear ]]
destination=$4
[[ $destination == "$FIXTURE_REPO"/.venv/ansible-* ]]
mkdir -p "$destination/bin"
printf '#!/usr/bin/env bash\n' >"$destination/bin/activate"
cp "$FIXTURE_HELPERS/python" "$destination/bin/python"
cp "$FIXTURE_HELPERS/ansible-galaxy" "$destination/bin/ansible-galaxy"
MOCK
cp "$tmp/bin/python3.9" "$tmp/bin/python3.12"
cp "$tmp/bin/python3.9" "$tmp/bin/python3.14"
cat >"$tmp/bin/ansible-galaxy" <<'MOCK'
#!/usr/bin/env bash
printf 'Unexpected non-venv Galaxy invocation in fixture\n' >&2
exit 99
MOCK
chmod +x "$tmp/bin/"* "$tmp/helpers/"*
for environment in ansible-min ansible-current ansible-next; do
  PATH="$tmp/bin:$PATH" "$fixture/scripts/setup-venv" "$environment" >/dev/null
  expected=collections.yml
  [[ $environment != ansible-min ]] || expected=collections-ansible-min.yml
  (
    unset IDARSI_MOLECULE_COLLECTIONS_FILE
    # shellcheck disable=SC1090
    source "$fixture/.venv/$environment/bin/activate"
    [[ $IDARSI_ANSIBLE_ENVIRONMENT == "$environment" ]]
    [[ $IDARSI_MOLECULE_COLLECTIONS_FILE == "$expected" ]]
  )
  (
    IDARSI_MOLECULE_COLLECTIONS_FILE=user-value
    # shellcheck disable=SC1090
    source "$fixture/.venv/$environment/bin/activate"
    [[ $IDARSI_MOLECULE_COLLECTIONS_FILE == user-value ]]
  )
done
printf 'Activation hook behavior checks passed.\n'
