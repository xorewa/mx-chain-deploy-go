#!/bin/bash
# The selected material source also supplies the existing ordinary SDK driver.
set -euo pipefail
umask 077
[[ $# == 3 ]]
here=$(cd "$(dirname "$0")" && pwd)
assembly=$(realpath -e "$1"); repo=$(realpath -e "$2"); commit=$3
[[ "$commit" == 9a30824361d7f7099c3ad27d97b5c998c726a977 ]]
test "$(git -C "$repo" show -s --format=%G? "$commit")" = G
runner="$assembly/ordinary-runner-source"
mkdir "$runner"
git -C "$repo" archive "$commit" | tar -x -C "$runner"
git -C "$repo" archive "$commit" | python3 "$here/../verify-archive.py" "$runner"
(
 cd "$runner"
 export npm_config_manage_package_manager_versions=false npm_config_offline=true CI=true
 pnpm --filter @rwa-platform/multiversx-execution-driver... install --offline --frozen-lockfile --ignore-scripts
 pnpm --filter @rwa-platform/multiversx-execution-driver build
)
driver="$runner/packages/multiversx-execution-driver"
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 cp "$here/"ordinary-{esdt,balance,observation,canonical,assert}.mjs "$driver/"
 cp "$here/"sp218-{runner,runner-core,pair-keys,canonical}.mjs "$here/sp218_observations.py" "$driver/"
 if [[ "$DRWA_SP218_SEGMENT" == guardian-active ]]; then
  (cd "$assembly/deploy-source"; go build -o "$driver/sp218-guardian-proof" ./operator/localnet/package/lifecycle/guardianproof)
 fi
else
 cp "$here/"ordinary-{esdt,balance,observation,canonical,assert,composed,composed-core}.mjs "$driver/"
fi
realpath "$(command -v node)" > "$assembly/ordinary-runner-node.txt"
cp "$here/run-ordinary.sh" "$assembly/run-ordinary.sh"
cp "$here/ordinary-runtime-inventory.py" "$assembly/ordinary-runtime-inventory.py"
# SP2-13 OP-05 and composed-fault procedures, sealed with the ordinary runtime; run only after admission.
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 cp "$here/role_restart.py" "$here/restart_procedure.py" "$here/sp218-session.py" "$here/sp218_restart.py" "$assembly/"
else
 cp "$here/role_restart.py" "$here/restart_procedure.py" "$here/composed_fault.py" "$assembly/"
fi
python3 -I -B "$assembly/ordinary-runtime-inventory.py" create "$assembly"
(
 cd "$assembly"
 sha256sum run-ordinary.sh ordinary-runner-node.txt ordinary-runtime-inventory.py ordinary-runtime-inventory.json \
   role_restart.py restart_procedure.py
 if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
  sha256sum sp218-session.py sp218_restart.py
 else
  sha256sum composed_fault.py
 fi
 sha256sum "$(<ordinary-runner-node.txt)"
 find ordinary-runner-source -type f -print0 | sort -z | xargs -0 sha256sum
) > "$assembly/ordinary-runtime.sha256"
