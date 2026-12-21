#!/bin/bash
# SP2-18's selected material helper and the ordinary SDK driver are separate
# signed commits in the same source repository.
set -euo pipefail
umask 077
[[ $# == 3 || ( $# == 4 && "$4" == --selected-source-only ) ]]
here=$(cd "$(dirname "$0")" && pwd)
assembly=$(realpath -e "$1"); repo=$(realpath -e "$2"); material_commit=$3
sdk_commit=9a30824361d7f7099c3ad27d97b5c998c726a977
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 [[ "$material_commit" == f75f3ad7fdbc0d517643837dd297da0f4c331a5e ]]
else
 [[ "$material_commit" == "$sdk_commit" ]]
fi
test "$(git -C "$repo" show -s --format=%G? "$material_commit")" = G
test "$(git -C "$repo" show -s --format=%G? "$sdk_commit")" = G
if [[ "${4:-}" == --selected-source-only ]]; then
 printf '%s\n' "$sdk_commit"
 exit 0
fi
runner="$assembly/ordinary-runner-source"
mkdir "$runner"
git -C "$repo" archive "$sdk_commit" | tar -x -C "$runner"
git -C "$repo" archive "$sdk_commit" | python3 "$here/../verify-archive.py" "$runner"
(
 cd "$runner"
 export npm_config_manage_package_manager_versions=false npm_config_offline=true CI=true
 pnpm --filter @rwa-platform/multiversx-execution-driver... install --offline --frozen-lockfile --ignore-scripts
 pnpm --filter @rwa-platform/multiversx-execution-driver build
)
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 python3 -I -B "$here/sp218_normalize_pnpm.py" "$runner" "$(git -C "$repo" show -s --format=%ct "$sdk_commit")"
fi
driver="$runner/packages/multiversx-execution-driver"
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 cp "$here/"ordinary-{esdt,balance,observation,canonical,assert}.mjs "$driver/"
 cp "$here/"sp218-{runner,runner-core,pair-keys,canonical}.mjs "$here/sp218_observations.py" "$driver/"
 cp "$here/sp218-u-sign.mjs" "$here/sp218-u-ordinary-sign.mjs" "$here/test-sp218-u-sign.mjs" "$here/../p7-hash-original.mjs" "$driver/"
 cp "$here/first-contract.wasm" "$here/second-contract.wasm" "$driver/"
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
 cp "$here/../"{sp218-u-setup.py,p7-op01-runner.py,p7-native-runner.py,p7-campaign-runner.py,op01-breg.py,op01-record-common.py} "$assembly/"
 cp "$here/../SP218_U_TIMING.json" "$assembly/"
else
 cp "$here/role_restart.py" "$here/restart_procedure.py" "$here/composed_fault.py" "$assembly/"
fi
python3 -I -B "$assembly/ordinary-runtime-inventory.py" create "$assembly"
(
 cd "$assembly"
 sha256sum run-ordinary.sh ordinary-runner-node.txt ordinary-runtime-inventory.py ordinary-runtime-inventory.json \
   role_restart.py restart_procedure.py
 if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
  sha256sum sp218-session.py sp218_restart.py sp218-u-setup.py SP218_U_TIMING.json p7-op01-runner.py p7-native-runner.py p7-campaign-runner.py op01-breg.py op01-record-common.py
 else
  sha256sum composed_fault.py
 fi
 sha256sum "$(<ordinary-runner-node.txt)"
 find ordinary-runner-source -type f -print0 | sort -z | xargs -0 sha256sum
) > "$assembly/ordinary-runtime.sha256"
