#!/bin/bash
# Build the existing SDK codec offline from the one selected material source.
set -euo pipefail
umask 077
[[ $# == 3 ]]
here=$(cd "$(dirname "$0")" && pwd)
assembly=$(realpath -e "$1"); repo=$(realpath -e "$2"); commit=$3
[[ "$commit" == 818566046dd1f1f118cc6a9c97eab449ef72fb4e ]]
test "$(git -C "$repo" show -s --format=%G? "$commit")" = G
runner="$assembly/runner-source"
mkdir "$runner"
git -C "$repo" archive "$commit" | tar -x -C "$runner"
git -C "$repo" archive "$commit" | python3 "$here/verify-archive.py" "$runner"
(
 cd "$runner"
 export npm_config_manage_package_manager_versions=false npm_config_offline=true CI=true
 pnpm --filter @rwa-platform/multiversx-execution-driver... install --offline --frozen-lockfile --ignore-scripts
 pnpm --filter @rwa-platform/multiversx-execution-driver build
)
cp "$here/p7-hash-original.mjs" "$runner/packages/multiversx-execution-driver/p7-hash-original.mjs"
(
 cd "$assembly"
 sha256sum runner-source/pnpm-lock.yaml \
  runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs \
  runner-source/packages/multiversx-execution-driver/dist/index.js > p7-runtime.sha256
)
