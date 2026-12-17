#!/bin/bash
# Only build the independently selected, signed, offline runner before genesis.
set -euo pipefail
umask 077
[[ $# == 3 ]]
here=$(cd "$(dirname "$0")" && pwd)
assembly=$(realpath -e "$1"); repo=$(realpath -e "$2"); commit=$3
[[ "$commit" == b39097a34d143b7c7d4c53b322882c58916a2569 ]]
test "$(git -C "$repo" show -s --format=%G? "$commit")" = G
runner="$assembly/runner-source"
mkdir "$runner"
git -C "$repo" archive "$commit" | tar -x -C "$runner"
git -C "$repo" archive "$commit" | python3 "$here/../verify-archive.py" "$runner"
(
 cd "$runner"
 export npm_config_manage_package_manager_versions=false npm_config_offline=true CI=true
 pnpm --filter @rwa-platform/multiversx-execution-driver... install --offline --frozen-lockfile --ignore-scripts
 pnpm --filter @rwa-platform/multiversx-execution-driver build
)
cp "$here/lifecycle-proof.py" "$assembly/lifecycle-proof.py"
# The OP01 DRWA enforcement gate the lifecycle supervisor waits on (C-META01).
cp "$here/../p7-op01-runner.py" "$assembly/p7-op01-runner.py"
realpath "$(command -v node)" > "$assembly/runner-node.txt"
(
 cd "$assembly"
 sha256sum lifecycle-proof.py p7-op01-runner.py runner-node.txt runner-source/pnpm-lock.yaml \
  runner-source/scripts/drwa-localnet-admin-ack-only.mjs runner-source/scripts/drwa-localnet-lifecycle.mjs
 find runner-source/packages/multiversx-execution-driver/dist -type f -print0 | sort -z | xargs -0 sha256sum
) > "$assembly/lifecycle-runtime.sha256"
