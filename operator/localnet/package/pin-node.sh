#!/bin/bash
# Archive and build exact local node source; never fetch.
set -euo pipefail
umask 077
[[ $# == 3 || $# == 4 ]] || { echo 'usage: pin-node.sh NODE_REPO COMMIT NEW_DEST [--d16-qualification]' >&2; exit 2; }
mode=${4:-ordinary}
[[ "$mode" == ordinary || "$mode" == --d16-qualification ]]
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath -e "$1"); commit=$2; dest=$3
[[ "$commit" =~ ^[0-9a-f]{40}$ ]]
test "$(git -C "$repo" rev-parse --verify "$commit^{commit}")" = "$commit"
source "$here/env.sh"
mkdir "$dest"; dest=$(realpath "$dest")
mkdir "$dest/node-source" "$dest/components"
git -C "$repo" archive "$commit" | tar -x -C "$dest/node-source"
git -C "$repo" archive "$commit" | python3 "$here/verify-archive.py" "$dest/node-source"
(cd "$dest/node-source"; go mod verify)
PYTHONDONTWRITEBYTECODE=1 python3 "$here/node_build_selection.py" "$repo" "$commit" "$dest" "$mode"
for component in seednode termui keygenerator; do
 (cd "$dest/node-source/cmd/$component"; go build -o "$dest/components/$component" .)
done
(cd "$dest/node-source"; go build -o "$dest/components/derive-genesis" "$here/derivation/main.go")
(cd "$dest/node-source"; go mod verify)
PYTHONDONTWRITEBYTECODE=1 python3 "$here/native_vm_artifacts.py" "$dest/node-source" "$dest/components" "$dest/native-vm"
git -C "$repo" archive "$commit" | python3 "$here/verify-archive.py" "$dest/node-source"
(cd "$dest"; sha256sum components/* > binaries.sha256)
