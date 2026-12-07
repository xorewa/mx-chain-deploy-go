#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
export DRWA_PARENT_NETNS=$(readlink /proc/self/ns/net)
exec unshare --user --map-current-user --net -- bash "$here/prepare.sh" "$@"
