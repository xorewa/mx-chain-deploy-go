#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
/bin/bash "$here/pinned/node-source/scripts/testnet/health.sh"
/usr/bin/python3 -I -B "$here/monitor.py"
if [[ -f "$here/lifecycle-runtime.sha256" ]]; then
    expected=$(/usr/bin/python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["lifecycle_runtime_sha256"])' "$here/manifest.json")
    test "$(sha256sum "$here/lifecycle-runtime.sha256" | cut -d" " -f1)" = "$expected"
    (cd "$here"; sha256sum --check --status lifecycle-runtime.sha256)
    /usr/bin/python3 -I -B "$here/lifecycle-proof.py"
fi
