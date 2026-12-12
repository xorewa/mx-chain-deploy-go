#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
ordinary_selected=false
ordinary_expected=$(/usr/bin/python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1])).get("ordinary_runtime_sha256", ""))' "$here/manifest.json")
if [[ -n "$ordinary_expected" || -f "$here/ordinary-runtime.sha256" ]]; then
    expected="$ordinary_expected"
    test "$(sha256sum "$here/ordinary-runtime.sha256" | cut -d" " -f1)" = "$expected"
    (cd "$here"; sha256sum --check --status ordinary-runtime.sha256)
    /usr/bin/python3 -I -B "$here/ordinary-runtime-inventory.py" verify "$here"
    ordinary_selected=true
fi
/bin/bash "$here/pinned/node-source/scripts/testnet/health.sh"
/usr/bin/python3 -I -B "$here/monitor.py"
if [[ -f "$here/lifecycle-runtime.sha256" ]]; then
    expected=$(/usr/bin/python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["lifecycle_runtime_sha256"])' "$here/manifest.json")
    test "$(sha256sum "$here/lifecycle-runtime.sha256" | cut -d" " -f1)" = "$expected"
    (cd "$here"; sha256sum --check --status lifecycle-runtime.sha256)
    /usr/bin/python3 -I -B "$here/lifecycle-proof.py"
fi
sp218=$(/usr/bin/python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1])).get("sp218_observation_segment", ""))' "$here/manifest.json")
if [[ "$ordinary_selected" == true && -z "$sp218" ]]; then
    /bin/bash "$here/run-ordinary.sh"
fi
