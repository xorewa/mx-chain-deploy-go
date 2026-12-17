#!/bin/bash
# No arbitrary launcher commands. Session uses the frozen operator's containment and shutdown.
set -euo pipefail
umask 077
[[ $# == 3 || $# == 4 ]] || { echo 'usage: run.sh preflight ASSEMBLY NEW_OPERATOR_WORK | run.sh session ASSEMBLY NEW_OPERATOR_WORK OWNER_SEALED_SHA256' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
mode=$1; a=$(realpath -e "$2"); work=$(realpath -m "$3")
m="$a/manifest.json"

# SP2-18 uses the separately admitted pair entry point.
python3 -I -B - "$m" <<'PYPAIR'
import json
import sys
with open(sys.argv[1], encoding="utf-8") as manifest_file:
    manifest = json.load(manifest_file)
if {"sp218_observation_segment", "sp218_observation_seconds", "sp218_launcher"} & manifest.keys():
    raise SystemExit("SP2-18 requires upstream-reference.py pair with exact admissions for both arms")
PYPAIR
# A staged seal is explicitly unadmitted until its separate actual-clock
# completion check. The frozen session start guard remains unchanged.
PYTHONDONTWRITEBYTECODE=1 python3 "$here/staged-window.py" require-complete "$a"
PYTHONDONTWRITEBYTECODE=1 python3 - "$here/.." "$m" <<'PYVERIFY'
import sys
sys.path.insert(0,sys.argv[1])
from frozen_operator_manifest import verify_frozen_operator
verify_frozen_operator(sys.argv[2])
PYVERIFY
# Refuse before any launch view if the pinned node launcher would refuse this package at start (also for packages
# sealed before this check existed).
bash "$here/start-record-check.sh" "$a"
digest=$(sha256sum "$m" | cut -d' ' -f1)
native=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["native_package_identity"]["sha256"])' "$m")
case "$mode" in
 preflight) [[ $# == 3 ]]; exec unshare --user --map-current-user --net -- python3 "$a/operator/launch_startup_view.py" "$m" "$digest" "$work" preflight ;;
 session)
  [[ $# == 4 && "$4" == "$native" ]] || { echo "owner-sealed digest differs" >&2; exit 2; }
  python3 "$here/ports-clear.py" "$a" "${DRWA_PROGRAMME_ROOT:?programme process-scope root required}"
  target=$(PYTHONDONTWRITEBYTECODE=1 python3 "$here/staged-window.py" start-target "$a")
  now=$(date +%s); if (( target > now )); then sleep "$((target-now))"; fi
  python3 "$here/ports-clear.py" "$a" "${DRWA_PROGRAMME_ROOT:?programme process-scope root required}"
  rc=0
  python3 "$a/operator/launch_startup_view.py" "$m" "$digest" "$work" session --owner-sealed "$native" || rc=$?
  python3 "$here/ports-clear.py" "$a" "${DRWA_PROGRAMME_ROOT:?programme process-scope root required}"
  exit "$rc" ;;
 *) exit 2 ;;
esac
