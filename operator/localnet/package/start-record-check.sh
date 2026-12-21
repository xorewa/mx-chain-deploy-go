#!/bin/bash
# Run the pinned Node launcher's own start-time refusals against an assembled package, so a package that the native
# start would refuse is never sealed or staged (entry 316: "launch refuses what assembly accepted"; the 17 Dec D16
# Round 54 run refused at start on a missing NativeHistory that assembly and preflight never checked).
#
# Exactly the functions start.sh runs before any service, in its order and with the libraries it sources, from the
# package's pinned node source, with the operator environment the launch view sets (manifest operator_env), outside
# any network or key use:
#   requireNativeDRWANativeHistory, validateNativeLocalnetOptions (native mode, shard count, tmux, proxy, disabled
#   tools, no skipped roles) and nativeRuntimeLimit. requireNativeDRWAProvenanceAdmission reads the admission the
#   frozen operator writes into its own launch view at start; it cannot exist before a launch and is not replaced
#   here by any substitute value: this check reports it as launch-view-only.
# Offline and read-only: it writes nothing and starts nothing.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: start-record-check.sh ASSEMBLY' >&2; exit 2; }
a=$(realpath -e "$1"); m="$a/manifest.json"
scripts="$a/pinned/node-source/scripts/testnet"
[[ -f "$m" && ! -L "$m" && -f "$scripts/start.sh" && -f "$scripts/include/config.sh" ]] || {
 echo 'start-record check: sealed manifest or pinned node launcher missing' >&2; exit 1; }
# The three operator environment values, exactly as the launch view passes them (launch_startup_view.py env_m).
mapfile -t operator_env < <(python3 -I -B -c '
import hashlib, json, sys
from pathlib import Path
manifest = Path(sys.argv[1]).resolve(strict=True)
public = json.loads(manifest.read_bytes())
if public.get("schema") == "MEASUREMENT-ONLY-sp218-runtime-v1":
    # The measured reference is private and intentionally has no public
    # projection. It still runs the same pinned native start-time refusals.
    if (public.get("marker") != "MEASUREMENT-ONLY" or public.get("pin") != "candidate"
            or "measurement" not in manifest.parts or "public_path_resolver_sha256" in public
            or public.get("package_root") != str(manifest.parent / "package")):
        raise SystemExit("start-record check: measurement candidate differs")
    env = public["operator_env"]
    pkg = manifest.parent / "package"
    anchor = env.get("NATIVE_DRWA_STARTUP_RECORD", "")
    record = anchor.split(":", 2)
    if (env.get("LOCAL_OVERRIDES") != str(pkg / "local-overrides.sh")
            or env.get("NATIVE_DRWA_OVERLAY") != str(pkg / "node/config/drwa.toml")
            or len(record) != 3
            or record[2] != str(pkg / "node/config/drwa-startup-record.json")):
        raise SystemExit("start-record check: measurement operator paths differ")
else:
    resolver = manifest.parent / "public_manifest_paths.py"
    if resolver.is_symlink() or not resolver.is_file() or hashlib.sha256(resolver.read_bytes()).hexdigest() != public.get("public_path_resolver_sha256"):
        raise SystemExit("start-record check: public path resolver differs")
    sys.path.insert(0, str(manifest.parent))
    from public_manifest_paths import runtime_manifest
    env = runtime_manifest(public, manifest.parent)["operator_env"]
if set(env) != {"LOCAL_OVERRIDES", "NATIVE_DRWA_STARTUP_RECORD", "NATIVE_DRWA_OVERLAY"}:
    raise SystemExit("start-record check: operator environment differs")
for key in ("LOCAL_OVERRIDES", "NATIVE_DRWA_STARTUP_RECORD", "NATIVE_DRWA_OVERLAY"):
    if "\n" in env[key]: raise SystemExit("start-record check: operator environment differs")
    print(key + "=" + env[key])
' "$m")
[[ ${#operator_env[@]} == 3 ]] || exit 1
# The pinned launcher must still run the NativeHistory refusal before any service (start.sh), so this check cannot
# silently become vacuous if the pinned node renames or drops it.
grep -qx 'requireNativeDRWANativeHistory || exit \$?' "$scripts/start.sh" || {
 echo 'start-record check: pinned start.sh no longer runs requireNativeDRWANativeHistory; review this check' >&2; exit 1; }
env -i PATH=/usr/bin:/bin LC_ALL=C.UTF-8 HOME=/nonexistent TERM=xterm "${operator_env[@]}" \
 bash --noprofile --norc -c '
  # start.sh --expect-package-sha256 DIGEST leaves no mode operands (start.sh:7-27).
  export MULTIVERSXTESTNETSCRIPTSDIR=$1 TESTNETMODE= EXTRA=
  source "$1/variables.sh" || { echo "start-record check: pinned variables.sh refused the package overrides" >&2; exit 1; }
  source "$1/include/config.sh" || { echo "start-record check: pinned config.sh failed to load" >&2; exit 1; }
  requireNativeDRWANativeHistory || { echo "start-record check: requireNativeDRWANativeHistory refuses the sealed startup record" >&2; exit 1; }
  # The same function libraries start.sh sources next (start.sh:39-42); they only define functions.
  for include in build validators observers tools; do
   source "$1/include/$include.sh" || { echo "start-record check: pinned include/$include.sh failed to load" >&2; exit 1; }
  done
  [[ ${NATIVE_CONFIG_PREFLIGHT:-0} == 1 ]] || { echo "start-record check: prepared package requires native localnet mode" >&2; exit 1; }
  requireNativeDRWAProvenanceAdmission() { return 0; }  # launch-view only: see the header; not a substitute value
  validateNativeLocalnetOptions || { echo "start-record check: validateNativeLocalnetOptions refuses the package options" >&2; exit 1; }
  nativeRuntimeLimit >/dev/null || { echo "start-record check: nativeRuntimeLimit refuses the package" >&2; exit 1; }
  echo "start-record check: pinned launcher start-time checks PASS (provenance admission: launch-view only)"
 ' -- "$scripts"
