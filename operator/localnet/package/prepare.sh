#!/bin/bash
# Fresh synthetic package from local, committed source. No service is launched.
set -euo pipefail
umask 077
[[ $# == 6 || $# == 7 ]] || { echo 'usage: prepare.sh NEW_ASSEMBLY NODE_REPO PROXY_REPO PROXY_COMMIT MATERIAL_REPO MATERIAL_COMMIT [--d16-qualification]' >&2; exit 2; }
mode=${7:-ordinary}
[[ $# == 6 || "$mode" == --d16-qualification ]]
if [[ "$mode" == --d16-qualification && "${DRWA_LIFECYCLE_PROOF:-0}" != 0 ]]; then
 echo 'D16 qualification preparation is separate from lifecycle proof' >&2; exit 2
fi
case "${DRWA_SP2_13_PROCEDURES:-}" in
 '') ;;
 op05) [[ "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 1 ]] || {
     echo 'SP2-13 procedures need the ordinary runtime' >&2; exit 2; }
     [[ "${DRWA_SP2_13_OP05_PART:-}" == 1 || "${DRWA_SP2_13_OP05_PART:-}" == 2 ]] || {
     echo 'invalid SP2-13 OP-05 part selector' >&2; exit 2; } ;;
 composed) [[ "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 1 ]] || {
     echo 'SP2-13 procedures need the ordinary runtime' >&2; exit 2; }
     [[ -z "${DRWA_SP2_13_OP05_PART:-}" ]] || {
     echo 'an OP-05 part is selected only with op05' >&2; exit 2; } ;;
 op10) [[ "$mode" == ordinary && "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 0 && "${DRWA_LIFECYCLE_PROOF:-0}" == 0 && -z "${DRWA_SP2_13_OP05_PART:-}" ]] || {
     echo 'OP-10 passive selection refuses other runtime selections or OP-05 parts' >&2; exit 2; } ;;
 *) echo 'invalid SP2-13 procedure selector' >&2; exit 2 ;;
esac
case "${DRWA_ORDINARY_TRANSACTIONS:-0}" in
 0) ;;
 1) [[ "$mode" == ordinary && "${DRWA_LIFECYCLE_PROOF:-0}" == 0 ]] || {
     echo 'ordinary transactions are separate from D16 and lifecycle proof' >&2; exit 2; } ;;
 *) echo 'invalid ordinary transaction selector' >&2; exit 2 ;;
esac
here=$(cd "$(dirname "$0")" && pwd)
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 [[ "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 1 && -z "${DRWA_SP2_13_PROCEDURES:-}" ]]
 printf '%s' "$DRWA_SP218_SEGMENT" | python3 -I -B -c 'import json,sys; name=sys.stdin.read(); data=json.loads(__import__("subprocess").check_output([sys.executable,"-I","-B",sys.argv[1],"segments"])); assert name in data' "$here/lifecycle/sp218_observations.py"
fi
deploy=$(git -C "$here" rev-parse --show-toplevel)
node_repo=$(realpath -e "$2"); proxy_repo=$(realpath -e "$3"); material_repo=$(realpath -e "$5")
proxy_commit=$4; material_commit=$6
[[ "$proxy_commit" == 77e21eb598b1d87f507ab5edc108c06d30339fd5 ]] || { echo "proxy commit differs from selected source" >&2; exit 2; }
for commit in "$proxy_commit" "$material_commit"; do [[ "$commit" =~ ^[0-9a-f]{40}$ ]]; done
test -z "$(git -C "$deploy" status --porcelain)"
node_commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$here/node-pin.json")
deploy_commit=$(git -C "$deploy" rev-parse HEAD)
source "$here/env.sh"
destination=$(realpath -m "$1")
case "$destination" in /tmp|/tmp/*) echo "assembly must be outside /tmp (frozen operator masks it)" >&2; exit 2;; esac
PYTHONDONTWRITEBYTECODE=1 python3 "$here/package_layout.py" "$destination"
mkdir "$destination"; a=$(realpath "$destination")
pkg="$a/package"; mkdir "$pkg"
# A private network namespace is mandatory even for native configuration generation.
# This script must be invoked by assemble.sh, which creates that namespace.
test "$(readlink /proc/self/ns/net)" != "${DRWA_PARENT_NETNS:?invoke assemble.sh}"
bash "$here/pin-node.sh" "$node_repo" "$node_commit" "$a/pinned" "$mode"
for item in proxy material; do
 if [[ "$item" == proxy ]]; then r=$proxy_repo; c=$proxy_commit; else r=$material_repo; c=$material_commit; fi
 test "$(git -C "$r" rev-parse --verify "$c^{commit}")" = "$c"
 mkdir "$a/$item-source"
 if [[ "$item" == material ]]; then
  git -C "$r" archive "$c" scripts/drwa-live-material/main.go | tar -x -C "$a/$item-source"
  git -C "$r" archive "$c" scripts/drwa-live-material/main.go | python3 "$here/verify-archive.py" "$a/$item-source"
 else
  git -C "$r" archive "$c" | tar -x -C "$a/$item-source"
  git -C "$r" archive "$c" | python3 "$here/verify-archive.py" "$a/$item-source"
 fi
done
mkdir "$a/deploy-source"
git -C "$deploy" archive "$deploy_commit" | tar -x -C "$a/deploy-source"
git -C "$deploy" archive "$deploy_commit" | python3 "$here/verify-archive.py" "$a/deploy-source"
# Filegen must resolve the exact selected node module, not an alternate working tree.
expected="v0.0.0-$(date -u -d "@$(git -C "$node_repo" show -s --format=%ct "$node_commit")" +%Y%m%d%H%M%S)-${node_commit:0:12}"
grep -Fx "replace github.com/multiversx/mx-chain-go => github.com/xorewa/mx-chain-go $expected" "$a/deploy-source/go.mod"
# The Proxy reader must come from the exact same selected source as the Proxy executable.
expected_proxy="v0.0.0-$(date -u -d "@$(git -C "$proxy_repo" show -s --format=%ct "$proxy_commit")" +%Y%m%d%H%M%S)-${proxy_commit:0:12}"
grep -Fx "replace github.com/multiversx/mx-chain-proxy-go => github.com/xorewa/mx-chain-proxy-go $expected_proxy" "$a/deploy-source/go.mod"
(cd "$a/deploy-source"; go mod verify; go build -o "$a/pinned/components/filegen" ./cmd/filegen)
(cd "$a/proxy-source/cmd/proxy"; go build -o "$a/pinned/components/proxy" .)
(cd "$a/pinned/node-source"; go build -o "$a/pinned/components/synthetic-material-tool" "$a/material-source/scripts/drwa-live-material/main.go")
# Do all builds before generating the genesis clock.
cp "$here/templates/monitor."{py,sh} "$a/"
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 cp "$here/templates/sp218-monitor.sh" "$a/monitor.sh"
fi
case "${DRWA_LIFECYCLE_PROOF:-0}" in
 0) ;;
 1) bash "$here/lifecycle/build-runner.sh" "$a" "$material_repo" "$material_commit" ;;
 *) echo "invalid lifecycle proof selector" >&2; exit 2 ;;
esac
if [[ "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 1 ]]; then
 bash "$here/lifecycle/build-ordinary-runner.sh" "$a" "$material_repo" "$material_commit"
fi
PYTHONDONTWRITEBYTECODE=1 python3 "$here/write-overrides.py" "$a"
export LOCAL_OVERRIDES="$pkg/local-overrides.sh"
bash "$a/pinned/node-source/scripts/testnet/config.sh" >"$a/config-generation.log" 2>&1
# Keep the actual generator before the final sealed filegen replaces it.
# Both binaries were built from the verified deploy archive and locked graph;
# record the module build information and hashes outside the sealed package.
cp "$pkg/filegen/filegen" "$a/filegen-generation"
(
 cd "$a"
 sha256sum filegen-generation pinned/components/filegen > filegen-provenance.sha256
 go version -m filegen-generation > filegen-generation.buildinfo
 go version -m pinned/components/filegen > filegen-final.buildinfo
)
# Explicit synthetic lifecycle proof only; leave native proxy defaults untouched.
if [[ "${DRWA_LIFECYCLE_PROOF:-0}" == 1 ]]; then
 python3 "$here/configure-proxy-proof.py" "$pkg/proxy/config"
fi
for item in 'node node/node' 'termui node/termui' 'seednode seednode/seednode' 'proxy proxy/proxy' 'filegen filegen/filegen'; do
 read -r x y <<< "$item"; cp "$a/pinned/components/$x" "$pkg/$y"
done
cp -a "$a/pinned/native-vm" "$pkg/native-vm"
cfg="$pkg/node/config"
python3 "$here/configure.py" "$cfg"
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 python3 -I -B "$here/lifecycle/sp218_observations.py" configure-guardian "$cfg"
fi
python3 "$here/make-synthetic-inputs.py" "$cfg"
python3 "$here/make-ceb-inputs.py" "$cfg"
cp "$a/pinned/components/synthetic-material-tool" "$pkg/synthetic-material-tool"
"$pkg/synthetic-material-tool" prepare "$pkg"
test "$(stat -c '%a' "$pkg/synthetic-authority-private.json")" = 600
python3 "$here/source-identities.py" "$a/sources.json" "$node_repo" "$node_commit" "$deploy" "$deploy_commit" "$proxy_repo" "$proxy_commit" "$material_repo" "$material_commit"
python3 "$here/make-profile.py" "$pkg" "$a/sources.json"
# Replay the profile/release preimages using exactly the same public generated inputs.
sha256sum "$cfg/profile.json" "$cfg/release.json" > "$a/profile-replay.sha256"
python3 "$here/make-profile.py" "$pkg" "$a/sources.json"
sha256sum --check --status "$a/profile-replay.sha256"
# Native derivation writes private scratch only within the package. Rebuild
# twice with distinct fresh work directories but identical selected genesis
# inputs; no secret moves to another package or outside this directory.
for attempt in 1 2; do
 work=$(mktemp -d "$pkg/.derive-XXXXXXXX")
 trap 'rm -rf -- "$work"' EXIT
 bwrap --die-with-parent --unshare-all --cap-drop ALL --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp \
     --bind "$work" "$work" --bind "$cfg" "$cfg" --chdir "$pkg/node" -- \
     "$a/pinned/components/derive-genesis" "$cfg" "$work" >"$a/derive-$attempt.log" 2>&1
 rm -rf -- "$work"; trap - EXIT
 if [[ "$attempt" == 1 ]]; then
  sha256sum "$cfg/deployment-identity.bin" > "$a/identity-replay.sha256"
 else
  sha256sum --check --status "$a/identity-replay.sha256"
 fi
done
echo "Exact same-input profile, release and native deployment identity reproduced"
PYTHONDONTWRITEBYTECODE=1 python3 "$here/seal-package.py" "$a" "$a/pinned/node-source" "$mode"
# Before reporting static seal completion, run the package-bound ordinary
# owning readers over the exact generated public files. Retain the receipt
# beside (never in) the immutable package. Failure aborts this assembly.
manifest_digest=$(sha256sum "$a/manifest.json" | cut -d' ' -f1)
receipt_tmp=$(mktemp "$a/.public-loader-receipt-XXXXXXXX")
trap 'rm -f -- "$receipt_tmp"' EXIT
"$pkg/filegen/filegen" public-loader-receipt "$a/manifest.json" "$manifest_digest" >"$receipt_tmp"
mv "$receipt_tmp" "$a/public-loader-receipt.json"
trap - EXIT
# Native generator topology validation alone does not parse the genesis
# accounts, and the copied final nodesSetup may differ from the generator
# output. Use the same existing read-only filegen entrypoint on each public
# output directory under both actual role configurations. Use the original
# generated override selections, never guessed geometry. No native startup
# preflight, key loads or network/ledger operation is involved.
output_receipt_tmp=$(mktemp "$a/.public-output-owners-XXXXXXXX")
trap 'rm -f -- "$output_receipt_tmp"' EXIT
(
 source "$LOCAL_OVERRIDES"
 printf 'manifest_sha256=%s\n' "$manifest_digest"
 for role in validator observer; do
  for directory in filegen/output node/config; do
   if ! "$pkg/filegen/filegen" --validate-only \
        --node-config "$cfg/config_$role.toml" \
        --epoch-config "$cfg/enableEpochs.toml" --economics-config "$cfg/economics.toml" \
        --output-rollback-epoch "$OUTPUT_ROLLBACK_EPOCH" --num-of-shards "$SHARDCOUNT" \
        --num-of-nodes-in-each-shard "$SHARD_VALIDATORCOUNT" --consensus-group-size "$SHARD_CONSENSUS_SIZE" \
        --num-of-metachain-nodes "$META_VALIDATORCOUNT" --metachain-consensus-group-size "$META_CONSENSUS_SIZE" \
        --round-duration "$ROUND_DURATION_IN_MS" --hysteresis "$HYSTERESIS" \
        --output-directory "$pkg/$directory" >/dev/null 2>&1; then
    printf 'ordinary public output loader failed: %s %s\n' "$role" "$directory" >&2
    exit 1
   fi
   printf '%s %s: PASS\n' "$role" "$directory"
  done
 done
) >"$output_receipt_tmp"
mv "$output_receipt_tmp" "$a/public-output-owners.txt"
trap - EXIT
# Owner203: static seal only. Completion re-verifies this exact seal and
# applies the original inclusive wall-clock guard before operator preflight.
PYTHONDONTWRITEBYTECODE=1 python3 "$here/staged-window.py" seal-only "$a"
