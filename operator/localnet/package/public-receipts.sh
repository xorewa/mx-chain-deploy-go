#!/bin/bash
# The one owning producer of every receipt bound to an assembly manifest. Run it
# after every seal or reseal (seal-package.py removes the receipts of the manifest
# it replaces). Offline: the package-bound filegen runs only its ordinary owning
# readers; no service, key load, startup preflight or network is involved.
set -euo pipefail
umask 077
[[ $# == 1 ]] || { echo 'usage: public-receipts.sh ASSEMBLY' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
a=$(realpath -e "$1"); pkg="$a/package"; cfg="$pkg/node/config"
manifest_digest=$(sha256sum "$a/manifest.json" | cut -d' ' -f1)
rm -f -- "$a/public-loader-receipt.json" "$a/public-output-owners.txt"
receipt_tmp=$(mktemp "$a/.public-loader-receipt-XXXXXXXX")
output_receipt_tmp=$(mktemp "$a/.public-output-owners-XXXXXXXX")
trap 'rm -f -- "$receipt_tmp" "$output_receipt_tmp"' EXIT
# Run the package-bound ordinary owning readers over the exact generated public
# files. Retain the receipt beside (never in) the immutable package.
"$pkg/filegen/filegen" public-loader-receipt "$a/manifest.json" "$manifest_digest" >"$receipt_tmp"
# Native generator topology validation alone does not parse the genesis
# accounts, and the copied final nodesSetup may differ from the generator
# output. Use the same existing read-only filegen entrypoint on each public
# output directory under both actual role configurations. Use the original
# generated override selections, never guessed geometry. No native startup
# preflight, key loads or network/ledger operation is involved.
(
 source "$pkg/local-overrides.sh"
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
[[ "$(sha256sum "$a/manifest.json" | cut -d' ' -f1)" == "$manifest_digest" ]] || {
 echo 'manifest changed while its receipts were produced' >&2; exit 1; }
mv "$receipt_tmp" "$a/public-loader-receipt.json"
mv "$output_receipt_tmp" "$a/public-output-owners.txt"
trap - EXIT
# The pinned node launcher's own start-time refusals on the sealed startup record and options: a package that the
# native start would refuse is never staged (entry 316). It writes nothing.
bash "$here/start-record-check.sh" "$a"
# The exact static seal check the stage runs, without its slot; it writes nothing.
PYTHONDONTWRITEBYTECODE=1 python3 "$here/staged-window.py" verify-static "$a"
