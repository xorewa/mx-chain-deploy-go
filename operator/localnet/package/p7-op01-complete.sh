#!/bin/bash
# Complete an OP01 four-step pre-proof assembly with its signed proof inputs, on that same assembly.
#
# prepare.sh stops an OP01 four-step build after the exact node tuple when no proof inputs are selected: the
# proof frames are signed over that exact genesis, so they can only exist after it. This step then composes the
# plan, seals, produces every manifest-bound public receipt (which also runs the slot-free static check) and runs
# the launch-time load check, with the assembly's own archived Deploy tools (re-verified against their commit). No
# hand edit, no reseal. Private network namespace; nothing is started, signed or submitted. The static seal-only
# stage (staged-window.py seal-only) is a window step: it accepts only genesis-900 <= now < window open, so the
# launch orchestrator runs it at stage time, not here.
set -euo pipefail
umask 077
export PYTHONDONTWRITEBYTECODE=1
[[ $# == 1 ]] || { echo 'usage: p7-op01-complete.sh PRE_PROOF_ASSEMBLY' >&2; exit 2; }
if [[ -z "${DRWA_PARENT_NETNS:-}" ]]; then
 DRWA_PARENT_NETNS=$(readlink /proc/self/ns/net)
 export DRWA_PARENT_NETNS
 exec unshare --user --map-current-user --net -- bash "$0" "$@"
fi
test "$(readlink /proc/self/ns/net)" != "$DRWA_PARENT_NETNS"
here=$(cd "$(dirname "$0")" && pwd)
a=$(realpath -e "$1"); pkg="$a/package"; p7="$pkg/p7"
proofs=${DRWA_P7_OP01_PROOFS_INPUT:-}
proofs_pin=${DRWA_P7_OP01_PROOFS_SHA256:-}
tuple_pin=${DRWA_P7_OP01_NODE_TUPLE_SHA256:-}
c04_pin=${DRWA_P7_OP01_C04_SHA256:-}
inventory_pin=${DRWA_P7_OP01_PRE_PROOF_SHA256:-}
plan_pin=${DRWA_P7_OP01_FOUR_STEP_SHA256:-}
[[ -d "$p7" && ! -e "$a/manifest.json" && -f "$p7/op01-node-tuple.json" && -f "$p7/op01-c04.json" &&
   -f "$p7/op01-runner.py" && ! -e "$p7/op01-proof-inputs.json" && ! -e "$p7/op01-four-step.json" ]] || {
 echo 'OP01 completion requires an unsealed OP01 pre-proof assembly' >&2; exit 2; }
[[ -f "$proofs" && ! -L "$proofs" && "$proofs_pin" =~ ^[0-9a-f]{64}$ &&
   "$(sha256sum "$proofs" | cut -d' ' -f1)" == "$proofs_pin" ]] || {
 echo 'OP01 completion requires the signed proof inputs and their SHA-256 pin' >&2; exit 2; }
[[ "$tuple_pin" =~ ^[0-9a-f]{64}$ && "$(sha256sum "$p7/op01-node-tuple.json" | cut -d' ' -f1)" == "$tuple_pin" ]] || {
 echo 'OP01 completion requires the pre-proof tuple pin the proofs were signed for' >&2; exit 2; }
[[ "$c04_pin" =~ ^[0-9a-f]{64}$ && "$(sha256sum "$p7/op01-c04.json" | cut -d' ' -f1)" == "$c04_pin" ]] || {
 echo 'OP01 completion requires the X70 C04 packet pin prepare.sh selected' >&2; exit 2; }
[[ "$plan_pin" =~ ^[0-9a-f]{64}$ ]] || { echo 'OP01 completion requires the composed plan pin' >&2; exit 2; }
# The assembly's own Deploy tools, verified again against the commit it was built from.
deploy_commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["deploy"]["commit"])' "$a/sources.json")
[[ "$deploy_commit" =~ ^[0-9a-f]{40}$ ]]
# git archive in a subdirectory archives only that subtree: archive from the repository root, as prepare.sh does.
deploy=$(git -C "$here" rev-parse --show-toplevel)
git -C "$deploy" archive "$deploy_commit" | python3 "$here/verify-archive.py" "$a/deploy-source"
tools="$a/deploy-source/operator/localnet/package"
node_commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$tools/node-pin.json")
# Every package member is byte-identical to the pre-proof pass (inputs prepare.sh pinned, tools and binaries it
# built or copied), with nothing added or removed.
python3 "$tools/p7-op01-pre-proof-inventory.py" verify "$a" "$inventory_pin"
# The tuple still binds this exact assembly: a fresh capture reproduces it byte for byte.
fresh=$(mktemp -d "$a/.op01-tuple-XXXXXXXX")
trap 'rm -rf -- "$fresh"' EXIT
python3 "$tools/p7-op01-exact-tuple.py" "$a" "$node_commit" "$fresh/op01-node-tuple.json"
cmp -s -- "$fresh/op01-node-tuple.json" "$p7/op01-node-tuple.json" || {
 echo 'OP01 tuple no longer binds this assembly' >&2; exit 2; }
rm -rf -- "$fresh"; trap - EXIT
cp -- "$proofs" "$p7/op01-proof-inputs.json"
[[ "$(sha256sum "$p7/op01-proof-inputs.json" | cut -d' ' -f1)" == "$proofs_pin" ]] || {
 echo 'copied OP01 proof inputs differ' >&2; exit 2; }
# Compose beside the package; only the pinned plan enters it.
plan_dir=$(mktemp -d "$a/.op01-plan-XXXXXXXX")
trap 'rm -rf -- "$plan_dir"' EXIT
python3 "$tools/p7-op01-compose.py" compose \
 "$p7/op01-node-tuple.json" "$p7/op01-c04.json" "$p7/op01-proof-inputs.json" \
 "$p7/op01-genesis-appointment.bin" "$p7/op01-f5-r1-selection.json" "$plan_dir/op01-four-step.json"
[[ "$(sha256sum "$plan_dir/op01-four-step.json" | cut -d' ' -f1)" == "$plan_pin" ]] || {
 rm -f -- "$p7/op01-proof-inputs.json"
 echo 'OP01 composed plan differs from its pin' >&2; exit 2; }
cp -- "$plan_dir/op01-four-step.json" "$p7/op01-four-step.json"
rm -rf -- "$plan_dir"; trap - EXIT
python3 "$tools/seal-package.py" "$a" "$a/pinned/node-source" ordinary
bash "$tools/public-receipts.sh" "$a"
python3 "$tools/p7-op01-load-check.py" "$a"
echo "OP01 assembly completed: manifest $(sha256sum "$a/manifest.json" | cut -d' ' -f1)"
