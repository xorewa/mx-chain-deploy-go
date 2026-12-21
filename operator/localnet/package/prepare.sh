#!/bin/bash
# Fresh synthetic package from local, committed source. No service is launched.
set -euo pipefail
umask 077
[[ $# == 6 || $# == 7 ]] || { echo 'usage: prepare.sh NEW_ASSEMBLY NODE_REPO PROXY_REPO PROXY_COMMIT MATERIAL_REPO MATERIAL_COMMIT [--d16-qualification]' >&2; exit 2; }
mode=${7:-ordinary}
# Defined before the input guards: the OP01 four-step guard reads the reviewed A1 selection beside this script.
here=$(cd "$(dirname "$0")" && pwd)
[[ $# == 6 || "$mode" == --d16-qualification ]]
selected_input=${DRWA_SELECTED_PROFILE_INPUT:-}
selected_pin=${DRWA_SELECTED_PROFILE_SHA256:-}
p7_runner=${DRWA_P7_NATIVE_RUNNER:-0}
p7_input=${DRWA_P7_ORIGINALS_INPUT:-}
p7_pin=${DRWA_P7_ORIGINALS_SHA256:-}
p7_ops_input=${DRWA_P7_OPERATIONS_INPUT:-}
p7_ops_pin=${DRWA_P7_OPERATIONS_SHA256:-}
p7_plan_input=${DRWA_P7_PLAN_INPUT:-}
p7_plan_pin=${DRWA_P7_PLAN_SHA256:-}
p7_op01_plan_input=${DRWA_P7_OP01_PLAN_INPUT:-}
p7_op01_plan_pin=${DRWA_P7_OP01_PLAN_SHA256:-}
p7_op01_selection_input=${DRWA_P7_OP01_SELECTION_INPUT:-}
p7_op01_selection_pin=${DRWA_P7_OP01_SELECTION_SHA256:-}
p7_procedures=${DRWA_P7_PROCEDURES_TAR:-}
p7_procedures_pin=${DRWA_P7_PROCEDURES_SHA256:-}
p7_op01_four_step=${DRWA_P7_OP01_FOUR_STEP:-0}
y01_soak=${DRWA_Y01_SOAK:-0}
case "$y01_soak" in 0|1) ;; *) echo 'invalid Y01 soak selector' >&2; exit 2;; esac
if [[ "$y01_soak" == 1 && "$mode" != ordinary ]]; then
 echo 'Y01 soak requires its separate ordinary-mode assembly' >&2; exit 2
fi
p7_op01_four_step_input=${DRWA_P7_OP01_FOUR_STEP_INPUT:-}
p7_op01_four_step_pin=${DRWA_P7_OP01_FOUR_STEP_SHA256:-}
p7_f5_builder_repo=${DRWA_P7_F5_BUILDER_REPO:-}
p7_f5_material=${DRWA_P7_F5_MATERIAL_DIR:-}
p7_f5_selection=${DRWA_P7_F5_R1_SELECTION_INPUT:-}
p7_op01_genesis=${DRWA_P7_OP01_GENESIS_APPOINTMENT:-}
p7_op01_genesis_pin=${DRWA_P7_OP01_GENESIS_APPOINTMENT_SHA256:-}
p7_op01_base=${DRWA_P7_OP01_BASE_INPUT:-}
p7_op01_base_pin=${DRWA_P7_OP01_BASE_SHA256:-}
p7_op01_c04=${DRWA_P7_OP01_C04_INPUT:-}
p7_op01_c04_pin=${DRWA_P7_OP01_C04_SHA256:-}
p7_op01_tuple=${DRWA_P7_OP01_NODE_TUPLE_INPUT:-}
p7_op01_tuple_pin=${DRWA_P7_OP01_NODE_TUPLE_SHA256:-}
p7_op01_proofs=${DRWA_P7_OP01_PROOFS_INPUT:-}
p7_op01_proofs_pin=${DRWA_P7_OP01_PROOFS_SHA256:-}
p7_op01_expected_node=${DRWA_P7_OP01_EXPECTED_NODE_COMMIT:-}
p7_op01_genesis_start=${DRWA_P7_OP01_GENESIS_START:-}
# The A1 credit selection records the reviewed Round 55 source. The runtime Node
# is the separately signed exact node-pin.json commit/tree; both identities are checked.
a1_recorded_node=095c1e2cf16ea12fc1e31e754fa35ed22ec96d04
a1_recorded_selection_sha=c358cd067f999b755788c67d5d014f42df19bdef3da74b726bd963f0016bf599
p7_go_bin=${DRWA_P7_GO_BIN:-}
op01_selected_g6_sha=b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908
op01_selected_profile_sha=cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c
op01_selected_base_sha=446cfa4327cbe10ff6591b39563da4e76cd8d9e09d9a4af3773cd5fe6fd95489
op01_f5_public_sha=9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1
op01_f5_seal_sha=cea4bf4c38c39d501714d478fbaf87c3a524ee643e2fd7edac1d8df1d6e6cbe2
op01_f5_selection_sha=9320500a59c9f9a83f7ef62f5ac529cdeb410616ccd6713a9442677389ae38dd
case "$p7_op01_four_step" in 0|1) ;; *) echo 'invalid OP01 four-step selector' >&2; exit 2;; esac
if [[ "$y01_soak" == 1 && "$p7_op01_four_step" != 1 ]]; then
 echo 'Y01 soak requires the four-step OP01 proof assembly' >&2; exit 2
fi
if [[ "$p7_op01_four_step" == 1 ]]; then
 [[ "$selected_pin" == "$op01_selected_profile_sha" && -f "$selected_input" && ! -L "$selected_input" &&
    "$(sha256sum "$selected_input" | cut -d' ' -f1)" == "$op01_selected_profile_sha" &&
    "$p7_op01_base_pin" == "$op01_selected_base_sha" && -f "$p7_op01_base" && ! -L "$p7_op01_base" &&
    "$(sha256sum "$p7_op01_base" | cut -d' ' -f1)" == "$op01_selected_base_sha" &&
    "$p7_op01_genesis_pin" == "$op01_selected_g6_sha" && -f "$p7_op01_genesis" && ! -L "$p7_op01_genesis" &&
    "$(sha256sum "$p7_op01_genesis" | cut -d' ' -f1)" == "$op01_selected_g6_sha" ]] || {
  echo 'OP01 requires the exact base, admitted G6 and selected profile inputs' >&2; exit 2; }
 [[ -d "$p7_f5_material" && ! -L "$p7_f5_material" &&
    -f "$p7_f5_material/programme2-public-manifest.json" &&
    "$(sha256sum "$p7_f5_material/programme2-public-manifest.json" | cut -d' ' -f1)" == "$op01_f5_public_sha" &&
    -f "$p7_f5_material/programme2-material-seal.json" &&
    "$(sha256sum "$p7_f5_material/programme2-material-seal.json" | cut -d' ' -f1)" == "$op01_f5_seal_sha" &&
    -f "$p7_f5_selection" && ! -L "$p7_f5_selection" &&
    "$(sha256sum "$p7_f5_selection" | cut -d' ' -f1)" == "$op01_f5_selection_sha" ]] || {
  echo 'OP01 requires the exact sealed F5 material and admitted selection' >&2; exit 2; }
 [[ "$p7_runner" == 1 && -n "$p7_procedures" && -n "$p7_f5_builder_repo" && -d "$p7_f5_builder_repo/.git" ]] || {
  echo 'OP01 requires the selected signed F5 builder' >&2; exit 2; }
 [[ "$p7_op01_expected_node" == "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$here/node-pin.json")" &&
    "$(sha256sum "$here/A1_GENESIS_CREDITS.json" | cut -d' ' -f1)" == "$a1_recorded_selection_sha" &&
    "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["node_commit"])' "$here/A1_GENESIS_CREDITS.json")" == "$a1_recorded_node" ]] || {
  echo 'OP01 selected Node or reviewed A1 provenance differs' >&2; exit 2; }
 [[ -f "$p7_go_bin" && ! -L "$p7_go_bin" &&
    "$(sha256sum "$p7_go_bin" | cut -d' ' -f1)" == 95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d ]] || {
  echo 'OP01 requires the selected Go toolchain binary' >&2; exit 2; }
 [[ "$(git -C "$p7_f5_builder_repo" show -s --format=%G? edf55adc78e4a795fc1919e34e6641da2fa17b72)" == G ]] || {
  echo 'F5 builder signature differs' >&2; exit 2; }
 [[ ( -z "$p7_op01_four_step_input" && -z "$p7_op01_four_step_pin" ) ||
    ( -f "$p7_op01_four_step_input" && ! -L "$p7_op01_four_step_input" &&
      "$p7_op01_four_step_pin" =~ ^[0-9a-f]{64}$ &&
      "$(sha256sum "$p7_op01_four_step_input" | cut -d' ' -f1)" == "$p7_op01_four_step_pin" ) ]] || {
  echo 'OP01 selected four-step packet differs' >&2; exit 2; }
 [[ ( -z "$p7_op01_genesis" && -z "$p7_op01_genesis_pin" ) ||
    ( -f "$p7_op01_genesis" && ! -L "$p7_op01_genesis" &&
      "$p7_op01_genesis_pin" =~ ^[0-9a-f]{64}$ &&
      "$(sha256sum "$p7_op01_genesis" | cut -d' ' -f1)" == "$p7_op01_genesis_pin" ) ]] || {
  echo 'OP01 genesis appointment differs from pin' >&2; exit 2; }
 [[ ( -z "$p7_op01_c04" && -z "$p7_op01_c04_pin" ) ||
    ( -f "$p7_op01_c04" && ! -L "$p7_op01_c04" &&
      "$p7_op01_c04_pin" =~ ^[0-9a-f]{64}$ &&
      "$(sha256sum "$p7_op01_c04" | cut -d' ' -f1)" == "$p7_op01_c04_pin" ) ]] || {
  echo 'OP01 C04 numerical packet differs from pin' >&2; exit 2; }
 for chosen in tuple proofs; do
  case "$chosen" in
   tuple) input=$p7_op01_tuple; pin=$p7_op01_tuple_pin ;;
   proofs) input=$p7_op01_proofs; pin=$p7_op01_proofs_pin ;;
  esac
  [[ ( -z "$input" && -z "$pin" ) ||
     ( -f "$input" && ! -L "$input" && "$pin" =~ ^[0-9a-f]{64}$ &&
       "$(sha256sum "$input" | cut -d' ' -f1)" == "$pin" ) ]] || {
   echo "OP01 exact $chosen packet differs" >&2; exit 2; }
 done
 [[ -z "$p7_op01_four_step_pin" ||
    ( -n "$p7_op01_c04_pin" && -n "$p7_op01_proofs_pin" ) ]] || {
  echo 'OP01 exact plan requires C04 and proof packets' >&2; exit 2; }
 # The OP01 genesis is the selected window's, never the build time's (bound after native config generation).
 [[ "$p7_op01_genesis_start" =~ ^[1-9][0-9]{9}$ ]] || {
  echo 'OP01 requires an explicit selected genesis clock' >&2; exit 2; }
elif [[ -n "$p7_op01_four_step_input" || -n "$p7_op01_four_step_pin" || -n "$p7_f5_builder_repo" ||
        -n "$p7_f5_material" || -n "$p7_f5_selection" ||
        -n "$p7_op01_genesis" || -n "$p7_op01_genesis_pin" || -n "$p7_op01_base" ||
        -n "$p7_op01_base_pin" || -n "$p7_op01_c04" || -n "$p7_op01_c04_pin" ||
        -n "$p7_op01_tuple" || -n "$p7_op01_tuple_pin" ||
        -n "$p7_op01_proofs" || -n "$p7_op01_proofs_pin" ||
        -n "$p7_op01_expected_node" || -n "$p7_op01_genesis_start" ]]; then
 echo 'OP01 inputs require four-step selector' >&2; exit 2
fi
case "$p7_runner" in 0|1) ;; *) echo 'invalid P7 runner selector' >&2; exit 2;; esac
for selection in ops plan op01-plan op01-selection; do
 case "$selection" in
  ops) selected_path=$p7_ops_input; selected_sha=$p7_ops_pin ;;
  plan) selected_path=$p7_plan_input; selected_sha=$p7_plan_pin ;;
  op01-plan) selected_path=$p7_op01_plan_input; selected_sha=$p7_op01_plan_pin ;;
  op01-selection) selected_path=$p7_op01_selection_input; selected_sha=$p7_op01_selection_pin ;;
 esac
 if [[ -n "$selected_path" || -n "$selected_sha" ]]; then
  [[ "$p7_runner" == 1 && -n "$selected_path" && "$selected_sha" =~ ^[0-9a-f]{64}$ &&
     -f "$selected_path" && ! -L "$selected_path" ]] || {
   echo 'P7 campaign selection requires a regular input and SHA-256 pin' >&2; exit 2; }
  [[ "$(sha256sum "$selected_path" | cut -d' ' -f1)" == "$selected_sha" ]] || {
   echo 'P7 campaign selection differs from its pin' >&2; exit 2; }
 fi
done
if [[ -n "$p7_procedures" || -n "$p7_procedures_pin" ]]; then
 [[ "$p7_runner" == 1 && -n "$p7_procedures" && "$p7_procedures_pin" =~ ^[0-9a-f]{64}$ &&
    -f "$p7_procedures" && ! -L "$p7_procedures" ]] || {
  echo 'P7 procedures require a regular pinned archive' >&2; exit 2; }
 [[ "$(sha256sum "$p7_procedures" | cut -d' ' -f1)" == "$p7_procedures_pin" ]] || {
  echo 'P7 procedures differ from pin' >&2; exit 2; }
fi
[[ ( -z "$p7_ops_input" && -z "$p7_plan_input" && -z "$p7_op01_plan_input" && -z "$p7_op01_selection_input" ) ||
   ( -n "$p7_ops_input" && -n "$p7_plan_input" && -z "$p7_op01_plan_input" &&
     -z "$p7_op01_selection_input" && -n "$p7_input" ) ||
   ( -n "$p7_ops_input" && -z "$p7_plan_input" && -n "$p7_op01_plan_input" &&
     -n "$p7_op01_selection_input" && -n "$p7_input" ) ]] || {
 echo 'P7 requires either the full campaign or OP01 operations, plan and originals together' >&2; exit 2; }
if [[ -n "$p7_input" || -n "$p7_pin" ]]; then
 [[ "$p7_runner" == 1 && -n "$p7_input" && "$p7_pin" =~ ^[0-9a-f]{64}$ && -f "$p7_input" && ! -L "$p7_input" ]] || {
  echo 'P7 originals require a regular sealed input and SHA-256 pin' >&2; exit 2; }
 [[ "$(sha256sum "$p7_input" | cut -d' ' -f1)" == "$p7_pin" ]] || {
  echo 'P7 original input differs from its pin' >&2; exit 2; }
fi
if [[ -n "$selected_input" || -n "$selected_pin" ]]; then
 [[ -n "$selected_input" && "$selected_pin" =~ ^[0-9a-f]{64}$ && -f "$selected_input" && ! -L "$selected_input" ]] || {
     echo 'selected profile requires a regular input and SHA-256 pin' >&2; exit 2; }
 [[ "$(sha256sum "$selected_input" | cut -d' ' -f1)" == "$selected_pin" ]] || {
     echo 'selected profile input differs from its pin' >&2; exit 2; }
fi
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
case "${DRWA_UQ08_PREPARATION:-0}" in
 0) ;;
 1) [[ "$mode" == ordinary && "${DRWA_LIFECYCLE_PROOF:-0}" == 1 &&
       "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 0 &&
       -z "${DRWA_SP2_13_PROCEDURES:-}" && -z "${DRWA_SP2_13_OP05_PART:-}" &&
       ( "${DRWA_UQ08_OP05_PART:-}" == 1 || "${DRWA_UQ08_OP05_PART:-}" == 2 ) ]] || {
     echo 'UQ-08 preactivation requires only the lifecycle runtime' >&2; exit 2; } ;;
 *) echo 'invalid UQ-08 preparation selector' >&2; exit 2 ;;
esac
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 [[ "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 1 && -z "${DRWA_SP2_13_PROCEDURES:-}" ]]
 python3 -I -B "$here/lifecycle/sp218_observations.py" select-segment -- "$DRWA_SP218_SEGMENT"
fi
deploy=$(git -C "$here" rev-parse --show-toplevel)
node_repo=$(realpath -e "$2"); proxy_repo=$(realpath -e "$3"); material_repo=$(realpath -e "$5")
proxy_commit=$4; material_commit=$6
[[ "$proxy_commit" == 77e21eb598b1d87f507ab5edc108c06d30339fd5 ]] || { echo "proxy commit differs from selected source" >&2; exit 2; }
for commit in "$proxy_commit" "$material_commit"; do [[ "$commit" =~ ^[0-9a-f]{40}$ ]]; done
test -z "$(git -C "$deploy" status --porcelain)"
node_commit=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$here/node-pin.json")
node_tree=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["tree"])' "$here/node-pin.json")
[[ "$(git -C "$node_repo" rev-parse "$node_commit^{tree}")" == "$node_tree" ]] || {
 echo 'selected Node tree differs' >&2; exit 2; }
deploy_commit=$(git -C "$deploy" rev-parse HEAD)
if [[ "$p7_op01_four_step" == 1 ]]; then
 [[ "$node_commit" == "$p7_op01_expected_node" &&
    "$(git -C "$node_repo" show -s --format=%G? "$node_commit")" == G ]] || {
  echo 'OP01 exact signed selected node pin differs' >&2; exit 2; }
fi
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
if [[ "${DRWA_UQ08_PREPARATION:-0}" == 1 ]]; then
 mkdir "$a/uq08"
 cp "$here/lifecycle/"{role_restart.py,uq08_restart_procedure.py,uq08_entry.py} "$a/uq08/"
 (cd "$a"; sha256sum uq08/role_restart.py uq08/uq08_restart_procedure.py uq08/uq08_entry.py \
   >> lifecycle-runtime.sha256)
fi
if [[ "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 1 ]]; then
 bash "$here/lifecycle/build-ordinary-runner.sh" "$a" "$material_repo" "$material_commit"
fi
if [[ "$p7_runner" == 1 ]]; then
 [[ "$mode" == ordinary && "${DRWA_LIFECYCLE_PROOF:-0}" == 0 && "${DRWA_ORDINARY_TRANSACTIONS:-0}" == 0 ]] || {
  echo 'P7 selected native runner requires its own ordinary-mode assembly' >&2; exit 2; }
 bash "$here/p7-build-runner.sh" "$a" "$material_repo" "$material_commit"
 mkdir "$pkg/p7"
 cp "$here/p7-native-runner.py" "$pkg/p7/native-runner.py"
 cp "$here/p7-campaign-runner.py" "$pkg/p7/campaign-runner.py"
 cp "$here/p7-static-review.py" "$pkg/p7/p7-static-review.py"
 # The DRWA enforcement gate of every DRWA sender (campaign, native, OP01): sealed in every P7 package.
 cp "$here/p7-op01-runner.py" "$pkg/p7/op01-runner.py"
 if [[ "$p7_op01_four_step" == 1 ]]; then
  cp "$here/p7-op01-compose.py" "$pkg/p7/op01-compose.py"
  cp "$here/p7-op01-exact-tuple.py" "$pkg/p7/op01-exact-tuple.py"
  cp "$here/role_binding.py" "$pkg/p7/role_binding.py"
  # The run's read-only route rehearsal and its reviewed route contract (the R8 run executed both from the package).
  cp "$here/p7-op01-route-probe.py" "$pkg/p7/op01-route-probe.py"
  cp "$here/ROUND49_OP01_HTTP.json" "$pkg/p7/round49-http-contract.json"
  cp "$here/OP01_PRESEAL_TEMPLATE.json" "$pkg/p7/op01-preseal-template.json"
  cp "$here/OP01_PROCEDURE_INVENTORY.json" "$pkg/p7/op01-procedure-inventory.json"
  cp "$here/p7-op01-select-f5.py" "$pkg/p7/op01-select-f5.py"
  cp "$here/p7-op01-f5-signer.go" "$pkg/p7/op01-f5-signer.go"
  cp "$here/p7-op01-signing-bytes.mjs" "$a/runner-source/packages/multiversx-execution-driver/p7-op01-signing-bytes.mjs"
  (cd "$a"; sha256sum runner-source/packages/multiversx-execution-driver/p7-op01-signing-bytes.mjs >> p7-runtime.sha256)
  git -C "$p7_f5_builder_repo" show edf55adc78e4a795fc1919e34e6641da2fa17b72:scripts/drwa-live-material/main.go > "$pkg/p7/op01-f5-main.go"
  (cd "$a/pinned/node-source";
   GOPROXY=off "$p7_go_bin" build -trimpath -p 1 -o "$pkg/p7/op01-f5-seal-verify" "$pkg/p7/op01-f5-main.go")
  GOPROXY=off "$p7_go_bin" build -trimpath -p 1 -o "$pkg/p7/op01-f5-signer" "$pkg/p7/op01-f5-signer.go"
  if [[ -n "$p7_op01_genesis_pin" ]]; then
   cp -- "$p7_op01_genesis" "$pkg/p7/op01-genesis-appointment.bin"
   [[ "$(sha256sum "$pkg/p7/op01-genesis-appointment.bin" | cut -d' ' -f1)" == "$p7_op01_genesis_pin" ]] || {
    echo 'copied OP01 genesis appointment differs' >&2; exit 2; }
  fi
  cp -- "$p7_op01_base" "$pkg/p7/op01-base-profile.json"
  [[ "$(sha256sum "$pkg/p7/op01-base-profile.json" | cut -d' ' -f1)" == "$op01_selected_base_sha" ]] || {
   echo 'copied OP01 base profile differs' >&2; exit 2; }
  if [[ -n "$p7_op01_c04_pin" ]]; then
   cp -- "$p7_op01_c04" "$pkg/p7/op01-c04.json"
   [[ "$(sha256sum "$pkg/p7/op01-c04.json" | cut -d' ' -f1)" == "$p7_op01_c04_pin" ]] || {
    echo 'copied OP01 C04 numerical packet differs' >&2; exit 2; }
  fi
  if [[ -n "$p7_op01_proofs_pin" ]]; then
   cp -- "$p7_op01_proofs" "$pkg/p7/op01-proof-inputs.json"
   [[ "$(sha256sum "$pkg/p7/op01-proof-inputs.json" | cut -d' ' -f1)" == "$p7_op01_proofs_pin" ]] || {
    echo 'copied OP01 proof inputs differ' >&2; exit 2; }
  fi
 fi
 if [[ -n "$p7_pin" ]]; then
  cp -- "$p7_input" "$pkg/p7/selected-originals.json"
  [[ "$(sha256sum "$pkg/p7/selected-originals.json" | cut -d' ' -f1)" == "$p7_pin" ]] || {
   echo 'copied P7 originals differ from pin' >&2; exit 2; }
 fi
 if [[ -n "$p7_ops_pin" ]]; then
  cp -- "$p7_ops_input" "$pkg/p7/operations.tsv"
  [[ "$(sha256sum "$pkg/p7/operations.tsv" | cut -d' ' -f1)" == "$p7_ops_pin" ]] || {
   echo 'copied P7 operations differ from pin' >&2; exit 2; }
  if [[ -n "$p7_op01_plan_pin" ]]; then
   cp -- "$p7_op01_plan_input" "$pkg/p7/op01-plan.json"
   cp -- "$p7_op01_selection_input" "$pkg/p7/op01-selection.json"
   [[ "$(sha256sum "$pkg/p7/op01-plan.json" | cut -d' ' -f1)" == "$p7_op01_plan_pin" &&
      "$(sha256sum "$pkg/p7/op01-selection.json" | cut -d' ' -f1)" == "$p7_op01_selection_pin" ]] || {
    echo 'copied P7 OP01 selection differs from pin' >&2; exit 2; }
  else
   cp -- "$p7_plan_input" "$pkg/p7/campaign-plan.json"
   [[ "$(sha256sum "$pkg/p7/campaign-plan.json" | cut -d' ' -f1)" == "$p7_plan_pin" ]] || {
    echo 'copied P7 campaign plan differs from pin' >&2; exit 2; }
  fi
 fi
 if [[ -n "$p7_procedures_pin" ]]; then
  python3 "$here/p7-install-procedures.py" "$p7_procedures" "$p7_procedures_pin" "$pkg"
 fi
 if [[ "$p7_op01_four_step" == 1 ]]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$here/op01-check-procedures.py" "$pkg"
 fi
fi
if [[ "${DRWA_SP218_FEATURE_MODE:-}" == enabled && "${DRWA_SP218_ACCOUNT_MODE:-}" == unmarked && -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 PYTHONDONTWRITEBYTECODE=1 python3 "$here/write-overrides.py" "$a" --sp218-u-enabled
elif [[ "$mode" == --d16-qualification ]]; then
 PYTHONDONTWRITEBYTECODE=1 python3 "$here/write-overrides.py" "$a" --d16-qualification
elif [[ "$y01_soak" == 1 ]]; then
 PYTHONDONTWRITEBYTECODE=1 python3 "$here/write-overrides.py" "$a" --y01-soak
else
 if [[ "$p7_op01_four_step" == 1 ]]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$here/write-overrides.py" "$a" --op01-timing
 else
  PYTHONDONTWRITEBYTECODE=1 python3 "$here/write-overrides.py" "$a"
 fi
fi
export LOCAL_OVERRIDES="$pkg/local-overrides.sh"
# This step precedes private SP2-18 input installation. Retain only a short
# success marker so the later restricted-log scan cannot match public text
# that happens to occur in the selected input archive.
bash "$a/pinned/node-source/scripts/testnet/config.sh" >/dev/null 2>&1
printf 'OK\n' >"$a/config-generation.log"
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 [[ -n "${DRWA_SP218_GENERATED_FIXTURE:-}" && -n "${DRWA_SP218_GENERATED_FIXTURE_SHA256:-}" ]] || {
  echo 'SP2-18 selected native generation inputs absent' >&2; exit 2; }
 python3 -I -B "$here/sp218_generated_fixture.py" "$a" "$DRWA_SP218_GENERATED_FIXTURE" \
     "$DRWA_SP218_GENERATED_FIXTURE_SHA256" generation
 [[ -n "${DRWA_SP218_GENESIS_START:-}" ]] || {
  echo 'SP2-18 needs an explicit reviewed genesis clock' >&2; exit 2; }
 python3 -I -B "$here/sp218_clock.py" "$pkg/node/config/nodesSetup.json" "$DRWA_SP218_GENESIS_START"
fi
if [[ "$p7_op01_four_step" == 1 ]]; then
 python3 -I -B "$here/sp218_clock.py" "$pkg/node/config/nodesSetup.json" "$p7_op01_genesis_start"
fi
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
if [[ "$mode" == --d16-qualification ]]; then
 python3 "$here/configure.py" "$cfg" --d16-qualification
else
 python3 "$here/configure.py" "$cfg"
fi
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 [[ -n "${DRWA_SP218_DONOR_PEM:-}" && -n "${DRWA_SP218_DONOR_SHA256:-}" &&
    -n "${DRWA_SP218_DONOR_ADDRESS:-}" ]] || {
  echo 'SP2-18 selected genesis donor input absent' >&2; exit 2; }
 python3 -I -B "$here/sp218_genesis_donor.py" "$a" "$DRWA_SP218_DONOR_PEM" \
     "$DRWA_SP218_DONOR_SHA256" "$DRWA_SP218_DONOR_ADDRESS"
 if [[ -n "${DRWA_SP218_ISSUER_PUBLIC_INPUT:-}" ]]; then
  [[ -n "${DRWA_SP218_ISSUER_PUBLIC_SHA256:-}" ]] || {
   echo 'SP2-18 explicit issuer pin absent' >&2; exit 2; }
  python3 -I -B "$here/sp218_select_issuer.py" "$cfg" \
      "$DRWA_SP218_ISSUER_PUBLIC_INPUT" "$DRWA_SP218_ISSUER_PUBLIC_SHA256"
 fi
 python3 -I -B "$here/lifecycle/sp218_observations.py" configure-guardian "$cfg"
fi
python3 "$here/make-synthetic-inputs.py" "$cfg"
if [[ -n "$selected_pin" ]]; then
 cp -- "$selected_input" "$cfg/drwa-synthetic-inputs.json"
 [[ "$(sha256sum "$cfg/drwa-synthetic-inputs.json" | cut -d' ' -f1)" == "$selected_pin" ]] || {
     echo 'copied selected profile input differs from its pin' >&2; exit 2; }
else
 python3 "$here/make-synthetic-inputs.py" "$cfg"
fi
python3 "$here/make-ceb-inputs.py" "$cfg"
if [[ -n "${DRWA_SP218_FEATURE_MODE:-}" ]]; then
 [[ -n "${DRWA_SP218_SEGMENT:-}" && "${DRWA_SP218_ACCOUNT_MODE:-}" == unmarked &&
    -n "${DRWA_SP218_FEATURE_INPUT:-}" && -n "${DRWA_SP218_FEATURE_SHA256:-}" ]] || {
  echo 'SP2-18 U feature selection incomplete' >&2; exit 2; }
 python3 -I -B "$here/sp218_feature_overlay.py" "$cfg" \
    "$DRWA_SP218_FEATURE_INPUT" "$DRWA_SP218_FEATURE_SHA256" "$DRWA_SP218_FEATURE_MODE"
fi
cp "$a/pinned/components/synthetic-material-tool" "$pkg/synthetic-material-tool"
if [[ "$p7_op01_four_step" == 1 ]]; then
 PYTHONDONTWRITEBYTECODE=1 python3 "$pkg/p7/op01-select-f5.py" \
  "$p7_f5_material" "$pkg/p7/op01-f5-seal-verify" "$p7_f5_selection" \
  "$p7_op01_genesis" "$cfg/drwa-synthetic-inputs.json" "$cfg" "$pkg/p7"
 cp "$here/A1_GENESIS_CREDITS.json" "$pkg/p7/a1-genesis-credits.json"
 PYTHONDONTWRITEBYTECODE=1 python3 "$here/a1-tariff-check.py" \
  "$cfg/drwa.toml" "$cfg/drwa-synthetic-inputs.json"
 PYTHONDONTWRITEBYTECODE=1 python3 "$here/a1-genesis-credits.py" \
  "$pkg" "$pkg/p7/op01-f5-public-manifest.json" "$pkg/p7/a1-genesis-credits.json"
 if [[ "$y01_soak" == 1 ]]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$here/y01_soak_funding.py" "$pkg"
 fi
elif [[ -n "$selected_pin" ]]; then
 "$pkg/synthetic-material-tool" prepare "$pkg" --sp218-restart "--selected-inputs-sha256=$selected_pin"
else
 "$pkg/synthetic-material-tool" prepare "$pkg"
fi
if [[ -n "${DRWA_SP218_SEGMENT:-}" ]]; then
 python3 -I -B "$here/sp218_generated_fixture.py" "$a" "$DRWA_SP218_GENERATED_FIXTURE" \
     "$DRWA_SP218_GENERATED_FIXTURE_SHA256" material
fi
if [[ "$p7_op01_four_step" == 1 ]]; then
 [[ "$(sha256sum "$cfg/drwa-synthetic-inputs.json" | cut -d' ' -f1)" == "$op01_selected_profile_sha" &&
    "$(sha256sum "$cfg/initial-programme.bin" | cut -d' ' -f1)" == "$op01_selected_g6_sha" ]] || {
  echo 'OP01 generated genesis/profile bytes differ from admitted selection' >&2; exit 2; }
fi
if [[ "$p7_op01_four_step" != 1 ]]; then
 test "$(stat -c '%a' "$pkg/synthetic-authority-private.json")" = 600
else
 test ! -e "$pkg/synthetic-authority-private.json"
fi
python3 "$here/source-identities.py" "$a/sources.json" "$node_repo" "$node_commit" "$deploy" "$deploy_commit" "$proxy_repo" "$proxy_commit" "$material_repo" "$material_commit"
profile_args=()
[[ -z "$selected_pin" ]] || profile_args+=("$selected_pin")
python3 "$here/make-profile.py" "$pkg" "$a/sources.json" "${profile_args[@]}"
# Replay the profile/release preimages using exactly the same public generated inputs.
sha256sum "$cfg/profile.json" "$cfg/release.json" > "$a/profile-replay.sha256"
python3 "$here/make-profile.py" "$pkg" "$a/sources.json" "${profile_args[@]}"
sha256sum --check --status "$a/profile-replay.sha256"
# Native derivation writes private scratch only within the package. Rebuild
# twice with distinct fresh work directories but identical selected genesis
# inputs; no secret moves to another package or outside this directory.
for attempt in 1 2; do
 work=$(mktemp -d "$pkg/.derive-XXXXXXXX")
 trap 'rm -rf -- "$work"' EXIT
 # Native genesis reads the selected private configuration. Its own stdout
 # and stderr must never reach a retained file, including on an error path.
 # set -e preserves refusal on a failed derive; the marker is written only
 # after a successful native construction.
 bwrap --die-with-parent --unshare-all --cap-drop ALL --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp \
     --bind "$work" "$work" --bind "$cfg" "$cfg" --chdir "$pkg/node" -- \
     "$a/pinned/components/derive-genesis" "$cfg" "$work" >/dev/null 2>&1
 printf 'OK\n' >"$a/derive-$attempt.log"
 if [[ "$p7_op01_four_step" == 1 ]]; then
  if [[ "$attempt" == 1 ]]; then
   cp -- "$work/op01-genesis-hashes.json" "$pkg/p7/op01-genesis-hashes.json"
  else
   cmp -s -- "$work/op01-genesis-hashes.json" "$pkg/p7/op01-genesis-hashes.json" || {
    echo 'OP01 fresh native genesis hashes failed replay' >&2; exit 2; }
  fi
 fi
 rm -rf -- "$work"; trap - EXIT
 if [[ "$attempt" == 1 ]]; then
  sha256sum "$cfg/deployment-identity.bin" > "$a/identity-replay.sha256"
 else
  sha256sum --check --status "$a/identity-replay.sha256"
 fi
done
echo "Exact same-input profile, release and native deployment identity reproduced"
if [[ "$p7_op01_four_step" == 1 ]]; then
 PYTHONDONTWRITEBYTECODE=1 python3 "$here/p7-op01-exact-tuple.py" \
  "$a" "$p7_op01_expected_node" "$pkg/p7/op01-node-tuple.json"
 if [[ -n "$p7_op01_tuple_pin" ]]; then
  [[ "$(sha256sum "$pkg/p7/op01-node-tuple.json" | cut -d' ' -f1)" == "$p7_op01_tuple_pin" ]] || {
   echo 'OP01 supplied tuple differs from same native genesis' >&2; exit 2; }
 fi
 if [[ -n "$p7_op01_c04_pin" && -n "$p7_op01_proofs_pin" ]]; then
  PYTHONDONTWRITEBYTECODE=1 python3 "$here/p7-op01-compose.py" compose \
   "$pkg/p7/op01-node-tuple.json" "$pkg/p7/op01-c04.json" \
   "$pkg/p7/op01-proof-inputs.json" "$pkg/p7/op01-genesis-appointment.bin" \
   "$pkg/p7/op01-f5-r1-selection.json" "$pkg/p7/op01-four-step.json"
  if [[ -n "$p7_op01_four_step_pin" ]]; then
   [[ "$(sha256sum "$pkg/p7/op01-four-step.json" | cut -d' ' -f1)" == "$p7_op01_four_step_pin" ]] || {
    echo 'OP01 supplied plan differs from exact native genesis' >&2; exit 2; }
  fi
 else
  # Pre-proof pass: the proof frames are signed over this exact genesis, so nothing is sealed before they exist.
  # The plan, seal, receipts and launch-load check follow on this same assembly (p7-op01-complete.sh).
  # Every member as this pass leaves it; the completion refuses a package that differs (pinned by the operator).
  inventory=$(PYTHONDONTWRITEBYTECODE=1 python3 "$here/p7-op01-pre-proof-inventory.py" write "$a")
  echo "OP01 pre-proof assembly; nothing sealed. Exact tuple: $(sha256sum "$pkg/p7/op01-node-tuple.json" | cut -d' ' -f1) pre-proof inventory: $inventory"
  exit 0
 fi
fi
PYTHONDONTWRITEBYTECODE=1 python3 "$here/seal-package.py" "$a" "$a/pinned/node-source" "$mode"
# Before reporting static seal completion, produce every manifest-bound public
# receipt through its one owning producer (shared with every reseal); it also
# runs the slot-free static seal check. Failure aborts this assembly.
bash "$here/public-receipts.sh" "$a"
# An OP01 four-step package with its composed plan must be accepted by the launch-time load itself; a package the
# launch would refuse fails here instead of in the window.
if [[ "$p7_op01_four_step" == 1 && -f "$pkg/p7/op01-four-step.json" ]]; then
 PYTHONDONTWRITEBYTECODE=1 python3 "$here/p7-op01-load-check.py" "$a"
fi
# Owner203: static seal only. Completion re-verifies this exact seal and
# applies the original inclusive wall-clock guard before operator preflight.
PYTHONDONTWRITEBYTECODE=1 python3 "$here/staged-window.py" seal-only "$a"
