#!/bin/bash
# Reproduce canonical module lock from an exact locally available node object.
set -euo pipefail
umask 077
[[ $# == 4 ]] || { echo 'usage: lock-deploy.sh NODE_REPO NODE_COMMIT DEPLOY_CHECKOUT NEW_MODULE_PROXY' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
repo=$(realpath -e "$1"); node=$2; deploy=$(realpath -e "$3"); proxy=$4
[[ "$node" =~ ^[0-9a-f]{40}$ ]]
test "$(git -C "$repo" rev-parse --verify "$node^{commit}")" = "$node"
source "$here/env.sh"
mkdir "$proxy"; proxy=$(realpath "$proxy")
epoch=$(git -C "$repo" show -s --format=%ct "$node")
version="v0.0.0-$(date -u -d "@$epoch" +%Y%m%d%H%M%S)-${node:0:12}"
module=github.com/xorewa/mx-chain-go
dir="$proxy/$module/@v"; mkdir -p "$dir"
(cd "$here/tools/modulezip"; go build -o "$proxy/modulezip" .)
"$proxy/modulezip" "$module" "$version" "$repo" "$node" "$dir/$version.zip" >"$dir/$version.ziphash"
git -C "$repo" show "$node:go.mod" >"$dir/$version.mod"
python3 - "$dir/$version.info" "$version" "$epoch" <<'PY'
import datetime,json,sys
path,version,epoch=sys.argv[1:]
with open(path,'w') as f: json.dump({'Version':version,'Time':datetime.datetime.fromtimestamp(int(epoch),datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')},f)
PY
(
 cd "$deploy"
 prior=$(awk '/^replace github.com\/multiversx\/mx-chain-go => github.com\/xorewa\/mx-chain-go /{print $NF}' go.mod)
 test -n "$prior"
 go mod edit -replace="github.com/multiversx/mx-chain-go=$module@$version"
 # The selected node module is generated here; previously sealed dependency
 # modules may be read from an explicit, local, read-only proxy.
 aux_proxy=${DRWA_AUX_MODULE_PROXY:-off}
 case "$aux_proxy" in off|file:///*) ;; *) echo 'auxiliary module proxy must be local' >&2; exit 2;; esac
 GOPROXY="file://$proxy,$aux_proxy" GOFLAGS='-mod=mod -buildvcs=false' go mod download -json "$module@$version" > "$proxy/download.json"
 python3 - "$proxy/download.json" "$dir/$version.ziphash" "$version" "$prior" <<'PY'
import pathlib,json,sys
receipt,checksum,version,prior=sys.argv[1:]
got=json.load(open(receipt))
if got['Version']!=version or got['Sum']!=open(checksum).read().strip() or not got.get('GoModSum'):
 raise ValueError('canonical selected module checksum differs')
if version!=prior:
 p=pathlib.Path('go.sum')
 p.write_text(''.join(l for l in p.read_text().splitlines(keepends=True) if not l.startswith(('github.com/xorewa/mx-chain-go '+prior+' ','github.com/xorewa/mx-chain-go '+prior+'/go.mod '))))
PY
 GOPROXY="file://$proxy,$aux_proxy" go mod verify
)
