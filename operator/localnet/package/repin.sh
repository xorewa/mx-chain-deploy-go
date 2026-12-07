#!/bin/bash
# Move the repository's builder and deploy module lock together to a later local commit.
set -euo pipefail
umask 077
[[ $# == 4 ]] || { echo 'usage: repin.sh NODE_REPO PUBLISHED_BRANCH NEW_COMMIT NEW_MODULE_PROXY' >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
deploy=$(git -C "$here" rev-parse --show-toplevel)
node=$3; branch=$2
[[ "$node" =~ ^[0-9a-f]{40}$ && "$branch" == drwa/sp2/* ]]
test -z "$(git -C "$deploy" status --porcelain)"
prior=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$here/node-pin.json")
git -C "$1" merge-base --is-ancestor "$prior" "$node"
bash "$here/lock-deploy.sh" "$1" "$node" "$deploy" "$4"
python3 - "$here/node-pin.json" "$branch" "$node" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1])
pin=json.loads(p.read_text()); pin.update(branch=sys.argv[2],commit=sys.argv[3])
p.write_text(json.dumps(pin,indent=2)+'\n')
PY
# Refresh the CI's exact lock checks, not their enforcement.
python3 - "$deploy" <<'PY'
import hashlib,pathlib,re,sys
root=pathlib.Path(sys.argv[1]); workflow=root/'.github/workflows/drwa-deploy-ci.yml'
text=workflow.read_text()
for name in ('go.mod','go.sum'):
    value=hashlib.sha256((root/name).read_bytes()).hexdigest()
    text,n=re.subn(r'(?m)^          [a-f0-9]{64}  '+re.escape(name)+r'$',f'          {value}  {name}',text)
    if n!=1: raise ValueError('CI module-lock check is missing')
workflow.write_text(text)
PY
