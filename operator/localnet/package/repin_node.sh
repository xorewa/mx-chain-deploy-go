#!/usr/bin/env bash
# Repin the selected Node and refuse an incomplete Deploy lock transition.
set -euo pipefail

if [[ $# != 4 || ! $3 =~ ^[0-9a-f]{40}$ ]]; then
  echo 'usage: repin_node.sh NODE_REPO PUBLISHED_BRANCH NEW_NODE_SHA NEW_MODULE_PROXY' >&2
  exit 2
fi

here=$(cd "$(dirname "$0")" && pwd)
deploy=$(git -C "$here" rev-parse --show-toplevel)
old=$(python3 - "$here/node-pin.json" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))['commit'])
PY
)
new=$3
if [[ ! $old =~ ^[0-9a-f]{40}$ || $old == "$new" ]]; then
  echo 'old and new Node commits must be different full SHAs' >&2
  exit 2
fi

# A new active pin must be accounted for explicitly, rather than silently
# leaving a second active source in a manifest, workflow or lock file.
python3 - "$deploy" "$old" <<'PY'
import hashlib, json, pathlib, re, subprocess, sys

root, old = pathlib.Path(sys.argv[1]), sys.argv[2]
short = old[:12]
files = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z']).split(b'\0')
matches = set()
for name in files:
    if not name:
        continue
    path = name.decode()
    if short.encode() in (root / path).read_bytes():
        matches.add(path)
expected = {'go.mod', 'go.sum', 'operator/localnet/package/node-pin.json'}
if matches != expected:
    raise SystemExit(f'active Node pin inventory differs: {sorted(matches)}')
pin = json.loads((root / 'operator/localnet/package/node-pin.json').read_text())
mod = (root / 'go.mod').read_text()
summation = (root / 'go.sum').read_text().splitlines()
if (pin.get('commit') != old or pin.get('repository') != 'https://github.com/xorewa/mx-chain-go'
        or not re.fullmatch(r'[0-9a-f]{40}', pin.get('tree', ''))
        or len(re.findall(r'^replace github.com/multiversx/mx-chain-go => github.com/xorewa/mx-chain-go v0\.0\.0-[0-9]{14}-' + short + r'$', mod, re.M)) != 1
        or len([line for line in summation if line.startswith('github.com/xorewa/mx-chain-go ') and short in line]) != 2):
    raise SystemExit('active Node pin or module locks differ before repin')
workflow = (root / '.github/workflows/drwa-deploy-ci.yml').read_text()
for name in ('go.mod', 'go.sum'):
    digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
    if len(re.findall(r'^          ' + digest + r'  ' + name + r'$', workflow, re.M)) != 1:
        raise SystemExit(f'prior CI lock digest for {name} differs')
PY

bash "$here/repin.sh" "$1" "$2" "$new" "$4"
new_tree=$(git -C "$1" rev-parse --verify "$new^{tree}")
python3 - "$here/node-pin.json" "$new_tree" <<'PY'
import json, pathlib, sys
path = pathlib.Path(sys.argv[1])
pin = json.loads(path.read_text())
pin['tree'] = sys.argv[2]
pin['status'] = 'signed published selected Node source; exact module lock'
path.write_text(json.dumps(pin, indent=2) + '\n')
PY

python3 - "$deploy" "$old" "$new" "$new_tree" "$2" <<'PY'
import hashlib, json, pathlib, re, subprocess, sys

root, old, new, tree, branch = (pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3],
                               sys.argv[4], sys.argv[5])
short_old, short_new = old[:12], new[:12]
pin = json.loads((root / 'operator/localnet/package/node-pin.json').read_text())
mod = (root / 'go.mod').read_text()
summation = (root / 'go.sum').read_text().splitlines()
version_match = re.findall(r'^replace github.com/multiversx/mx-chain-go => github.com/xorewa/mx-chain-go (v0\.0\.0-[0-9]{14}-' + short_new + r')$', mod, re.M)
if (pin.get('commit') != new or pin.get('tree') != tree or pin.get('branch') != branch
        or pin.get('repository') != 'https://github.com/xorewa/mx-chain-go'
        or len(version_match) != 1):
    raise SystemExit('new Node pin or go.mod replacement is missing')
version = version_match[0]
if len([line for line in summation if line.startswith('github.com/xorewa/mx-chain-go ' + version + ' ')]) != 1 or len([line for line in summation if line.startswith('github.com/xorewa/mx-chain-go ' + version + '/go.mod ')]) != 1:
    raise SystemExit('new Node go.sum checksums are missing or duplicated')
workflow = (root / '.github/workflows/drwa-deploy-ci.yml').read_text()
for name in ('go.mod', 'go.sum'):
    digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
    if len(re.findall(r'^          ' + digest + r'  ' + name + r'$', workflow, re.M)) != 1:
        raise SystemExit(f'CI lock digest for {name} differs')
files = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z']).split(b'\0')
for name in files:
    if name and short_old.encode() in (root / name.decode()).read_bytes():
        raise SystemExit('old Node SHA remains: ' + name.decode())
print('Node pin, module locks and CI lock digests agree; old SHA is absent')
PY

# Explicit textual sweep, including files outside the known pin inventory.
if git -C "$deploy" grep -F -q -- "${old:0:12}" -- .; then
  echo 'old Node SHA remains in tracked Deploy source' >&2
  exit 1
fi
