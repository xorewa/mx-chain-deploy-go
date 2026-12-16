"""Build the selected node; qualification selection is not admission."""
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import sys

TAG = 'drwa_d16_qualification'
QUALIFICATION = '--d16-qualification'
COMMAND = 'github.com/multiversx/mx-chain-go/cmd/node'
OWNER = 'github.com/multiversx/mx-chain-go/process/drwa/d16qualification'
NODE_HOST = 'github.com/multiversx/mx-chain-go/node'
SIGNER = 'SHA256:7ijpQi1WcHLyMxQvYS8YXqWW03Mr+MHyCEGJLbmkrVg'
MEMBER = 'node/node'
NATIVE_RECEIPT_CONTRACT = {
    'schema': 'drwa-d16-native-role-receipt-v1', 'socket_leaf': 'd16-receipt.sock',
    'required_roles': 12, 'phases': ['pre_genesis_original_store', 'pre_genesis_account',
    'canonical_genesis', 'finality_evidence_retention_installation', 'post_startup']}


def require_native_receipt_contract(manifest):
    if 'node_build_selection' in manifest and manifest.get('d16_native_receipt_contract') != NATIVE_RECEIPT_CONTRACT:
        raise ValueError('sealed D16 native receipt contract unavailable')


def git(repo, *args):
    return subprocess.check_output(['git', '-C', str(repo), *args], text=True).strip()


def selected_signed_source(repo, commit, deploy):
    """No selection override: require the existing committed pin and module lock."""
    pin = json.loads(git(deploy, 'show', 'HEAD:operator/localnet/package/node-pin.json'))
    if pin['commit'] != commit or git(repo, 'rev-parse', '--verify', commit+'^{commit}') != commit:
        raise ValueError('qualification node differs from selected pin')
    timestamp = int(git(repo, 'show', '-s', '--format=%ct', commit))
    date = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc).strftime('%Y%m%d%H%M%S')
    replacement = ('replace github.com/multiversx/mx-chain-go => github.com/xorewa/mx-chain-go '
                   f'v0.0.0-{date}-{commit[:12]}')
    if replacement not in git(deploy, 'show', 'HEAD:go.mod').splitlines():
        raise ValueError('qualification node differs from committed deploy module lock')
    if git(repo, 'show', '-s', '--format=%G?%n%GF', commit).splitlines() != ['G', SIGNER]:
        raise ValueError('qualification node requires the approved signed source')
    return {'commit': commit, 'tree': git(repo, 'rev-parse', '--verify', commit+'^{tree}')}


def go_output(source, *args):
    return subprocess.check_output(['go', *args], cwd=source, text=True)


def selected_native_owner(source):
    """Require the actual owner in the cmd/node tagged dependency graph."""
    owner = json.loads(go_output(source, 'list', '-json', '-tags='+TAG, OWNER))
    host = json.loads(go_output(source, 'list', '-json', '-tags='+TAG, './node'))
    ordinary_host = json.loads(go_output(source, 'list', '-json', './node'))
    deps = go_output(source, 'list', '-deps', '-tags='+TAG, './cmd/node').splitlines()
    if (owner['ImportPath'] != OWNER
            or Path(owner['Dir']).resolve() != source/'process/drwa/d16qualification'
            or 'enabled.go' not in owner['GoFiles']
            or 'disabled.go' in owner['GoFiles'] or OWNER not in deps
            or host['ImportPath'] != NODE_HOST or Path(host['Dir']).resolve() != source/'node'
            or 'drwaD16Receipt_linux.go' not in host['GoFiles']
            or 'drwaD16Receipt_disabled.go' in host['GoFiles']
            or 'drwaD16Receipt_linux.go' in ordinary_host['GoFiles']
            or NODE_HOST not in deps):
        raise ValueError('selected node does not contain the qualification-only native owner')


def artifact_identity(binary):
    if binary.is_symlink() or not binary.is_file():
        raise ValueError('node executable must be a regular file')
    with binary.open('rb') as stream:
        return {'sha256': hashlib.file_digest(stream, 'sha256').hexdigest(),
                'bytes': stream.tell()}


def executable_selection(source, binary):
    """Read the Go executable metadata; never execute the built node."""
    info = go_output(source, 'version', '-m', str(binary)).splitlines()
    paths = [line.split()[1] for line in info if line.startswith('\tpath\t')]
    tags = [line.split()[1] for line in info if line.startswith('\tbuild\t-tags=')]
    if paths != [COMMAND] or tags != ['-tags='+TAG]:
        raise ValueError('node executable is not the selected qualification-only build')
    return {'command': COMMAND, 'build_tag': TAG, 'member': MEMBER,
            'executable': artifact_identity(binary)}


def build_node(source, binary, node_identity=None):
    options = ['-tags='+TAG] if node_identity is not None else []
    if node_identity is not None:
        selected_native_owner(source)
    subprocess.run(['go', 'build', '-o', str(binary), '-gcflags=all=-N -l',
                    '-ldflags=-X main.appVersion=v1.0.0', *options, '.'],
                   cwd=source/'cmd/node', check=True)
    if node_identity is not None:
        return dict(executable_selection(source, binary), node=node_identity,
                    signature='G', signer_fingerprint=SIGNER,
                    scope='QUALIFICATION-ONLY-NOT-ADMITTED')


def bound_selection(selection, release, manifest_node, member):
    """Bind the build receipt to the existing release preimage and sealed member."""
    expected = {'command': COMMAND, 'build_tag': TAG, 'member': MEMBER,
                'executable': member, 'node': manifest_node, 'signature': 'G',
                'signer_fingerprint': SIGNER, 'scope': 'QUALIFICATION-ONLY-NOT-ADMITTED'}
    if (selection != expected or release['native_source']['node'] != manifest_node
            or release['binary_members']['node'] !=
            {'binary_sha256': member['sha256'], 'bytes': member['bytes']}):
        raise ValueError('qualification build differs from selected release or package member')
    return expected


def main(args):
    repo, commit, pinned, mode = args
    pinned = Path(pinned).resolve(strict=True)
    source = pinned/'node-source'
    if mode not in ('ordinary', QUALIFICATION):
        raise ValueError('unknown node build selection')
    identity = None
    if mode == QUALIFICATION:
        deploy = Path(__file__).resolve().parents[3]
        identity = selected_signed_source(repo, commit, deploy)
    result = build_node(source, pinned/'components/node', identity)
    if result is not None:
        with (pinned/'node-build-selection.json').open('x') as stream:
            json.dump(result, stream, indent=2, sort_keys=True)
            stream.write('\n')


if __name__ == '__main__':
    main(sys.argv[1:])
