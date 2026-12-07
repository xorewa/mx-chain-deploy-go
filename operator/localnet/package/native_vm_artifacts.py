"""Capture the pinned Linux/amd64 native VM inputs without changing library lookup."""
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

MODULES = {
    'github.com/multiversx/mx-chain-vm-go': (
        'wasmer2/libvmexeccapi.so', 'wasmer2/libvmexeccapi.h'),
    **{'github.com/multiversx/mx-chain-vm-v1_'+minor+'-go': (
        'wasmer/libwasmer_linux_amd64.so', 'wasmer/wasmer.h')
       for minor in ('2', '3', '4')},
}
CONSUMERS = ('node', 'termui')
MANIFEST = 'manifest.json'


def file_identity(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('native VM input must be a regular file')
    data = path.read_bytes()
    if not data:
        raise ValueError('empty native VM input')
    return {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data)}


def go_output(source, *args):
    return subprocess.check_output(['go', *args], cwd=source, text=True)


def selected_modules(source):
    """Use the node's effective, verified module graph, not a cache glob."""
    sums = {tuple(line.split()) for line in (source/'go.sum').read_text().splitlines()}
    result = {}
    for name in MODULES:
        module = json.loads(go_output(source, 'list', '-m', '-json', name))
        version, checksum = module.get('Version'), module.get('Sum')
        if (module.get('Path') != name or module.get('Replace') is not None
                or not isinstance(version, str) or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', version)
                or not isinstance(checksum, str) or (name, version, checksum) not in sums):
            raise ValueError('native VM module does not match locked node graph: '+name)
        directory = Path(module['Dir'])
        if not directory.is_dir():
            raise ValueError('selected native VM module is absent: '+name)
        result[name] = (version, checksum, directory)
    return result


def verify_linkage(source, binaries, modules):
    """Inspect build metadata and DT_NEEDED only; never execute a loader."""
    expected = {(name, version, checksum) for name, (version, checksum, _) in modules.items()}
    library_names = {Path(paths[0]).name for paths in MODULES.values()}
    for component in CONSUMERS:
        binary = binaries/component
        info = go_output(source, 'version', '-m', str(binary))
        deps = {tuple(line.split()[1:]) for line in info.splitlines()
                if line.startswith('\tdep\t') and line.split()[1] in MODULES}
        settings = {line.split()[1] for line in info.splitlines() if line.startswith('\tbuild\t')}
        if deps != expected or not {'GOOS=linux', 'GOARCH=amd64', 'CGO_ENABLED=1'} <= settings:
            raise ValueError('native VM executable graph or target differs: '+component)
        dynamic = subprocess.check_output(['readelf', '-dW', str(binary)], text=True)
        needed = set(re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', dynamic))
        if not library_names <= needed:
            raise ValueError('native VM executable dependencies differ: '+component)


def capture(source, binaries, target):
    # Both before and after building, the caller verifies the module cache.
    # Compare the actual linked binaries with this same selected graph.
    modules = selected_modules(source)
    verify_linkage(source, binaries, modules)
    target.mkdir()
    inventory = {'target': 'linux/amd64', 'modules': {}, 'consumers': list(CONSUMERS)}
    for name, (version, checksum, directory) in modules.items():
        entry = {'version': version, 'go_sum': checksum, 'members': {}}
        for relative in MODULES[name]:
            original = directory/relative
            path = name+'@'+version+'/'+relative
            dest = target/path
            dest.parent.mkdir(parents=True, exist_ok=True)
            identity = file_identity(original)
            shutil.copyfile(original, dest)
            if file_identity(dest) != identity:
                raise ValueError('native VM copy differs from selected module')
            entry['members'][path] = identity
        inventory['modules'][name] = entry
    (target/MANIFEST).write_text(json.dumps(inventory, sort_keys=True, indent=2)+'\n')
    return validate(target)


def validate(root):
    """Validate all named members against the deterministic inventory."""
    path = root/MANIFEST
    file_identity(path)
    inventory = json.loads(path.read_text())
    if (inventory.get('target') != 'linux/amd64'
            or inventory.get('consumers') != list(CONSUMERS)
            or set(inventory.get('modules', {})) != set(MODULES)):
        raise ValueError('native VM artifact inventory differs')
    expected_files = {MANIFEST}
    legacy_libraries = set()
    for name, paths in MODULES.items():
        entry = inventory['modules'][name]
        version = entry.get('version')
        if (not isinstance(version, str) or not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+', version)
                or not re.fullmatch(r'h1:[A-Za-z0-9+/]{43}=', entry.get('go_sum', ''))):
            raise ValueError('native VM module identity differs')
        expected = {name+'@'+version+'/'+relative for relative in paths}
        if set(entry.get('members', {})) != expected:
            raise ValueError('native VM member names differ')
        expected_files.update(expected)
        for member, identity in entry['members'].items():
            if file_identity(root/member) != identity:
                raise ValueError('native VM member bytes differ')
            if member.endswith('/libwasmer_linux_amd64.so'):
                legacy_libraries.add(identity['sha256'])
    # The three pinned legacy modules use the same SONAME. Only identical
    # bytes are unambiguous without altering existing runtime selection.
    if len(legacy_libraries) != 1:
        raise ValueError('legacy native VM libraries with one name differ')
    all_paths = list(root.rglob('*'))
    if root.is_symlink() or any(p.is_symlink() for p in all_paths):
        raise ValueError('native VM artifact symlink')
    if {str(p.relative_to(root)) for p in all_paths if not p.is_dir()} != expected_files:
        raise ValueError('native VM artifact file inventory differs')
    return inventory


def release_identity(root):
    return {'manifest_sha256': file_identity(root/MANIFEST)['sha256'],
            'inventory': validate(root)}


if __name__ == '__main__':
    capture(*(Path(arg).resolve() for arg in sys.argv[1:]))
