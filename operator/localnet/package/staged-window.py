#!/usr/bin/env python3
"""Owner203: static seal review and unchanged wall-clock completion, no execution."""
import hashlib
import json
import os
import subprocess
from pathlib import Path
import stat
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from frozen_operator_manifest import verify_frozen_operator
from native_vm_readback import readback_native_vm
from node_build_selection import bound_selection, require_native_receipt_contract
from public_receipts import public_receipt_bindings
from public_manifest_paths import runtime_manifest
from templates.monitor import selected_visibility

STATIC = 'owner203-seal-only.json'
COMPLETE = 'owner203-completion.json'


def digest(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('non-regular seal member')
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def read_record(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing or invalid stage record')
    record = json.loads(path.read_text())
    if path.name == 'manifest.json':
        expected = record.get('public_path_resolver_sha256')
        if not isinstance(expected, str) or len(expected) != 64:
            raise ValueError('public path resolver identity missing')
        for relative in ('public_manifest_paths.py', 'operator/public_manifest_paths.py'):
            if digest(path.parent / relative) != expected:
                raise ValueError('public path resolver differs from sealed identity')
        return runtime_manifest(record, path.parent)
    return record


def seal_record(assembly):
    manifest_path = assembly / 'manifest.json'
    manifest = read_record(manifest_path)
    manifest_digest = digest(manifest_path)
    verify_frozen_operator(manifest_path)
    package = assembly / 'package'
    if package.is_symlink() or not package.is_dir() or Path(manifest['package_root']) != package:
        raise ValueError('sealed package path differs')
    clock = manifest['clock']
    genesis = clock['genesis_start']
    window_open = genesis - (1200 if 'node_build_selection' in manifest else 240)
    if type(genesis) is not int or clock['operator_window'] != [window_open, genesis - 15]:
        raise ValueError('operator window differs from original inclusive guard')
    nodes = read_record(package / 'node/config/nodesSetup.json')
    if type(nodes['startTime']) is not int or nodes['startTime'] != genesis:
        raise ValueError('native genesis differs from sealed window')
    members = manifest['members']
    if not isinstance(members, dict) or manifest['member_count'] != len(members):
        raise ValueError('invalid sealed inventory')
    actual = {}
    # Every entry, by its own lstat, under a walk that raises on any directory it cannot list (pathlib's rglob passes
    # over one silently, so its entries would be neither members nor extras).
    def refuse(error):
        raise error
    for parent, dirs, files in os.walk(package, onerror=refuse):
        for name in dirs + files:
            path = Path(parent, name)
            mode = os.lstat(path).st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise ValueError('non-regular package member')
            if stat.S_ISREG(mode):
                actual[str(path.relative_to(package))] = {'sha256': digest(path), 'bytes': path.stat().st_size}
    if actual != members:
        raise ValueError('sealed package inventory or member changed')
    readback_native_vm(package, manifest)
    build_selection = {}
    if 'node_build_selection' in manifest:
        require_native_receipt_contract(manifest)
        build_selection['node_build_selection'] = bound_selection(
            manifest['node_build_selection'], read_record(package/'node/config/release.json'),
            manifest['node'], actual['node/node'])
    records = b''.join(actual[k]['sha256'].encode() + b'  ' + os.fsencode('./' + k) + b'\0'
                       for k in sorted(actual, key=lambda k: os.fsencode('./' + k)))
    native = hashlib.sha256(records).hexdigest()
    if manifest['native_package_identity'] != {'sha256': native}:
        raise ValueError('native package identity differs')
    for name, field in (('monitor.sh', 'monitor_sha256'), ('monitor.py', 'monitor_python_sha256')):
        if digest(assembly / name) != manifest[field]:
            raise ValueError('sealed monitor differs')
    from launch_startup_view import op10_selection, op10_receipt_members
    if op10_selection(manifest):
        op10_receipt_members(manifest, assembly)
    if 'lifecycle_runtime_sha256' in manifest and digest(assembly / 'lifecycle-runtime.sha256') != manifest['lifecycle_runtime_sha256']:
        raise ValueError('sealed lifecycle inventory differs')
    if 'lifecycle_runtime_sha256' in manifest:
        if digest(assembly / 'lifecycle-runtime.sha256') != manifest['lifecycle_runtime_sha256']:
            raise ValueError('sealed lifecycle inventory differs')
        subprocess.run(['sha256sum', '--check', '--status', 'lifecycle-runtime.sha256'],
                       cwd=assembly, check=True)
    if 'ordinary_runtime_sha256' in manifest:
        if 'lifecycle_runtime_sha256' in manifest or 'node_build_selection' in manifest:
            raise ValueError('ordinary runner scope differs')
        if digest(assembly / 'ordinary-runtime.sha256') != manifest['ordinary_runtime_sha256']:
            raise ValueError('sealed ordinary runtime inventory differs')
        subprocess.run(['sha256sum', '--check', '--status', 'ordinary-runtime.sha256'],
                       cwd=assembly, check=True)
        subprocess.run([sys.executable, '-I', '-B', str(assembly/'ordinary-runtime-inventory.py'),
                        'verify', str(assembly)], check=True)
    public_receipts = public_receipt_bindings(assembly, manifest, manifest_digest)
    # The same static selection used by the actual monitor, not a runtime
    # observation. No TermUI or tmux command is invoked.
    try:
        _, target, command, termui_digest = selected_visibility(manifest, package)
    except RuntimeError as err:
        raise ValueError(str(err)) from None
    visibility = {'scope': 'STATIC-SELECTION-ONLY', 'observer': 'observer1',
                  'target_endpoint': target, 'command': command,
                  'selected_package_binary_sha256': termui_digest,
                  'configured_sessions': manifest['sessions']}
    if digest(manifest_path) != manifest_digest:
        raise ValueError('manifest changed during seal verification')
    return {'schema': 'owner203-staged-localnet-v1', 'status': 'SEALED-ONLY-UNADMITTED',
            'manifest_sha256': manifest_digest, 'native_sha256': native, 'clock': clock,
            'public_receipts': public_receipts, 'visibility_selection': visibility, **build_selection}


def verify_static(assembly):
    """The exact static seal check of the stage, runnable at any time. It writes
    nothing and stages, admits or authorizes nothing."""
    return dict(seal_record(assembly), status='STATIC-VERIFIED-NOT-STAGED')


def write_once(path, record):
    with path.open('x') as f:
        json.dump(record, f, sort_keys=True, indent=2)
        f.write('\n')
        f.flush()
        os.fsync(f.fileno())


def require_window(clock, now):
    lo, hi = clock['operator_window']
    if not lo <= now <= hi:
        raise ValueError('fresh sealed package missed its operator window')


def stage(assembly):
    record = seal_record(assembly)
    now = time.time()
    lead = 3600 if 'node_build_selection' in record else 900
    if not record['clock']['genesis_start'] - lead <= now < record['clock']['operator_window'][0]:
        raise ValueError('static review requires a fresh seal before its window opens')
    record['sealed_unix'] = now
    if (assembly / COMPLETE).exists() or (assembly / COMPLETE).is_symlink():
        raise ValueError('completion record already exists')
    write_once(assembly / STATIC, record)
    return record


def reviewed_stage(assembly, record):
    static = read_record(assembly / STATIC)
    sealed = static.pop('sealed_unix', None)
    if (static != record or type(sealed) not in (int, float) or
            not record['clock']['genesis_start'] - (3600 if 'node_build_selection' in record else 900) <= sealed < record['clock']['operator_window'][0]):
        raise ValueError('static reviewed seal differs')
    return sealed


def complete(assembly):
    record = seal_record(assembly)
    sealed = reviewed_stage(assembly, record)
    # Only the actual wall clock is read; no command-line test time, wait,
    # mock clock, or fallback exists in this executable path.
    now = time.time()
    require_window(record['clock'], now)
    result = dict(record, status='WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED', sealed_unix=sealed, checked_unix=now)
    write_once(assembly / COMPLETE, result)
    return result


def require_complete(assembly):
    record = seal_record(assembly)
    sealed = reviewed_stage(assembly, record)
    completion = read_record(assembly / COMPLETE)
    checked = completion.pop('checked_unix', None)
    expected = dict(record, status='WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED', sealed_unix=sealed)
    if completion != expected or type(checked) not in (float, int):
        raise ValueError('completion record differs from exact seal')
    require_window(record['clock'], checked)
    require_window(record['clock'], time.time())
    return dict(completion, checked_unix=checked)


def selected_start_target(record):
    return record['clock']['genesis_start'] - (120 if 'node_build_selection' in record else 45)


def start_target(assembly):
    return selected_start_target(require_complete(assembly))


def main():
    actions = {'seal-only': stage, 'complete': complete, 'require-complete': require_complete,
               'start-target': start_target, 'verify-static': verify_static}
    if len(sys.argv) != 3 or sys.argv[1] not in actions:
        raise SystemExit('usage: staged-window.py seal-only|complete|require-complete|start-target|verify-static ASSEMBLY')
    assembly = Path(sys.argv[2]).resolve(strict=True)
    try:
        result = actions[sys.argv[1]](assembly)
    except (OSError, ValueError, TypeError, KeyError) as err:
        raise SystemExit(str(err)) from None
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    main()
