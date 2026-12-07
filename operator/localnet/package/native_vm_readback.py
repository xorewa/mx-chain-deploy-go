"""Static consumer of the native VM input identity bound into a sealed package."""
import hashlib
import json

from native_vm_artifacts import CONSUMERS, MANIFEST, release_identity


def readback_native_vm(package, manifest):
    """Reconcile the released native dependency graph with the outer seal.

    The producer verifies the selected module lock and linked binary metadata.
    This reader verifies that the same graph, named bytes and binary identities
    actually occur in the package being reviewed. It does not resolve libraries
    or claim that a process loaded them.
    """
    members = manifest['members']
    release_path = package / 'node/config/release.json'
    release_data = release_path.read_bytes()
    if members.get('node/config/release.json') != {
            'sha256': hashlib.sha256(release_data).hexdigest(), 'bytes': len(release_data)}:
        raise ValueError('native VM release readback differs from sealed member')
    release = json.loads(release_data)
    recorded = release_identity(package / 'native-vm')
    if release.get('native_vm_artifacts') != recorded:
        raise ValueError('native VM package differs from release inventory')
    sources = release['native_source']
    if sources['node'] != manifest['node']:
        raise ValueError('native VM release node differs from sealed source identity')
    if sources['deploy']['commit'] != manifest['frozen_operator']['canonical_deploy_commit']:
        raise ValueError('native VM release deployment source differs from frozen operator')

    deps = recorded['inventory']
    inventory_path = package / 'native-vm' / MANIFEST
    expected = {'native-vm/' + MANIFEST: {
        'sha256': recorded['manifest_sha256'], 'bytes': inventory_path.stat().st_size}}
    for entry in deps['modules'].values():
        expected.update({'native-vm/' + name: identity for name, identity in entry['members'].items()})
    sealed = {name: identity for name, identity in members.items() if name.startswith('native-vm/')}
    if expected != sealed:
        raise ValueError('native VM named members differ from package seal')

    for component in CONSUMERS:
        entry = release['binary_members'][component]
        expected_binary = {'sha256': entry['binary_sha256'], 'bytes': entry['bytes']}
        if members.get('node/' + component) != expected_binary:
            raise ValueError('native VM consumer differs from release binary identity: ' + component)
    return recorded
