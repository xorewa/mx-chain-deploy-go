"""Offline ordinary source/lock/member consistency at the static seal reader."""
import json
from pathlib import Path
import tempfile
import unittest

from native_vm_artifacts import file_identity, release_identity
from native_vm_readback import readback_native_vm
from test_native_vm_artifacts import fixture_artifacts


class NativeVMReadbackTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.package = root / 'package'
        self.release_path = self.package / 'node/config/release.json'
        self.release_path.parent.mkdir(parents=True)
        fixture_artifacts(root / 'modules', self.package / 'native-vm')
        source = {'commit': 'a' * 40, 'tree': 'b' * 40}
        self.identity = release_identity(self.package / 'native-vm')
        self.release = {
            'native_vm_artifacts': self.identity,
            'native_source': {'node': source, 'deploy': {'commit': 'c' * 40}},
            'binary_members': {},
        }
        for component in ('node', 'termui'):
            binary = self.package / 'node' / component
            binary.write_bytes(('ordinary ' + component + ' binary fixture').encode())
            identity = file_identity(binary)
            self.release['binary_members'][component] = {
                'binary_sha256': identity['sha256'], 'bytes': identity['bytes']}
        self.manifest = {
            'node': dict(source),
            'frozen_operator': {'canonical_deploy_commit': 'c' * 40},
            'members': {str(p.relative_to(self.package)): file_identity(p)
                        for p in self.package.rglob('*') if p.is_file()},
        }
        self.record_release()

    def record_release(self):
        self.release_path.write_text(json.dumps(self.release, sort_keys=True) + '\n')
        self.manifest['members']['node/config/release.json'] = file_identity(self.release_path)

    def test_readback_agrees_with_release_and_seal(self):
        self.assertEqual(readback_native_vm(self.package, self.manifest), self.identity)
        self.assertEqual(len(self.identity['inventory']['modules']), 4)
        self.assertEqual(sum(p.startswith('native-vm/') for p in self.manifest['members']), 9)

    def test_readback_requires_selected_release_record(self):
        self.manifest['members']['node/config/release.json'] = {'sha256': 'a' * 64, 'bytes': 0}
        with self.assertRaisesRegex(ValueError, 'release readback differs'):
            readback_native_vm(self.package, self.manifest)

    def test_readback_requires_same_dependency_inventory(self):
        self.release['native_vm_artifacts'] = dict(self.identity, manifest_sha256='a' * 64)
        self.record_release()
        with self.assertRaisesRegex(ValueError, 'differs from release inventory'):
            readback_native_vm(self.package, self.manifest)

    def test_readback_requires_same_node_and_deploy_sources(self):
        self.manifest['node'] = {'commit': 'd' * 40, 'tree': 'e' * 40}
        with self.assertRaisesRegex(ValueError, 'node differs'):
            readback_native_vm(self.package, self.manifest)
        self.manifest['node'] = dict(self.release['native_source']['node'])
        self.manifest['frozen_operator']['canonical_deploy_commit'] = 'd' * 40
        with self.assertRaisesRegex(ValueError, 'deployment source differs'):
            readback_native_vm(self.package, self.manifest)

    def test_readback_requires_named_member_in_seal(self):
        del self.manifest['members']['native-vm/manifest.json']
        with self.assertRaisesRegex(ValueError, 'named members differ'):
            readback_native_vm(self.package, self.manifest)

    def test_readback_requires_same_consuming_binary(self):
        self.release['binary_members']['termui']['bytes'] += 1
        self.record_release()
        with self.assertRaisesRegex(ValueError, 'consumer differs.*termui'):
            readback_native_vm(self.package, self.manifest)
