"""Offline fixture tests for build-to-release native artifact identity."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import native_vm_artifacts as native


def fixture_graph(root):
    modules = {}
    for index, (name, paths) in enumerate(native.MODULES.items(), 1):
        directory = root/str(index)
        for path in paths:
            member = directory/path
            member.parent.mkdir(parents=True, exist_ok=True)
            member.write_bytes(b'same legacy library' if path.endswith('libwasmer_linux_amd64.so')
                               else (name+path).encode())
        modules[name] = ('v1.2.'+str(index), 'h1:'+'A'*43+'=', directory)
    return modules


def fixture_artifacts(root, package):
    modules = fixture_graph(root)
    with patch.object(native, 'selected_modules', return_value=modules), \
         patch.object(native, 'verify_linkage'):
        return native.capture(root, root, package)


class NativeArtifactsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.modules = fixture_graph(self.root/'graph')
        self.target = self.root/'native-vm'

    def graph_metadata(self, source, *args):
        name = args[-1]
        version, checksum, directory = self.modules[name]
        return json.dumps({'Path': name, 'Version': version, 'Sum': checksum, 'Dir': str(directory)})

    def test_go_output_uses_requested_source(self):
        with patch.object(subprocess, 'check_output', return_value='fixture') as call:
            self.assertEqual(native.go_output(self.root, 'version'), 'fixture')
            call.assert_called_once_with(['go', 'version'], cwd=self.root, text=True)

    def test_module_graph(self):
        (self.root/'go.sum').write_text(''.join(f'{n} {v} {s}\n' for n,(v,s,_) in self.modules.items()))
        with patch.object(native, 'go_output', side_effect=self.graph_metadata):
            self.assertEqual(native.selected_modules(self.root), self.modules)
        name = next(iter(self.modules))
        metadata = json.loads(self.graph_metadata(self.root, name))
        for overrides in ({'Replace':{}}, {'Version':'local'}, {'Sum':'h1:wrong'}, {'Path':'wrong'},
                          {'Dir':str(self.root/'missing')}):
            with self.subTest(overrides=overrides), patch.object(native, 'go_output',
                    return_value=json.dumps(metadata | overrides)):
                with self.assertRaises(ValueError):
                    native.selected_modules(self.root)

    def test_consumer_static_metadata(self):
        deps = [('dep', name, version, checksum) for name,(version,checksum,_) in self.modules.items()]
        lines = ['\t'+'\t'.join(row) for row in deps]
        lines += ['\tbuild\t'+s for s in ('GOOS=linux','GOARCH=amd64','CGO_ENABLED=1')]
        info = '\n'.join(lines)
        needed = '\n'.join(f' (NEEDED) Shared library: [{Path(p[0]).name}]' for p in native.MODULES.values())
        with patch.object(native, 'go_output', return_value=info), \
             patch.object(subprocess, 'check_output', return_value=needed) as inspect:
            native.verify_linkage(self.root, self.root, self.modules)
            self.assertEqual(inspect.call_count, 2)
        for bad_info in ('\n'.join(lines[1:]), '\n'.join(lines[:-1])):
            with patch.object(native, 'go_output', return_value=bad_info):
                with self.assertRaises(ValueError):
                    native.verify_linkage(self.root, self.root, self.modules)
        with patch.object(native, 'go_output', return_value=info), \
             patch.object(subprocess, 'check_output', return_value=''):
            with self.assertRaises(ValueError):
                native.verify_linkage(self.root, self.root, self.modules)

    def capture(self):
        with patch.object(native, 'selected_modules', return_value=self.modules), \
             patch.object(native, 'verify_linkage'):
            return native.capture(self.root, self.root, self.target)

    def test_capture_repeatability_and_member_checks(self):
        inventory = self.capture()
        self.assertEqual(len([p for p in self.target.rglob('*') if p.is_file()]),9)
        first = native.release_identity(self.target)
        self.assertEqual(first['inventory'], inventory)
        for name, entry in inventory['modules'].items():
            _,_,directory = self.modules[name]
            for relative in native.MODULES[name]:
                self.assertIn(name+'@'+entry['version']+'/'+relative, entry['members'])
            for path, identity in entry['members'].items():
                self.assertEqual(native.file_identity(self.target/path),identity)
                self.assertEqual((self.target/path).read_bytes(),(directory/path.split('@',1)[1].split('/',1)[1]).read_bytes())
        self.assertNotIn(str(self.root), (self.target/native.MANIFEST).read_text())
        member = self.target/next(iter(next(iter(inventory['modules'].values()))['members']))
        original = member.read_bytes()
        for bad in (b'', b'wrong'):
            member.write_bytes(bad)
            with self.assertRaises(ValueError):
                native.release_identity(self.target)
        member.unlink()
        with self.assertRaises(ValueError):
            native.validate(self.target)
        member.write_bytes(original)
        extra = self.target/'extra'
        extra.write_bytes(b'x')
        with self.assertRaises(ValueError):
            native.validate(self.target)
        extra.unlink()
        self.assertEqual(native.release_identity(self.target),first)
        other=self.root/'repeated'
        with patch.object(native, 'selected_modules', return_value=self.modules), \
             patch.object(native, 'verify_linkage'):
            native.capture(self.root, self.root, other)
        self.assertEqual(native.release_identity(other),first)

    def test_capture_refuses_differing_legacy_bytes(self):
        name = 'github.com/multiversx/mx-chain-vm-v1_2-go'
        (self.modules[name][2]/native.MODULES[name][0]).write_bytes(b'different')
        with self.assertRaisesRegex(ValueError,'one name differ'):
            self.capture()

    def test_manifest_validation_and_symlink(self):
        inventory = self.capture()
        path = self.target/native.MANIFEST
        original = path.read_text()
        item = next(iter(inventory['modules'].values()))
        for key, value in (('target','linux/arm64'), ('consumers',[]), ('modules',{})):
            path.write_text(json.dumps(inventory | {key:value}))
            with self.assertRaises(ValueError): native.validate(self.target)
        for key, value in (('version','../wrong'), ('go_sum','wrong'), ('members',{})):
            old = item[key]
            item[key] = value
            path.write_text(json.dumps(inventory))
            with self.assertRaises(ValueError): native.validate(self.target)
            item[key] = old
        path.write_text(original)
        (self.target/'alias').symlink_to(path)
        with self.assertRaises(ValueError): native.validate(self.target)

    def test_copy_mismatch(self):
        def wrong_copy(src, dst):
            dst.write_bytes(b'wrong copy')
        with patch.object(native.shutil, 'copyfile', side_effect=wrong_copy):
            with self.assertRaisesRegex(ValueError, 'copy differs'):
                self.capture()
