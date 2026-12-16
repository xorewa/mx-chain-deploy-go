"""Runtime DB mount versus sealed package inventory; no node or network."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).with_name('p7-static-review.py').resolve()
spec = importlib.util.spec_from_file_location('p7_static_live', SOURCE)
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)


class LiveInventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='p7-live-inventory-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / 'assembly'
        self.package = self.root / 'package'
        self.work = Path(tmp.name) / 'session'
        self.package.mkdir(parents=True)
        self.work.mkdir()
        (self.package / 'control.txt').write_text('sealed\n')
        roles, self.mounts = [], []
        for role in [*(f'validator{i}' for i in range(8)), *(f'observer{i}' for i in range(4))]:
            wd = self.package / 'node_working_dirs' / role
            names = ['logs', 'stats', 'health-records', 'compiledSCStorage', 'temp']
            roles.append({'id': role, 'argv': ['./node', '-working-directory', str(wd)],
                          'writer_leaves': names})
            for suffix in ['db/local-testnet', *names]:
                target = wd / suffix
                source = self.work / 'view-node_working_dirs' / role / suffix
                target.mkdir(parents=True)
                source.mkdir(parents=True)
                self.mounts.append((source, target))
        (self.mounts[0][0] / 'LIVE.db').write_text('runtime only\n')
        member = (self.package / 'control.txt').read_bytes()
        self.manifest = {'members': {'control.txt': {'sha256': hashlib.sha256(member).hexdigest(),
                                                   'bytes': len(member)}},
                         'roles': roles, 'tmux_socket': str(self.package / 'operator.sock'),
                         'clock': {'genesis_start': 215, 'operator_window': [100, 200]},
                         'native_package_identity': {'sha256': 'a' * 64}}
        raw = (json.dumps(self.manifest, sort_keys=True) + '\n').encode()
        (self.root / 'manifest.json').write_bytes(raw)
        self.manifest_sha = hashlib.sha256(raw).hexdigest()
        (self.work / 'COMMAND.json').write_text(json.dumps({'mode': 'session', 'manifest': {
            'path': str(self.root / 'manifest.json'), 'sha256': self.manifest_sha}}) + '\n')
        static = {'manifest_sha256': self.manifest_sha, 'native_sha256': 'a' * 64,
                  'clock': self.manifest['clock'], 'status': 'SEALED-ONLY-UNADMITTED', 'sealed_unix': 90}
        (self.root / 'owner203-seal-only.json').write_text(json.dumps(static) + '\n')
        (self.root / 'owner203-completion.json').write_text(json.dumps({**static,
            'status': 'WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED', 'checked_unix': 150}) + '\n')

    def static(self):
        hidden = review.runtime_mount_roots(self.root, self.package, self.manifest, self.manifest_sha)
        files = review.sealed_files(self.package, self.manifest['members'], hidden,
                                    self.package / 'operator.sock')
        review.verify_member_hashes(files, self.manifest['members'], self.package)
        return files

    def live(self, omit_last=False):
        code = """import hashlib,importlib.util,json,pathlib,sys
source,root=sys.argv[1:];spec=importlib.util.spec_from_file_location('p7',source)
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
root=pathlib.Path(root);pkg=root/'package';manifest=json.loads((root/'manifest.json').read_text())
sha=hashlib.sha256((root/'manifest.json').read_bytes()).hexdigest()
hidden=m.runtime_mount_roots(root,pkg,manifest,sha)
files=m.sealed_files(pkg,manifest['members'],hidden,pathlib.Path(manifest['tmux_socket']))
m.verify_member_hashes(files,manifest['members'],pkg)
print(json.dumps({'hidden':len(hidden),'files':[str(p.relative_to(pkg)) for p in files]}))
"""
        command = ['/usr/bin/bwrap', '--unshare-user', '--ro-bind', '/', '/',
                   '--bind', str(self.package), str(self.package),
                   '--bind', str(self.work), str(self.work), '--setenv', 'HOME', str(self.work)]
        for source, target in self.mounts[:-1] if omit_last else self.mounts:
            command += ['--bind', str(source), str(target)]
        command += ['--', sys.executable, '-B', '-c', code, str(SOURCE), str(self.root)]
        return subprocess.run(command, capture_output=True, text=True, timeout=20,
                              env={**os.environ, 'PYTHONDONTWRITEBYTECODE': '1'})

    def test_live_db_passes_and_extra_sealed_member_stops(self):
        got = self.live()
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(json.loads(got.stdout), {'hidden': 72, 'files': ['control.txt']})
        extra = self.package / 'unlisted.txt'
        extra.write_text('extra sealed member\n')
        got = self.live()
        self.assertNotEqual(got.returncode, 0)
        self.assertIn('member inventory differs', got.stderr)
        extra.unlink()
        hidden_extra = self.package / 'node_working_dirs/validator0/db/local-testnet/unlisted.txt'
        hidden_extra.write_text('unsealed before mount\n')
        with self.assertRaisesRegex(ValueError, 'member inventory differs'):
            self.static()

    def test_missing_changed_and_partial_mount_stop(self):
        member = self.package / 'control.txt'
        member.unlink()
        self.assertIn('member inventory differs', self.live().stderr)
        member.write_text('changed\n')
        self.assertIn('member differs', self.live().stderr)
        member.write_text('sealed\n')
        self.assertIn('partial role runtime mounts', self.live(omit_last=True).stderr)
        (self.root / 'owner203-completion.json').unlink()
        self.assertIn('full pre-mount package seal absent', self.live().stderr)


if __name__ == '__main__':
    unittest.main()
