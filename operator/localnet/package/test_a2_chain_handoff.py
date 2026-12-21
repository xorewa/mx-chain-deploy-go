"""SYNTHETIC-FIXTURE stopped chain; never a live DB or actual OP01 value."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location(
    'a2_chain_handoff', Path(__file__).with_name('a2-chain-handoff.py'))
handoff = importlib.util.module_from_spec(spec)
spec.loader.exec_module(handoff)


def put(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


class SyntheticFixtureChain(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='SYNTHETIC-FIXTURE-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.copy = self.root / 'fresh-cold-copy'
        self.old_node, self.new_node = 'a' * 40, 'b' * 40
        self.breg_hash, self.s_hash, self.genesis_hash = 'c' * 64, 'd' * 64, 'e' * 64
        self.old, self.new = self.manifest('old', self.old_node), self.manifest('new', self.new_node)
        self.old_sha = 'f' * 64
        self.new_sha = '6' * 64
        old_roles = handoff.role_paths(self.old)
        for role, path in old_roles.items():
            put(path / 'SYNTHETIC-FIXTURE-DB', role.encode())
        self.source = old_roles['observer0']
        self.units = {}
        for name in handoff.UNITS:
            relative = name + '/0'
            base = self.source / relative
            put(base / 'CURRENT', b'MANIFEST-000001\n')
            put(base / 'MANIFEST-000001', b'SYNTHETIC-FIXTURE-' + name.encode())
            put(base / '000001.ldb', b'SYNTHETIC-FIXTURE-BYTES')
            self.units[name] = {'0': relative}
        self.index = {'schema': 'a2-op01-original-index-v1',
                      'node_commit': self.old_node, 'op01_manifest_sha256': self.old_sha,
                      'native_package_identity_sha256': self.old['native_package_identity']['sha256'],
                      'genesis_start': 1797595200, 'chain_id': 'local-testnet',
                      'genesis_readback': {'genesis_meta_hash': self.genesis_hash},
                      'b_reg': {'hash': self.breg_hash, 'root_hash': '1' * 64,
                                'nonce': 5, 'shard': 0, 'token': 'FIXTURE-abcdef'}}
        self.fake_pids = list(range(2147483635, 2147483647))
        self.fake_roles = {role: pid for role, pid in zip(sorted(old_roles), self.fake_pids)}
        self.stopped = {'schema': 'a2-stopped-chain-v1', 'status': 'STOPPED',
                        'source_db': '', 'pids': self.fake_pids, 'roles': self.fake_roles,
                        'node_commit': self.new_node, 'source_manifest_sha256': self.new_sha,
                        'genesis_meta_hash': self.genesis_hash, 'b_reg_hash': self.breg_hash,
                        'last_final_hash': self.s_hash, 'last_final_nonce': 7}
        self.raw = self.root / 'raw-finalized-headers'
        self.packet = {'schema': 'a2-finalized-shard-headers-v1', 'chain_id': 'local-testnet',
                       'genesis_meta_hash': self.genesis_hash, 'shard': 0, 'headers': []}
        previous = '0' * 64
        for nonce, h in ((5, self.breg_hash), (6, '2' * 64), (7, self.s_hash)):
            member = f'{nonce}.bin'
            sha = put(self.raw / member, f'SYNTHETIC-FIXTURE-HEADER-{nonce}'.encode())
            self.packet['headers'].append({'hash': h, 'parent_hash': previous,
                'root_hash': '1' * 64 if nonce == 5 else '3' * 64,
                'nonce': nonce, 'round': nonce * 2, 'shard': 0,
                'chain_id': 'local-testnet', 'canonical': True, 'finalized': True,
                'raw_member': member, 'raw_sha256': sha})
            previous = h

    def manifest(self, label, commit):
        package = self.root / ('SYNTHETIC-FIXTURE-' + label + '-package')
        members = {}
        for name in handoff.STABLE:
            raw = ('SYNTHETIC-FIXTURE-' + name).encode()
            sha = put(package / name, raw)
            members[name] = {'sha256': sha, 'bytes': len(raw)}
        binary = b'SYNTHETIC-FIXTURE-BINARY-' + commit.encode()
        members['node/node'] = {'sha256': put(package / 'node/node', binary),
                                'bytes': len(binary)}
        role_ids = sorted(
            {f'validator{i}' for i in range(8)} | {f'observer{i}' for i in range(4)})
        roles = [{'id': role, 'argv': ['./node', '-working-directory',
                  str(package / 'node_working_dirs' / role)]} for role in role_ids]
        startup = 'Mode = "original"\n' + ''.join(
            '[[Roles]]\nWorkingDirectory = "' + str(package / 'node_working_dirs' / role) +
            '"\nOriginalDatabasePath = "' +
            str(package / 'node_working_dirs' / role / 'db/local-testnet') + '"\n'
            for role in role_ids)
        startup_name = 'node/config/drwa-startup-record.json'
        sha = put(package / startup_name, startup.encode())
        members[startup_name] = {'sha256': sha, 'bytes': len(startup.encode())}
        identity = hashlib.sha256(b''.join(
            members[name]['sha256'].encode() + b'  ' + ('./' + name).encode() + b'\0'
            for name in sorted(members, key=lambda n: ('./' + n).encode()))).hexdigest()
        return {'schema': 'f3-sealed-localnet-manifest-v1', 'package_root': str(package),
                'roles': roles,
                'members': members, 'member_count': len(members),
                'clock': {'genesis_start': 1797595200},
                'native_package_identity': {'sha256': identity},
                'node': {'commit': commit}}

    def copied(self):
        self.role_copied()
        return handoff.copy_stopped(self.source, self.copy, self.stopped, self.units,
                                    self.new, self.new_sha)

    def role_copied(self):
        if hasattr(self, 'role_copy'):
            return self.role_copy
        switch_stop = {'schema': 'a2-candidate-switch-stop-v1', 'status': 'STOPPED',
                       'node_commit': self.old_node, 'source_manifest_sha256': self.old_sha,
                       'target_manifest_sha256': self.new_sha,
                       'genesis_meta_hash': self.genesis_hash, 'b_reg_hash': self.breg_hash,
                       'pids': self.fake_pids, 'roles': self.fake_roles}
        self.role_copy = handoff.copy_candidate_roles(self.old, self.new, self.index,
            switch_stop, self.old_sha, self.new_sha)
        self.source = Path(self.role_copy['roles']['observer0']['destination_db'])
        self.stopped['source_db'] = str(self.source)
        return self.role_copy

    def test_a_byte_identical_copy_and_later_s(self):
        copied = self.copied()
        self.assertEqual(len(self.role_copy['roles']), 12)
        self.assertEqual(copied['status'], 'BYTE_IDENTICAL_STOPPED_COPY')
        self.assertEqual(handoff.inventory(self.source), handoff.inventory(self.copy))
        selected = handoff.select_later_s(self.old, self.new, self.index, self.role_copy, copied,
                                          self.packet, self.raw)
        self.assertEqual(selected['status'], 'OFFLINE_PREPARED; LIVE RESTART NOT AUTHORIZED')
        self.assertEqual(selected['s_finality']['hash'], self.s_hash)
        self.assertNotIn('selected_meta_predecessor', selected)

    def test_z_foreign_partial_pruned_stale_and_running_refusals(self):
        copied = self.copied()
        for label, mutate in (
            ('foreign', lambda p: p.update(chain_id='foreign')),
            ('partial', lambda p: p['headers'].pop(1)),
            ('stale', lambda p: p['headers'].pop()),
        ):
            with self.subTest(label=label):
                fixture = json.loads(json.dumps(self.packet))
                mutate(fixture)
                with self.assertRaisesRegex(ValueError, 'A2 handoff refused'):
                    handoff.select_later_s(self.old, self.new, self.index, self.role_copy, copied, fixture, self.raw)
        (self.source / self.units['proofs']['0'] / 'MANIFEST-000001').unlink()
        with self.assertRaisesRegex(ValueError, 'pruned or partial'):
            handoff.copy_stopped(self.source, self.root / 'second-copy', self.stopped,
                                 self.units, self.new, self.new_sha)
        self.stopped['pids'][0] = os.getpid()
        self.stopped['roles'][sorted(self.stopped['roles'])[0]] = os.getpid()
        with self.assertRaisesRegex(ValueError, 'process still present'):
            handoff.copy_stopped(self.source, self.root / 'third-copy', self.stopped,
                                 self.units, self.new, self.new_sha)

    def test_z_candidate_drift_refuses(self):
        copied = self.copied()
        new = json.loads(json.dumps(self.new))
        new['clock']['genesis_start'] += 1
        with self.assertRaisesRegex(ValueError, 'same genesis'):
            handoff.select_later_s(self.old, new, self.index, self.role_copy, copied, self.packet, self.raw)
        new = json.loads(json.dumps(self.new))
        name = handoff.STABLE[0]
        new['members'][name]['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'SHA-256 differs'):
            handoff.select_later_s(self.old, new, self.index, self.role_copy, copied, self.packet, self.raw)
        (self.copy / self.units['headers']['0'] / '000001.ldb').write_bytes(b'SYNTHETIC-FIXTURE-TAMPER')
        with self.assertRaisesRegex(ValueError, 'stopped copy changed'):
            handoff.select_later_s(self.old, self.new, self.index, self.role_copy, copied, self.packet, self.raw)

    def test_z_wrong_role_startup_path_refuses(self):
        new = json.loads(json.dumps(self.new))
        new['roles'][0]['argv'][-1] += '-other'
        switch_stop = {'schema': 'a2-candidate-switch-stop-v1', 'status': 'STOPPED',
                       'node_commit': self.old_node, 'source_manifest_sha256': self.old_sha,
                       'target_manifest_sha256': self.new_sha,
                       'genesis_meta_hash': self.genesis_hash, 'b_reg_hash': self.breg_hash,
                       'pids': self.fake_pids, 'roles': self.fake_roles}
        with self.assertRaisesRegex(ValueError, 'role startup path differs'):
            handoff.copy_candidate_roles(self.old, new, self.index, switch_stop,
                                         self.old_sha, self.new_sha)
        new['roles'][0]['argv'] = ['./node', '-working-directory']
        with self.assertRaisesRegex(ValueError, 'role startup path differs'):
            handoff.copy_candidate_roles(self.old, new, self.index, switch_stop,
                                         self.old_sha, self.new_sha)
        new = json.loads(json.dumps(self.new))
        target = handoff.role_paths(new)['validator7']
        put(target / 'SYNTHETIC-FIXTURE-EXISTING', b'never overwrite')
        with self.assertRaisesRegex(ValueError, 'already exists'):
            handoff.copy_candidate_roles(self.old, new, self.index, switch_stop,
                                         self.old_sha, self.new_sha)
        self.assertFalse(handoff.role_paths(new)['observer0'].exists())
        old = json.loads(json.dumps(self.old))
        old['native_package_identity']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'candidate switch source'):
            handoff.copy_candidate_roles(old, self.new, self.index, switch_stop,
                                         self.old_sha, self.new_sha)

    def test_z_partial_stop_receipt_refuses(self):
        self.role_copied()
        self.stopped['source_db'] = str(self.source)
        self.stopped['roles'].pop('validator7')
        with self.assertRaisesRegex(ValueError, 'twelve-role stopped-process'):
            handoff.copy_stopped(self.source, self.copy, self.stopped, self.units,
                                 self.new, self.new_sha)
        self.assertFalse(self.copy.exists())

    def test_z_nonstable_sealed_binary_refuses_before_role_copy(self):
        target = Path(self.new['package_root']) / 'node/node'
        target.write_bytes(b'SYNTHETIC-FIXTURE-TAMPERED-BINARY')
        switch_stop = {'schema': 'a2-candidate-switch-stop-v1', 'status': 'STOPPED',
                       'node_commit': self.old_node, 'source_manifest_sha256': self.old_sha,
                       'target_manifest_sha256': self.new_sha,
                       'genesis_meta_hash': self.genesis_hash, 'b_reg_hash': self.breg_hash,
                       'pids': self.fake_pids, 'roles': self.fake_roles}
        with self.assertRaisesRegex(ValueError, 'file SHA-256 differs'):
            handoff.copy_candidate_roles(self.old, self.new, self.index, switch_stop,
                                         self.old_sha, self.new_sha)
        self.assertFalse(handoff.role_paths(self.new)['observer0'].exists())

    def test_z_nonstable_sealed_binary_refuses_cold_copy_and_selection(self):
        self.role_copied()
        target = Path(self.new['package_root']) / 'node/node'
        target.write_bytes(b'SYNTHETIC-FIXTURE-TAMPERED-BINARY')
        with self.assertRaisesRegex(ValueError, 'file SHA-256 differs'):
            handoff.copy_stopped(self.source, self.copy, self.stopped, self.units,
                                 self.new, self.new_sha)
        self.assertFalse(self.copy.exists())
        target.write_bytes(b'SYNTHETIC-FIXTURE-BINARY-' + self.new_node.encode())
        copied = handoff.copy_stopped(self.source, self.copy, self.stopped, self.units,
                                      self.new, self.new_sha)
        target.write_bytes(b'SYNTHETIC-FIXTURE-TAMPERED-BINARY')
        with self.assertRaisesRegex(ValueError, 'file SHA-256 differs'):
            handoff.select_later_s(self.old, self.new, self.index, self.role_copy,
                                   copied, self.packet, self.raw)

    def test_z_role_copy_path_and_inventory_refuse_selection(self):
        copied = self.copied()
        forged = json.loads(json.dumps(self.role_copy))
        forged['roles']['validator7']['destination_db'] = '/SYNTHETIC-FIXTURE-foreign'
        with self.assertRaisesRegex(ValueError, 'new-candidate role copy row'):
            handoff.select_later_s(self.old, self.new, self.index, forged,
                                   copied, self.packet, self.raw)
        forged = json.loads(json.dumps(self.role_copy))
        forged['roles']['validator7']['inventory_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'new-candidate role copy row'):
            handoff.select_later_s(self.old, self.new, self.index, forged,
                                   copied, self.packet, self.raw)


if __name__ == '__main__':
    if len(os.sys.argv) == 3 and os.sys.argv[1] == '--dry-run-record':
        target = Path(os.sys.argv[2])
        outcome = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(SyntheticFixtureChain))
        if not outcome.wasSuccessful():
            raise SystemExit(1)
        target.write_text(json.dumps({'schema': 'a2-switch-synthetic-dry-run-v1',
            'label': 'SYNTHETIC-FIXTURE', 'status': 'PASS',
            'tests': outcome.testsRun,
            'checked': ['byte-identical stopped copy', 'same-chain later S',
                        'foreign', 'partial', 'pruned', 'stale', 'running PID',
                        'genesis and sealed-member drift', 'startup path drift',
                        'existing target database', 'incomplete twelve-role stop',
                        'full sealed member inventory before each copy and selection',
                        'exact twelve-role copy paths and source inventories'],
            'live_restart': False}, sort_keys=True, indent=2) + '\n')
    else:
        unittest.main()
