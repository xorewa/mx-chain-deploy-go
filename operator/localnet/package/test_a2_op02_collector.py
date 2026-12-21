"""SYNTHETIC-FIXTURE capture shapes; no OP01 or OP02 value is asserted as real."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location(
    'a2_op02_collector', Path(__file__).with_name('a2-op02-collector.py'))
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)
runner_spec = importlib.util.spec_from_file_location(
    'a2_op02_runner', Path(__file__).with_name('a2-op02-runner.py'))
runner = importlib.util.module_from_spec(runner_spec)
runner_spec.loader.exec_module(runner)


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SyntheticCapture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.assembly = root / 'assembly'
        self.run = root / 'run'
        self.node = 'a' * 40
        self.deploy = 'b' * 40
        package = self.assembly / 'package'
        roles = []
        startup = 'Mode = "original"\n'
        for role in sorted({f'validator{i}' for i in range(8)} |
                           {f'observer{i}' for i in range(4)}):
            wd = package / 'node_working_dirs' / role
            db = wd / 'db/local-testnet'
            roles.append({'id': role, 'argv': ['./node', '-working-directory', str(wd)]})
            startup += f'[[Roles]]\nWorkingDirectory = "{wd}"\nOriginalDatabasePath = "{db}"\n'
        members = {}
        for name, raw in (('node/config/genesis.json', b'SYNTHETIC-FIXTURE-GENESIS'),
                          ('node/config/drwa-startup-record.json', startup.encode()),
                          ('node/node', b'SYNTHETIC-FIXTURE-NODE')):
            path = package / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            members[name] = {'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw)}
        identity = hashlib.sha256(b''.join(
            members[name]['sha256'].encode() + b'  ' + ('./' + name).encode() + b'\0'
            for name in sorted(members, key=lambda n: ('./' + n).encode()))).hexdigest()
        resolver = Path(__file__).resolve().parent.parent / 'public_manifest_paths.py'
        import shutil
        shutil.copy2(resolver, self.assembly / 'public_manifest_paths.py')
        spec = importlib.util.spec_from_file_location('a2_fixture_public_paths', resolver)
        paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
        self.manifest_sha = write(self.assembly / 'manifest.json',
                                  paths.public_manifest({'schema': 'f3-sealed-localnet-manifest-v1',
                                   'scope': 'SYNTHETIC-FIXTURE', 'package_root': str(package),
                                   'members': members, 'member_count': len(members), 'roles': roles,
                                   'node': {'commit': self.node},
                                   'native_package_identity': {'sha256': identity},
                                   'clock': {'genesis_start': 1797595200},
                                   'public_path_resolver_sha256': hashlib.sha256(resolver.read_bytes()).hexdigest()},
                                   self.assembly))
        write(self.assembly / 'sources.json',
              {'node': {'commit': self.node}, 'deploy': {'commit': self.deploy}})
        write(self.run / 'RESULT.json',
              {'status': 'FOUR-STEP-CAPTURED; OWNER REVIEW PENDING'})
        write(self.run / 'GENESIS-READBACK.json',
              {'schema': 'SYNTHETIC-FIXTURE', 'genesis_meta_hash': '8' * 64,
               'genesis_shard_hash': '9' * 64, 'root_hash': 'a' * 64,
               'shard_root_hash': 'b' * 64})
        self.captures = {}
        for number, (step, folder) in enumerate(collector.STEPS, 1):
            base = self.run / folder
            tx_hash = f'{number:064x}'
            block_hash = f'{number+10:064x}'
            state_root = f'{number+20:064x}'
            signed = {'nonce': number - 1, 'sender': 'SYNTHETIC-FIXTURE'}
            receipt = {'transaction': {'hash': tx_hash, 'status': 'success',
                                       'blockHash': block_hash, 'blockNonce': number,
                                       'fee': '3'}}
            header = {'hash': block_hash, 'nonce': number, 'shard': 0,
                      'stateRootHash': state_root, 'status': 'on-chain'}
            records = {
                '01A': {'version_id': 'a' * 64},
                '01B': {'decision_id': 'b' * 64, 'authority_version': 'a' * 64,
                        'issuer': 'c' * 64, 'valid_until_ms': 1},
                '01C': {'intent_id': 'd' * 64, 'payload_digest': 'e' * 64, 'status': 'OPEN'},
                '01D': {'token': 'FIXTURE-abcdef', 'intent_id': 'd' * 64,
                        'payload_digest': 'e' * 64, 'status': 'CONSUMED'},
            }
            decoded = {'verified': True, 'record': records[step]}
            settlement = {'initially_paid_fee': 5, 'fee': 3, 'refund': 2}
            capture = {'tx': signed, 'tx_hash': tx_hash, 'receipt': receipt,
                       'header': header, 'root_hash': state_root,
                       'settlement': settlement, 'decoded_record': decoded,
                       'prestate': {'balance': '100', 'nonce': number - 1},
                       'finality': {'canonical': True, 'highest_final_nonce': number,
                                    'committed_nonce': number},
                       'readbacks': {'payer': {'data': {'balance': '97'}},
                                     'account-proof': {'data': {'proof': ['SYNTHETIC-FIXTURE']}}},
                       'native_record': {'proof_verified': True,
                                         'block_info': {'hash': block_hash, 'rootHash': state_root},
                                         'related': {name: {'proof_verified': True} for name in (
                                             ('head', 'version', 'standing') if step == '01B' else
                                             ('intent', 'activation') if step == '01D' else ())}}}
            self.captures[step] = capture
            write(base / 'ATTEMPT.json', {'id': step, 'hash': tx_hash, 'signed_original': signed})
            write(base / 'CAPTURE.json', capture)
            write(base / 'DECODED_RECORD.json', decoded)
            write(base / 'ORACLE.json', {'id': step, 'status': 'PASS'})
            write(base / 'RECEIPT.json', receipt)
            write(base / 'HEADER.json', header)
            write(base / 'NETWORK_CONFIG.json', {'erd_chain_id': 'local-testnet'})
            write(base / 'SETTLEMENT.json', settlement)
        last = self.run / collector.STEPS[-1][1]
        self.breg_hash = 'e' * 64
        write(last / 'BREG.json', {'schema': 'p7-op01-breg-v1',
              'original_hash': self.captures['01D']['tx_hash'], 'token': 'FIXTURE-abcdef',
              'first_leg': 'REGISTRATION_APPLIED',
              'applied': {'effect_id': 'SYNTHETIC-FIXTURE', 'leg_id': 'SYNTHETIC-FIXTURE'},
              'b_reg': {'hash': self.breg_hash, 'parent_hash': 'd' * 64,
                        'root_hash': 'c' * 64, 'nonce': 5, 'shard': 0},
              'selected_context': {'label': 'SYNTHETIC-FIXTURE'},
              'key_proof': {'committed': {'label': 'SYNTHETIC-FIXTURE'}}})
        write(last / 'REGISTRATION-POSTFLIGHT.json',
              {'token': 'FIXTURE-abcdef', 'zero_supply': True})

    def bind(self):
        return collector.binding(self.assembly, self.run, self.manifest_sha,
                                 self.node, self.deploy)

    def mutate(self, step, name, update):
        path = self.run / dict(collector.STEPS)[step] / name
        item = json.loads(path.read_text())
        update(item)
        write(path, item)

    def test_synthetic_capture_binds_all_four_and_breg(self):
        index = self.bind()
        self.assertEqual(list(index['steps']), ['01A', '01B', '01C', '01D'])
        self.assertEqual(index['b_reg']['hash'], self.breg_hash)
        self.assertEqual(index['steps']['01D']['members_sha256']['BREG.json'],
                         hashlib.sha256((self.run / collector.STEPS[-1][1] / 'BREG.json').read_bytes()).hexdigest())

    def test_refuses_missing_foreign_partial_or_unfinalized_capture(self):
        cases = (("foreign", '01B', 'NETWORK_CONFIG.json',
                  lambda item: item.update(erd_chain_id='foreign')),
                 ("partial", '01C', 'ORACLE.json', lambda item: item.update(status='PENDING')),
                 ("unfinalized", '01A', 'CAPTURE.json',
                  lambda item: item['finality'].update(canonical=False)),
                 ("receipt", '01D', 'RECEIPT.json',
                  lambda item: item['transaction'].update(hash='f' * 64)),
                 ("fee", '01B', 'SETTLEMENT.json', lambda item: item.update(refund=7)),
                 ("B_reg", '01D', 'BREG.json', lambda item: item.update(first_leg='OTHER')))
        for label, step, name, change in cases:
            with self.subTest(label=label):
                path = self.run / dict(collector.STEPS)[step] / name
                original = path.read_bytes()
                self.mutate(step, name, change)
                with self.assertRaisesRegex(ValueError, 'A2 refused'):
                    self.bind()
                path.write_bytes(original)

    def test_op02_readback_link_and_foreign_s_refusal(self):
        index = self.bind()
        root = Path(self.temp.name)
        index_sha = hashlib.sha256((json.dumps(index, sort_keys=True, indent=2) + '\n').encode()).hexdigest()
        trie = collector.trie_attachment(self.run, index)
        trie_sha = write(root / 'trie.json', trie)
        s = 'f' * 64
        cold = {'schema': 'drwa-op02-cold-v1', 'chain_id': 'local-testnet',
                'b_reg_hash': self.breg_hash, 's_hash': s, 'finalized_s_hash': s,
                'shard_genesis_hash': '9' * 64,
                'files': {'op01_original_index': {'sha256': index_sha},
                          'op01_trie_proof': {'sha256': trie_sha}}}
        cold_sha = write(root / 'input.json', cold)
        result = {'status': 'INITIAL_READBACK', 'input_sha256': cold_sha,
                  's_hash': s, 'b_reg_hash': self.breg_hash, 'cold_reopen_equal': True,
                  'selected_parent_hash': '1' * 64, 'selected_parent_root': '2' * 64,
                  'selected_meta_predecessor': '3' * 64, 'initial_proof_root': '4' * 64,
                  'initial_proof_child_root': '7' * 64,
                  'initial_proof_physical_key': 'abcd',
                  'active_profile_digest': '8' * 64, 'domain': 'aa',
                  'meta_genesis_hash': '9' * 64,
                  'initial_account_proof': ['SYNTHETIC-FIXTURE'],
                  'initial_data_proof': ['SYNTHETIC-FIXTURE'],
                  'op01_original_index_sha256': index_sha,
                  'op01_trie_proof_sha256': trie_sha}
        write(root / 'readback.json', result)
        finality = {'canonical': True, 'hash': s, 'nonce': 6, 'shard': 0,
                    'root_hash': '5' * 64}
        write(root / 'finality.json', finality)
        linked = collector.collect_op02(index, root / 'trie.json', root / 'input.json', root / 'readback.json',
                                        root / 'finality.json')
        self.assertEqual(linked['status'], 'READ_ONLY_COLD_REOPEN_MATCH')
        write(root / 'index.json', index)
        binary = root / 'SYNTHETIC-FIXTURE-cold-command'
        binary.write_text("#!/bin/sh\nprintf '%s\\n' '" + json.dumps(result, sort_keys=True) + "'\n")
        binary.chmod(0o700)
        binary_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        runner.run(binary, binary_sha, root / 'index.json', root / 'trie.json',
                   root / 'input.json', root / 'finality.json', root / 'one-attempt')
        self.assertEqual(json.loads((root / 'one-attempt/RESULT.json').read_text())['status'],
                         'READ_ONLY_COLD_REOPEN_MATCH')
        with self.assertRaisesRegex(ValueError, 'already exists'):
            runner.run(binary, binary_sha, root / 'index.json', root / 'trie.json',
                       root / 'input.json', root / 'finality.json', root / 'one-attempt')
        finality['hash'] = '6' * 64
        write(root / 'finality.json', finality)
        with self.assertRaisesRegex(ValueError, 'A2 refused'):
            collector.collect_op02(index, root / 'trie.json', root / 'input.json', root / 'readback.json',
                                   root / 'finality.json')

    def test_cold_runner_refuses_foreign_input_before_invocation(self):
        root = Path(self.temp.name)
        index = self.bind()
        index_sha = write(root / 'index.json', index)
        trie_sha = write(root / 'trie.json', collector.trie_attachment(self.run, index))
        binary = root / 'SYNTHETIC-FIXTURE-binary'
        binary.write_bytes(b'SYNTHETIC-FIXTURE')
        binary_sha = hashlib.sha256(binary.read_bytes()).hexdigest()
        s = 'f' * 64
        cold = {'schema': 'drwa-op02-cold-v1', 'chain_id': 'foreign',
                'b_reg_hash': self.breg_hash, 's_hash': s, 'finalized_s_hash': s,
                'shard_genesis_hash': '9' * 64,
                'files': {'op01_original_index': {'sha256': index_sha},
                          'op01_trie_proof': {'sha256': trie_sha}}}
        write(root / 'input.json', cold)
        write(root / 'finality.json', {'canonical': True, 'hash': s, 'nonce': 6, 'shard': 0})
        with mock.patch.object(runner.subprocess, 'run') as call:
            with self.assertRaisesRegex(ValueError, 'A2 refused'):
                runner.run(binary, binary_sha, root / 'index.json', root / 'trie.json',
                           root / 'input.json', root / 'finality.json', root / 'output')
            call.assert_not_called()
            self.assertFalse((root / 'output').exists())


    def test_bind_refuses_unsealed_binary_or_partial_role_roster(self):
        binary = self.assembly / 'package/node/node'
        binary.write_bytes(b'SYNTHETIC-FIXTURE-TAMPER')
        with self.assertRaisesRegex(ValueError, 'file SHA-256 differs'):
            self.bind()
        binary.write_bytes(b'SYNTHETIC-FIXTURE-NODE')
        manifest = json.loads((self.assembly / 'manifest.json').read_text())
        manifest['roles'].pop()
        self.manifest_sha = write(self.assembly / 'manifest.json', manifest)
        with self.assertRaisesRegex(ValueError, 'twelve selected role identities'):
            self.bind()


if __name__ == '__main__':
    unittest.main()
