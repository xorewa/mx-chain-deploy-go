import importlib.util
import copy
import hashlib
import json
from pathlib import Path
import unittest
from types import SimpleNamespace
from unittest import mock

import test_y01_soak_capture

P = Path(__file__).with_name('y01_soak_frames.py')
S = importlib.util.spec_from_file_location('y01_soak_frames', P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)


class CandidateFrames(unittest.TestCase):
    def setUp(self):
        test_y01_soak_capture.Capture.setUp(self)
        self.g = 1000000  # SYNTHETIC-FIXTURE only; never a launch clock.
        self.package = self.root / 'package'
        release = json.loads((self.package / 'node/config/release.json').read_bytes())
        selection = {'programme_ascii': 'SYNTHETIC-FIXTURE',
                     'scope_owner_public_key_hex': '11' * 32,
                     'issuer_public_key_hex': '22' * 32,
                     'commitment_hex': '33' * 32}
        domain = bytes.fromhex('44' * 32)
        header = b'SYNTHETIC-FIXTURE-META-GENESIS'
        meta_hash = hashlib.blake2b(header, digest_size=32).digest()
        identity = M.records.frame(b'DRWA/DEPLOYMENT-IDENTITY/v1', b'local-testnet',
                                   bytes(4), header, meta_hash, domain)
        extra = {'node/config/nodesSetup.json': json.dumps({'startTime': self.g}).encode(),
                 'node/config/initial-programme.bin': b'SYNTHETIC-FIXTURE-G6',
                 'node/config/profile.json': b'{"fixture":"SYNTHETIC-FIXTURE"}',
                 'node/config/drwa-synthetic-inputs.json': b'{"fixture":"SYNTHETIC-FIXTURE"}',
                 'node/config/deployment-identity.bin': identity,
                 'node/config/config_validator.toml': b'# SYNTHETIC-FIXTURE\n',
                 'node/config/config_observer.toml': b'# SYNTHETIC-FIXTURE\n',
                 'p7/op01-f5-r1-selection.json': json.dumps(selection).encode()}
        for name, raw in extra.items():
            (self.package / name).write_bytes(raw)
        tup = json.loads((self.package / 'p7/op01-node-tuple.json').read_bytes())
        tup.update(node_commit=self.plan['node_commit'], source_tuple=release['native_source'],
                   binary_members=release['binary_members'], genesis_start=self.g,
                   g6_sha256=M.sha(extra['node/config/initial-programme.bin']),
                   domain_hex=domain.hex(), genesis_meta_hash=meta_hash.hex(),
                   genesis_shard_hash='66' * 32,
                   all_genesis_shard_hashes={'0': '77' * 32, '1': '66' * 32, '2': '88' * 32})
        tup['config_sha256'].update({name.removeprefix('node/config/'): M.sha(raw)
                                     for name, raw in extra.items() if name.startswith('node/config/')})
        for name in ('release.json', 'drwa.toml'):
            tup['config_sha256'][name] = M.sha((self.package / 'node/config' / name).read_bytes())
        (self.package / 'p7/op01-node-tuple.json').write_text(json.dumps(tup))
        self.manifest = json.loads((self.root / 'manifest.json').read_bytes())
        self.manifest['clock'] = {'genesis_start': self.g}
        self.reseal(*extra, 'p7/op01-node-tuple.json')
        steps = {}
        for ident, nb, na in M.WINDOWS:
            begin, end = (self.g + nb) * 1000, (self.g + na) * 1000
            message = M.records.frame(b'SYNTHETIC-FIXTURE', begin.to_bytes(8, 'big'),
                                      end.to_bytes(8, 'big'))
            envelope = M.records.frame(message, b'positions', b'public-signature-placeholder')
            if ident == '01A':
                steps[ident] = {'admission_possession_hex': envelope.hex(),
                                'independent_possession_hex': envelope.hex()}
            elif ident == '01B':
                certificate = M.records.frame(b'id', b'hash', b'version', begin.to_bytes(8, 'big'),
                                              end.to_bytes(8, 'big'), b'positions', b'public-signature-placeholder')
                steps[ident] = {'valid_until_hex': end.to_bytes(8, 'big').hex(),
                                'certificate_hex': certificate.hex()}
            elif ident == '01C':
                intent = M.records.frame(bytes.fromhex(tup['domain_hex']),
                                         bytes.fromhex(selection['issuer_public_key_hex']),
                                         selection['programme_ascii'].encode(),
                                         *([b'SYNTHETIC-FIXTURE'] * 13))
                steps[ident] = {'intent_body_hex': intent.hex(),
                                'proof_frame_hex': M.records.frame(*([envelope] * 3)).hex()}
            else:
                steps[ident] = {'creator_body_hex': M.records.frame(*([b'SYNTHETIC-FIXTURE'] * 6)).hex(),
                                'certificate_frame_hex': M.records.frame(*([envelope] * 3)).hex()}
        self.materials = {'schema': 'y01-soak-public-frame-material-v1', 'steps': steps}

    def reseal(self, *names):
        for name in names:
            raw = (self.package / name).read_bytes()
            self.manifest['members'][name] = {'sha256': M.sha(raw), 'bytes': len(raw)}
        raw = json.dumps(self.manifest).encode()
        (self.root / 'manifest.json').write_bytes(raw)
        self.plan['manifest_sha256'] = M.sha(raw)

    def test_unsigned_bodies_and_entry_340_frames(self):
        packet = M.build(self.root, self.plan, self.materials)
        self.assertEqual(packet['status'], 'UNSIGNED; NO SEND')
        self.assertEqual(len(packet['unsigned_templates']), 4)
        self.assertEqual(packet['frame_specs']['01D']['not_after_ms'], (self.g + 2516) * 1000)
        for ident, clock, prev in [('01A', 285, None), ('01B', 824, '01A'),
                                   ('01C', 1430, '01B'), ('01D', 1937, '01C')]:
            proof = None if prev is None else {
                'step': prev, 'status': 'final', 'manifest_sha256': packet['manifest_sha256'],
                'tx_hash': 'a' * 64, 'block_hash': 'b' * 64,
                'root_hash': 'c' * 64, 'value_hex': 'd' * 64}
            body = M.materialize(packet, ident, proof, (self.g + clock) * 1000,
                                 lambda _: True)
            self.assertNotIn('signature', body)
            self.assertTrue(body['data'])

    def test_wrong_tuple_or_genesis_refuses(self):
        self.plan['node_commit'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'tuple differs'):
            M.build(self.root, self.plan, self.materials)
        self.plan['node_commit'] = 'a' * 40
        tuple_path = self.package / 'p7/op01-node-tuple.json'
        tup = json.loads(tuple_path.read_bytes())
        tup['config_sha256']['genesis.json'] = 'f' * 64
        tuple_path.write_text(json.dumps(tup))
        self.reseal('p7/op01-node-tuple.json')
        with self.assertRaisesRegex(ValueError, 'tuple differs'):
            M.build(self.root, self.plan, self.materials)

    def test_wrong_deploy_or_binary_pin_refuses(self):
        self.plan['deploy_commit'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'tuple differs'):
            M.build(self.root, self.plan, self.materials)
        self.plan['deploy_commit'] = 'b' * 40
        self.plan['node_binary_sha256'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'tuple differs'):
            M.build(self.root, self.plan, self.materials)

    def test_each_economics_signer_and_config_pin_refuses(self):
        for field in ('economics_sha256', 'deploy_binary_sha256', 'config_sha256'):
            with self.subTest(field=field):
                old = self.plan[field]
                self.plan[field] = 'f' * 64
                if field == 'economics_sha256':
                    for row in self.plan['steps'][4:]:
                        row['budget_source_sha256'] = 'f' * 64
                try:
                    with self.assertRaisesRegex(ValueError, 'tuple differs'):
                        M.build(self.root, self.plan, self.materials)
                finally:
                    self.plan[field] = old
                    if field == 'economics_sha256':
                        for row in self.plan['steps'][4:]:
                            row['budget_source_sha256'] = old

    def test_clock_identity_and_each_tuple_config_must_match_frozen_bytes(self):
        old_clock = self.manifest['clock']['genesis_start']
        self.manifest['clock']['genesis_start'] = old_clock + 1
        self.reseal()
        with self.assertRaisesRegex(ValueError, 'tuple differs'):
            M.build(self.root, self.plan, self.materials)
        self.manifest['clock']['genesis_start'] = old_clock
        self.reseal()
        identity = self.package / 'node/config/deployment-identity.bin'
        fields = M.records.fields(identity.read_bytes(), 6)
        fields[3] = b'another synthetic meta genesis'
        fields[4] = hashlib.blake2b(fields[3], digest_size=32).digest()
        identity.write_bytes(M.records.frame(*fields))
        self.reseal('node/config/deployment-identity.bin')
        with self.assertRaisesRegex(ValueError, 'tuple differs'):
            M.build(self.root, self.plan, self.materials)
        tup = json.loads((self.package / 'p7/op01-node-tuple.json').read_bytes())
        # Restore identity; then change a tuple hash outside the primary tuple guard.
        fields[3] = b'SYNTHETIC-FIXTURE-META-GENESIS'
        fields[4] = hashlib.blake2b(fields[3], digest_size=32).digest()
        identity.write_bytes(M.records.frame(*fields))
        self.reseal('node/config/deployment-identity.bin')
        tup['config_sha256']['config_validator.toml'] = 'f' * 64
        (self.package / 'p7/op01-node-tuple.json').write_text(json.dumps(tup))
        self.reseal('p7/op01-node-tuple.json')
        with self.assertRaisesRegex(ValueError, 'candidate tuple config differs'):
            M.build(self.root, self.plan, self.materials)

    def test_economics_parsed_from_sealed_member_and_templates_keep_gas(self):
        packet = M.build(self.root, self.plan, self.materials)
        for row in self.plan['steps'][:4]:
            template = packet['unsigned_templates'][row['id']]
            self.assertEqual((template['gas_price'], template['gas_limit']),
                             (row['gas_price'], row['gas_limit']))
        economics = self.package / 'node/config/economics.toml'
        old = economics.read_bytes()
        changed = old.replace(b'MinGasPrice = "1000000000"', b'MinGasPrice = "1000000001"')
        self.assertNotEqual(changed, old)
        economics.write_bytes(changed)
        self.reseal('node/config/economics.toml')
        tup = json.loads((self.package / 'p7/op01-node-tuple.json').read_bytes())
        tup['config_sha256']['economics.toml'] = M.sha(changed)
        (self.package / 'p7/op01-node-tuple.json').write_text(json.dumps(tup))
        self.reseal('p7/op01-node-tuple.json')
        self.plan['economics_sha256'] = M.sha(changed)
        for row in self.plan['steps'][4:]:
            row['budget_source_sha256'] = M.sha(changed)
        with self.assertRaisesRegex(ValueError, 'measured effective gas budget missing'):
            M.build(self.root, self.plan, self.materials)

    def test_expired_or_shifted_frame_refuses(self):
        packet = M.build(self.root, self.plan, self.materials)
        for ident, _, after in M.WINDOWS:
            with self.assertRaisesRegex(ValueError, 'frame expired'):
                M.materialize(packet, ident, None, (self.g + after + 1) * 1000, None)
        self.materials['steps']['01A']['admission_possession_hex'] = \
            self.materials['steps']['01B']['certificate_hex']
        with self.assertRaises(ValueError):
            M.build(self.root, self.plan, self.materials)

    def test_not_yet_active_and_well_formed_shifted_proof_window_refuse(self):
        packet = M.build(self.root, self.plan, self.materials)
        for ident, before, _ in M.WINDOWS:
            with self.subTest(ident=ident), self.assertRaisesRegex(ValueError, 'frame expired or not yet active'):
                M.materialize(packet, ident, None, (self.g + before) * 1000 - 1, lambda _: True)
        begin, end = (self.g + 281) * 1000, (self.g + 877) * 1000
        message = M.records.frame(b'SYNTHETIC-FIXTURE', begin.to_bytes(8, 'big'),
                                  end.to_bytes(8, 'big'))
        shifted = M.records.frame(message, b'positions', b'public-signature-placeholder').hex()
        self.materials['steps']['01A']['admission_possession_hex'] = shifted
        self.materials['steps']['01A']['independent_possession_hex'] = shifted
        with self.assertRaisesRegex(ValueError, 'differs from entry-340 window'):
            M.build(self.root, self.plan, self.materials)

    def test_missing_or_unverified_predecessor_proof_refuses(self):
        packet = M.build(self.root, self.plan, self.materials)
        now = (self.g + 824) * 1000
        with self.assertRaisesRegex(ValueError, 'predecessor proof missing'):
            M.materialize(packet, '01B', None, now, lambda _: True)
        proof = {'step': '01A', 'status': 'final', 'manifest_sha256': packet['manifest_sha256'],
                 'tx_hash': 'a' * 64, 'block_hash': 'b' * 64, 'root_hash': 'c' * 64,
                 'value_hex': 'd' * 64}
        with self.assertRaisesRegex(ValueError, 'predecessor proof missing'):
            M.materialize(packet, '01B', proof, now, lambda _: False)
        body = M.materialize(packet, '01B', proof, now, lambda _: True)
        self.assertNotIn('signature', body)

    def test_each_predecessor_identity_and_01a_absence_refuse(self):
        packet = M.build(self.root, self.plan, self.materials)
        proof = {'step': '01A', 'status': 'final', 'manifest_sha256': packet['manifest_sha256'],
                 'tx_hash': 'a' * 64, 'block_hash': 'b' * 64,
                 'root_hash': 'c' * 64, 'value_hex': 'd' * 64}
        for field, value in (('status', 'pending'), ('manifest_sha256', 'f' * 64),
                             ('step', '01C')):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'verified final predecessor proof missing'):
                M.materialize(packet, '01B', {**proof, field: value},
                              (self.g + 824) * 1000, lambda _: True)
        with self.assertRaisesRegex(ValueError, '01A has no predecessor proof'):
            M.materialize(packet, '01A', proof, (self.g + 285) * 1000, lambda _: True)

    def test_live_final_predecessor_recheck_before_unsigned_body(self):
        packet = M.build(self.root, self.plan, self.materials)
        io = SimpleNamespace(assembly=self.root)
        captured = test_y01_soak_capture.Capture.final_capture(self)
        captured['receipt']['transaction']['status'] = 'success'
        block_info = {'nonce': 12, 'hash': 'd' * 64, 'rootHash': 'e' * 64}
        captured['native_record'] = {'key': 'ab' * 32, 'value': 'cd' * 32,
                                     'observer': 'observer3', 'proof_verified': True,
                                     'block_info': block_info}
        captured['decoded_record'] = {'verified': True,
                                      'record': {'version_id': 'ef' * 32}}
        read = dict(captured['native_record'])
        now = (self.g + 824) * 1000
        with mock.patch.object(M.op01, 'native_record_key', return_value=read) as verify, \
             mock.patch.object(M.records, 'decode_01a', return_value=captured['decoded_record']) as decode:
            body = M.materialize_live(packet, '01B', now, io, self.manifest,
                                      captured, self.root / 'out')
            verify.assert_called_once()
            decode.assert_called_once()
        self.assertNotIn('signature', body)
        self.assertIn('ef' * 32, __import__('base64').b64decode(body['data']).decode())
        with mock.patch.object(M.op01, 'native_record_key', return_value={**read,
                              'block_info': {**block_info, 'rootHash': 'f' * 64}}):
            with self.assertRaisesRegex(ValueError, 'proof or final root changed'):
                M.materialize_live(packet, '01B', now, io, self.manifest,
                                   captured, self.root / 'out')
        with mock.patch.object(M.op01, 'native_record_key', return_value=read), \
             mock.patch.object(M.records, 'decode_01a', return_value={'verified': False}):
            with self.assertRaisesRegex(ValueError, 'decoded record changed'):
                M.materialize_live(packet, '01B', now, io, self.manifest,
                                   captured, self.root / 'out')
        wrong_root = copy.deepcopy(captured)
        wrong_root['native_record']['block_info']['rootHash'] = 'f' * 64
        with mock.patch.object(M.op01, 'native_record_key', return_value=wrong_root['native_record']):
            with self.assertRaisesRegex(ValueError, 'proof or final root changed'):
                M.materialize_live(packet, '01B', now, io, self.manifest,
                                   wrong_root, self.root / 'out')
        for field, value in (('finality', False), ('receipt', 'fail')):
            wrong = copy.deepcopy(captured)
            if field == 'finality':
                wrong['finality']['canonical'] = value
            else:
                wrong['receipt']['transaction']['status'] = value
            with self.subTest(field=field), mock.patch.object(M.op01, 'native_record_key') as verify:
                with self.assertRaisesRegex(ValueError, 'final native record missing'):
                    M.materialize_live(packet, '01B', now, io, self.manifest,
                                       wrong, self.root / 'out')
                verify.assert_not_called()

    def test_live_missing_proof_or_wrong_manifest_refuses_before_read(self):
        packet = M.build(self.root, self.plan, self.materials)
        io = SimpleNamespace(assembly=self.root)
        now = (self.g + 824) * 1000
        with mock.patch.object(M.op01, 'native_record_key') as verify:
            with self.assertRaisesRegex(ValueError, 'final native record missing'):
                M.materialize_live(packet, '01B', now, io, self.manifest,
                                   test_y01_soak_capture.Capture.final_capture(self), self.root / 'out')
            verify.assert_not_called()
            with self.assertRaisesRegex(ValueError, 'manifest differs'):
                M.materialize_live(packet, '01B', now, io, {},
                                   test_y01_soak_capture.Capture.final_capture(self), self.root / 'out')
            verify.assert_not_called()

    def test_01a_live_materialization_binds_manifest_and_candidate_commit(self):
        packet = M.build(self.root, self.plan, self.materials)
        io = SimpleNamespace(assembly=self.root)
        now = (self.g + 285) * 1000
        with self.assertRaisesRegex(ValueError, 'live candidate manifest differs'):
            M.materialize_live(packet, '01A', now, io, {}, None, self.root / 'out')
        changed = copy.deepcopy(packet)
        changed['node_commit'] = 'f' * 40
        changed['packet_sha256'] = M.sha(M.canonical({k: v for k, v in changed.items()
                                                    if k != 'packet_sha256'}))
        with self.assertRaisesRegex(ValueError, 'live candidate manifest differs'):
            M.materialize_live(changed, '01A', now, io, self.manifest, None,
                               self.root / 'out')


if __name__ == '__main__':
    unittest.main()
