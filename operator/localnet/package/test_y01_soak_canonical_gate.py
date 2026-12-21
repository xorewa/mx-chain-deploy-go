"""SYNTHETIC-FIXTURE gate tests; no Node command or localnet is launched."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

import test_y01_soak_postframes as frames

spec = importlib.util.spec_from_file_location('y01_gate', Path(__file__).with_name('y01_soak_canonical_gate.py'))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class CanonicalGate(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.package = Path(self.temp.name) / 'package'
        self.package.mkdir()
        self.command = self.package / 'soak/drwasoakcanonicalverify'
        self.command.parent.mkdir(parents=True)
        self.command.write_bytes(b'SYNTHETIC-FIXTURE-COMMAND')
        self.command.chmod(0o700)
        self.manifest = {'package_root': str(self.package), 'members': {},
                         'node': {'commit': 'a' * 40},
                         'frozen_operator': {'canonical_deploy_commit': 'b' * 40},
                         'soak_canonical': {'scope': 'entry329-installed-v1',
                                            'chain_id': 'local-testnet',
                                            'support': {'ProcessorV1': False, 'RelayedV3': True,
                                                        'RegisterMetaESDTPath': False},
                                            'byte_limit': 100000,
                                            'trie_depth': 5,
                                            'command_sha256': hashlib.sha256(self.command.read_bytes()).hexdigest(),
                                            'tool_source_commit': 'd' * 40,
                                            'op01_manifest_sha256': 'c' * 64,
                                            'config_members': {}}}
        self.manifest['members']['soak/drwasoakcanonicalverify'] = {
            'sha256': hashlib.sha256(self.command.read_bytes()).hexdigest(),
            'bytes': self.command.stat().st_size}
        patcher = mock.patch.object(gate.collector, 'bind_op01',
                                    return_value={'chain_id': 'local-testnet',
                                                  'node_commit': 'a' * 40,
                                                  'deploy_commit': 'b' * 40,
                                                  'b_reg': {'SYNTHETIC-FIXTURE': True}})
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in gate.CONFIG_NAMES:
            member = 'node/config/' + name + '.toml'
            path = self.package / member
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('SYNTHETIC-FIXTURE-' + name).encode())
            self.manifest['members'][member] = {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                                                'bytes': path.stat().st_size}
            self.manifest['soak_canonical']['config_members'][name] = member
        self.witness = frames.M.records.frame(b'header', b'block', b'header-proof',
                                              b'', b'', b'account-proof', b'data-proof').hex()
        self.block = {'nonce': 12, 'hash': 'a' * 64, 'root_hash': 'b' * 64}
        self.capture = {'schema': 'y01-soak-canonical-witness-v1', 'producer_shard': 0,
                        's': {}, 'h': {'final_block': self.block},
                        'b': {}, 'parent': {}, 'meta': []}
        self.observation = {'kind': 'member', 'shard': 0, 'final_block': self.block,
                            'witness_spec': {'SYNTHETIC-FIXTURE': True}}

    def callback(self, returncode=0, witness=None, status='accept'):
        result = types.SimpleNamespace(returncode=returncode,
                                       stdout=json.dumps({'status': status,
                                                          'witness_hex': witness or self.witness}))
        with mock.patch.object(gate.collector, 'collect', return_value=self.capture), \
             mock.patch.object(gate.collector, 'collect_rosters',
                               return_value={'rosters': {'6': {'0': ['aa'], '4294967295': ['bb']}}}), \
             mock.patch.object(gate.collector, 'assert_stable_final'), \
             mock.patch.object(gate.subprocess, 'run', return_value=result) as run:
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda prior: prior.get('step') in ('01D', 'C0'),
                                          self.package, self.package)
            accepted = callback(self.observation)
        return accepted, run

    def test_accepted_witness_is_exact_command_output(self):
        accepted, run = self.callback()
        self.assertTrue(accepted)
        self.assertEqual(self.observation['witness_hex'], self.witness)
        self.assertEqual(run.call_count, 1)
        self.assertIn('-sha256', run.call_args.args[0])

    def test_command_refusal_and_changed_witness_stop(self):
        with self.assertRaisesRegex(ValueError, 'Node canonical verifier refused'):
            self.callback(returncode=1)
        self.observation['witness_hex'] = '00'
        with self.assertRaisesRegex(ValueError, 'supplied witness differs'):
            self.callback()
        self.observation.pop('witness_hex')
        with self.assertRaisesRegex(ValueError, 'Node canonical verifier verdict differs'):
            self.callback(status='refuse')

    def test_operation_coordinate_and_post_verdict_move_refuse(self):
        for key, value in (('shard', 2), ('final_block',
                            {'nonce': 12, 'hash': 'f' * 64, 'root_hash': 'b' * 64})):
            original = self.observation[key]
            self.observation[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError,
                    'operation/final block differs'):
                self.callback()
            self.observation[key] = original
        verdict = types.SimpleNamespace(returncode=0,
            stdout=json.dumps({'status': 'accept', 'witness_hex': self.witness}))
        with mock.patch.object(gate.collector, 'collect', return_value=self.capture), \
             mock.patch.object(gate.collector, 'collect_rosters', return_value={'rosters': {}}), \
             mock.patch.object(gate.collector, 'assert_stable_final',
                 side_effect=[None, ValueError('final block moved after verdict')]) as stable, \
             mock.patch.object(gate.subprocess, 'run', return_value=verdict):
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda _: True, self.package, self.package)
            with self.assertRaisesRegex(ValueError, 'final block moved after verdict'):
                callback(self.observation)
            self.assertEqual(stable.call_count, 2)
            self.assertNotIn('witness_hex', self.observation)

    def test_profile_scope_support_binary_member_and_unknown_kind_refuse(self):
        profile = self.manifest['soak_canonical']
        for field, value in (('scope', 'holder-full-v1'),
                             ('support', {'ProcessorV1': True, 'RelayedV3': True,
                                          'RegisterMetaESDTPath': False})):
            old = profile[field]
            profile[field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError,
                    'sealed verifier profile absent'):
                self.callback()
            profile[field] = old
        member = self.manifest['members'].pop('soak/drwasoakcanonicalverify')
        with self.assertRaisesRegex(ValueError, 'tag-only verifier is not a frozen package member'):
            self.callback()
        self.manifest['members']['soak/drwasoakcanonicalverify'] = member
        with mock.patch.object(gate.collector, 'collect') as collect:
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda _: True, self.package, self.package)
            self.assertFalse(callback({'kind': 'unknown', 'shard': 0}))
            collect.assert_not_called()

    def test_sealed_binary_config_and_roster_required(self):
        self.command.write_bytes(b'changed')
        self.manifest['members']['soak/drwasoakcanonicalverify']['bytes'] = self.command.stat().st_size
        with self.assertRaisesRegex(ValueError, 'binary differs'):
            self.callback()
        self.manifest['soak_canonical']['command_sha256'] = hashlib.sha256(self.command.read_bytes()).hexdigest()
        self.manifest['members']['soak/drwasoakcanonicalverify']['sha256'] = self.manifest['soak_canonical']['command_sha256']
        member = self.manifest['soak_canonical']['config_members']['main']
        (self.package / member).write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'config member differs'):
            self.callback()

    def test_missing_roster_refuses_before_command(self):
        with mock.patch.object(gate.collector, 'collect', return_value=self.capture), \
             mock.patch.object(gate.collector, 'collect_rosters', side_effect=ValueError('roster absent')), \
             mock.patch.object(gate.subprocess, 'run') as run:
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda _: True, self.package, self.package)
            with self.assertRaisesRegex(ValueError, 'roster absent'):
                callback(self.observation)
            run.assert_not_called()

    def test_refused_predecessor_and_activation_never_reach_node_command(self):
        with mock.patch.object(gate.collector, 'collect') as collect, \
             mock.patch.object(gate.subprocess, 'run') as run:
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda _: False, self.package, self.package)
            self.assertFalse(callback({'step': '01D', 'kind': 'predecessor'}))
            self.assertFalse(callback({'kind': 'activation-certificates'}))
            collect.assert_not_called()
            run.assert_not_called()

    def test_final_block_moved_after_roster_refuses_before_command(self):
        self.capture.update(s={}, b={}, parent={}, meta=[])
        with mock.patch.object(gate.collector, 'collect', return_value=self.capture), \
             mock.patch.object(gate.collector, 'collect_rosters', return_value={'rosters': {}}), \
             mock.patch.object(gate.collector, 'assert_stable_final',
                               side_effect=ValueError('final block moved')), \
             mock.patch.object(gate.subprocess, 'run') as run:
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda _: True, self.package, self.package)
            with self.assertRaisesRegex(ValueError, 'final block moved'):
                callback(self.observation)
            run.assert_not_called()

    def test_a2_handoff_must_match_frozen_candidate(self):
        with mock.patch.object(gate.collector, 'bind_op01', return_value={
                'chain_id': 'foreign', 'node_commit': 'a' * 40,
                'deploy_commit': 'b' * 40, 'b_reg': {}}):
            with self.assertRaisesRegex(ValueError, 'A2 sealed OP01 handoff differs'):
                gate.make_verifier(self.manifest, self.package, self.command,
                                   lambda _: True, self.package, self.package)

    def test_materialize_uses_pinned_node_callback_before_body(self):
        fixture = frames.PostFrames('test_canonical_witness_and_readiness_bodies')
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        evidence = fixture.evidence('C0')
        evidence['proofs'] = [fixture.proof('member', 0), fixture.proof('marker', 0)]
        for proof in evidence['proofs']:
            proof['witness_spec'] = {'SYNTHETIC-FIXTURE': True}
        self.capture['h']['final_block'] = fixture.block
        verdict = types.SimpleNamespace(returncode=0,
                                        stdout=json.dumps({'status': 'accept',
                                                           'witness_hex': fixture.witness}))
        with mock.patch.object(gate.collector, 'collect', return_value=self.capture), \
             mock.patch.object(gate.collector, 'collect_rosters',
                               return_value={'rosters': {'6': {'0': ['aa'], '4294967295': ['bb']}}}), \
             mock.patch.object(gate.collector, 'assert_stable_final'), \
             mock.patch.object(gate.subprocess, 'run', return_value=verdict) as run:
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda prior: prior.get('step') in ('01D', 'C0'),
                                          self.package, self.package)
            body = frames.M.materialize(fixture.packet, 'C0', evidence,
                                        (fixture.g + 4500) * 1000, callback)
            self.assertEqual(run.call_count, 2)
            self.assertIn(fixture.witness, __import__('base64').b64decode(body['data']).decode())
            run.return_value.returncode = 1
            with self.assertRaisesRegex(ValueError, 'Node canonical verifier refused'):
                frames.M.materialize(fixture.packet, 'C0', evidence,
                                     (fixture.g + 4500) * 1000, callback)
            refused_prior = gate.make_verifier(self.manifest, self.package, self.command,
                                               lambda _: False, self.package, self.package)
            with self.assertRaisesRegex(ValueError, 'verified final predecessor missing'):
                frames.M.materialize(fixture.packet, 'C0', evidence,
                                     (fixture.g + 4500) * 1000, refused_prior)

    def test_refused_verdict_and_changed_operation_refuse(self):
        verdict = types.SimpleNamespace(returncode=0, stdout=json.dumps({'status': 'refuse', 'witness_hex': self.witness}))
        with mock.patch.object(gate.collector, 'collect', return_value=self.capture), \
             mock.patch.object(gate.collector, 'collect_rosters', return_value={'rosters': {}}), \
             mock.patch.object(gate.collector, 'assert_stable_final'), \
             mock.patch.object(gate.subprocess, 'run', return_value=verdict):
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda _: True, self.package, self.package)
            with self.assertRaisesRegex(ValueError, 'verdict differs'):
                callback(self.observation)
        self.observation['shard'] = 1
        with mock.patch.object(gate.collector, 'collect', return_value=self.capture), \
             mock.patch.object(gate.collector, 'collect_rosters') as rosters:
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda _: True, self.package, self.package)
            with self.assertRaisesRegex(ValueError, 'operation/final block differs'):
                callback(self.observation)
            rosters.assert_not_called()

    def test_post_verdict_final_coordinate_must_stay_stable(self):
        verdict = types.SimpleNamespace(returncode=0, stdout=json.dumps({'status': 'accept', 'witness_hex': self.witness}))
        with mock.patch.object(gate.collector, 'collect', return_value=self.capture), \
             mock.patch.object(gate.collector, 'collect_rosters', return_value={'rosters': {}}), \
             mock.patch.object(gate.collector, 'assert_stable_final', side_effect=[None, ValueError('final moved')]), \
             mock.patch.object(gate.subprocess, 'run', return_value=verdict):
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          lambda _: True, self.package, self.package)
            with self.assertRaisesRegex(ValueError, 'final moved'):
                callback(self.observation)
            self.assertNotIn('witness_hex', self.observation)

    def test_frozen_verifier_member_and_profile_required(self):
        self.manifest['members'].pop('soak/drwasoakcanonicalverify')
        with self.assertRaisesRegex(ValueError, 'not a frozen package member'):
            self.callback()
        self.manifest['members']['soak/drwasoakcanonicalverify'] = {
            'sha256': hashlib.sha256(self.command.read_bytes()).hexdigest(), 'bytes': self.command.stat().st_size}
        for field, value in (('support', {'ProcessorV1': True, 'RelayedV3': True,
                                         'RegisterMetaESDTPath': False}), ('scope', 'foreign')):
            with self.subTest(field=field):
                profile = self.manifest['soak_canonical']
                original = profile[field]
                profile[field] = value
                with self.assertRaisesRegex(ValueError, 'sealed verifier profile absent'):
                    self.callback()
                profile[field] = original

    def test_predecessor_callback_and_unknown_kind_are_distinct(self):
        prior = mock.Mock(return_value=False)
        with mock.patch.object(gate.collector, 'collect') as collect:
            callback = gate.make_verifier(self.manifest, self.package, self.command,
                                          prior, self.package, self.package)
            self.assertFalse(callback({'step': '01D', 'kind': 'member'}))
            prior.assert_called_once()
            self.assertFalse(callback({'kind': 'unknown'}))
            collect.assert_not_called()


if __name__ == '__main__':
    unittest.main()
