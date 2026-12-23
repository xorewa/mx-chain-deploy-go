import importlib.util
import copy
from pathlib import Path
import unittest

import test_y01_soak_frames

P = Path(__file__).with_name('y01_soak_postframes.py')
S = importlib.util.spec_from_file_location('y01_soak_postframes', P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)


class PostFrames(test_y01_soak_frames.CandidateFrames):
    def setUp(self):
        super().setUp()
        self.first = test_y01_soak_frames.M.build(self.root, self.plan, self.materials)
        self.bound = P.with_name('Y01_BUDGET_BOUND.json').read_bytes()
        self.packet = M.build_specs(self.first, self.plan, self.bound)
        self.token = b'TOKEN-abcdef'.hex()
        self.block = {'nonce': 12, 'hash': 'a' * 64, 'root_hash': 'b' * 64}
        self.witness = M.records.frame(b'header', b'block', b'header-proof', b'', b'',
                                       b'account-proof', b'data-proof').hex()

    def prior(self, ident):
        return {'step': ident, 'status': 'final', 'token_hex': self.token,
                'final_block': dict(self.block)}

    def proof(self, kind, shard):
        return {'kind': kind, 'shard': shard, 'final_block': dict(self.block),
                'witness_hex': self.witness}

    def evidence(self, ident):
        return {'manifest_sha256': self.packet['manifest_sha256'],
                'node_commit': self.packet['node_commit'],
                'deploy_commit': self.packet['deploy_commit'],
                'genesis_sha256': self.packet['genesis_sha256'],
                'token_hex': self.token,
                'predecessors': [self.prior(x) for x in M.predecessors(ident)],
                'proofs': []}

    def test_all_post_steps_have_candidate_bound_specs(self):
        self.assertEqual(len(self.packet['specs']), 15)
        self.assertEqual(self.packet['specs']['C0']['not_before_ms'], (self.g + 4411) * 1000)
        self.assertEqual(self.packet['entry340_01d']['not_after_ms'], (self.g + 2516) * 1000)
        for ident in self.packet['specs']:
            self.assertEqual(self.packet['specs'][ident]['sender'], M.first.op01.ADDR[1])
            selected = next(x for x in self.plan['steps'] if x['id'] == ident)
            self.assertEqual((self.packet['specs'][ident]['gas_price'],
                              self.packet['specs'][ident]['gas_limit']),
                             (selected['gas_price'], selected['gas_limit']))

    def test_changed_budget_or_frozen_tuple_refuses_spec_build(self):
        with self.assertRaisesRegex(ValueError, 'BUDGET_BOUND seal'):
            M.build_specs(self.first, self.plan, self.bound + b' ')
        self.plan['deploy_commit'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'frozen tuple differs'):
            M.build_specs(self.first, self.plan, self.bound)

    def test_node_pin_budget_and_01d_anchor_refuse_spec_build(self):
        original = self.plan['node_commit']
        self.plan['node_commit'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'frozen tuple differs'):
            M.build_specs(self.first, self.plan, self.bound)
        self.plan['node_commit'] = original
        row = self.plan['steps'][4]
        row['gas_limit'] -= 1
        with self.assertRaisesRegex(ValueError, 'post-01D plan differs|config maximum budget unbound'):
            M.build_specs(self.first, self.plan, self.bound)
        row['gas_limit'] += 1
        first = copy.deepcopy(self.first)
        first['frame_specs']['01D']['not_before_ms'] += 1000
        first['packet_sha256'] = M.sha(M.canonical({k: v for k, v in first.items()
                                                 if k != 'packet_sha256'}))
        with self.assertRaisesRegex(ValueError, 'entry-340 01D anchor differs'):
            M.build_specs(first, self.plan, self.bound)

    def test_all_fifteen_materialize_only_with_final_evidence(self):
        now = (self.g + 4500) * 1000
        cert = M.records.frame(b'id', b'hash', b'version',
                               (now - 1000).to_bytes(8, 'big'),
                               (now + 1000).to_bytes(8, 'big'), b'positions', b'signatures')
        for ident in self.packet['specs']:
            with self.subTest(ident=ident):
                evidence = self.evidence(ident)
                if ident.startswith('C'):
                    shard = int(ident[1])
                    evidence['proofs'] = [self.proof('member', shard), self.proof('marker', shard)]
                elif ident.startswith('R2-'):
                    shard = int(ident.split('-')[2])
                    evidence['effect_ids'] = ['11' * 32, '22' * 32]
                    evidence['proofs'] = [self.proof('admin-leg', shard)]
                elif ident.startswith('R4-'):
                    shard = int(ident.split('-')[1])
                    evidence['proofs'] = [self.proof('phase-ack', shard),
                                          self.proof('phase-state', shard)]
                    for proof in evidence['proofs']:
                        proof['executed_header_hash'] = '33' * 32
                    evidence['phase_presentation'] = {
                        'executed_header_hash': '33' * 32,
                        'extra_hex': ['44' * 32, '00',
                                      M.records.frame(b'a', b'b', b'c', b'd').hex(),
                                      '55' * 32]}
                elif ident == 'M1':
                    evidence['genesis_ceb_hex'] = '11' * 32
                    evidence['materials_hex'] = M.records.frame(b'SYNTHETIC-FIXTURE').hex()
                    evidence['certificates_hex'] = M.records.frame(cert, cert, cert).hex()
                body = M.materialize(self.packet, ident, evidence, now, lambda _: True)
                self.assertNotIn('signature', body)
                self.assertTrue(body['data'])
                selected = self.packet['specs'][ident]
                self.assertEqual((body['gasPrice'], body['gasLimit']),
                                 (selected['gas_price'], selected['gas_limit']))

    def test_canonical_witness_and_readiness_bodies(self):
        evidence = self.evidence('C0')
        evidence['proofs'] = [self.proof('member', 0), self.proof('marker', 0)]
        body = M.materialize(self.packet, 'C0', evidence, (self.g + 4500) * 1000,
                             lambda _: True)
        self.assertNotIn('signature', body)
        self.assertIn(self.witness, __import__('base64').b64decode(body['data']).decode())
        for ident in ('R1', 'R3'):
            body = M.materialize(self.packet, ident, self.evidence(ident),
                                 (self.g + 4500) * 1000, lambda _: True)
            self.assertNotIn('signature', body)

    def test_effect_and_phase_argument_shapes(self):
        evidence = self.evidence('R2-0-0')
        evidence['effect_ids'] = ['11' * 32, '22' * 32]
        evidence['proofs'] = [self.proof('admin-leg', 0)]
        body = M.materialize(self.packet, 'R2-0-0', evidence,
                             (self.g + 4500) * 1000, lambda _: True)
        self.assertIn('11' * 32, __import__('base64').b64decode(body['data']).decode())
        evidence = self.evidence('R4-1')
        evidence['proofs'] = [self.proof('phase-ack', 1), self.proof('phase-state', 1)]
        for proof in evidence['proofs']:
            proof['executed_header_hash'] = '33' * 32
        evidence['phase_presentation'] = {'executed_header_hash': '33' * 32,
                                          'extra_hex': ['44' * 32, '00',
                                                        M.records.frame(b'a', b'b', b'c', b'd').hex(),
                                                        '55' * 32]}
        body = M.materialize(self.packet, 'R4-1', evidence,
                             (self.g + 4500) * 1000, lambda _: True)
        self.assertIn(b'TYPE_PROFILE_READINESS'.hex(),
                      __import__('base64').b64decode(body['data']).decode())

    def test_activation_certificate_windows_and_refusal(self):
        now = (self.g + 4500) * 1000
        evidence = self.evidence('M1')
        evidence['genesis_ceb_hex'] = '11' * 32
        evidence['materials_hex'] = M.records.frame(b'SYNTHETIC-FIXTURE').hex()
        cert = M.records.frame(b'id', b'hash', b'version',
                               (now - 1000).to_bytes(8, 'big'),
                               (now + 1000).to_bytes(8, 'big'), b'positions', b'signatures')
        evidence['certificates_hex'] = M.records.frame(cert, cert, cert).hex()
        self.assertNotIn('signature', M.materialize(self.packet, 'M1', evidence, now,
                                                   lambda _: True))
        with self.assertRaisesRegex(ValueError, 'certificates refused'):
            M.materialize(self.packet, 'M1', evidence, now + 1001, lambda _: True)
        long = M.records.frame(b'id', b'hash', b'version',
                               (now - 500000).to_bytes(8, 'big'),
                               (now + 200000).to_bytes(8, 'big'), b'positions', b'signatures')
        evidence['certificates_hex'] = M.records.frame(long, long, long).hex()
        with self.assertRaisesRegex(ValueError, 'certificates refused or expired'):
            M.materialize(self.packet, 'M1', evidence, now, lambda _: True)

    def test_activation_data_is_the_four_argument_call_in_order(self):
        # Owner entry 349: the experimental call is
        # DRWAActivateProgram(token_id, genesis_ceb, certificates, materials_frame),
        # superseding the three-argument form. The original's data carries
        # exactly these four arguments in this order, and the operation
        # binding checked against the final predecessor records is given the
        # same four.
        now = (self.g + 4500) * 1000
        evidence = self.evidence('M1')
        genesis = '11' * 32
        materials = M.records.frame(b'SYNTHETIC-FIXTURE', b'SECOND-MATERIAL').hex()
        cert = M.records.frame(b'id', b'hash', b'version',
                               (now - 1000).to_bytes(8, 'big'),
                               (now + 1000).to_bytes(8, 'big'), b'positions', b'signatures')
        certificates = M.records.frame(cert, cert, cert).hex()
        evidence.update({'genesis_ceb_hex': genesis, 'materials_hex': materials,
                         'certificates_hex': certificates})
        asked = []
        body = M.materialize(self.packet, 'M1', evidence, now,
                             lambda claim: asked.append(claim) or True)
        function, *arguments = __import__('base64').b64decode(body['data']).decode().split('@')
        self.assertEqual(function, 'DRWAActivateProgram')
        self.assertEqual(arguments, [self.token, genesis, certificates, materials])
        bindings = [claim for claim in asked if claim.get('kind') == 'operation-binding']
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]['arguments_hex'], arguments)
        checked = [claim for claim in asked if claim.get('kind') == 'activation-certificates']
        self.assertEqual(len(checked), 1)
        self.assertEqual(checked[0]['materials_hex'], materials)
        self.assertEqual(checked[0]['genesis_ceb_hex'], genesis)
        self.assertEqual(checked[0]['certificates_hex'], certificates)

    def test_wrong_tuple_expiry_and_missing_predecessor_refuse(self):
        evidence = self.evidence('R1')
        evidence['node_commit'] = 'f' * 40
        with self.assertRaisesRegex(ValueError, 'predecessor proof missing'):
            M.materialize(self.packet, 'R1', evidence, (self.g + 4500) * 1000,
                          lambda _: True)
        evidence['node_commit'] = self.packet['node_commit']
        evidence['predecessors'].pop()
        with self.assertRaisesRegex(ValueError, 'predecessor proof missing'):
            M.materialize(self.packet, 'R1', evidence, (self.g + 4500) * 1000,
                          lambda _: True)
        with self.assertRaisesRegex(ValueError, 'post-expiry frame not active'):
            M.materialize(self.packet, 'R1', evidence, (self.g + 4410) * 1000,
                          lambda _: True)

    def test_non_record_extra_predecessor_has_controlled_census_refusal(self):
        evidence = self.evidence('R1')
        evidence['predecessors'].append(None)
        with self.assertRaisesRegex(ValueError, 'post-01D predecessor proof missing'):
            M.materialize(self.packet, 'R1', evidence, (self.g + 4500) * 1000,
                          lambda _: True)

    def test_after_runtime_and_each_frozen_evidence_pin_refuse(self):
        good = self.evidence('R1')
        after = self.packet['specs']['R1']['not_after_ms'] + 1
        with self.assertRaisesRegex(ValueError, 'post-expiry frame not active'):
            M.materialize(self.packet, 'R1', good, after, lambda _: True)
        for field, value in (('manifest_sha256', 'f' * 64),
                             ('deploy_commit', 'f' * 40),
                             ('genesis_sha256', 'f' * 64)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'post-01D predecessor proof missing'):
                M.materialize(self.packet, 'R1', {**good, field: value},
                              (self.g + 4500) * 1000, lambda _: True)
        wrong_order = copy.deepcopy(good)
        wrong_order['predecessors'][1], wrong_order['predecessors'][2] = (
            wrong_order['predecessors'][2], wrong_order['predecessors'][1])
        with self.assertRaisesRegex(ValueError, 'post-01D predecessor proof missing'):
            M.materialize(self.packet, 'R1', wrong_order, (self.g + 4500) * 1000,
                          lambda _: True)

    def test_prior_status_token_and_witness_shard_refuse(self):
        good = self.evidence('C0')
        good['proofs'] = [self.proof('member', 0), self.proof('marker', 0)]
        now = (self.g + 4500) * 1000
        for field, value in (('status', 'pending'), ('token_hex', b'OTHER-abcdef'.hex())):
            wrong = copy.deepcopy(good)
            wrong['predecessors'][0][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, 'verified final predecessor missing'):
                M.materialize(self.packet, 'C0', wrong, now, lambda _: True)
        wrong = copy.deepcopy(good)
        wrong['proofs'][0]['shard'] = 2
        with self.assertRaisesRegex(ValueError, 'canonical final witness missing or refused'):
            M.materialize(self.packet, 'C0', wrong, now, lambda _: True)

    def test_phase_executed_header_and_zero_marker_refuse(self):
        evidence = self.evidence('R4-1')
        evidence['proofs'] = [self.proof('phase-ack', 1), self.proof('phase-state', 1)]
        for proof in evidence['proofs']:
            proof['executed_header_hash'] = '33' * 32
        evidence['phase_presentation'] = {
            'executed_header_hash': '33' * 32,
            'extra_hex': ['44' * 32, '00',
                          M.records.frame(b'a', b'b', b'c', b'd').hex(), '55' * 32]}
        now = (self.g + 4500) * 1000
        wrong = copy.deepcopy(evidence)
        wrong['proofs'][1]['executed_header_hash'] = '66' * 32
        with self.assertRaisesRegex(ValueError, 'phase proof final header differs'):
            M.materialize(self.packet, 'R4-1', wrong, now, lambda _: True)
        wrong = copy.deepcopy(evidence)
        wrong['phase_presentation']['extra_hex'][1] = '01'
        with self.assertRaisesRegex(ValueError, 'phase zero marker differs'):
            M.materialize(self.packet, 'R4-1', wrong, now, lambda _: True)

    def test_refused_final_witness_and_mismatched_headers(self):
        evidence = self.evidence('C0')
        evidence['proofs'] = [self.proof('member', 0), self.proof('marker', 0)]
        now = (self.g + 4500) * 1000
        with self.assertRaisesRegex(ValueError, 'verified final predecessor'):
            M.materialize(self.packet, 'C0', evidence, now, lambda _: False)
        evidence['proofs'][1]['final_block']['hash'] = 'c' * 64
        with self.assertRaisesRegex(ValueError, 'final header differs'):
            M.materialize(self.packet, 'C0', evidence, now, lambda _: True)

    def test_refused_witness_or_operation_binding_stops_materialization(self):
        evidence = self.evidence('C0')
        evidence['proofs'] = [self.proof('member', 0), self.proof('marker', 0)]
        now = (self.g + 4500) * 1000
        with self.assertRaisesRegex(ValueError, 'canonical final witness missing'):
            M.materialize(self.packet, 'C0', evidence, now,
                          lambda item: item.get('kind') != 'member')
        with self.assertRaisesRegex(ValueError, 'operation inputs differ'):
            M.materialize(self.packet, 'C0', evidence, now,
                          lambda item: item.get('kind') != 'operation-binding')
        evidence['proofs'][0]['witness_hex'] = M.records.frame(
            b'header', b'block', b'header-proof', b'', b'', b'', b'data-proof').hex()
        with self.assertRaisesRegex(ValueError, 'header/account/data proof missing'):
            M.materialize(self.packet, 'C0', evidence, now, lambda _: True)


if __name__ == '__main__':
    unittest.main()
