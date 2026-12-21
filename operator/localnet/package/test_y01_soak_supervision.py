"""SYNTHETIC-FIXTURE runner stop rules; no localnet or signing process."""
import importlib.util
from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location('y01_supervision_tested',
    Path(__file__).with_name('y01_soak_runner.py'))
M = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M)


class SupervisedAttempt(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.assembly = self.root / 'assembly'
        self.assembly.mkdir()
        self.manifest = {'schema': 'f3-sealed-localnet-manifest-v1',
                         'roles': [{'id': f'observer{i}'} for i in range(4)] +
                                  [{'id': f'validator{i}'} for i in range(4)]}
        raw = json.dumps(self.manifest).encode()
        (self.assembly / 'manifest.json').write_bytes(raw)
        self.sha = M.runtime.digest(raw)
        self.now = int(time.time())
        self.header_stamp = self.now
        self.logs = {role['id']: b'healthy public log\n' for role in self.manifest['roles']}
        self.io = M.SoakNativeIO.__new__(M.SoakNativeIO)
        self.io.assembly = self.assembly
        self.io.observe = mock.Mock(side_effect=self.observe)
        self.io.sign = mock.Mock(side_effect=self.sign)
        self.first_plan = {'steps': [{'id': name, 'poll_attempts': 1,
                                      'poll_interval_seconds': 1}
                                     for name in ('01A', '01B', '01C', '01D')]}
        self.plan = {'manifest_sha256': self.sha, 'node_commit': 'a' * 40,
                     'deploy_commit': 'b' * 40, 'genesis_sha256': 'c' * 64,
                     'steps': [{'id': ident, 'operation': call, 'signer_index': signer,
                                'value': value, 'nonce': n, 'gas_limit': 600000000,
                                'gas_price': 1000000000}
                               for n, (ident, call, signer, value) in enumerate(
                                   M.plan_module.expected_installed())]}
        tuple_fields = {k: self.plan[k] for k in
                        ('manifest_sha256', 'node_commit', 'deploy_commit', 'genesis_sha256')}
        self.first_packet = {**tuple_fields, 'tuple_sha256': 'd' * 64,
                             'frame_specs': {x: {'not_after_ms': (self.now + 10000) * 1000}
                                             for x in ('01A', '01B', '01C', '01D')}}
        self.first_plan.update(node_commit=self.plan['node_commit'],
                               node_tuple_sha256=self.first_packet['tuple_sha256'])
        self.post_packet = {**tuple_fields, 'tuple_sha256': 'd' * 64,
                            'entry340_01d': self.first_packet['frame_specs']['01D'],
                            'specs': {row['id']: {'not_after_ms': (self.now + 10000) * 1000}
                                      for row in self.plan['steps'][4:]}}
        self.send_count = 0

    def observe(self, manifest, role, route):
        if route == '/network/status':
            return {'status': {'erd_highest_final_nonce': 100}}
        if route == '/block/by-nonce/100?withTxs=true&withLogs=true':
            return {'block': {'nonce': 100, 'hash': 'f' * 64,
                              'status': 'on-chain', 'timestamp': self.header_stamp}}
        raise AssertionError('unexpected public route')

    def unsigned(self, ident):
        selected = next(x for x in self.plan['steps'] if x['id'] == ident)
        return {'nonce': selected['nonce'], 'sender': M.op01.ADDR[selected['signer_index']],
                'receiver': M.op01.ESDT_SYSTEM_CONTRACT, 'value': selected['value'],
                'gasPrice': selected['gas_price'], 'gasLimit': selected['gas_limit'],
                'data': '', 'chainID': 'local-testnet', 'version': 1}

    def sign(self, index, unsigned):
        self.send_count += 1
        return {**unsigned, 'signature': 'e' * 128}, 'f' * 64

    def first_four(self, plan, manifest, io, root, before_sign=None, after_step=None):
        earlier = {}
        for row in plan['steps']:
            unsigned = self.unsigned(row['id'])
            pre = {'nonce': unsigned['nonce'], 'balance': '999999999999999999999'}
            if before_sign:
                before_sign(row, unsigned, earlier, pre, self.root)
            io.guard_signed_original(row, {**unsigned, 'signature': 'e' * 128}, 'f' * 64)
            captured = {'prestate': pre, 'tx': unsigned}
            earlier[row['id']] = captured
            if after_step:
                after_step(row, captured, earlier)
        return earlier

    def run_attempt(self, **patches):
        path = self.root / ('attempt-' + str(len(list(self.root.glob('attempt-*')))))
        defaults = {'verify_sealed_assembly': mock.patch.object(
                        M.runtime, 'verify_sealed_assembly'),
                    'verify_full_assembly': mock.patch.object(
                        M.assembly_module, 'verify'),
                    'sealed_member': mock.patch.object(
                        M.capture, 'sealed_member', side_effect=lambda assembly, manifest, name:
                            json.dumps(self.first_plan).encode() if name == 'soak/op01-four-step.json'
                            else json.dumps(self.plan['steps'][:4]).encode()
                            if name == 'soak/first-steps.json'
                            else b'{}' if name == 'soak/first-materials.json'
                            else b'economics'),
                    'economics': mock.patch.object(
                        M.plan_module, 'effective_economics', return_value=(600000000, 1000000000)),
                    'plan': mock.patch.object(M.plan_module, 'validate', return_value=True),
                    'first_plan': mock.patch.object(M.op01, 'validate_plan', return_value=None),
                    'first_packet': mock.patch.object(M.frames, 'build',
                        return_value=self.first_packet),
                    'post_packet': mock.patch.object(M.postframes, 'build_specs',
                        return_value=self.post_packet),
                    'authority': mock.patch.object(M, 'authority', return_value=True),
                    'limits': mock.patch.object(M.SoakNativeIO, 'time_limits',
                        return_value={'lifetime_seconds': 21279,
                                      'node_end_unix': self.now + 10000}),
                    'first': mock.patch.object(M.op01, 'execute', side_effect=self.first_four),
                    'frame': mock.patch.object(M.frames, 'materialize_live',
                        side_effect=lambda packet, ident, *_: self.unsigned(ident)),
                    'payer': mock.patch.object(M, '_payer_prestate',
                        side_effect=lambda io, manifest, row, tx:
                            {'nonce': tx['nonce'], 'balance': '999999999999999999999'}),
                    'settled': mock.patch.object(M, '_settled', return_value={}),
                    'attempts': mock.patch.object(M.op01, 'attempt_journal',
                        return_value=self.root),
                    'materialize': mock.patch.object(M, 'materialize_post',
                        side_effect=lambda assembly, packet, ident, *_a, **_k:
                            (self.unsigned(ident), M.capture._issue_verified_gate(
                                self.sha, ident, self.unsigned(ident),
                                (self.now + 10000) * 1000))),
                    'capture': mock.patch.object(M.capture, 'capture_signed',
                        side_effect=lambda io, manifest, plan, ident, signed, *_a, **_k:
                            {'tx': signed, 'id': ident}),
                    'original_hash': mock.patch.object(M.capture, 'signed_original_hash',
                        return_value='f' * 64)}
        defaults.update(patches)
        with ExitStack() as stack:
            for item in defaults.values():
                stack.enter_context(item)
            return M.execute_19(self.assembly, self.plan, self.first_plan,
                self.first_packet, self.post_packet, b'authority', b'owner',
                self.io, path, lambda ident, earlier: {'step': ident},
                lambda _: True, self.assembly, self.root,
                lambda: self.logs)

    def test_synthetic_nineteen_step_dispatch(self):
        result = self.run_attempt()
        self.assertEqual(len(result), 19)
        self.assertEqual(self.send_count, 15)
        completed = next(self.root.glob('attempt-*/RESULT.json'))
        record = json.loads(completed.read_text())
        self.assertEqual(record['steps'], [row['id'] for row in self.plan['steps']])
        self.assertGreaterEqual(record['completed_at_ms'], self.now * 1000)

    def test_inherited_op01_send_gate_refuses_direct_call_without_frame(self):
        row = self.first_plan['steps'][0]
        signed = {**self.unsigned('01A'), 'signature': 'e' * 128}
        with self.assertRaisesRegex(ValueError, 'sealed frame or verified predecessor gate absent'):
            self.io.guard_signed_original(row, signed, 'f' * 64)
        self.assertEqual(self.send_count, 0)
        gate = M.capture._issue_verified_gate(self.sha, '01A', self.unsigned('01A'),
                                              (self.now + 10000) * 1000)
        self.io._verified_first_gate = gate
        with mock.patch.object(M.runtime, 'verify_sealed_assembly'), mock.patch.object(
                M.capture, 'signed_original_hash', return_value='f' * 64):
            with self.assertRaisesRegex(ValueError, 'OP01 signed hash differs before journal'):
                self.io.guard_signed_original(row, signed, 'a' * 64)
        self.assertEqual(self.send_count, 0)

    def test_direct_inherited_capture_refuses_before_any_network_request(self):
        row = self.first_plan['steps'][0]
        signed = {**self.unsigned('01A'), 'signature': 'e' * 128}
        self.io.request = mock.Mock(side_effect=AssertionError('network request reached'))
        with self.assertRaisesRegex(ValueError, 'soak send gate absent before network request'):
            M.op01.capture_step(self.io, self.manifest, row, signed, 'f' * 64,
                                {}, self.root)
        self.io.request.assert_not_called()
        body = M.runtime.digest(json.dumps(signed, sort_keys=True,
                                           separators=(',', ':')).encode())
        self.io._soak_send_ready = ('01A', 'f' * 64, body)
        self.assertTrue(self.io.guard_capture_step(row, signed, 'f' * 64))
        with self.assertRaisesRegex(ValueError, 'soak send gate absent before network request'):
            self.io.guard_capture_step(row, signed, 'f' * 64)

    def test_fault_refused_restart_and_commit_gap_stop_before_first_send(self):
        for marker in (b'DRWA fault', b'refused restart', b'the block is retried',
                       b'pending on this node', b'retry storm', b'stall', b'panic',
                       b'fatal', b'DRWA error'):
            with self.subTest(marker=marker):
                self.logs['observer1'] = marker
                with self.assertRaisesRegex(ValueError, 'fault, retry, stall or refused restart'):
                    self.run_attempt()
                self.assertEqual(self.send_count, 0)
                self.logs['observer1'] = b'healthy public log'
        self.header_stamp = self.now - 61
        with self.assertRaisesRegex(ValueError, 'commit gap'):
            self.run_attempt()
        self.assertEqual(self.send_count, 0)

    def test_natural_shuffle_soft_restart_is_supervised_until_final_recovery_check(self):
        # node/nodeRunner.go:1090 emits this line only after ShuffledOut.
        self.logs['validator1'] = b'================Shuffled out - soft restart================\n'
        self.assertEqual(len(self.run_attempt()), 19)
        self.assertEqual(self.send_count, 15)
        # The finished-run ext4_check requires positive recovery at the
        # destination for this restart before the soak can pass.

    def test_any_other_restart_and_observer_soft_restart_stop(self):
        for role, line in (('validator1', b'manual restart requested'),
                           ('validator1', b'Shuffled out - soft restart; refused restart'),
                           ('observer1', b'Shuffled out - soft restart')):
            with self.subTest(role=role, line=line):
                self.logs[role] = line
                with self.assertRaisesRegex(ValueError, 'refused restart'):
                    self.run_attempt()
                self.assertEqual(self.send_count, 0)
                self.logs[role] = b'healthy public log'

    def test_frame_or_predecessor_refusal_stops_before_signature(self):
        with self.assertRaisesRegex(ValueError, 'OP01 signed body differs'):
            self.run_attempt(frame=mock.patch.object(M.frames, 'materialize_live',
                return_value={'wrong': True}))
        self.assertEqual(self.send_count, 0)
        with self.assertRaisesRegex(ValueError, 'predecessor refused'):
            self.run_attempt(materialize=mock.patch.object(M, 'materialize_post',
                side_effect=ValueError('predecessor refused')))
        self.assertEqual(self.send_count, 0)

    def test_runtime_and_ambiguous_post_stop_without_next_signature(self):
        with self.assertRaisesRegex(ValueError, 'runtime cannot fit'):
            self.run_attempt(limits=mock.patch.object(M.SoakNativeIO, 'time_limits',
                return_value={'lifetime_seconds': 21279, 'node_end_unix': self.now + 1}))
        self.assertEqual(self.send_count, 0)
        with self.assertRaisesRegex(RuntimeError, 'ambiguous POST'):
            self.run_attempt(capture=mock.patch.object(M.capture, 'capture_signed',
                side_effect=RuntimeError('ambiguous POST')))
        self.assertEqual(self.send_count, 1)

    def test_final_block_or_settlement_discrepancy_stops_next_send(self):
        def mismatch(captured, pre, unsigned):
            if 'id' in captured:
                raise ValueError('final block mismatch')
            return {}
        with self.assertRaisesRegex(ValueError, 'final block mismatch'):
            self.run_attempt(settled=mock.patch.object(M, '_settled', side_effect=mismatch))
        self.assertEqual(self.send_count, 1)

    def test_payer_proof_and_settlement_stop_before_next_signature(self):
        with self.assertRaisesRegex(ValueError, 'payer final proof absent'):
            self.run_attempt(payer=mock.patch.object(M, '_payer_prestate',
                side_effect=ValueError('payer final proof absent')))
        self.assertEqual(self.send_count, 0)
        with self.assertRaisesRegex(ValueError, 'fee/refund discrepancy'):
            self.run_attempt(settled=mock.patch.object(M, '_settled',
                side_effect=lambda captured, *_: {} if 'id' not in captured else
                    (_ for _ in ()).throw(ValueError('fee/refund discrepancy'))))
        self.assertEqual(self.send_count, 1)

    def test_prior_journal_refuses_new_send_without_rebroadcast(self):
        (self.root / 'C0.json').write_text('{"status":"AMBIGUOUS; READ ONLY"}')
        with self.assertRaisesRegex(ValueError, 'no rebroadcast'):
            self.run_attempt()
        self.assertEqual(self.send_count, 0)

    def test_moved_final_block_after_first_send_stops_second(self):
        original = self.observe

        def moved(manifest, role, route):
            result = original(manifest, role, route)
            if self.send_count and route == '/block/by-nonce/100?withTxs=true&withLogs=true':
                result['block']['hash'] = 'e' * 64
            return result

        self.io.observe.side_effect = moved
        with self.assertRaisesRegex(ValueError, 'final block moved'):
            self.run_attempt()
        self.assertEqual(self.send_count, 1)


if __name__ == '__main__':
    unittest.main()
