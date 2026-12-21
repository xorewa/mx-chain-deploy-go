import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

import test_p7_op01_runner

spec = importlib.util.spec_from_file_location('y01_first_plan_tested',
    Path(__file__).with_name('y01_soak_first_plan.py'))
M = importlib.util.module_from_spec(spec)
spec.loader.exec_module(M)


class FirstPlan(unittest.TestCase):
    def setUp(self):
        self.base = test_p7_op01_runner.plan()
        self.materials = {'schema': 'y01-soak-public-frame-material-v1', 'steps': {}}
        self.selected = {'node_commit': 'a' * 40, 'domain_hex': 'aa' * 32,
                         'genesis_meta_hash': 'b' * 64, 'genesis_shard_hash': 'c' * 64,
                         'genesis_start': 1000}
        self.args = {row['id']: ['aa'] * len(row['arguments']) for row in self.base['steps']}
        self.steps = [{'id': row['id'], 'operation': row['call'],
                       'signer_index': row['signer_index'], 'value': row['value'],
                       'gas_limit': row['gas_limit'], 'gas_price': row['gas_price']}
                      for row in self.base['steps']]

    def build(self):
        with mock.patch.object(M.frames, 'public_arguments', return_value=self.args), \
             mock.patch.object(M.op01, 'proof_windows_unix',
                 return_value={ident: (1000 + low, 1000 + high)
                               for ident, low, high in M.frames.WINDOWS}):
            return M.build(self.base, self.materials, {}, b'g6', b'candidate tuple',
                           self.selected, {'issuer_topup': 70}, self.steps)

    def test_rebinds_only_candidate_fields_and_preserves_base(self):
        result = self.build()
        self.assertEqual(result['node_commit'], self.selected['node_commit'])
        self.assertEqual(result['node_tuple_sha256'], M.frames.sha(b'candidate tuple'))
        self.assertEqual(result['breg_selection']['genesis_meta_hash'], 'b' * 64)
        self.assertEqual(result['steps'][1]['arguments'][2],
                         self.base['steps'][1]['arguments'][2])
        self.assertEqual(self.base['steps'][1]['oracle'][3]['expected'], 980)
        self.assertEqual(result['steps'][1]['oracle'][3]['expected'], 1050)
        self.assertEqual(result['steps'][0]['oracle'], self.base['steps'][0]['oracle'])

    def test_wrong_signer_budget_or_missing_balance_oracle_refuses(self):
        self.steps[1]['signer_index'] = 2
        with self.assertRaisesRegex(ValueError, 'signer/value/budget'):
            self.build()
        self.steps[1]['signer_index'] = 1
        self.base['steps'][1]['oracle'] = [x for x in self.base['steps'][1]['oracle']
                                         if x['id'] != 'payer-balance']
        with self.assertRaisesRegex(ValueError, 'balance oracle incomplete'):
            self.build()

    def test_wrong_signed_window_refuses(self):
        with mock.patch.object(M.frames, 'public_arguments', return_value=self.args), \
             mock.patch.object(M.op01, 'proof_windows_unix',
                 return_value={ident: (1000, 1001) for ident, _, _ in M.frames.WINDOWS}):
            with self.assertRaisesRegex(ValueError, 'signed windows differ'):
                M.build(self.base, self.materials, {}, b'g6', b'tuple', self.selected,
                        {'issuer_topup': 70}, self.steps)


if __name__ == '__main__':
    unittest.main()
