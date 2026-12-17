import importlib.util
from pathlib import Path
import unittest


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('sp218_observations', HERE / 'lifecycle/sp218_observations.py')
obs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(obs)


class FeatureActivationTest(unittest.TestCase):
    def test_selected_native_epoch_round_and_enforcement_are_parsed_per_arm(self):
        base = {'enableEpochs.toml': '[EnableEpochs]\nSupernovaEnableEpoch = 2\n',
                'enableRounds.toml': '[RoundActivations.SupernovaEnableRound]\nRound = "40"\n'}
        self.assertEqual(obs.feature_config(base, False, 'enabled'),
                         {'arm': 'reference', 'epoch': 2, 'round': 40, 'enforcement': None})
        for mode, epoch in [('enabled', 2), ('disabled', 1000000)]:
            selected = dict(base, **{'drwa.toml':
                f'DRWAEnforcementEnableEpoch = {epoch}\n'
                '[DRWASyntheticLifecycle]\nClassifiedSyntheticQualification = true\n'})
            self.assertEqual(obs.feature_config(selected, True, mode)['enforcement'], epoch)
            with self.assertRaisesRegex(obs.ObservationFailure, 'enforcement'):
                obs.feature_config(selected, True, 'disabled' if mode == 'enabled' else 'enabled')
        with self.assertRaisesRegex(obs.ObservationFailure, 'coordinate'):
            obs.feature_config(dict(base, **{'enableRounds.toml':
                '[RoundActivations.SupernovaEnableRound]\nRound = "41"\n'}), False, 'enabled')

    def test_independent_final_coordinate_projection_refuses_early_or_changed_state(self):
        h = 'a' * 64
        shards = (0, 1, 2, 4294967295)
        points = [{'shard': shard,
                   'status': {'erd_shard_id': shard, 'erd_highest_final_nonce': 10},
                   'block': {'shard': shard, 'nonce': 10, 'round': 40, 'epoch': 2,
                             'status': 'on-chain', 'hash': h, 'stateRootHash': h}}
                  for shard in shards]
        selected = {'arm': 'candidate', 'epoch': 2, 'round': 40, 'enforcement': 2}
        self.assertTrue(obs.check_feature_points('enabled', selected, points))
        early = [dict(p, block=dict(p['block'])) for p in points]
        early[2]['block']['round'] = 39
        self.assertFalse(obs.check_feature_points('enabled', selected, early))
        disabled = dict(selected, enforcement=1000000)
        self.assertTrue(obs.check_feature_points('disabled', disabled, points))
        late = [dict(p, block=dict(p['block'])) for p in points]
        late[0]['block']['epoch'] = 1000000
        with self.assertRaisesRegex(obs.ObservationFailure, 'disabled'):
            obs.check_feature_points('disabled', disabled, late)
        with self.assertRaisesRegex(obs.ObservationFailure, 'coordinate'):
            obs.check_feature_points('enabled', selected,
                                     [dict(p, status=dict(p['status'], erd_highest_final_nonce=9))
                                      for p in points])


if __name__ == '__main__':
    unittest.main()
