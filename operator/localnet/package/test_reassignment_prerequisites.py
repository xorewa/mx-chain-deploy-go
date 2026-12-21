"""Offline package prerequisites for passive reassignment evidence."""
import copy
import contextlib
import hashlib
import io
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch
from test_package import load


class ReassignmentPrerequisitesTests(unittest.TestCase):
    @staticmethod
    def roles():
        return [
            {'id': f'validator{i}', 'argv': ['-rest-api-interface', f'127.0.0.1:{9500+i}']}
            for i in range(8)
        ] + [
            {'id': f'observer{i}', 'argv': ['-rest-api-interface', f'127.0.0.1:{10000+i}',
                                          '-destination-shard-as-observer', str(i) if i < 3 else 'metachain']}
            for i in range(4)
        ]
    def test_fixed_role_bindings_are_complete_and_unambiguous(self):
        monitor = load('monitor_reassignment_prerequisites', 'templates/monitor.py')
        roles = self.roles()
        monitor.validate_reassignment_roles(roles)
        monitor.validate_reassignment_roles(list(reversed(roles)))
        variants = {
            'missing observer': lambda r: r.pop(),
            'duplicate validator': lambda r: r.append(copy.deepcopy(r[0])),
            'unknown role': lambda r: r[0].update(id='validator8'),
            'missing endpoint': lambda r: r[0].update(argv=[]),
            'different endpoint': lambda r: r[0]['argv'].__setitem__(1, '127.0.0.1:9501'),
            'ambiguous endpoint': lambda r: r[0]['argv'].extend(r[0]['argv']),
            'different observer shard': lambda r: r[-1]['argv'].__setitem__(3, '0'),
            'missing observer shard': lambda r: r[-1]['argv'].__delitem__(slice(2,None)),
            'validator with observer shard': lambda r: r[0]['argv'].extend(['-destination-shard-as-observer','0']),
        }
        for name, mutate in variants.items():
            with self.subTest(name=name):
                bad = copy.deepcopy(roles)
                mutate(bad)
                with self.assertRaises(ValueError):
                    monitor.validate_reassignment_roles(bad)

    def test_monitor_checks_package_before_reconciling_observation(self):
        monitor = load('monitor_reassignment_consumer', 'templates/monitor.py')
        def sample(placements):
            epoch = len(calls)
            calls.append(epoch)
            placements.append(monitor.validator_placement('validator0', {
                'erd_node_type': 'validator', 'erd_is_syncing': 0,
                'erd_public_key_block_sign': 'a'*192,
                'erd_epoch_number': epoch, 'erd_shard_id': epoch,
                'erd_current_round': 10+20*epoch, 'erd_nonce': 5+20*epoch,
                'erd_highest_final_nonce': 4+20*epoch,
            }))
            return {'0': {'round': 10+20*epoch, 'nonce': 5+20*epoch}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            resolver = Path(__file__).resolve().parents[1] / 'public_manifest_paths.py'
            shutil.copyfile(resolver, root / resolver.name)
            selected = {'schema': 'f3-sealed-localnet-manifest-v1',
                        'public_path_resolver_sha256': hashlib.sha256(resolver.read_bytes()).hexdigest(),
                        'package_root': 'package'}
            for valid in (False, True):
                with self.subTest(valid=valid):
                    calls = []
                    roles = self.roles()
                    if not valid:
                        roles.pop()
                    (root/'manifest.json').write_text(json.dumps(selected | {'roles': roles}))
                    with patch.object(monitor,'__file__',str(root/'monitor.py')), \
                         patch.object(monitor,'snapshot',side_effect=sample), \
                         patch.object(monitor,'listeners',return_value=1), \
                         patch.object(monitor,'get') as get, \
                         patch.object(monitor,'report_reassignment_reconciliation',
                                      side_effect=RuntimeError('synthetic boundary reached')) as reconcile, \
                         contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaisesRegex(RuntimeError, 'synthetic boundary reached' if valid else
                                                     'sealed reassignment role bindings unavailable'):
                            monitor.main()
                    get.assert_not_called()
                    if valid:
                        reconcile.assert_called_once()
                        self.assertEqual(reconcile.call_args.args[0][0]['role'],'validator0')
                    else:
                        reconcile.assert_not_called()


if __name__ == '__main__':
    unittest.main()
