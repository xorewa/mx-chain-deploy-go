import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import uq08_entry
import uq08_restart_procedure as rp


class UQ08EntryTests(unittest.TestCase):
    def invoke(self, manifest):
        with tempfile.TemporaryDirectory() as directory:
            assembly = Path(directory)
            source = assembly / 'manifest.json'
            source.write_text(json.dumps(manifest))
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            with patch.object(uq08_entry.rp, 'main', return_value=0) as run:
                result = uq08_entry.main(['op05', str(assembly), digest, str(assembly / 'evidence')])
            return result, run

    def test_lifecycle_interface_selected_without_ordinary_runtime(self):
        result, run = self.invoke({'uq08_interface': {'scope': 'preactivation',
                                                      'ceb': 'missing-authenticated-input', 'op05_part': '1'},
                                   'sp2_13_op05_roles': [[0, 'observer'], [0, 'validator'],
                                                         [1, 'observer'], [1, 'validator']],
                                   'lifecycle_runtime_sha256': 'bound'})
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.kwargs, {'runtime_kind': 'lifecycle'})

    def test_unselected_or_mixed_runtime_refused(self):
        for manifest in ({'lifecycle_runtime_sha256': 'bound'},
                         {'uq08_interface': {'scope': 'preactivation', 'ceb': 'missing-authenticated-input',
                                             'op05_part': '1'},
                          'sp2_13_op05_roles': [[0, 'observer'], [0, 'validator'],
                                                [1, 'observer'], [1, 'validator']],
                          'lifecycle_runtime_sha256': 'bound', 'ordinary_runtime_sha256': 'mixed'},
                         {'uq08_interface': {'scope': 'preactivation', 'ceb': 'missing-authenticated-input',
                                             'op05_part': '1'}}):
            with self.subTest(manifest=manifest):
                with self.assertRaises(SystemExit):
                    self.invoke(manifest)

    def test_lifecycle_inventory_checks_members_before_procedure(self):
        with tempfile.TemporaryDirectory() as directory:
            assembly = Path(directory)
            member = assembly / 'member.txt'
            member.write_text('selected runtime bytes')
            inventory = assembly / 'lifecycle-runtime.sha256'
            inventory.write_text(hashlib.sha256(member.read_bytes()).hexdigest() + '  member.txt\n')
            manifest = assembly / 'manifest.json'
            (assembly / 'package').mkdir()
            manifest.write_text(json.dumps({'package_root': str(assembly / 'package'),
                                            'lifecycle_runtime_sha256': hashlib.sha256(inventory.read_bytes()).hexdigest()}))
            digest = hashlib.sha256(manifest.read_bytes()).hexdigest()
            called = []

            def run(*args):
                called.append(True)
                return [rp.check('runtime', True, 'selected bytes', {})]

            args = ['op05', str(assembly), digest, str(assembly / 'evidence')]
            procedures = {'op05': ('RESULT.json', 'test-v1', 'test procedure', run)}
            self.assertEqual(rp.main(args, procedures=procedures, runtime_kind='lifecycle'), 0)
            self.assertEqual(called, [True])
            member.write_text('changed bytes')
            with self.assertRaises(Exception):
                rp.main(args, procedures=procedures, runtime_kind='lifecycle')
            self.assertEqual(called, [True])


if __name__ == '__main__':
    unittest.main()
