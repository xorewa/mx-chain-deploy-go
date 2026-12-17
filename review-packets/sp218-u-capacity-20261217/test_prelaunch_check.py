import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import os

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('prelaunch_check', HERE / 'PRELAUNCH_CHECK.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class PrelaunchCheckTest(unittest.TestCase):
    def test_review_import_never_writes_into_immutable_reference_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'selected_reference.py'
            source.write_text('value = 1\n')
            code=("import importlib.util,runpy,sys;"
                  "runpy.run_path(sys.argv[1]);"
                  "s=importlib.util.spec_from_file_location('selected_reference',sys.argv[2]);"
                  "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
                  "sys.exit(0 if m.value==1 and "
                  "not __import__('pathlib').Path(s.origin).with_name('__pycache__').exists() else 1)")
            env={k:v for k,v in os.environ.items() if k!='PYTHONDONTWRITEBYTECODE'}
            result=subprocess.run([sys.executable,'-c',code,str(HERE/'PRELAUNCH_CHECK.py'),str(source)],env=env)
            self.assertEqual(result.returncode,0,'prelaunch review wrote bytecode into an immutable export')

    def test_missing_final_determinism_proof_refuses_before_case(self):
        with self.assertRaisesRegex(ValueError,'determinism proof'):
            check.require_determinism_proof({'determinism_table_sha256':None})

    def test_native_feature_and_marked_mode_cannot_be_spoofed_by_manifest_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            candidate=Path(tmp);cfg=candidate/'package/node/config';cfg.mkdir(parents=True)
            overlay=cfg/'drwa.toml';overlay.write_text('DRWAEnforcementEnableEpoch = 2\n')
            with self.assertRaisesRegex(ValueError,'native feature'):
                check.native_case_mode(candidate,{'feature':'enabled','account':'unmarked'})
            overlay.write_text('DRWAEnforcementEnableEpoch = 0\n')
            with self.assertRaisesRegex(ValueError,'native feature'):
                check.native_case_mode(candidate,{'feature':'enabled','account':'unmarked'})
            with self.assertRaisesRegex(ValueError,'marked native'):
                check.native_case_mode(candidate,{'feature':'enabled','account':'marked'})

    @classmethod
    def setUpClass(cls):
        cls.candidate = ROOT / 'build/uF/candidate'
        cls.reference = ROOT / 'build/uF/reference'
        cls.lock = json.loads((HERE / 'SOURCE_LOCK.json').read_text())

    def test_exact_offline_pair_replays_without_runtime_credit(self):
        result = check.check(self.candidate, self.reference, self.lock,
                             HERE / 'RECIPE_BUILD_PAIR.sh')
        self.assertEqual(result['status'], 'OFFLINE_SAMPLE_ONLY_NO_ADMISSION_OR_LAUNCH')
        self.assertEqual(result['candidate_manifest_sha256'], check.sha(self.candidate / 'manifest.json'))
        self.assertEqual(result['reference_manifest_sha256'], check.sha(self.reference / 'manifest.json'))

    def test_case_requires_independent_same_path_expected_manifests(self):
        digest, record = check.require_case_expected_manifests(self.candidate, self.reference)
        self.assertEqual(digest, check.sha(Path(str(self.candidate) + '.expected-manifests.json')))
        self.assertEqual(record['candidate_manifest_sha256'], check.sha(self.candidate / 'manifest.json'))
        with self.assertRaisesRegex(ValueError, 'per-case expected manifests'):
            check.require_case_expected_manifests(self.candidate.parent / 'missing', self.reference)

    def test_recipe_mutation_is_refused(self):
        changed = dict(self.lock, recipe_sha256='0' * 64)
        with self.assertRaisesRegex(ValueError, 'reviewed JIT recipe differs'):
            check.check(self.candidate, self.reference, changed, HERE / 'RECIPE_BUILD_PAIR.sh')

    def test_reference_executable_mutation_is_refused(self):
        changed = dict(self.lock, reference_node_elf_sha256='0' * 64)
        with self.assertRaisesRegex(ValueError, 'selected executable differs: reference'):
            check.check(self.candidate, self.reference, changed, HERE / 'RECIPE_BUILD_PAIR.sh')

    def test_candidate_source_mutation_is_refused(self):
        changed = dict(self.lock, node_candidate={'commit': '0' * 40, 'tree': '0' * 40})
        with self.assertRaisesRegex(ValueError, 'selected candidate or reference source differs'):
            check.check(self.candidate, self.reference, changed, HERE / 'RECIPE_BUILD_PAIR.sh')

    def test_unmaterialized_feature_and_marked_modes_are_refused(self):
        with self.assertRaisesRegex(ValueError, 'native feature selection unadmitted'):
            check.check(self.candidate, self.reference, self.lock,
                        HERE / 'RECIPE_BUILD_PAIR.sh', 'enabled.unmarked.ac-contract-async')

    def test_enabled_setup_accepts_single_tx_exception_at_epoch_2(self):
        self.assertIsNone(check.native_setup_capacity(self.candidate, {'feature': 'enabled'}))
        self.assertIsNone(check.native_setup_capacity(self.candidate, {'feature': 'disabled'}))

    def test_enabled_setup_refuses_over_tx_limit_or_block_limit(self):
        original = (self.candidate / 'package/node/config/economics.toml').read_text()
        for field, replacement in (
                ('MaxGasLimitPerTx = "600000000"', 'MaxGasLimitPerTx = "599999999"'),
                ('MaxGasLimitPerBlock = "600000000"', 'MaxGasLimitPerBlock = "599999999"')):
            with self.subTest(field=field), tempfile.TemporaryDirectory() as tmp:
                candidate = Path(tmp)
                config = candidate / 'package/node/config'
                config.mkdir(parents=True)
                selected = original.replace(field, replacement)
                self.assertNotEqual(selected, original)
                (config / 'economics.toml').write_text(selected)
                with self.assertRaisesRegex(ValueError, 'per-transaction/block capacity'):
                    check.native_setup_capacity(candidate, {'feature': 'enabled'})

    def test_receipt_is_one_use_and_no_launch(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'PRELAUNCH.json'
            args = [sys.executable, '-I', '-B', str(HERE / 'PRELAUNCH_CHECK.py'),
                    str(self.candidate), str(self.reference), str(output),
                    '--source-lock-sha256', check.sha(HERE / 'SOURCE_LOCK.json')]
            first = subprocess.run(args, capture_output=True, text=True)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(json.loads(output.read_text())['status'],
                             'OFFLINE_SAMPLE_ONLY_NO_ADMISSION_OR_LAUNCH')
            before = output.read_bytes()
            second = subprocess.run(args, capture_output=True, text=True)
            self.assertNotEqual(second.returncode, 0)
            self.assertEqual(output.read_bytes(), before)


if __name__ == '__main__':
    unittest.main()
