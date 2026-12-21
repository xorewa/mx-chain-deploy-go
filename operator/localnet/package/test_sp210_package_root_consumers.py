"""Selected public manifest paths reach the SP2-18 and lifecycle consumers."""
import hashlib
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'lifecycle'))
sys.path.insert(0, str(HERE.parent))


def source(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SelectedPackageRootConsumers(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.assembly = Path(self.tmp.name).resolve() / 'assembly'
        self.assembly.mkdir()
        self.package = self.assembly / 'package'
        self.package.mkdir()
        resolver = self.assembly / 'public_manifest_paths.py'
        shutil.copyfile(HERE.parent / 'public_manifest_paths.py', resolver)
        self.public = {'schema': 'f3-sealed-localnet-manifest-v1',
                       'package_root': 'package',
                       'public_path_resolver_sha256': hashlib.sha256(resolver.read_bytes()).hexdigest(),
                       'operator_env': {'LOCAL_OVERRIDES': 'package/local-overrides.sh'}}
        self.manifest = self.assembly / 'manifest.json'
        self.manifest.write_text(json.dumps(self.public))
        self.raw = self.manifest.read_bytes()

    def test_both_sp218_launchers_resolve_selected_root(self):
        import sp218_launch
        qualified = sp218_launch.base
        for reader in (qualified.selected_sp218_manifest, sp218_launch.base.selected_sp218_manifest):
            with self.subTest(reader=reader.__name__):
                result = reader(self.manifest, self.raw)
                self.assertEqual(result['package_root'], str(self.package))
                self.assertEqual(result['operator_env']['LOCAL_OVERRIDES'], str(self.package / 'local-overrides.sh'))

    def test_restart_and_session_consumers_resolve_selected_root(self):
        import role_restart
        session = source('selected_sp218_session', HERE / 'lifecycle/sp218-session.py')
        for reader in (role_restart.selected_runtime_manifest, session.selected_session_manifest):
            with self.subTest(reader=reader.__name__):
                self.assertEqual(reader(self.manifest, self.raw)['package_root'], str(self.package))
        import restart_procedure
        import uq08_restart_procedure
        self.assertIs(restart_procedure.selected_runtime_manifest, role_restart.selected_runtime_manifest)
        self.assertIs(uq08_restart_procedure.selected_runtime_manifest, role_restart.selected_runtime_manifest)

    def test_observation_and_offline_preflight_consumers_resolve_selected_root(self):
        import sp218_observations
        preflight = source('selected_op05_preflight', HERE / 'op05_dry_preflight.py')
        reference = source('selected_sp218_reference', HERE / 'upstream-reference.py')
        self.assertEqual(sp218_observations.selected_manifest(self.manifest, self.raw)['package_root'], str(self.package))
        self.assertEqual(preflight.selected_preflight_manifest(self.manifest)['package_root'], str(self.package))
        self.assertEqual(reference.load_manifest(self.assembly)['package_root'], str(self.package))

    def test_y01_frame_builder_reaches_selected_member_after_root_check(self):
        frames = source('selected_y01_frames', HERE / 'y01_soak_frames.py')
        plan = {'manifest_sha256': hashlib.sha256(self.raw).hexdigest()}
        with self.assertRaisesRegex(ValueError, 'candidate member missing: node/config/release.json'):
            frames.build(self.assembly, plan, {})

    def test_both_exit_procedures_pass_selected_root_to_process_check(self):
        import restart_procedure
        import uq08_restart_procedure
        digest = hashlib.sha256(self.raw).hexdigest()
        for module in (restart_procedure, uq08_restart_procedure):
            with self.subTest(module=module.__name__), \
                    patch.object(module, 'exit_check', return_value=[]) as check, \
                    patch.object(module, 'result_record', return_value={'status': module.PASS}), \
                    patch.object(module, 'write_once'), contextlib.redirect_stdout(io.StringIO()):
                evidence = self.assembly / ('result-' + module.__name__)
                self.assertEqual(module.main(['exit', str(self.assembly), digest, str(evidence)]), 0)
                check.assert_called_once_with(self.package)

    def test_wrong_resolver_and_escape_refuse_across_consumers(self):
        import sp218_launch
        import role_restart
        import sp218_observations
        preflight = source('selected_op05_preflight_refusal', HERE / 'op05_dry_preflight.py')
        readers = (sp218_launch.base.selected_sp218_manifest,
                   role_restart.selected_runtime_manifest, sp218_observations.selected_manifest)
        for value in ('0' * 64, self.public['public_path_resolver_sha256']):
            changed = dict(self.public, public_path_resolver_sha256=value,
                           package_root='package/../elsewhere' if value != '0' * 64 else 'package')
            self.manifest.write_text(json.dumps(changed))
            raw = self.manifest.read_bytes()
            for reader in readers:
                with self.subTest(reader=reader.__name__, value=value), self.assertRaises((ValueError, RuntimeError, role_restart.RestartRefused)):
                    reader(self.manifest, raw)
            with self.assertRaises((ValueError, RuntimeError)):
                preflight.selected_preflight_manifest(self.manifest)


if __name__ == '__main__':
    unittest.main()
