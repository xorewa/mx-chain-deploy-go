"""Offline U lifetime and frame seal; never starts a node or signs a transaction."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HERE=Path(__file__).resolve().parent


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


writer=load('u_overrides',HERE/'write-overrides.py')
reference=load('u_reference',HERE/'upstream-reference.py')
qualified=load('u_qualified',HERE.parent/'sp218_qualified_launch_startup_view.py')
restart=load('u_restart',HERE/'lifecycle/role_restart.py')
setup=load('u_setup',HERE/'sp218-u-setup.py')
launch=load('u_launch',HERE.parent/'sp218_launch.py')


class EnabledUProfileTest(unittest.TestCase):
    def test_exact_profile_and_ordinary_isolation(self):
        with tempfile.TemporaryDirectory(prefix='U profile ') as tmp:
            root=Path(tmp)
            for name,enabled in (('enabled',True),('disabled',False)):
                assembly=root/name
                (assembly/'package').mkdir(parents=True)
                writer.generate(assembly,u_enabled=enabled)
                pkg=assembly/'package'
                overrides=pkg/'local-overrides.sh'
                self.assertEqual(qualified.native_runtime_seconds(overrides),6000 if enabled else 600)
                if enabled:
                    profile=pkg/'soak/runtime-seconds'
                    scope=pkg/'soak/runtime-scope'
                    sha=hashlib.sha256(profile.read_bytes()).hexdigest()
                    self.assertEqual(sha,reference.U_PROFILE_SHA)
                    self.assertEqual(scope.read_bytes(),b'package-u\n')
                    self.assertEqual(hashlib.sha256(scope.read_bytes()).hexdigest(),reference.U_SCOPE_SHA)
                    for line in reference.runtime_overrides(pkg,True).splitlines():
                        self.assertEqual(overrides.read_text().splitlines().count(line),1)
                    self.assertIn('export LOCALNET_RUNTIME_PROFILE=package-u\n',overrides.read_text())
                    man={'package_root':str(pkg),'operator_env':{'LOCAL_OVERRIDES':str(overrides)},
                         'members':{'local-overrides.sh':{'sha256':hashlib.sha256(overrides.read_bytes()).hexdigest()},
                                    'soak/runtime-seconds':{'sha256':sha,'bytes':5},
                                    'soak/runtime-scope':{'sha256':reference.U_SCOPE_SHA,'bytes':10}},
                         'sp218_feature_mode':'enabled','sp218_account_mode':'unmarked'}
                    self.assertEqual(restart.native_runtime_seconds(man),6000)
                    profile.write_text('6001\n')
                    with self.assertRaises(SystemExit): qualified.native_runtime_seconds(overrides)
                    with self.assertRaises(restart.RestartRefused): restart.native_runtime_seconds(man)
                    profile.write_text('6000\n')
                    scope.write_text('soak\n')
                    with self.assertRaises(SystemExit): qualified.native_runtime_seconds(overrides)
                    with self.assertRaises(restart.RestartRefused): restart.native_runtime_seconds(man)
                    scope.write_text('package-u\n')
                    man['members']['soak/runtime-scope']['bytes']=9
                    with self.assertRaises(restart.RestartRefused): restart.native_runtime_seconds(man)
                    man['members']['soak/runtime-scope']['bytes']=10
                    overrides.write_text(overrides.read_text().replace('export LOCALNET_RUNTIME_PROFILE=package-u\n',
                                                                     'export LOCALNET_RUNTIME_PROFILE=soak\n'))
                    man['members']['local-overrides.sh']['sha256']=hashlib.sha256(overrides.read_bytes()).hexdigest()
                    with self.assertRaises(SystemExit): qualified.native_runtime_seconds(overrides)
                    with self.assertRaises(restart.RestartRefused): restart.native_runtime_seconds(man)
                    overrides.write_text(overrides.read_text().replace('export LOCALNET_RUNTIME_PROFILE=soak\n',
                                                                     'export LOCALNET_RUNTIME_PROFILE=package-u\n'))
                    man['members']['local-overrides.sh']['sha256']=hashlib.sha256(overrides.read_bytes()).hexdigest()
                    overrides.write_text(overrides.read_text().replace('export LOCALNET_MAX_SECONDS=6000\n',
                                                                     'export LOCALNET_MAX_SECONDS=6001\n'))
                    with self.assertRaises(SystemExit): qualified.native_runtime_seconds(overrides)
                    with self.assertRaises(restart.RestartRefused): restart.native_runtime_seconds(man)
                else:
                    self.assertFalse((pkg/'soak').exists())
                    (pkg/'soak').mkdir()
                    (pkg/'soak/runtime-scope').write_text('package-u\n')
                    with self.assertRaises(SystemExit): qualified.native_runtime_seconds(overrides)
            refpkg=root/'reference'
            (refpkg/'soak').mkdir(parents=True)
            refprofile=refpkg/'soak/runtime-seconds'
            refscope=refpkg/'soak/runtime-scope'
            refprofile.write_text('6000\n')
            refscope.write_text('package-u\n')
            (refpkg/'local-overrides.sh').write_text(reference.runtime_overrides(refpkg,True))
            refman={'sp218_feature_mode':'enabled','sp218_account_mode':'unmarked',
                    'members':{'soak/runtime-seconds':reference.record(refprofile),
                               'soak/runtime-scope':reference.record(refscope)}}
            reference.verify_u_profile(refpkg,refman)
            refscope.write_text('soak\n')
            with self.assertRaisesRegex(ValueError,'scope member'):
                reference.verify_u_profile(refpkg,refman)

    def test_template_composer_and_deadlines_are_one_selection(self):
        table=setup.verify_timing_template()
        self.assertEqual(table['lifetime_seconds'],int(writer.U_SECONDS.strip()))
        self.assertEqual(table['frames_G_plus_seconds'],
                         {k:list(v) for k,v in setup.U_FRAME_OFFSETS_SECONDS.items()})
        self.assertEqual(table['outer_session_timeout_seconds'],5940)
        self.assertEqual(table['paired_orchestrator_timeout_seconds'],5940)
        self.assertEqual(table['proof_validity_milliseconds'],596000)
        self.assertEqual(table['setup_poll_attempts'],setup.U_STEP_POLL_ATTEMPTS)
        self.assertEqual(table['ordinary_poll_attempts'],120)
        self.assertEqual(table['intent_expiry_G_plus_seconds'],3358)
        self.assertIn('"timeout": limit-60 if enabled',
                      (HERE.parent/'sp218_launch.py').read_text())
        self.assertIn('U_LIFETIME-60 if enabled_u(c) else 610',
                      (HERE/'upstream-reference.py').read_text())
        self.assertIn('deadline=first+limit-60-reserve',
                      (HERE/'lifecycle/sp218-session.py').read_text())
        self.assertIn('U_LIFETIME-60 if enabled_u(man) else 338',
                      (HERE/'upstream-reference.py').read_text())

    def test_selected_enabled_session_has_exact_outer_deadline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);(root/'package').mkdir()
            writer.generate(root,u_enabled=True)
            profile=root/'package/soak/runtime-seconds'
            scope=root/'package/soak/runtime-scope'
            names=('sp218-session.py','role_restart.py','restart_procedure.py','sp218_restart.py',
                   'sp218-u-setup.py','SP218_U_TIMING.json','p7-op01-runner.py','p7-native-runner.py',
                   'p7-campaign-runner.py','op01-breg.py','op01-record-common.py')
            for name in names: (root/name).write_text('fixture\n')
            inventory=root/'ordinary-runtime.sha256'
            inventory.write_text(''.join(hashlib.sha256((root/name).read_bytes()).hexdigest()+
                                         '  '+name+'\n' for name in names))
            man={'sp218_feature_mode':'enabled','sp218_account_mode':'unmarked',
                 'operator_env':{'LOCAL_OVERRIDES':str(root/'package/local-overrides.sh')},
                 'members':{'soak/runtime-seconds':{'sha256':hashlib.sha256(profile.read_bytes()).hexdigest(),
                                                   'bytes':profile.stat().st_size},
                            'soak/runtime-scope':{'sha256':hashlib.sha256(scope.read_bytes()).hexdigest(),
                                                  'bytes':scope.stat().st_size}},
                 'ordinary_runtime_sha256':hashlib.sha256(inventory.read_bytes()).hexdigest()}
            (root/'manifest.json').write_text('{}')
            step=launch.sp213_step('sp218',man,root/'manifest.json','a'*64,root,'python3')
            self.assertEqual(step['timeout'],5940)
            man['members']['soak/runtime-seconds']['bytes']=4
            with self.assertRaisesRegex(SystemExit,'sealed lifetime selection'):
                launch.sp213_step('sp218',man,root/'manifest.json','a'*64,root,'python3')
            man['members']['soak/runtime-seconds']['bytes']=5
            man['members']['soak/runtime-scope']['sha256']='0'*64
            with self.assertRaisesRegex(SystemExit,'sealed lifetime selection'):
                launch.sp213_step('sp218',man,root/'manifest.json','a'*64,root,'python3')


if __name__=='__main__': unittest.main()
