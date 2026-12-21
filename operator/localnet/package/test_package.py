"""Offline tests; no node, credentials, or external network."""
import hashlib
import importlib.util
import json
import os
import socket
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file)
    mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

def run(script,*args,stdin=None):
    env = os.environ.copy()
    if script == 'seal-package.py':
        env.update(DRWA_NATIVE_HISTORY_BYTES='8388608', DRWA_NATIVE_HISTORY_ENTRIES='32768')
    return subprocess.run([sys.executable,str(HERE/script),*map(str,args)],input=stdin,capture_output=True,env=env)

class PackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.pkg=self.root/'package'; self.cfg=self.pkg/'node/config'
        self.cfg.mkdir(parents=True)

    def config_fixture(self, qualification=False):
        c=self.cfg
        main='''    ChainParametersByEpoch = [
        { EnableEpoch = 0, RoundDuration = 4000, RoundsPerEpoch = 15 },
        { EnableEpoch = 1, RoundDuration = 4000, RoundsPerEpoch = 15 },
        { EnableEpoch = 2, RoundDuration = 600, RoundsPerEpoch = 100 },
    ]
{ StartEpoch = 2, StartRound = 440, Version = "3" }
EnableRound = 440
Round = 440
Round = 440
Round = 440
[StoragePruning]
    NumEpochsToKeep = 4
    NumActivePersisters = 3
    AssumedPeersNumActivePersisters = 3
'''
        for role in ('observer','validator'):
            (c/f'config_{role}.toml').write_text(main)
        (c/'enableRounds.toml').write_text('[RoundActivations.SupernovaEnableRound]\n        Round = "440"\n')
        (c/'enableEpochs.toml').write_text('[EnableEpochs]\nESDTMetadataContinuousCleanupEnableEpoch=1\n[GasSchedule]\nGasScheduleByEpochs = [{StartEpoch=0,FileName="gasScheduleV9.toml"}]\n')
        (c/'gasSchedules').mkdir()
        (c/'gasSchedules/gasScheduleV9.toml').write_text('[MetaChainSystemSCsCost]\nESDTIssue=50000000\nESDTOperations=50000000\n')
        r=run('configure.py',c,*(['--d16-qualification'] if qualification else [])); self.assertEqual(r.returncode,0,r.stderr)
        r=run('make-synthetic-inputs.py',c); self.assertEqual(r.returncode,0,r.stderr)

    def test_config_inputs_and_tamper_refusal(self):
        self.config_fixture()
        import re, tomllib
        for role in ('validator', 'observer'):
            source=(self.cfg/f'config_{role}.toml').read_text()
            pruning=tomllib.loads(re.search(r'(?ms)^\[StoragePruning\]\n.*?(?=^\[|\Z)',source).group())['StoragePruning']
            self.assertEqual(pruning['NumActivePersisters'],4)
            self.assertEqual(pruning['AssumedPeersNumActivePersisters'],4)
            self.assertEqual(pruning['NumEpochsToKeep'],4)
        inputs=json.loads((self.cfg/'drwa-synthetic-inputs.json').read_text())
        self.assertEqual(inputs['initial_programme_limits']['Records'],128)
        self.assertEqual(inputs['lifecycle']['scope'],'pending-decision-synthetic-localnet-only')
        self.assertEqual(inputs['lifecycle']['gasReserveByStep']['activate'],'574366600')
        self.assertEqual(inputs['lifecycle']['gasReserveByStep']['register'],'138897400')
        self.assertNotEqual(run('configure.py',self.cfg).returncode,0)
        (self.cfg/'drwa.toml').write_text('invalid')
        self.assertNotEqual(run('make-synthetic-inputs.py',self.cfg).returncode,0)

    def test_d16_and_ordinary_select_four_active_storage_epochs(self):
        for qualification in (False, True):
            with self.subTest(qualification=qualification):
                with tempfile.TemporaryDirectory() as root:
                    original = self.cfg
                    self.cfg = Path(root)/'node/config'
                    self.cfg.mkdir(parents=True)
                    try:
                        self.config_fixture(qualification=qualification)
                        for role in ('validator', 'observer'):
                            main = (self.cfg/f'config_{role}.toml').read_text()
                            self.assertEqual(main.count('    NumActivePersisters = 4\n'), 1)
                            self.assertEqual(main.count('    AssumedPeersNumActivePersisters = 4\n'), 1)
                        args = ['--d16-qualification'] if qualification else []
                        self.assertNotEqual(run('configure.py', self.cfg, *args).returncode, 0)
                    finally:
                        self.cfg = original

    def test_config_refuses_storage_width_drift_before_writing_either_role(self):
        self.config_fixture()
        import re
        for role in ('validator', 'observer'):
            source=self.cfg/f'config_{role}.toml'
            baseline=source.read_text()
            # Restore only the input shape that configure accepts, then
            # corrupt the other role and prove neither output is written.
            for other in ('validator', 'observer'):
                path=self.cfg/f'config_{other}.toml'
                text=re.sub(r'(?m)^(    (?:NumActivePersisters|AssumedPeersNumActivePersisters) = )4$',r'\g<1>3',path.read_text())
                text=re.sub(r'(?<![A-Za-z0-9_])((?:EnableRound|StartRound|Round) = )40(?=,|\s|$)',r'\g<1>440',text)
                path.write_text(text)
            source.write_text(re.sub(r'(?m)^(    NumActivePersisters = )3$',r'\g<1>2',source.read_text()))
            before={r:(self.cfg/f'config_{r}.toml').read_bytes() for r in ('validator','observer')}
            self.assertNotEqual(run('configure.py',self.cfg).returncode,0)
            self.assertEqual(before,{r:(self.cfg/f'config_{r}.toml').read_bytes() for r in ('validator','observer')})
            source.write_text(baseline)

    def test_proxy_proof_overlay_only_changes_selected_generated_route(self):
        cfg=self.pkg/'proxy/config/apiConfig'
        cfg.mkdir(parents=True)
        default=(
            '[APIPackages.proof]\nRoutes = [\n'
            '    { Name = "/root-hash/:roothash/address/:address", Secured = false, Open = false, RateLimit = 0 },\n'
            '    { Name = "/root-hash/:roothash/address/:address/key/:key", Secured = false, Open = false, RateLimit = 0 },\n'
            '    { Name = "/verify", Secured = false, Open = false, RateLimit = 0 },\n'
            ']\n[APIPackages.block]\nRoutes = [{ Name = "/:shard/by-nonce/:nonce", Open = true }]\n'
        )
        selected='"/root-hash/:roothash/address/:address/key/:key", Secured = false, Open = '
        files=[cfg/(version+'.toml') for version in ('v1_0','v_next')]
        for f in files: f.write_text(default)
        # A mismatched second version must refuse before writing the first.
        files[1].write_text(default.replace(selected+'false',selected+'true'))
        self.assertNotEqual(run('configure-proxy-proof.py',cfg.parent).returncode,0)
        self.assertEqual(files[0].read_text(),default)
        files[1].write_text(default)
        r=run('configure-proxy-proof.py',cfg.parent)
        self.assertEqual(r.returncode,0,r.stderr)
        for f in files:
            self.assertEqual(f.read_text(),default.replace(selected+'false',selected+'true'))
        self.assertNotEqual(run('configure-proxy-proof.py',cfg.parent).returncode,0)

    def test_registration_reserve_uses_configured_normalization_price(self):
        self.config_fixture()
        gas=self.cfg/'gasSchedules/gasScheduleV9.toml'
        original=gas.read_text()
        gas.write_text(original.replace('ESDTOperations=50000000','ESDTOperations=51000000'))
        r=run('make-synthetic-inputs.py',self.cfg)
        self.assertEqual(r.returncode,0,r.stderr)
        inputs=json.loads((self.cfg/'drwa-synthetic-inputs.json').read_text())
        self.assertEqual(inputs['lifecycle']['gasReserveByStep']['register'],'139897400')
        gas.write_text(original.replace('ESDTOperations=50000000\n',''))
        self.assertNotEqual(run('make-synthetic-inputs.py',self.cfg).returncode,0)

    def test_overrides_and_ports(self):
        r=run('write-overrides.py',self.root); self.assertEqual(r.returncode,0,r.stderr)
        text=(self.pkg/'local-overrides.sh').read_text()
        self.assertIn('LOCALNET_MAX_SECONDS=600',text)
        self.assertIn('SEEDNODE_IP=127.0.0.1',text)
        self.assertIn(str(self.pkg),text)
        m=load('ports','ports-clear.py')
        self.assertEqual(m.occupied_ports('tcp LISTEN 0 12 127.0.0.1:7950 0.0.0.0:*\n'),{7950})
        self.assertEqual(m.occupied_ports('tcp LISTEN 0 12 127.0.0.1:1234 0.0.0.0:*\n'),set())
        self.assertEqual(m.occupied_ports(''),set())
        self.assertEqual(m.occupied_ports('udp UNCONN 0 0 [::1]:9999 [::]:*\ntcp LISTEN 0 4096 *:21100 *:* users:(("x",pid=1,fd=3))\n'),
                         {9999,21100})
        # F34-03: an incomplete listing or row refuses; it is never a shorter listing.
        for name,text in (('no final newline','tcp LISTEN 0 12 127.0.0.1:7950 0.0.0.0:*'),
                          ('row cut short','tcp LISTEN 0 12 127.0.0.1:79\n'),('port cut','tcp LISTEN 0 12 127.0.0.1: 0.0.0.0:*\n'),
                          ('port not decimal','tcp LISTEN 0 12 127.0.0.1:79x0 0.0.0.0:*\n'),
                          ('another netid','raw UNCONN 0 0 127.0.0.1:7950 0.0.0.0:*\n'),('blank row','\n'),
                          ('too many fields','tcp LISTEN 0 12 127.0.0.1:7950 0.0.0.0:* a b\n')):
            with self.subTest(name),self.assertRaises(ValueError):
                m.occupied_ports(text)
        # The command refuses an incomplete or failed listing; it is never "no port busy".
        from unittest.mock import patch
        for name,effect in (('incomplete',lambda *a,**k:'tcp LISTEN 0 12 127.0.0.1:1234 0.0.0.0:*'),
                            ('failed',subprocess.CalledProcessError(1,['ss'])),('unavailable',FileNotFoundError('ss'))):
            with self.subTest(main=name),patch.object(m.subprocess,'check_output',side_effect=effect), \
                    patch.object(m.sys,'argv',['ports-clear.py']),self.assertRaisesRegex(SystemExit,'^Listener listing unreadable'):
                m.main()

    def test_native_package_layout(self):
        from package_layout import MAX_SOCKET_PATH_BYTES, NATIVE_TMUX_SESSIONS, package_tmux_socket
        socket = package_tmux_socket(self.root)
        self.assertEqual(socket, self.pkg/'operator.sock')
        self.assertEqual(NATIVE_TMUX_SESSIONS, ('sp2-runtime', 'sp2-termui'))
        remaining = MAX_SOCKET_PATH_BYTES - len(os.fsencode(socket)) - 1
        self.assertGreater(remaining, 1)
        boundary = self.root/('a'*remaining)
        self.assertEqual(len(os.fsencode(package_tmux_socket(boundary))), MAX_SOCKET_PATH_BYTES)
        with self.assertRaisesRegex(ValueError, 'shorter assembly name'):
            package_tmux_socket(self.root/('a'*(remaining + 1)))
        multibyte = self.root/('é'*(remaining//2+1))
        with self.assertRaisesRegex(ValueError, 'shorter assembly name'):
            package_tmux_socket(multibyte)

    def test_archive_exact_and_missing(self):
        import io,tarfile
        data=io.BytesIO()
        with tarfile.open(fileobj=data,mode='w') as t:
            i=tarfile.TarInfo('a'); i.size=1; t.addfile(i,io.BytesIO(b'x'))
        (self.root/'a').write_bytes(b'x')
        # use a fresh archive root without package fixture contents
        folder=self.root/'archive'; folder.mkdir(); (folder/'a').write_bytes(b'x')
        self.assertEqual(run('verify-archive.py',folder,stdin=data.getvalue()).returncode,0)
        (folder/'a').write_bytes(b'y')
        self.assertNotEqual(run('verify-archive.py',folder,stdin=data.getvalue()).returncode,0)
        (folder/'a').unlink()
        self.assertNotEqual(run('verify-archive.py',folder,stdin=data.getvalue()).returncode,0)

    def test_source_identity_invalid(self):
        m=load('identities','source-identities.py')
        with self.assertRaises(ValueError):
            m.identities({'node':(self.root,'HEAD')})
        repo=HERE.parents[2]
        commit=subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()
        self.assertEqual(m.identities({'node':(repo,commit)})['node']['commit'],commit)

    def test_selected_profile_requires_sealed_complete_inputs(self):
        from test_native_vm_artifacts import fixture_artifacts
        fixture_artifacts(self.root/'fixture-modules',self.pkg/'native-vm')
        self.config_fixture()
        (self.cfg/'initial-programme.bin').write_bytes(b'selected parser fixture')
        (self.cfg/'nodesSetup.json').write_text('{"startTime":1500000000}')
        for rel in ('node/node','node/termui','seednode/seednode','proxy/proxy','filegen/filegen'):
            path=self.pkg/rel; path.parent.mkdir(exist_ok=True); path.write_bytes(b'test fixture')
        src=self.root/'sources.json'
        src.write_text(json.dumps({x:{'commit':'a'*40,'tree':'b'*40} for x in ('node','deploy','proxy','material')}))
        selected=json.loads((self.cfg/'drwa-synthetic-inputs.json').read_text())
        selected['initial_programme_id']='parser-fixture-programme'
        selected['profile_source']={
            'scope':'synthetic selected parser fixture',
            'max_ever_regulated_tokens':17,
            'registry_proof_bytes':2048,
            'genesis_plane':{'state':'NORMAL','transition_id':0},
            'release_scope':'synthetic selected parser fixture release',
        }
        path=self.cfg/'drwa-synthetic-inputs.json'
        def write(data):
            path.write_text(data)
            return hashlib.sha256(path.read_bytes()).hexdigest()
        pin=write(json.dumps(selected,sort_keys=True))
        result=run('make-profile.py',self.pkg,src,pin)
        self.assertEqual(result.returncode,0,result.stderr)
        profile=json.loads((self.cfg/'profile.json').read_text())
        release=json.loads((self.cfg/'release.json').read_text())
        self.assertEqual(profile['max_ever_regulated_tokens'],17)
        self.assertEqual(profile['registry_proof_bytes'],2048)
        self.assertIn(pin,profile['initial_programme_origin'])
        self.assertEqual(release['scope'],'synthetic selected parser fixture release')
        before=tuple((self.cfg/name).read_bytes() for name in ('profile.json','release.json'))
        self.assertNotEqual(run('make-profile.py',self.pkg,src,'0'*64).returncode,0)
        self.assertEqual(before,tuple((self.cfg/name).read_bytes() for name in ('profile.json','release.json')))
        self.assertNotEqual(run('make-profile.py',self.pkg,src).returncode,0)
        missing=dict(selected); missing['profile_source']=dict(selected['profile_source'])
        del missing['profile_source']['registry_proof_bytes']
        self.assertNotEqual(run('make-profile.py',self.pkg,src,write(json.dumps(missing,sort_keys=True))).returncode,0)
        duplicate=json.dumps(selected,sort_keys=True)[:-1]+',"initial_programme_id":"shadow"}'
        self.assertNotEqual(run('make-profile.py',self.pkg,src,write(duplicate)).returncode,0)
        alias=dict(selected); alias['PROFILE_SOURCE']=alias['profile_source']
        self.assertNotEqual(run('make-profile.py',self.pkg,src,write(json.dumps(alias,sort_keys=True))).returncode,0)
        alias=dict(selected); alias['profile-source']=alias['profile_source']
        self.assertNotEqual(run('make-profile.py',self.pkg,src,write(json.dumps(alias,sort_keys=True))).returncode,0)

    def test_selected_prepare_requires_exact_input_pin_before_assembly(self):
        source=self.root/'selected.json'; source.write_text('{"initial_programme_id":"fixture"}')
        env=dict(os.environ,DRWA_SELECTED_PROFILE_INPUT=str(source),DRWA_SELECTED_PROFILE_SHA256='0'*64)
        args=['bash',str(HERE/'prepare.sh'),*['/nonexistent']*6]
        result=subprocess.run(args,capture_output=True,text=True,env=env)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('differs from its pin',result.stderr)
        env.pop('DRWA_SELECTED_PROFILE_SHA256')
        result=subprocess.run(args,capture_output=True,text=True,env=env)
        self.assertNotEqual(result.returncode,0)
        self.assertIn('requires a regular input and SHA-256 pin',result.stderr)

    def test_native_history_selection_refuses_every_non_admitted_statement(self):
        """seal-package.py accepts only the operator-stated X65 R2 pair (owner entry 254); anything else refuses
        before any startup record, role setting or manifest is written."""
        from test_native_vm_artifacts import fixture_artifacts
        fixture_artifacts(self.root/'fixture-modules',self.pkg/'native-vm')
        self.config_fixture()
        (self.cfg/'initial-programme.bin').write_bytes(b'test fixture not native')
        (self.cfg/'nodesSetup.json').write_text('{"startTime":1500000000}')
        for p in ('node/node','node/termui','seednode/seednode','proxy/proxy','filegen/filegen'):
            f=self.pkg/p; f.parent.mkdir(exist_ok=True); f.write_bytes(b'test fixture')
        src=self.root/'sources.json'; src.write_text(json.dumps({x:{'commit':'a'*40,'tree':'b'*40} for x in ('node','deploy','proxy','material')}))
        r=run('make-profile.py',self.pkg,src); self.assertEqual(r.returncode,0,r.stderr)
        (self.cfg/'deployment-identity.bin').write_bytes(b'fixture not native')
        for f in ('monitor.py','monitor.sh'):
            (self.root/f).write_text('fixture')
        differs='ValueError: NativeHistory selection differs from the X65 R2 admission (entry 254)\n'
        missing='ValueError: every role needs admitted NativeHistory Bytes and Entries\n'
        cases={
            'non-admitted pair': ({'DRWA_NATIVE_HISTORY_BYTES':'8388609','DRWA_NATIVE_HISTORY_ENTRIES':'32768'},differs),
            'other entries': ({'DRWA_NATIVE_HISTORY_BYTES':'8388608','DRWA_NATIVE_HISTORY_ENTRIES':'32767'},differs),
            'swapped pair': ({'DRWA_NATIVE_HISTORY_BYTES':'32768','DRWA_NATIVE_HISTORY_ENTRIES':'8388608'},differs),
            'only bytes': ({'DRWA_NATIVE_HISTORY_BYTES':'8388608'},missing),
            'only entries': ({'DRWA_NATIVE_HISTORY_ENTRIES':'32768'},missing),
            'zero bytes': ({'DRWA_NATIVE_HISTORY_BYTES':'0','DRWA_NATIVE_HISTORY_ENTRIES':'32768'},missing),
            'negative entries': ({'DRWA_NATIVE_HISTORY_BYTES':'8388608','DRWA_NATIVE_HISTORY_ENTRIES':'-32768'},missing),
            'not decimal': ({'DRWA_NATIVE_HISTORY_BYTES':'0x800000','DRWA_NATIVE_HISTORY_ENTRIES':'32768'},missing),
            'empty values': ({'DRWA_NATIVE_HISTORY_BYTES':'','DRWA_NATIVE_HISTORY_ENTRIES':''},missing),
        }
        before={p:p.read_bytes() for p in self.cfg.iterdir() if p.is_file()}
        for name,(selected,message) in cases.items():
            with self.subTest(name):
                env={k:v for k,v in os.environ.items() if not k.startswith('DRWA_NATIVE_HISTORY_')}|selected
                refused=subprocess.run([sys.executable,str(HERE/'seal-package.py'),str(self.root),str(self.root)],
                                       capture_output=True,text=True,env=env)
                self.assertNotEqual(refused.returncode,0)
                self.assertTrue(refused.stderr.endswith(message),refused.stderr)
                self.assertFalse((self.cfg/'drwa-startup-record.json').exists())
                self.assertFalse((self.root/'manifest.json').exists())
                self.assertEqual({p:p.read_bytes() for p in self.cfg.iterdir() if p.is_file()},before)
        # The admitted pair, stated exactly, seals and writes it to every role.
        r=run('seal-package.py',self.root,self.root); self.assertEqual(r.returncode,0,r.stderr)
        selected=__import__('tomllib').loads((self.cfg/'drwa-startup-record.json').read_text())
        self.assertEqual([role['NativeHistory'] for role in selected['Roles']],[{'Bytes':8388608,'Entries':32768}]*12)

    def test_profile_reproducible_from_same_generated_inputs_and_seal(self):
        from test_native_vm_artifacts import fixture_artifacts
        inventory=fixture_artifacts(self.root/'fixture-modules',self.pkg/'native-vm')
        self.config_fixture()
        (self.cfg/'initial-programme.bin').write_bytes(b'test fixture not native')
        (self.cfg/'nodesSetup.json').write_text('{"startTime":1500000000}')
        for p in ('node/node','node/termui','seednode/seednode','proxy/proxy','filegen/filegen'):
            f=self.pkg/p; f.parent.mkdir(exist_ok=True); f.write_bytes(b'test fixture')
        src=self.root/'sources.json'; src.write_text(json.dumps({x:{'commit':'a'*40,'tree':'b'*40} for x in ('node','deploy','proxy','material')}))
        def profile():
            r=run('make-profile.py',self.pkg,src); self.assertEqual(r.returncode,0,r.stderr)
            return tuple((self.cfg/x).read_bytes() for x in ('profile.json','release.json'))
        first=profile()
        self.assertEqual(json.loads(first[1])['native_vm_artifacts']['inventory'],inventory)
        self.assertEqual(first,profile())
        (self.cfg/'nodesSetup.json').write_text('{"startTime":1500000001}')
        self.assertNotEqual(first,profile())
        (self.cfg/'deployment-identity.bin').write_bytes(b'fixture not native')
        for f in ('monitor.py','monitor.sh'):
            (self.root/f).write_text('fixture')
        # A changed native member refuses before any role settings are sealed.
        member=self.pkg/'native-vm'/next(iter(next(iter(inventory['modules'].values()))['members']))
        before=member.read_bytes()
        member.write_bytes(b'changed')
        self.assertNotEqual(run('seal-package.py',self.root,self.root).returncode,0)
        self.assertNotIn('DRWADeploymentIdentity',(self.cfg/'config_validator.toml').read_text())
        # Even a coherent changed inventory must not match the previously
        # generated release preimage.
        import native_vm_artifacts
        inventory_path=self.pkg/'native-vm/manifest.json'
        inventory_before=inventory_path.read_bytes()
        changed_inventory=json.loads(inventory_before)
        changed_entry=next(iter(changed_inventory['modules'].values()))
        relative=next(iter(changed_entry['members']))
        changed_entry['members'][relative]=native_vm_artifacts.file_identity(member)
        inventory_path.write_text(json.dumps(changed_inventory,sort_keys=True,indent=2)+'\n')
        self.assertEqual(native_vm_artifacts.validate(inventory_path.parent),changed_inventory)
        self.assertNotEqual(run('seal-package.py',self.root,self.root).returncode,0)
        self.assertNotIn('DRWADeploymentIdentity',(self.cfg/'config_validator.toml').read_text())
        inventory_path.write_bytes(inventory_before)
        member.write_bytes(before)
        sock=socket.socket(socket.AF_UNIX)
        socket_path=self.pkg/'operator.sock'
        sock.bind(str(socket_path))
        sock.close()
        refused=run('seal-package.py',self.root,self.root)
        self.assertNotEqual(refused.returncode,0)
        self.assertIn(b'nonregular member',refused.stderr)
        socket_path.unlink()
        main=self.cfg/'config_observer.toml'
        original=main.read_text()
        main.write_text(original.replace('    NumActivePersisters = 4','    NumActivePersisters = 3',1))
        refused=run('seal-package.py',self.root,self.root)
        self.assertNotEqual(refused.returncode,0)
        self.assertIn(b'DRWA active storage width differs',refused.stderr)
        main.write_text(original)
        no_history = os.environ.copy()
        no_history.pop('DRWA_NATIVE_HISTORY_BYTES', None)
        no_history.pop('DRWA_NATIVE_HISTORY_ENTRIES', None)
        missing = subprocess.run([sys.executable, str(HERE/'seal-package.py'), str(self.root), str(self.root)],
                                 capture_output=True, text=True, env=no_history)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn('every role needs admitted NativeHistory', missing.stderr)
        self.assertNotIn('DRWADeploymentIdentity', (self.cfg/'config_validator.toml').read_text())
        r=run('seal-package.py',self.root,self.root); self.assertEqual(r.returncode,0,r.stderr)
        manifest=json.loads((self.root/'manifest.json').read_text())
        from public_manifest_paths import require_public_paths
        require_public_paths(manifest)
        self.assertEqual(manifest['package_root'], 'package')
        self.assertNotIn(str(Path.home()), (self.root/'manifest.json').read_text())
        records=b''.join(v['sha256'].encode()+b'  ./'+k.encode()+b'\0' for k,v in sorted(manifest['members'].items()))
        self.assertEqual(manifest['native_package_identity']['sha256'],hashlib.sha256(records).hexdigest())
        self.assertEqual(len(manifest['roles']),12)
        selected = __import__('tomllib').loads((self.cfg/'drwa-startup-record.json').read_text())
        self.assertEqual([role['NativeHistory'] for role in selected['Roles']],
                         [{'Bytes':8388608,'Entries':32768}] * 12)
        for entry in inventory['modules'].values():
            for path, identity in entry['members'].items():
                self.assertEqual(manifest['members']['native-vm/'+path],identity)
        self.assertNotEqual(run('seal-package.py',self.root,self.root).returncode,0)

    def test_owner203_staged_seal_actual_clock_and_exact_identity(self):
        from test_native_vm_artifacts import fixture_artifacts
        fixture_artifacts(self.root/'fixture-modules',self.pkg/'native-vm')
        import time
        m=load('staged_window','staged-window.py')
        self.config_fixture()
        from test_public_receipts import populate_fixture_members, fixture_receipts
        populate_fixture_members(self.pkg)
        (self.cfg/'initial-programme.bin').write_bytes(b'isolated test fixture')
        (self.cfg/'deployment-identity.bin').write_bytes(b'isolated test fixture')
        for p in ('node/node','node/termui','seednode/seednode','proxy/proxy','filegen/filegen'):
            f=self.pkg/p; f.parent.mkdir(exist_ok=True); f.write_bytes(b'isolated test fixture')
        src=self.root/'sources.json'; src.write_text(json.dumps({x:{'commit':'a'*40,'tree':'b'*40} for x in ('node','deploy','proxy','material')}))
        for f in ('monitor.py','monitor.sh'):
            (self.root/f).write_text('isolated test fixture')
        genesis=int(time.time())+900
        (self.cfg/'nodesSetup.json').write_text(json.dumps({'startTime':genesis}))
        r=run('make-profile.py',self.pkg,src); self.assertEqual(r.returncode,0,r.stderr)
        r=run('seal-package.py',self.root,self.root); self.assertEqual(r.returncode,0,r.stderr)
        manifest=json.loads((self.root/'manifest.json').read_text())
        fixture_receipts(self.root,manifest)
        record=m.stage(self.root)
        from public_manifest_paths import require_public_paths
        for public_name in ('manifest.json', 'public-loader-receipt.json', 'owner203-seal-only.json'):
            public_path = self.root / public_name
            if public_path.is_file():
                require_public_paths(json.loads(public_path.read_text()))
        self.assertEqual(record['public_receipts'], {
            name: hashlib.sha256((self.root/name).read_bytes()).hexdigest()
            for name in ('public-loader-receipt.json','public-output-owners.txt')})
        self.assertEqual(record['visibility_selection'], {
            'scope':'STATIC-SELECTION-ONLY', 'observer':'observer1',
            'target_endpoint':'127.0.0.1:10001',
            'command':['./termui','--address','127.0.0.1:10001'],
            'selected_package_binary_sha256':manifest['members']['node/termui']['sha256'],
            'configured_sessions':['sp2-runtime','sp2-termui']})
        self.assertEqual(record['status'],'SEALED-ONLY-UNADMITTED')
        self.assertEqual(record['clock']['operator_window'],[genesis-240,genesis-15])
        self.assertLess(record['sealed_unix'],genesis-240)
        with self.assertRaises(ValueError): m.complete(self.root)
        with self.assertRaises(ValueError): m.require_complete(self.root)
        self.assertFalse((self.root/m.COMPLETE).exists())
        with self.assertRaises(FileExistsError): m.stage(self.root)
        lo,hi=record['clock']['operator_window']
        for t in (lo,hi): m.require_window(record['clock'],t)
        for t in (lo-0.001,hi+0.001):
            with self.assertRaises(ValueError): m.require_window(record['clock'],t)
        # Test-only exact fixture; no service or operator call. A modified
        # native member always refuses, even before timing is considered.
        (self.pkg/'node/node').write_bytes(b'changed fixture')
        with self.assertRaisesRegex(ValueError,'inventory or member changed'): m.complete(self.root)
        self.assertFalse((self.root/m.COMPLETE).exists())
        (self.pkg/'node/node').write_bytes(b'isolated test fixture')
        self.assertEqual(m.seal_record(self.root),{k:v for k,v in record.items() if k!='sealed_unix'})
        self.assertEqual(m.reviewed_stage(self.root,m.seal_record(self.root)),record['sealed_unix'])
        # A semantically identical, separately serialized ordinary fixture is
        # not the byte-identical receipt reviewed at static seal time.
        loader=self.root/'public-loader-receipt.json'
        original=loader.read_bytes()
        loader.write_bytes(original+b'\n')
        with self.assertRaisesRegex(ValueError,'static reviewed seal differs'):
            m.reviewed_stage(self.root,m.seal_record(self.root))
        loader.write_bytes(original)
        from unittest.mock import patch
        with patch.object(m,'selected_visibility',side_effect=RuntimeError('static selection unavailable')):
            with self.assertRaisesRegex(ValueError,'static selection unavailable'):
                m.seal_record(self.root)
        # Pre10 F35-04: a package directory that cannot be listed is never passed over (its entries would be
        # neither members nor extras), and a link anywhere in the package is refused.
        hidden=self.pkg/'node/hidden'; hidden.mkdir(); (hidden/'extra').write_text('x'); hidden.chmod(0)
        try:
            with self.assertRaises(PermissionError): m.seal_record(self.root)
        finally:
            hidden.chmod(0o700)
        (hidden/'extra').unlink(); hidden.rmdir()
        for link in (self.pkg/'node/link', self.pkg/'node/dirlink'):
            link.symlink_to(self.pkg/'node/node' if link.name=='link' else self.pkg/'node')
            with self.assertRaisesRegex(ValueError,'non-regular package member'): m.seal_record(self.root)
            link.unlink()
        self.assertEqual(m.seal_record(self.root),{k:v for k,v in record.items() if k!='sealed_unix'})
        (self.root/'monitor.sh').write_text('changed fixture monitor')
        with self.assertRaisesRegex(ValueError,'sealed monitor differs'): m.complete(self.root)
        self.assertFalse((self.root/m.COMPLETE).exists())

    def test_sp2_13_procedure_selection_is_sealed_only_with_the_ordinary_runtime(self):
        for selection,part in (('op05','1'),('op05','2'),('composed','')):
            with self.subTest(selection=selection,part=part), tempfile.TemporaryDirectory() as tmp:
                self.root=Path(tmp); self.pkg=self.root/'package'; self.cfg=self.pkg/'node/config'
                self.cfg.mkdir(parents=True)
                self.sp2_13_selection(selection,part)

    def sp2_13_selection(self,chosen,part):
        from test_native_vm_artifacts import fixture_artifacts
        fixture_artifacts(self.root/'fixture-modules',self.pkg/'native-vm')
        self.config_fixture()
        from test_public_receipts import populate_fixture_members
        populate_fixture_members(self.pkg)
        (self.cfg/'initial-programme.bin').write_bytes(b'isolated test fixture')
        (self.cfg/'deployment-identity.bin').write_bytes(b'isolated test fixture')
        for p in ('node/node','node/termui','seednode/seednode','proxy/proxy','filegen/filegen'):
            f=self.pkg/p; f.parent.mkdir(exist_ok=True); f.write_bytes(b'isolated test fixture')
        src=self.root/'sources.json'; src.write_text(json.dumps({x:{'commit':'a'*40,'tree':'b'*40} for x in ('node','deploy','proxy','material')}))
        for f in ('monitor.py','monitor.sh'):
            (self.root/f).write_text('isolated test fixture')
        (self.cfg/'nodesSetup.json').write_text(json.dumps({'startTime':1500000001}))
        r=run('make-profile.py',self.pkg,src); self.assertEqual(r.returncode,0,r.stderr)
        validator=(self.cfg/'config_validator.toml').read_bytes()
        def seal(selection,op05_part=part):
            env=dict(os.environ,DRWA_SP2_13_PROCEDURES=selection,DRWA_SP2_13_OP05_PART=op05_part,
                     DRWA_NATIVE_HISTORY_BYTES='8388608',DRWA_NATIVE_HISTORY_ENTRIES='32768')
            return subprocess.run([sys.executable,str(HERE/'seal-package.py'),str(self.root),str(self.root)],
                                  capture_output=True,text=True,env=env)
        def manifest():
            return json.loads((self.root/'manifest.json').read_text())
        # Without the ordinary runtime a selection refuses before any role
        # setting is sealed.
        for selection in ('op05','composed'):
            r=seal(selection,'' if selection=='composed' else '1'); self.assertNotEqual(r.returncode,0)
            self.assertIn('sealed only with the ordinary runtime',r.stderr)
            self.assertEqual((self.cfg/'config_validator.toml').read_bytes(),validator)
            self.assertFalse((self.root/'manifest.json').exists())
        for selection in ('OP05','op05,op10','op06',' op05','op11','op10\n','composed,op05','Composed','composed '):
            r=seal(selection); self.assertNotEqual(r.returncode,0)
            self.assertIn('unknown SP2-13 procedure selection',r.stderr)
            self.assertEqual((self.cfg/'config_validator.toml').read_bytes(),validator)
        (self.root/'ordinary-runtime.sha256').write_text('isolated test fixture\n')
        # The OP-05 part is required with op05 and only with it.
        refused=((chosen,''),(chosen,'3'),(chosen,' 1'),(chosen,'12'),('',part)) if chosen=='op05' else \
            ((chosen,'1'),(chosen,'2'),(chosen,'3'),(chosen,' '))
        for selection,op05_part in refused:
            r=seal(selection,op05_part); self.assertNotEqual(r.returncode,0)
            self.assertIn('unknown SP2-13 OP-05 part selection',r.stderr)
            self.assertFalse((self.root/'manifest.json').exists())
        r=seal(chosen); self.assertEqual(r.returncode,0,r.stderr)
        sealed=manifest()
        self.assertEqual(sealed['sp2_13_procedures'],[chosen])
        # The procedure bounds are sealed with the selection and read back by the procedures unchanged.
        rr=load('role_restart_seal_check','lifecycle/role_restart.py')
        self.assertEqual(rr.restart_bounds(sealed),{'stop_seconds':14,'ready_seconds':24,'reload_seconds':2,
                                                     'agreement_seconds':6,'spare_seconds':60})
        if chosen=='op05':
            self.assertEqual(rr.op05_roles(sealed),[(rr.META if s=='metachain' else s,k) for s,k in SP2_13_OP05_PARTS[part]])
            self.assertLessEqual(len(sealed['sp2_13_op05_roles'])*sum(v for k,v in sealed['sp2_13_bounds'].items()
                                                                    if k!='spare_seconds'),600-60-202)
            self.assertNotIn('sp2_13_composed_bounds',sealed)
        else:
            self.assertNotIn('sp2_13_op05_roles',sealed)
            with self.assertRaises(rr.RestartRefused): rr.op05_roles(sealed)
            cf=load('composed_fault_seal_check','lifecycle/composed_fault.py')
            extra=cf.composed_bounds(sealed)
            self.assertEqual(extra,{'submit_seconds':20,'window_seconds':20,'canonical_seconds':120,'fund_seconds':40})
            # The worst case from the funding on fits the cap at the elapsed time OP-05 began at (about 202 s),
            # less the replacement stop reserve (stop_seconds + 2).
            role=sum(v for k,v in sealed['sp2_13_bounds'].items() if k!='spare_seconds')
            worst=extra['fund_seconds']+extra['submit_seconds']+extra['window_seconds']+2*role+\
                extra['canonical_seconds']+sealed['sp2_13_bounds']['agreement_seconds']
            self.assertLessEqual(worst,600-60-202-(sealed['sp2_13_bounds']['stop_seconds']+2))
        self.assertEqual(sealed['ordinary_runtime_sha256'],
                         hashlib.sha256((self.root/'ordinary-runtime.sha256').read_bytes()).hexdigest())
        # The launcher accepts exactly this listing and inserts it before shutdown.
        spec=importlib.util.spec_from_file_location('launch_startup_view',HERE.parent/'launch_startup_view.py')
        view=importlib.util.module_from_spec(spec); spec.loader.exec_module(view)
        self.assertEqual(view.session_phases(sealed,'session')[-3:],[chosen,'shutdown','sp213exit'])

    def test_monitor_checks_every_shard_and_validator(self):
        m=load('monitor','templates/monitor.py')
        seen=[]
        def fake(port,path):
            seen.append(port)
            shard=[0,1,2,4294967295][port-10000] if port>=10000 else 0
            return {'data':{'metrics':{'erd_shard_id':shard,'erd_is_syncing':0,'erd_nonce':1,'erd_current_round':2}}}
        m.get=fake
        self.assertEqual(set(m.snapshot()),{'0','1','2','4294967295'})
        self.assertEqual(set(seen),set(range(9500,9508))|set(range(10000,10004)))

    def test_passive_reassignment_binds_same_public_validator_across_epochs(self):
        m=load('monitor_reassignment','templates/monitor.py')
        def metrics(epoch,shard,round_,key='a'*192,**extra):
            return {'erd_node_type':'validator','erd_public_key_block_sign':key,
                    'erd_epoch_number':epoch,'erd_shard_id':shard,'erd_current_round':round_,
                    'erd_nonce':5,'erd_highest_final_nonce':4,'erd_is_syncing':0,**extra}
        # Synthetic ordinary public metrics, not an observed validator shuffle.
        before=m.validator_placement('validator0',metrics(0,0,15))
        after=m.validator_placement('validator0',metrics(1,1,16))
        self.assertEqual(m.observed_reassignments([before],[after]),
                         [{'role':'validator0','before':before,'after':after}])
        self.assertNotIn('a'*192,json.dumps(before))
        for row in (
                m.validator_placement('validator0',metrics(1,0,16)),
                m.validator_placement('validator0',metrics(0,1,16)),
                m.validator_placement('validator0',metrics(1,1,16,key='b'*192)),
                m.validator_placement('validator0',metrics(1,1,16)|{'erd_is_syncing':1}),
                m.validator_placement('validator0',metrics(1,1,16)|{'erd_epoch_number':None})):
            self.assertEqual(m.observed_reassignments([before],[row]),[])
        self.assertFalse(m.validator_placement('validator0',{})['available'])
        self.assertFalse(m.validator_placement('validator0',None)['available'])
        self.assertFalse(m.validator_placement('validator0',metrics(1,1,16)|{'erd_is_syncing':False})['available'])
        self.assertEqual(m.observed_reassignments([before,before],[after]),[])
        self.assertEqual(m.observed_reassignments([before],[after,after]),[])
        self.assertEqual(m.observed_reassignments([before],[after,dict(after,role='validator1')]),[])
        self.assertEqual(m.observed_reassignments([before,dict(before,role='validator1')],[after]),[])
        # Actual snapshot consumer on a detached synthetic transport.
        epoch=0
        def fake(port,path):
            if port>=10000:
                row=metrics(epoch,(0,1,2,4294967295)[port-10000],15+epoch)
            else:
                i=port-9500
                row=metrics(epoch,1 if i==0 and epoch else i%3,15+epoch,key=format(i+1,'x')*192)
            return {'data':{'metrics':row}}
        m.get=fake
        first=[]; first_heights=m.snapshot(first)
        epoch=1
        second=[]; second_heights=m.snapshot(second)
        self.assertEqual(set(first_heights),set(second_heights))
        self.assertEqual(len(first),8)
        self.assertEqual([row['role'] for row in m.observed_reassignments(first,second)],['validator0'])

    def test_post_reassignment_continuation_and_observer_reconciliation(self):
        # Pre10 attempt-14 finding 2 (Runbook OP-10): a detected change is reconciled, never just reported.
        m=load('monitor_reconciliation','templates/monitor.py')
        def metrics(epoch,shard,final,key='a'*192,**extra):
            return {'erd_node_type':'validator','erd_public_key_block_sign':key,'erd_epoch_number':epoch,
                    'erd_shard_id':shard,'erd_current_round':final+10,'erd_nonce':final+1,
                    'erd_highest_final_nonce':final,'erd_is_syncing':0,**extra}
        before=m.validator_placement('validator0',metrics(0,0,4))
        after=m.validator_placement('validator0',metrics(1,1,6))
        change={'role':'validator0','before':before,'after':after}
        def h(label):
            return hashlib.sha256(label.encode()).hexdigest()
        def world(**w):
            state={'final':6,'observer_final':8,'fork':False,'validator_shard':1,'key':'a'*192,'syncing':0,
                   'observer_shard':1,'block_edit':None,'observer_syncing':0,'both_edit':None,'epoch':1,**w}
            def read(port,path):
                if path=='/node/status':
                    if port==9500:
                        state['final']+=1
                        return {'metrics':metrics(state['epoch'],state['validator_shard'],state['final'],key=state['key'],
                                                  erd_is_syncing=state['syncing'])}
                    if port==10001:
                        return {'metrics':{'erd_shard_id':state['observer_shard'],'erd_is_syncing':state['observer_syncing'],
                                           'erd_highest_final_nonce':state['observer_final']}}
                    raise AssertionError(port)
                nonce=int(path.rsplit('/',1)[1])
                block={'shard':1,'nonce':nonce,'round':nonce+10,'hash':h('b%d'%nonce),'stateRootHash':h('r%d'%nonce)}
                if port==9500 and state['fork']:block['hash']=h('fork%d'%nonce)
                if state['block_edit'] and port==10001:state['block_edit'](block)
                if state['both_edit']:state['both_edit'](block)
                return {'block':block}
            return read
        clock={'t':0.0}
        def sleep(seconds): clock['t']+=seconds
        def run(**w):
            clock['t']=0.0
            return m.reconcile_reassignments([change],read=world(**w),clock=lambda:clock['t'],sleep=sleep)
        ok=run()
        self.assertEqual([r['status'] for r in ok],['PASS'])
        self.assertEqual(ok[0]['validatorBlock'],ok[0]['observerBlock'])
        self.assertEqual(ok[0]['commonFinalNonce'],7)
        for name,w in (('fork',{'fork':True}),('other identity',{'key':'b'*192}),
                       ('back in the old shard',{'validator_shard':0}),('syncing',{'syncing':1}),
                       ('observer of another shard',{'observer_shard':2}),
                       ('no progress after the change',{'observer_final':6}),
                       ('observer block without state root',{'block_edit':lambda b:b.pop('stateRootHash')}),
                       ('observer block of another round',{'block_edit':lambda b:b.update(round=0)}),
                       ('observer syncing',{'observer_syncing':1}),
                       ('stale validator epoch',{'epoch':0}),
                       ('observer sync flag not integer',{'observer_syncing':False}),
                       ('observer shard not integer',{'observer_shard':True}),
                       ('both blocks with an untyped shard',{'both_edit':lambda b:b.update(shard=True)}),
                       ('both blocks with a malformed state root',{'both_edit':lambda b:b.update(stateRootHash='00')}),
                       ('both blocks without a hash',{'both_edit':lambda b:b.pop('hash')})):
            with self.subTest(name):
                got=run(**w)
                self.assertEqual(got[0]['status'],'FAIL',got)
                self.assertGreaterEqual(clock['t'],30)
        # The latest change of each validator is the one reconciled; no change means nothing to reconcile.
        later=dict(change,after=dict(after,highestFinalNonce=7))
        latest=m.reconcile_reassignments([change,later],read=world(),clock=lambda:clock['t'],sleep=sleep)
        self.assertEqual([r['changeFinalNonce'] for r in latest],[7])
        self.assertEqual(m.reconcile_reassignments([]),[])
        # A truncated or malformed HTTP reply is an unavailable read, retried within the bound, never an escape.
        import http.client
        from unittest.mock import patch
        with patch.object(m.http,'open',side_effect=http.client.BadStatusLine('x')):
            self.assertIsNone(m.quiet_get(9500,'/node/status'))
        # The health step reports the reconciliation and fails on any failed validator.
        from contextlib import redirect_stdout
        from io import StringIO
        valid_row={'role':'validator0','shard':1,'status':'PASS'}
        for changes,rows,status in (([],[],'NOT_APPLICABLE'),([change],[valid_row],'PASS'),
                                    ([change],[valid_row,dict(valid_row,status='FAIL')],'FAIL'),
                                    ([change],[],'FAIL'),([change],[dict(valid_row,role='validator1')],'FAIL'),
                                    ([change],[dict(valid_row,shard=2)],'FAIL'),
                                    ([change],[dict(valid_row,shard=True)],'FAIL'),
                                    ([change],[valid_row,valid_row],'FAIL'),([], [valid_row], 'FAIL')):
            with self.subTest(status=status):
                out=StringIO()
                with redirect_stdout(out):
                    if status=='FAIL':
                        with self.assertRaisesRegex(RuntimeError,'reconciliation failed'):
                            m.report_reassignment_reconciliation(changes,reconcile=lambda c:rows)
                    else:
                        self.assertEqual(m.report_reassignment_reconciliation(changes,reconcile=lambda c:rows),status)
                row=json.loads(out.getvalue())
                self.assertEqual((row['kind'],row['status']),('passive-epoch-reassignment-reconciliation',status))

    def test_monitor_retains_failed_public_observer_operands(self):
        from contextlib import redirect_stdout
        from io import StringIO
        m=load('monitor_diagnostics','templates/monitor.py')
        # Attempt-9 initial public observer observations, all synchronized.
        shards=(0,1,2,4294967295)
        nodes=(1,2,2,1)
        metrics={10000+i:{'erd_shard_id':shard,'erd_is_syncing':0,
                          'erd_nonce':11,'erd_current_round':11,'erd_connected_nodes':nodes[i]}
                 for i,shard in enumerate(shards)}
        metrics.update({9500+i:{'erd_shard_id':0,'erd_is_syncing':0,
                          'erd_nonce':11,'erd_current_round':11} for i in range(8)})
        m.get=lambda port,path:{'data':{'metrics':metrics[port]}}
        self.assertEqual(set(m.snapshot()),set(map(str,shards)))
        # Distinct inert variations, not claims about the unretained failed poll.
        for field,value,check,expected in (
                ('erd_is_syncing',1,'observer syncing',0),
                ('erd_shard_id',2,'observer shard',1)):
            with self.subTest(field=field):
                row=metrics[10001]
                original=row[field]
                row[field]=value
                try:
                    with redirect_stdout(StringIO()) as output:
                        with self.assertRaisesRegex(AssertionError,check):
                            m.snapshot()
                    self.assertEqual(json.loads(output.getvalue()),{
                        'kind':'ordinary-assertion-failure','check':check,
                        'actual':value,'expected':expected,'role':'observer1',
                        'port':10001,'round':11,'nonce':11,'connectedNodes':2})
                finally:
                    row[field]=original

    def test_lifecycle_block_matches_exact_hash_and_miniblock(self):
        m=load('lifecycle','lifecycle/lifecycle-proof.py')
        original='a'*64; unrelated='b'*64; mini='c'*64
        block={'miniBlocks':[{'hash':mini,'transactions':[{'hash':original},{'hash':'d'*64,'originalTxHash':original}]}]}
        self.assertEqual(m.block_matches(block,{original,unrelated},{original:{mini}}),
                         {original:{'miniblock','transaction','result'}})
        self.assertEqual(m.block_matches({'miniBlocks':[]},{original},{original:{mini}}),{})

    def test_termui_requires_exact_observer_identity_after_bounded_render(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        m=load('termui','templates/monitor.py')
        with patch.object(m.subprocess,'run',side_effect=[SimpleNamespace(stdout='loading'),
                         SimpleNamespace(stdout='(Shard 1 - observer)')]), patch.object(m.time,'sleep'):
            m.confirm_termui_shard1(['tmux'])
        with patch.object(m.subprocess,'run',return_value=SimpleNamespace(stdout='(Shard 2 - observer)')):
            with self.assertRaises(AssertionError):
                m.confirm_termui_shard1(['tmux'],timeout=0)

    def test_native_visibility_receipt_retains_only_package_owned_identities(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        m=load('native_visibility','templates/monitor.py')
        binary=self.pkg/'node'/'termui'
        binary.write_bytes(b'ordinary fixture package binary')
        digest=hashlib.sha256(binary.read_bytes()).hexdigest()
        target='127.0.0.1:10001'
        expected=['./termui','--address',target]
        manifest={'package_root':str(self.pkg),'tmux_socket':str(self.pkg/'operator.sock'),
                  'sessions':['sp2-runtime','sp2-termui'],
                  'termui':{'argv':expected,'target_endpoint':target},
                  'roles':[{'id':'observer1','argv':['-destination-shard-as-observer','1','-rest-api-interface',target]}],
                  'members':{'node/termui':{'bytes':binary.stat().st_size,'sha256':digest}}}
        listing='sp2-runtime\t$0\t%0\t123\tordinary-runtime\nsp2-runtime\t$0\t%2\t124\tordinary-runtime\nsp2-termui\t$1\t%3\t125\ttimeout\n'
        image={'executing_pid':126,'executing_start_ticks':456,'pane_relation':'timeout-child','executing_binary_sha256':digest}
        with patch.object(m.subprocess,'run',side_effect=[SimpleNamespace(returncode=0,stdout=listing),
                SimpleNamespace(stdout='(Shard 1 - observer)')]) as command, patch.object(m,'termui_process_matches',return_value=True) as process, \
             patch.object(m,'executing_termui_image',return_value=image) as executing:
            receipt=m.visibility_receipt(['tmux'],manifest,self.pkg)
        process.assert_called_once_with(125,self.pkg/'node',expected)
        executing.assert_called_once_with(125,'timeout',self.pkg/'node',expected,digest)
        self.assertEqual(command.call_args_list[1].args[0],['tmux','capture-pane','-p','-t','%3'])
        self.assertEqual(receipt,{'termui_shard1':True,
                  'sessions':{'sp2-runtime':{'session_id':'$0','panes':[{'pane_id':'%0','pane_pid':123},{'pane_id':'%2','pane_pid':124}]},
                              'sp2-termui':{'session_id':'$1','panes':[{'pane_id':'%3','pane_pid':125}]}},
                  'termui':{'target_endpoint':target,'observed_command':expected,'selected_package_binary_sha256':digest,**image}})
        self.assertNotIn('ordinary-runtime',json.dumps(receipt))
        self.assertNotIn(str(self.pkg),json.dumps(receipt))

    def test_native_visibility_process_command_matches_pinned_relative_termui(self):
        from unittest.mock import patch
        m=load('native_visibility_process','templates/monitor.py')
        node=self.pkg/'node'
        target='127.0.0.1:10001'
        expected=['./termui','--address',target]
        for argv in (expected,['/usr/bin/timeout','--signal=INT','--kill-after=5s','600s']+expected):
            with patch.object(Path,'read_bytes',return_value=b'\0'.join(x.encode() for x in argv)+b'\0'), \
                 patch.object(Path,'resolve',return_value=node):
                self.assertTrue(m.termui_process_matches(125,node,expected))
        with patch.object(Path,'read_bytes',side_effect=FileNotFoundError):
            self.assertFalse(m.termui_process_matches(125,node,expected))
        # F33-02: a command line without its final NUL is incomplete: never a match, never a shorter argv.
        for raw in (b'\0'.join(x.encode() for x in expected),b'./termui\0--address\0127.0.0.1:1000',b''):
            with patch.object(Path,'read_bytes',return_value=raw), patch.object(Path,'resolve',return_value=node):
                self.assertFalse(m.termui_process_matches(125,node,expected))
            with patch.object(Path,'read_bytes',return_value=raw), self.assertRaisesRegex(ValueError,'incomplete'):
                m.process_argv(Path('/proc/125'))

    def test_f33_02_ports_clear_never_takes_unreadable_or_incomplete_facts_as_absent(self):
        import shutil
        from unittest.mock import patch
        m=load('ports_f33','ports-clear.py')
        proc=self.root/'proc'; pkg=self.root/'pkg-f33'; other=self.root/'other-f33'
        pkg.mkdir(); other.mkdir()
        roots=[os.fsencode(pkg)]
        def entry(comm='node\n',cwd=other,argv=b'./node\0',stat='S'):
            if proc.exists():shutil.rmtree(proc)
            e=proc/'123'; e.mkdir(parents=True)
            (e/'comm').write_text(comm)
            if cwd is not None:(e/'cwd').symlink_to(cwd)
            (e/'cmdline').write_bytes(argv)
            (e/'stat').write_text('123 (node) %s %s\n'%(stat,' '.join(['1']*49)))
            return e
        entry(); self.assertIsNone(m.programme_session(roots,proc))                 # another programme's node
        entry(comm='bash\n',cwd=None); self.assertIsNone(m.programme_session(roots,proc))
        active='Another programme native localnet process is active'
        entry(cwd=pkg); self.assertEqual(m.programme_session(roots,proc),active)
        entry(argv=b'./node\0-working-directory\0'+os.fsencode(pkg)+b'/node\0')
        self.assertEqual(m.programme_session(roots,proc),active)
        entry(argv=b'./node\0-working-directory\0'+os.fsencode(other)+b'\0')
        self.assertIsNone(m.programme_session(roots,proc))
        # F34-03: a command line without its final NUL proves nothing, whichever root it seems to name: refused
        # unless the process positively exited. Before, one naming another root was taken as absent.
        for root in (pkg,other):
            with self.subTest(incomplete=str(root)):
                entry(argv=b'./node\0-working-directory\0'+os.fsencode(root))
                self.assertRegex(m.programme_session(roots,proc) or '',
                                 '^Process facts of pid 123 unreadable \\(ValueError: command line record incomplete')
                entry(argv=b'./node\0-working-directory\0'+os.fsencode(root),stat='Z')
                self.assertIsNone(m.programme_session(roots,proc))
        for name,kw in (('cwd unreadable',{'cwd':None}),('comm without its newline',{'comm':'node'}),
                        ('comm of two lines',{'comm':'bash\nnode\n'})):
            with self.subTest(name):
                entry(**kw)
                self.assertRegex(m.programme_session(roots,proc) or '','^Process facts of pid 123 unreadable')
                entry(stat='Z',**kw); self.assertIsNone(m.programme_session(roots,proc))   # positively exited
        e=entry(cwd=pkg)
        with patch.object(m.os,'readlink',side_effect=PermissionError(13,'denied')):
            self.assertRegex(m.programme_session(roots,proc),'^Process facts of pid 123 unreadable \\(PermissionError')
        shutil.rmtree(e)
        self.assertIsNone(m.programme_session(roots,proc))

    def test_f34_04_monitor_reads_only_complete_records(self):
        m=load('monitor_f34','templates/monitor.py')
        head='  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n'
        row='   0: 0100007F:2710 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1 0 100 0 0 10 0\n'
        self.assertEqual(len(m.net_rows('tcp',head+row)),1)
        self.assertEqual(m.net_rows('tcp',head),[])
        for name in ('tcp','tcp6','udp','udp6'):          # the host's own tables are complete records
            with self.subTest(host=name):
                m.net_rows(name,Path('/proc/net',name).read_text())
        for name,table,text in (('no final newline','tcp',head+row[:-1]),('empty','tcp',''),
                                ('no header','tcp',row),('row cut','tcp',head+row[:40]+'\n'),
                                ('IPv4 width in tcp6','tcp6',head+row),('udp token count','udp',head+row),
                                ('state not hex','tcp',head+row.replace(' 0A ',' 0X '))):
            with self.subTest(name),self.assertRaises(ValueError):
                m.net_rows(table,text)
        proc=self.root/'proc-f34'; (proc/'123'/'task'/'123').mkdir(parents=True)
        full='123 (a) b) S 1 '+' '.join(['0']*17)+' 77 '+' '.join(['0']*30)+'\n'
        (proc/'123'/'stat').write_text(full)
        self.assertEqual(m.process_identity(proc/'123'),(1,77))
        for name,text in (('no final newline',full[:-1]),('cut',full[:60]+'\n'),('another pid',full.replace('123 (','124 (')),
                          ('no space after comm',full.replace(') S',')S')),('extra field',full[:-1]+' 0\n'),
                          ('non-numeric field',full.replace(' 77 ',' 7x '))):
            with self.subTest(stat=name),self.assertRaises(ValueError):
                (proc/'123'/'stat').write_text(text)
                m.process_identity(proc/'123')
        children=proc/'123'/'task'/'123'/'children'
        children.write_text('126 '); self.assertEqual(m.timeout_child(proc/'123',123),126)
        for text in ('126','12','','126 127 ','0 ','126 \n'):
            with self.subTest(children=text),self.assertRaises(ValueError):
                children.write_text(text); m.timeout_child(proc/'123',123)
        import io
        from unittest.mock import patch
        tables={'tcp':head+row,'tcp6':'  sl  local_address remote_address st\n','udp':head,'udp6':head}
        def opener(path,*args,**kwargs):
            return io.StringIO(tables[path.rsplit('/',1)[1]])
        with patch('builtins.open',opener):
            self.assertEqual(m.listeners(),1)
            for name in ('tcp','udp6'):
                with self.subTest(listeners=name):
                    saved=tables[name]; tables[name]=saved[:-1]
                    with self.assertRaises(ValueError):
                        m.listeners()
                    tables[name]=saved
        inventory='sp2-runtime\t$1\t%1\t10\tbash\nsp2-termui\t$2\t%2\t11\ttimeout\n'
        self.assertEqual(m.pane_inventory(inventory)[1],'timeout')
        # F34-04: the last row cut by one character is still a well-formed row when it is the runtime pane.
        reordered='sp2-termui\t$2\t%2\t11\ttimeout\nsp2-runtime\t$1\t%1\t10\tbash\n'
        self.assertEqual(m.pane_inventory(reordered)[1],'timeout')
        for text in (inventory[:-1],reordered[:-1],inventory+'\n',inventory.split('\n')[0]+'\n'):
            with self.subTest(panes=text),self.assertRaises(RuntimeError):
                m.pane_inventory(text)

    def test_native_visibility_exact_executing_termui_image(self):
        from unittest.mock import patch
        m=load('native_visibility_image','templates/monitor.py')
        node=self.pkg/'node'
        selected=node/'termui'; selected.write_bytes(b'ordinary selected binary fixture')
        digest=hashlib.sha256(selected.read_bytes()).hexdigest()
        expected=['./termui','--address','127.0.0.1:10001']
        proc=self.root/'proc-fixture'; proc.mkdir()

        def make_process(pid,parent,ticks,argv,image,children=None):
            p=proc/str(pid); p.mkdir()
            # F34-04: the complete kernel record (52 fields); state, parent and start ticks at fields 3, 4, 22.
            fields=['S',str(parent)]+['0']*17+[str(ticks)]+['0']*30
            (p/'stat').write_text(str(pid)+' (ordinary fixture) '+' '.join(fields)+'\n')
            (p/'cmdline').write_bytes(b'\0'.join(x.encode() for x in argv)+b'\0')
            (p/'cwd').symlink_to(node)
            (p/'exe').symlink_to(image)
            if children is not None:
                task=p/'task'/str(pid); task.mkdir(parents=True)
                (task/'children').write_text(''.join('%d '%c for c in children))
            return p

        make_process(123,1,100,expected,selected)
        make_process(125,1,200,['/usr/bin/timeout','--signal=INT','--kill-after=5s','600s']+expected,Path('/usr/bin/timeout'),[126])
        make_process(126,125,201,expected,selected)
        with patch.object(m,'PROC_ROOT',proc):
            self.assertEqual(m.executing_termui_image(123,'termui',node,expected,digest),
                             {'executing_pid':123,'executing_start_ticks':100,'pane_relation':'direct','executing_binary_sha256':digest})
            self.assertEqual(m.executing_termui_image(125,'timeout',node,expected,digest),
                             {'executing_pid':126,'executing_start_ticks':201,'pane_relation':'timeout-child','executing_binary_sha256':digest})
            # Ordinary observations can be unavailable during startup/shutdown
            # or when an observation belongs to a different selected package.
            with patch.object(m,'termui_process_matches',return_value=False):
                with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                    m.executing_termui_image(125,'timeout',node,expected,digest)
            (proc/'125/exe').unlink()
            (proc/'125/exe').symlink_to(selected)
            with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                m.executing_termui_image(125,'timeout',node,expected,digest)
            (proc/'125/exe').unlink()
            (proc/'125/exe').symlink_to(Path('/usr/bin/timeout'))
            with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                m.executing_termui_image(123,'starting',node,expected,digest)
            with patch.object(m,'process_identity',side_effect=[(1,200),(1,201)]):
                with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                    m.executing_termui_image(125,'timeout',node,expected,digest)
            original=(proc/'126/cmdline').read_bytes()
            (proc/'126/cmdline').write_bytes(b'./termui\0')
            with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                m.executing_termui_image(125,'timeout',node,expected,digest)
            (proc/'126/cmdline').write_bytes(original)
            with patch.object(m.os.path,'samestat',return_value=False):
                with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                    m.executing_termui_image(125,'timeout',node,expected,digest)
            with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                m.executing_termui_image(125,'timeout',node,expected,hashlib.sha256(b'other fixture package').hexdigest())
            with patch.object(m,'process_identity',side_effect=[(1,200),(125,201),(125,202)]):
                with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                    m.executing_termui_image(125,'timeout',node,expected,digest)
            (proc/'125/task/125/children').write_text('')
            with self.assertRaisesRegex(RuntimeError,'selected executing TermUI image could not be observed'):
                m.executing_termui_image(125,'timeout',node,expected,digest)
            fields=['S','unavailable']+['0']*17+['100']
            (proc/'123/stat').write_text('123 (ordinary unavailable fixture) '+' '.join(fields)+'\n')
            with self.assertRaises((ValueError,IndexError)):
                m.process_identity(proc/'123')

    def test_native_visibility_monitor_emits_bound_receipt(self):
        from unittest.mock import patch
        from contextlib import redirect_stdout
        from io import StringIO
        m=load('native_visibility_main','templates/monitor.py')
        import shutil
        resolver = HERE.parent / 'public_manifest_paths.py'
        shutil.copy2(resolver, self.root / 'public_manifest_paths.py')
        manifest={'fixture':'ordinary offline manifest',
                  'public_path_resolver_sha256': hashlib.sha256(resolver.read_bytes()).hexdigest()}
        (self.root/'manifest.json').write_text(json.dumps(manifest))
        start={str(shard):{'round':1,'nonce':1} for shard in (0,1,2,4294967295)}
        intermediate={str(shard):{'round':5,'nonce':5} for shard in (0,1,2,4294967295)}
        later={str(shard):{'round':21,'nonce':21} for shard in (0,1,2,4294967295)}
        receipt={'termui_shard1':True,'sessions':{'fixture':'observed identities'}}
        with patch.object(m,'__file__',str(self.root/'monitor.py')), patch.object(m.os,'getcwd',return_value=str(self.pkg)), \
             patch.object(m,'snapshot',side_effect=[start,intermediate,later]), patch.object(m,'listeners',return_value=1), patch.object(m.time,'sleep'), \
             patch.object(m,'get',return_value={'code':'successful'}), patch.object(m,'confirm_termui_shard1') as confirm, \
             patch.object(m,'visibility_receipt',return_value=receipt) as visibility, \
             patch.object(m,'report_reassignment_reconciliation',wraps=m.report_reassignment_reconciliation) as reconciled, \
             redirect_stdout(StringIO()) as out:
            m.main()
        reconciled.assert_called_once_with([])
        self.assertIn({'kind':'passive-epoch-reassignment-reconciliation','status':'NOT_APPLICABLE','validators':[]},
                      [json.loads(line) for line in out.getvalue().splitlines()])
        # A failed post-reassignment reconciliation fails the health step before any later observation.
        with patch.object(m,'__file__',str(self.root/'monitor.py')), patch.object(m.os,'getcwd',return_value=str(self.pkg)), \
             patch.object(m,'snapshot',side_effect=[start,later]), patch.object(m,'listeners',return_value=1), \
             patch.object(m,'get',return_value={'code':'successful'}) as get, patch.object(m,'confirm_termui_shard1') as confirm2, \
             patch.object(m,'report_reassignment_reconciliation',side_effect=RuntimeError('reconciliation failed')), \
             redirect_stdout(StringIO()):
            with self.assertRaisesRegex(RuntimeError,'reconciliation failed'):
                m.main()
            get.assert_not_called(); confirm2.assert_not_called()
        command=['/usr/bin/tmux','-f','/dev/null','-S',str(self.pkg/'operator.sock')]
        confirm.assert_called_once_with(command)
        visibility.assert_called_once_with(command,manifest,self.pkg)
        self.assertEqual(json.loads(out.getvalue().splitlines()[-1]),receipt)
        (self.root/'manifest.json').unlink()
        with patch.object(m,'__file__',str(self.root/'monitor.py')), patch.object(m.os,'getcwd',return_value=str(self.pkg)), \
             patch.object(m,'snapshot',side_effect=[start,later]), patch.object(m,'listeners',return_value=1), \
             patch.object(m,'get',return_value={'code':'successful'}), patch.object(m,'confirm_termui_shard1'), redirect_stdout(StringIO()):
            with self.assertRaisesRegex(RuntimeError,'sealed visibility manifest unavailable'):
                m.main()

    def test_native_visibility_unavailable_command_reports_no_private_arguments(self):
        from unittest.mock import patch
        m=load('native_visibility_unavailable','templates/monitor.py')
        command=['tmux','-S',str(self.pkg/'operator.sock')]
        with patch.object(m.subprocess,'run',side_effect=subprocess.CalledProcessError(1,command)):
            with self.assertRaisesRegex(RuntimeError,'TermUI pane observation unavailable') as err:
                m.confirm_termui_shard1(command)
        self.assertNotIn(str(self.pkg),str(err.exception))

    def test_native_visibility_reports_ordinary_unavailable_observations(self):
        from unittest.mock import patch
        from types import SimpleNamespace
        m=load('native_visibility_missing','templates/monitor.py')
        binary=self.pkg/'node'/'termui'
        content=b'ordinary fixture package binary'
        digest=hashlib.sha256(content).hexdigest()
        target='127.0.0.1:10001'
        manifest={'package_root':str(self.pkg),'tmux_socket':str(self.pkg/'operator.sock'),
                  'sessions':['sp2-runtime','sp2-termui'],
                  'termui':{'argv':['./termui','--address',target],'target_endpoint':target},
                  'roles':[{'id':'observer1','argv':['-destination-shard-as-observer','1','-rest-api-interface',target]}],
                  'members':{'node/termui':{'bytes':len(content),'sha256':digest}}}
        command=['tmux']
        with self.assertRaisesRegex(RuntimeError,'package unavailable'):
            m.visibility_receipt(command,manifest,self.root/'not-yet-generated')
        with self.assertRaisesRegex(RuntimeError,'package binary differs'):
            m.visibility_receipt(command,manifest,self.pkg)
        binary.write_bytes(content)
        with patch.object(Path,'open',side_effect=OSError):
            with self.assertRaisesRegex(RuntimeError,'package binary unavailable'):
                m.visibility_receipt(command,manifest,self.pkg)
        with patch.object(m.subprocess,'run',side_effect=OSError):
            with self.assertRaisesRegex(RuntimeError,'pane inventory unavailable'):
                m.visibility_receipt(command,manifest,self.pkg)
        runtime='sp2-runtime\t$0\t%0\t123\tordinary-runtime\n'
        with patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=runtime)):
            with self.assertRaisesRegex(RuntimeError,'session inventory incomplete'):
                m.visibility_receipt(command,manifest,self.pkg)
        complete=runtime+'sp2-termui\t$1\t%1\t125\ttimeout\n'
        with patch.object(m.subprocess,'run',return_value=SimpleNamespace(returncode=0,stdout=complete)), \
             patch.object(m,'termui_process_matches',return_value=False):
            with self.assertRaisesRegex(RuntimeError,'pane process does not name the selected command'):
                m.visibility_receipt(command,manifest,self.pkg)

    def test_f34_04_lifecycle_runner_row_without_its_newline_is_never_a_row(self):
        import sys
        from unittest.mock import patch
        m=load('lifecycle_rows','lifecycle/lifecycle-proof.py')
        (self.root/'runner-source').mkdir(exist_ok=True)
        done={'kind':'ordinary-step','step':'a','status':'PASS','hash':'a'*64}
        cut={'kind':'ordinary-step','step':'b','status':'PASS','hash':'b'*64}
        code='import json,sys; print(json.dumps(%r)); sys.stdout.write(json.dumps(%r))'%(done,cut)
        emitted=[]
        with patch.object(m,'ROOT',self.root), patch.object(m,'emit',emitted.append):
            self.assertEqual(m.run_child([sys.executable,'-c',code],dict(os.environ)),0)
        self.assertEqual(emitted,[done,{'kind':'runner-output','message':json.dumps(cut),'incomplete':True}])
        self.assertEqual((list(m.HASHES),[r['step'] for r in m.ROWS]),(['a'*64],['a']))

    def test_admin_ack_boundary_never_invokes_ordinary_comparator(self):
        from unittest.mock import patch
        m=load('bounded_lifecycle','lifecycle/lifecycle-proof.py')
        (self.root/'runner-node.txt').write_text('node')
        for code in (0,1):
            with patch.object(m,'ROOT',self.root), patch.object(m.threading,'Thread'), \
                 patch.object(m.time,'sleep'), patch.object(m,'wait_live_window'), \
                 patch.object(m,'run_child',return_value=code) as child, \
                 patch.object(m,'evidence'), patch.object(m,'health_after_rows'), patch.object(m,'emit'):
                self.assertEqual(m.main(),code)
                self.assertEqual([Path(call.args[0][1]).name for call in child.call_args_list],
                                 ['drwa-localnet-admin-ack-only.mjs'])

    def test_admin_ack_precondition_refusal_runs_no_transaction_child(self):
        from unittest.mock import patch
        m=load('refused_lifecycle','lifecycle/lifecycle-proof.py')
        (self.root/'runner-node.txt').write_text('node')
        with patch.object(m,'ROOT',self.root), patch.object(m.threading,'Thread'), \
             patch.object(m.time,'sleep'), patch.object(m,'wait_live_window',side_effect=ValueError('closed')), \
             patch.object(m,'run_child') as child, patch.object(m,'evidence'), \
             patch.object(m,'health_after_rows'), patch.object(m,'emit'):
            self.assertEqual(m.main(),1)
            child.assert_not_called()

    def lifecycle_gate_fixture(self, epoch, final=400, profile_epoch=2):
        """Sealed lifecycle assembly with the OP01 gate as a runtime member."""
        import shutil
        shutil.copy(HERE/'p7-op01-runner.py', self.root/'p7-op01-runner.py')
        (self.root/'lifecycle-runtime.sha256').write_text(
            hashlib.sha256((self.root/'p7-op01-runner.py').read_bytes()).hexdigest()+'  p7-op01-runner.py\n')
        raw=json.dumps({'lifecycle':{'enforcementEpoch':profile_epoch,'enforcementRound':40,
                                     'runtimeMilliseconds':600000}}).encode()
        (self.cfg/'drwa-synthetic-inputs.json').write_bytes(raw)
        (self.cfg/'drwa.toml').write_text('DRWAEnforcementEnableEpoch = 2\n')
        (self.cfg/'enableEpochs.toml').write_text('[EnableEpochs]\n    SupernovaEnableEpoch = 2\n')
        (self.cfg/'config_validator.toml').write_text(
            '    ChainParametersByEpoch = [\n'
            '        { EnableEpoch = 0, RoundDuration = 4000, RoundsPerEpoch = 15, MinRoundsBetweenEpochs = 15 },\n'
            '        { EnableEpoch = 2, RoundDuration = 600, RoundsPerEpoch = 100, MinRoundsBetweenEpochs = 50 }\n    ]\n')
        roles=[{'id':f'observer{i}','argv':['./node','-rest-api-interface',f'127.0.0.1:{10000+i}',
                                            '-destination-shard-as-observer',shard]}
               for i,shard in enumerate(('0','1','2','metachain'))]
        manifest={'members':{'node/config/drwa-synthetic-inputs.json':{'sha256':hashlib.sha256(raw).hexdigest()}},
                  'clock':{'operator_window':[2000000000,2000000225]},'roles':roles}
        (self.root/'manifest.json').write_text(json.dumps(manifest))
        shards={10000:0,10001:1,10002:2,10003:4294967295}
        def chain(port,path):
            if path=='/network/status': return {'status':{'erd_highest_final_nonce':final}}
            n=int(path.split('/block/by-nonce/')[1].split('?')[0])
            return {'block':{'nonce':n,'shard':shards[port],'epoch':epoch,'round':n+5,'lastExecutionResult':{}}}
        return chain

    def test_lifecycle_runner_waits_for_the_op01_per_shard_enforcement_gate(self):
        """Replaces the gateway-clock wait (C-META01, entry 316): same gate function as OP01."""
        from unittest.mock import patch
        m=load('lifecycle_gate','lifecycle/lifecycle-proof.py')
        self.assertFalse(hasattr(m,'gateway_window_ready'))
        home=self.root/'home'; home.mkdir()
        emitted=[]
        clock=[0.0]
        for epoch,profile,ok in ((1,2,False),(2,2,True),(2,3,False)):
            chain=self.lifecycle_gate_fixture(epoch,profile_epoch=profile)
            work=home/'lifecycle-enforcement'
            if work.exists():
                import shutil; shutil.rmtree(work)
            with patch.object(m,'ROOT',self.root), patch.object(m,'get',side_effect=chain), \
                 patch.object(m,'emit',emitted.append), patch.dict(os.environ,{'HOME':str(home)}), \
                 patch.object(m.time,'time',return_value=1999999999.0):
                gate=m.drwa_enforcement_gate()
                with patch.object(gate.time,'sleep',side_effect=lambda s: clock.__setitem__(0,clock[0]+1)), \
                     patch.object(gate.time,'monotonic',side_effect=lambda: clock[0]), \
                     patch.object(m,'drwa_enforcement_gate',return_value=gate):
                    if ok:
                        m.wait_live_window()
                        self.assertEqual(emitted[-1]['kind'],'runner-enforcement')
                        self.assertEqual(json.loads((work/'ENFORCEMENT.json').read_text())['status'],
                                         'ENFORCED; COMMITTED V3 BLOCKS WITHIN THE MISSED-ROUND ALLOWANCE')
                    else:
                        with self.assertRaisesRegex(ValueError,'DRWA enforcement not observed|lifecycle profile and sealed DRWA enforcement epoch differ'):
                            m.wait_live_window()
        # The certificate window is still the runner's: an enforced chain after it closes refuses.
        chain=self.lifecycle_gate_fixture(2)
        import shutil; shutil.rmtree(home/'lifecycle-enforcement')
        with patch.object(m,'ROOT',self.root), patch.object(m,'get',side_effect=chain), \
             patch.object(m,'emit',emitted.append), patch.dict(os.environ,{'HOME':str(home)}), \
             patch.object(m.time,'time',return_value=2000600000.0):
            with self.assertRaisesRegex(ValueError,'certificate window closed'):
                m.wait_live_window()
        # The gate is the sealed runtime member, never an unlisted file.
        (self.root/'p7-op01-runner.py').write_text('# changed')
        with patch.object(m,'ROOT',self.root):
            with self.assertRaisesRegex(ValueError,'sealed DRWA enforcement gate unavailable'):
                m.drwa_enforcement_gate()

    def test_lifecycle_runner_build_seals_the_gate_member(self):
        script=(HERE/'lifecycle/build-runner.sh').read_text()
        self.assertIn('cp "$here/../p7-op01-runner.py" "$assembly/p7-op01-runner.py"',script)
        self.assertIn(' p7-op01-runner.py',script.split('lifecycle-runtime.sha256')[0].split('sha256sum',1)[1])

def seal_constant(name):
    import ast
    tree=ast.parse((HERE/'seal-package.py').read_text())
    values=[ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
            and [getattr(t,'id',None) for t in n.targets]==[name]]
    assert len(values)==1,name
    return values[0]


SP2_13_OP05_PARTS=seal_constant('SP2_13_OP05_PARTS')


class OP05PartTests(unittest.TestCase):
    def test_the_two_parts_are_disjoint_and_together_the_whole_plan_in_order(self):
        import re
        overrides=(HERE/'templates/local-overrides.sh').read_text()
        shards=int(re.search(r'^export SHARDCOUNT=([0-9]+)$',overrides,re.M).group(1))
        plan=[[s,k] for s in list(range(shards))+['metachain'] for k in ('observer','validator')]
        one,two=SP2_13_OP05_PARTS['1'],SP2_13_OP05_PARTS['2']
        self.assertEqual(sorted(SP2_13_OP05_PARTS),['1','2'])
        self.assertFalse([r for r in one if r in two])
        self.assertEqual(one+two,plan)
        # Each part's worst case fits the OP-05 cap, as the seal test checks for the sealed list.
        bounds=seal_constant('SP2_13_BOUNDS')
        for roles in (one,two):
            self.assertLessEqual(len(roles)*sum(v for k,v in bounds.items() if k!='spare_seconds'),600-60-202)


class PrepareSelectorTests(unittest.TestCase):
    """prepare.sh accepts only the op05 (with its part) and composed (without a part) selections, and only with the
    ordinary runtime; it refuses before reading any argument, so the arguments here are never used."""
    def prepare(self,selection,ordinary='1',part='1'):
        env={'PATH':'/usr/bin:/bin','DRWA_SP2_13_PROCEDURES':selection,'DRWA_ORDINARY_TRANSACTIONS':ordinary,
             'DRWA_SP2_13_OP05_PART':part}
        return subprocess.run(['bash',str(HERE/'prepare.sh'),*['/nonexistent']*6],capture_output=True,text=True,env=env)
    def test_only_op05_with_the_ordinary_runtime(self):
        for selection in ('op11','op05|op10','op05,op10','OP05',' op05','op06'):
            with self.subTest(selection=selection):
                r=self.prepare(selection); self.assertEqual(r.returncode,2)
                self.assertIn('invalid SP2-13 procedure selector',r.stderr)
        r=self.prepare('op05',ordinary='0'); self.assertEqual(r.returncode,2)
        self.assertIn('SP2-13 procedures need the ordinary runtime',r.stderr)
        for part in ('','3',' 1','12'):
            with self.subTest(part=part):
                r=self.prepare('op05',part=part); self.assertEqual(r.returncode,2)
                self.assertIn('invalid SP2-13 OP-05 part selector',r.stderr)
        for part in ('1','2'):
            r=self.prepare('op05',part=part); self.assertNotIn('SP2-13',r.stderr)
    def test_composed_with_the_ordinary_runtime_and_no_part(self):
        r=self.prepare('composed',ordinary='0',part=''); self.assertEqual(r.returncode,2)
        self.assertIn('SP2-13 procedures need the ordinary runtime',r.stderr)
        for part in ('1','2',' '):
            with self.subTest(part=part):
                r=self.prepare('composed',part=part); self.assertEqual(r.returncode,2)
                self.assertIn('an OP-05 part is selected only with op05',r.stderr)
        r=self.prepare('composed',part=''); self.assertNotIn('SP2-13',r.stderr)
        self.assertNotIn('OP-05',r.stderr)

if __name__=='__main__': unittest.main()
