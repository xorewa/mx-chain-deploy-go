"""Offline tests; no node, credentials, or external network."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
def load(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file)
    mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod); return mod

def run(script,*args,stdin=None):
    return subprocess.run([sys.executable,str(HERE/script),*map(str,args)],input=stdin,capture_output=True)

class PackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.pkg=self.root/'package'; self.cfg=self.pkg/'node/config'
        self.cfg.mkdir(parents=True)

    def config_fixture(self):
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
'''
        for role in ('observer','validator'):
            (c/f'config_{role}.toml').write_text(main)
        (c/'enableRounds.toml').write_text('[RoundActivations.SupernovaEnableRound]\n        Round = "440"\n')
        (c/'enableEpochs.toml').write_text('[EnableEpochs]\nESDTMetadataContinuousCleanupEnableEpoch=1\n[GasSchedule]\nGasScheduleByEpochs = [{StartEpoch=0,FileName="gasScheduleV9.toml"}]\n')
        (c/'gasSchedules').mkdir()
        (c/'gasSchedules/gasScheduleV9.toml').write_text('[MetaChainSystemSCsCost]\nESDTIssue=50000000\nESDTOperations=50000000\n')
        r=run('configure.py',c); self.assertEqual(r.returncode,0,r.stderr)
        r=run('make-synthetic-inputs.py',c); self.assertEqual(r.returncode,0,r.stderr)

    def test_config_inputs_and_tamper_refusal(self):
        self.config_fixture()
        inputs=json.loads((self.cfg/'drwa-synthetic-inputs.json').read_text())
        self.assertEqual(inputs['initial_programme_limits']['Records'],128)
        self.assertEqual(inputs['lifecycle']['scope'],'pending-decision-synthetic-localnet-only')
        self.assertEqual(inputs['lifecycle']['gasReserveByStep']['activate'],'574366600')
        self.assertEqual(inputs['lifecycle']['gasReserveByStep']['register'],'138897400')
        self.assertNotEqual(run('configure.py',self.cfg).returncode,0)
        (self.cfg/'drwa.toml').write_text('invalid')
        self.assertNotEqual(run('make-synthetic-inputs.py',self.cfg).returncode,0)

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
        self.assertEqual(m.occupied_ports('tcp LISTEN 0 12 127.0.0.1:7950 0.0.0.0:*'),{7950})
        self.assertEqual(m.occupied_ports('tcp LISTEN 0 12 127.0.0.1:1234 0.0.0.0:*'),set())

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
        r=run('seal-package.py',self.root,self.root); self.assertEqual(r.returncode,0,r.stderr)
        manifest=json.loads((self.root/'manifest.json').read_text())
        records=b''.join(v['sha256'].encode()+b'  ./'+k.encode()+b'\0' for k,v in sorted(manifest['members'].items()))
        self.assertEqual(manifest['native_package_identity']['sha256'],hashlib.sha256(records).hexdigest())
        self.assertEqual(len(manifest['roles']),12)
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
        (self.root/'monitor.sh').write_text('changed fixture monitor')
        with self.assertRaisesRegex(ValueError,'sealed monitor differs'): m.complete(self.root)
        self.assertFalse((self.root/m.COMPLETE).exists())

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
            fields=['S',str(parent)]+['0']*17+[str(ticks)]
            (p/'stat').write_text(str(pid)+' (ordinary fixture) '+' '.join(fields)+'\n')
            (p/'cmdline').write_bytes(b'\0'.join(x.encode() for x in argv)+b'\0')
            (p/'cwd').symlink_to(node)
            (p/'exe').symlink_to(image)
            if children is not None:
                task=p/'task'/str(pid); task.mkdir(parents=True)
                (task/'children').write_text(' '.join(map(str,children)))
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
        manifest={'fixture':'ordinary offline manifest'}
        (self.root/'manifest.json').write_text(json.dumps(manifest))
        start={str(shard):{'round':1,'nonce':1} for shard in (0,1,2,4294967295)}
        intermediate={str(shard):{'round':5,'nonce':5} for shard in (0,1,2,4294967295)}
        later={str(shard):{'round':21,'nonce':21} for shard in (0,1,2,4294967295)}
        receipt={'termui_shard1':True,'sessions':{'fixture':'observed identities'}}
        with patch.object(m,'__file__',str(self.root/'monitor.py')), patch.object(m.os,'getcwd',return_value=str(self.pkg)), \
             patch.object(m,'snapshot',side_effect=[start,intermediate,later]), patch.object(m,'listeners',return_value=1), patch.object(m.time,'sleep'), \
             patch.object(m,'get',return_value={'code':'successful'}), patch.object(m,'confirm_termui_shard1') as confirm, \
             patch.object(m,'visibility_receipt',return_value=receipt) as visibility, redirect_stdout(StringIO()) as out:
            m.main()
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

    def test_runner_scheduling_waits_for_observed_valid_post_gate_timestamp(self):
        m=load('lifecycle_clock','lifecycle/lifecycle-proof.py')
        profile={'enforcementEpoch':2,'enforcementRound':40}
        deadline=1796152514000
        clock={'erd_epoch_number':2,'erd_current_round':41,'erd_block_timestamp_ms':1796152310000000}
        self.assertFalse(m.gateway_window_ready(clock,profile,deadline))
        self.assertTrue(m.gateway_window_ready(clock|{'erd_block_timestamp_ms':1796152315800},profile,deadline))
        self.assertFalse(m.gateway_window_ready(clock|{'erd_block_timestamp_ms':1796152315800,'erd_current_round':39},profile,deadline))

if __name__=='__main__': unittest.main()
