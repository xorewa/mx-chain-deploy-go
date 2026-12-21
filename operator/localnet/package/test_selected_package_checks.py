"""Static selected-package tests; no native node or network is started."""
import copy
from contextlib import redirect_stdout
from io import StringIO
import sys
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import selected_package_checks as selected
from public_receipts import CONFIG_READERS, SCOPE, LOADER_RECEIPT, OUTPUT_RECEIPT
from public_manifest_paths import public_manifest, public_run_result, runtime_manifest


def raw(value):
    return json.dumps(value,sort_keys=True).encode()


class SelectedChecks(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.assembly=Path(tmp.name).resolve()
        self.root=self.assembly/'package'; self.root.mkdir()
        self.node='1'*40; self.deploy='2'*40; self.proxy='3'*40
        self.schedule=[{
            'EnableEpoch':epoch,'RoundDuration':duration,'RoundsPerEpoch':rounds,
            'MinRoundsBetweenEpochs':minimum,'ShardConsensusGroupSize':2,'ShardMinNumNodes':2,
            'MetachainConsensusGroupSize':2,'MetachainMinNumNodes':2,'Hysteresis':0.0,
            'Adaptivity':False,'Offset':offset,
        } for epoch,duration,rounds,minimum,offset in selected.CHAIN_SCHEDULE]
        self.manifest={'package_root':str(self.root),'node':{'commit':self.node,'tree':'4'*40},
                       'frozen_operator':{'canonical_deploy_commit':self.deploy},
                       'native_package_identity':{'sha256':'5'*64},'members':{},'roles':[],
                       'proxy':{'loopback':'127.0.0.1:7950'},'clock':{'genesis_start':200},
                       'termui':{'target_endpoint':'127.0.0.1:10001','argv':['./termui','--address','127.0.0.1:10001']},
                       'tmux_socket':str(self.root/'operator.sock'),'sessions':['sp2-runtime','sp2-termui']}
        for kind,count in [('validator',8),('observer',4)]:
            for i in range(count):
                rid=kind+str(i); rest,p2p=((10000+i,21100+i) if kind=='observer' else (9500+i,21500+i))
                argv=['nice','-n','10','./node','-rest-api-interface',f'127.0.0.1:{rest}','-port',str(p2p),
                      '-sk-index',str(11-i if kind=='observer' else i),
                      '-working-directory',str(self.root/'node_working_dirs'/rid),
                      '-config',str(self.root/'node/config'/f'config_{kind}.toml'),
                      '--nodes-setup-file',str(self.root/'node/config/nodesSetup.json')]
                if kind=='observer':argv.extend(['-destination-shard-as-observer',str(i) if i<3 else 'metachain'])
                self.manifest['roles'].append({'id':rid,'cwd':str(self.root/'node'),'argv':argv})
        for rel in selected.BINARY_MEMBERS.values():self.write(rel,b'fixture binary')
        self.release={'native_source':{'node':self.manifest['node'],'proxy':{'commit':self.proxy},
                                      'deploy':{'commit':self.deploy}},
                      'binary_members':{name:{'binary_sha256':self.manifest['members'][rel]['sha256'],
                                              'bytes':self.manifest['members'][rel]['bytes']}
                                        for name,rel in selected.BINARY_MEMBERS.items()}}
        self.write('node/config/release.json',raw(self.release))
        self.overrides=''.join(f'export {k}={v}\n' for k,v in selected.OVERRIDES.items()).encode()
        self.write('local-overrides.sh',self.overrides)
        self.proxy_cfg=('[GeneralSettings]\nServerPort = 7950\n'+''.join(
            f'[[Observers]]\nShardId = {shard}\nAddress = "http://127.0.0.1:{10000+i}"\n'
            for i,shard in enumerate(selected.SHARDS))).encode()
        self.write('proxy/config/config.toml',self.proxy_cfg)
        self.write('seednode/config/p2p.toml',b'[Node]\nPort = "9999"\n')
        for file in ('node/config/p2p.toml','node/config/fullArchiveP2P.toml'):
            self.write(file,b'[KadDhtPeerDiscovery]\nInitialPeerList = ["/ip4/127.0.0.1/tcp/9999/p2p/fixture"]\n')
        self.nodes={'startTime':200,'initialNodes':[{'pubkey':str(i)} for i in range(8)],
                    'roundDuration':4000,'hysteresis':0,'adaptivity':False}
        self.write('node/config/nodesSetup.json',raw(self.nodes))
        self.write('filegen/output/nodesSetup.json',raw(dict(self.nodes,startTime=100)))
        for role in ('validator','observer'):
            self.write(f'node/config/config_{role}.toml',self.chain_raw(self.schedule))
        for name in CONFIG_READERS:
            if name not in self.manifest['members']: self.write(name,b'fixture public configuration')
        gas='node/config/gasSchedules/gasScheduleV9.toml'
        self.write(gas,b'fixture gas table')
        self.manifest['gas_schedule']={'active_file':str(self.root/gas)}
        self.write('node/config/drwa.toml',b'fixture overlay')
        self.manifest['overlay_sha256']=self.manifest['members']['node/config/drwa.toml']['sha256']
        for path in ('filegen/output/genesis.json','node/config/genesis.json'):self.write(path,b'[]')
        self.manifest_raw=raw(public_manifest(self.manifest,self.assembly)); self.expected=selected.digest(self.manifest_raw)
        (self.assembly/'manifest.json').write_bytes(self.manifest_raw)
        receipts=[]
        for role in ('validator','observer'):
            receipts.append({'MainMember':f'node/config/config_{role}.toml',
                'RoleIDs':[r['id'] for r in self.manifest['roles'] if r['id'].startswith(role)],
                'EnforcementEpoch':0,'EpochActivations':{'X':0},'FlagActivations':{'X':0},
                'FlagFields':{'X':'X'},'RoundActivations':{'Y':0},'RawRounds':{'Y':{}},
                'AddressConverter':{},'GuardianDelay':0,'CrawlerCount':0,'CrawlerOrderedSHA256':'f'*64,
                'StartInEpoch':False,'ChainID':'fixture','ChainParameters':self.schedule,
                'GasSchedules':[{}],'EpochStart':{},'Hasher':{},'Marshalizer':{},'FeeSource':{},
                'Points':[{'Epoch':0,'Round':0,'EpochFlags':{'X':True},'RoundFlags':{'Y':True},
                           'AsyncJoint':True,'DrainWindow':False,'EnforcementEnabled':True,'ProcessorV2':True}]})
        self.receipt={'schema':'drwa-public-loader-receipt-v1','scope':SCOPE,'manifest_sha256':self.expected,
                      'native_package_identity':'5'*64,'node_commit':self.node,'node_tree':'4'*40,
                      'deploy_commit':self.deploy,'filegen_sha256':self.manifest['members']['filegen/filegen']['sha256'],
                      'e05_overlay_sha256':self.manifest['overlay_sha256'],'completed_unix':1,'e05':receipts,
                      'checks':[{'member':name,'loader':reader,**self.manifest['members'][name]}
                                for name,reader in sorted((CONFIG_READERS|{gas:'common.LoadGasScheduleConfig'}).items())]}
        (self.assembly/LOADER_RECEIPT).write_bytes(raw(self.receipt))
        (self.assembly/OUTPUT_RECEIPT).write_text(
            'manifest_sha256='+self.expected+'\nvalidator filegen/output: PASS\nvalidator node/config: PASS\n'
            'observer filegen/output: PASS\nobserver node/config: PASS\n')

    def write(self,rel,data):
        path=self.root/rel; path.parent.mkdir(parents=True,exist_ok=True); path.write_bytes(data)
        self.manifest['members'][rel]={'sha256':selected.digest(data),'bytes':len(data)}

    @staticmethod
    def chain_raw(rows):
        def scalar(v):
            return str(v).lower() if type(v) is bool else str(v)
        return ('[GeneralSettings]\n    ChainParametersByEpoch = [\n'+
                ',\n'.join('        { '+', '.join(k+' = '+scalar(v) for k,v in row.items())+' }' for row in rows)+
                '\n    ]\n').encode()

    def test_exact_source_and_binary_selection(self):
        selected.selected_sources(self.manifest,self.release,self.node,self.deploy,self.proxy)
        for i,args in enumerate(((self.proxy,self.deploy,self.proxy),(self.node,self.proxy,self.proxy),
                                (self.node,self.deploy,self.node))):
            with self.subTest(i=i),self.assertRaisesRegex(ValueError,'source tuple'):
                selected.selected_sources(self.manifest,self.release,*args)
        wrong=copy.deepcopy(self.release); wrong['binary_members']['termui']['bytes']+=1
        with self.assertRaisesRegex(ValueError,'binary identity'):
            selected.selected_sources(self.manifest,wrong,self.node,self.deploy,self.proxy)

    def test_fixed_role_and_output_topology(self):
        selected.topology_roles(self.manifest,self.root)
        selected.topology_configs(self.manifest,self.root)
        mutations=(lambda m:m['roles'].pop(),
                   lambda m:m['roles'][0]['argv'].extend(['-port','21501']),
                   lambda m:m['roles'][0]['argv'].__setitem__(5,'127.0.0.1:9501'),
                   lambda m:m['roles'][-1]['argv'].__setitem__(-1,'0'),
                   lambda m:m['roles'][0].update(cwd='/wrong'),
                   lambda m:m.update(proxy={'loopback':'127.0.0.1:7951'}))
        for mutation in mutations:
            bad=copy.deepcopy(self.manifest);mutation(bad)
            with self.assertRaises(ValueError):selected.topology_roles(bad,self.root)
        for changed in (self.proxy_cfg.replace(b'10001',b'10000'),self.proxy_cfg.replace(b'7950',b'7951')):
            self.write('proxy/config/config.toml',changed)
            with self.assertRaises(ValueError):selected.topology_configs(self.manifest,self.root)
        self.write('proxy/config/config.toml',self.proxy_cfg)
        self.write('node/config/nodesSetup.json',raw(dict(self.nodes,startTime=201)))
        with self.assertRaisesRegex(ValueError,'genesis clock'):selected.topology_configs(self.manifest,self.root)
        self.write('node/config/nodesSetup.json',raw(dict(self.nodes,initialNodes=self.nodes['initialNodes'][:-1])))
        with self.assertRaisesRegex(ValueError,'beyond clock'):selected.topology_configs(self.manifest,self.root)
        self.write('filegen/output/nodesSetup.json',raw(dict(self.nodes,startTime=100,initialNodes=self.nodes['initialNodes'][:-1])))
        with self.assertRaisesRegex(ValueError,'validator census'):selected.topology_configs(self.manifest,self.root)

    def test_epoch_readback_every_field_and_role(self):
        self.assertEqual(selected.epoch_readback(self.manifest,self.root,self.receipt),self.schedule)
        for edit in (lambda r:r['e05'][0]['ChainParameters'][1].update(Offset=1),
                     lambda r:r['e05'][1]['ChainParameters'][0].update(Adaptivity=0),
                     lambda r:r['e05'][1]['ChainParameters'].pop(),
                     lambda r:r['e05'].pop(),
                     lambda r:r['e05'][0]['ChainParameters'][0].pop('Hysteresis')):
            bad=copy.deepcopy(self.receipt); edit(bad)
            with self.assertRaises(ValueError):selected.epoch_readback(self.manifest,self.root,bad)
        for bad in (b'no table',self.chain_raw(self.schedule)*2):
            with self.assertRaises(ValueError):selected.chain_parameters(bad)
        for key,value in (('ShardMinNumNodes',3),('RoundDuration',4010),('Adaptivity',True),
                          ('Offset',-1),('Hysteresis',False)):
            rows=copy.deepcopy(self.schedule);rows[0][key]=value
            with self.assertRaises(ValueError):selected.chain_parameters(self.chain_raw(rows))

    def test_override_and_member_binding(self):
        values=selected.selected_overrides(self.overrides)
        self.assertEqual(values['OUTPUT_ROLLBACK_EPOCH'],'2')
        for bad in (self.overrides+b'export SHARDCOUNT=3\n',self.overrides.replace(b'SHARDCOUNT=3',b'SHARDCOUNT=4'),
                    self.overrides+b'not an export\n'):
            with self.assertRaises(ValueError):selected.selected_overrides(bad)
        (self.root/'local-overrides.sh').write_bytes(b'different bytes')
        with self.assertRaisesRegex(ValueError,'public member differs'):
            selected.member_bytes(self.root,self.manifest,'local-overrides.sh')

    def test_producer_calls_all_four_output_loaders_and_exact_readback(self):
        calls=[]
        fresh=copy.deepcopy(self.receipt);fresh['completed_unix']=int(time.time())
        def runner(argv,**kwargs):
            calls.append((argv,kwargs))
            return subprocess.CompletedProcess(argv,0,stdout=raw(fresh) if len(calls)==1 else b'',stderr=b'')
        _,rows=selected.public_readback(self.assembly,self.manifest,self.expected,self.receipt,selected.OVERRIDES,runner)
        self.assertEqual(len(calls),5)
        self.assertEqual([r['status'] for r in rows],['PASS']*4)
        for argv,kwargs in calls[1:]:
            self.assertIn('--validate-only',argv)
            self.assertEqual(argv[argv.index('--output-rollback-epoch')+1],'2')
            self.assertEqual(kwargs['stdin'],subprocess.DEVNULL)
        fresh['e05'][0]['ChainParameters'][0]['Offset']=7
        calls.clear()
        with self.assertRaisesRegex(ValueError,'fresh owning-loader readback differs'):
            selected.public_readback(self.assembly,self.manifest,self.expected,self.receipt,selected.OVERRIDES,runner)
        self.assertEqual(len(calls),1)

    def test_offline_namespace_and_failed_loader_stop(self):
        with patch.object(selected.subprocess,'run',return_value=subprocess.CompletedProcess([],0,
                          stdout=b'[{"ifname":"lo"}]')):
            selected.offline_namespace()
        with patch.object(selected.subprocess,'run',return_value=subprocess.CompletedProcess([],0,
                          stdout=b'[{"ifname":"lo"},{"ifname":"eth0"}]')):
            with self.assertRaisesRegex(ValueError,'private loopback-only'):
                selected.offline_namespace()
        fresh=copy.deepcopy(self.receipt);fresh['completed_unix']=int(time.time())
        calls=[]
        def failed_runner(argv,**kwargs):
            calls.append(argv)
            if len(calls)==1:
                return subprocess.CompletedProcess(argv,0,stdout=raw(fresh),stderr=b'')
            raise subprocess.CalledProcessError(1,argv)
        with self.assertRaises(subprocess.CalledProcessError):
            selected.public_readback(self.assembly,self.manifest,self.expected,self.receipt,selected.OVERRIDES,failed_runner)
        self.assertEqual(len(calls),2)

    def test_roles_and_source_config_are_not_inferred_from_readback(self):
        bad=copy.deepcopy(self.manifest)
        argv=bad['roles'][0]['argv']
        argv[argv.index('-sk-index')+1]='1'
        with self.assertRaisesRegex(ValueError,'key-index binding'):
            selected.topology_roles(bad,self.root)
        self.write('seednode/config/p2p.toml',b'[Node]\nPort = "9998"\n')
        with self.assertRaisesRegex(ValueError,'seednode port'):
            selected.topology_configs(self.manifest,self.root)
        self.write('seednode/config/p2p.toml',b'[Node]\nPort = "9999"\n')
        self.write('node/config/fullArchiveP2P.toml',b'[KadDhtPeerDiscovery]\nInitialPeerList = []\n')
        with self.assertRaisesRegex(ValueError,'seednode discovery'):
            selected.topology_configs(self.manifest,self.root)
        changed=copy.deepcopy(self.schedule); changed[2]['Offset']=3
        self.write('node/config/config_observer.toml',self.chain_raw(changed))
        fixture=copy.deepcopy(self.receipt)
        fixture['e05'][1]['ChainParameters']=changed
        with self.assertRaisesRegex(ValueError,'generated epoch schedule differs'):
            selected.epoch_readback(self.manifest,self.root,fixture)

    def test_existing_seal_verifier_and_cli(self):
        record={'manifest_sha256':self.expected}
        module=Mock()
        module.seal_record.return_value=record
        spec=Mock()
        with patch.object(selected.importlib.util,'spec_from_file_location',return_value=spec), \
             patch.object(selected.importlib.util,'module_from_spec',return_value=module):
            self.assertEqual(selected.seal_verifier(self.assembly),record)
        module.seal_record.assert_called_once_with(self.assembly)
        module.reviewed_stage.assert_called_once_with(self.assembly,record)
        args=['selected_package_checks.py',str(self.assembly),self.expected,self.node,self.deploy,self.proxy]
        with patch.object(sys,'argv',args), patch.object(selected,'verify',return_value=record), redirect_stdout(StringIO()) as output:
            selected.main()
        self.assertEqual(json.loads(output.getvalue()),dict(record,
                         admitted_preflight={'status':'NOT-CHECKED-NO-ADMISSION-EVIDENCE'}))
        with patch.object(sys,'argv',args), patch.object(selected,'verify',side_effect=ValueError('private value')):
            with self.assertRaisesRegex(SystemExit,'selected package checks refused: ValueError'):
                selected.main()

    def test_preflight_is_admitted_exact_and_not_a_launch(self):
        m=copy.deepcopy(self.manifest)
        m['clock']['operator_window']=[100,180]
        m['operator_argv']={'preflight':{'argv':['/bin/bash','preflight.sh','--expect-package-sha256','5'*64],
                                         'cwd':str(self.root)}}
        m['gas_schedule'].update(section_sha256='a'*64,generated_sha256='b'*64)
        launcher=self.assembly/'operator/launch_startup_view.py'
        launcher.parent.mkdir(); launcher.write_text('GASCHECK = "fixture"\n')
        m['frozen_operator']['members']={'launch_startup_view.py':{
            'sha256':selected.digest(launcher.read_bytes()),'bytes':len(launcher.read_bytes())}}
        m=public_manifest(m,self.assembly)
        sha=selected.digest(raw(m))
        admit=self.assembly/'ADMIT.txt'
        admit.write_text(f'manifest_sha256={sha}\nnative_identity={"5"*64}\npackage_path={self.assembly}\n'
                         'genesis_start=200\n')
        admission_sha=selected.digest(admit.read_bytes())
        work=self.assembly/'preflight-work'; out=work/'out'; out.mkdir(parents=True)
        gas=work/'gascheck.json'
        operational=runtime_manifest(m,self.assembly)
        gas.write_bytes(raw({'label':'carrier section '+'a'*64,'expected_file':operational['gas_schedule']['active_file'],
                             'expected_sha256':'b'*64,'carrier_expected':True,'roles':operational['roles']}))
        gas_sha=selected.digest(gas.read_bytes())
        result={'interfaces':['lo'],'start_began_unix':None,'start_inside_window':False,
                'operator_window':None,'results':[
                    {'name':'preflight','argv':operational['operator_argv']['preflight']['argv'],'cwd':str(self.root),
                     'began_unix':101,'ended_unix':102,'exit':0},
                    {'name':'gascheck','argv':['python3','-I','-B','-c','fixture',str(gas)],'cwd':str(self.root),
                     'began_unix':103,'ended_unix':104,'exit':0}]}
        result=public_run_result(result,self.assembly,work,out)
        path=out/'RESULT.json'; path.write_bytes(raw(result))
        def verify():
            return selected.admitted_preflight(self.assembly,m,sha,admit,admission_sha,path,
                                                 selected.digest(path.read_bytes()),gas_sha)
        self.assertEqual(verify()['status'],'ADMITTED-PREFLIGHT-PASS-NOT-LAUNCH')
        for change in (lambda r:r.update(start_began_unix=105),
                       lambda r:r.update(interfaces=['lo','eth0']),
                       lambda r:r['results'][0].update(exit=1),
                       lambda r:r['results'][1].update(ended_unix=181),
                       lambda r:r['results'][0].update(argv=['unexpected']),
                       lambda r:r['results'][1]['argv'].__setitem__(4,'unexpected')):
            bad=copy.deepcopy(result);change(bad);path.write_bytes(raw(bad))
            with self.assertRaises(ValueError):verify()
        path.write_bytes(raw(result))
        gas.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError,'evidence digest differs'):verify()
        with self.assertRaisesRegex(ValueError,'evidence digest differs'):
            selected.admitted_preflight(self.assembly,m,sha,admit,'0'*64,path,
                                         selected.digest(path.read_bytes()),gas_sha)

    def test_static_verifier_binds_manifest_and_never_grants_admission(self):
        record={'manifest_sha256':self.expected,'native_sha256':'5'*64}
        fresh=copy.deepcopy(self.receipt);outputs=[{'status':'PASS'}]*4
        with patch.object(selected,'seal_verifier',return_value=record), \
             patch.object(selected,'public_readback',return_value=(fresh,outputs)), \
             patch.object(selected,'offline_namespace'):
            got=selected.verify(self.assembly,self.expected,self.node,self.deploy,self.proxy)
        self.assertEqual(got['status'],'STATIC-PASS-NOT-ADMISSION')
        self.assertEqual(got['topology']['observers'],4)
        with patch.object(selected,'seal_verifier',side_effect=[record,dict(record,native_sha256='6'*64)]), \
             patch.object(selected,'public_readback',return_value=(fresh,outputs)), \
             patch.object(selected,'offline_namespace'):
            with self.assertRaisesRegex(ValueError,'changed during public owning readback'):
                selected.verify(self.assembly,self.expected,self.node,self.deploy,self.proxy)
        with self.assertRaisesRegex(ValueError,'manifest digest differs'):
            selected.verify(self.assembly,'0'*64,self.node,self.deploy,self.proxy)


if __name__=='__main__':
    unittest.main()
