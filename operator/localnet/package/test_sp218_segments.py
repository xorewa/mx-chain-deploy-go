import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'lifecycle'))
sys.path.insert(0,str(HERE.parent))
import sp218_observations as obs
import sp218_launch as launcher
import sp218_restart

class SegmentsTest(unittest.TestCase):
    def test_sp218_launch_uses_genesis_minus_sixty_not_window_open(self):
        man={'clock':{'genesis_start':1000,'operator_window':[100,999]}}
        self.assertEqual(launcher.selected_launch_at(man,940),940)
        for now in (100,939,941,1000):
            with self.subTest(now=now), self.assertRaisesRegex(SystemExit,'genesis minus 60'):
                launcher.selected_launch_at(man,now)
        with self.assertRaisesRegex(SystemExit,'genesis minus 60'):
            launcher.selected_launch_at({'clock':{'genesis_start':1000,'operator_window':[100,900]}},940)

    def test_ordinary_contract_async_segment_keeps_both_issued_families_and_exact_wasm(self):
        selected=obs.segment('ac-contract-async')
        self.assertEqual(selected['wallets'],['issuer'])
        self.assertEqual([s['id'] for s in selected['steps']],
                         ['A','C','A.deploy.second','A.deploy.first','A.async',
                          'C.deploy.second','C.deploy.first','C.async'])
        self.assertLessEqual(selected['planning_seconds'],obs.SEGMENT_SECONDS)
        self.assertEqual(hashlib.sha256((HERE/'lifecycle/first-contract.wasm').read_bytes()).hexdigest(),
                         'f2feb288a74cbbecea3ff0e569d3e72f0b875997262d0d04a44b5ad93e20857a')
        self.assertEqual(hashlib.sha256((HERE/'lifecycle/second-contract.wasm').read_bytes()).hexdigest(),
                         'a060fd7b0e376dba4e3c28aadd097043461a83425d280a1c8237fdcfa0bce45b')
        self.assertEqual([x['creates'] for x in selected['steps'] if x['id'].endswith('.deploy.second')],
                         ['contract','contract'])
        self.assertTrue(all(s['after'][-1]['kind']=='account' and
                            s['after'][-1]['expected']['deployed'] is True
                            for s in selected['steps'] if '.deploy.' in s['id']))

    def test_ordinary_contract_deployment_and_refund_use_native_wire_and_state(self):
        network={'erd_max_gas_per_transaction':600000000,
                 'erd_min_gas_price':1000000000,'erd_min_transaction_version':1}
        bindings={'$wallet:issuer':'issuer-bech32','$wallet:deploy':'zero-bech32',
                  '$wallet:A.first':'contract-bech32','$token:A':'AAA-123456',
                  '$address:A.second':bytes.fromhex('00'*30+'1234'),
                  '$wasm:first':(HERE/'lifecycle/first-contract.wasm').read_bytes().hex()}
        deploy=obs.segment('ac-contract-async')['steps'][3]
        request=obs.materialize(deploy,bindings,network)
        payload=__import__('base64').b64decode(request['data']).decode()
        self.assertEqual(payload,bindings['$wasm:first']+'@0500@0102@'+
                         b'AAA-123456'.hex()+'@'+bindings['$address:A.second'].hex())
        self.assertEqual(request['receiver'],'zero-bech32')
        rejected=obs.segment('ac-contract-refund')['steps'][4]
        self.assertEqual(rejected['args'],['$token:A',20,'transferToSecondContractRejected'])
        self.assertEqual([(r['wallet'],r['expected']['balance']) for r in rejected['after']
                          if r['kind']=='balance'],
                         [('issuer','980'),('A.first','20'),('A.second','0')])
        with self.assertRaises(obs.ObservationFailure):
            obs.materialize(deploy,{**bindings,'$wasm:first':'not hex'},network)

    def test_selected_donor_verifier_binds_identity_and_all_funding_fees(self):
        genesis=[{'address':'zero','balance':'1000'},
                 {'address':'one','balance':'300'},
                 {'address':'two','balance':'110'}]
        shard=lambda address:{'zero':0,'one':1,'two':2}[address]
        wallets=['issuer','same','remote1','remote2']
        want=obs.selected_genesis_donors(genesis,wallets,100,10,shard)
        self.assertEqual(want,{'issuer':'zero','same':'zero','remote1':'one','remote2':'two'})
        for bad in ([{**genesis[0],'balance':'219'},*genesis[1:]],
                    [*genesis[:-1],{**genesis[-1],'balance':'100'}]):
            with self.assertRaises(obs.ObservationFailure):
                obs.selected_genesis_donors(bad,wallets,100,10,shard)
        with self.assertRaises(obs.ObservationFailure):
            obs.selected_genesis_donors(genesis,wallets,100,10,lambda _:0)

    def test_sp218_launcher_requires_pair_receipt_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);assembly=root/'assembly';assembly.mkdir()
            work=root/'pair/candidate';work.parent.mkdir()
            receipt=assembly/'public-loader-receipt.json';receipt.write_bytes(b'exact native receipt')
            manifest=assembly/'manifest.json';manifest.write_text('{}')
            sha=hashlib.sha256(receipt.read_bytes()).hexdigest()
            with self.assertRaisesRegex(SystemExit,'paired loader binding'):
                launcher.paired_receipt_guard(manifest,'a'*64,work)
            binding={'schema':'sp218-pair-loader-binding-v1',
                     'candidate_manifest_sha256':'a'*64,'loader_receipt_sha256':sha,
                     'recipe_sha256':'b'*64,'completed_unix':120}
            (work.parent/'LOADER_RECEIPT_BINDING.json').write_text(json.dumps(binding))
            self.assertEqual(launcher.paired_receipt_guard(manifest,'a'*64,work),binding)
            receipt.write_bytes(b'changed native receipt')
            with self.assertRaisesRegex(SystemExit,'paired loader binding'):
                launcher.paired_receipt_guard(manifest,'a'*64,work)

    def test_sp218_launcher_refuses_unpaired_session_before_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            manifest=root/'manifest.json'
            selected={'schema':'f3-sealed-localnet-manifest-v1',
                      'package_root':str(root/'package'),'operator_env':{}}
            manifest.write_text(json.dumps(selected))
            work=root/'work'
            argv=['sp218_launch.py',str(manifest),hashlib.sha256(manifest.read_bytes()).hexdigest(),
                  str(work),'session','--owner-sealed','a'*64]
            with patch.object(launcher,'verify_launcher'),patch.object(sys,'argv',argv), \
                    self.assertRaisesRegex(SystemExit,'paired input required'):
                launcher.main()
            self.assertFalse(work.exists())
    def test_qualified_sp213_payload_and_native_grace_description_are_pinned(self):
        # Selected source pins include package-relative public path resolution in the qualified
        # launch and restart readers. The ordinary canonical and monitor pins retain their prior bytes.
        expected = {
            'package/lifecycle/role_restart.py': '6e3b4d402ef4c0491e948b95d750d329434e07e8764ee756bee74d3b15e216e9',
            'package/lifecycle/restart_procedure.py': '8da2cd25277e3caeb931e451c5f6904a89eb89a74dd0ee6624f8491c68117d4d',
            'package/lifecycle/ordinary-canonical.mjs': 'f224a65800c63f2d5988bb83de4ea29993666c22950086fa96cfabc28d487ba8',
            'sp218_qualified_launch_startup_view.py': '8ef4deb9bc158d31032c06c303fcbeb803f58797c2708a398febad5597d7deca',
            'package/templates/monitor.sh': '0493ebbb0bf2f641ce65ba208aa7233c8fef020674cd61d6bd0f1022cc635694',
        }
        for name, digest in expected.items():
            with self.subTest(name=name):
                self.assertEqual(hashlib.sha256((HERE.parent/name).read_bytes()).hexdigest(), digest)
        original = {'ordinary_runtime_sha256':'a'*64,'sp2_13_procedures':['op05']}
        self.assertEqual(launcher.base.session_phases(original,'session')[-3:],['op05','shutdown','sp213exit'])
        with self.assertRaises(SystemExit):
            launcher.session_phases(original,'session')

    def test_native_condition_reports_actual_reference_not_drwa_validation(self):
        rows=[{'id':'observer0.persisted_store_validated', 'status':'PASS',
               'condition':'passed validateDRWARestartStore',
               'observed':{'persisted_anchor':'native-reference:'+'a'*64}},
              {'id':'observer1.persisted_store_validated', 'status':'PASS',
               'condition':'passed validateDRWARestartStore',
               'observed':{'persisted_anchor':'b'*64}}]
        sp218_restart.label_native_checks(rows)
        self.assertIn('native sealed configuration',rows[0]['condition'])
        self.assertNotIn('validateDRWARestartStore',rows[0]['condition'])
        self.assertEqual(rows[1]['condition'],'passed validateDRWARestartStore')

    def test_all_are_genesis_local_and_fit_budget(self):
        segments=obs.segments()
        self.assertEqual(len(segments),40)
        covered=set()
        for name,segment in segments.items():
            self.assertLessEqual(segment['planning_seconds'],338)
            self.assertEqual(segment['seconds'],338)
            wallets=set(segment['wallets'])
            bindings=set()
            for step in segment['steps']:
                for key in ('sender','receiver','guardian','relayer'):
                    if step.get(key): self.assertIn(step[key],wallets|{'esdt-system','deploy',*obs.CONTRACTS},(name,step['id'],key))
                if step.get('creates')=='token': bindings.add('$token:'+step['id'])
                if step.get('creates')=='nonce': bindings.add('$nonce:'+step['id'])
                if step.get('creates')=='contract': bindings.add('$address:'+step['id'].replace('.deploy.','.'))
                for field in ('args','before','after','reads'):
                    def refs(v):
                        if isinstance(v,str) and v.startswith(('$token:','$nonce:')): yield v
                        elif isinstance(v,list):
                            for x in v: yield from refs(x)
                        elif isinstance(v,dict):
                            for x in v.values(): yield from refs(x)
                    self.assertLessEqual(set(refs(step.get(field))),bindings,(name,step['id']))
                if step['kind']=='restart': covered.update(step['role_slots'])
            if name.startswith('guardian'):
                self.assertEqual(sum(s['kind']=='wait' for s in segment['steps']),2 if name=='guardian-delayed-activation' else 1)
            if name.startswith('restart'):
                self.assertEqual([s['kind'] for s in segment['steps']],['transaction','transaction','checkpoint','restart','checkpoint','transaction'])
        self.assertEqual(covered,set(obs.ROLE_SLOTS))
        with self.assertRaises(obs.ObservationFailure): obs.segment('invalid')

    def test_missing_architecture_cohorts_have_native_owners(self):
        segments=obs.segments()
        families=('nft','sft','meta','dnft','dsft','dmeta','allsft','alldnft','alldsft','alldmeta')
        expected={'ac-supply','ac-pause','ac-roles','ac-control','role-mode-config',
                  'plain-esdt-transfer',
                  'ac-contract-async','ac-contract-refund',
                  'restart-same','restart-cross','restart-relay',
                  'guardian-active','guardian-transfer','guardian-delayed',
                  'guardian-delayed-activation','guardian-constraints-before',
                  'guardian-constraints-active'}
        expected.update(f'{family}-{kind}' for family in families for kind in ('metadata','roles'))
        expected.update(f'reassignment-{route}' for route in ('same','cross','relay'))
        self.assertEqual(set(segments),expected)
        plain=segments['plain-esdt-transfer']
        self.assertEqual(plain['wallets'],['issuer','same','remote1'])
        self.assertEqual([step['id'] for step in plain['steps']],
                         ['A','plain.esdt.same','plain.esdt.cross'])
        self.assertEqual([step['function'] for step in plain['steps']],
                         ['issue','ESDTTransfer','ESDTTransfer'])
        self.assertTrue(all(step['guardian'] is None and step['relayer'] is None
                            for step in plain['steps']))
        self.assertEqual([step['receiver'] for step in plain['steps'][1:]],
                         ['same','remote1'])
        self.assertLess(plain['planning_seconds'],plain['seconds'])
        self.assertEqual([s['id'] for s in segments['role-mode-config']['steps']],
                         [*obs.ROLE_SLOTS,'selected-config'])
        self.assertTrue(all(s['kind']=='role-mode' for s in segments['role-mode-config']['steps']))
        constraints={s['id']:s for name in ('guardian-constraints-before','guardian-constraints-active')
                     for s in segments[name]['steps']}
        for name in ('guard_without_active','guard_before_activation','insufficient_guard_gas',
                     'invalid_guardian_signature','native_relay_constraint','rollback'):
            self.assertIn(name,constraints)
        self.assertEqual(constraints['rollback']['kind'],'checkpoint')
        self.assertEqual(constraints['invalid_guardian_signature']['signature_mode'],'invalid-guardian')
        for route in ('same','cross','relay'):
            steps=segments['reassignment-'+route]['steps']
            self.assertEqual([s['id'] for s in steps],['A','A.pre.'+route,
                             'before_reassignment','reassignment','after_reassignment','A.post.'+route])
            self.assertEqual(steps[3]['kind'],'reassignment')
            self.assertIsNone(segments['reassignment-'+route]['op05_part'])

    def test_guardian_hostile_corpus_keeps_native_refusals_and_rollback(self):
        segments=obs.segments()
        before=segments['guardian-constraints-before']['steps']
        active=segments['guardian-constraints-active']['steps']
        ids={step['id']:step for step in before+active}
        self.assertEqual(ids['guard_without_active']['expected_status'],'fail')
        self.assertEqual(ids['guard_before_activation']['expected_status'],'fail')
        self.assertEqual(ids['insufficient_guard_gas']['gas_limit'],1)
        self.assertEqual(ids['insufficient_guard_gas']['kind'],'submission-refusal')
        self.assertEqual(ids['invalid_guardian_signature']['signature_mode'],'invalid-guardian')
        self.assertEqual(ids['invalid_guardian_signature']['kind'],'submission-refusal')
        self.assertEqual(ids['native_relay_constraint']['kind'],'submission-refusal')
        self.assertEqual(ids['native_relay_constraint']['relayer'],'issuer')
        self.assertEqual(ids['before_constraints']['reads'],ids['rollback']['reads'])
        for name in ('guard_without_active','guard_before_activation','insufficient_guard_gas',
                     'invalid_guardian_signature','native_relay_constraint'):
            if ids[name]['kind']=='submission-refusal':
                self.assertEqual(set(ids[name]['required']),
                                 {'request','submission_error','before','after',
                                  'ordered_results','ordered_logs','receipt_commitments'})
                self.assertEqual(ids[name]['before'],ids[name]['after'])
            else:
                self.assertEqual(ids[name]['kind'],'transaction')
                self.assertEqual(set(ids[name]['required']),
                                 {'request','process_status','history','canonical_legs','result_legs',
                                  'receipt_commitments','ordered_results','ordered_logs','before','after'})
        for name in ('guardian-constraints-before','guardian-constraints-active'):
            self.assertLessEqual(segments[name]['planning_seconds'],338)

    def test_submission_refusal_has_no_fabricated_canonical_credit(self):
        step=obs.submission_refusal('low-gas','issuer','issuer','GuardAccount',gas_limit=1)
        bindings={'$wallet:issuer':'issuer','$shard:issuer':0}
        network={'erd_max_gas_per_transaction':100,'erd_min_gas_price':1,
                 'erd_min_transaction_version':1}
        wire=obs.materialize(step,bindings,network)
        row={'request':{**wire,'signature':'signed','nonce':0},
             'submission_error':{'name':'BadRequest','message':'insufficient gas','status':400},
             'before':[{'block':{'nonce':1,'shard':0}}],
             'after':[{'block':{'nonce':2,'shard':0}}],
             'ordered_results':[],'ordered_logs':[],'receipt_commitments':[]}
        unchanged=[{'nonce':0,'balance':'100'}]
        with patch.object(obs,'compare_reads',return_value=unchanged):
            self.assertEqual(obs.verify_submission_refusal(step,row,bindings,network,['issuer'])['gas'],0)
            for mutate in ({'hash':'a'*64},{'history':{'status':'invalid'}},
                           {'ordered_logs':[{'events':[]}]},
                           {'submission_error':{'name':'BadRequest','message':'','status':400}},
                           {'submission_error':{'name':'Timeout','message':'no response','status':0}},
                           {'submission_error':{'name':'ServerError','message':'ambiguous','status':500}},
                           {'request':{**row['request'],'gasLimit':2}}):
                with self.subTest(mutate=mutate),self.assertRaises(obs.ObservationFailure):
                    obs.verify_submission_refusal(step,{**row,**mutate},bindings,network,['issuer'])
        with patch.object(obs,'compare_reads',side_effect=[unchanged,[{'nonce':1,'balance':'99'}]]):
            with self.assertRaises(obs.ObservationFailure):
                obs.verify_submission_refusal(step,row,bindings,network,['issuer'])

    def test_role_mode_requires_sealed_config_and_actual_status(self):
        manifest={'members':{'node/node':{'sha256':'a'*64},
                             'node/config/config_observer.toml':{'sha256':'b'*64},
                             'node/config/config_validator.toml':{'sha256':'c'*64}}}
        row={'role':'observer0','metrics':{'erd_chain_id':'local-testnet',
             'erd_is_syncing':0,'erd_shard_id':0},'binary_sha256':'a'*64,
             'config_sha256':'b'*64}
        step={'id':'observer0','kind':'role-mode','role':'observer0'}
        self.assertEqual(obs.role_mode_check(step,row,manifest,{}),
                         {'role':'observer0','shard':0,'chain_id':'local-testnet','syncing':0})
        for mutation in ({'config_sha256':'d'*64},
                         {'metrics':{**row['metrics'],'erd_is_syncing':1}},
                         {'role':'observer1'}):
            with self.assertRaises(obs.ObservationFailure):
                obs.role_mode_check(step,{**row,**mutation},manifest,{})
        network={'erd_chain_id':'local-testnet','erd_min_gas_price':1,
                 'erd_max_gas_per_transaction':2,'erd_min_transaction_version':1,
                 'selectedGuardianDelay':1}
        config={'role':'selected-config','binary_sha256':'a'*64,
                'config_sha256':{'observer':'b'*64,'validator':'c'*64},
                'network':network}
        self.assertEqual(obs.role_mode_check({'role':'selected-config'},config,manifest,network),
                         {'role':'selected-config','network':network})
        with self.assertRaises(obs.ObservationFailure):
            obs.role_mode_check({'role':'selected-config'},
                                {**config,'config_sha256':{'observer':'d'*64,'validator':'c'*64}},
                                manifest,network)
        self.assertEqual(obs.verify_segment_steps(
            {'steps':[step],'op05_part':None},[{'id':'observer0','row':row}],{},network,[],manifest=manifest),
            [('observer0',{'role':'observer0','shard':0,'chain_id':'local-testnet','syncing':0})])

    def test_reassignment_requires_same_validator_identity_and_final_observer_agreement(self):
        def status(shard,epoch,nonce):
            return {'erd_node_type':'validator','erd_is_syncing':0,
                    'erd_public_key_block_sign':'ab'*96,'erd_epoch_number':epoch,
                    'erd_shard_id':shard,'erd_current_round':nonce+2,
                    'erd_nonce':nonce,'erd_highest_final_nonce':nonce-1}
        h=lambda char:char*64
        row={'before':{'validator2':status(0,3,10)},
             'after':{'validator2':status(1,4,12)},
             'reconciled':[{'role':'validator2','shard':1,
                            'validator':status(1,4,14),
                            'observer':{'erd_shard_id':1,'erd_is_syncing':0,
                                        'erd_highest_final_nonce':13},
                            'validator_block':{'shard':1,'nonce':13,'round':15,
                                               'hash':h('a'),'stateRootHash':h('b')},
                            'observer_block':{'shard':1,'nonce':13,'round':15,
                                              'hash':h('a'),'stateRootHash':h('b')}}]}
        self.assertEqual(obs.reassignment_check(row),[('validator2',0,1)])
        selected={'steps':[{'id':'before_reassignment','kind':'checkpoint','reads':[]},
                           {'id':'reassignment','kind':'reassignment','roles':list(obs.ALL_ROLES)},
                           {'id':'after_reassignment','kind':'checkpoint','reads':[]}],
                  'op05_part':None}
        # The transcript integrator requires the complete eight-validator
        # roster; this narrow fixture tests the independent native predicate.
        with self.assertRaises(obs.ObservationFailure):
            obs.verify_segment_steps(selected,[{'id':'before_reassignment','row':{'observations':[],'value':[]}},
                {'id':'reassignment','row':row},
                {'id':'after_reassignment','row':{'observations':[],'value':[],'retained':[]}}],{}, {},[])
        full=copy.deepcopy(row)
        for index in range(8):
            role='validator'+str(index)
            if role=='validator2': continue
            old,new=status(0,3,10),status(0,4,12)
            old['erd_public_key_block_sign']=new['erd_public_key_block_sign']=f'{index+1:02x}'*96
            full['before'][role],full['after'][role]=old,new
        replay=[{'id':'before_reassignment','row':{'observations':[],'value':[]}},
                {'id':'reassignment','row':full},
                {'id':'after_reassignment','row':{'observations':[],'value':[],'retained':[]}}]
        result=obs.verify_segment_steps(selected,replay,{}, {},[])
        self.assertEqual(result[1],('reassignment',[('validator2',0,1)]))
        replay[2]['row']['value']=['different']
        with self.assertRaises(obs.ObservationFailure):
            obs.verify_segment_steps(selected,replay,{}, {},[])
        for change in ('identity','epoch','block','finality'):
            wrong=copy.deepcopy(row)
            if change=='identity': wrong['after']['validator2']['erd_public_key_block_sign']='cd'*96
            if change=='epoch': wrong['after']['validator2']['erd_epoch_number']=6
            if change=='block': wrong['reconciled'][0]['observer_block']['hash']=h('c')
            if change=='finality': wrong['reconciled'][0]['observer']['erd_highest_final_nonce']=11
            with self.subTest(change=change),self.assertRaises(obs.ObservationFailure):
                obs.reassignment_check(wrong)
    def test_launcher_selection_and_inventory_refuse(self):
        man={'ordinary_runtime_sha256':'a'*64,'sp218_observation_segment':'ac-supply','sp218_observation_seconds':338}
        self.assertEqual(launcher.session_phases(man,'session')[-2:],['sp218','shutdown'])
        self.assertEqual(launcher.session_phases({**man,'sp2_13_op05_roles':[[0,'observer']]},'session')[-3:],['sp218','shutdown','sp213exit'])
        for change in ({'ordinary_runtime_sha256':None},{'sp218_observation_seconds':339},{'sp218_observation_segment':42},
                       {'sp218_observation_segment':'../bad'},{'sp2_13_procedures':['op05']}):
            candidate=dict(man,**change)
            if candidate['ordinary_runtime_sha256'] is None: del candidate['ordinary_runtime_sha256']
            with self.subTest(change=change),self.assertRaises(SystemExit): launcher.session_phases(candidate,'session')
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);m=p/'manifest.json';m.write_text('{}')
            o=p/'overrides';o.write_text('export LOCALNET_MAX_SECONDS=600\n')
            names=('sp218-session.py','role_restart.py','restart_procedure.py','sp218_restart.py',
                   'sp218-u-setup.py','SP218_U_TIMING.json','p7-op01-runner.py','p7-native-runner.py',
                   'p7-campaign-runner.py','op01-breg.py','op01-record-common.py')
            for n in names: (p/n).write_text('# inert')
            inventory=p/'ordinary-runtime.sha256';inventory.write_text(''.join(hashlib.sha256((p/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in names))
            man.update(ordinary_runtime_sha256=hashlib.sha256(inventory.read_bytes()).hexdigest(),operator_env={'LOCAL_OVERRIDES':str(o)})
            step=launcher.sp213_step('sp218',man,m,'c'*64,p,'python3')
            self.assertEqual(step['timeout'],338)
            with self.assertRaisesRegex(SystemExit,'sealed lifetime selection'):
                launcher.sp213_step('sp218',
                    {**man,'sp218_feature_mode':'enabled','sp218_account_mode':'unmarked'},
                    m,'c'*64,p,'python3')
            self.assertEqual(step['argv'][3],str(p/'sp218-session.py'))
            (p/'sp218-session.py').write_text('# changed')
            with self.assertRaises(SystemExit): launcher.sp213_step('sp218',man,m,'c'*64,p,'python3')
    def test_restart_selected_part_requires_fresh_process_reload_and_all_shards(self):
        def record(part):
            rows=[]
            for slot in obs.ROLE_PARTS[part]:
                for label,args in [('persisted_store_validated',{'new_pid':2,'old_pid':1,'persisted_anchor':'anchor'}),
                                   ('reload_from_storage',{'genesis_only':False,'loaded_final_nonces':[5],'pre_stop_final_nonce':4}),
                                   ('shard_agreement',{'common_final_nonce':6,'above':5})]:
                    rows.append(dict(id=slot+'.'+label,status='PASS',observed=args))
            rows.extend(dict(id='reconciliation.shard_'+str(sh),status='PASS') for sh in obs.SHARDS)
            return dict(procedure='Runbook OP-05',status='PASS',checks=rows)
        for part in obs.ROLE_PARTS:
            valid=record(part)
            self.assertTrue(obs.runner_rpc({'command':'restart','part':part,'record':valid}))
            final=copy.deepcopy(valid);final['checks'].append({'id':'replacement_shutdown','status':'PASS'})
            obs.check_restart_completion(final,valid,part)
            with self.assertRaises(obs.ObservationFailure): obs.check_restart_completion(valid,valid,part)
            final["checks"][-1]["status"]="FAIL"
            with self.assertRaises(obs.ObservationFailure): obs.check_restart_completion(final,valid,part)
            for index,field,value in [(0,'new_pid',1),(1,'genesis_only',True),(1,'loaded_final_nonces',[]),(2,'common_final_nonce',5)]:
                changed=copy.deepcopy(valid);changed['checks'][index]['observed'][field]=value
                with self.assertRaises(obs.ObservationFailure): obs.restart_check(changed,obs.ROLE_PARTS[part])
            changed=copy.deepcopy(valid);changed['checks'][-1]['status']='FAIL'
            with self.assertRaises(obs.ObservationFailure): obs.restart_check(changed,obs.ROLE_PARTS[part])
            with self.assertRaises(obs.ObservationFailure): obs.restart_check(valid,obs.ROLE_PARTS[2 if part==1 else 1])

    def test_transcript_refuses_missing_reordered_or_duplicate_submission(self):
        selected={'name':'test','steps':[{'id':'a'},{'id':'b'}],'op05_part':None}
        h='a'*64
        funding={'kind':'sp218-funding','funding':[{'row':{'history':{'hash':'f'*64}}}]}
        a={'kind':'sp218-observation','id':'a','row':{'history':{'hash':'a'*64}}}
        b={'kind':'sp218-observation','id':'b','row':{'history':{'hash':'b'*64}}}
        terminal={'kind':'sp218-segment','name':'test','status':'PASS','manifest_sha256':h}
        submit=lambda x: {'kind':'sp218-submitted','hash':x[0]*64}
        rows=[submit('fund'),funding,submit('a'),a,submit('b'),b,terminal]
        self.assertEqual(obs.transcript_rows(rows,selected,h)[1],[a,b])
        for changed in ([terminal],rows[:-1],rows[:4]+rows[5:],rows+[terminal],
                        [*rows[:3],b,*rows[4:5],a,terminal], [*rows[:3],submit('a'),*rows[3:]],[*rows[:2],a,rows[2],*rows[4:]],
                        [*rows[:-1],dict(terminal,status='FAIL')], [*rows[:-1],dict(terminal,manifest_sha256='b'*64)]):
            with self.subTest(changed=changed),self.assertRaises(obs.ObservationFailure):
                obs.transcript_rows(changed,selected,h)
        role_status={r:{'erd_chain_id':'local-testnet','erd_is_syncing':0} for r in obs.ALL_ROLES}
        obs.check_role_status(role_status)
        del role_status['observer0']
        with self.assertRaises(obs.ObservationFailure): obs.check_role_status(role_status)

    @staticmethod
    def reward_evidence(version):
        import base64
        from types import SimpleNamespace
        raw=bytes([7])*32;staking=bytes([0]*9+[1]+[0]*20+[255,255])
        decode=SimpleNamespace(p9_bech32_decode=lambda a: {"staking":staking,"reward":raw}[a])
        genesis=[{"address":"owner","stakingvalue":"10"}]
        nodes={"initialNodes":[{"address":"owner","pubkey":"key"}]}
        enc=lambda c: base64.b64encode(bytes.fromhex(c*64)).decode()
        b={"hash":"a"*64,"nonce":5,"stateRootHash":"b"*64,"status":"on-chain","shard":obs.META,
           "epoch":2,"round":50,"prevBlockHash":"d"*64}
        n={**b,"hash":"c"*64,"nonce":6,"round":51,"prevBlockHash":b["hash"],"stateRootHash":"e"*64}
        a={"nonce":5,"epoch":2,"round":50,"prevHash":enc("d")}
        c={"nonce":6,"epoch":2,"round":51,"prevHash":enc("a")}
        info={"hash":b["hash"],"rootHash":b["stateRootHash"],"nonce":5}
        if version=="v3":
            a["epochChangeProposed"]=False
            a["lastExecutionResult"]={"executionResult":{"baseExecutionResult":{"headerHash":enc("d"),"headerNonce":4,"rootHash":enc("b")}}}
            c["epochChangeProposed"]=False
            c["executionResults"]=[{"executionResult":{"baseExecutionResult":{"headerHash":enc("a"),"headerNonce":5,"rootHash":enc("e")}}}]
            info["rootHash"]="e"*64
        else:
            a["rootHash"]=enc("b");c["rootHash"]=enc("e")
            if version=="pre-v3-scheduled":
                c["additionalData"]={"scheduledRootHash":enc("f")}
                info={"hash":n["hash"],"nonce":6,"rootHash":"f"*64}
        row={"pubkey":"key","address":"reward","body":{"scAddress":"staking","funcName":"getRewardAddress","args":["key"],"value":"0"},
             "response":{"code":"successful","error":"","data":{"blockInfo":info,"data":{"returnCode":"ok","returnMessage":"",
             "returnData":[base64.b64encode(raw.hex().encode()).decode()]}}}}
        status={"erd_shard_id":obs.META,"erd_highest_final_nonce":6}
        evidence={"selected":["new"],"direct":[{"address":"owner","total":"10"}],"delegated":[],"rewards":[row],
                  "block":b,"status":status,"rootProof":{"status":copy.deepcopy(status),
                  "headers":[{"block":copy.deepcopy(b),"native":a},{"block":n,"native":c}]}}
        return evidence,genesis,nodes,decode

    def test_live_reward_readback_is_bound_to_all_genesis_keys_and_final_root(self):
        evidence,genesis,nodes,decode=self.reward_evidence("v3")
        obs.check_stake_evidence(evidence,["new"],genesis,nodes,decode)
        self.assertNotEqual(evidence["block"]["stateRootHash"],evidence["rewards"][0]["response"]["data"]["blockInfo"]["rootHash"])
        for change in ("owner","reward","stake","root","key","return","final","hash","nonce","code","message"):
            e=copy.deepcopy(evidence); selected=["new"]
            d=e["rewards"][0]["response"]["data"]
            if change in ("owner","reward"): selected=[change];e["selected"]=selected
            elif change=="stake": e["direct"]=[]
            elif change=="root": d["blockInfo"]["rootHash"]="c"*64
            elif change=="key": e["rewards"]=[]
            elif change=="return": d["data"]["returnData"]=[]
            elif change=="final": e["status"]["erd_highest_final_nonce"]=4
            elif change=="hash": d["blockInfo"]["hash"]="d"*64
            elif change=="nonce": d["blockInfo"]["nonce"]=4
            elif change=="code": d["data"]["returnCode"]="user error"
            elif change=="message": d["data"]["returnMessage"]="native refusal"
            with self.subTest(change=change),self.assertRaises(obs.ObservationFailure):
                obs.check_stake_evidence(e,selected,genesis,nodes,decode)

    def test_reward_versioned_native_proof_and_refusals(self):
        for version in ("v3","pre-v3","pre-v3-scheduled"):
            evidence,genesis,nodes,decode=self.reward_evidence(version)
            def check(e):
                return obs.check_stake_evidence(e,["new"],genesis,nodes,decode)
            check(evidence)
            for field,value in (("rootHash","d"*64),("nonce",19),("hash","b"*64)):
                e=copy.deepcopy(evidence);e["rewards"][0]["response"]["data"]["blockInfo"][field]=value
                with self.subTest(version=version,field=field),self.assertRaises(obs.ObservationFailure):
                    check(e)
            for variant in ("missing","nonfinal","reverted","unknown","broken_chain","proof_absent"):
                e=copy.deepcopy(evidence);p=e["rootProof"]
                if variant=="missing": p["headers"].pop()
                elif variant=="nonfinal": p["status"]["erd_highest_final_nonce"]=5
                elif variant=="reverted": p["headers"][1]["block"]["status"]="reverted"
                elif variant=="unknown": p["headers"][0]["native"]["epochChangeProposed"]="unknown"
                elif variant=="broken_chain": p["headers"][1]["block"]["prevBlockHash"]="f"*64
                elif variant=="proof_absent": del e["rootProof"]
                with self.subTest(version=version,variant=variant),self.assertRaises(obs.ObservationFailure):
                    check(e)
            if version=="v3":
                for variant in ("none","duplicates","disagree","wrong_hash","wrong_nonce"):
                    e=copy.deepcopy(evidence);n=e["rootProof"]["headers"][1]["native"];r=n["executionResults"][0]
                    if variant=="none": n["executionResults"]=[]
                    elif variant=="duplicates": n["executionResults"].append(copy.deepcopy(r))
                    elif variant=="disagree":
                        other=copy.deepcopy(r);other["executionResult"]["baseExecutionResult"]["rootHash"]=n["prevHash"]
                        n["executionResults"].append(other)
                    elif variant=="wrong_hash": r["executionResult"]["baseExecutionResult"]["headerHash"]="bad"
                    elif variant=="wrong_nonce": r["executionResult"]["baseExecutionResult"]["headerNonce"]=4
                    with self.subTest(variant=variant),self.assertRaises(obs.ObservationFailure): check(e)
            if version=="pre-v3-scheduled":
                control=copy.deepcopy(evidence)
                check(control)
                e=copy.deepcopy(control)
                del e["rootProof"]["headers"][1]["native"]["additionalData"]["scheduledRootHash"]
                with self.assertRaises(obs.ObservationFailure): check(e)
                e=copy.deepcopy(control)
                e["rewards"][0]["response"]["data"]["blockInfo"]={"hash":e["block"]["hash"],"nonce":5,"rootHash":e["block"]["stateRootHash"]}
                with self.assertRaises(obs.ObservationFailure): check(e)
                check(control)

    def test_guardian_delay_and_pending_replacement(self):
        steps=obs.segment("guardian-delayed")["steps"]
        self.assertEqual([s["id"] for s in steps],
                         ["guardian.set","guardian.activate","guardian.guard","guardian.unguard","guardian.delayed_replace"])
        step=steps[0];row={"history":{"epoch":3}}
        after=[{} for _ in step["after"]];after[-1]={"pendingGuardian":{"activationEpoch":4}}
        obs.check_guardian_delay(step,row,after,{"selectedGuardianDelay":1})
        for epoch in (3,5,6):
            after[-1]["pendingGuardian"]["activationEpoch"]=epoch
            with self.assertRaises(obs.ObservationFailure): obs.check_guardian_delay(step,row,after,{"selectedGuardianDelay":1})

    def test_delayed_replacement_activation_cannot_start_from_another_segments_pending_guardian(self):
        prior = obs.segment("guardian-delayed")
        wallets = prior["wallets"]
        # A distinct genesis-local segment cannot borrow the active or
        # pending guardian from prior. Native SetGuardian must first make
        # one guardian active before submitting a delayed replacement.
        delayed_wait = dict(id="guardian.delayed_activate",kind="wait",
                            reads=[obs.read("guardian","same",guarded=False,active="remote1",activated=True)])
        minimal = [prior["steps"][0],prior["steps"][1],prior["steps"][-1],delayed_wait]
        self.assertEqual(obs.segment_planning_seconds(minimal,wallets,guardian_delay=2),420)
        self.assertEqual(obs.segment_planning_seconds(minimal,[],guardian_delay=2),360)
        with self.assertRaisesRegex(obs.ObservationFailure,"segment budget exceeded"):
            obs.plan_segment("guardian-delayed-activation",minimal,wallets,wait=True,guardian_delay=2)

        # Merely observing a second activation is inexpensive, but no
        # authenticated pending observation exists in a fresh segment.
        self.assertEqual(obs.segment_planning_seconds([delayed_wait],wallets,guardian_delay=2),220)
        bindings = {"$wallet:remote1":"ordinary-second-guardian"}
        active = [{"activeGuardian":{"address":"ordinary-second-guardian","activationEpoch":4}}]
        with self.assertRaisesRegex(obs.ObservationFailure,"no preceding pending"):
            obs.check_activation(delayed_wait,active,{},bindings)
        selected=obs.segment("guardian-delayed-activation")
        self.assertEqual(selected["steps"],obs.plan_segment("guardian-delayed-activation",minimal,wallets,wait=True)["steps"])
        self.assertEqual(selected["planning_seconds"],300)
        self.assertEqual(selected["wallets"],wallets)
        with self.assertRaisesRegex(obs.ObservationFailure,"segment budget exceeded"):
            obs.plan_segment("over-budget",prior["steps"]+[delayed_wait],wallets,wait=True)

    def test_guardian_configuration_is_selected_on_both_roles_and_refuses_differences(self):
        config = "[GeneralSettings]\n    SetGuardianEpochsDelay = 2 # native default\n    ChainParametersByEpoch = [\n"
        for epoch,duration,rounds in obs.EPOCH_SCHEDULE:
            config += f"        {{ EnableEpoch = {epoch}, RoundDuration = {duration}, RoundsPerEpoch = {rounds} }},\n"
        config += "    ]\n"
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            paths=[root/("config_"+role+".toml") for role in ("observer","validator")]
            for p in paths: p.write_text(config)
            obs.configure_guardian_delay(root)
            selected=config.replace("Delay = 2", "Delay = 1")
            for p in paths:
                self.assertEqual(p.read_text(),selected)
                self.assertEqual(obs.runner_rpc({"command":"guardian-config","config":p.read_text()}),1)
            for bad in (config, selected.replace("Delay = 1","Delay = 0"),
                        selected+"SetGuardianEpochsDelay = 1\n",
                        selected.replace("RoundsPerEpoch = 100","RoundsPerEpoch = 101"),
                        selected.replace("RoundDuration = 4000","RoundDuration = 5000")):
                with self.subTest(config=bad),self.assertRaises(obs.ObservationFailure):
                    obs.runner_rpc({"command":"guardian-config","config":bad})
            paths[0].write_text(config)
            paths[1].write_text(config.replace("Delay = 2","Delay = 3"))
            with self.assertRaises(obs.ObservationFailure): obs.configure_guardian_delay(root)
            self.assertEqual(paths[0].read_text(),config)

    def test_seal_requires_exact_runner_members_before_writing_roles(self):
        import os
        import subprocess
        from test_package import PackageTests,run
        from test_native_vm_artifacts import fixture_artifacts
        from test_public_receipts import populate_fixture_members
        with tempfile.TemporaryDirectory() as tmp:
            fx=PackageTests();fx.root=Path(tmp);fx.pkg=fx.root/'package';fx.cfg=fx.pkg/'node/config'
            fx.cfg.mkdir(parents=True)
            fixture_artifacts(fx.root/'fixture-modules',fx.pkg/'native-vm');fx.config_fixture()
            populate_fixture_members(fx.pkg)
            for name in ('initial-programme.bin','deployment-identity.bin'):
                (fx.cfg/name).write_bytes(b'inert fixture')
            for rel in ('node/node','node/termui','seednode/seednode','proxy/proxy','filegen/filegen'):
                f=fx.pkg/rel;f.parent.mkdir(exist_ok=True);f.write_bytes(b'inert fixture')
            src=fx.root/'sources.json'
            src.write_text(json.dumps({x:{'commit':'a'*40,'tree':'b'*40} for x in ('node','deploy','proxy','material')}))
            for f in ('monitor.py','monitor.sh'): (fx.root/f).write_text('inert fixture')
            (fx.cfg/'nodesSetup.json').write_text(json.dumps({'startTime':1500000001}))
            r=run('make-profile.py',fx.pkg,src);self.assertEqual(r.returncode,0,r.stderr)
            (fx.cfg/'walletKey.pem').write_text('inert fixture\n')
            (fx.cfg/'genesis.json').write_text(json.dumps([{'address':
                'erd1ncp8hzyju2g3keefjj030lc8s0qhfp2qyapf0m48pvgpgf89pudqx3y34x'}]))
            donor={'schema':'sp218-conserved-genesis-donor-v1','shard':2,
                   'genesis_sha256':hashlib.sha256((fx.cfg/'genesis.json').read_bytes()).hexdigest(),
                   'wallet_sha256':hashlib.sha256((fx.cfg/'walletKey.pem').read_bytes()).hexdigest(),
                   'address':json.loads((fx.cfg/'genesis.json').read_text())[0]['address']}
            (fx.root/'sp218-donor-public.json').write_text(json.dumps(donor))
            (fx.root/'sp218-generation-fixture.sha256').write_text('a'*64+'\n')
            issuer='erd1'+'a'*58
            (fx.cfg/'drwa-sp218-issuer.json').write_text(json.dumps({'issuer':issuer}))
            signers=fx.root/'signers-public.json'
            signers.write_text(json.dumps({'schema':'sp218-synthetic-public-signers-r1',
                                            'addresses':{'issuer':{'address':issuer}}}))
            signers_sha=hashlib.sha256(signers.read_bytes()).hexdigest()
            before=(fx.cfg/'config_validator.toml').read_bytes()
            def seal(name):
                return subprocess.run([sys.executable,str(HERE/'seal-package.py'),str(fx.root),str(fx.root)],
                    env={**os.environ,'DRWA_SP218_SEGMENT':name,'DRWA_SP2_13_PROCEDURES':'','DRWA_SP2_13_OP05_PART':'',
                         'DRWA_NATIVE_HISTORY_BYTES':'8388608','DRWA_NATIVE_HISTORY_ENTRIES':'32768',
                         'DRWA_SP218_ISSUER_PUBLIC_INPUT':str(signers),'DRWA_SP218_ISSUER_PUBLIC_SHA256':signers_sha},
                    capture_output=True,text=True)
            def refused(name):
                r=seal(name);self.assertNotEqual(r.returncode,0)
                self.assertEqual((fx.cfg/'config_validator.toml').read_bytes(),before)
                self.assertFalse((fx.root/'manifest.json').exists())
            refused('restart-same')
            prefix='ordinary-runner-source/packages/multiversx-execution-driver/'
            names=['sp218-session.py','sp218_restart.py','sp218-u-setup.py','SP218_U_TIMING.json','p7-op01-runner.py',
                   'p7-native-runner.py','p7-campaign-runner.py','op01-breg.py','op01-record-common.py',
                   prefix+'sp218-canonical.mjs',prefix+'sp218-runner.mjs',prefix+'sp218-runner-core.mjs',
                   prefix+'sp218-pair-keys.mjs',prefix+'sp218-u-sign.mjs',
                   prefix+'sp218-u-ordinary-sign.mjs',prefix+'test-sp218-u-sign.mjs',
                   prefix+'p7-hash-original.mjs',prefix+'sp218_observations.py']
            for name in names:
                path=fx.root/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_text('inert fixture')
            inv=fx.root/'ordinary-runtime.sha256'
            inv.write_text(''.join(hashlib.sha256((fx.root/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in names))
            refused('unknown')
            (fx.root/names[-1]).write_text('changed')
            refused('restart-same')
            (fx.root/names[-1]).write_text('inert fixture')
            r=seal('restart-same');self.assertEqual(r.returncode,0,r.stderr)
            man=json.loads((fx.root/'manifest.json').read_text())
            self.assertEqual(man['sp218_observation_segment'],'restart-same')
            self.assertEqual(man['sp218_observation_seconds'],338)
            self.assertEqual(man['sp2_13_op05_roles'],[[0,'observer'],[0,'validator'],[1,'observer'],[1,'validator']])
            self.assertNotIn('sp2_13_procedures',man)
            for name,record in [('sp218_launch.py',man['sp218_launcher']),
                                ('launch_startup_view.py',man['frozen_operator']['members']['launch_startup_view.py']),
                                ('sp218_qualified_launch_startup_view.py',man['sp218_qualified_operator'])]:
                content=(fx.root/'operator'/name).read_bytes()
                self.assertEqual(record,{'sha256':hashlib.sha256(content).hexdigest(),'bytes':len(content)})
                self.assertEqual(content,(HERE.parent/name).read_bytes())
            # Import the selected frozen entry point, then check its exact seal.
            import importlib.util
            spec=importlib.util.spec_from_file_location('selected_launcher',fx.root/'operator/sp218_launch.py')
            selected=importlib.util.module_from_spec(spec);spec.loader.exec_module(selected)
            selected.verify_launcher(man,fx.root/'manifest.json')
            for name in ('sp218_launch.py','launch_startup_view.py','sp218_qualified_launch_startup_view.py'):
                path=fx.root/'operator'/name
                old=path.read_bytes()
                path.write_bytes(old+b'\n# changed')
                with self.assertRaises(SystemExit): selected.verify_launcher(man,fx.root/'manifest.json')
                path.write_bytes(old)
            for name in ('monitor.sh','monitor.py'):
                path=fx.root/name
                old=path.read_bytes()
                path.write_bytes(old+b'\n# changed')
                with self.assertRaises(SystemExit): selected.verify_launcher(man,fx.root/'manifest.json')
                path.write_bytes(old)
            for change in ({'schema':'sp218-upstream-reference-v1'},{'node_build_selection':{}},
                           {'lifecycle_runtime_sha256':'a'*64},{'scope':'other'}):
                with self.assertRaises(SystemExit): selected.verify_launcher(dict(man,**change),fx.root/'manifest.json')

    def test_native_cap_refuses_before_funding(self):
        import importlib.util
        spec=importlib.util.spec_from_file_location("segment_session",HERE/'lifecycle/sp218-session.py')
        session=importlib.util.module_from_spec(spec);spec.loader.exec_module(session)
        selected=obs.segment("restart-same")
        self.assertEqual(session.procedure_deadline(0,600,200,selected),524)
        with self.assertRaises(ValueError): session.procedure_deadline(0,600,230,selected)
        with self.assertRaises(ValueError): session.procedure_deadline(0,100,200,selected)

    def test_native_op05_callback_before_replacement_shutdown_only_on_pass(self):
        from test_restart_procedure import rp,Harness,SENDER,RECEIVER
        for refusal in (False,True):
            h=Harness();h.world.complete();called=[]
            if refusal: h.world.head_mismatch=True
            def after(checks,roles):
                self.assertEqual(getattr(h,'stops',0),0)
                self.assertEqual(rp.overall(checks),rp.PASS)
                called.append(len(roles))
            checks,_=sp218_restart.op05(h.context(),{0:SENDER,1:RECEIVER},after)
            self.assertEqual(bool(called),not refusal)
            self.assertEqual(h.stops,1)
            self.assertEqual(rp.overall(checks),rp.FAIL if refusal else rp.PASS)

if __name__=='__main__': unittest.main()
