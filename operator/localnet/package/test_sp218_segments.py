import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'lifecycle'))
sys.path.insert(0,str(HERE.parent))
import sp218_observations as obs
import sp218_launch as launcher
import sp218_restart

class SegmentsTest(unittest.TestCase):
    def test_qualified_sp213_payload_and_native_grace_description_are_pinned(self):
        # Original reviewed blobs are from 310a006c9e3e71ca41fd6721553623ee035b3be4.
        # role_restart.py has the signed a570381 native-grace description correction only.
        expected = {
            'package/lifecycle/role_restart.py': '63d45b31aa77b73ff7699a673c761dda7c09a2b728f29d5b0ac109b17db1ad2c',
            'package/lifecycle/restart_procedure.py': '02708ae55b98b3cec0bebb3b69be1b7112e10d84363eea472b2f6626e4880f5a',
            'package/lifecycle/ordinary-canonical.mjs': 'f224a65800c63f2d5988bb83de4ea29993666c22950086fa96cfabc28d487ba8',
            'sp218_qualified_launch_startup_view.py': '8c66a0f14f9daebee2b93dd35fa7b5cf143ae3a3bd957cfd9d6ea30856fe050a',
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
        self.assertEqual(len(segments),31)
        covered=set()
        for name,segment in segments.items():
            self.assertLessEqual(segment['planning_seconds'],338)
            self.assertEqual(segment['seconds'],338)
            wallets=set(segment['wallets'])
            bindings=set()
            for step in segment['steps']:
                for key in ('sender','receiver','guardian','relayer'):
                    if step.get(key): self.assertIn(step[key],wallets|{'esdt-system'},(name,step['id'],key))
                if step.get('creates')=='token': bindings.add('$token:'+step['id'])
                if step.get('creates')=='nonce': bindings.add('$nonce:'+step['id'])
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
            names=('sp218-session.py','role_restart.py','restart_procedure.py','sp218_restart.py')
            for n in names: (p/n).write_text('# inert')
            inventory=p/'ordinary-runtime.sha256';inventory.write_text(''.join(hashlib.sha256((p/n).read_bytes()).hexdigest()+'  '+n+'\n' for n in names))
            man.update(ordinary_runtime_sha256=hashlib.sha256(inventory.read_bytes()).hexdigest(),operator_env={'LOCAL_OVERRIDES':str(o)})
            step=launcher.sp213_step('sp218',man,m,'c'*64,p,'python3')
            self.assertEqual(step['timeout'],338)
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
            before=(fx.cfg/'config_validator.toml').read_bytes()
            def seal(name):
                return subprocess.run([sys.executable,str(HERE/'seal-package.py'),str(fx.root),str(fx.root)],
                    env={**os.environ,'DRWA_SP218_SEGMENT':name,'DRWA_SP2_13_PROCEDURES':'','DRWA_SP2_13_OP05_PART':''},
                    capture_output=True,text=True)
            def refused(name):
                r=seal(name);self.assertNotEqual(r.returncode,0)
                self.assertEqual((fx.cfg/'config_validator.toml').read_bytes(),before)
                self.assertFalse((fx.root/'manifest.json').exists())
            refused('restart-same')
            prefix='ordinary-runner-source/packages/multiversx-execution-driver/'
            names=['sp218-session.py','sp218_restart.py',prefix+'sp218-canonical.mjs',prefix+'sp218-runner.mjs',prefix+'sp218-runner-core.mjs',prefix+'sp218-pair-keys.mjs',prefix+'sp218_observations.py']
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
