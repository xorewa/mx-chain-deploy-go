import copy
import hashlib
import importlib.util
import inspect
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import sys
import subprocess
import time
from test_public_receipts import fixture_receipts, READERS, OUTPUTS

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'lifecycle'))
import sp218_observations as obs
from role_restart import RestartRefused, LinuxProcesses
from sp218_restart import NativeReferenceRestarter, wait_native_health, stop_native_wrappers

spec=importlib.util.spec_from_file_location('reference',HERE/'upstream-reference.py')
ref=importlib.util.module_from_spec(spec);spec.loader.exec_module(ref)


class ReferenceTests(unittest.TestCase):
    def test_reference_storage_width_matches_selected_ordinary_configuration(self):
        source = ('[StoragePruning]\n    NumEpochsToKeep = 4\n'
                  '    NumActivePersisters = 3\n'
                  '    AssumedPeersNumActivePersisters = 3\n')
        expected = source.replace('Persisters = 3', 'Persisters = 4')
        self.assertEqual(ref.matched_storage_width(source), expected)
        for invalid in (source.replace('NumActivePersisters = 3', 'NumActivePersisters = 2'),
                        source + '    NumActivePersisters = 3\n'):
            with self.assertRaisesRegex(ValueError, 'reference storage width'):
                ref.matched_storage_width(invalid)

    def test_candidate_qualified_operator_is_in_exact_sealed_roster(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            operator = root / 'operator'
            operator.mkdir()
            frozen = ('README.md', 'launch_startup_view.py', 'sdk_read_l8.cjs')
            for name in (*frozen, 'sp218_launch.py', 'sp218_qualified_launch_startup_view.py'):
                (operator / name).write_text(name)
            selected = operator / 'sp218_qualified_launch_startup_view.py'
            man = {'frozen_operator': {'members': {name: ref.record(operator / name)
                                                  for name in frozen}},
                   'sp218_qualified_operator': ref.record(selected)}
            ref.verify_candidate_operator(root, man)
            extra = operator / 'unsealed.py'
            extra.write_text('unsealed')
            with self.assertRaisesRegex(ValueError, 'operator member roster differs'):
                ref.verify_candidate_operator(root, man)
            extra.unlink()
            selected.write_text('changed')
            with self.assertRaisesRegex(ValueError, 'qualified operator differs'):
                ref.verify_candidate_operator(root, man)

    def test_both_arms_require_same_genesis_minus_sixty_launch_second(self):
        candidate={'clock':{'genesis_start':1000,'operator_window':[760,985]}}
        reference=copy.deepcopy(candidate)
        self.assertEqual(ref.selected_pair_launch_at(candidate,reference,940),940)
        for now in (760,939,941,1000):
            with self.subTest(now=now),self.assertRaisesRegex(ValueError,'genesis minus 60'):
                ref.selected_pair_launch_at(candidate,reference,now)
        reference['clock']['genesis_start']=1001
        with self.assertRaisesRegex(ValueError,'genesis minus 60'):
            ref.selected_pair_launch_at(candidate,reference,940)

    def test_pair_requires_existing_actual_clock_stage_completion(self):
        with patch.object(ref.subprocess,'run') as run:
            ref.require_pair_staged_completion(Path('/selected/candidate'))
        args=run.call_args.args[0]
        self.assertEqual(args[1:4],['-I','-B',str(ref.HERE/'staged-window.py')])
        self.assertEqual(args[4:],['require-complete','/selected/candidate'])
        self.assertTrue(run.call_args.kwargs['check'])

    def test_pair_candidate_runs_pinned_start_time_refusals(self):
        from test_start_record_check import make_assembly
        good={'Bytes':8388608,'Entries':32768}
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(ref.require_candidate_start_record(make_assembly(Path(tmp),[good]*12)))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError,'candidate start-time refusal before the pair launch: .*'
                                        'requireNativeDRWANativeHistory refuses'):
                ref.require_candidate_start_record(make_assembly(Path(tmp),[good]*11+[None]))

    def test_pair_checks_candidate_start_record_before_admission_or_launch(self):
        source=inspect.getsource(ref.pair)
        check=source.index('require_candidate_start_record(candidate)')
        for later in ('admitted(r_admit','work.mkdir(','launch_command('):
            self.assertLess(check,source.index(later),later)

    def test_pair_prelaunch_requires_reviewed_checker_before_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);work=root/'work';work.mkdir()
            with patch.dict('os.environ',{},clear=True),self.assertRaisesRegex(ValueError,'prelaunch'):
                ref.require_pair_prelaunch(root/'reference',root/'candidate','a'*64,'b'*64,
                                           {'loader_receipt_sha256':'c'*64,'recipe_sha256':'d'*64},work)
            checker=root/'checker.py';checker.write_text('reviewed test-only checker')
            lock=root/'SOURCE_LOCK.json';lock.write_text(json.dumps({
                'prelaunch_checker_sha256':hashlib.sha256(checker.read_bytes()).hexdigest()}))
            lock_sha=hashlib.sha256(lock.read_bytes()).hexdigest()
            result={'status':'IDENTITY_ONLY_ADMISSIONS_AND_OWNER_GRANT_STILL_REQUIRED',
                    'case':'disabled.unmarked.ac-supply','source_lock_sha256':lock_sha,
                    'reference_manifest_sha256':'a'*64,'candidate_manifest_sha256':'b'*64,
                    'candidate_loader_receipt_sha256':'c'*64,'receipt_expectation_sha256':'d'*64}
            env={'RWA_SP218_PRELAUNCH_CHECK':str(checker),'RWA_SP218_SOURCE_LOCK':str(lock),
                 'RWA_SP218_SOURCE_LOCK_SHA256':lock_sha,'RWA_SP218_CASE_ID':result['case']}
            def offline_checker(argv,**_):
                Path(argv[6]).write_text(json.dumps(result))
            with patch.dict('os.environ',env),patch.object(ref.subprocess,'run',side_effect=offline_checker) as run:
                self.assertEqual(ref.require_pair_prelaunch(root/'reference',root/'candidate',
                    'a'*64,'b'*64,{'loader_receipt_sha256':'c'*64,'recipe_sha256':'d'*64},work),result)
                self.assertEqual(run.call_count,1)
                result['receipt_expectation_sha256']='e'*64
                with self.assertRaisesRegex(ValueError,'prelaunch identity differs'):
                    ref.require_pair_prelaunch(root/'reference',root/'candidate',
                        'a'*64,'b'*64,{'loader_receipt_sha256':'c'*64,'recipe_sha256':'d'*64},work)

    def test_pair_loader_receipt_requires_exact_fields_and_build_window(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            receipt={'schema':'drwa-public-loader-receipt-v1','completed_unix':120,
                     'e05':[{'role':'synthetic'}], 'manifest_sha256':'a'*64}
            path=root/'public-loader-receipt.json'
            path.write_text(json.dumps(receipt))
            expected={k:v for k,v in receipt.items() if k!='completed_unix'}
            actual=ref.bind_pair_loader_receipt(root,expected,100,130)
            self.assertEqual(actual['completed_unix'],120)
            self.assertEqual(actual['sha256'],hashlib.sha256(path.read_bytes()).hexdigest())
            for changed in ({**receipt,'manifest_sha256':'b'*64},
                            {**receipt,'completed_unix':99},
                            {**receipt,'completed_unix':131},
                            {**receipt,'unexpected':'x'}):
                path.write_text(json.dumps(changed))
                with self.assertRaises(ValueError):
                    ref.bind_pair_loader_receipt(root,expected,100,130)

    def test_pair_receipt_binding_checks_native_guard_and_records_exact_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);package=root/'package';package.mkdir()
            members={name:{'sha256':hashlib.sha256(name.encode()).hexdigest(),'bytes':len(name)}
                     for name in set(READERS)|set(OUTPUTS)|{'filegen/filegen','node/config/drwa.toml'}}
            manifest={'package_root':str(package),'members':members,
                      'node':{'commit':'1'*40,'tree':'2'*40},
                      'frozen_operator':{'canonical_deploy_commit':'3'*40},
                      'native_package_identity':{'sha256':'4'*64},
                      'gas_schedule':{'active_file':str(package/'node/config/gasSchedules/gasScheduleV9.toml')},
                      'roles':[{'id':'validator0'},{'id':'observer0'}],
                      'overlay_sha256':members['node/config/drwa.toml']['sha256']}
            (root/'manifest.json').write_text(json.dumps(manifest))
            manifest_sha,receipt=fixture_receipts(root,manifest)
            receipt_sha=hashlib.sha256((root/'public-loader-receipt.json').read_bytes()).hexdigest()
            spec={'schema':'sp218-pair-loader-receipt-v1',
                  'candidate_manifest_sha256':manifest_sha,
                  'candidate_package_sha256':'4'*64,
                  'build_started_unix':1,'build_finished_unix':1,
                  'expected_fields':{k:v for k,v in receipt.items() if k!='completed_unix'},
                  'actual_loader_receipt_sha256':receipt_sha}
            recipe=root/'recipe.json';recipe.write_text(json.dumps(spec))
            work=root/'work';work.mkdir()
            env={'RWA_SP218_RECEIPT_EXPECTED':str(recipe),
                 'RWA_SP218_RECEIPT_EXPECTED_SHA256':hashlib.sha256(recipe.read_bytes()).hexdigest()}
            with patch.dict('os.environ',env):
                binding=ref.pair_receipt_binding(root,manifest,manifest_sha,work)
                self.assertEqual(binding['loader_receipt_sha256'],receipt_sha)
                self.assertEqual(json.loads((work/'LOADER_RECEIPT_BINDING.json').read_text()),binding)
                (root/'public-loader-receipt.json').write_text(json.dumps({**receipt,'completed_unix':2}))
                with self.assertRaisesRegex(ValueError,'build window'):
                    ref.pair_receipt_binding(root,manifest,manifest_sha,work)
            with patch.dict('os.environ',{},clear=True),self.assertRaises(ValueError):
                ref.pair_receipt_binding(root,manifest,manifest_sha,work)

    def test_pair_barrier_waits_for_complete_row_and_refuses_advance(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'OBSERVATIONS.jsonl'
            first={'kind':'sp218-funding','segment':'fixture'}
            line=ref.json_bytes(first)
            path.write_bytes(line[:-1])
            self.assertIsNone(ref.wait_barrier_row(path,0))
            path.write_bytes(line)
            records,row,digest=ref.wait_barrier_row(path,0)
            self.assertEqual(records,[first])
            self.assertEqual(row,first)
            self.assertEqual(digest,hashlib.sha256(line).hexdigest())
            second={'kind':'sp218-observation','id':'A'}
            path.write_bytes(line+ref.json_bytes(second))
            with self.assertRaisesRegex(ValueError,'unreleased paired step advanced'):
                ref.wait_barrier_row(path,0)
            path.write_bytes(line+ref.json_bytes({'kind':'sp218-segment','status':'FAIL'}))
            with self.assertRaisesRegex(ValueError,'paired arm refused'):
                ref.wait_barrier_row(path,0)

    def test_pair_release_refuses_first_unequal_step_and_does_not_write_credit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            rows=[{'kind':'sp218-observation','id':'A','row':{'gas':7}},
                  {'kind':'sp218-observation','id':'A','row':{'gas':8}}]
            with self.assertRaisesRegex(ValueError,'paired step differs'):
                ref.release_equal_step(root,0,rows,lambda row: row['row'])
            self.assertEqual(list(root.iterdir()),[])
            ref.release_equal_step(root,0,[rows[0],copy.deepcopy(rows[0])],lambda row: row['row'])
            self.assertEqual(len(list(root.iterdir())),1)

    def test_native_health_requires_twenty_rounds_and_nonces_on_every_shard(self):
        first = {str(shard): {"round": 10, "nonce": 9} for shard in (0, 1, 2, 4294967295)}
        after = {str(shard): {"round": 30, "nonce": 29} for shard in (0, 1, 2, 4294967295)}
        lag = copy.deepcopy(after); lag["2"]["nonce"] -= 1
        samples = iter([first, lag, after])
        pauses = []
        wait_native_health(lambda: next(samples), clock=lambda: 0, sleep=pauses.append)
        self.assertEqual(pauses, [6])
        times = iter([0, 180])
        samples = iter([first, lag])
        with self.assertRaisesRegex(ValueError, "20 rounds"):
            wait_native_health(lambda: next(samples), clock=lambda: next(times), sleep=lambda _: None)
        with self.assertRaisesRegex(ValueError, "shard roster"):
            wait_native_health(lambda: {"0": first["0"]})

    def test_shutdown_signals_verified_child_without_arming_wrapper_kill_after(self):
        code = ("import signal,time; got=[]; signal.signal(signal.SIGINT,lambda *a:got.append(1));"
                "print('ready',flush=True);\nwhile not got: time.sleep(.05)\n"
                "time.sleep(6); print('closed',flush=True)")
        argv = [sys.executable, "-c", code]
        with tempfile.TemporaryDirectory() as tmp:
            start = time.monotonic()
            with subprocess.Popen(["/usr/bin/timeout", "--signal=INT", "--kill-after=5s", "600s", *argv],
                                  cwd=tmp, stdout=subprocess.PIPE) as p:
                self.assertEqual(p.stdout.readline(), b"ready\n")
                self.assertTrue(stop_native_wrappers([(p, argv, tmp)], start))
                self.assertEqual(p.returncode, 0)
                self.assertEqual(p.stdout.read(), b"closed\n")

    def test_shutdown_refuses_mismatched_child_and_never_credits_fallback(self):
        code = "import time; print('ready',flush=True); time.sleep(60)"
        argv = [sys.executable, "-c", code]
        with tempfile.TemporaryDirectory() as tmp:
            start = time.monotonic()
            with subprocess.Popen(["/usr/bin/timeout", "--signal=INT", "--kill-after=5s", "600s", *argv],
                                  cwd=tmp, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as p:
                self.assertEqual(p.stdout.readline(), b"ready\n")
                self.assertFalse(stop_native_wrappers([(p, [sys.executable, "-c", "different"], tmp)], start))
                self.assertNotEqual(p.returncode, 0)

    def test_binary_identity_requires_clean_exact_vcs(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary=Path(tmp)/'node';binary.write_bytes(b'nonexecutable fixture')
            module=ref.BINARIES['node/node'][1]
            info=f'node: go1.26.11\n\tpath\t{module}\n\tbuild\tvcs=git\n\tbuild\tvcs.revision={ref.NODE[0]}\n\tbuild\tvcs.modified=false\n\tbuild\t-trimpath=true'
            with patch.object(ref,'output',return_value=info):
                self.assertEqual(ref.binary_identity(binary,module,ref.NODE[0]),ref.record(binary))
            for wrong in ('',info.replace(ref.NODE[0],'a'*40),info.replace('false','true'),
                          info.replace(module,'other'),info+'\n\tbuild\t-tags=drwa_d16_qualification',
                          info.replace('vcs.revision=','unknown=')):
                with self.subTest(wrong=wrong[:20]),patch.object(ref,'output',return_value=wrong),self.assertRaises(ValueError):
                    ref.binary_identity(binary,module,ref.NODE[0])

    def test_exact_pinned_tree_and_clean_checkout(self):
        for values in [(ref.NODE[0],ref.NODE[1],''),('a'*40,ref.NODE[1],''),(ref.NODE[0],'b'*40,''),
                       (ref.NODE[0],ref.NODE[1],' M config')]:
            with patch.object(ref,'output',side_effect=values):
                if values==(ref.NODE[0],ref.NODE[1],''): ref.pinned(Path('/unused'),ref.NODE)
                else:
                    with self.assertRaises(ValueError): ref.pinned(Path('/unused'),ref.NODE)

    def test_config_projection_is_narrow_and_native_origin_is_not_a_candidate_copy(self):
        rel='node/config/config_observer.toml'
        raw=b'[GeneralSettings]\n    ChainID = "local-testnet"\n'
        suffix=b'\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\nPath = "sealed"\nSHA256 = "a"\n[GeneralSettings.DRWADeploymentIdentity]\nPath = "sealed"\n'
        self.assertEqual(ref.config_value(rel,raw),ref.config_value(rel,raw+suffix,True))
        self.assertNotEqual(ref.config_value(rel,raw),ref.config_value(rel,raw.replace(b'local-testnet',b'another')+suffix,True))
        for changed in (raw,raw+suffix+b'OrdinaryOption = false\n',raw+suffix+b'[Other]\n'):
            with self.assertRaises(ValueError):ref.native_projection(rel,changed)
        gas='node/config/gasSchedules/gasScheduleV9.toml'
        self.assertEqual(ref.config_value(gas,b'[Base]\nCost=1\n'),
                         ref.config_value(gas,b'[Base]\nCost=1\n[DRWACarrierCost]\nCost=2\n',True))
        with self.assertRaises(ValueError):ref.native_projection(gas,b'[DRWACarrierCost]\nCost=2\n[Other]\nCost=3\n')

    def test_input_identity_requires_same_native_files_genesis_vm_and_proxy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);rroot=root/'r';croot=root/'c'
            def put(root,rel,body):
                f=root/rel;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(body)
            for rel in ref.GENESIS:
                for where in (rroot,croot):put(where,rel,b'{}' if rel.endswith('.json') else b'fixture')
            for where in (rroot,croot):put(where,'native-vm/library.so',b'fixture VM')
            role_config = "[GeneralSettings]\n    SetGuardianEpochsDelay = 2\n    ChainParametersByEpoch = [\n"
            for epoch,duration,rounds in obs.EPOCH_SCHEDULE:
                role_config += f"        {{ EnableEpoch = {epoch}, RoundDuration = {duration}, RoundsPerEpoch = {rounds} }},\n"
            role_config += "    ]\n"
            suffix=b"\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\nPath = \"sealed\"\n[GeneralSettings.DRWADeploymentIdentity]\nPath = \"sealed\"\n"
            for where in (rroot,croot):
                for role in ("observer","validator"):
                    put(where,"node/config/config_"+role+".toml",role_config.encode()+(suffix if where==croot else b""))
                obs.configure_guardian_delay(where/"node/config")
            for rel in ('initial-programme.bin','deployment-identity.bin','drwa-synthetic-inputs.json',
                        'drwa-sp218-issuer.json','drwa.toml',
                        'profile.json','drwa-startup-record.json'):
                put(croot,'node/config/'+rel,b'candidate only')
            put(croot,'node/config/release.json',ref.json_bytes({'native_source':{'proxy':{'commit':ref.PROXY[0],'tree':ref.PROXY[1]}}}))
            def manifest(root):
                return {'members':{str(p.relative_to(root)):ref.record(p) for p in root.rglob('*') if p.is_file()},
                        'sp218_observation_segment':'ac-supply','clock':{'genesis_start':1},'ordinary_runtime_sha256':'b'*64}
            def compare():return ref.input_identity(manifest(rroot),manifest(croot),rroot,croot)
            self.assertEqual(len(compare()),64)
            for rel,content in ((ref.GENESIS[0],b'{"different":true}'),(ref.GENESIS[2],b'other wallet'),
                                ('native-vm/library.so',b'other VM'),('node/config/unselected.toml',b'extra = 1'),
                                ('node/config/config_observer.toml',role_config.encode()+suffix),
                                ('node/config/config_validator.toml',role_config.encode()+suffix)):
                f=croot/rel;old=f.read_bytes() if f.exists() else None
                put(croot,rel,content)
                with self.subTest(rel=rel),self.assertRaises(ValueError):compare()
                if old is None:f.unlink()
                else:f.write_bytes(old)
            put(croot,'node/config/release.json',ref.json_bytes({'native_source':{'proxy':{'commit':'a'*40,'tree':ref.PROXY[1]}}}))
            with self.assertRaises(ValueError):compare()

    def test_admission_exact_and_not_ambiguous(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'ADMIT.txt';sha='a'*64;native='b'*64
            text=f'manifest_sha256={sha}\nnative_identity={native}\nadmitted_by=coordinator\nbasis=review\n'
            man={'native_package_identity':{'sha256':native}}
            p.write_text(text);ref.admitted(p,man,sha)
            for bad in (text.replace(sha,'c'*64),text.replace(native,'c'*64),text.replace('basis=review','basis='),
                        text+'manifest_sha256='+sha+'\n',text.replace('admitted_by=coordinator\n','')):
                p.write_text(bad)
                with self.assertRaises(ValueError):ref.admitted(p,man,sha)

    def test_reference_route_refuses_drwa_config_even_with_valid_member_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);f=root/'config.toml';f.write_text('[GeneralSettings]\nChainID = "local-testnet"\n')
            ref.native_members_only(root,{'config.toml':ref.record(f)})
            for text in ('[GeneralSettings.DRWADeploymentIdentity]\nPath = "other"\n',
                         '[[GeneralSettings.DRWAInitialProgrammeInputs]]\n',
                         'DRWAEnabled = true\n','[DRWACarrierCost]\n'):
                f.write_text('[GeneralSettings]\n'+text)
                with self.subTest(text=text),self.assertRaises(ValueError):
                    ref.native_members_only(root,{'config.toml':ref.record(f)})
            for name in ('node/config/drwa.toml','node/config/initial-programme.bin','node/config/profile.json',
                         'node/config/deployment-identity.bin','node/config/release.json'):
                with self.subTest(name=name),self.assertRaises(ValueError):
                    ref.native_members_only(root,{name:{}})

    def test_reference_namespace_has_no_writable_package_config_or_startup_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);assembly=root/'assembly';work=root/'work';work.mkdir()
            lib=assembly/'package/native-vm/module/library.so';lib.parent.mkdir(parents=True);lib.touch()
            cmd=ref.launch_command(assembly,'a'*64,work,root/'ADMIT',root/'node',root/'proxy')
            self.assertEqual(cmd[0],'/usr/bin/bwrap')
            self.assertIn('--unshare-all',cmd);self.assertIn('--clearenv',cmd)
            self.assertIn('--cap-drop',cmd);self.assertIn('--die-with-parent',cmd)
            self.assertNotIn('--drwa-startup-record',cmd)
            binds=[cmd[i+2] for i,v in enumerate(cmd) if v=='--bind']
            self.assertEqual(binds,[str(work),*[str(assembly/'package'/x) for x in
                                              ('node_working_dirs','seednode/logs','proxy/logs')]])
            self.assertIn(str(root/'ADMIT'),cmd)

    def test_native_restart_uses_same_config_no_drwa_operand(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);wd=root/'node_working_dirs/observer0';wd.mkdir(parents=True)
            binary=root/'node/node';config=root/'node/config/config_observer.toml';config.parent.mkdir(parents=True)
            binary.write_bytes(b'fixture node');config.write_bytes(b'fixture native config')
            argv=['./node','-working-directory',str(wd),'-config',str(config),'-rest-api-interface','127.0.0.1:10000']
            man={'schema':ref.SCHEMA,'node':{'commit':ref.NODE[0],'tree':ref.NODE[1]},'package_root':str(root),
                 'roles':[{'id':'observer0','cwd':str(root/'node'),'argv':argv}],
                 'members':{'node/node':ref.record(binary),'node/config/config_observer.toml':ref.record(config)}}
            obj=object.__new__(NativeReferenceRestarter);obj.manifest=man;obj.processes=LinuxProcesses()
            actual=obj.static('observer0');self.assertEqual(actual['new_argv'],argv)
            self.assertEqual(actual['replaced_operands'],[]);self.assertEqual(actual['database'],str(wd/'db/local-testnet'))
            for bad in ({**man,'schema':ref.CANDIDATE},{**man,'node':{'commit':'a'*40,'tree':ref.NODE[1]}}):
                obj.manifest=bad
                with self.assertRaises(RestartRefused):obj.static('observer0')
            obj.manifest=man;config.write_bytes(b'changed')
            with self.assertRaises(RestartRefused):obj.static('observer0')

    def test_actual_runtime_modes_require_every_bound_role_and_clean_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            work=Path(tmp);(work/'reference').mkdir();(work/'candidate/out').mkdir(parents=True)
            root=Path(tmp)/'package';role={'id':'observer0','cwd':str(root/'node'),
                 'argv':['./node','-working-directory',str(root/'node_working_dirs/observer0'),
                         '-config',str(root/'node/config/config_observer.toml')]}
            r={'package_root':str(root),'clock':{'operator_window':[10,20]},'roles':[role],
               'members':{'node/node':{'sha256':'b'*64},'node/config/config_observer.toml':{'sha256':'c'*64}}}
            c={**r,'operator_env':{'NATIVE_DRWA_STARTUP_RECORD':'d'*64+':1:record'}}
            rr={'schema':'sp218-native-result-v1','manifest_sha256':'a'*64,'mode':'upstream','interfaces':['lo'],
                'exits':[0]*14,'elapsed_seconds':50,'started_unix':15,
                'roles':{'observer0':{'pid':123,'argv':role['argv'],'cwd':role['cwd'],
                                      'binary_sha256':'b'*64,'config_sha256':'c'*64}}}
            cr={'interfaces':['lo'],'start_inside_window':True,'operator_window':[10,20],'start_began_unix':15,
                'results':[{'name':v,'exit':0} for v in ('preflight','gascheck','start','health','status','sp218','shutdown')]}
            publisher={'issued':{'observer0':{'grant':{'role':'observer0','chain_id':'local-testnet',
                        'startup_record_sha256':'d'*64,'backing_path':str(root/'node_working_dirs/observer0/db/local-testnet')}}}}
            files=[work/'reference/RESULT.json',work/'candidate/out/RESULT.json',work/'candidate/OPERATOR_PUBLISHER_PRIVATE.json']
            values=[rr,cr,publisher]
            def write(values):
                for target,value in zip(files,values):target.write_bytes(ref.json_bytes(value))
            write(values);ref.verify_runtime_pair(r,c,'a'*64,work)
            for index,key,value in ((0,'mode','candidate'),(0,'interfaces',['lo','eth0']),(0,'exits',[0]),
                                    (0,'roles',{}),(0,'started_unix',21),(0,'elapsed_seconds',601),
                                    (1,'interfaces',[]),(1,'start_inside_window',False),(1,'results',[]),(2,'issued',{})):
                changed=copy.deepcopy(values);changed[index][key]=value;write(changed)
                with self.subTest(index=index,key=key),self.assertRaises(ValueError):
                    ref.verify_runtime_pair(r,c,'a'*64,work)
            changed=copy.deepcopy(values);changed[0]['roles']['observer0']['config_sha256']='e'*64;write(changed)
            with self.assertRaises(ValueError):ref.verify_runtime_pair(r,c,'a'*64,work)
            changed=copy.deepcopy(values);changed[2]['issued']['observer0']['grant']['startup_record_sha256']='e'*64;write(changed)
            with self.assertRaises(ValueError):ref.verify_runtime_pair(r,c,'a'*64,work)

    def test_pair_exact_reference_binding_and_each_observed_field(self):
        candidate={'schema':ref.CANDIDATE,'node':{'commit':'a'*40},'sp218_observation_segment':'ac-supply',
                   'clock':{'genesis_start':1},'ordinary_runtime_sha256':'b'*64}
        craw=ref.json_bytes(candidate)
        reference={**candidate,'schema':ref.SCHEMA,'node':{'commit':ref.NODE[0],'tree':ref.NODE[1]},
                   'matched_input_sha256':'c'*64,'candidate_manifest_sha256':hashlib.sha256(craw).hexdigest()}
        result={'segment':'ac-supply','wallets':['address'],'network':{'erd_chain_id':'local-testnet'},
                'funding':[{'request':'signed','history':{'fee':'1'},'receipt_commitments':['a']}],
                'results':[{'request':'signed','history':{'fee':'1'},'ordered_results':[],'ordered_logs':[],
                            'receipt_commitments':['a'],'before':{'balance':'2'},'after':{'balance':'1'}}]}
        with patch.object(obs,'verify_segment_transcript',side_effect=[result,result]):
            self.assertTrue(obs.verify_segment_pair([],[],ref.json_bytes(reference),craw,None))
        for key,value in [('schema',ref.CANDIDATE),('node',{'commit':ref.NODE[0],'tree':'d'*40}),
                          ('candidate_manifest_sha256','a'*64),('matched_input_sha256',None),
                          ('clock',{}),('ordinary_runtime_sha256','a'*64),('sp218_observation_segment','restart-same')]:
            changed={**reference,key:value}
            with self.subTest(key=key),self.assertRaises(obs.ObservationFailure):
                obs.verify_segment_pair([],[],ref.json_bytes(changed),craw,None)
        for key in result:
            different=copy.deepcopy(result);different[key]=None
            with self.subTest(key=key),patch.object(obs,'verify_segment_transcript',side_effect=[result,different]),self.assertRaisesRegex(obs.ObservationFailure,key):
                obs.verify_segment_pair([],[],ref.json_bytes(reference),craw,None)
        for key in result['results'][0]:
            different=copy.deepcopy(result);different['results'][0][key]=None
            with self.subTest(key=key),patch.object(obs,'verify_segment_transcript',side_effect=[result,different]),self.assertRaises(obs.ObservationFailure):
                obs.verify_segment_pair([],[],ref.json_bytes(reference),craw,None)


if __name__=='__main__': unittest.main()
