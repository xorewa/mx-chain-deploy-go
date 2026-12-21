#!/usr/bin/env python3
from pathlib import Path
import hashlib,importlib.util,json,shutil,sys,os,tomllib,re,shlex
from native_vm_artifacts import release_identity
from node_build_selection import QUALIFICATION, NATIVE_RECEIPT_CONTRACT, bound_selection, executable_selection
from package_layout import package_tmux_socket,NATIVE_TMUX_SESSIONS
import role_binding
assembly=Path(sys.argv[1]).resolve(strict=True); pkg=assembly/'package'; cfg=pkg/'node/config'
if any(p.is_symlink() or not (p.is_dir() or p.is_file()) for p in pkg.rglob('*')):
 raise ValueError('package contains a nonregular member')
for role in ('validator', 'observer'):
 section=re.search(r'(?ms)^\[StoragePruning\]\n.*?(?=^\[|\Z)',(cfg/f'config_{role}.toml').read_text())
 if section is None: raise ValueError(f'{role}: StoragePruning section missing')
 pruning=tomllib.loads(section.group())['StoragePruning']
 if (pruning['NumEpochsToKeep'] < 4 or pruning['NumActivePersisters'] != 4 or
     pruning['AssumedPeersNumActivePersisters'] != 4):
  raise ValueError(f'{role}: DRWA active storage width differs')
tmux_socket=package_tmux_socket(assembly)
node_source=Path(sys.argv[2]).resolve(strict=True)
src=Path(__file__).resolve().parent.parent
release=json.loads((cfg/'release.json').read_text())
if release.get('native_vm_artifacts') != release_identity(pkg/'native-vm'):
 raise ValueError('native VM artifacts differ from release preimage')
mode=sys.argv[3] if len(sys.argv)>3 else 'ordinary'
if mode not in ('ordinary',QUALIFICATION): raise ValueError('unknown node build selection')
# Every role's startup record carries the separately selected NativeHistory window (Node Round 52+ launcher
# config.sh requireNativeDRWANativeHistory and start.sh refuse a record without it). The only admitted selection is
# the labelled SYNTHETIC X65 R2 pair under owner entry 254, engineering and loopback localnet only (entry 296):
# evidence/f_lanes/x65-r2-x76-native-history-20261216/ADMIT.txt. The operator states it explicitly; any other value
# needs a new admission, so it refuses here rather than at start.
ADMITTED_NATIVE_HISTORY={'Bytes':8388608,'Entries':32768}
history_bytes=os.environ.get('DRWA_NATIVE_HISTORY_BYTES','')
history_entries=os.environ.get('DRWA_NATIVE_HISTORY_ENTRIES','')
if (not history_bytes.isdecimal() or not history_entries.isdecimal() or
        int(history_bytes)<=0 or int(history_entries)<=0):
 raise ValueError('every role needs admitted NativeHistory Bytes and Entries')
native_history={'Bytes':int(history_bytes),'Entries':int(history_entries)}
if native_history!=ADMITTED_NATIVE_HISTORY:
 raise ValueError('NativeHistory selection differs from the X65 R2 admission (entry 254)')
# SP2-13: one sealed procedure per package, run by the launcher before shutdown.
SP2_13_PROCEDURES={'':None,'op05':['op05'],'composed':['composed'],'op10':['op10']}
# Per-role bounds (seconds) the procedures read from the manifest (role_restart.restart_bounds).
# stop_seconds, derived from the pinned node (node/nodeRunner.go at 286d0e6590): after SIGINT, waitForSignal
# (:1181) waits for closeAllComponents, which first sleeps closeComponentsDelay (:1841), the RoundDuration of the
# chain parameters current at start (:725; config_*.toml ChainParametersByEpoch: 4000 ms for the epoch-0 start of
# every sealed role), and force-closes after maxTimeToClose (:81, 10 s) + closeComponentsDelay (:1221) = 14 s. The
# exit path after waitForSignal returns has no bound of its own; no margin is added. 14 s is therefore the stop
# floor each role keeps free in its budget (role_restart.stop_floor, checked dry and live), not a bound of the
# process exit: every exit wait is bounded by the sealed OP-05 budget instead (role_restart.RoleRestarter).
# The other bounds were measured in the attempt-12 node logs (build/f1r22n12-session view-node_working_dirs/*/logs):
# process start to storageBootstrapper load 11.5-16.3 s. Rounds are 600 ms from epoch 2.
SP2_13_BOUNDS={'stop_seconds':14,'ready_seconds':24,'reload_seconds':2,'agreement_seconds':6,'spare_seconds':60}
# The OP-05 role set, one observer and one validator of every shard in plan order (shards 0, 1, 2, then the
# metachain), split in two packages (coordinator decision, 7 Dec): each part's roles at stop+ready+reload+agreement
# fit the OP-05 cap, 600 - 60 spare - about 202 s elapsed at OP-05 = about 338 s; eight roles do not.
SP2_13_OP05_PARTS={'1':[[0,'observer'],[0,'validator'],[1,'observer'],[1,'validator']],
                   '2':[[2,'observer'],[2,'validator'],['metachain','observer'],['metachain','validator']]}
# The composed fault (lifecycle/composed_fault.py) reads these from the manifest (composed_bounds), checked against
# the cap before its one submission together with two restarts at the bounds above. canonical_seconds: the sealed
# read-only reconciliation polls observeOrdinary (lifecycle/ordinary-observation.mjs:5, :20) and
# observeOrdinaryCanonical (lifecycle/ordinary-canonical.mjs:301, :335) at most 25 times each 2000 ms apart = 100 s,
# plus a chosen 20 s, not measured, for the runner's start and its reads. submit_seconds (the runner's start, one
# network-config and one nonce read, one send; also the read-only pair selection) and window_seconds (submission to
# the source execution; 600 ms rounds from epoch 2 make 20 s about 33 rounds) are chosen bounds, not measurements.
# fund_seconds (the one same-shard funding of the fresh sender: one send, its process result, and the read-only final
# readback on the source observer; about 66 rounds at 600 ms) is a chosen bound, not a measurement; checked with the
# rest against the cap before the funding.
SP2_13_COMPOSED_BOUNDS={'submit_seconds':20,'window_seconds':20,'canonical_seconds':120,'fund_seconds':40}
sp2_13=os.environ.get('DRWA_SP2_13_PROCEDURES','')
if sp2_13 not in SP2_13_PROCEDURES: raise ValueError('unknown SP2-13 procedure selection')
op05_part=os.environ.get('DRWA_SP2_13_OP05_PART','')
if (op05_part in SP2_13_OP05_PARTS) != (sp2_13=='op05') or (sp2_13=='composed' and op05_part!=''):
 raise ValueError('unknown SP2-13 OP-05 part selection')
if sp2_13=='op10':
 if (mode!='ordinary' or op05_part or os.environ.get('DRWA_ORDINARY_TRANSACTIONS','0')!='0'
     or os.environ.get('DRWA_LIFECYCLE_PROOF','0')!='0'
     or any((assembly/name).exists() or (assembly/name).is_symlink() for name in ('ordinary-runtime.sha256','lifecycle-runtime.sha256'))):
  raise ValueError('OP-10 passive selection refuses other runtime selections or OP-05 parts')
 if any((assembly/name).read_bytes() != (Path(__file__).resolve().parent/'templates'/name).read_bytes()
        for name in ('monitor.py','monitor.sh')):
  raise ValueError('OP-10 monitor differs from selected source')
elif sp2_13 and (mode!='ordinary' or not (assembly/'ordinary-runtime.sha256').is_file()):
 raise ValueError('SP2-13 procedures are sealed only with the ordinary runtime')
sp218_name=os.environ.get('DRWA_SP218_SEGMENT','')
sp218=None
if sp218_name:
 if sp2_13 or mode!='ordinary' or not (assembly/'sp218-session.py').is_file() or not (assembly/'ordinary-runtime.sha256').is_file():
  raise ValueError('SP2-18 segment needs its sealed ordinary runtime only')
 sys.path.insert(0,str(Path(__file__).resolve().parent/'lifecycle'))
 from sp218_observations import segment
 sp218=segment(sp218_name)
 runtime={name:sha for sha,name in (line.split('  ',1) for line in (assembly/'ordinary-runtime.sha256').read_text().splitlines() if '  ' in line)}
 prefix='ordinary-runner-source/packages/multiversx-execution-driver/'
 for entry in ['sp218-session.py','sp218_restart.py','sp218-u-setup.py','SP218_U_TIMING.json','p7-op01-runner.py','p7-native-runner.py','p7-campaign-runner.py','op01-breg.py','op01-record-common.py',prefix+'sp218-canonical.mjs',prefix+'sp218-runner.mjs',prefix+'sp218-runner-core.mjs',prefix+'sp218-pair-keys.mjs',prefix+'sp218-u-sign.mjs',prefix+'sp218-u-ordinary-sign.mjs',prefix+'test-sp218-u-sign.mjs',prefix+'p7-hash-original.mjs',prefix+'sp218_observations.py']:
  if not (assembly/entry).is_file() or runtime.get(entry)!=hashlib.sha256((assembly/entry).read_bytes()).hexdigest():
   raise ValueError('SP2-18 runtime member is not sealed: '+entry)
qualification=None
if mode == QUALIFICATION:
 for role in ('validator','observer'):
  main=(cfg/f'config_{role}.toml').read_text()
  for key in ('NumActivePersisters','AssumedPeersNumActivePersisters'):
   if len(re.findall(r'(?m)^    '+key+r' = 4$',main)) != 1:
    raise ValueError('D16 active storage selection requires four epochs: '+role+' '+key)
 qualification=json.loads((assembly/'pinned/node-build-selection.json').read_text())
 actual=executable_selection(node_source,pkg/'node/node')
 if any(qualification[key]!=value for key,value in actual.items()):
  raise ValueError('copied qualification executable differs from original build')
 qualification=bound_selection(qualification,release,release['native_source']['node'],actual['executable'])
deploy_commit=release['native_source']['deploy']['commit']
def digest(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def member(p): return {'Path':str(p),'SHA256':digest(p),'Bytes':p.stat().st_size}
def jd(v):return json.dumps(v,ensure_ascii=True)
profile=json.loads((cfg/'profile.json').read_text())
OP01_FOUR_STEP_ONLY=('op01-compose.py','op01-exact-tuple.py','op01-route-probe.py','op01-preseal-template.json','op01-procedure-inventory.json',
 'op01-select-f5.py','op01-f5-signer.go','op01-f5-main.go','op01-f5-seal-verify','op01-f5-signer','op01-base-profile.json',
 'op01-genesis-appointment.bin','op01-f5-public-manifest.json','op01-f5-r1-selection.json','op01-genesis-hashes.json',
 'op01-node-tuple.json','op01-c04.json','op01-proof-inputs.json','op01-four-step.json')
# p7/op01-runner.py carries the enforcement gate of every P7 package; the OP01 four-step members select this check.
if any((pkg/'p7'/name).exists() for name in OP01_FOUR_STEP_ONLY):
 expected_base='446cfa4327cbe10ff6591b39563da4e76cd8d9e09d9a4af3773cd5fe6fd95489'
 expected_g6='b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908'
 expected_profile='cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c'
 expected_public='9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1'
 expected_selection='9320500a59c9f9a83f7ef62f5ac529cdeb410616ccd6713a9442677389ae38dd'
 expected_template='757b6287bee24bd9ec8bb47bf0f157c3e1d10953de854009a8f44c8a35bc8f5d'
 expected_inventory='29b2034eab32696883f00c02f3a9d2ef011c4229a868e5aca2c64d593ed084f5'
 if (not (pkg/'p7/op01-base-profile.json').is_file() or
     digest(pkg/'p7/op01-base-profile.json')!=expected_base or
     not (pkg/'p7/op01-genesis-appointment.bin').is_file() or
     not (pkg/'p7/op01-select-f5.py').is_file() or
     not (pkg/'p7/op01-compose.py').is_file() or
     not (pkg/'p7/op01-exact-tuple.py').is_file() or
     not (pkg/'p7/role_binding.py').is_file() or
     not (pkg/'p7/op01-route-probe.py').is_file() or
     (pkg/'p7/op01-route-probe.py').read_bytes()!=Path(__file__).with_name('p7-op01-route-probe.py').read_bytes() or
     not (pkg/'p7/round49-http-contract.json').is_file() or
     (pkg/'p7/round49-http-contract.json').read_bytes()!=Path(__file__).with_name('ROUND49_OP01_HTTP.json').read_bytes() or
     (pkg/'p7/role_binding.py').read_bytes()!=Path(__file__).with_name('role_binding.py').read_bytes() or
     not (pkg/'p7/op01-preseal-template.json').is_file() or
     digest(pkg/'p7/op01-preseal-template.json')!=expected_template or
     not (pkg/'p7/op01-procedure-inventory.json').is_file() or
     digest(pkg/'p7/op01-procedure-inventory.json')!=expected_inventory or
     not (pkg/'p7/op01-f5-main.go').is_file() or
     not (pkg/'p7/op01-f5-public-manifest.json').is_file() or
     digest(pkg/'p7/op01-f5-public-manifest.json')!=expected_public or
     not (pkg/'p7/op01-f5-r1-selection.json').is_file() or
     digest(pkg/'p7/op01-f5-r1-selection.json')!=expected_selection or
     (pkg/'synthetic-authority-private.json').exists() or
     digest(pkg/'p7/op01-genesis-appointment.bin')!=expected_g6 or
     digest(cfg/'initial-programme.bin')!=expected_g6 or
     digest(cfg/'drwa-synthetic-inputs.json')!=expected_profile or
     profile.get('initial_programme_g6_sha256')!=expected_g6 or
     profile.get('initial_programme_limits')!=json.loads((cfg/'drwa-synthetic-inputs.json').read_text()).get('initial_programme_limits')):
  raise ValueError('OP01 sealed genesis/profile selection differs')
 checker=importlib.util.spec_from_file_location('op01_procedure_check',Path(__file__).with_name('op01-check-procedures.py'))
 checked=importlib.util.module_from_spec(checker); checker.loader.exec_module(checked); checked.check(pkg)
 if (pkg/'p7/op01-four-step.json').is_file():
  selected=json.loads((pkg/'p7/op01-four-step.json').read_bytes())
  if (not (pkg/'p7/op01-node-tuple.json').is_file() or
      not (pkg/'p7/op01-proof-inputs.json').is_file() or
      not (pkg/'p7/op01-c04.json').is_file() or
      digest(pkg/'p7/op01-node-tuple.json')!=selected.get('node_tuple_sha256') or
      digest(pkg/'p7/op01-proof-inputs.json')!=selected.get('proof_inputs_sha256') or
      digest(pkg/'p7/op01-c04.json')!=selected.get('x70_c04_sha256')):
   raise ValueError('OP01 selected tuple/proof/C04 members differ')
  if selected.get('preseal_template_sha256')!=expected_template:
   raise ValueError('OP01 selected immutable input template differs')
 if (pkg/'p7/op01-node-tuple.json').is_file():
  # The tuple binds the configuration as this seal leaves it; refuse before anything is bound, never at launch.
  node_tuple=json.loads((pkg/'p7/op01-node-tuple.json').read_bytes())
  if node_tuple.get('config_sha256')!=role_binding.tuple_config_digests(cfg):
   raise ValueError('OP01 tuple config digests differ from the sealed configuration')
  if (node_tuple.get('node_commit')!=release['native_source']['node']['commit'] or
      node_tuple.get('source_tuple')!=release['native_source'] or
      node_tuple.get('binary_members')!=release.get('binary_members')):
   raise ValueError('OP01 tuple differs from the sealed release')
limits=profile['initial_programme_limits']
program,identity,db=role_binding.selection(cfg)
toml_fields=role_binding.toml_fields
for role in ('validator','observer'):
 if role_binding.SEALED in (cfg/f'config_{role}.toml').read_text(): raise ValueError('configuration already sealed')
for role in ('validator','observer'):
 with (cfg/f'config_{role}.toml').open('ab') as out: out.write(role_binding.binding(cfg).encode())
record=cfg/'drwa-startup-record.json'
data={'Mode':'original','ChainID':'local-testnet','GenesisEpoch':0,'MinimumMaxEverTokens':64,'MinimumRegistryProofBytes':1048576,'OriginalReleaseWaitMilliseconds':11000,'OriginalReleaseMaxBytes':895}
content=toml_fields(data)
for name,file in [('Nodes','nodesSetup.json'),('Overlay','drwa.toml'),('Profile','profile.json'),('Release','release.json')]:
 content+=f'\n[{name}]\n'+toml_fields(member(cfg/file))
content+='\n[Limits]\n'+toml_fields(limits)+'\n[Identity]\n'+toml_fields(identity)+'\n[Identity.DB]\n'+toml_fields(db)+'\n[[Programmes]]\n'+toml_fields(program)
roles=[]
for role,count in [('validator',8),('observer',4)]:
 for i in range(count):
  rid=role+str(i); wd=pkg/'node_working_dirs'/rid
  main=cfg/f'config_{role}.toml'
  content+='\n[[Roles]]\n'+toml_fields({'WorkingDirectory':str(wd),'OriginalDatabasePath':str(wd/'db/local-testnet')})+'\n[Roles.MainConfig]\n'+toml_fields(member(main))+'\n[Roles.NativeHistory]\n'+toml_fields(native_history)
  argv=['nice','-n','10','./node','-port',str((21500 if role=='validator' else 21100)+i),'--profile-mode','-log-save','-log-level','*:INFO,process/sync:DEBUG,epochStart/shardchain:DEBUG','--log-logger-name','--log-correlation','--use-health-service','-rest-api-interface',f'127.0.0.1:{(9500 if role=="validator" else 10000)+i}']
  if role=='observer': argv+=['-destination-shard-as-observer',str(i) if i<3 else 'metachain','-validator-key-pem-file','./config/validatorKey.pem','-sk-index',str(12-i-1)]
  else: argv+=['-sk-index',str(i)]
  argv+=['-working-directory',str(wd),'-config',str(main),'--nodes-setup-file',str(cfg/'nodesSetup.json'),'--drwa-config',str(cfg/'drwa.toml')]
  roles.append({'id':rid,'cwd':str(pkg/'node'),'argv':argv,'writer_leaves':['logs','stats','health-records','compiledSCStorage','temp']})
# Bind monitor's fixed read-only reassignment census to the actual sealed role arguments.
from templates.monitor import validate_reassignment_roles
validate_reassignment_roles(roles)
record.write_text(content)
anchor=f'{digest(record)}:{record.stat().st_size}:{record}'
for role in roles:
 role['argv']+=['--drwa-startup-record',anchor]
 if role['id'].startswith('observer'): role['argv']+=['-operation-mode','db-lookup-extension']
# Package-relative frozen operator, outside package to avoid recursive identity.
operator=assembly/'operator'; operator.mkdir(exist_ok=True)
for n in ('README.md','launch_startup_view.py','sdk_read_l8.cjs'):shutil.copy2(src/n,operator/n)
path_resolver=src/'public_manifest_paths.py'
shutil.copy2(path_resolver,operator/'public_manifest_paths.py')
shutil.copy2(path_resolver,assembly/'public_manifest_paths.py')
sys.path.insert(0,str(src))
from frozen_operator_manifest import record_frozen_operator
manifest_path=assembly/'manifest.json'
frozen=record_frozen_operator(deploy_commit,src,manifest_path)
# Native identity exactly as upstream script calculates (SHA256 of sorted NUL-terminated sha256sum records).
files=sorted((p for p in pkg.rglob('*') if p.is_file()),key=lambda p: os.fsencode('./'+str(p.relative_to(pkg))))
if any(p.is_symlink() for p in pkg.rglob('*')):
 raise ValueError('symbolic links are not sealed package members')
members={str(p.relative_to(pkg)):{'sha256':digest(p),'bytes':p.stat().st_size} for p in files}
raw=b''.join(members[str(p.relative_to(pkg))]['sha256'].encode()+b'  '+os.fsencode('./'+str(p.relative_to(pkg)))+b'\0' for p in files)
native=hashlib.sha256(raw).hexdigest()
gas=cfg/'gasSchedules/gasScheduleV9.toml'
sec=gas.read_bytes().split(b'[DRWACarrierCost]',1)[1]
genesis=json.loads((cfg/'nodesSetup.json').read_text())['startTime']
script=node_source/'scripts/testnet'
op={'preflight':{'argv':['/bin/bash',str(script/'preflight.sh'),'--expect-package-sha256',native],'cwd':str(pkg),'timeout_seconds':30},'start':{'argv':['/bin/bash',str(script/'start.sh'),'--expect-package-sha256',native],'cwd':str(pkg),'timeout_seconds':120},'health':{'argv':['/bin/bash',str(assembly/'monitor.sh')],'cwd':str(pkg),'timeout_seconds':300},'shutdown':{'argv':['/bin/bash',str(script/'stop.sh')],'cwd':str(pkg),'timeout_seconds':60}}
window_open = genesis-1200 if mode == QUALIFICATION else genesis-240
manifest={'schema':'f3-sealed-localnet-manifest-v1','package_root':str(pkg),'native_package_identity':{'sha256':native},'member_count':len(members),'members':members,'frozen_operator':frozen,'node':json.loads((cfg/'release.json').read_text())['native_source']['node'],'roles':roles,'clock':{'genesis_start':genesis,'operator_window':[window_open,genesis-15]},'termui':{'target_endpoint':'127.0.0.1:10001','argv':['./termui','--address','127.0.0.1:10001']},'tmux_socket':str(tmux_socket),'sessions':list(NATIVE_TMUX_SESSIONS),'proxy':{'loopback':'127.0.0.1:7950'},'gas_schedule':{'active_file':str(gas),'generated_sha256':digest(gas),'section_sha256':hashlib.sha256(b'[DRWACarrierCost]'+sec).hexdigest()},'operator_env':{'LOCAL_OVERRIDES':str(pkg/'local-overrides.sh'),'NATIVE_DRWA_STARTUP_RECORD':anchor,'NATIVE_DRWA_OVERLAY':str(cfg/'drwa.toml')},'operator_argv':op,'monitor_sha256':digest(assembly/'monitor.sh'),'monitor_python_sha256':digest(assembly/'monitor.py'),'public_path_resolver_sha256':digest(path_resolver),'scope':'owner-entry-154-synthetic-localnet-only','overlay_sha256':digest(cfg/'drwa.toml')}
y01_soak=os.environ.get('DRWA_Y01_SOAK','0')
if y01_soak not in ('0','1'):
 raise ValueError('unknown Y01 soak selector')
if y01_soak=='1':
 if mode!='ordinary': raise ValueError('Y01 soak requires a separate ordinary-mode assembly')
 from y01_soak_runtime import validate_sealed_selection
 manifest['y01_soak_runtime']=validate_sealed_selection(pkg,members)
 from y01_soak_funding import verify as verify_y01_soak_funding
 manifest['y01_soak_funding']=verify_y01_soak_funding(pkg,members)
elif 'soak/runtime-seconds' in members and not os.environ.get('DRWA_SP218_SEGMENT'):
 raise ValueError('unselected Y01 soak runtime member')
ext3_rehearsal=os.environ.get('DRWA_EXT3_V3_REHEARSAL','')
if ext3_rehearsal not in ('','1'):
 raise ValueError('unknown EXT-3 rehearsal selection')
if ext3_rehearsal:
 if mode!='ordinary' or os.environ.get('DRWA_ORDINARY_TRANSACTIONS','0')!='0' or os.environ.get('DRWA_LIFECYCLE_PROOF','0')!='0':
  raise ValueError('EXT-3 read-only rehearsal refuses transactions or lifecycle selection')
 epochs=tomllib.loads((cfg/'enableEpochs.toml').read_text())
 rounds=tomllib.loads((cfg/'enableRounds.toml').read_text())
 if (epochs['EnableEpochs']['SupernovaEnableEpoch']!=2 or
     rounds['RoundActivations']['SupernovaEnableRound']['Round']!='40'):
  raise ValueError('EXT-3 rehearsal activation differs from selected native configuration')
 manifest['ext3_v3_rehearsal']={'activation_epoch':2,'activation_round':40,'minimum_rounds_per_role':20}
 manifest['operator_argv']['health']['timeout_seconds']=600
if qualification is not None:
 manifest['node_build_selection']=bound_selection(qualification,release,manifest['node'],members['node/node'])
 manifest['d16_native_receipt_contract']=NATIVE_RECEIPT_CONTRACT
if (assembly/'lifecycle-runtime.sha256').is_file():
 # The lifecycle runner refuses without its sealed enforcement gate; refuse here, not at launch.
 lifecycle_runtime={name:sha for sha,name in (line.split('  ',1) for line in (assembly/'lifecycle-runtime.sha256').read_text().splitlines() if '  ' in line)}
 for entry in ('lifecycle-proof.py','p7-op01-runner.py'):
  if ((assembly/entry).is_symlink() or not (assembly/entry).is_file() or
      lifecycle_runtime.get(entry)!=digest(assembly/entry)):
   raise ValueError('lifecycle runtime requires the sealed DRWA enforcement gate: '+entry)
 manifest['lifecycle_runtime_sha256']=digest(assembly/'lifecycle-runtime.sha256')
 manifest['operator_argv']['health']['timeout_seconds']=500
if (assembly/'ordinary-runtime.sha256').is_file():
 if mode != 'ordinary' or 'lifecycle_runtime_sha256' in manifest:
  raise ValueError('ordinary runner cannot be combined with qualification or lifecycle proof')
 manifest['ordinary_runtime_sha256']=digest(assembly/'ordinary-runtime.sha256')
if (assembly/'p7-runtime.sha256').is_file():
 if mode != 'ordinary' or 'lifecycle_runtime_sha256' in manifest or 'ordinary_runtime_sha256' in manifest:
  raise ValueError('P7 runner requires its own ordinary-mode assembly')
 if 'p7/native-runner.py' not in members or 'p7/p7-static-review.py' not in members:
  raise ValueError('P7 runner package members missing')
 if 'p7/campaign-runner.py' not in members or 'p7/op01-runner.py' not in members:
  raise ValueError('P7 runner packages require the sealed DRWA enforcement gate (p7/campaign-runner.py, p7/op01-runner.py)')
 manifest['p7_runtime_sha256']=digest(assembly/'p7-runtime.sha256')
uq08=os.environ.get('DRWA_UQ08_PREPARATION','0')
if uq08 not in ('0','1'):
 raise ValueError('unknown UQ-08 preparation selector')
if uq08=='1':
 if mode != 'ordinary' or 'lifecycle_runtime_sha256' not in manifest or 'ordinary_runtime_sha256' in manifest or sp2_13:
  raise ValueError('UQ-08 preactivation runtime selection differs')
 part=os.environ.get('DRWA_UQ08_OP05_PART','')
 if part not in SP2_13_OP05_PARTS:
  raise ValueError('UQ-08 OP-05 part selection differs')
 if (cfg/'drwa-ceb-inputs.json').exists():
  raise ValueError('UQ-08 preactivation package has unselected CEB')
 for name in ('role_restart.py','uq08_restart_procedure.py','uq08_entry.py'):
  if not (assembly/'uq08'/name).is_file():
   raise ValueError('UQ-08 role fault interface missing: '+name)
 manifest['sp2_13_bounds']=dict(SP2_13_BOUNDS)
 manifest['sp2_13_op05_roles']=[list(role) for role in SP2_13_OP05_PARTS[part]]
 manifest['uq08_interface']={'scope':'preactivation','ceb':'missing-authenticated-input','op05_part':part}
if sp2_13=='op10':
 from launch_startup_view import OP10_OBSERVATIONS
 receipt_dir=assembly/'op10-receipt'
 receipt_dir.mkdir()
 (receipt_dir/'templates').mkdir()
 for relative in ('reassignment_receipt.py','templates/monitor.py'):
  shutil.copy2(Path(__file__).resolve().parent/relative,receipt_dir/relative)
 manifest['sp2_13_procedures']=['op10']
 manifest['sp2_13_op10']={'status':'REQUIRED_AT_LAUNCH',
  'observations':list(OP10_OBSERVATIONS),
  'receipt_sha256':digest(receipt_dir/'reassignment_receipt.py')}
elif SP2_13_PROCEDURES[sp2_13] is not None:
 manifest['sp2_13_procedures']=SP2_13_PROCEDURES[sp2_13]
 manifest['sp2_13_bounds']=dict(SP2_13_BOUNDS)
 if sp2_13=='op05':
  manifest['sp2_13_op05_roles']=[list(role) for role in SP2_13_OP05_PARTS[op05_part]]
 else:
  manifest['sp2_13_composed_bounds']=dict(SP2_13_COMPOSED_BOUNDS)
if sp218 is not None:
 if 'ordinary_runtime_sha256' not in manifest: raise ValueError('SP2-18 ordinary runtime missing')
 public_signers=Path(os.environ.get('DRWA_SP218_ISSUER_PUBLIC_INPUT',''))
 public_signers_sha=os.environ.get('DRWA_SP218_ISSUER_PUBLIC_SHA256','')
 if (not public_signers.is_file() or public_signers.is_symlink() or
     not re.fullmatch(r'[0-9a-f]{64}',public_signers_sha) or
     digest(public_signers)!=public_signers_sha):
  raise ValueError('SP2-18 selected public signers absent or changed')
 selected_signers=json.loads(public_signers.read_bytes())
 if (selected_signers.get('schema')!='sp218-synthetic-public-signers-r1' or
     selected_signers.get('addresses',{}).get('issuer',{}).get('address')!=
       json.loads((cfg/'drwa-sp218-issuer.json').read_bytes()).get('issuer')):
  raise ValueError('SP2-18 issuer and public signer selection differ')
 manifest['sp218_signers_public_sha256']=public_signers_sha
 if os.environ.get('DRWA_SP218_FEATURE_MODE'):
  from sp218_feature_overlay import manifest_selection
  manifest.update(manifest_selection(cfg,os.environ['DRWA_SP218_FEATURE_MODE'],
      os.environ.get('DRWA_SP218_ACCOUNT_MODE',''),os.environ.get('DRWA_SP218_FEATURE_SHA256','')))
 if manifest.get('sp218_feature_mode')=='enabled' and manifest.get('sp218_account_mode')=='unmarked':
  overrides=(pkg/'local-overrides.sh').read_text()
  profile=pkg/'soak/runtime-seconds'
  scope=pkg/'soak/runtime-scope'
  selected_lines=('export LOCALNET_MAX_SECONDS=6000\n',
                  'export LOCALNET_RUNTIME_PROFILE=package-u\n',
                  f'export LOCALNET_SOAK_PROFILE_FILE={shlex.quote(str(profile))}\n',
                  'export LOCALNET_SOAK_PROFILE_SHA256=46251acfc71ec25370b9130041437638dd8bb98c6ce57a89d869f39d826358d5\n',
                  f'export LOCALNET_RUNTIME_SCOPE_FILE={shlex.quote(str(scope))}\n',
                  'export LOCALNET_RUNTIME_SCOPE_SHA256=762e9e172482f8d25b18703c1a9a8440ff64edf8383b540aa89c2f9ce8574cbe\n')
  if (members.get('soak/runtime-seconds')!=
      {'sha256':'46251acfc71ec25370b9130041437638dd8bb98c6ce57a89d869f39d826358d5','bytes':5} or
      members.get('soak/runtime-scope')!=
      {'sha256':'762e9e172482f8d25b18703c1a9a8440ff64edf8383b540aa89c2f9ce8574cbe','bytes':10} or
      any(overrides.count(line)!=1 for line in selected_lines)):
   raise ValueError('SP2-18 U enabled profile is not the exact sealed 6000-second selection')
 elif 'soak/runtime-seconds' in members or 'soak/runtime-scope' in members:
  raise ValueError('SP2-18 ordinary profile contains an enabled U lifetime')
 donor_file=assembly/'sp218-donor-public.json'
 donor=json.loads(donor_file.read_text())
 if (donor.get('schema')!='sp218-conserved-genesis-donor-v1' or donor.get('shard')!=2 or
     donor.get('genesis_sha256')!=members['node/config/genesis.json']['sha256'] or
     donor.get('wallet_sha256')!=members['node/config/walletKey.pem']['sha256'] or
     donor.get('address') not in [x['address'] for x in json.loads((cfg/'genesis.json').read_text())]):
  raise ValueError('SP2-18 conserved genesis donor differs')
 manifest['sp218_donor_public']={'sha256':digest(donor_file),'record':donor}
 fixture_pin=assembly/'sp218-generation-fixture.sha256'
 selected_fixture=fixture_pin.read_text().strip()
 if len(selected_fixture)!=64 or any(c not in '0123456789abcdef' for c in selected_fixture):
  raise ValueError('SP2-18 generation fixture selection differs')
 manifest['sp218_generation_fixture_sha256']=selected_fixture
 manifest['sp218_ordinary_sdk_commit']='9a30824361d7f7099c3ad27d97b5c998c726a977'
 shutil.copy2(src/'sp218_launch.py',operator/'sp218_launch.py')
 shutil.copy2(src/'sp218_qualified_launch_startup_view.py',operator/'sp218_qualified_launch_startup_view.py')
 qualified=operator/'sp218_qualified_launch_startup_view.py'
 if digest(qualified)!='8ef4deb9bc158d31032c06c303fcbeb803f58797c2708a398febad5597d7deca':
  raise ValueError('SP2-18 selected U qualified operator differs')
 manifest['sp218_qualified_operator']={'sha256':digest(qualified),'bytes':qualified.stat().st_size}
 launcher=operator/'sp218_launch.py'
 manifest['sp218_launcher']={'sha256':digest(launcher),'bytes':launcher.stat().st_size}
 manifest['sp218_observation_segment']=sp218['name']
 manifest['sp218_observation_seconds']=sp218['seconds']
 if sp218['op05_part']:
  manifest['sp2_13_bounds']=dict(SP2_13_BOUNDS)
  manifest['sp2_13_op05_roles']=[list(role) for role in (SP2_13_OP05_PARTS['1'][:2] if sp218['op05_part']==3 else SP2_13_OP05_PARTS[str(sp218['op05_part'])])]
# A new manifest invalidates every receipt bound to the one it replaces: remove them before it changes, so no stale
# binding survives a reseal. public-receipts.sh is their one owning producer.
from public_receipts import LOADER_RECEIPT, OUTPUT_RECEIPT
for name in (LOADER_RECEIPT, OUTPUT_RECEIPT):
 (assembly/name).unlink(missing_ok=True)
from public_manifest_paths import public_manifest
manifest_path.write_text(json.dumps(public_manifest(manifest,assembly),indent=2,sort_keys=True)+'\n')
print('Native package identity:',native)
print('Manifest SHA-256:',digest(manifest_path))
