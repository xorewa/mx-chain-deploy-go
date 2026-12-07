#!/usr/bin/env python3
from pathlib import Path
import hashlib,json,shutil,sys,os,tomllib
from native_vm_artifacts import release_identity
from node_build_selection import QUALIFICATION, bound_selection, executable_selection
from package_layout import package_tmux_socket,NATIVE_TMUX_SESSIONS
assembly=Path(sys.argv[1]).resolve(strict=True); pkg=assembly/'package'; cfg=pkg/'node/config'
tmux_socket=package_tmux_socket(assembly)
node_source=Path(sys.argv[2]).resolve(strict=True)
src=Path(__file__).resolve().parent.parent
release=json.loads((cfg/'release.json').read_text())
if release.get('native_vm_artifacts') != release_identity(pkg/'native-vm'):
 raise ValueError('native VM artifacts differ from release preimage')
mode=sys.argv[3] if len(sys.argv)>3 else 'ordinary'
if mode not in ('ordinary',QUALIFICATION): raise ValueError('unknown node build selection')
qualification=None
if mode == QUALIFICATION:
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
limits=profile['initial_programme_limits']
identity={'Path':str(cfg/'deployment-identity.bin'),'SHA256':digest(cfg/'deployment-identity.bin'),'MaxBytes':2097152,'MaxChainIDBytes':13,'MaxHeaderBytes':1048576}
db={'MaxBatchSize':1,'BatchDelaySeconds':1,'MaxOpenFiles':1}
program={'Path':str(cfg/'initial-programme.bin'),'SHA256':digest(cfg/'initial-programme.bin')}
def toml_fields(d): return ''.join(f'{k} = {jd(v)}\n' for k,v in d.items())
for role in ('validator','observer'):
 p=cfg/f'config_{role}.toml'
 if 'DRWADeploymentIdentity' in p.read_text(): raise ValueError('configuration already sealed')
 with p.open('a') as out: out.write('\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\n'+toml_fields(program)+'\n[GeneralSettings.DRWADeploymentIdentity]\n'+toml_fields(identity)+'\n[GeneralSettings.DRWADeploymentIdentity.DB]\n'+toml_fields(db))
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
  content+='\n[[Roles]]\n'+toml_fields({'WorkingDirectory':str(wd),'OriginalDatabasePath':str(wd/'db/local-testnet')})+'\n[Roles.MainConfig]\n'+toml_fields(member(main))
  argv=['nice','-n','10','./node','-port',str((21500 if role=='validator' else 21100)+i),'--profile-mode','-log-save','-log-level','*:INFO,process/sync:DEBUG,epochStart/shardchain:DEBUG','--log-logger-name','--log-correlation','--use-health-service','-rest-api-interface',f'127.0.0.1:{(9500 if role=="validator" else 10000)+i}']
  if role=='observer': argv+=['-destination-shard-as-observer',str(i) if i<3 else 'metachain','-validator-key-pem-file','./config/validatorKey.pem','-sk-index',str(12-i-1)]
  else: argv+=['-sk-index',str(i)]
  argv+=['-working-directory',str(wd),'-config',str(main),'--nodes-setup-file',str(cfg/'nodesSetup.json'),'--drwa-config',str(cfg/'drwa.toml')]
  roles.append({'id':rid,'cwd':str(pkg/'node'),'argv':argv,'writer_leaves':['logs','stats','health-records','compiledSCStorage','temp']})
record.write_text(content)
anchor=f'{digest(record)}:{record.stat().st_size}:{record}'
for role in roles:
 role['argv']+=['--drwa-startup-record',anchor]
 if role['id'].startswith('observer'): role['argv']+=['-operation-mode','db-lookup-extension']
# Package-relative frozen operator, outside package to avoid recursive identity.
operator=assembly/'operator'; operator.mkdir(exist_ok=True)
for n in ('README.md','launch_startup_view.py','sdk_read_l8.cjs'):shutil.copy2(src/n,operator/n)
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
manifest={'schema':'f3-sealed-localnet-manifest-v1','package_root':str(pkg),'native_package_identity':{'sha256':native},'member_count':len(members),'members':members,'frozen_operator':frozen,'node':json.loads((cfg/'release.json').read_text())['native_source']['node'],'roles':roles,'clock':{'genesis_start':genesis,'operator_window':[genesis-240,genesis-15]},'termui':{'target_endpoint':'127.0.0.1:10001','argv':['./termui','--address','127.0.0.1:10001']},'tmux_socket':str(tmux_socket),'sessions':list(NATIVE_TMUX_SESSIONS),'proxy':{'loopback':'127.0.0.1:7950'},'gas_schedule':{'active_file':str(gas),'generated_sha256':digest(gas),'section_sha256':hashlib.sha256(b'[DRWACarrierCost]'+sec).hexdigest()},'operator_env':{'LOCAL_OVERRIDES':str(pkg/'local-overrides.sh'),'NATIVE_DRWA_STARTUP_RECORD':anchor,'NATIVE_DRWA_OVERLAY':str(cfg/'drwa.toml')},'operator_argv':op,'monitor_sha256':digest(assembly/'monitor.sh'),'monitor_python_sha256':digest(assembly/'monitor.py'),'scope':'owner-entry-154-synthetic-localnet-only','overlay_sha256':digest(cfg/'drwa.toml')}
if qualification is not None:
 manifest['node_build_selection']=bound_selection(qualification,release,manifest['node'],members['node/node'])
if (assembly/'lifecycle-runtime.sha256').is_file():
 manifest['lifecycle_runtime_sha256']=digest(assembly/'lifecycle-runtime.sha256')
 manifest['operator_argv']['health']['timeout_seconds']=500
manifest_path.write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
print('Native package identity:',native)
print('Manifest SHA-256:',digest(manifest_path))
