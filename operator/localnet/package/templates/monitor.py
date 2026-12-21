import hashlib,ipaddress,json,time,urllib.request,sys,subprocess,os,re
import http.client as http_client
from pathlib import Path
http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
PROC_ROOT=Path('/proc')
def require(condition, check, actual, expected, **context):
 if not condition:
  print(json.dumps({'kind':'ordinary-assertion-failure','check':check,'actual':actual,
                    'expected':expected,**context},sort_keys=True),flush=True)
  raise AssertionError(check)
def get(port,path):
 with http.open(f'http://127.0.0.1:{port}{path}',timeout=3) as r:
  require(r.status==200,'HTTP status',r.status,200,port=port,path=path)
  d=json.load(r)
 require(d['code']=='successful' and d['error']=='','API response',
         {'code':d['code'],'errorEmpty':d['error']==''},
         {'code':'successful','errorEmpty':True},port=port,path=path)
 return d
NET_TOKENS={'tcp':(12,17),'tcp6':(12,17),'udp':(13,),'udp6':(13,)}
def net_rows(name,text):
 # One complete /proc/net/<name> table: newline-terminated, its header, then rows of the kernel's form (slot,
 # local and remote address:port of the family's width, state, and the token count of the protocol); anything
 # else raises, never a shorter table.
 width=32 if name.endswith('6') else 8
 if not text.endswith('\n'):raise ValueError('socket table incomplete: '+name)
 lines=text[:-1].split('\n')
 if lines[0].split()[:2]!=['sl','local_address']:raise ValueError('socket table header differs: '+name)
 rows=[]
 for line in lines[1:]:
  f=line.split()
  if (len(f) not in NET_TOKENS[name] or not re.fullmatch(r'[0-9]+:',f[0])
      or not all(re.fullmatch('[0-9A-F]{%d}:[0-9A-F]{4}'%width,x) for x in f[1:3]) or not re.fullmatch('[0-9A-F]{2}',f[3])):
   raise ValueError('socket row incomplete: '+name)
  rows.append(f)
 return rows
def listeners():
 seen=0; bad=[]
 for name,family in (('tcp',4),('tcp6',6),('udp',4),('udp6',6)):
  with open('/proc/net/'+name) as fd:
   text=fd.read()
  for f in net_rows(name,text):
    if name.startswith('tcp') and f[3]!='0A':continue
    h,p=f[1].split(':'); raw=bytes.fromhex(h)
    addr=ipaddress.ip_address(raw[::-1] if family==4 else b''.join(raw[i:i+4][::-1] for i in range(0,16,4)))
    seen+=1
    if not(addr.is_loopback or (getattr(addr,'ipv4_mapped',None) and addr.ipv4_mapped.is_loopback)):bad.append(f'{name} {addr}:{int(p,16)}')
 if not seen or bad:raise RuntimeError(f'Listener check failed: {seen} sockets; non-loopback {bad}')
 return seen
def validator_placement(role, metrics):
 # Only the existing public status metrics; no key or raw identifier retained.
 # Missing data is explicitly unavailable and cannot establish reassignment.
 if not isinstance(metrics,dict):return {'role':role,'available':False}
 key=metrics.get('erd_public_key_block_sign')
 fields={k:metrics.get(v) for k,v in (
     ('epoch','erd_epoch_number'),('shard','erd_shard_id'),
     ('round','erd_current_round'),('nonce','erd_nonce'),
     ('highestFinalNonce','erd_highest_final_nonce'))}
 if (metrics.get('erd_node_type')!='validator' or type(metrics.get('erd_is_syncing')) is not int
     or metrics.get('erd_is_syncing')!=0
     or not isinstance(key,str) or not re.fullmatch(r'[0-9a-fA-F]{192}',key)
     or any(type(v) is not int or v<0 for v in fields.values())
     or fields['shard'] not in (0,1,2,4294967295)
     or not 0<fields['highestFinalNonce']<=fields['nonce']):
  return {'role':role,'available':False}
 return {'role':role,'available':True,'identitySha256':hashlib.sha256(bytes.fromhex(key)).hexdigest(),**fields}

def observed_reassignments(previous, current):
 # A passive observation is not a forced shuffle, admission or recovery claim.
 # Require the same public validator identity in adjacent epoch samples.
 # A repeated role or identity makes the corresponding sample ambiguous.
 def unique(rows):
  roles=[r['role'] for r in rows]
  identities=[r['identitySha256'] for r in rows if r['available']]
  return len(roles)==len(set(roles)) and len(identities)==len(set(identities))
 if not unique(previous) or not unique(current):return []
 by_role={row['role']:row for row in previous if row['available']}
 changes=[]
 for after in current:
  before=by_role.get(after['role'])
  if (before is not None and after['available']
      and before['identitySha256']==after['identitySha256']
      and after['epoch']==before['epoch']+1
      and after['round']>before['round'] and before['shard']!=after['shard']):
   changes.append({'role':after['role'],'before':before,'after':after})
 return changes

OBSERVER_PORT={0:10000,1:10001,2:10002,4294967295:10003}
def validate_reassignment_roles(roles):
 # The passive reader is bound to the fixed native topology. Check the sealed
 # role/port bindings before attributing a read to a validator or observer.
 expected={f'validator{i}':(9500+i,None) for i in range(8)}
 expected.update({f'observer{i}':(port,str(shard) if shard!=4294967295 else 'metachain')
                  for i,(shard,port) in enumerate(OBSERVER_PORT.items())})
 seen=set()
 def operand(argv,flag):
  hits=[i for i,x in enumerate(argv) if x==flag]
  if len(hits)!=1 or hits[0]+1>=len(argv):
   raise ValueError('reassignment role operand missing or ambiguous: '+flag)
  return argv[hits[0]+1]
 for row in roles:
  role=row['id']; argv=row['argv']
  if role not in expected or role in seen:
   raise ValueError('reassignment role census differs')
  seen.add(role)
  port,shard=expected[role]
  if operand(argv,'-rest-api-interface')!=f'127.0.0.1:{port}':
   raise ValueError('reassignment REST role binding differs: '+role)
  if shard is not None:
   if operand(argv,'-destination-shard-as-observer')!=shard:
    raise ValueError('reassignment observer shard binding differs: '+role)
  elif '-destination-shard-as-observer' in argv:
   raise ValueError('reassignment validator carries observer shard: '+role)
 if seen!=set(expected):
  raise ValueError('reassignment role census incomplete')
HEX64=re.compile(r'[0-9a-f]{64}')
def quiet_get(port,path):
 # The same loopback read as get(), returning None instead of reporting an assertion row.
 try:
  with http.open(f'http://127.0.0.1:{port}{path}',timeout=3) as r:
   d=json.load(r)
 except (OSError,ValueError,http_client.HTTPException):
  return None
 if not isinstance(d,dict) or d.get('code')!='successful' or d.get('error')!='':return None
 return d.get('data')
def block_coordinates(block,shard,nonce):
 if not isinstance(block,dict):return None
 c={k:block.get(k) for k in ('shard','nonce','round','hash','stateRootHash')}
 if (type(c['shard']) is not int or type(c['nonce']) is not int
     or c['shard']!=shard or c['nonce']!=nonce or type(c['round']) is not int or c['round']<0
     or not isinstance(c['hash'],str) or not HEX64.fullmatch(c['hash'])
     or not isinstance(c['stateRootHash'],str) or not HEX64.fullmatch(c['stateRootHash'])):return None
 return c
def reconcile_reassignment(change,read=None,clock=time.monotonic,sleep=time.sleep,deadline=None):
 # Runbook OP-10 (validate actual continuation and observer accuracy before affected service resumes): after a
 # detected placement change, the same public validator identity continues in its new shard, not syncing and
 # final above the change sample, and the new shard's sealed observer agrees with it on the block coordinates
 # (shard, nonce, round, hash, state root) at their common final nonce. Read-only; no node is changed.
 read=read or quiet_get
 role,after=change['role'],change['after']
 shard=after['shard']; vport=9500+int(role[len('validator'):]); oport=OBSERVER_PORT[shard]
 deadline=clock()+30 if deadline is None else deadline
 last=None
 while True:
  v=read(vport,'/node/status'); o=read(oport,'/node/status')
  vm=(v or {}).get('metrics') or {}; om=(o or {}).get('metrics') or {}
  placement=validator_placement(role,vm)
  last={'validator':placement,'observer':{'shard':om.get('erd_shard_id'),'syncing':om.get('erd_is_syncing'),
        'highestFinalNonce':om.get('erd_highest_final_nonce')}}
  if (placement['available'] and placement['identitySha256']==after['identitySha256'] and placement['shard']==shard
      and placement['epoch']>=after['epoch'] and placement['round']>=after['round']
      and type(om.get('erd_shard_id')) is int and om.get('erd_shard_id')==shard
      and type(om.get('erd_is_syncing')) is int and om.get('erd_is_syncing')==0
      and type(om.get('erd_highest_final_nonce')) is int):
   common=min(placement['highestFinalNonce'],om['erd_highest_final_nonce'])
   last['commonFinalNonce']=common
   if common>after['highestFinalNonce']:
    vb=block_coordinates(((read(vport,f'/block/by-nonce/{common}') or {}).get('block')),shard,common)
    ob=block_coordinates(((read(oport,f'/block/by-nonce/{common}') or {}).get('block')),shard,common)
    last.update(validatorBlock=vb,observerBlock=ob)
    if vb is not None and vb==ob:
     return {'role':role,'shard':shard,'status':'PASS','changeFinalNonce':after['highestFinalNonce'],**last}
  if clock()>=deadline:
   return {'role':role,'shard':shard,'status':'FAIL','changeFinalNonce':after['highestFinalNonce'],**last}
  sleep(1)
def reconcile_reassignments(changes,read=None,clock=time.monotonic,sleep=time.sleep,seconds=30):
 # The latest detected change of each validator is reconciled, within one shared bound.
 latest={}
 for change in changes:latest[change['role']]=change
 deadline=clock()+seconds
 return [reconcile_reassignment(c,read,clock,sleep,deadline) for _,c in sorted(latest.items())]

def report_reassignment_reconciliation(changes,reconcile=reconcile_reassignments):
 # OBSERVED is not a qualification result: each affected validator's continuation and its new shard observer's
 # agreement are reconciled before the session continues; a failed reconciliation fails the health step.
 reconciled=reconcile(changes)
 expected={c['role']:c['after']['shard'] for c in changes}
 actual=[(r.get('role'),r.get('shard')) for r in reconciled]
 complete=(len(actual)==len(expected) and all(type(shard) is int for _,shard in actual)
           and dict(actual)==expected)
 status=('NOT_APPLICABLE' if not changes and not reconciled else
         'PASS' if changes and complete and all(r['status']=='PASS' for r in reconciled) else 'FAIL')
 print(json.dumps({'kind':'passive-epoch-reassignment-reconciliation','status':status,
                   'validators':reconciled},sort_keys=True),flush=True)
 if status=='FAIL':
  raise RuntimeError('post-reassignment continuation or observer reconciliation failed')
 return status

def snapshot(placements=None, role_progress=None):
 rows={}
 for i,shard in enumerate([0,1,2,4294967295]):
  d=get(10000+i,'/node/status')['data']['metrics']
  context={'role':f'observer{i}','port':10000+i,'round':d['erd_current_round'],
           'nonce':d['erd_nonce'],'connectedNodes':d.get('erd_connected_nodes')}
  require(d['erd_shard_id']==shard,'observer shard',d['erd_shard_id'],shard,**context)
  require(d['erd_is_syncing']==0,'observer syncing',d['erd_is_syncing'],0,**context)
  if role_progress is not None:
   role_progress[f'observer{i}']=(d['erd_epoch_number'],d['erd_current_round'])
  rows[str(shard)]={'round':d['erd_current_round'],'nonce':d['erd_nonce'],'highest_final_nonce':d.get('erd_highest_final_nonce')}
 for i in range(8):
  d=get(9500+i,'/node/status')['data']['metrics']
  context={'role':f'validator{i}','port':9500+i,'round':d.get('erd_current_round'),
           'shard':d.get('erd_shard_id'),'connectedNodes':d.get('erd_connected_nodes')}
  require(d['erd_is_syncing']==0,'validator syncing',d['erd_is_syncing'],0,**context)
  require(d['erd_nonce']>=1,'validator nonce',d['erd_nonce'],{'minimum':1},**context)
  if role_progress is not None:
   role_progress[f'validator{i}']=(d['erd_epoch_number'],d['erd_current_round'])
  if placements is not None: placements.append(validator_placement(f'validator{i}',d))
 return rows
def confirm_termui_shard1(cmd, timeout=20, pane_target='sp2-termui:0.0'):
 # Same exact native pane identity; wait for the live UI to render it.
 deadline=time.monotonic()+timeout
 while True:
  try:
   p=subprocess.run(cmd+['capture-pane','-p','-t',pane_target],text=True,capture_output=True,check=True)
  except (OSError,subprocess.CalledProcessError):
   raise RuntimeError('TermUI pane observation unavailable') from None
  if re.search(r'\(Shard 1 - observer( - [^)]*)?\)',p.stdout): return
  if time.monotonic()>=deadline:
   require(False,'TermUI shard-1 observer identity not rendered within bound',
           {'matched':False},{'matched':True,'timeoutSeconds':timeout})
  time.sleep(2)

def pane_inventory(text):
 # Retain only the approved session names and numeric tmux/process identities,
 # not the arbitrary pane command or its output.
 sessions={}
 pane_ids=set()
 termui_command=None
 if not text.endswith('\n'):raise RuntimeError('invalid package pane inventory')
 for line in text[:-1].split('\n'):
  fields=line.split('\t')
  if len(fields)!=5:raise RuntimeError('invalid package pane inventory')
  name,sid,pane,pid,command=fields
  if name not in ('sp2-runtime','sp2-termui') or not re.fullmatch(r'\$[0-9]+',sid) or not re.fullmatch(r'%[0-9]+',pane) or not re.fullmatch(r'[1-9][0-9]*',pid):
   raise RuntimeError('invalid package pane identity')
  row=sessions.setdefault(name,{'session_id':sid,'panes':[]})
  if row['session_id']!=sid or pane in pane_ids:raise RuntimeError('inconsistent package pane identity')
  pane_ids.add(pane)
  if name=='sp2-termui':
   if command not in ('timeout','termui'):raise RuntimeError('TermUI pane command is not the native command')
   termui_command=command
  row['panes'].append({'pane_id':pane,'pane_pid':int(pid)})
 if set(sessions)!= {'sp2-runtime','sp2-termui'} or len(sessions['sp2-termui']['panes'])!=1 or sessions['sp2-runtime']['session_id']==sessions['sp2-termui']['session_id']:
  raise RuntimeError('native runtime and separate TermUI session inventory incomplete')
 return sessions,termui_command

def process_argv(process):
 # A complete /proc cmdline record only: NUL-terminated fields; an incomplete one raises, never a shorter argv.
 raw=(process/'cmdline').read_bytes()
 if not raw.endswith(b'\0'):raise ValueError('command line record incomplete')
 return raw[:-1].split(b'\0')

def termui_process_matches(pid,node_dir,expected):
 # Native terminal.sh execs timeout with the selected TermUI command. Do not
 # retain its full process arguments or private cwd.
 try:
  process=PROC_ROOT/str(pid)
  argv=process_argv(process)
  return (process/'cwd').resolve(strict=True)==node_dir and argv[-3:]==[x.encode() for x in expected]
 except (OSError,ValueError):
  return False

STAT_FIELDS=52
def stat_fields(process):
 # One complete /proc/<pid>/stat record: '<pid> (<comm>) <state> ' and 49 integers, newline-terminated, of this
 # pid; anything else raises, never a partial record. Never retain comm text.
 text=(process/'stat').read_text()
 close=text.rfind(')'); head=text[:close]
 if close<0 or not text.endswith('\n') or text[close+1:close+2]!=' ' or ' (' not in head or head.split(' (',1)[0]!=process.name:
  raise ValueError('stat record incomplete')
 fields=text[close+2:].split()
 if len(fields)!=STAT_FIELDS-2 or not re.fullmatch('[A-Za-z]',fields[0]) or not all(re.fullmatch('-?[0-9]+',f) for f in fields[1:]):
  raise ValueError('stat record incomplete')
 return fields
def process_identity(process):
 # Linux stat fields after the closing comm parenthesis: state (3),
 # parent PID (4), and process start ticks (22), from a complete record.
 fields=stat_fields(process)
 parent,ticks=fields[1],fields[19]
 if not re.fullmatch(r'[0-9]+',parent) or not re.fullmatch(r'[0-9]+',ticks):
  raise ValueError('invalid native process identity')
 return int(parent),int(ticks)

def timeout_child(pane,pid):
 # The native timeout has exactly one direct TermUI child. Do not scan any
 # other process or descendant. The kernel record is each child pid followed by one space (fs/proc/array.c
 # children_seq_show "%d "): exactly one complete entry, never a shorter or cut one.
 child=re.fullmatch(r'([1-9][0-9]*) ',(pane/'task'/str(pid)/'children').read_text())
 if child is None:
  raise ValueError('native TermUI timeout child unavailable')
 return int(child.group(1))

def executing_termui_image(pane_pid,pane_command,node_dir,expected,selected_digest):
 # Bind the executing image to the package pane, the direct timeout child
 # if present, the exact selected file inode, and the sealed file digest.
 # The process and relation are re-read after hashing. Only the allowlisted
 # result fields below are retained.
 try:
  pane=PROC_ROOT/str(pane_pid)
  before_pane=process_identity(pane)
  if not termui_process_matches(pane_pid,node_dir,expected):
   raise ValueError('native TermUI pane no longer matches')
  if pane_command=='timeout':
   if (pane/'exe').resolve(strict=True)!=Path('/usr/bin/timeout').resolve(strict=True):
    raise ValueError('native timeout executable differs')
   image_pid=timeout_child(pane,pane_pid)
   relation='timeout-child'
  elif pane_command=='termui':
   image_pid=pane_pid
   relation='direct'
  else:
   raise ValueError('native TermUI pane command differs')
  image=PROC_ROOT/str(image_pid)
  before_image=process_identity(image)
  if relation=='timeout-child' and before_image[0]!=pane_pid:
   raise ValueError('native TermUI process parent differs')
  binary=node_dir/'termui'
  if (image/'cwd').resolve(strict=True)!=node_dir or process_argv(image)!=[x.encode() for x in expected]:
   raise ValueError('native TermUI image command differs')
  exe=image/'exe'
  if exe.resolve(strict=True)!=binary:
   raise ValueError('native TermUI image location differs')
  with exe.open('rb') as f:
   if not os.path.samestat(os.fstat(f.fileno()),binary.stat()):
    raise ValueError('native TermUI image identity differs')
   digest=hashlib.file_digest(f,'sha256').hexdigest()
  if digest!=selected_digest:
   raise ValueError('native TermUI image digest differs')
  if process_identity(image)!=before_image or process_identity(pane)!=before_pane:
   raise ValueError('native TermUI process identity changed')
  if exe.resolve(strict=True)!=binary or not os.path.samestat(exe.stat(),binary.stat()) or (image/'cwd').resolve(strict=True)!=node_dir or process_argv(image)!=[x.encode() for x in expected]:
   raise ValueError('native TermUI process image changed')
  if relation=='timeout-child' and timeout_child(pane,pane_pid)!=image_pid:
   raise ValueError('native TermUI timeout child changed')
  return {'executing_pid':image_pid,'executing_start_ticks':before_image[1],
          'pane_relation':relation,'executing_binary_sha256':digest}
 except (OSError,ValueError,IndexError):
  raise RuntimeError('selected executing TermUI image could not be observed') from None

def selected_visibility(manifest,package_root):
 # Shared read-only package selection; no pane, process or network access.
 # The actual monitor separately observes the running image and status.
 try: root=Path(package_root).resolve(strict=True)
 except OSError: raise RuntimeError('sealed visibility package unavailable') from None
 if manifest['package_root']!=str(root) or manifest['tmux_socket']!=str(root/'operator.sock') or manifest['sessions']!=['sp2-runtime','sp2-termui']:
  raise RuntimeError('sealed native visibility layout differs')
 target='127.0.0.1:10001'
 expected=['./termui','--address',target]
 if manifest['termui']['target_endpoint']!=target or manifest['termui']['argv']!=expected:
  raise RuntimeError('sealed TermUI target differs')
 observer=[r for r in manifest['roles'] if r['id']=='observer1']
 if len(observer)!=1:raise RuntimeError('sealed shard-1 observer missing')
 argv=observer[0]['argv']
 for flag,value in (('-destination-shard-as-observer','1'),('-rest-api-interface',target)):
  if argv.count(flag)!=1 or argv[argv.index(flag)+1:argv.index(flag)+2]!=[value]:raise RuntimeError('sealed observer target differs')
 binary=root/'node'/'termui'
 member=manifest['members']['node/termui']
 try:
  if binary.is_symlink() or not binary.is_file() or binary.stat().st_size!=member['bytes']:
   raise RuntimeError('selected TermUI package binary differs')
  with binary.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
 except OSError:
  raise RuntimeError('selected TermUI package binary unavailable') from None
 if digest!=member['sha256']:raise RuntimeError('selected TermUI package binary differs')
 return root,target,expected,digest

def visibility_receipt(cmd,manifest,package_root):
 root,target,expected,digest=selected_visibility(manifest,package_root)
 try:
  result=subprocess.run(cmd+['list-panes','-a','-F','#{session_name}\t#{session_id}\t#{pane_id}\t#{pane_pid}\t#{pane_current_command}'],text=True,capture_output=True)
 except OSError:
  raise RuntimeError('package pane inventory unavailable') from None
 if result.returncode!=0:raise RuntimeError('package pane inventory unavailable')
 sessions,termui_command=pane_inventory(result.stdout)
 pane=sessions['sp2-termui']['panes'][0]
 if not termui_process_matches(pane['pane_pid'],root/'node',expected):
  raise RuntimeError('TermUI pane process does not name the selected command')
 confirm_termui_shard1(cmd,pane_target=pane['pane_id'])
 image=executing_termui_image(pane['pane_pid'],termui_command,root/'node',expected,digest)
 return {'termui_shard1':True,'sessions':sessions,'termui':{'target_endpoint':target,'observed_command':expected,'selected_package_binary_sha256':digest,**image}}

def v3_rehearsal_progress(first, current, selection):
 if selection != {'activation_epoch':2,'activation_round':40,'minimum_rounds_per_role':20}:
  raise ValueError('EXT-3 V3 rehearsal selection differs')
 if set(current)!={f'{kind}{i}' for kind,count in (('observer',4),('validator',8)) for i in range(count)}:
  raise ValueError('EXT-3 V3 role census differs')
 for role,(epoch,round_number) in current.items():
  if epoch>=2 and round_number>=40:
   first.setdefault(role,round_number)
 return len(first)==12 and all(current[role][0]>=2 and current[role][1]-first[role]>=20 for role in first)

def selected_runtime_manifest():
 path=Path(__file__).resolve().parent/'manifest.json'
 with path.open() as f: public=json.load(f)
 resolver=path.parent/'public_manifest_paths.py'
 expected=public.get('public_path_resolver_sha256')
 if not isinstance(expected,str) or not resolver.is_file() or resolver.is_symlink() or hashlib.sha256(resolver.read_bytes()).hexdigest()!=expected:
  raise RuntimeError('sealed public path resolver unavailable')
 import importlib.util
 spec=importlib.util.spec_from_file_location('selected_public_manifest_paths',resolver)
 module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
 return module.runtime_manifest(public,path.parent)

def main():
 try:
  selection=selected_runtime_manifest().get('ext3_v3_rehearsal')
 except FileNotFoundError:
  # The existing ordinary receipt check below owns the missing-manifest
  # refusal, after its normal observation and reconciliation sequence.
  selection=None
 if selection is not None and selection!={'activation_epoch':2,'activation_round':40,'minimum_rounds_per_role':20}:
  raise RuntimeError('EXT-3 V3 rehearsal selection differs')
 first_v3={}
 previous=[]
 start=snapshot(previous)
 print(json.dumps({'kind':'passive-epoch-initial-placements','validatorPlacements':previous},
                  sort_keys=True),flush=True)
 deadline=time.monotonic()+(540 if selection is not None else 180)
 changes=[]
 while True:
  count=listeners()
  current=[]
  if selection is None:
   h=snapshot(current)
  else:
   role_progress={}
   h=snapshot(current,role_progress)
  changes.extend(observed_reassignments(previous,current))
  print(json.dumps({'sample_unix':time.time(),'listeners':count,'heights':h,
                    'validatorPlacements':current}),flush=True)
  previous=current
  if selection is None:
   if all(h[k]['round']-start[k]['round']>=20 and h[k]['nonce']-start[k]['nonce']>=20 for k in start): break
  elif v3_rehearsal_progress(first_v3,role_progress,selection):
   print(json.dumps({'kind':'ext3-v3-original-rounds','first_v3_round':first_v3,
                     'last':role_progress,'minimum_rounds_per_role':20},sort_keys=True),flush=True)
   break
  if time.monotonic()>=deadline:raise RuntimeError('20 rounds of observed block production not achieved')
  time.sleep(6)
 print(json.dumps({'kind':'passive-epoch-reassignment',
                   'status':'OBSERVED' if changes else 'NOT_OBSERVED',
                   'changes':changes},sort_keys=True),flush=True)
 if changes:
  try:
   selected=selected_runtime_manifest()
   validate_reassignment_roles(selected['roles'])
  except (OSError,ValueError,KeyError,TypeError):
   raise RuntimeError('sealed reassignment role bindings unavailable') from None
 report_reassignment_reconciliation(changes)
 print(json.dumps({'proxy_config':get(7950,'/network/config')}),flush=True)
 for shard in [0,1,2,4294967295]:
  print(json.dumps({'shard':shard,'proxy_status':get(7950,f'/network/status/{shard}')}),flush=True)
 # Retain the exact separate native TermUI observation and package-owned
 # session/pane identities; no node mutation.
 sock=os.path.join(os.getcwd(),'operator.sock')
 cmd=['/usr/bin/tmux','-f','/dev/null','-S',sock]
 confirm_termui_shard1(cmd)
 try:
  manifest=selected_runtime_manifest()
 except (OSError,ValueError):
  raise RuntimeError('sealed visibility manifest unavailable') from None
 print(json.dumps(visibility_receipt(cmd,manifest,Path.cwd()),sort_keys=True),flush=True)

if __name__=='__main__':
 main()
