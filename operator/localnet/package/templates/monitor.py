import hashlib,ipaddress,json,time,urllib.request,sys,subprocess,os,re
from pathlib import Path
http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
PROC_ROOT=Path('/proc')
def get(port,path):
 with http.open(f'http://127.0.0.1:{port}{path}',timeout=3) as r:
  assert r.status==200
  d=json.load(r)
 assert d['code']=='successful' and d['error']==''
 return d
def listeners():
 seen=0; bad=[]
 for name,family in (('tcp',4),('tcp6',6),('udp',4),('udp6',6)):
  with open('/proc/net/'+name) as fd:
   for line in fd.readlines()[1:]:
    f=line.split()
    if name.startswith('tcp') and f[3]!='0A':continue
    h,p=f[1].split(':'); raw=bytes.fromhex(h)
    addr=ipaddress.ip_address(raw[::-1] if family==4 else b''.join(raw[i:i+4][::-1] for i in range(0,16,4)))
    seen+=1
    if not(addr.is_loopback or (getattr(addr,'ipv4_mapped',None) and addr.ipv4_mapped.is_loopback)):bad.append(f'{name} {addr}:{int(p,16)}')
 if not seen or bad:raise RuntimeError(f'Listener check failed: {seen} sockets; non-loopback {bad}')
 return seen
def snapshot():
 rows={}
 for i,shard in enumerate([0,1,2,4294967295]):
  d=get(10000+i,'/node/status')['data']['metrics']
  assert d['erd_shard_id']==shard and d['erd_is_syncing']==0
  rows[str(shard)]={'round':d['erd_current_round'],'nonce':d['erd_nonce'],'highest_final_nonce':d.get('erd_highest_final_nonce')}
 for i in range(8):
  d=get(9500+i,'/node/status')['data']['metrics']
  assert d['erd_is_syncing']==0 and d['erd_nonce']>=1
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
  if time.monotonic()>=deadline:raise AssertionError('TermUI shard-1 observer identity not rendered within bound')
  time.sleep(2)

def pane_inventory(text):
 # Retain only the approved session names and numeric tmux/process identities,
 # not the arbitrary pane command or its output.
 sessions={}
 pane_ids=set()
 termui_command=None
 for line in text.splitlines():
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
 return (process/'cmdline').read_bytes().rstrip(b'\0').split(b'\0')

def termui_process_matches(pid,node_dir,expected):
 # Native terminal.sh execs timeout with the selected TermUI command. Do not
 # retain its full process arguments or private cwd.
 try:
  process=PROC_ROOT/str(pid)
  argv=process_argv(process)
  return (process/'cwd').resolve(strict=True)==node_dir and argv[-3:]==[x.encode() for x in expected]
 except (OSError,ValueError):
  return False

def process_identity(process):
 # Linux stat fields after the closing comm parenthesis: state (3),
 # parent PID (4), and process start ticks (22). Never retain comm text.
 fields=(process/'stat').read_text().rpartition(')')[2].split()
 parent,ticks=fields[1],fields[19]
 if not re.fullmatch(r'[0-9]+',parent) or not re.fullmatch(r'[0-9]+',ticks):
  raise ValueError('invalid native process identity')
 return int(parent),int(ticks)

def timeout_child(pane,pid):
 # The native timeout has exactly one direct TermUI child. Do not scan any
 # other process or descendant.
 children=(pane/'task'/str(pid)/'children').read_text().split()
 if len(children)!=1 or not re.fullmatch(r'[1-9][0-9]*',children[0]):
  raise ValueError('native TermUI timeout child unavailable')
 return int(children[0])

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

def main():
 start=snapshot()
 deadline=time.monotonic()+180
 while True:
  count=listeners()
  h=snapshot()
  print(json.dumps({'sample_unix':time.time(),'listeners':count,'heights':h}),flush=True)
  if all(h[k]['round']-start[k]['round']>=20 and h[k]['nonce']-start[k]['nonce']>=20 for k in start): break
  if time.monotonic()>=deadline:raise RuntimeError('20 rounds of observed block production not achieved')
  time.sleep(6)
 print(json.dumps({'proxy_config':get(7950,'/network/config')}),flush=True)
 for shard in [0,1,2,4294967295]:
  print(json.dumps({'shard':shard,'proxy_status':get(7950,f'/network/status/{shard}')}),flush=True)
 # Retain the exact separate native TermUI observation and package-owned
 # session/pane identities; no node mutation.
 sock=os.path.join(os.getcwd(),'operator.sock')
 cmd=['/usr/bin/tmux','-f','/dev/null','-S',sock]
 confirm_termui_shard1(cmd)
 try:
  with (Path(__file__).resolve().parent/'manifest.json').open() as f: manifest=json.load(f)
 except (OSError,ValueError):
  raise RuntimeError('sealed visibility manifest unavailable') from None
 print(json.dumps(visibility_receipt(cmd,manifest,Path.cwd()),sort_keys=True),flush=True)

if __name__=='__main__':
 main()
