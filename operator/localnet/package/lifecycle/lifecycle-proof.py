"""Run and observe the exact configured synthetic runner in the frozen view."""
import concurrent.futures
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parent
PORTS = {0:10000, 1:10001, 2:10002, 4294967295:10003}
META = (9500,9501,10003)
LOCK = threading.Lock()
SAMPLES = []
ROWS = []
HASHES = {}
STOP = threading.Event()

def emit(row):
    with LOCK:
        print(json.dumps(row,sort_keys=True),flush=True)

def get(port,path):
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(f'http://127.0.0.1:{port}{path}',timeout=3) as res:
        data=json.load(res)
    if data.get('code')!='successful' or data.get('error'):
        raise ValueError('native API refused '+path)
    return data['data']

def metric(port):
    d=get(port,'/node/status')['metrics']
    return {k:d[k] for k in ('erd_shard_id','erd_current_round','erd_nonce','erd_is_syncing','erd_block_timestamp_ms')}

def sample():
    try:
        meta={str(p):metric(p) for p in META}
        shards={str(s):metric(p) for s,p in PORTS.items()}
        if any(x['erd_shard_id']!=4294967295 for x in meta.values()):
            raise ValueError('expected three metachain roles')
        gateway=get(7950,'/network/status/4294967295')['status']
        clock={k:gateway.get(k) for k in ('erd_block_timestamp_ms','erd_epoch_number','erd_current_round')}
        row={'kind':'lifecycle-health','sample_unix':time.time(),'meta':meta,'shards':shards,'gatewayClock':clock}
        SAMPLES.append(row); emit(row)
    except Exception as e:
        emit({'kind':'lifecycle-health-error','sample_unix':time.time(),'reason':str(e)})

def sampling():
    while not STOP.is_set():
        sample()
        STOP.wait(2)

def run_child(command,env):
    p=subprocess.Popen(command,stdout=subprocess.PIPE,text=True,env=env,cwd=ROOT/'runner-source')
    assert p.stdout is not None
    for line in p.stdout:
        if not line.endswith('\n'):    # a row cut at the runner's end is never a row
            emit({'kind':'runner-output','message':line,'incomplete':True})
            continue
        try: row=json.loads(line)
        except ValueError:
            emit({'kind':'runner-output','message':line.rstrip()})
            continue
        if not isinstance(row,dict):
            continue
        # Runner removes signatures; never duplicate other secret operands here.
        # Process/transaction receipts remain in the private supervisor stdout.
        emit(row)
        kind=row.get('kind')
        if kind in ('lifecycle-step','ordinary-step'):
            summary={k:v for k,v in row.items() if k in ('kind','step','instance','status','hash','reason','nodeMessage','tokenIdentifier')}
            summary['observed_unix']=time.time(); ROWS.append(summary)
        if kind in ('lifecycle-step','ordinary-step','ordinary-submitted','lifecycle-process-receipt','lifecycle-transaction-receipt'):
            h=row.get('hash')
            if isinstance(h,str) and re.fullmatch('[0-9a-fA-F]{64}',h):
                HASHES[h.lower()]=row.get('step') or HASHES.get(h.lower(),'unknown')
    return p.wait()

def block_matches(block,hashes,miniblocks):
    found={}
    for mb in block.get('miniBlocks',[]):
        mb_hash=mb.get('hash','')
        for h in hashes:
            if mb_hash and mb_hash in miniblocks.get(h,set()):
                found.setdefault(h,set()).add('miniblock')
        for tx in mb.get('transactions',[]) or []:
            if not isinstance(tx,dict):continue
            for h in hashes:
                if tx.get('hash')==h:
                    found.setdefault(h,set()).add('transaction')
                if tx.get('originalTxHash')==h or tx.get('originalTransactionHash')==h:
                    found.setdefault(h,set()).add('result')
    return found

def evidence():
    if not HASHES or not SAMPLES:return
    hashes=set(HASHES)
    miniblocks={}
    for h in hashes:
        try:
            tx=get(7950,'/transaction/'+h+'?withResults=true')['transaction']
            coords={k:v for k,v in tx.items() if k in (
                'hash','status','sourceShard','destinationShard','senderShard','receiverShard',
                'blockHash','blockNonce','miniblockHash','miniBlockHash','round','epoch',
                'notarizedAtSourceInMetaNonce','notarizedAtSourceInMetaHash',
                'notarizedAtDestinationInMetaNonce','notarizedAtDestinationInMetaHash')}
            mb=tx.get('miniblockHash') or tx.get('miniBlockHash')
            if mb:miniblocks[h]={mb}
            emit({'kind':'transaction-coordinates','step':HASHES[h],'hash':h,'coordinates':coords})
        except Exception as e:
            emit({'kind':'transaction-coordinate-error','hash':h,'reason':str(e)})
    first,last=SAMPLES[0]['shards'],SAMPLES[-1]['shards']
    def scan(item):
        shard,nonce=item
        try:
            block=get(PORTS[shard],f'/block/by-nonce/{nonce}?withTxs=true')['block']
            found=block_matches(block,hashes,miniblocks)
            for h,methods in found.items():
                emit({'kind':'transaction-block','hash':h,'step':HASHES[h],
                      'shard':shard,'nonce':block.get('nonce',nonce),'blockHash':block.get('hash'),
                      'round':block.get('round'),'match':sorted(methods)})
            return True
        except Exception:return False
    jobs=[]
    for shard in PORTS:
        lo=int(first[str(shard)]['erd_nonce']); hi=int(last[str(shard)]['erd_nonce'])
        # Keep the scan tied to this observed run rather than arbitrary history.
        if hi-lo>500:
            emit({'kind':'block-scan-error','shard':shard,'reason':'sample range exceeds 500 nonces'})
            continue
        jobs.extend((shard,n) for n in range(max(1,lo),hi+1))
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results=list(pool.map(scan,jobs))
    emit({'kind':'block-scan-summary','queried':len(results),'successful':sum(results)})

def health_after_rows():
    for row in ROWS:
        if not row.get('hash') or row['status'] not in ('PASS','REFUSED','FAIL'):
            continue
        t=row['observed_unix']
        prior=[x for x in SAMPLES if x['sample_unix']<=t]
        after=[x for x in SAMPLES if x['sample_unix']>t]
        if not prior or not after:
            emit({'kind':'step-health','step':row['step'],'hash':row['hash'],'status':'NOT ESTABLISHED'})
            continue
        before,latest=prior[-1],after[-1]
        deltas={p:latest['meta'][p]['erd_nonce']-before['meta'][p]['erd_nonce'] for p in before['meta']}
        emit({'kind':'step-health','step':row['step'],'hash':row['hash'],
              'status':'PASS' if all(x>0 for x in deltas.values()) else 'FAIL',
              'metaNonceDeltas':deltas,'beforeUnix':before['sample_unix'],'afterUnix':latest['sample_unix']})

def drwa_enforcement_gate():
    """The OP01 enforcement gate, as the sealed lifecycle runtime member."""
    source=ROOT/'p7-op01-runner.py'
    lines=(ROOT/'lifecycle-runtime.sha256').read_text().splitlines()
    pinned=[line.split('  ',1)[0] for line in lines if line.endswith('  p7-op01-runner.py')]
    if (len(pinned)!=1 or source.is_symlink() or not source.is_file() or
            hashlib.sha256(source.read_bytes()).hexdigest()!=pinned[0]):
        raise ValueError('sealed DRWA enforcement gate unavailable')
    spec=importlib.util.spec_from_file_location('lifecycle_drwa_enforcement_gate',source)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    return module

def observer_port(manifest,role):
    for item in manifest.get('roles',[]):
        argv=item.get('argv',[])
        if item.get('id')==role and '-rest-api-interface' in argv:
            host,port=argv[argv.index('-rest-api-interface')+1].rsplit(':',1)
            if host!='127.0.0.1':
                raise ValueError('lifecycle observer is not on loopback')
            return int(port)
    raise ValueError('lifecycle observer role absent')

def wait_live_window():
    # C-META01 (entry 316): the OP01 per-shard gate replaces the gateway clock.
    # Every shard and the metachain must show N consecutive committed V3 blocks
    # of enforced epochs; the runner's certificate window must still be open.
    manifest=json.loads((ROOT/'manifest.json').read_text())
    name='node/config/drwa-synthetic-inputs.json'
    raw=(ROOT/'package'/name).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=manifest['members'][name]['sha256']:
        raise ValueError('configured lifecycle member differs')
    lifecycle=json.loads(raw)['lifecycle']
    deadline=manifest['clock']['operator_window'][0]*1000+lifecycle['runtimeMilliseconds']
    gate=drwa_enforcement_gate()
    class EnforcementIO:
        def observe(self,selected,role,path):
            return get(observer_port(selected,role),path)
        def enforcement_requirement(self,selected):
            requirement=gate.enforcement_requirement(ROOT,selected)
            if requirement['enforcement_epoch']!=lifecycle['enforcementEpoch']:
                raise ValueError('lifecycle profile and sealed DRWA enforcement epoch differ')
            return requirement
    work=Path(os.environ.get('HOME',''))
    if not work.is_absolute() or not work.is_dir():
        raise ValueError('writable lifecycle work directory unavailable')
    target=work/'lifecycle-enforcement'
    target.mkdir(mode=0o700)
    record=gate.await_enforcement(EnforcementIO(),manifest,target)
    emit({'kind':'runner-enforcement',**record})
    if time.time()*1000>=deadline:
        raise ValueError('certificate window closed before an enforced chain')

def main():
    node=(ROOT/'runner-node.txt').read_text().strip()
    env=os.environ.copy()
    env.update(RWA_CHAIN_PROVIDER_URL='http://127.0.0.1:7950',
               RWA_CHAIN_EXPECTED_ID='local-testnet',RWA_DRWA_LOCALNET_PACKAGE=str(ROOT/'package'),
               RWA_DRWA_LOCALNET_MANIFEST=str(ROOT/'manifest.json'),RWA_DRWA_SYNTHETIC_MATERIAL='1')
    env.pop('RWA_DRWA_MATERIAL_FILE',None)
    t=threading.Thread(target=sampling,daemon=True); t.start()
    # Allow a pre-step health sample; runner still controls its enforcement gate.
    time.sleep(2)
    try:
        try:
            wait_live_window()
        except ValueError as error:
            emit({'kind':'runner-precondition','status':'FAIL','reason':str(error)})
            rc=1
        else:
            rc=run_child([node,str(ROOT/'runner-source/scripts/drwa-localnet-admin-ack-only.mjs')],env)
        emit({'kind':'runner-exit','exit':rc})
        time.sleep(5)
        evidence()
        time.sleep(3)
        health_after_rows()
        return 0 if rc==0 else 1
    finally:
        STOP.set(); t.join(timeout=5)

if __name__=='__main__':sys.exit(main())
