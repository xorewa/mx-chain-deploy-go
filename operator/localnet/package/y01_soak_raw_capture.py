#!/usr/bin/env python3
"""Capture exact public observer logs and qualified checkpoint events, offline.

This produces path provenance, not a soak PASS. Final-block, operation, expiry,
execution-time and commit-gap links must be added from the admitted runner.
"""
import hashlib
import json
from pathlib import Path
import re

PREFIX=b'DRWA_SOAK_PATH_EVENT_V1 '
HEX64=re.compile(r'[0-9a-f]{64}\Z')
KINDS={'initial_checkpoint_saved','initial_checkpoint_splice',
       'selected_meta_checkpoint_extension','selected_meta_checkpoint_completed'}

def need(ok, why):
    if not ok: raise ValueError(why)

def sha(raw): return hashlib.sha256(raw).hexdigest()

def unique(pairs):
    result={}
    for key,value in pairs:
        need(key not in result,'duplicate raw event field')
        result[key]=value
    return result

def capture(manifest_raw, expected_manifest_sha256, receipt_raw, role_logs):
    """role_logs is an explicit map observer0..3 -> exact selected public log bytes."""
    need(sha(manifest_raw)==expected_manifest_sha256,'frozen manifest digest differs')
    manifest=json.loads(manifest_raw,object_pairs_hook=unique)
    receipt=json.loads(receipt_raw,object_pairs_hook=unique)
    need(manifest.get('schema')=='f3-sealed-localnet-manifest-v1' and
         receipt.get('manifest_sha256')==expected_manifest_sha256 and
         receipt.get('native_identity')==manifest.get('native_package_identity',{}).get('sha256') and
         receipt.get('sources',{}).get('node')==manifest.get('node',{}).get('commit') and
         receipt.get('sources',{}).get('builder')==manifest.get('frozen_operator',{}).get('canonical_deploy_commit'),
         'public role-log receipt differs from manifest')
    expected={f'observer{i}' for i in range(4)}
    need(type(role_logs) is dict and set(role_logs)==expected,'four observer logs required')
    roles={row.get('id'):row for row in manifest.get('roles',[]) if type(row) is dict}
    result={}
    for i in range(4):
        role=f'observer{i}'
        argv=roles.get(role,{}).get('argv',[])
        shard='metachain' if i==3 else str(i)
        need('-destination-shard-as-observer' in argv and
             argv[argv.index('-destination-shard-as-observer')+1]==shard,
             'observer shard role differs')
        raw=role_logs[role]
        need(type(raw) is bytes and 0<len(raw)<=67108864 and
             sha(raw) in receipt.get('role_log_sha256',{}).get(role,[]),
             'selected public role-log digest absent')
        events=[]; pending=0; retry=0
        for line in raw.splitlines():
            pending += b'DRWA INITIAL native history pending on this node' in line or b'DRWA selected-meta replay pending on this node' in line
            retry += b'the block is retried' in line
            if PREFIX not in line: continue
            need(line.count(PREFIX)==1,'multiple path events in one line')
            payload=line.split(PREFIX,1)[1].strip()
            need(payload.startswith(b'{') and payload.endswith(b'}'),'raw event framing differs')
            event=json.loads(payload,object_pairs_hook=unique)
            need(i<3 or not event.get('kind','').startswith('selected_meta_'),
                 'metachain selected-meta path is impossible')
            need(set(event)=={'schema','kind','shard','nonce','hash','executing_hash','at_unix_ms'} and
                 event['schema']=='drwa-soak-path-event-v1' and event['kind'] in KINDS and
                 type(event['shard']) is int and event['shard']==(4294967295 if i==3 else i) and
                 type(event['nonce']) is int and event['nonce']>=0 and
                 type(event['hash']) is str and HEX64.fullmatch(event['hash']) and
                 type(event['executing_hash']) is str and
                 (event['executing_hash']=='' if event['kind']=='initial_checkpoint_saved'
                  else bool(HEX64.fullmatch(event['executing_hash']))) and
                 type(event['at_unix_ms']) is int and event['at_unix_ms']>0,
                 'raw checkpoint event differs')
            events.append(event)
        need(events and any(x['kind']=='initial_checkpoint_splice' for x in events),
             'INITIAL splice absent from selected raw role log')
        if i<3:
            need(any(x['kind']=='selected_meta_checkpoint_extension' for x in events),
                 'selected-meta extension absent from selected raw shard log')
        result[str(i) if i<3 else 'meta']={'role':role,'raw_sha256':sha(raw),'raw_bytes':len(raw),
            'events':events,'pending_lines':pending,'retry_lines':retry}
    return {'schema':'y01-soak-raw-path-capture-v1','manifest_sha256':expected_manifest_sha256,
            'native_identity':receipt['native_identity'],'chains':result,
            'status':'RAW PATH CAPTURE ONLY; OPERATION/FINALITY CORRELATION REQUIRED'}

if __name__=='__main__':
    raise SystemExit('Use the sealed soak runner with explicit selected log bytes')
