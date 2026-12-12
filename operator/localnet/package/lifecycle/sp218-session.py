#!/usr/bin/env python3
"""Select one sealed ordinary segment in the existing admitted namespace."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from role_restart import LinuxProcesses, first_node_start
from restart_procedure import (PASS, OP05_SCHEMA, genesis_probes,
                               result_record, write_once)
from sp218_restart import op05, procedure_context

def procedure_deadline(first,limit,now,selected):
    reserve=16 if selected["op05_part"] else 0
    deadline=min(now+selected["seconds"]-2, first+limit-60-reserve)
    if deadline-now<selected["planning_seconds"]-reserve:
        raise ValueError("ordinary procedure budget insufficient before funding")
    return deadline


def run(assembly, manifest_hash, evidence):
    path=assembly/'manifest.json'
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=manifest_hash:
        raise ValueError("sealed manifest differs")
    manifest=json.loads(raw)
    if manifest.get('sp218_observation_seconds')!=338:
        raise ValueError("ordinary segment budget differs")
    if hashlib.sha256((assembly/'ordinary-runtime.sha256').read_bytes()).hexdigest()!=manifest['ordinary_runtime_sha256']:
        raise ValueError("sealed runtime differs")
    subprocess.run(['sha256sum','--check','--status','ordinary-runtime.sha256'],cwd=assembly,check=True)
    driver=assembly/'ordinary-runner-source/packages/multiversx-execution-driver'
    spec=importlib.util.spec_from_file_location('sp218_observations',driver/'sp218_observations.py')
    predicates=importlib.util.module_from_spec(spec);spec.loader.exec_module(predicates)
    selected=predicates.segment(manifest['sp218_observation_segment'])
    if any(step['id']==predicates.IMMEDIATE_GUARDIAN for step in selected['steps']):
        predicates.guardian_verifier_path(assembly, manifest)
    role_parts={1:[[0,'observer'],[0,'validator'],[1,'observer'],[1,'validator']],
                2:[[2,'observer'],[2,'validator'],['metachain','observer'],['metachain','validator']],
                3:[[0,'observer'],[0,'validator']]}
    if manifest.get('sp2_13_op05_roles')!=role_parts.get(selected['op05_part']):
        raise ValueError("restart segment selection differs")
    evidence.mkdir(mode=0o700)
    first,_=first_node_start(manifest,LinuxProcesses())
    # Preserve the native hard 600s cap and existing 60s stop reserve, as
    # well as the 338s procedure cap. No extra time from a new process.
    # The runtime parser resides in the sealed launcher, not a guessed value.
    launcher_spec=importlib.util.spec_from_file_location('frozen_launcher',assembly/'operator/launch_startup_view.py')
    launcher=importlib.util.module_from_spec(launcher_spec);launcher_spec.loader.exec_module(launcher)
    limit=launcher.native_runtime_seconds(manifest['operator_env']['LOCAL_OVERRIDES'])
    deadline=procedure_deadline(first,limit,time.time(),selected)
    env={**os.environ,'RWA_CHAIN_PROVIDER_URL':'http://127.0.0.1:7950','RWA_CHAIN_EXPECTED_ID':'local-testnet',
         'RWA_DRWA_LOCALNET_PACKAGE':manifest['package_root'],'RWA_DRWA_LOCALNET_MANIFEST':str(path),
         'RWA_SP218_MANIFEST_SHA256':manifest_hash,'RWA_SP218_DEADLINE_MS':str(int(deadline*1000))}
    child=subprocess.Popen([(assembly/'ordinary-runner-node.txt').read_text().strip(),str(driver/'sp218-runner.mjs')],
                           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,env=env)
    if os.environ.get("RWA_SP218_PAIRED_INPUT")=="1":
        # One bounded private pipe message; never written to output or argv.
        try:
            if not __import__("stat").S_ISFIFO(os.fstat(0).st_mode): raise ValueError("paired input is not a private pipe")
            line=sys.stdin.readline(4097)
            keys=json.loads(line)
            if len(line)>4096 or set(keys)!=set(selected["wallets"]) or any(
                    not isinstance(k,str) or len(k)!=64 or any(c not in "0123456789abcdef" for c in k) for k in keys.values()):
                raise ValueError("paired key input differs")
            child.stdin.write(line);child.stdin.flush()
            del keys,line
        except BaseException:
            child.kill();child.wait()
            raise
    messages=queue.Queue()
    def collect():
        for line in child.stdout: messages.put(line)
        messages.put(None)
    thread=threading.Thread(target=collect,daemon=True);thread.start()
    def remaining():
        value=deadline-time.time()
        if value<=0: raise ValueError("ordinary segment budget exhausted")
        return value
    with (evidence/'OBSERVATIONS.jsonl').open('x') as output:
        def receive():
            line=messages.get(timeout=remaining())
            if line is None: raise ValueError("ordinary runner ended without completion")
            row=json.loads(line);output.write(line);output.flush()
            return row
        def drain(stop):
            while True:
                row=receive()
                kind=row.get('kind')
                if kind=='sp218-restart-request':
                    if stop!='restart' or row.get('part')!=selected['op05_part']:
                        raise ValueError("unexpected restart request")
                    return
                if kind=='sp218-segment':
                    if stop!='done' or row.get('status')!='PASS' or row.get('name')!=selected['name'] or row.get('manifest_sha256')!=manifest_hash:
                        raise ValueError("ordinary observation failed")
                    return
        try:
            if selected['op05_part']:
                drain('restart')
                record={}
                ctx=procedure_context('op05',assembly,manifest,evidence,lambda r:None,record)
                def after_restart(checks,roles):
                    observed=result_record(OP05_SCHEMA,'Runbook OP-05',checks,{'roles':roles})
                    child.stdin.write(json.dumps(observed)+'\n');child.stdin.flush()
                    try:
                        drain('done')
                    except BaseException:
                        if child.poll() is None: child.kill();child.wait()
                        raise
                checks,roles=op05(ctx,genesis_probes(assembly/'package',launcher.p9_shard_of),after_restart)
                record.update(roles=roles,budget=ctx.budget.evidence())
                result=result_record(OP05_SCHEMA,'Runbook OP-05',checks,record)
                write_once(evidence/'OP05_RESTART.json',result)
                if result['status']!=PASS: raise ValueError("ordinary segment restart failed")
            else:
                drain('done')
            if child.wait(timeout=remaining())!=0: raise ValueError("ordinary runner failed")
        finally:
            if child.poll() is None:
                child.kill();child.wait()
    records=[json.loads(line) for line in (evidence/'OBSERVATIONS.jsonl').read_text().splitlines()]
    verified=predicates.verify_segment_transcript(records,raw,launcher,result if selected['op05_part'] else None)
    write_once(evidence/'VERIFICATION.json',{'status':'PASS','segment':verified['segment'],
               'manifest_sha256':manifest_hash,'observations_sha256':hashlib.sha256((evidence/'OBSERVATIONS.jsonl').read_bytes()).hexdigest()})
    return 0

if __name__=='__main__':
    try:
        if len(sys.argv)!=5 or sys.argv[1]!='sp218': raise ValueError("invalid segment invocation")
        sys.exit(run(Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4])))
    except Exception:
        print('SP2-18 ordinary segment refused',file=sys.stderr)
        sys.exit(1)
