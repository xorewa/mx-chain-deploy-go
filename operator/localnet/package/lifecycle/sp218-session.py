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

sys.dont_write_bytecode = True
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
    enabled_setup=(manifest.get('sp218_feature_mode')=='enabled' and
                   manifest.get('sp218_account_mode')=='unmarked')
    if enabled_setup:
        reserve=16 if selected['op05_part'] else 0
        deadline=first+limit-60-reserve
        if deadline-time.time()<selected['planning_seconds']:
            raise ValueError('native setup and ordinary procedure budget insufficient')
    else:
        deadline=procedure_deadline(first,limit,time.time(),selected)
    env={**os.environ,'RWA_CHAIN_PROVIDER_URL':'http://127.0.0.1:7950','RWA_CHAIN_EXPECTED_ID':'local-testnet',
         'RWA_DRWA_LOCALNET_PACKAGE':manifest['package_root'],'RWA_DRWA_LOCALNET_MANIFEST':str(path),
         'RWA_SP218_MANIFEST_SHA256':manifest_hash,'RWA_SP218_DEADLINE_MS':str(int(deadline*1000))}
    paired=os.environ.get("RWA_SP218_PAIRED_INPUT")=="1"
    arm={"sp218-upstream-reference-v1":"reference",
         "f3-sealed-localnet-manifest-v1":"candidate"}.get(manifest.get("schema"))
    if paired and arm is None:
        raise ValueError("paired arm identity differs")
    pair_root=(evidence.parents[1] if arm=="reference" else evidence.parents[2]) if paired else None
    line=None
    if paired:
        # One bounded private pipe message; never written to output or argv.
        if not __import__("stat").S_ISFIFO(os.fstat(0).st_mode): raise ValueError("paired input is not a private pipe")
        line=sys.stdin.readline(4097)
        keys=json.loads(line)
        if len(line)>4096 or set(keys)!=set(selected["wallets"]) or any(
                not isinstance(k,str) or len(k)!=64 or any(c not in "0123456789abcdef" for c in k) for k in keys.values()):
            raise ValueError("paired key input differs")
        public_path=pair_root/'PAIR_PUBLIC_SIGNERS.json'
        if public_path.is_symlink() or hashlib.sha256(public_path.read_bytes()).hexdigest()!=manifest.get('sp218_signers_public_sha256'):
            raise ValueError('paired public signer selection differs')
        published=json.loads(public_path.read_bytes())
        if published.get('schema')!='sp218-synthetic-public-signers-r1':
            raise ValueError('paired public signer schema differs')
        # Both arms rehearse every read route after health and before any
        # funding or setup original. The supervisor releases neither arm
        # until both raw-response custodians have passed its exact check.
        probe_spec=importlib.util.spec_from_file_location('sp218_u_probe',assembly/'sp218-u-setup.py')
        probe_module=importlib.util.module_from_spec(probe_spec);probe_spec.loader.exec_module(probe_module)
        genesis=json.loads((assembly/'package/node/config/genesis.json').read_bytes())
        donor=genesis[0]['address']
        probe=probe_module.run_route_probe(manifest,published['addresses'],donor,evidence/'ROUTE_PROBE')
        write_once(evidence/'PROBE_READY.json',{
            'schema':'sp218-u-route-probe-ready-v1','arm':arm,'manifest_sha256':manifest_hash,
            'responses':probe['responses'],'raw_records_sha256':probe['raw_records_sha256']})
        release_path=pair_root/'PROBE_RELEASE.json'
        while time.time()<deadline:
            if release_path.is_symlink(): raise ValueError('paired route probe release symlink refused')
            if release_path.is_file(): break
            time.sleep(.05)
        if not release_path.is_file(): raise ValueError('paired route probe release deadline exhausted')
        release=json.loads(release_path.read_bytes())
        if (release.get('schema')!='sp218-u-route-probe-release-v1' or
            release.get(arm+'_manifest_sha256')!=manifest_hash or
            release.get(arm+'_raw_records_sha256')!=probe['raw_records_sha256'] or
            release.get('reference_manifest_sha256') is None or
            release.get('candidate_manifest_sha256') is None):
            raise ValueError('paired route probe release differs')
        if enabled_setup:
            source=assembly/'sp218-u-setup.py'
            spec=importlib.util.spec_from_file_location('sp218_u_setup',source)
            setup=importlib.util.module_from_spec(spec);spec.loader.exec_module(setup)
            receipt=setup.run_pair_setup(assembly,manifest,manifest_hash,selected,keys,
                published['addresses'],evidence,pair_root,time.monotonic()+max(0,deadline-time.time()))
            env['RWA_SP218_SETUP_RECEIPT']=str(receipt)
            env['RWA_SP218_SETUP_RECEIPT_SHA256']=hashlib.sha256(receipt.read_bytes()).hexdigest()
            deadline=procedure_deadline(first,limit,time.time(),selected)
            env['RWA_SP218_DEADLINE_MS']=str(int(deadline*1000))
        del keys,published
    child=subprocess.Popen([(assembly/'ordinary-runner-node.txt').read_text().strip(),str(driver/'sp218-runner.mjs')],
                           stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,env=env)
    if line is not None:
        child.stdin.write(line);child.stdin.flush()
        del line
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
        released=0
        def receive():
            nonlocal released
            line=messages.get(timeout=remaining())
            if line is None: raise ValueError("ordinary runner ended without completion")
            row=json.loads(line);output.write(line);output.flush()
            if paired and row.get('kind') in ('sp218-prestate','sp218-funding','sp218-observation'):
                kind=row['kind']
                step_id='funding' if kind=='sp218-funding' else row.get('id')
                target=pair_root/('PAIR_RELEASE_%03d.json'%released)
                while not target.is_file():
                    if target.is_symlink(): raise ValueError("paired release symlink refused")
                    remaining()
                    time.sleep(.05)
                if target.is_symlink(): raise ValueError("paired release symlink refused")
                grant=json.loads(target.read_text())
                sha=hashlib.sha256(line.encode()).hexdigest()
                if (grant.get('ordinal')!=released or grant.get('kind')!=kind or
                    grant.get('id')!=row.get('id') or grant.get(arm+'_sha256')!=sha):
                    raise ValueError("paired release differs")
                child.stdin.write(json.dumps({'pair_release':step_id,'sha256':sha})+'\n')
                child.stdin.flush()
                released+=1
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
                    write_once(evidence/'OP05_EARLY.json',observed)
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
            prestate_count=int(manifest.get('sp218_account_mode')=='unmarked' and
                               manifest.get('sp218_feature_mode') is not None)
            if paired and released!=len(selected['steps'])+1+prestate_count:
                raise ValueError("paired step release roster incomplete")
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
