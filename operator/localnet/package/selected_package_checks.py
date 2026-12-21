"""Exact-package static readback for SP2-13 (UQ-07 / FA-02).

No node, seednode, proxy, TermUI, tmux or native startup is invoked here.
The only executable readbacks are the existing public Filegen owning loaders.
A static result is not admission, live visibility, or runtime qualification.
"""
import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys
import time
import tomllib

from public_receipts import (
    LOADER_RECEIPT, OUTPUT_DIRS, ROLES, check_loader_receipt, unique_object,
)
from templates.monitor import selected_visibility
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from public_manifest_paths import runtime_manifest

SHARDS = (0, 1, 2, 4294967295)
BINARY_MEMBERS = {
    'node': 'node/node', 'seednode': 'seednode/seednode',
    'proxy': 'proxy/proxy', 'termui': 'node/termui', 'filegen': 'filegen/filegen',
}
# The existing generated synthetic profile, not new parameter selections.
OVERRIDES = {
    'SHARDCOUNT': '3', 'SHARD_VALIDATORCOUNT': '2', 'SHARD_CONSENSUS_SIZE': '2',
    'META_VALIDATORCOUNT': '2', 'META_CONSENSUS_SIZE': '2',
    'SHARD_OBSERVERCOUNT': '1', 'META_OBSERVERCOUNT': '1',
    'SKIP_OBSERVER_IDX': '-1', 'SKIP_VALIDATOR_IDX': '-1',
    'PORT_ORIGIN_OBSERVER': '21100', 'PORT_ORIGIN_OBSERVER_REST': '10000',
    'PORT_ORIGIN_VALIDATOR': '21500', 'PORT_ORIGIN_VALIDATOR_REST': '9500',
    'PORT_SEEDNODE': '9999', 'PORT_PROXY': '7950', 'SEEDNODE_IP': '127.0.0.1',
    'OUTPUT_ROLLBACK_EPOCH': '2', 'ROUND_DURATION_IN_MS': '4000', 'HYSTERESIS': '0',
    'ROUNDS_PER_EPOCH': '15', 'NATIVE_CONFIG_PREFLIGHT': '1', 'USE_PROXY': '1',
    'USE_TXGEN': '0', 'USE_HARDFORK': '0', 'USETMUX': '1',
}
CHAIN_FIELDS = {
    'EnableEpoch', 'RoundDuration', 'RoundsPerEpoch', 'MinRoundsBetweenEpochs',
    'ShardConsensusGroupSize', 'ShardMinNumNodes', 'MetachainConsensusGroupSize',
    'MetachainMinNumNodes', 'Hysteresis', 'Adaptivity', 'Offset',
}
# Native cmd/node/config/config.toml and scripts/testnet/include/config.sh
# generate these minima/offsets for the already selected profile.
CHAIN_SCHEDULE = ((0, 4000, 15, 15, 0), (1, 4000, 15, 15, 0), (2, 600, 100, 50, 2))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def public_json(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def member_bytes(root, manifest, name):
    path = root / name
    require(path.is_file() and not path.is_symlink() and path.resolve() == path,
            'public member unavailable: ' + name)
    raw = path.read_bytes()
    require(manifest['members'].get(name) == {'sha256': digest(raw), 'bytes': len(raw)},
            'public member differs: ' + name)
    return raw


def selected_sources(manifest, release, node, deploy, proxy):
    source = release['native_source']
    require(manifest['node']['commit'] == node and source['node'] == manifest['node'] and
            source['deploy']['commit'] == deploy ==
            manifest['frozen_operator']['canonical_deploy_commit'] and
            source['proxy']['commit'] == proxy, 'selected source tuple differs')
    for name, rel in BINARY_MEMBERS.items():
        member = manifest['members'][rel]
        require(release['binary_members'][name] ==
                {'binary_sha256': member['sha256'], 'bytes': member['bytes']},
                'selected binary identity differs: ' + name)


def selected_overrides(raw):
    values = {}
    for line in raw.decode().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        parts = shlex.split(line, comments=True)
        require(len(parts) == 2 and parts[0] == 'export' and '=' in parts[1],
                'sealed override syntax differs')
        key, value = parts[1].split('=', 1)
        require(key not in values, 'duplicate sealed override')
        values[key] = value
    require(all(values.get(k) == v for k, v in OVERRIDES.items()),
            'selected native topology or rollback override differs')
    return values


def operand(argv, flag):
    hits = [i for i, value in enumerate(argv) if value == flag]
    require(len(hits) == 1 and hits[0] + 1 < len(argv), 'role operand missing or ambiguous: ' + flag)
    return argv[hits[0] + 1]


def topology_roles(manifest, root):
    roles = manifest['roles']
    expected = {f'validator{i}' for i in range(8)} | {f'observer{i}' for i in range(4)}
    ids = [r['id'] for r in roles]
    require(len(ids) == len(expected) and set(ids) == expected, 'selected role census differs')
    for role in roles:
        rid = role['id']
        kind = 'observer' if rid.startswith('observer') else 'validator'
        i = int(rid[len(kind):])
        argv = role['argv']
        rest, p2p = ((10000+i, 21100+i) if kind == 'observer' else (9500+i, 21500+i))
        require(role['cwd'] == str(root/'node') and argv[:4] == ['nice','-n','10','./node'],
                'selected role executable/cwd differs')
        require(operand(argv, '-rest-api-interface') == f'127.0.0.1:{rest}' and
                operand(argv, '-port') == str(p2p), 'selected role port differs')
        require(operand(argv, '-working-directory') == str(root/'node_working_dirs'/rid) and
                operand(argv, '-config') == str(root/'node/config'/f'config_{kind}.toml') and
                operand(argv, '--nodes-setup-file') == str(root/'node/config/nodesSetup.json'),
                'selected role config/working directory differs')
        require(operand(argv,'-sk-index')==str(11-i if kind=='observer' else i),
                'selected role key-index binding differs')
        if kind == 'observer':
            require(operand(argv, '-destination-shard-as-observer') == (str(i) if i < 3 else 'metachain'),
                    'selected observer shard differs')
        else:
            require('-destination-shard-as-observer' not in argv, 'validator carries observer shard')
    require(manifest['proxy'] == {'loopback':'127.0.0.1:7950'}, 'selected Proxy endpoint differs')


def topology_configs(manifest, root):
    proxy = tomllib.loads(member_bytes(root, manifest, 'proxy/config/config.toml').decode())
    require(type(proxy['GeneralSettings']['ServerPort']) is int and
            proxy['GeneralSettings']['ServerPort'] == 7950, 'Proxy server port differs')
    expected = [{'ShardId': shard, 'Address': f'http://127.0.0.1:{10000+i}'}
                for i, shard in enumerate(SHARDS)]
    observers = proxy['Observers']
    require(isinstance(observers, list) and all(type(x['ShardId']) is int for x in observers) and
            sorted(observers, key=lambda x:x['ShardId']) == expected, 'Proxy observer topology differs')
    seed = tomllib.loads(member_bytes(root, manifest, 'seednode/config/p2p.toml').decode())
    require(seed['Node']['Port'] == '9999', 'seednode port differs')
    for name in ('node/config/p2p.toml', 'node/config/fullArchiveP2P.toml'):
        cfg = tomllib.loads(member_bytes(root, manifest, name).decode())
        peers = cfg['KadDhtPeerDiscovery']['InitialPeerList']
        require(isinstance(peers,list) and len(peers)==1 and
                re.fullmatch(r'/ip4/127\.0\.0\.1/tcp/9999/p2p/[A-Za-z0-9]+', peers[0]),
                'selected seednode discovery endpoint differs')
    generated = public_json(member_bytes(root, manifest, 'filegen/output/nodesSetup.json'))
    selected = public_json(member_bytes(root, manifest, 'node/config/nodesSetup.json'))
    require(type(selected['startTime']) is int and selected['startTime'] == manifest['clock']['genesis_start'],
            'selected genesis clock differs')
    # Native config.sh changes only startTime in the copied nodesSetup.
    require({k:v for k,v in generated.items() if k!='startTime'} ==
            {k:v for k,v in selected.items() if k!='startTime'}, 'generated/copied nodesSetup differs beyond clock')
    initial = selected['initialNodes']
    require(isinstance(initial,list) and len(initial)==8 and
            all(isinstance(x['pubkey'],str) and x['pubkey'] for x in initial) and
            len({x['pubkey'] for x in initial})==8, 'initial validator census differs')


def chain_parameters(raw):
    # The upstream generated TOML has repeated tables elsewhere. Reuse the
    # existing configure.py block shape; do not replace the Go owning loader.
    text = raw.decode()
    sections = re.findall(r'(?ms)^\[GeneralSettings\][ \t]*\n(.*?)(?=^\[|\Z)',text)
    matches = re.findall(r'(?m)^    ChainParametersByEpoch = \[\n(.*?)^    \]',text,re.S)
    require(len(sections)==1 and len(matches)==1 and matches[0] in sections[0],'generated ChainParametersByEpoch block unavailable or ambiguous')
    rows = tomllib.loads('v = [\n'+matches[0]+']')['v']
    require(isinstance(rows,list) and len(rows)==len(CHAIN_SCHEDULE), 'generated epoch schedule differs')
    for row in rows:
        require(set(row)==CHAIN_FIELDS and all(type(row[k]) is int and row[k]>=0
                for k in CHAIN_FIELDS-{'Adaptivity','Hysteresis'}) and
                type(row['Adaptivity']) is bool and type(row['Hysteresis']) in (int,float),
                'generated chain parameter field census/type differs')
        require(all(row[k]==2 for k in ('ShardConsensusGroupSize','ShardMinNumNodes',
                    'MetachainConsensusGroupSize','MetachainMinNumNodes')) and
                row['Hysteresis']==0 and not row['Adaptivity'], 'generated epoch topology differs')
    require(tuple((r['EnableEpoch'],r['RoundDuration'],r['RoundsPerEpoch'],
                   r['MinRoundsBetweenEpochs'],r['Offset']) for r in rows)==CHAIN_SCHEDULE,
            'generated epoch schedule differs')
    return rows


def epoch_readback(manifest, root, receipt):
    expected_roles = {f'node/config/config_{role}.toml' for role in ROLES}
    readback = {r['MainMember']:r['ChainParameters'] for r in receipt['e05']}
    require(len(receipt['e05'])==len(expected_roles) and set(readback)==expected_roles,
            'native role chain parameter census differs')
    generated = {}
    for name in sorted(expected_roles):
        raw = member_bytes(root, manifest, name)
        rows = chain_parameters(raw)
        loaded = readback[name]
        require(isinstance(loaded,list) and len(loaded)==len(rows), 'native loaded epoch schedule differs')
        for want, got in zip(rows,loaded):
            require(isinstance(got,dict) and set(got)==CHAIN_FIELDS and
                    all(type(got[k]) is type(want[k]) for k in CHAIN_FIELDS-{'Hysteresis'}) and
                    type(got['Hysteresis']) in (int,float) and got==want,
                    'native chain parameter readback differs: '+name)
        generated[name] = rows
    require(len(set(json.dumps(x,sort_keys=True) for x in generated.values()))==1,
            'generated role chain schedules differ')
    return next(iter(generated.values()))


def public_readback(assembly, manifest, expected_sha, sealed_receipt, overrides, run=subprocess.run):
    # Only the owning public Filegen entry points used by prepare.sh.
    # Require an offline namespace at the caller; no startup/launch commands.
    root=assembly/'package'; cfg=root/'node/config'; binary=root/'filegen/filegen'
    flags = {
        '--output-rollback-epoch':'OUTPUT_ROLLBACK_EPOCH',
        '--num-of-shards':'SHARDCOUNT', '--num-of-nodes-in-each-shard':'SHARD_VALIDATORCOUNT',
        '--consensus-group-size':'SHARD_CONSENSUS_SIZE', '--num-of-metachain-nodes':'META_VALIDATORCOUNT',
        '--metachain-consensus-group-size':'META_CONSENSUS_SIZE',
        '--round-duration':'ROUND_DURATION_IN_MS', '--hysteresis':'HYSTERESIS',
    }
    began=int(time.time())
    result=run([str(binary),'public-loader-receipt',str(assembly/'manifest.json'),expected_sha],
               cwd=root,stdin=subprocess.DEVNULL,capture_output=True,timeout=90,check=True)
    ended=int(time.time())
    check_loader_receipt(result.stdout,manifest,expected_sha)
    fresh=public_json(result.stdout)
    require(began<=fresh['completed_unix']<=ended,'fresh owning-loader completion outside invocation')
    require(json.dumps({k:v for k,v in fresh.items() if k!='completed_unix'},sort_keys=True) ==
            json.dumps({k:v for k,v in sealed_receipt.items() if k!='completed_unix'},sort_keys=True),
            'fresh owning-loader readback differs')
    outputs=[]
    for role in ROLES:
        for directory in OUTPUT_DIRS:
            argv=[str(binary),'--validate-only','--node-config',str(cfg/f'config_{role}.toml'),
                  '--epoch-config',str(cfg/'enableEpochs.toml'),'--economics-config',str(cfg/'economics.toml')]
            for flag,key in flags.items():
                argv.extend([flag,overrides[key]])
            argv.extend(['--output-directory',str(root/directory)])
            run(argv,cwd=root,stdin=subprocess.DEVNULL,capture_output=True,timeout=90,check=True)
            outputs.append({'role':role,'directory':directory,'status':'PASS'})
    return fresh,outputs


def seal_verifier(assembly):
    path=Path(__file__).with_name('staged-window.py')
    spec=importlib.util.spec_from_file_location('sp213_selected_stage',path)
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    record=module.seal_record(assembly)
    module.reviewed_stage(assembly,record)
    return record


def offline_namespace():
    result=subprocess.run(['/usr/sbin/ip','-j','link','show'],capture_output=True,check=True,timeout=5)
    interfaces=public_json(result.stdout)
    require(isinstance(interfaces,list) and [x['ifname'] for x in interfaces]==['lo'],
            'public readback requires a private loopback-only namespace')


def verify(assembly, expected_sha, node, deploy, proxy):
    assembly=assembly.resolve(strict=True)
    manifest_path=assembly/'manifest.json'
    raw=manifest_path.read_bytes()
    require(digest(raw)==expected_sha,'selected manifest digest differs')
    manifest=public_json(raw); root=assembly/'package'
    resolved=runtime_manifest(manifest,assembly)
    record=seal_verifier(assembly)
    require(record['manifest_sha256']==expected_sha,'selected sealed identity differs')
    release=public_json(member_bytes(root,manifest,'node/config/release.json'))
    selected_sources(manifest,release,node,deploy,proxy)
    overrides=selected_overrides(member_bytes(root,manifest,'local-overrides.sh'))
    topology_roles(resolved,root)
    topology_configs(manifest,root)
    _,target,_,termui_sha=selected_visibility(resolved,root)
    sealed=public_json((assembly/LOADER_RECEIPT).read_bytes())
    schedule=epoch_readback(manifest,root,sealed)
    offline_namespace()
    fresh,outputs=public_readback(assembly,manifest,expected_sha,sealed,overrides)
    require(epoch_readback(manifest,root,fresh)==schedule,'fresh native chain schedule differs')
    require(seal_verifier(assembly)==record,'selected package changed during public owning readback')
    return {'status':'STATIC-PASS-NOT-ADMISSION','manifest_sha256':expected_sha,
            'native_sha256':record['native_sha256'],'node':node,'deploy':deploy,'proxy':proxy,
            'topology':{'shards':list(SHARDS),'validators':8,'observers':4,'seednode':1,
                        'proxy':1,'termui_target':target,'termui_sha256':termui_sha},
            'public_config_loader_count':len(fresh['checks']),'public_output_loaders':outputs,
            'chain_parameters':schedule,'rollback_epoch':int(overrides['OUTPUT_ROLLBACK_EPOCH'])}


def pinned_evidence(path, expected):
    require(path.is_file() and not path.is_symlink() and path.resolve()==path,
            'selected preflight evidence unavailable')
    raw=path.read_bytes()
    require(digest(raw)==expected,'selected preflight evidence digest differs')
    return raw


def admitted_preflight(assembly, manifest, manifest_sha, admission_path, admission_sha,
                       result_path, result_sha, gas_input_sha):
    # Verify evidence from an already admitted, actually executed preflight.
    # This does not issue an admission, invoke preflight or start a session.
    admission={}
    for line in pinned_evidence(admission_path,admission_sha).decode().splitlines():
        key,sep,value=line.partition('=')
        if sep:
            require(key not in admission,'duplicate admission field')
            admission[key]=value
    package_path=Path(admission['package_path'])
    if not package_path.is_absolute():
        require(assembly.parent.name=='build','relative admission package unavailable')
        package_path=assembly.parent.parent/package_path
    require(package_path==assembly and admission['manifest_sha256']==manifest_sha and
            admission['native_identity']==manifest['native_package_identity']['sha256'] and
            int(admission['genesis_start'].split()[0])==manifest['clock']['genesis_start'],
            'admitted package identity differs')
    result=public_json(pinned_evidence(result_path,result_sha))
    phases=result['results']
    require(result['interfaces']==['lo'] and result['start_began_unix'] is None and
            result['start_inside_window'] is False and result['operator_window'] is None and
            [p['name'] for p in phases]==['preflight','gascheck'],
            'selected evidence is not preflight-only')
    lo,hi=manifest['clock']['operator_window']
    previous=lo
    for phase in phases:
        require(type(phase['exit']) is int and phase['exit']==0 and
                previous<=phase['began_unix']<=phase['ended_unix']<=hi,
                'admitted package preflight failed or outside window')
        previous=phase['ended_unix']
        require(phase['cwd']==manifest['package_root'],'preflight working directory differs')
    op=manifest['operator_argv']['preflight']
    require(phases[0]['argv']==op['argv'] and phases[0]['cwd']==op['cwd'],
            'native preflight operands differ')
    # Reuse the sealed launcher's actual gascheck literal; never run it here.
    launcher=assembly/'operator/launch_startup_view.py'
    frozen=manifest['frozen_operator']['members']['launch_startup_view.py']
    launcher_raw=pinned_evidence(launcher,frozen['sha256'])
    require(len(launcher_raw)==frozen['bytes'],'frozen preflight owner byte count differs')
    tree=ast.parse(launcher_raw.decode())
    literals=[ast.literal_eval(n.value) for n in tree.body if isinstance(n,ast.Assign)
              and any(isinstance(t,ast.Name) and t.id=='GASCHECK' for t in n.targets)]
    argv=phases[1]['argv']
    gas_input=result_path.parent.parent/'gascheck.json'
    require(len(literals)==1 and len(argv)==6 and argv[1:4]==['-I','-B','-c'] and
            argv[4]=='@code/'+digest(literals[0].encode()) and argv[5]=='work/gascheck.json',
            'owning gascheck operands differ')
    gas=public_json(pinned_evidence(gas_input,gas_input_sha))
    resolved=runtime_manifest(manifest,assembly)
    schedule=resolved['gas_schedule']
    require(gas=={'label':'carrier section '+schedule['section_sha256'],
                  'expected_file':schedule['active_file'],'expected_sha256':schedule['generated_sha256'],
                  'carrier_expected':True,
                  'roles':[{k:r[k] for k in ('id','cwd','argv')} for r in resolved['roles']]},
            'owning gascheck input differs')
    return {'status':'ADMITTED-PREFLIGHT-PASS-NOT-LAUNCH',
            'admission_sha256':admission_sha,'preflight_result_sha256':result_sha,
            'gascheck_input_sha256':gas_input_sha,
            'phases':['preflight','gascheck']}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('assembly',type=Path)
    parser.add_argument('manifest_sha256')
    parser.add_argument('node')
    parser.add_argument('deploy')
    parser.add_argument('proxy')
    parser.add_argument('--admission-file',type=Path)
    parser.add_argument('--admission-sha256')
    parser.add_argument('--preflight-result',type=Path)
    parser.add_argument('--preflight-sha256')
    parser.add_argument('--gascheck-input-sha256')
    opts=parser.parse_args()
    try:
        evidence=(opts.admission_file,opts.admission_sha256,opts.preflight_result,opts.preflight_sha256,opts.gascheck_input_sha256)
        require(not any(evidence) or all(evidence),'incomplete admitted preflight evidence selection')
        result=verify(opts.assembly,opts.manifest_sha256,opts.node,opts.deploy,opts.proxy)
        if all(evidence):
            assembly=opts.assembly.resolve(strict=True)
            manifest_raw=(assembly/'manifest.json').read_bytes()
            require(digest(manifest_raw)==opts.manifest_sha256,'selected manifest changed')
            manifest=public_json(manifest_raw)
            result['admitted_preflight']=admitted_preflight(
                assembly,manifest,opts.manifest_sha256,opts.admission_file.resolve(strict=True),
                opts.admission_sha256,opts.preflight_result.resolve(strict=True),opts.preflight_sha256,opts.gascheck_input_sha256)
        else:
            result['admitted_preflight']={'status':'NOT-CHECKED-NO-ADMISSION-EVIDENCE'}
    except (OSError,ValueError,RuntimeError,KeyError,TypeError,subprocess.SubprocessError) as error:
        # Do not export tool stderr or arbitrary configuration values.
        raise SystemExit('selected package checks refused: '+type(error).__name__) from None
    print(json.dumps(result,sort_keys=True))


if __name__=='__main__':
    main()
