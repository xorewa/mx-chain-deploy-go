#!/usr/bin/env python3
import hashlib,json,pathlib,re,subprocess,sys
from native_vm_artifacts import release_identity
pkg=pathlib.Path(sys.argv[1]).resolve(strict=True); cfg=pkg/'node/config'
sources=json.loads(pathlib.Path(sys.argv[2]).read_text())
native_vm=release_identity(pkg/'native-vm')
node_commit=sources['node']['commit']
def digest(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def write(p,d): p.write_text(json.dumps(d,sort_keys=True,indent=2)+'\n')
# Bind exact current public generated inputs, before adding the resulting identity and record.
paths=[p for p in cfg.rglob('*') if p.is_file() and p.suffix not in ('.pem',) and p.name not in ('profile.json','release.json','deployment-identity.bin','drwa-startup-record.json')]
pub={str(p.relative_to(pkg)):digest(p) for p in sorted(paths)}
selected_pin=sys.argv[3] if len(sys.argv)==4 else None
if len(sys.argv) not in (3,4): raise ValueError('unexpected profile builder operands')
raw_inputs=(cfg/'drwa-synthetic-inputs.json').read_bytes()
def unique_pairs(pairs):
    out={}
    for key,value in pairs:
        if key in out: raise ValueError('duplicate selected profile input member')
        out[key]=value
    return out
def exact_names(source,names):
    normalized={name.casefold().replace('_','').replace('-','') for name in names}
    for key in source:
        if key not in names and key.casefold().replace('_','').replace('-','') in normalized:
            raise ValueError('selected profile input aliases a required member')
if selected_pin is None:
    selected=json.loads(raw_inputs)
else:
    if not re.fullmatch('[0-9a-f]{64}',selected_pin) or hashlib.sha256(raw_inputs).hexdigest()!=selected_pin:
        raise ValueError('selected profile input pin differs')
    selected=json.loads(raw_inputs,object_pairs_hook=unique_pairs)
    if not isinstance(selected,dict): raise ValueError('selected profile input must be an object')
    exact_names(selected,{'initial_programme_id','initial_programme_limits','action_classes','lifecycle','profile_source'})
limits=selected['initial_programme_limits']
if selected_pin is None:
    # Preserve the earlier package preimage exactly for the existing inputs.
    if 'initial_programme_id' in selected or 'profile_source' in selected:
        raise ValueError('selected profile inputs require their SHA-256 pin')
    scope='Owner entry 154 — synthetic configured-original DRWA priced loopback localnet only; production separate'
    token_cap,proof_bytes=64,1048576
    plane={'state':'NORMAL','transition_id':0}
    origin=f'fresh synthetic localnet-only G6, pinned node {node_commit} testscommon/drwaBuilders and initial programme parser; package-private test rosters'
    release_scope='Owner entry 154 — synthetic DRWA configured-original loopback localnet release preimage'
else:
    if not isinstance(selected,dict) or not isinstance(selected.get('initial_programme_id'),str) or not selected['initial_programme_id']:
        raise ValueError('selected programme identity missing')
    source=selected.get('profile_source')
    if not isinstance(source,dict) or set(source)!={'scope','max_ever_regulated_tokens','registry_proof_bytes','genesis_plane','release_scope'}:
        raise ValueError('selected profile source is incomplete')
    exact_names(source,{'scope','max_ever_regulated_tokens','registry_proof_bytes','genesis_plane','release_scope'})
    scope,release_scope=source['scope'],source['release_scope']
    token_cap,proof_bytes=source['max_ever_regulated_tokens'],source['registry_proof_bytes']
    plane=source['genesis_plane']
    if (not all(isinstance(v,str) and v for v in (scope,release_scope)) or
            any(type(v) is not int or v<=0 for v in (token_cap,proof_bytes)) or
            not isinstance(plane,dict) or set(plane)!={'state','transition_id'} or
            not isinstance(plane['state'],str) or not plane['state'] or
            type(plane['transition_id']) is not int or plane['transition_id']<0 or
            not isinstance(limits,dict) or not limits or
            not isinstance(selected.get('action_classes'),list) or not selected['action_classes'] or
            not isinstance(selected.get('lifecycle'),dict) or not selected['lifecycle']):
        raise ValueError('selected profile source has missing or untyped fields')
    origin=f'selected synthetic localnet-only G6; sealed inputs SHA256 {selected_pin}; material source {sources["material"]["commit"]}'
profile={'scope':scope,'max_ever_regulated_tokens':token_cap,'registry_proof_bytes':proof_bytes,'configuration':{'genesis_unix_seconds':json.loads((cfg/'nodesSetup.json').read_text())['startTime'],'pre_genesis_public_members_sha256':pub},'genesis_plane':plane,'initial_programme_g6_sha256':digest(cfg/'initial-programme.bin'),'initial_programme_limits':limits,'action_classes':selected['action_classes'],'lifecycle':selected['lifecycle'],'initial_programme_origin':origin}
write(cfg/'profile.json',profile)
binary_members={name:{'binary_sha256':digest(pkg/rel),'bytes':(pkg/rel).stat().st_size} for name,rel in [('node','node/node'),('termui','node/termui'),('seednode','seednode/seednode'),('proxy','proxy/proxy'),('filegen','filegen/filegen')]}
write(cfg/'release.json',{'scope':release_scope,'profile_sha256':digest(cfg/'profile.json'),'native_source':sources,'binary_members':binary_members,'native_vm_artifacts':native_vm,'pre_genesis_public_members_sha256':pub})
