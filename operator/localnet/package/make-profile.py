#!/usr/bin/env python3
import hashlib,json,pathlib,subprocess,sys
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
selected=json.loads((cfg/'drwa-synthetic-inputs.json').read_text())
limits=selected['initial_programme_limits']
profile={'scope':'Owner entry 154 — synthetic configured-original DRWA priced loopback localnet only; production separate','max_ever_regulated_tokens':64,'registry_proof_bytes':1048576,'configuration':{'genesis_unix_seconds':json.loads((cfg/'nodesSetup.json').read_text())['startTime'],'pre_genesis_public_members_sha256':pub},'genesis_plane':{'state':'NORMAL','transition_id':0},'initial_programme_g6_sha256':digest(cfg/'initial-programme.bin'),'initial_programme_limits':limits,'action_classes':selected['action_classes'],'lifecycle':selected['lifecycle'],'initial_programme_origin':f'fresh synthetic localnet-only G6, pinned node {node_commit} testscommon/drwaBuilders and initial programme parser; package-private test rosters'}
write(cfg/'profile.json',profile)
binary_members={name:{'binary_sha256':digest(pkg/rel),'bytes':(pkg/rel).stat().st_size} for name,rel in [('node','node/node'),('termui','node/termui'),('seednode','seednode/seednode'),('proxy','proxy/proxy'),('filegen','filegen/filegen')]}
write(cfg/'release.json',{'scope':'Owner entry 154 — synthetic DRWA configured-original loopback localnet release preimage','profile_sha256':digest(cfg/'profile.json'),'native_source':sources,'binary_members':binary_members,'native_vm_artifacts':native_vm,'pre_genesis_public_members_sha256':pub})
