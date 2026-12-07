#!/usr/bin/env python3
"""Owner-selected synthetic localnet inputs; no production defaults or node edits."""
from pathlib import Path
import hashlib,json,sys,tomllib

cfg=Path(sys.argv[1])
proposal=Path(__file__).resolve().parent/'templates/lifecycle.toml'
overlay=(cfg/'drwa.toml').read_bytes()
if overlay != proposal.read_bytes():
    raise ValueError("DRWA overlay differs from approved synthetic template")
o=tomllib.loads(overlay.decode())
s=o['DRWASyntheticLifecycle']
if not (s['ClassifiedSyntheticQualification'] is True): raise ValueError("synthetic profile input differs")
if not (o['DRWAEnforcementEnableEpoch']==2): raise ValueError("synthetic profile input differs")
rounds=tomllib.loads((cfg/'enableRounds.toml').read_text())
enforcement_round=int(rounds['RoundActivations']['SupernovaEnableRound']['Round'])
if not (enforcement_round==40): raise ValueError("synthetic profile input differs")
epoch_cfg=tomllib.loads((cfg/'enableEpochs.toml').read_text())
epochs=epoch_cfg['GasSchedule']['GasScheduleByEpochs']
if not (epochs==[{'StartEpoch':0,'FileName':'gasScheduleV9.toml'}]): raise ValueError("synthetic profile input differs")
gas=tomllib.loads((cfg/'gasSchedules'/epochs[0]['FileName']).read_text())
p=gas['DRWACarrierCost']
# Node carrierFunding.go:200–235,329–338: source plus each leg's
# destination + max(success, refund) + completion (AdminEffect excludes
# completion, independently charged on acknowledgement).
def quote(cls,legs=3):
    return p[cls+'Source']+legs*(p[cls+'Destination']+max(p[cls+'Success'],p[cls+'Refund'])+(0 if cls=='AdminEffect' else p[cls+'Completion']))
# Match the published registration endpoint's native issuance and preflight:
# global burn-role normalization uses ESDTOperations when native cleanup is active.
# The sealed runner starts on/after the configured enforcement epoch.
native_cost=gas['MetaChainSystemSCsCost']
cleanup_epoch=epoch_cfg['EnableEpochs']['ESDTMetadataContinuousCleanupEnableEpoch']
if type(cleanup_epoch) is not int or cleanup_epoch < 0:
    raise ValueError("configured burn normalization epoch unavailable")
normalization=(
    native_cost['ESDTOperations']
    if cleanup_epoch <= o['DRWAEnforcementEnableEpoch'] else 0
)
if type(normalization) is not int or normalization < 0 or (cleanup_epoch <= o['DRWAEnforcementEnableEpoch'] and normalization == 0):
    raise ValueError("configured burn normalization gas unavailable")
# Native-ready may require two three-shard administrative effects; the selected
# upper reserve is two, same as the catalogue's two-effect qualification.
# Activation includes independent own gas in addition to the three legs.
# Seal/open: setupOperations.go:257–265 quotes the LifecycleSeal family.
reserves={
 'enrol':s['ProgrammeEnrolmentGas'],
 'admit':s['IssuerAdmissionGas'],
 'intent':s['IntentGas'],
 'register':native_cost['ESDTIssue']+normalization+quote('RegistryDelta'),
 'install':s['AuthorityInstallationGas'],
 'native-ready':2*quote('AdminEffect'),
 'admin-ack':p['AdminEffectCompletion'],
 'bootstrap':quote('BootstrapState'),
 'bootstrap-ack':s['PhaseAcknowledgementGas'],
 'activate':s['ActivationGas']+quote('ActivationState'),
 'setup-ready':quote('SetupPhase'),
 'setup-ack':s['PhaseAcknowledgementGas'],
 'seal':quote('LifecycleSeal'),
 'quiescence':quote('SetupPhase'),
 'open':quote('LifecycleSeal'),
}
if not (all(type(x)==int and x>0 for x in reserves.values())): raise ValueError("synthetic profile input differs")
# Proposal Q4 and Q6 are not overlay fields; record the selected exact
# synthetic genesis inputs separately in the bound profile.
limits={'Files':2,'FileBytes':4096,'AggregateBytes':8192,'RecordBytes':4096,'FieldBytes':2048,'RoleBytes':64,'Members':5,
 'Records':128,'RetainedBytes':131072,'NewRecordsPerEpoch':128,
 'AdmissionRole':list(b'refdemo-admission'),'IndependentRole':list(b'refdemo-independent')}
classes=[{'Name':'RETIRE_PROGRAM','SubjectKind':1,'TokenAffecting':True}]
out={'initial_programme_limits':limits,'action_classes':classes,
 'lifecycle':{'scope':'pending-decision-synthetic-localnet-only', # legacy material helper wire label; entry 154 is owner-approved for synthetic only
 'maxCertificateValidityMilliseconds':s['MaxCertificateValidityMilliseconds'],
 'enforcementEpoch':o['DRWAEnforcementEnableEpoch'],'enforcementRound':enforcement_round,
 'runtimeMilliseconds':600000,'gasReserveByStep':{k:str(v) for k,v in reserves.items()}}}
(cfg/'drwa-synthetic-inputs.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
