"""Apply the exact configured synthetic profile to a fresh native config."""
import re
import sys
import tomllib
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent / 'templates'

def require(condition, message):
    if not condition:
        raise ValueError(message)

def configure(cfg, qualification=False):
    mains = {}
    for role in ('validator', 'observer'):
        main = cfg / f'config_{role}.toml'
        modified, n = re.subn(r'(?<![A-Za-z0-9_])((?:EnableRound|StartRound|Round) = )440(?=,|\s|$)',
                              r'\g<1>40', main.read_text())
        require(n == 5, f'{role}: native schedule shape changed')
        section = re.search(r'(?m)^    ChainParametersByEpoch = \[\n(.*?)^    \]', modified, re.S)
        require(section is not None, 'native chain parameters missing')
        cp = [tomllib.loads('v = '+line.strip().rstrip(','))['v'] for line in section.group(1).splitlines() if line.strip()]
        require([(x['EnableEpoch'],x['RoundDuration'],x['RoundsPerEpoch']) for x in cp] ==
                [(0,4000,15),(1,4000,15),(2,600,100)], 'native chain schedule differs')
        require(modified.count('{ StartEpoch = 2, StartRound = 40, Version = "3" }') == 1, 'header schedule differs')
        for key in ('NumActivePersisters', 'AssumedPeersNumActivePersisters'):
            modified, count = re.subn(r'(?m)^(    ' + key + r' = )3$', r'\g<1>4', modified)
            require(count == 1, f'{role}: native {key} shape changed')
        pruning_section = re.search(r'(?ms)^\[StoragePruning\]\n.*?(?=^\[|\Z)', modified)
        require(pruning_section is not None, f'{role}: StoragePruning section missing')
        pruning = tomllib.loads(pruning_section.group())['StoragePruning']
        require(pruning['NumEpochsToKeep'] >= 4 and pruning['NumActivePersisters'] == 4
                and pruning['AssumedPeersNumActivePersisters'] == 4,
                f'{role}: DRWA active storage width differs')
        mains[main] = modified
    for main, modified in mains.items():
        main.write_text(modified)
    p = cfg/'enableRounds.toml'
    modified,n = re.subn(r'(?m)^        Round = "440"$','        Round = "40"',p.read_text())
    require(n == 1, 'enforcement round shape differs')
    require(tomllib.loads(modified)['RoundActivations']['SupernovaEnableRound']['Round']=='40', 'enforcement round differs')
    p.write_text(modified)
    epochs = tomllib.loads((cfg/'enableEpochs.toml').read_text())['GasSchedule']['GasScheduleByEpochs']
    require(epochs == [{'StartEpoch':0,'FileName':'gasScheduleV9.toml'}], 'active gas schedule differs')
    p = cfg/'gasSchedules/gasScheduleV9.toml'
    old = tomllib.loads((TEMPLATES/'carrier-original.toml').read_text())['DRWACarrierCost']
    priced = (TEMPLATES/'carrier-priced.toml').read_bytes()
    new = tomllib.loads(priced.decode())['DRWACarrierCost']
    expected = {'ActivationStateSource':102584950,'ActivationStateDestination':125070500,
                'ActivationStateSuccess':0,'ActivationStateRefund':0,'ActivationStateCompletion':4286600}
    require(len(old)==25 and not set(old)&set(expected) and new==old|expected,'carrier charges differ')
    require(b'[DRWACarrierCost]' not in p.read_bytes(),'carrier section already exists')
    p.write_bytes(p.read_bytes().rstrip()+b'\n\n'+priced)
    require(tomllib.loads(p.read_text())['DRWACarrierCost']==new,'written schedule differs')
    (cfg/'drwa.toml').write_bytes((TEMPLATES/'lifecycle.toml').read_bytes())

if __name__ == '__main__':
    require(len(sys.argv) in (2, 3) and (len(sys.argv) == 2 or sys.argv[2] == '--d16-qualification'),
            'expected config path and optional D16 selection')
    configure(Path(sys.argv[1]), len(sys.argv) == 3)
