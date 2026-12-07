"""Bind the existing public owning-loader receipts to a reviewed package.

This is an offline evidence consumer, not a configuration loader, independent
E05 oracle, runtime admission or replacement for the sealed package checks.
"""
import hashlib
import json
from pathlib import Path
import re


LOADER_RECEIPT = 'public-loader-receipt.json'
OUTPUT_RECEIPT = 'public-output-owners.txt'
CONFIG_READERS = {
    'node/config/api.toml': 'common.LoadApiConfig',
    'node/config/config_observer.toml': 'common.LoadMainConfig',
    'node/config/config_validator.toml': 'common.LoadMainConfig',
    'node/config/economics.toml': 'common.LoadEconomicsConfig',
    'node/config/enableEpochs.toml': 'common.LoadEpochConfig',
    'node/config/enableRounds.toml': 'common.LoadRoundConfig',
    'node/config/external.toml': 'common.LoadExternalConfig',
    'node/config/fullArchiveP2P.toml': 'common.LoadP2PConfig',
    'node/config/p2p.toml': 'common.LoadP2PConfig',
    'node/config/prefs.toml': 'common.LoadPreferencesConfig',
    'node/config/ratings.toml': 'common.LoadRatingsConfig',
    'node/config/systemSmartContractsConfig.toml': 'common.LoadSystemSmartContractsConfig',
    'seednode/config/config.toml': 'seednode/configreader.LoadMainConfig',
    'proxy/config/config.toml': 'proxy/config.LoadMainConfig',
    'seednode/config/p2p.toml': 'common.LoadP2PConfig',
}
GAS_PREFIX = 'node/config/gasSchedules/'
GAS_MEMBER = re.compile(r'node/config/gasSchedules/gasScheduleV[1-9][0-9]*\.toml')
ROLES = ('validator', 'observer')
OUTPUT_DIRS = ('filegen/output', 'node/config')
OUTPUT_FILES = ('genesis.json', 'nodesSetup.json')
SCOPE = 'supplemental offline public owning-loader evidence only; does not admit or start a package'


def read_receipt(assembly, name):
    path = assembly / name
    if path.is_symlink() or not path.is_file():
        raise ValueError('missing or invalid public qualification receipt')
    return path.read_bytes()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate public loader receipt field')
        result[key] = value
    return result


def check_role_observations(role):
    """Check serialized completeness only, never derive an activation result."""
    fields = {
        'MainMember': str, 'EnforcementEpoch': int, 'EpochActivations': dict,
        'FlagActivations': dict, 'FlagFields': dict, 'RoundActivations': dict,
        'Points': list, 'AddressConverter': dict, 'GuardianDelay': int,
        'CrawlerCount': int, 'CrawlerOrderedSHA256': str, 'StartInEpoch': bool,
        'ChainID': str, 'ChainParameters': list, 'GasSchedules': list,
        'RoleIDs': list, 'RawRounds': dict, 'EpochStart': dict, 'Hasher': dict,
        'Marshalizer': dict, 'FeeSource': dict,
    }
    if not isinstance(role, dict) or any(type(role.get(k)) is not t for k, t in fields.items()):
        raise ValueError('public loader receipt role fields incomplete')
    if (not all(role[k] for k in ('EpochActivations', 'FlagFields', 'RoundActivations',
                                  'Points', 'ChainParameters', 'GasSchedules'))
            or role['FlagActivations'].keys() != role['FlagFields'].keys()
            or role['RawRounds'].keys() != role['RoundActivations'].keys()):
        raise ValueError('public loader receipt declared coordinate inventory incomplete')
    coordinates = set()
    for point in role['Points']:
        if (not isinstance(point, dict)
                or type(point.get('Epoch')) is not int or type(point.get('Round')) is not int
                or not isinstance(point.get('EpochFlags'), dict)
                or not isinstance(point.get('RoundFlags'), dict)
                or point['EpochFlags'].keys() != role['FlagFields'].keys()
                or point['RoundFlags'].keys() != role['RoundActivations'].keys()
                or any(type(v) is not bool for v in (*point['EpochFlags'].values(),
                                                    *point['RoundFlags'].values()))
                or any(type(point.get(k)) is not bool for k in
                       ('AsyncJoint', 'DrainWindow', 'EnforcementEnabled', 'ProcessorV2'))):
            raise ValueError('public loader receipt declared point fields incomplete')
        coordinate = (point['Epoch'], point['Round'])
        if coordinate in coordinates:
            raise ValueError('public loader receipt duplicate coordinate')
        coordinates.add(coordinate)


def check_loader_receipt(raw, manifest, manifest_digest):
    receipt = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(receipt, dict):
        raise ValueError('invalid public loader receipt')
    members = manifest['members']
    identities = {
        'schema': 'drwa-public-loader-receipt-v1',
        'manifest_sha256': manifest_digest,
        'native_package_identity': manifest['native_package_identity']['sha256'],
        'node_commit': manifest['node']['commit'],
        'node_tree': manifest['node']['tree'],
        'deploy_commit': manifest['frozen_operator']['canonical_deploy_commit'],
        'filegen_sha256': members['filegen/filegen']['sha256'],
        'e05_overlay_sha256': manifest['overlay_sha256'],
        'scope': SCOPE,
    }
    if any(receipt.get(key) != value for key, value in identities.items()):
        raise ValueError('public loader receipt identity differs')
    if members['node/config/drwa.toml']['sha256'] != identities['e05_overlay_sha256']:
        raise ValueError('public loader receipt overlay membership differs')
    if type(receipt.get('completed_unix')) is not int or receipt['completed_unix'] <= 0:
        raise ValueError('public loader receipt completion unavailable')

    readers = dict(CONFIG_READERS)
    gas = [name for name in members if name.startswith(GAS_PREFIX)]
    if any(not GAS_MEMBER.fullmatch(name) for name in gas):
        raise ValueError('unsupported public gas member')
    if manifest['gas_schedule']['active_file'] not in [
        str(Path(manifest['package_root']) / name) for name in gas
    ]:
        raise ValueError('active public gas member unavailable')
    readers.update(dict.fromkeys(gas, 'common.LoadGasScheduleConfig'))
    checks = receipt.get('checks')
    if not isinstance(checks, list) or len(checks) != len(readers):
        raise ValueError('public loader receipt inventory incomplete')
    for check, (name, reader) in zip(checks, sorted(readers.items())):
        member = members[name]
        expected = {'member': name, 'sha256': member['sha256'],
                    'bytes': member['bytes'], 'loader': reader}
        if check != expected or type(check['bytes']) is not int:
            raise ValueError('public loader receipt member or owning reader differs')

    # Only receipt coverage/identity is established here. The independent E05
    # supplier owns the observed coordinates and their expected predicates.
    roles = manifest['roles']
    expected_roles = {
        'node/config/config_' + kind + '.toml':
            sorted(role['id'] for role in roles if role['id'].startswith(kind))
        for kind in ROLES
    }
    actual_ids = [role['id'] for role in roles]
    if (not all(expected_roles.values()) or len(actual_ids) != len(set(actual_ids))
            or sorted(actual_ids) != sorted(sum(expected_roles.values(), []))):
        raise ValueError('public loader receipt role membership unavailable')
    e05 = receipt.get('e05')
    if not isinstance(e05, list) or len(e05) != len(expected_roles):
        raise ValueError('public loader receipt role observations incomplete')
    for role in e05:
        check_role_observations(role)
        member = role['MainMember']
        if (member not in expected_roles or
                sorted(role['RoleIDs']) != expected_roles.pop(member)):
            raise ValueError('public loader receipt role observations differ')


def check_output_receipt(raw, manifest, manifest_digest):
    # The unchanged producer records success for precisely these two inputs
    # under both actual role configs. Source, binary and file identities are
    # transitively bound by the exact manifest, not by guessed output paths.
    for directory in OUTPUT_DIRS:
        for name in OUTPUT_FILES:
            if directory + '/' + name not in manifest['members']:
                raise ValueError('public output member unavailable')
    expected = ('manifest_sha256=' + manifest_digest + '\n' +
                ''.join(role + ' ' + directory + ': PASS\n'
                        for role in ROLES for directory in OUTPUT_DIRS))
    if raw != expected.encode('ascii'):
        raise ValueError('public output owning-loader receipt incomplete or differs')


def public_receipt_bindings(assembly, manifest, manifest_digest):
    loader = read_receipt(assembly, LOADER_RECEIPT)
    output = read_receipt(assembly, OUTPUT_RECEIPT)
    check_loader_receipt(loader, manifest, manifest_digest)
    check_output_receipt(output, manifest, manifest_digest)
    return {LOADER_RECEIPT: hashlib.sha256(loader).hexdigest(),
            OUTPUT_RECEIPT: hashlib.sha256(output).hexdigest()}
