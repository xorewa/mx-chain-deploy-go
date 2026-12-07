"""Offline receipt consumer tests. Fixture records are not native evidence."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from public_receipts import public_receipt_bindings, check_loader_receipt, check_output_receipt
from public_receipts import LOADER_RECEIPT, OUTPUT_RECEIPT, SCOPE


# Explicit independent fixture shape of the existing filegen receipt contract.
# Do not construct the expected rows from the consumer's lookup table.
READERS = {
    'node/config/api.toml': 'common.LoadApiConfig',
    'node/config/config_observer.toml': 'common.LoadMainConfig',
    'node/config/config_validator.toml': 'common.LoadMainConfig',
    'node/config/economics.toml': 'common.LoadEconomicsConfig',
    'node/config/enableEpochs.toml': 'common.LoadEpochConfig',
    'node/config/enableRounds.toml': 'common.LoadRoundConfig',
    'node/config/external.toml': 'common.LoadExternalConfig',
    'node/config/fullArchiveP2P.toml': 'common.LoadP2PConfig',
    'node/config/gasSchedules/gasScheduleV1.toml': 'common.LoadGasScheduleConfig',
    'node/config/gasSchedules/gasScheduleV9.toml': 'common.LoadGasScheduleConfig',
    'node/config/p2p.toml': 'common.LoadP2PConfig',
    'node/config/prefs.toml': 'common.LoadPreferencesConfig',
    'node/config/ratings.toml': 'common.LoadRatingsConfig',
    'node/config/systemSmartContractsConfig.toml': 'common.LoadSystemSmartContractsConfig',
    'seednode/config/config.toml': 'seednode/configreader.LoadMainConfig',
    'proxy/config/config.toml': 'proxy/config.LoadMainConfig',
    'seednode/config/p2p.toml': 'common.LoadP2PConfig',
}
OUTPUTS = ('filegen/output/genesis.json', 'filegen/output/nodesSetup.json',
           'node/config/genesis.json', 'node/config/nodesSetup.json')


def populate_fixture_members(package):
    for rel in set(READERS) | set(OUTPUTS):
        path = package / rel
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('isolated ordinary receipt fixture')


def fixture_receipts(assembly, manifest):
    digest = hashlib.sha256((assembly / 'manifest.json').read_bytes()).hexdigest()
    members = manifest['members']
    roles = [
        {'MainMember': f'node/config/config_{role}.toml',
         'RoleIDs': [r['id'] for r in manifest['roles'] if r['id'].startswith(role)],
         'EnforcementEpoch': 0, 'EpochActivations': {'FixtureEpoch': 0},
         'FlagActivations': {'FixtureFlag': 0}, 'FlagFields': {'FixtureFlag': 'FixtureEpoch'},
         'RoundActivations': {'FixtureRound': 0}, 'RawRounds': {'FixtureRound': {}},
         'AddressConverter': {}, 'GuardianDelay': 0, 'CrawlerCount': 0,
         'CrawlerOrderedSHA256': 'f' * 64, 'StartInEpoch': False, 'ChainID': 'fixture',
         'ChainParameters': [{}], 'GasSchedules': [{}], 'EpochStart': {},
         'Hasher': {}, 'Marshalizer': {}, 'FeeSource': {},
         'Points': [{'Epoch': 0, 'Round': 0, 'EpochFlags': {'FixtureFlag': True},
                     'RoundFlags': {'FixtureRound': True}, 'AsyncJoint': True,
                     'DrainWindow': False, 'EnforcementEnabled': True, 'ProcessorV2': True}]}
        for role in ('validator', 'observer')
    ]
    receipt = {
        'schema': 'drwa-public-loader-receipt-v1', 'scope': SCOPE,
        'manifest_sha256': digest, 'completed_unix': 1,
        'native_package_identity': manifest['native_package_identity']['sha256'],
        'node_commit': manifest['node']['commit'], 'node_tree': manifest['node']['tree'],
        'deploy_commit': manifest['frozen_operator']['canonical_deploy_commit'],
        'filegen_sha256': members['filegen/filegen']['sha256'],
        'e05_overlay_sha256': manifest['overlay_sha256'], 'e05': roles,
        'checks': [
            {'member': rel, 'loader': reader, **members[rel]}
            for rel, reader in sorted(READERS.items())
        ],
    }
    (assembly / LOADER_RECEIPT).write_text(json.dumps(receipt))
    (assembly / OUTPUT_RECEIPT).write_text(
        'manifest_sha256=' + digest + '\nvalidator filegen/output: PASS\n'
        'validator node/config: PASS\nobserver filegen/output: PASS\nobserver node/config: PASS\n')
    return digest, receipt


class PublicReceiptTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = {
            'package_root': str(self.root / 'package'),
            'members': {rel: {'sha256': hashlib.sha256(rel.encode()).hexdigest(), 'bytes': len(rel)}
                        for rel in set(READERS) | set(OUTPUTS) | {'filegen/filegen', 'node/config/drwa.toml'}},
            'node': {'commit': '1' * 40, 'tree': '2' * 40},
            'frozen_operator': {'canonical_deploy_commit': '3' * 40},
            'native_package_identity': {'sha256': '4' * 64},
            'gas_schedule': {'active_file': str(self.root / 'package/node/config/gasSchedules/gasScheduleV9.toml')},
            'roles': [{'id': 'validator0'}, {'id': 'observer0'}],
        }
        self.manifest['overlay_sha256'] = self.manifest['members']['node/config/drwa.toml']['sha256']
        (self.root / 'manifest.json').write_text(json.dumps(self.manifest))
        self.digest, self.receipt = fixture_receipts(self.root, self.manifest)

    def test_expected_public_receipts_are_bound_by_exact_bytes(self):
        bindings = public_receipt_bindings(self.root, self.manifest, self.digest)
        self.assertEqual(bindings, {
            name: hashlib.sha256((self.root / name).read_bytes()).hexdigest()
            for name in (LOADER_RECEIPT, OUTPUT_RECEIPT)})
        self.assertEqual(len(self.receipt['checks']), 17)

    def test_ordinary_incomplete_receipt_is_not_qualification(self):
        self.receipt['checks'].pop()
        with self.assertRaisesRegex(ValueError, 'inventory incomplete'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)
        raw = (self.root / OUTPUT_RECEIPT).read_bytes().splitlines(keepends=True)
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            check_output_receipt(b''.join(raw[:-1]), self.manifest, self.digest)

    def test_missing_public_receipt_is_not_qualification(self):
        (self.root / OUTPUT_RECEIPT).unlink()
        with self.assertRaisesRegex(ValueError, 'missing or invalid'):
            public_receipt_bindings(self.root, self.manifest, self.digest)

    def test_selected_ordinary_receipt_identity_must_match(self):
        self.receipt['node_tree'] = '5' * 40
        with self.assertRaisesRegex(ValueError, 'identity differs'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)

    def test_missing_role_observation_is_not_qualification(self):
        self.receipt['e05'].pop()
        with self.assertRaisesRegex(ValueError, 'role observations incomplete'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)

    def test_loader_requires_object_and_declared_fields(self):
        with self.assertRaisesRegex(ValueError, 'invalid public loader receipt'):
            check_loader_receipt(b'[]', self.manifest, self.digest)
        with self.assertRaisesRegex(ValueError, 'duplicate public loader receipt field'):
            check_loader_receipt(b'{"schema":"a","schema":"b"}', self.manifest, self.digest)
        self.receipt['completed_unix'] = None
        with self.assertRaisesRegex(ValueError, 'completion unavailable'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)

    def test_selected_member_and_reader_required(self):
        self.receipt['checks'][0]['loader'] = 'unavailable fixture'
        with self.assertRaisesRegex(ValueError, 'member or owning reader differs'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)

    def test_declared_gas_and_output_members_required(self):
        active = self.manifest['gas_schedule']['active_file']
        self.manifest['gas_schedule']['active_file'] = 'unavailable fixture'
        with self.assertRaisesRegex(ValueError, 'active public gas member'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)
        self.manifest['gas_schedule']['active_file'] = active
        del self.manifest['members']['node/config/genesis.json']
        with self.assertRaisesRegex(ValueError, 'public output member unavailable'):
            check_output_receipt((self.root / OUTPUT_RECEIPT).read_bytes(),
                                 self.manifest, self.digest)

    def test_role_envelope_and_declared_observations_required(self):
        import copy
        for key, change, message in (
            ('AddressConverter', None, 'role fields incomplete'),
            ('RoundActivations', {}, 'declared coordinate inventory incomplete'),
            ('Points', [{'Epoch': 0, 'Round': 0}], 'declared point fields incomplete'),
            ('RoleIDs', [], 'role observations differ'),
        ):
            with self.subTest(field=key):
                receipt = copy.deepcopy(self.receipt)
                receipt['e05'][0][key] = change
                with self.assertRaisesRegex(ValueError, message):
                    check_loader_receipt(json.dumps(receipt).encode(), self.manifest, self.digest)

    def test_duplicate_selected_coordinate_is_incomplete_inventory(self):
        points = self.receipt['e05'][0]['Points']
        points.append(points[0])
        with self.assertRaisesRegex(ValueError, 'duplicate coordinate'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)

    def test_declared_overlay_and_roles_must_correspond(self):
        self.manifest['members']['node/config/drwa.toml']['sha256'] = 'a' * 64
        with self.assertRaisesRegex(ValueError, 'overlay membership differs'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)
        self.manifest['members']['node/config/drwa.toml']['sha256'] = self.manifest['overlay_sha256']
        self.manifest['roles'].pop()
        with self.assertRaisesRegex(ValueError, 'role membership unavailable'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)

    def test_unrecognized_selected_gas_filename_is_unavailable(self):
        self.manifest['members']['node/config/gasSchedules/unavailable.toml'] = {'sha256': 'a' * 64, 'bytes': 1}
        with self.assertRaisesRegex(ValueError, 'unsupported public gas member'):
            check_loader_receipt(json.dumps(self.receipt).encode(), self.manifest, self.digest)
