import importlib.util
import json
from pathlib import Path
import shutil
import unittest
from unittest import mock
import types

import test_y01_soak_frames

P = Path(__file__).with_name('y01_soak_assembly.py')
S = importlib.util.spec_from_file_location('y01_soak_assembly', P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)


class FundedAssembly(unittest.TestCase):
    reseal = test_y01_soak_frames.CandidateFrames.reseal

    def setUp(self):
        test_y01_soak_frames.CandidateFrames.setUp(self)
        self.budget = P.with_name('Y01_BUDGET_BOUND.json').read_bytes()
        self.staged = self.root.parent / (self.root.name + '-SYNTHETIC-FIXTURE-soak-stage')
        self.addCleanup(shutil.rmtree, self.staged, ignore_errors=True)
        # The reused frame fixture is already funded. Restore its exact A1
        # input so this suite tests a separate funding transformation.
        source = P.parent
        a1 = test_y01_soak_frames.M.load('y01_assembly_a1_test', 'a1-genesis-credits.py')
        selection = (source / 'A1_GENESIS_CREDITS.json').read_bytes()
        base_genesis = (source / 'testdata/op01-a1/genesis.json').read_bytes()
        base_economics = a1.economics((source / 'testdata/op01-a1/base-economics.toml').read_bytes(),
                                     selection)
        for name, raw in (('node/config/genesis.json', base_genesis),
                          ('filegen/output/genesis.json', base_genesis),
                          ('node/config/economics.toml', base_economics)):
            (self.package / name).write_bytes(raw)
        (self.package / 'soak/funding.json').unlink()
        self.manifest['members'].pop('soak/funding.json')
        self.manifest.pop('y01_soak_funding')
        tup_path = self.package / 'p7/op01-node-tuple.json'
        tup = json.loads(tup_path.read_bytes())
        tup['config_sha256']['genesis.json'] = M.sha(base_genesis)
        tup_path.write_text(json.dumps(tup))
        self.reseal('node/config/genesis.json', 'node/config/economics.toml',
                    'filegen/output/genesis.json', 'p7/op01-node-tuple.json')
        self.base_sha = M.sha((self.root / 'manifest.json').read_bytes())

    def native(self):
        tup = json.loads((self.staged / 'package/p7/op01-node-tuple.json').read_bytes())
        return {'schema': 'y01-native-fresh-genesis-v1',
                'genesis_sha256': M.sha((self.staged / 'package/node/config/genesis.json').read_bytes()),
                'genesis_shard_hashes': tup['all_genesis_shard_hashes'],
                'genesis_meta_hash': tup['genesis_meta_hash'],
                'domain_hex': tup['domain_hex']}

    def test_separate_funding_supply_and_frozen_seals(self):
        original_a1 = (self.package / 'p7/a1-genesis-credits.json').read_bytes()
        prep = M.prepare(self.root, self.staged, self.base_sha, self.budget)
        self.assertEqual(prep['status'], 'AWAITING_NATIVE_FRESH_GENESIS; NO SEND')
        self.assertFalse((self.staged / 'manifest.json').exists())
        manifest_sha = M.finalize(self.staged, self.native())
        result = M.verify(self.staged, manifest_sha)
        funded = result['y01_soak_funding']
        self.assertEqual(funded['issuer_balance'], 15800000000000000000)
        funded_genesis = json.loads((self.staged / 'package/node/config/genesis.json').read_bytes())
        self.assertEqual(funded_genesis[-1]['balance'], '15800000000000000000')
        self.assertEqual(funded_genesis[-1]['supply'], '15800000000000000000')
        self.assertEqual(result['node']['commit'], self.plan['node_commit'])
        self.plan['manifest_sha256'] = manifest_sha
        self.plan['genesis_sha256'] = funded['genesis_sha256']
        self.plan['economics_sha256'] = funded['economics_sha256']
        for row in self.plan['steps'][4:]:
            row['budget_source_sha256'] = funded['economics_sha256']
        first = test_y01_soak_frames.M.build(self.staged, self.plan, self.materials)
        self.assertEqual(first['genesis_sha256'], funded['genesis_sha256'])
        self.assertEqual((self.package / 'p7/a1-genesis-credits.json').read_bytes(), original_a1)
        self.assertEqual((self.staged / 'package/p7/a1-genesis-credits.json').read_bytes(), original_a1)
        source_genesis = (self.package / 'node/config/genesis.json').read_bytes()
        self.assertNotEqual((self.staged / 'package/node/config/genesis.json').read_bytes(), source_genesis)
        with self.assertRaisesRegex(ValueError, 'one-time seal'):
            M.finalize(self.staged, self.native())

    def test_candidate_execution_material_and_plan_are_separately_sealed(self):
        target = self.package / 'p7/op01-four-step.json'
        target.write_text('{"schema":"SYNTHETIC-FIXTURE-base"}\n')
        self.reseal('p7/op01-four-step.json')
        self.base_sha = M.sha((self.root / 'manifest.json').read_bytes())
        M.prepare(self.root, self.staged, self.base_sha, self.budget)
        execution = {'materials': {'schema': 'SYNTHETIC-FIXTURE-public'},
                     'first_steps': [{'id': '01A'}]}
        generated = {'schema': 'SYNTHETIC-FIXTURE-candidate', 'node_commit': self.plan['node_commit']}
        with mock.patch.object(M.first_plan, 'build', return_value=generated):
            digest = M.finalize(self.staged, self.native(), execution=execution)
            M.verify(self.staged, digest)
            self.assertEqual(json.loads((self.staged / 'package/soak/op01-four-step.json').read_bytes()),
                             generated)
            material = self.staged / 'package/soak/first-materials.json'
            material.write_bytes(material.read_bytes() + b'changed')
            with self.assertRaisesRegex(ValueError, 'member differs'):
                M.verify(self.staged, digest)

    def test_wrong_budget_base_and_native_tuple_refuse(self):
        with self.assertRaisesRegex(ValueError, 'base candidate seal'):
            M.prepare(self.root, self.staged, 'f' * 64, self.budget)
        with self.assertRaisesRegex(ValueError, 'BUDGET_BOUND seal'):
            M.prepare(self.root, self.staged, self.base_sha, self.budget + b' ')
        M.prepare(self.root, self.staged, self.base_sha, self.budget)
        native = self.native()
        native['genesis_sha256'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'native funded genesis inventory'):
            M.finalize(self.staged, native)
        native = self.native()
        native['genesis_meta_hash'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'deployment identity'):
            M.finalize(self.staged, native)

    def test_previously_funded_base_is_not_a_new_soak_stage(self):
        target = self.package / 'soak/funding.json'
        target.write_text('{"SYNTHETIC-FIXTURE":true}\n')
        self.manifest['y01_soak_funding'] = {'SYNTHETIC-FIXTURE': True}
        self.reseal('soak/funding.json')
        sha = M.sha((self.root / 'manifest.json').read_bytes())
        with self.assertRaisesRegex(ValueError, 'base candidate is not an unmodified A1-funded stage'):
            M.prepare(self.root, self.staged, sha, self.budget)

    def test_prepare_rejects_funding_record_below_cited_required_balance(self):
        real_apply = M.funding.apply

        def inconsistent_record(package):
            record = dict(real_apply(package))
            record['issuer_required'] -= 1
            return record

        with mock.patch.object(M.funding, 'apply', side_effect=inconsistent_record):
            with self.assertRaisesRegex(ValueError, 'funded payer differs from cited budget'):
                M.prepare(self.root, self.staged, self.base_sha, self.budget)
        self.assertFalse((self.staged / 'Y01_PREPARE.json').exists())

    def test_budget_refuses_unfunded_first_synthetic_payer(self):
        selection = json.loads((self.package / 'p7/a1-genesis-credits.json').read_bytes())
        selection['credits'][0]['balance'] = '0'
        economics = (self.package / 'node/config/economics.toml').read_bytes()
        with self.assertRaisesRegex(ValueError, 'soak payer bound or source credit differs'):
            M.funding.bound(economics, selection)

    def test_finalization_refuses_changed_prepared_node_commit(self):
        M.prepare(self.root, self.staged, self.base_sha, self.budget)
        tup_path = self.staged / 'package/p7/op01-node-tuple.json'
        tup = json.loads(tup_path.read_bytes())
        tup['node_commit'] = 'f' * 40
        tup_path.write_text(json.dumps(tup))
        with self.assertRaisesRegex(ValueError, 'native source tuple differs'):
            M.finalize(self.staged, self.native())
        self.assertFalse((self.staged / 'manifest.json').exists())

    def test_changed_funding_genesis_and_manifest_refuse(self):
        M.prepare(self.root, self.staged, self.base_sha, self.budget)
        manifest_sha = M.finalize(self.staged, self.native())
        target = self.staged / 'package/node/config/genesis.json'
        old = target.read_bytes()
        target.write_bytes(old + b'changed')
        with self.assertRaises(ValueError):
            M.verify(self.staged, manifest_sha)
        target.write_bytes(old)
        target = self.staged / 'package/soak/funding.json'
        old = target.read_bytes()
        target.write_bytes(old + b'changed')
        with self.assertRaises(ValueError):
            M.verify(self.staged, manifest_sha)
        target.write_bytes(old)
        with self.assertRaisesRegex(ValueError, 'frozen soak manifest'):
            M.verify(self.staged, 'f' * 64)

    def test_unrelated_sealed_member_and_manifest_records_refuse(self):
        M.prepare(self.root, self.staged, self.base_sha, self.budget)
        digest = M.finalize(self.staged, self.native())
        binary = self.staged / 'package/node/node'
        old = binary.read_bytes()
        binary.write_bytes(old + b'changed')
        with self.assertRaisesRegex(ValueError, 'frozen soak member differs'):
            M.verify(self.staged, digest)
        binary.write_bytes(old)
        path = self.staged / 'manifest.json'
        original = path.read_bytes()
        for record in ('y01_soak_funding', 'y01_soak_runtime'):
            changed = json.loads(original)
            changed[record] = {'SYNTHETIC-FIXTURE': 'altered'}
            raw = (json.dumps(changed, sort_keys=True) + '\n').encode()
            path.write_bytes(raw)
            with self.subTest(record=record), self.assertRaisesRegex(ValueError,
                    'frozen soak funding or runtime differs'):
                M.verify(self.staged, M.sha(raw))
        path.write_bytes(original)

    def test_tag_only_verifier_profile_is_sealed_with_funded_manifest(self):
        config_members = {'main': 'node/config/config_observer.toml',
                          'profile': 'node/config/profile.json',
                          'epochs': 'node/config/epochs.toml',
                          'rounds': 'node/config/rounds.toml',
                          'economics': 'node/config/economics.toml',
                          'ratings': 'node/config/ratings.toml',
                          'overlay': 'node/config/drwa.toml'}
        contents = {'main': b'[GeneralSettings]\nChainID="local-testnet"\n'
                            b'[StateTriesConfig]\nMaxStateTrieLevelInMemory=5\n',
                    'profile': b'{"initial_programme_limits":{"AggregateBytes":8192}}',
                    'epochs': b'SYNTHETIC-FIXTURE', 'rounds': b'SYNTHETIC-FIXTURE',
                    'ratings': b'SYNTHETIC-FIXTURE'}
        for name, raw in contents.items():
            path = self.package / config_members[name]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        tup_path = self.package / 'p7/op01-node-tuple.json'
        tup = json.loads(tup_path.read_bytes())
        for name in ('main', 'profile'):
            member = config_members[name].removeprefix('node/config/')
            tup['config_sha256'][member] = M.sha(contents[name])
        tup_path.write_text(json.dumps(tup))
        self.reseal(*(list(config_members[name] for name in contents) +
                      ['p7/op01-node-tuple.json']))
        self.base_sha = M.sha((self.root / 'manifest.json').read_bytes())
        M.prepare(self.root, self.staged, self.base_sha, self.budget)
        main_path = self.staged / 'package' / config_members['main']
        original_main = main_path.read_bytes()
        main_path.write_bytes(original_main + b'\nchanged')
        with self.assertRaisesRegex(ValueError, 'canonical effective config member differs'):
            M.stage_canonical(self.staged, self.root, config_members)
        main_path.write_bytes(original_main)
        node = self.root.parent / (self.root.name + '-SYNTHETIC-FIXTURE-node-tool')
        node.mkdir()
        self.addCleanup(shutil.rmtree, node, ignore_errors=True)
        tool_head = 'd' * 40
        def offline(command, **kwargs):
            if command[:3] == ['git', 'rev-parse', 'HEAD']:
                return types.SimpleNamespace(stdout=tool_head, returncode=0)
            if command[:3] == ['git', 'status', '--porcelain']:
                return types.SimpleNamespace(stdout='', returncode=0)
            if command[:3] == ['git', 'log', '-1']:
                return types.SimpleNamespace(stdout='G', returncode=0)
            if command[:3] == ['git', 'merge-base', '--is-ancestor']:
                return types.SimpleNamespace(stdout='', returncode=0)
            if command[:3] == ['git', 'diff', '--name-only']:
                return types.SimpleNamespace(stdout='\n'.join(sorted(M.CANONICAL_TOOL_FILES)),
                                             returncode=0)
            if command[:4] == ['nice', '-n', '15', 'go']:
                output = Path(command[command.index('-o') + 1])
                output.write_bytes(b'SYNTHETIC-FIXTURE-TAGGED-TOOL')
                output.chmod(0o700)
                return types.SimpleNamespace(stdout='', returncode=0)
            raise AssertionError(command)
        def wrong_source(command, **kwargs):
            if command[:3] == ['git', 'diff', '--name-only']:
                return types.SimpleNamespace(stdout='process/drwa/production.go', returncode=0)
            return offline(command, **kwargs)
        with mock.patch.object(M.subprocess, 'run', side_effect=wrong_source):
            with self.assertRaisesRegex(ValueError, 'signed candidate descendant'):
                M.stage_canonical(self.staged, node, config_members)
        for command_prefix, changed in ((['git', 'log', '-1'],
                                         types.SimpleNamespace(stdout='N', returncode=0)),
                                        (['git', 'merge-base', '--is-ancestor'],
                                         types.SimpleNamespace(stdout='', returncode=1)),
                                        (['git', 'status', '--porcelain'],
                                         types.SimpleNamespace(stdout=' M tagged.go\n', returncode=0))):
            def wrong_git(command, **kwargs):
                return changed if command[:len(command_prefix)] == command_prefix else offline(command, **kwargs)
            with self.subTest(command=command_prefix), \
                 mock.patch.object(M.subprocess, 'run', side_effect=wrong_git):
                with self.assertRaisesRegex(ValueError, 'signed candidate descendant'):
                    M.stage_canonical(self.staged, node, config_members)
                self.assertFalse((self.staged / 'package/soak/drwasoakcanonicalverify').exists())
        with mock.patch.object(M.subprocess, 'run', side_effect=offline):
            profile = M.stage_canonical(self.staged, node, config_members)
        self.assertEqual(profile['tool_source_commit'], tool_head)
        manifest_sha = M.finalize(self.staged, self.native())
        manifest = M.verify(self.staged, manifest_sha)
        self.assertEqual(manifest['soak_canonical'], profile)
        self.assertIn('soak/drwasoakcanonicalverify', manifest['members'])
        tool = self.staged / 'package/soak/drwasoakcanonicalverify'
        tool.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'frozen soak member differs'):
            M.verify(self.staged, manifest_sha)


if __name__ == '__main__':
    import unittest
    unittest.main()
