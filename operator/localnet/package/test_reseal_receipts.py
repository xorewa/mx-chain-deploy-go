"""Offline tests: a reseal never leaves a stale manifest-bound receipt (R7 class).

No node, operator, credentials or network. The package filegen is an isolated
test fixture standing in for the ordinary owning loader entrypoints."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time
import tempfile
import unittest

import test_package
from test_package import HERE, load, run
from test_public_receipts import populate_fixture_members
from test_start_record_check import install_pinned_launcher

STALE = ('manifest_sha256=' + '7' * 64 + '\nvalidator filegen/output: PASS\nvalidator node/config: PASS\n'
         'observer filegen/output: PASS\nobserver node/config: PASS\n')
EMITTER = '''import json, sys, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from test_public_receipts import fixture_receipts
manifest_path = Path(sys.argv[2])
with tempfile.TemporaryDirectory() as scratch:
    (Path(scratch) / 'manifest.json').write_bytes(manifest_path.read_bytes())
    digest, receipt = fixture_receipts(Path(scratch), json.loads(manifest_path.read_text()))
if digest != sys.argv[3]:
    raise SystemExit('fixture digest differs')
print(json.dumps(receipt))
'''


class ResealReceiptTests(unittest.TestCase):
    setUp = test_package.PackageTests.setUp
    config_fixture = test_package.PackageTests.config_fixture

    def sealed_fixture(self, genesis):
        calls = self.prepared_fixture(genesis)
        r = run('seal-package.py', self.root, self.root); self.assertEqual(r.returncode, 0, r.stderr)
        install_pinned_launcher(self.root)
        return calls

    def prepared_fixture(self, genesis, before_profile=None):
        from test_native_vm_artifacts import fixture_artifacts
        fixture_artifacts(self.root / 'fixture-modules', self.pkg / 'native-vm')
        self.config_fixture()
        populate_fixture_members(self.pkg)
        (self.cfg / 'initial-programme.bin').write_bytes(b'isolated test fixture')
        (self.cfg / 'deployment-identity.bin').write_bytes(b'isolated test fixture')
        for p in ('node/node', 'node/termui', 'seednode/seednode', 'proxy/proxy'):
            f = self.pkg / p; f.parent.mkdir(exist_ok=True); f.write_bytes(b'isolated test fixture')
        calls = self.root / 'filegen-calls.log'
        emitter = self.root / 'emit-receipt.py'
        emitter.write_text(EMITTER)
        filegen = self.pkg / 'filegen/filegen'
        filegen.parent.mkdir(exist_ok=True)
        # Fixture owning-loader entrypoint: records every validate-only call and
        # fails the one selected by FIXTURE_FAIL.
        filegen.write_text('#!/bin/bash\nset -eu\n'
                           'if [[ $1 == public-loader-receipt ]]; then exec ' +
                           ' '.join(shlex.quote(str(x)) for x in (sys.executable, '-B', emitter, HERE)) +
                           ' "$2" "$3"; fi\n'
                           'printf "%s\\n" "$*" >> ' + shlex.quote(str(calls)) + '\n'
                           'case "$*" in *"${FIXTURE_FAIL:-no failure selected}"*) exit 1;; esac\n')
        filegen.chmod(0o700)
        (self.pkg / 'local-overrides.sh').write_text(
            'OUTPUT_ROLLBACK_EPOCH=0\nSHARDCOUNT=3\nSHARD_VALIDATORCOUNT=2\nSHARD_CONSENSUS_SIZE=2\n'
            'META_VALIDATORCOUNT=2\nMETA_CONSENSUS_SIZE=2\nROUND_DURATION_IN_MS=4000\nHYSTERESIS=0\n')
        src = self.root / 'sources.json'
        src.write_text(json.dumps({x: {'commit': 'a' * 40, 'tree': 'b' * 40} for x in ('node', 'deploy', 'proxy', 'material')}))
        for f in ('monitor.py', 'monitor.sh'):
            (self.root / f).write_text('isolated test fixture')
        (self.cfg / 'nodesSetup.json').write_text(json.dumps({'startTime': genesis}))
        if before_profile:
            before_profile()
        r = run('make-profile.py', self.pkg, src); self.assertEqual(r.returncode, 0, r.stderr)
        return calls

    def produce(self, **env):
        return subprocess.run(['bash', str(HERE / 'public-receipts.sh'), str(self.root)],
                              capture_output=True, text=True, env=dict(os.environ, **env))

    def digest(self):
        return hashlib.sha256((self.root / 'manifest.json').read_bytes()).hexdigest()

    def test_static_seal_check_runs_before_the_stage_slot_and_writes_nothing(self):
        m = load('staged_window_static', 'staged-window.py')
        genesis = int(time.time()) + 86400
        self.sealed_fixture(genesis)
        r = self.produce(); self.assertEqual(r.returncode, 0, r.stderr)
        before = sorted(p.name for p in self.root.iterdir())
        record = m.verify_static(self.root)
        self.assertEqual(record['status'], 'STATIC-VERIFIED-NOT-STAGED')
        self.assertEqual(record['manifest_sha256'], self.digest())
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), before)
        # The time-gated stage itself still refuses a day before its slot.
        with self.assertRaisesRegex(ValueError, 'fresh seal before its window'):
            m.stage(self.root)
        # R7: an output receipt bound to an earlier manifest is found before the slot.
        (self.root / 'public-output-owners.txt').write_text(STALE)
        with self.assertRaisesRegex(ValueError, 'public output owning-loader receipt incomplete or differs'):
            m.verify_static(self.root)
        cli = subprocess.run([sys.executable, '-B', str(HERE / 'staged-window.py'), 'verify-static', str(self.root)],
                             capture_output=True, text=True)
        self.assertNotEqual(cli.returncode, 0)
        self.assertIn('public output owning-loader receipt incomplete or differs', cli.stderr)
        self.assertFalse((self.root / m.STATIC).exists())

    def test_reseal_invalidates_and_the_owning_producer_regenerates_every_receipt(self):
        calls = self.sealed_fixture(int(time.time()) + 86400)
        r = self.produce(); self.assertEqual(r.returncode, 0, r.stderr)
        first = self.digest()
        self.assertEqual((self.root / 'public-output-owners.txt').read_text().splitlines()[0],
                         'manifest_sha256=' + first)
        rows = calls.read_text().splitlines()
        self.assertEqual(len(rows), 4)
        for role, directory in (('validator', 'filegen/output'), ('validator', 'node/config'),
                                ('observer', 'filegen/output'), ('observer', 'node/config')):
            self.assertEqual(sum(('config_' + role + '.toml') in row and
                                 row.endswith('--output-directory ' + str(self.pkg / directory))
                                 for row in rows), 1, (role, directory))
        # The R7 rebind: one member changes and the package is resealed directly.
        contract = self.pkg / 'p7/round49-http-contract.json'
        contract.parent.mkdir(exist_ok=True)
        contract.write_text('{"changed": "member"}\n')
        for role in ('validator', 'observer'):
            path = self.cfg / ('config_' + role + '.toml')
            text = path.read_text()
            marker = '\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\n'
            self.assertEqual(text.count(marker), 1)
            path.write_text(text.split(marker)[0])
        (self.cfg / 'drwa-startup-record.json').unlink()
        r = run('seal-package.py', self.root, self.root); self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual(self.digest(), first)
        for name in ('public-loader-receipt.json', 'public-output-owners.txt'):
            self.assertFalse((self.root / name).exists(), name + ' survived a reseal')
        m = load('staged_window_reseal', 'staged-window.py')
        with self.assertRaisesRegex(ValueError, 'missing or invalid public qualification receipt'):
            m.verify_static(self.root)
        r = self.produce(); self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(m.verify_static(self.root)['manifest_sha256'], self.digest())
        self.assertEqual((self.root / 'public-output-owners.txt').read_text().splitlines()[0],
                         'manifest_sha256=' + self.digest())

    def test_a_failed_owning_loader_leaves_no_receipt(self):
        self.sealed_fixture(int(time.time()) + 86400)
        (self.root / 'public-output-owners.txt').write_text(STALE)
        r = self.produce(FIXTURE_FAIL='config_observer.toml')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('ordinary public output loader failed: observer', r.stderr)
        self.assertFalse((self.root / 'public-output-owners.txt').exists())
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.startswith('.public-')], [])

    def test_staged_window_refuses_an_unknown_action(self):
        r = subprocess.run([sys.executable, '-B', str(HERE / 'staged-window.py'), 'stage', str(self.root)],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('usage: staged-window.py seal-only|complete|require-complete|start-target|verify-static ASSEMBLY',
                      r.stderr)

    def test_producer_usage_refuses(self):
        r = subprocess.run(['bash', str(HERE / 'public-receipts.sh')], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn('usage: public-receipts.sh ASSEMBLY', r.stderr)

    def test_a_package_the_pinned_launcher_refuses_is_never_static_verified(self):
        self.sealed_fixture(int(time.time()) + 86400)
        variables = self.root / 'pinned/node-source/scripts/testnet/variables.sh'
        variables.write_text(variables.read_text().replace('NATIVE_CONFIG_PREFLIGHT=1', 'NATIVE_CONFIG_PREFLIGHT=0'))
        r = self.produce()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('start-record check: prepared package requires native localnet mode', r.stderr)
        self.assertNotIn('STATIC-VERIFIED-NOT-STAGED', r.stdout)

    def test_a_manifest_changed_while_receipts_are_produced_leaves_no_receipt(self):
        self.sealed_fixture(int(time.time()) + 86400)
        filegen = self.pkg / 'filegen/filegen'
        original = filegen.with_name('filegen.fixture')
        filegen.rename(original)
        filegen.write_text('#!/bin/bash\nif [[ $1 == --validate-only ]]; then printf " " >> ' +
                           shlex.quote(str(self.root / 'manifest.json')) + '; fi\nexec ' +
                           shlex.quote(str(original)) + ' "$@"\n')
        filegen.chmod(0o700)
        r = self.produce()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('manifest changed while its receipts were produced', r.stderr)
        for name in ('public-loader-receipt.json', 'public-output-owners.txt'):
            self.assertFalse((self.root / name).exists(), name)
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.startswith('.public-')], [])

    def test_prepare_seals_through_the_one_owning_producer(self):
        text = (HERE / 'prepare.sh').read_text()
        seal = text.index('"$here/seal-package.py" "$a"')
        produce = text.index('bash "$here/public-receipts.sh" "$a"')
        stage = text.index('"$here/staged-window.py" seal-only "$a"')
        self.assertLess(seal, produce)
        self.assertLess(produce, stage)
        self.assertNotIn('public-loader-receipt "$a/manifest.json"', text)
        self.assertNotIn('--validate-only', text)


if __name__ == '__main__':
    unittest.main()
