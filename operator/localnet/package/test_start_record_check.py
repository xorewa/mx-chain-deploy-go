"""Offline tests of start-record-check.sh: the pinned node launcher's own start-time refusals run on an assembled
package before it is staged or launched (entry 316; the 17 Dec Round 54 D16 start refused a record that assembly
and preflight accepted). No node, network or key. The pinned launcher here is a fixture whose refusals are the Node
Round 54 config.sh text of requireNativeDRWANativeHistory; the real pinned launcher is exercised on a real assembly."""
import json
import hashlib
import os
import shutil
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
CHECK = HERE / 'start-record-check.sh'

# Node Round 54 scripts/testnet/include/config.sh:14-32, verbatim body of the NativeHistory refusal.
NATIVE_HISTORY = r'''requireNativeDRWANativeHistory() {
  local anchor=${NATIVE_DRWA_STARTUP_RECORD:-} record tail
  [[ -n $anchor ]] || return 0
  [[ $anchor == *:*:* ]] || return 1
  tail=${anchor#*:}
  record=${tail#*:}
  python3 - "$record" <<'PY'
import sys, tomllib
with open(sys.argv[1], 'rb') as stream:
    roles = tomllib.load(stream).get('Roles')
if (not isinstance(roles, list) or not roles or
        any(not isinstance(role, dict) or
            not isinstance(role.get('NativeHistory'), dict) or
            set(role['NativeHistory']) != {'Bytes', 'Entries'} or
            any(type(role['NativeHistory'][key]) is not int or role['NativeHistory'][key] <= 0
                for key in ('Bytes', 'Entries')) for role in roles)):
    raise SystemExit('DRWA startup refused: every role needs admitted NativeHistory Bytes and Entries')
PY
}
'''
CONFIG = NATIVE_HISTORY + r'''
requireNativeDRWAProvenanceAdmission() { echo 'launch-view admission read outside the view' >&2; return 1; }
validateNativeLocalnetOptions() {
  requireNativeDRWAProvenanceAdmission || return
  requireNativeDRWANativeHistory || return
  [[ ${NATIVE_CONFIG_PREFLIGHT:-0} == 1 && ${SHARDCOUNT:-} == 3 && ${USETMUX:-0} == 1 && ${USE_PROXY:-0} == 1 ]] || return 1
}
nativeRuntimeLimit() { [[ ${RUNTIME_LIMIT_OK:-1} == 1 ]]; }
'''
VARIABLES = '''source "$LOCAL_OVERRIDES" || return
'''
START = '''requireNativeDRWAProvenanceAdmission || exit $?
requireNativeDRWANativeHistory || exit $?
'''


def make_assembly(a, roles, overrides='export NATIVE_CONFIG_PREFLIGHT=1 SHARDCOUNT=3 USETMUX=1 USE_PROXY=1\n',
                  start=START, operator_env=None):
    """A minimal assembled package: manifest operator_env, sealed startup record (one NativeHistory per entry of
    roles; None leaves it out) and a fixture pinned node launcher."""
    scripts = a / 'pinned/node-source/scripts/testnet'
    (scripts / 'include').mkdir(parents=True)
    (scripts / 'start.sh').write_text(start)
    (scripts / 'variables.sh').write_text(VARIABLES)
    (scripts / 'include/config.sh').write_text(CONFIG)
    for include in ('build', 'validators', 'observers', 'tools'):
        (scripts / f'include/{include}.sh').write_text('')
    cfg = a / 'package/node/config'
    cfg.mkdir(parents=True)
    record = cfg / 'drwa-startup-record.json'
    text = 'Mode = "original"\n'
    for history in roles:
        text += '\n[[Roles]]\nWorkingDirectory = "/w"\n'
        if history is not None:
            text += '\n[Roles.NativeHistory]\n' + ''.join(f'{k} = {v}\n' for k, v in history.items())
    record.write_text(text)
    local = a / 'package/local-overrides.sh'
    local.write_text(overrides)
    env = operator_env or {'LOCAL_OVERRIDES': str(local),
                           'NATIVE_DRWA_STARTUP_RECORD': '0' * 64 + ':' + str(len(text)) + ':' + str(record),
                           'NATIVE_DRWA_OVERLAY': str(cfg / 'drwa.toml')}
    resolver = HERE.parent / 'public_manifest_paths.py'
    shutil.copy2(resolver, a / 'public_manifest_paths.py')
    from public_manifest_paths import public_manifest
    (a / 'manifest.json').write_text(json.dumps(public_manifest({
        'operator_env': env,
        'public_path_resolver_sha256': hashlib.sha256(resolver.read_bytes()).hexdigest()}, a)))
    return a


def install_pinned_launcher(assembly):
    """A fixture pinned node launcher (NativeHistory refusal verbatim, native localnet options satisfied) for
    package fixtures that run the full seal or receipt path."""
    scripts = Path(assembly) / 'pinned/node-source/scripts/testnet'
    (scripts / 'include').mkdir(parents=True, exist_ok=True)
    (scripts / 'start.sh').write_text(START)
    (scripts / 'variables.sh').write_text('export NATIVE_CONFIG_PREFLIGHT=1 SHARDCOUNT=3 USETMUX=1 USE_PROXY=1\n'
                                          + VARIABLES)
    (scripts / 'include/config.sh').write_text(CONFIG)
    for include in ('build', 'validators', 'observers', 'tools'):
        (scripts / f'include/{include}.sh').write_text('')


class StartRecordCheckTests(unittest.TestCase):
    def fixture(self, roles, **kw):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        return make_assembly(Path(temp.name), roles, **kw)

    def check(self, a):
        return subprocess.run(['bash', str(CHECK), str(a)], capture_output=True, text=True,
                              env={'PATH': os.environ['PATH']})

    def test_private_measurement_candidate_keeps_native_refusals(self):
        from public_manifest_paths import runtime_manifest
        with tempfile.TemporaryDirectory() as directory:
            assembly = Path(directory) / 'measurement/candidate'
            assembly.mkdir(parents=True)
            make_assembly(assembly, [{'Bytes': 8388608, 'Entries': 32768}])
            manifest = assembly / 'manifest.json'
            public = json.loads(manifest.read_text())
            private = runtime_manifest(public, assembly)
            private.pop('public_path_resolver_sha256')
            private.update(schema='MEASUREMENT-ONLY-sp218-runtime-v1', marker='MEASUREMENT-ONLY',
                           pin='candidate', package_root=str(assembly / 'package'))
            manifest.write_text(json.dumps(private))
            self.assertEqual(self.check(assembly).returncode, 0)
            for change in ({'marker': 'other'}, {'pin': 'reference'},
                           {'package_root': '/tmp/unselected'},
                           {'public_path_resolver_sha256': '0' * 64}):
                with self.subTest(change=tuple(change)):
                    manifest.write_text(json.dumps(private | change))
                    self.assertNotEqual(self.check(assembly).returncode, 0)
            for field in ('LOCAL_OVERRIDES', 'NATIVE_DRWA_STARTUP_RECORD', 'NATIVE_DRWA_OVERLAY'):
                with self.subTest(field=field):
                    changed_env = private['operator_env'] | {field: str(assembly.parent / 'unselected')}
                    manifest.write_text(json.dumps(private | {'operator_env': changed_env}))
                    self.assertNotEqual(self.check(assembly).returncode, 0)
            manifest.write_text(json.dumps(private))
            record = assembly / 'package/node/config/drwa-startup-record.json'
            record.write_text('Mode = "original"\n[[Roles]]\nWorkingDirectory = "/w"\n')
            refused = self.check(assembly)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn('every role needs admitted NativeHistory', refused.stderr)

    def test_admitted_native_history_on_every_role_passes(self):
        r = self.check(self.fixture([{'Bytes': 8388608, 'Entries': 32768}] * 12))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('start-time checks PASS', r.stdout)

    def test_missing_or_invalid_native_history_on_any_role_refuses(self):
        good = {'Bytes': 8388608, 'Entries': 32768}
        for label, roles in (('absent', [good] * 11 + [None]), ('zero', [good, {'Bytes': 0, 'Entries': 32768}]),
                             ('extra key', [{'Bytes': 1, 'Entries': 1, 'More': 1}]),
                             ('string', [{'Bytes': '"8"', 'Entries': 1}]), ('no roles', [])):
            with self.subTest(label):
                r = self.check(self.fixture(roles))
                self.assertNotEqual(r.returncode, 0)
                self.assertIn('every role needs admitted NativeHistory', r.stderr)
                self.assertIn('requireNativeDRWANativeHistory refuses', r.stderr)

    def test_other_start_time_option_refusals_propagate(self):
        good = [{'Bytes': 8388608, 'Entries': 32768}]
        r = self.check(self.fixture(good, overrides='export NATIVE_CONFIG_PREFLIGHT=0\n'))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('requires native localnet mode', r.stderr)
        r = self.check(self.fixture(good, overrides='export NATIVE_CONFIG_PREFLIGHT=1 SHARDCOUNT=2 USETMUX=1 USE_PROXY=1\n'))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('validateNativeLocalnetOptions refuses', r.stderr)
        r = self.check(self.fixture(good, overrides='export NATIVE_CONFIG_PREFLIGHT=1 SHARDCOUNT=3 USETMUX=1 '
                                                    'USE_PROXY=1 RUNTIME_LIMIT_OK=0\n'))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('nativeRuntimeLimit refuses', r.stderr)

    def test_pinned_launcher_without_the_native_history_refusal_is_not_vacuously_accepted(self):
        r = self.check(self.fixture([{'Bytes': 8388608, 'Entries': 32768}], start='exit 0\n'))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('no longer runs requireNativeDRWANativeHistory', r.stderr)

    def test_operator_environment_must_be_the_exact_launch_view_triple(self):
        a = self.fixture([{'Bytes': 8388608, 'Entries': 32768}])
        env = json.loads((a / 'manifest.json').read_text())['operator_env']
        for bad in ({k: v for k, v in env.items() if k != 'NATIVE_DRWA_OVERLAY'}, env | {'EXTRA': 'x'}):
            (a / 'manifest.json').write_text(json.dumps({'operator_env': bad}))
            self.assertNotEqual(self.check(a).returncode, 0)

    def test_usage_missing_launcher_and_unloadable_launcher_refuse(self):
        r = subprocess.run(['bash', str(CHECK)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn('usage: start-record-check.sh ASSEMBLY', r.stderr)
        good = [{'Bytes': 8388608, 'Entries': 32768}]
        for missing in ('manifest.json', 'pinned/node-source/scripts/testnet/start.sh',
                        'pinned/node-source/scripts/testnet/include/config.sh'):
            with self.subTest(missing=missing):
                a = self.fixture(good)
                (a / missing).unlink()
                r = self.check(a)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn('sealed manifest or pinned node launcher missing', r.stderr)
        for name, path, text, message in (
                ('variables', 'variables.sh', 'return 1\n', 'pinned variables.sh refused the package overrides'),
                ('config', 'include/config.sh', 'return 1\n', 'pinned config.sh failed to load'),
                ('include', 'include/tools.sh', 'return 1\n', 'pinned include/tools.sh failed to load')):
            with self.subTest(name):
                a = self.fixture(good)
                target = a / 'pinned/node-source/scripts/testnet' / path
                target.write_text((target.read_text() if name == 'config' else '') + text)
                r = self.check(a)
                self.assertNotEqual(r.returncode, 0)
                self.assertIn(message, r.stderr)

    def test_operator_environment_values_with_a_newline_refuse(self):
        a = self.fixture([{'Bytes': 8388608, 'Entries': 32768}])
        env = json.loads((a / 'manifest.json').read_text())['operator_env']
        public = json.loads((a / 'manifest.json').read_text())
        public['operator_env'] = env | {'NATIVE_DRWA_OVERLAY': 'x\ny'}
        (a / 'manifest.json').write_text(json.dumps(public))
        r = self.check(a)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('start-record check: operator environment differs', r.stderr)

    def test_run_sh_refuses_before_any_launch_view_when_the_check_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            builder = Path(tmp) / 'builder/package'
            builder.mkdir(parents=True)
            shutil.copy2(HERE / 'run.sh', builder / 'run.sh')
            shutil.copy2(CHECK, builder / 'start-record-check.sh')
            # Stubs for the steps run.sh takes before the check (completion record and frozen operator).
            (builder / 'staged-window.py').write_text('import sys\n')
            (builder.parent / 'frozen_operator_manifest.py').write_text('def verify_frozen_operator(path):\n    pass\n')
            a = make_assembly(Path(tmp) / 'assembly', [{'Bytes': 8388608, 'Entries': 32768}, None])
            work = Path(tmp) / 'work'
            r = subprocess.run(['bash', str(builder / 'run.sh'), 'preflight', str(a), str(work)],
                               capture_output=True, text=True, env={'PATH': os.environ['PATH']})
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('requireNativeDRWANativeHistory refuses', r.stderr)
            self.assertFalse(work.exists())

    def test_hooked_after_every_seal_and_before_every_launch(self):
        receipts = (HERE / 'public-receipts.sh').read_text()
        self.assertLess(receipts.index('start-record-check.sh'), receipts.index('verify-static'))
        run = (HERE / 'run.sh').read_text()
        self.assertLess(run.index('start-record-check.sh'), run.index('launch_startup_view.py'))
        self.assertIn('start-record-check.sh', (HERE / 'sp218-measure.py').read_text())


if __name__ == '__main__':
    unittest.main()
