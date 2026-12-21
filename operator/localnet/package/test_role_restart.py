"""Offline tests of restart_role (SP2-13 OP-05); a fake process layer, no node, signal or network."""
import hashlib
import importlib.util
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rr = load('role_restart_under_test', 'lifecycle/role_restart.py')


class OP01LauncherSelectionTest(unittest.TestCase):
    def test_selected_profile_launcher_and_refusal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pkg = root / 'package'
            pkg.mkdir()
            overrides = pkg / 'local-overrides.sh'
            overrides.write_text('export LOCALNET_MAX_SECONDS=3600\n')
            launcher = root / 'pinned/node-source/scripts/testnet/include/terminal.sh'
            launcher.parent.mkdir(parents=True)
            launcher.write_text('''nativeRuntimeLimit() {
  local limit=3600 profile_file actual
  case ${LOCALNET_RUNTIME_PROFILE:-legacy} in
    legacy|op01) ;;
    ordinary) limit=600 ;;
  esac
  [[ "$seconds" -ge 1 && "$seconds" -le "$limit" ]] || return 1
}
''')
            manifest = {'package_root': str(pkg),
                        'operator_env': {'LOCAL_OVERRIDES': str(overrides)},
                        'members': {'local-overrides.sh': {'sha256': digest(overrides.read_bytes())}}}
            self.assertEqual(rr.native_runtime_seconds(manifest), 3600)
            launcher.write_text(launcher.read_text().replace('local limit=3600', 'local limit=600'))
            with self.assertRaisesRegex(rr.RestartRefused, 'does not admit 3600'):
                rr.native_runtime_seconds(manifest)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def fields(d):
    # The field style of seal-package.py toml_fields.
    return ''.join(f'{k} = {json.dumps(v, ensure_ascii=True)}\n' for k, v in d.items())


class Fixture:
    """A synthetic sealed package laid out as seal-package.py lays it out (three roles)."""

    def __init__(self, root):
        self.root = root
        cfg = root / 'package/node/config'
        cfg.mkdir(parents=True)
        self.cfg = cfg
        for name, raw in (('nodesSetup.json', b'{"startTime": 1}'), ('drwa.toml', b'# overlay\n'),
                          ('profile.json', b'{}'), ('release.json', b'{"profile_sha256": "x"}'),
                          ('deployment-identity.bin', b'identity'), ('initial-programme.bin', b'programme'),
                          ('../node', b'synthetic node binary')):
            (cfg / name).write_bytes(raw)
        self.program = {'Path': str(cfg / 'initial-programme.bin'), 'SHA256': digest(b'programme')}
        self.identity = {'Path': str(cfg / 'deployment-identity.bin'), 'SHA256': digest(b'identity'),
                         'MaxBytes': 2097152, 'MaxChainIDBytes': 13, 'MaxHeaderBytes': 1048576}
        db = {'MaxBatchSize': 1, 'BatchDelaySeconds': 1, 'MaxOpenFiles': 1}
        for role in ('validator', 'observer'):
            base = ('[GeneralSettings]\n    ChainParametersByEpoch = [\n'
                    '        { EnableEpoch = 0, RoundDuration = 4000, ShardConsensusGroupSize = 1 },\n'
                    '        { EnableEpoch = 2, RoundDuration = 600, ShardConsensusGroupSize = 1 },\n    ]\n'
                    'ChainID = "local-testnet"\nRole = "%s"\n\n[Other]\nRoundDuration = 600\n' % role)
            (cfg / f'config_{role}.toml').write_text(
                base + '\n[[GeneralSettings.DRWAInitialProgrammeInputs]]\n' + fields(self.program) +
                '\n[GeneralSettings.DRWADeploymentIdentity]\n' + fields(self.identity) +
                '\n[GeneralSettings.DRWADeploymentIdentity.DB]\n' + fields(db))
        def member(p):
            raw = p.read_bytes()
            return {'Path': str(p), 'SHA256': digest(raw), 'Bytes': len(raw)}
        content = fields({'Mode': 'original', 'ChainID': 'local-testnet', 'GenesisEpoch': 0,
                          'MinimumMaxEverTokens': 64, 'MinimumRegistryProofBytes': 1048576,
                          'OriginalReleaseWaitMilliseconds': 11000, 'OriginalReleaseMaxBytes': 895})
        for name, file in [('Nodes', 'nodesSetup.json'), ('Overlay', 'drwa.toml'), ('Profile', 'profile.json'),
                           ('Release', 'release.json')]:
            content += f'\n[{name}]\n' + fields(member(cfg / file))
        content += '\n[Limits]\nAdmissionRole = [114, 101]\nFiles = 2\n'
        content += '\n[Identity]\n' + fields(self.identity) + '\n[Identity.DB]\n' + fields(db)
        content += '\n[[Programmes]]\n' + fields(self.program)
        self.roles = []
        for rid in ('validator0', 'validator1', 'observer0'):
            kind = rid.rstrip('0123456789')
            wd = root / 'package/node_working_dirs' / rid
            (wd / 'db/local-testnet').mkdir(parents=True)
            main = cfg / f'config_{kind}.toml'
            content += '\n[[Roles]]\n' + fields({'WorkingDirectory': str(wd), 'OriginalDatabasePath':
                                                 str(wd / 'db/local-testnet')}) + '\n[Roles.MainConfig]\n' + fields(member(main)) + '\n[Roles.NativeHistory]\nBytes = 8388608\nEntries = 32768\n'
            index = int(rid[len(kind):])
            argv = ['nice', '-n', '10', './node', '-port', str((21500 if kind == 'validator' else 21100) + index),
                    '-rest-api-interface', '127.0.0.1:%d' % ((9500 if kind == 'validator' else 10000) + index),
                    '-sk-index', str(index), '-working-directory', str(wd), '-config', str(main),
                    '--drwa-config', str(cfg / 'drwa.toml')]
            if kind == 'observer':
                argv += ['-destination-shard-as-observer', str(index)]
            self.roles.append({'id': rid, 'cwd': str(cfg.parent), 'argv': argv})
        self.record = cfg / 'drwa-startup-record.json'
        self.record.write_text(content)
        raw = self.record.read_bytes()
        self.anchor = f'{digest(raw)}:{len(raw)}:{self.record}'
        for role in self.roles:
            role['argv'] += ['--drwa-startup-record', self.anchor]
        overrides = root / 'package/local-overrides.sh'
        overrides.write_text('export LOCALNET_HEALTH_SECONDS=120\nexport LOCALNET_MAX_SECONDS=600\n')
        self.overrides = overrides
        self.manifest = {'roles': self.roles, 'package_root': str(root / 'package'),
                         'members': {'node/node': {'sha256': digest(b'synthetic node binary')},
                                     'local-overrides.sh': {'sha256': digest(overrides.read_bytes())}},
                         'operator_env': {'NATIVE_DRWA_STARTUP_RECORD': self.anchor, 'LOCAL_OVERRIDES': str(overrides)}}
        for path in (self.record, cfg / 'config_validator.toml', cfg / 'config_observer.toml'):
            self.reseal(path)
        self.out = root / 'derived'
        self.out.mkdir()
        # The pinned node close path (node/nodeRunner.go): 10 s + the 4000 ms epoch-0 round = a 14 s stop floor.
        self.node_runner = root / 'pinned/node-source/node/nodeRunner.go'     # where procedure_context reads it
        self.node_runner.parent.mkdir(parents=True)
        self.node_runner.write_text('\tmaxTimeToClose = 10 * time.Second\n'
                                    '\tcloseComponentsDelay := time.Millisecond * time.Duration(managedCoreComponents.'
                                    'ChainParametersHandler().CurrentChainParameters().RoundDuration)\n'
                                    '\ttime.Sleep(closeComponentsDelay)\n'
                                    '\tcase <-time.After(maxTimeToClose + closeComponentsDelay):\n')

    def reseal(self, path):
        # The member as seal-package.py records it: package-relative path, SHA-256 and size.
        raw = Path(path).read_bytes()
        self.manifest['members'][str(Path(path).relative_to(self.root / 'package'))] = {'sha256': digest(raw),
                                                                                       'bytes': len(raw)}

    def persisted(self):
        return rr.PersistedStartup(self.anchor, self.out, self.manifest)


class FakeProcesses:
    """Records every process-layer call; never signals, starts or reads a real process."""

    def __init__(self, fixture, role_id):
        role = next(r for r in fixture.roles if r['id'] == role_id)
        self.role, self.calls = role, []
        self.running_argv = role['argv'][3:]
        self.node_digest = fixture.manifest['members']['node/node']['sha256']
        self.stopped = self.started = False
        self.exit = None
        self.peer_pids = None
        self.change_binary_on_stop = False
        self.log = 'INFO[x] [process/sync] storageBootstrapper.loadBlocks  LastHeader = 9  HighestFinalBlockNonce = 9\n'
        self.original_log = 'INFO[x] [process/block] shard block has been committed successfully ...\n'
        self.held_logs = ['old.log']      # the one log the running original process holds open

    def identity(self, path):
        return (1, 3) if self.stopped and self.change_binary_on_stop else (1, 2)

    def digest(self, path):
        self.calls.append(('digest', path))
        return self.node_digest

    def canonical(self, path):
        return True

    def nonempty(self, path):
        return True

    def running(self, wd, binary):
        if self.started:
            node = self.started_argv[self.started_argv.index('./node'):]
            return [{'pid': 200, 'start_ticks': 7, 'exe': (1, 2), 'argv': node, 'cwd': self.role['cwd']}]
        if self.stopped:
            return []
        return [{'pid': 100, 'start_ticks': 5, 'exe': (1, 2), 'argv': self.running_argv, 'cwd': self.role['cwd']}]

    def exited(self, expected):
        # A positive exit observation exists only for a process signalled through this layer.
        if expected['pid'] != 100 or not any(c[0] == 'interrupt' for c in self.calls):
            raise rr.RestartFailed('no exit observation for pid %d: it was not signalled here' % expected['pid'])
        return self.stopped

    def parent(self, pid):
        return 300 if pid == 200 else None

    def interrupt(self, expected):
        self.calls.append(('interrupt', expected))
        self.stopped = True
        return {'signal': 'SIGINT', 'pid': expected['pid']}

    def start(self, argv, cwd, log_path):
        rr.require_wrapper(argv)
        self.calls.append(('start', list(argv), cwd))
        self.started, self.started_argv = True, list(argv)
        return 'handle'

    def exit_code(self, handle):
        return self.exit

    def handle_pid(self, handle):
        return 300

    def log_names(self, directory):
        return ['old.log', 'new.log'] if self.started else ['old.log']

    def read_logs(self, directory, names):
        if names == ['old.log']:
            return self.original_log
        return self.log if names == ['new.log'] else ''

    def open_logs(self, expected, directory):
        self.calls.append(('open_logs', expected['pid'], directory))
        return list(self.held_logs)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s


def status_reader(fake, shard=0):
    def read(port, path):
        assert path == '/node/status'
        final = 12 if fake.started else 10
        return {'metrics': {'erd_shard_id': shard, 'erd_highest_final_nonce': final, 'erd_nonce': final + 1}}
    return read


class RoleRestartTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fx = Fixture(Path(os.path.realpath(self.tmp.name)))

    def restarter(self, fake, read=None):
        persisted = self.fx.persisted()
        clock = Clock()
        # Clock starts at 1000: the sealed budget's procedure deadline 1100 and cap 1200.
        return rr.RoleRestarter(self.fx.manifest, persisted, fake, read or status_reader(fake), self.fx.out,
                                clock=clock.now, sleep=clock.sleep, stop_seconds=5, ready_seconds=5,
                                exit_deadline=lambda: 1100.0, replacements_deadline=lambda: 1200.0), persisted

    def test_persisted_derivation_matches_the_node_rules(self):
        persisted = self.fx.persisted()
        sha, size, path = persisted.anchor.split(':', 2)
        raw = Path(path).read_bytes()
        self.assertEqual((digest(raw), len(raw)), (sha, int(size)))
        record = tomllib.loads(raw.decode())
        original = tomllib.loads(self.fx.record.read_text())
        self.assertEqual(record['Mode'], 'persisted')
        for absent in ('Programmes', 'OriginalReleaseWaitMilliseconds', 'OriginalReleaseMaxBytes'):
            self.assertNotIn(absent, record)
        for carried in ('ChainID', 'GenesisEpoch', 'MinimumMaxEverTokens', 'MinimumRegistryProofBytes', 'Nodes',
                        'Overlay', 'Profile', 'Release', 'Limits', 'Identity'):
            self.assertEqual(record[carried], original[carried])
        orig_raw = self.fx.record.read_bytes()
        self.assertEqual(record['Predecessor'], {'Path': str(self.fx.record), 'SHA256': digest(orig_raw),
                                                 'Bytes': len(orig_raw)})
        self.assertEqual([(r['WorkingDirectory'], r['OriginalDatabasePath']) for r in record['Roles']],
                         [(r['WorkingDirectory'], r['OriginalDatabasePath']) for r in original['Roles']])
        self.assertEqual([r['NativeHistory'] for r in record['Roles']],
                         [r['NativeHistory'] for r in original['Roles']])
        for role in record['Roles']:
            main = Path(role['MainConfig']['Path'])
            text = main.read_bytes()
            self.assertEqual(role['MainConfig'], {'Path': str(main), 'SHA256': digest(text), 'Bytes': len(text)})
            parsed = tomllib.loads(text.decode())
            source = tomllib.loads((self.fx.cfg / main.name.removeprefix('restart-')).read_text())
            del source['GeneralSettings']['DRWAInitialProgrammeInputs']
            self.assertEqual(parsed, source)
            self.assertIn('DRWADeploymentIdentity', parsed['GeneralSettings'])
        # A second derivation in the same directory is identical and reused.
        self.assertEqual(self.fx.persisted().anchor, persisted.anchor)

    def test_refused_when_persisted_derivation_fails(self):
        cases = {
            'original record pin differs': lambda: self.fx.record.write_text(self.fx.record.read_text() + '\n'),
            'main config pin differs': lambda: (self.fx.cfg / 'config_validator.toml').write_text('x = 1\n'),
            'not an original record': lambda: self.fx.record.write_text(
                self.fx.record.read_text().replace('Mode = "original"', 'Mode = "persisted"')),
            'missing native history': lambda: self.fx.record.write_text(
                self.fx.record.read_text().replace('[Roles.NativeHistory]\nBytes = 8388608\nEntries = 32768\n', '')),
        }
        for name, mutate in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as other:
                fx = Fixture(Path(os.path.realpath(other)))
                self.fx = fx
                mutate()
                if name in ('not an original record', 'missing native history'):
                    raw = fx.record.read_bytes()
                    fx.anchor = f'{digest(raw)}:{len(raw)}:{fx.record}'
                    fx.reseal(fx.record)
                fake = FakeProcesses(fx, 'validator1')
                with self.assertRaises(rr.RestartRefused) as ctx:
                    self.restarter(fake)[0].restart_role('validator1')
                self.assertIn('persisted derivation failed', str(ctx.exception))
                self.assertEqual([c for c in fake.calls if c[0] in ('interrupt', 'start')], [])

    def test_restart_config_requires_programme_inputs(self):
        programmes = [self.fx.program]
        with self.assertRaises(rr.RestartRefused):
            rr.restart_config_text('[GeneralSettings]\nChainID = "local-testnet"\n', programmes)
        text = (self.fx.cfg / 'config_validator.toml').read_text()
        block = '[[GeneralSettings.DRWAInitialProgrammeInputs]]\n' + fields(self.fx.program) + '\n'
        self.assertEqual(text.count(block), 1)
        self.assertEqual(rr.restart_config_text(text, programmes), text.replace(block, ''))

    def test_restart_config_reads_only_the_input_tables_and_refuses_anything_else(self):
        text = (self.fx.cfg / 'config_validator.toml').read_text()
        header = '[[GeneralSettings.DRWAInitialProgrammeInputs]]\n'
        path_line = 'Path = "%s"\n' % self.fx.program['Path']
        sha_line = 'SHA256 = "%s"\n' % self.fx.program['SHA256']
        # Accepted: the node's own multi-line inline tables elsewhere, comments and blank lines in the table,
        # the fields in either order. Only the table goes; every other byte stays.
        inline = 'ProcessConfigsByRound = [\n    {\n        EnableRound = 0,\n        X = 1\n    },\n]\n'
        for name, variant, removed in [
                ('multi-line inline tables', text.replace('RoundDuration = 600\n', 'RoundDuration = 600\n' + inline),
                 header + path_line + sha_line + '\n'),
                ('comment and blank in table', text.replace(header + path_line, header + '# c\n\n' + path_line),
                 header + '# c\n\n' + path_line + sha_line + '\n'),
                ('fields reordered', text.replace(path_line + sha_line, sha_line + path_line),
                 header + sha_line + path_line + '\n')]:
            with self.subTest(name):
                self.assertEqual(rr.restart_config_text(variant, [self.fx.program]), variant.replace(removed, ''))
        refused = {
            'no programmes in the record': (text, []),
            'programmes differ': (text, [{'Path': self.fx.program['Path'], 'SHA256': '0' * 64}]),
            'two programmes in the record': (text, [self.fx.program, self.fx.program]),
            'extra key in the table': (text.replace(sha_line, sha_line + 'Extra = 1\n'), [self.fx.program]),
            'repeated field': (text.replace(sha_line, sha_line + sha_line), [self.fx.program]),
            'missing SHA256': (text.replace(sha_line, ''), [self.fx.program]),
            'missing Path': (text.replace(path_line, ''), [self.fx.program]),
            'escaped string': (text.replace(path_line, 'Path = "a\\u0041"\n'), [self.fx.program]),
            # An escape means another value than its text: refused even where the text equals the record's.
            'escaped string equal as text': (text.replace(path_line, 'Path = "a\\u0041"\n'),
                                             [{'Path': 'a\\u0041', 'SHA256': self.fx.program['SHA256']}]),
            # A table lacking a field is refused even where the record's programme lacks it too.
            'missing SHA256 in table and record': (text.replace(sha_line, ''), [{'Path': self.fx.program['Path']}]),
            'missing Path in table and record': (text.replace(path_line, ''),
                                                 [{'SHA256': self.fx.program['SHA256']}]),
            'no inputs and no programmes': (text.replace(header + path_line + sha_line, ''), []),
            'literal string': (text.replace(path_line, "Path = '%s'\n" % self.fx.program['Path']), [self.fx.program]),
            'trailing comment on a field': (text.replace(sha_line, sha_line[:-1] + ' # c\n'), [self.fx.program]),
            'header with a trailing comment': (text.replace(header, header[:-1] + ' # c\n'), [self.fx.program]),
            'inputs named outside a header': (text + '# DRWAInitialProgrammeInputs\n', [self.fx.program]),
            'inline inputs array': (text.replace(header + path_line + sha_line, '')
                                    .replace('[GeneralSettings]\n', '[GeneralSettings]\nDRWAInitialProgrammeInputs = []\n'),
                                    []),
        }
        for name, (variant, programmes) in refused.items():
            with self.subTest(name), self.assertRaises(rr.RestartRefused) as ctx:
                rr.restart_config_text(variant, programmes)
            self.assertIn('persisted derivation failed', str(ctx.exception))

    def test_every_pinned_input_must_be_the_sealed_member(self):
        record = 'node/config/drwa-startup-record.json'
        config = 'node/config/config_observer.toml'
        cases = {
            'record digest': (record, 'sha256', '0' * 64),
            'record size': (record, 'bytes', 1),
            'record absent': (record, None, None),
            'config digest': (config, 'sha256', '0' * 64),
            'config size': (config, 'bytes', 1),
            'config absent': (config, None, None),
            'package root elsewhere': ('', None, None),
            # Membership is by package-relative path only: a member keyed by the absolute path does not count.
            'outside the package root, keyed by absolute path': ('', 'absolute', None),
        }
        for name, (key, field, value) in cases.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as other:
                self.fx = fx = Fixture(Path(os.path.realpath(other)))
                if not key:
                    fx.manifest['package_root'] = str(fx.root / 'elsewhere')
                    if field == 'absolute':
                        for name in list(fx.manifest['members']):
                            fx.manifest['members'][str(fx.root / 'package' / name)] = fx.manifest['members'][name]
                elif field is None:
                    del fx.manifest['members'][key]
                else:
                    fx.manifest['members'][key][field] = value
                fake = FakeProcesses(fx, 'validator1')
                with self.assertRaises(rr.RestartRefused) as ctx:
                    self.restarter(fake)[0].restart_role('validator1')
                self.assertIn('not the sealed package member', str(ctx.exception))
                self.assertEqual([c for c in fake.calls if c[0] in ('interrupt', 'start')], [])
                self.assertEqual(sorted(os.listdir(fx.out)), [] if 'record' in name or not key else
                                 ['restart-config_validator.toml'])

    def test_main_config_not_utf8_is_refused(self):
        # Pinned and sealed, but not UTF-8: refused as a derivation failure, never an escape.
        config = self.fx.cfg / 'config_observer.toml'
        config.write_bytes(config.read_bytes() + b'# \xff\n')
        raw = config.read_bytes()
        record = self.fx.record.read_text()
        old = 'Path = "%s"\nSHA256 = ' % config
        start = record.index(old)
        end = record.index('\n', record.index('Bytes = ', start))
        self.fx.record.write_text(record[:start] + fields({'Path': str(config), 'SHA256': digest(raw),
                                                           'Bytes': len(raw)})[:-1] + record[end:])
        rec = self.fx.record.read_bytes()
        self.fx.anchor = f'{digest(rec)}:{len(rec)}:{self.fx.record}'
        for path in (self.fx.record, config):
            self.fx.reseal(path)
        with self.assertRaises(rr.RestartRefused) as ctx:
            self.fx.persisted()
        self.assertIn('main config is not UTF-8', str(ctx.exception))

    def test_evidence_names_every_sealed_member(self):
        persisted = self.fx.persisted()
        members = self.fx.manifest['members']
        self.assertEqual(persisted.evidence()['sealed_members'], {
            str(self.fx.root / 'package' / name): {'member': name, **{k: members[name][k] for k in ('sha256', 'bytes')}}
            for name in ('node/config/drwa-startup-record.json', 'node/config/config_validator.toml',
                         'node/config/config_observer.toml')})

    def test_happy_path_restarts_through_upstream_stop_with_persisted_start(self):
        fake = FakeProcesses(self.fx, 'validator1')
        restarter, persisted = self.restarter(fake)
        evidence = restarter.restart_role('validator1')
        stop = [c for c in fake.calls if c[0] == 'interrupt']
        self.assertEqual(stop, [('interrupt', {'pid': 100, 'start_ticks': 5, 'exe': (1, 2), 'cwd': fake.role['cwd'],
                                               'argv': fake.running_argv})])
        start = [c for c in fake.calls if c[0] == 'start']
        self.assertEqual(len(start), 1)
        argv, cwd = start[0][1], start[0][2]
        self.assertEqual(cwd, fake.role['cwd'])
        expected = list(fake.role['argv'])
        expected[expected.index('-config') + 1] = persisted.restart_configs[str(self.fx.cfg / 'config_validator.toml')]
        expected[expected.index('--drwa-startup-record') + 1] = persisted.anchor
        self.assertEqual(argv, ['/usr/bin/timeout', '--signal=INT', '--kill-after=5s', '600s'] + expected)
        self.assertEqual(argv[argv.index('-working-directory') + 1], fake.role['argv'][fake.role['argv'].index('-working-directory') + 1])
        self.assertNotIn(self.fx.anchor, argv)
        self.assertEqual((evidence['old_pid'], evidence['new_pid'], evidence['wrapper_pid']), (100, 200, 300))
        self.assertEqual(evidence['runtime_limit_seconds'], 600)
        self.assertIn('HighestFinalBlockNonce = 9', restarter.restart_log(evidence))
        # Nothing under the original grant release path is read or written by the restart.
        self.assertFalse(any('original-generation-release' in json.dumps(c) for c in fake.calls))

    def test_refused_on_changed_working_directory(self):
        role = self.fx.roles[1]
        index = role['argv'].index('-working-directory') + 1
        role['argv'][index] = role['argv'][index] + '-moved'
        fake = FakeProcesses(self.fx, 'validator1')
        with self.assertRaisesRegex(rr.RestartRefused, 'working directory differs'):
            self.restarter(fake)[0].restart_role('validator1')
        self.assertEqual([c for c in fake.calls if c[0] in ('interrupt', 'start')], [])

    def test_refused_on_changed_binary(self):
        fake = FakeProcesses(self.fx, 'validator1')
        fake.node_digest = digest(b'another binary')
        with self.assertRaisesRegex(rr.RestartRefused, 'binary differs'):
            self.restarter(fake)[0].restart_role('validator1')
        self.assertEqual([c for c in fake.calls if c[0] in ('interrupt', 'start')], [])

    def test_binary_replaced_while_stopped_is_not_started(self):
        fake = FakeProcesses(self.fx, 'validator1')
        fake.change_binary_on_stop = True
        with self.assertRaisesRegex(rr.RestartFailed, 'binary changed'):
            self.restarter(fake)[0].restart_role('validator1')
        self.assertEqual([c for c in fake.calls if c[0] == 'start'], [])

    def test_refused_when_running_command_differs(self):
        fake = FakeProcesses(self.fx, 'validator1')
        fake.running_argv = fake.running_argv + ['-cleanup-storage']
        with self.assertRaisesRegex(rr.RestartRefused, 'running command differs'):
            self.restarter(fake)[0].restart_role('validator1')
        self.assertEqual([c for c in fake.calls if c[0] in ('interrupt', 'start')], [])

    def test_node_refusing_persisted_start_fails(self):
        fake = FakeProcesses(self.fx, 'observer0')
        fake.exit = 1
        with self.assertRaisesRegex(rr.RestartFailed, r'persisted start-up refused by the node \(exit 1\)'):
            self.restarter(fake)[0].restart_role('observer0')

    def test_start_without_the_native_runtime_wrapper_is_refused(self):
        procs = rr.LinuxProcesses(env={})
        log = self.fx.out / 'unwrapped.out'
        for argv in (['./node', '-config', 'x'], ['/usr/bin/timeout', '--signal=INT', '--kill-after=5s', '601s', './node'],
                     ['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', '600s', './node']):
            with self.subTest(argv=argv), self.assertRaisesRegex(rr.RestartRefused, 'without the native'):
                procs.start(argv, str(self.fx.root), log)
        self.assertFalse(log.exists())                      # refused before anything was opened or started

    def test_runtime_limit_must_be_the_sealed_value(self):
        fake = FakeProcesses(self.fx, 'validator1')
        self.fx.overrides.write_text('export LOCALNET_MAX_SECONDS=600\n# changed\n')
        with self.assertRaisesRegex(rr.RestartRefused, 'differs from the sealed member'):
            self.restarter(fake)
        self.fx.overrides.write_text('export LOCALNET_MAX_SECONDS=601\n')
        self.fx.manifest['members']['local-overrides.sh']['sha256'] = digest(self.fx.overrides.read_bytes())
        with self.assertRaisesRegex(rr.RestartRefused, 'not one value'):
            self.restarter(fake)

    def test_interrupt_signals_only_the_reverified_process(self):
        # A child of this test only: SIGINT reaches it only when every fact still matches.
        code = ('import signal, sys, time; signal.signal(signal.SIGINT, lambda *a: sys.exit(7)); '
                'print("ready", flush=True); time.sleep(30)')
        child = subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE)
        self.addCleanup(lambda: child.poll() is None and child.kill())
        self.assertEqual(child.stdout.readline(), b'ready\n')
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(child.pid)
        expected = {k: facts[k] for k in ('pid', 'start_ticks', 'exe', 'cwd', 'argv')}
        for key, value in (('start_ticks', facts['start_ticks'] + 1), ('exe', (0, 0)), ('cwd', '/'),
                           ('argv', facts['argv'] + ['x'])):
            with self.subTest(changed=key), self.assertRaisesRegex(rr.RestartRefused, 'no signal sent'):
                procs.interrupt(dict(expected, **{key: value}))
            self.assertIsNone(child.poll())
        self.assertEqual(procs.interrupt(expected)['signal'], 'SIGINT')
        self.assertEqual(child.wait(timeout=10), 7)          # its SIGINT handler ran: signal 2 arrived
        with self.assertRaises(rr.RestartRefused):
            procs.interrupt(expected)                        # gone: no pid is signalled again

    def test_argv_operands_are_exact(self):
        with self.assertRaises(rr.RestartRefused):
            rr.persisted_argv(['./node', '-config', 'a', '-config', 'b', '--drwa-startup-record', 'r'], 'c', 'p')
        with self.assertRaises(rr.RestartRefused):
            rr.persisted_argv(['./node', '-config', 'a'], 'c', 'p')
        with self.assertRaises(rr.RestartRefused):
            rr.loopback_port('0.0.0.0:9500')
        with self.assertRaises(rr.RestartRefused):
            rr.role_entry(self.fx.manifest, 'seednode0')


class ReviewDefectOneTests(unittest.TestCase):
    """Independent review of 3ce35a2073, defect 1: the running command is compared element by element."""

    setUp = RoleRestartTests.setUp
    restarter = RoleRestartTests.restarter

    def test_reordered_running_command_is_refused(self):
        fake = FakeProcesses(self.fx, 'validator1')
        argv = list(fake.running_argv)
        i, j = argv.index('-port'), argv.index('-sk-index')
        argv[i:i + 2], argv[j:j + 2] = argv[j:j + 2], argv[i:i + 2]      # the same elements, other bindings
        self.assertEqual(sorted(argv), sorted(fake.running_argv))
        fake.running_argv = argv
        with self.assertRaisesRegex(rr.RestartRefused, 'running command differs'):
            self.restarter(fake)[0].restart_role('validator1')
        self.assertEqual([c for c in fake.calls if c[0] in ('interrupt', 'start')], [])

    def test_operand_moved_to_another_flag_is_refused(self):
        fake = FakeProcesses(self.fx, 'validator1')
        argv = list(fake.running_argv)
        i, j = argv.index('-port') + 1, argv.index('-sk-index') + 1
        argv[i], argv[j] = argv[j], argv[i]
        fake.running_argv = argv
        with self.assertRaisesRegex(rr.RestartRefused, 'running command differs'):
            self.restarter(fake)[0].restart_role('validator1')

    def test_only_both_persisted_operands_at_their_positions_are_accepted(self):
        restarter, persisted = self.restarter(FakeProcesses(self.fx, 'validator1'))
        sealed = restarter.static('validator1')
        start = sealed['argv'].index('./node')
        persisted_running = sealed['new_argv'][start:]
        changed = [k for k, (a, b) in enumerate(zip(sealed['argv'][start:], persisted_running)) if a != b]
        self.assertEqual([persisted_running[k - 1] for k in changed], ['-config', '--drwa-startup-record'])
        # An earlier persisted restart of this role is accepted and restarted with the same command.
        fake = FakeProcesses(self.fx, 'validator1')
        fake.running_argv = list(persisted_running)
        restarter, _ = self.restarter(fake)
        evidence = restarter.restart_role('validator1')
        self.assertEqual(evidence['argv'][4:], sealed['new_argv'])
        # Half-persisted commands are refused.
        for flag in ('-config', '--drwa-startup-record'):
            with self.subTest(flag):
                fake = FakeProcesses(self.fx, 'validator1')
                argv = list(fake.running_argv)
                argv[argv.index(flag) + 1] = persisted_running[persisted_running.index(flag) + 1]
                fake.running_argv = argv
                with self.assertRaisesRegex(rr.RestartRefused, 'running command differs'):
                    self.restarter(fake)[0].restart_role('validator1')

    def test_the_stop_wait_is_bounded_by_the_sealed_budget_not_by_the_floor(self):
        # F20-01: no derived bound covers the node's exit after waitForSignal; the wait ends only at the
        # procedure deadline of the sealed budget, and the measured SIGINT-to-exit time is recorded.
        class SlowStop(FakeProcesses):
            polls = 0
            def exited(self, expected):
                if expected['pid'] == 100 and self.stopped and self.polls:
                    self.polls -= 1
                    return False
                return super().exited(expected)
        fake = SlowStop(self.fx, 'validator1')
        fake.polls = 40                                       # 20 s at 0.5 s polls, beyond the 5 s floor
        restarter, _ = self.restarter(fake)
        evidence = restarter.restart_role('validator1')
        self.assertEqual(evidence['timing']['stop_measured_seconds'], 20.0)
        fake = SlowStop(self.fx, 'validator1')
        fake.polls = 10 ** 6                                  # never exits: failed at the deadline, never started again
        restarter, _ = self.restarter(fake)
        with self.assertRaisesRegex(rr.RestartFailed, 'did not stop through the upstream mechanism'):
            restarter.restart_role('validator1')
        self.assertEqual(restarter.clock(), 1100.5)           # the first check after the deadline ends the wait
        self.assertFalse(fake.started)
        # F21-01: an exit observed exactly at the deadline counts; first observed after it, it fails and the
        # replacement never starts (the clock starts at 1000, observations every 0.5 s, deadline 1100).
        for polls, ok in ((200, True), (201, False)):
            with self.subTest(polls=polls):
                fake = SlowStop(self.fx, 'validator1')
                fake.polls = polls
                restarter, _ = self.restarter(fake)
                if ok:
                    self.assertEqual(restarter.restart_role('validator1')['timing']['stop_measured_seconds'], 100.0)
                else:
                    with self.assertRaisesRegex(rr.RestartFailed, 'within the sealed budget'):
                        restarter.restart_role('validator1')
                    # the exit would have been seen at the next observation, after the deadline
                    self.assertEqual((fake.started, fake.polls), (False, 0))
        # F23-01: an observation that starts in time but completes after the deadline is late: the exit is seen by
        # the observation starting at 1100.0 (= the deadline), which returns at 1100.2.
        class CrossingStop(SlowStop):
            def exited(self, expected):
                gone = super().exited(expected)
                if gone and self.crossing:
                    self.clock.t += 0.2
                return gone
        for crossing in (False, True):
            with self.subTest(crossing=crossing):
                fake = CrossingStop(self.fx, 'validator1')
                fake.polls, fake.crossing = 200, crossing
                restarter, _ = self.restarter(fake)
                fake.clock = restarter.clock.__self__
                if crossing:
                    with self.assertRaisesRegex(rr.RestartFailed, 'observed only after the sealed budget deadline'):
                        restarter.restart_role('validator1')
                    self.assertFalse(fake.started)
                else:
                    self.assertEqual(restarter.restart_role('validator1')['timing']['stop_measured_seconds'], 100.0)
        # F21-02: no positive exit observation (unreadable, permission denied, malformed) is never an exit: a
        # recorded failure, no replacement started, nothing else touched.
        for error in (OSError('/proc unreadable'), PermissionError('permission denied'), ValueError('malformed')):
            with self.subTest(error=repr(error)):
                class Unobservable(FakeProcesses):
                    def exited(self, expected, error=error):
                        raise error
                fake = Unobservable(self.fx, 'validator1')
                restarter, _ = self.restarter(fake)
                with self.assertRaisesRegex(rr.RestartFailed, 'role exit not observable'):
                    restarter.restart_role('validator1')
                self.assertFalse(fake.started)
                self.assertNotIn('start', [c[0] for c in fake.calls])
        # No bound, or less than the stop floor left of it: refused before the signal, the role keeps running.
        for name, deadline in (('none', None), ('below the floor', lambda: 1004.5)):
            with self.subTest(name):
                fake = FakeProcesses(self.fx, 'validator1')
                restarter, _ = self.restarter(fake)
                restarter.exit_deadline = deadline
                with self.assertRaisesRegex(rr.RestartRefused, 'less than the stop floor of 5 s'):
                    restarter.restart_role('validator1')
                self.assertFalse(fake.stopped)
                self.assertNotIn('interrupt', [c[0] for c in fake.calls])
        fake = FakeProcesses(self.fx, 'validator1')
        restarter, _ = self.restarter(fake)
        restarter.exit_deadline = lambda: 1005.0              # exactly the floor left: admitted
        self.assertEqual(restarter.restart_role('validator1')['timing']['exit_deadline_unix'], 1005.0)

    def test_observe_runs_before_the_stop_and_before_the_start(self):
        fake = FakeProcesses(self.fx, 'validator1')
        restarter, _ = self.restarter(fake)
        seen = []
        def observe(moment):
            seen.append((moment, fake.stopped, fake.started))
            return {'moment': moment}
        evidence = restarter.restart_role('validator1', observe=observe)
        self.assertEqual(seen, [('before_stop', False, False), ('at_restart', True, False)])
        self.assertEqual(evidence['overlap'], {'before_stop': {'moment': 'before_stop'},
                                               'at_restart': {'moment': 'at_restart'}})
        self.assertEqual(set(evidence['timing']), {'role', 'exit_deadline_unix', 'stop_measured_seconds',
                                                   'ready_measured_seconds'})
        self.assertEqual(evidence['timing']['exit_deadline_unix'], 1100.0)
        self.assertEqual(evidence['bounds'], {'stop_seconds': 5, 'ready_seconds': 5})


BOUNDS = {'stop_seconds': 14, 'ready_seconds': 24, 'reload_seconds': 2, 'agreement_seconds': 6, 'spare_seconds': 60}


def real_assemblies():
    """Assembled packages to test against: SP213_REAL_ASSEMBLY (one directory holding manifest.json and package/),
    else every assembled c22n* package next to this worktree. None present: nothing to test, the test skips."""
    named = os.environ.get('SP213_REAL_ASSEMBLY')
    if named:
        return [Path(named)]
    if len(HERE.parents) < 4:
        return []
    build = HERE.parents[3]
    return sorted(p for p in build.glob('c22n*') if (p / 'manifest.json').is_file() and (p / 'package').is_dir())


class RealConfigTests(unittest.TestCase):
    """The persisted derivation against the real sealed node configuration (read only), not synthetic TOML."""

    def test_real_sealed_configs(self):
        assemblies = real_assemblies()
        if not assemblies:
            self.skipTest('no assembled package')
        for assembly in assemblies:
            with self.subTest(str(assembly.name)):
                self.check(assembly)

    def check(self, assembly):
        manifest = json.loads((assembly / 'manifest.json').read_text())
        root = Path(manifest['package_root'])
        sha, size, anchor_path = manifest['operator_env']['NATIVE_DRWA_STARTUP_RECORD'].split(':', 2)
        record_raw = Path(anchor_path).read_bytes()
        original = tomllib.loads(record_raw.decode())
        mains = sorted({role['MainConfig']['Path'] for role in original['Roles']})
        inputs = [Path(anchor_path)] + [Path(m) for m in mains]
        before = {str(p): p.read_bytes() for p in inputs}
        # Byte equality with the seal, computed here independently of the code under test.
        for path, raw in before.items():
            self.assertEqual(manifest['members'][str(Path(path).relative_to(root))],
                             {'sha256': digest(raw), 'bytes': len(raw)})
        self.assertEqual((digest(record_raw), len(record_raw)), (sha, int(size)))
        self.assertEqual(len(original['Programmes']), 1)
        block = '[[GeneralSettings.DRWAInitialProgrammeInputs]]\n' + fields(original['Programmes'][0]) + '\n'
        for main in mains:
            text = before[main].decode()
            # Why the node configuration is never parsed with tomllib: it is not TOML 1.0.
            with self.assertRaises(tomllib.TOMLDecodeError):
                tomllib.loads(text)
            self.assertEqual(text.count(block), 1)
            self.assertEqual(rr.restart_config_text(text, original['Programmes']), text.replace(block, ''))
        with tempfile.TemporaryDirectory() as out:
            out = Path(os.path.realpath(out))
            if any('NativeHistory' not in role for role in original['Roles']):
                with self.assertRaisesRegex(rr.RestartRefused, 'admitted NativeHistory missing'):
                    rr.PersistedStartup(manifest['operator_env']['NATIVE_DRWA_STARTUP_RECORD'], out, manifest)
                self.assertEqual(before, {str(p): p.read_bytes() for p in inputs})
                self.assertFalse(list(out.iterdir()))
                return
            persisted = rr.PersistedStartup(manifest['operator_env']['NATIVE_DRWA_STARTUP_RECORD'], out, manifest)
            evidence = persisted.evidence()
            self.assertEqual(evidence['sealed_members'], {
                path: {'member': str(Path(path).relative_to(root)), 'sha256': digest(raw), 'bytes': len(raw)}
                for path, raw in before.items()})
            p_sha, p_size, p_path = persisted.anchor.split(':', 2)
            p_raw = Path(p_path).read_bytes()
            self.assertEqual((digest(p_raw), len(p_raw)), (p_sha, int(p_size)))
            record = tomllib.loads(p_raw.decode())
            self.assertEqual(record['Mode'], 'persisted')
            self.assertNotIn('Programmes', record)
            self.assertEqual(record['Predecessor'], {'Path': anchor_path, 'SHA256': sha, 'Bytes': int(size)})
            for role, source in zip(record['Roles'], original['Roles']):
                derived = Path(role['MainConfig']['Path'])
                self.assertEqual(derived.parent, out)
                raw = derived.read_bytes()
                self.assertEqual(raw, before[source['MainConfig']['Path']].decode().replace(block, '').encode())
                self.assertEqual(role['MainConfig'], {'Path': str(derived), 'SHA256': digest(raw), 'Bytes': len(raw)})
                self.assertEqual((role['WorkingDirectory'], role['OriginalDatabasePath']),
                                 (source['WorkingDirectory'], source['OriginalDatabasePath']))
        # Read only: the sealed package is unchanged.
        self.assertEqual({str(p): p.read_bytes() for p in inputs}, before)


class CapTests(unittest.TestCase):
    """Coordinator decision (d): bounds from the manifest, cap from the real start time."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fx = Fixture(Path(os.path.realpath(self.tmp.name)))

    def test_bounds_come_only_from_the_sealed_manifest(self):
        self.assertEqual(rr.restart_bounds({'sp2_13_bounds': dict(BOUNDS)}), BOUNDS)
        for name, bounds in (('absent', None), ('missing key', {k: v for k, v in BOUNDS.items() if k != 'spare_seconds'}),
                             ('extra key', dict(BOUNDS, settle_seconds=5)), ('zero', dict(BOUNDS, stop_seconds=0)),
                             ('over 600', dict(BOUNDS, ready_seconds=601)), ('float', dict(BOUNDS, reload_seconds=2.0)),
                             ('bool', dict(BOUNDS, agreement_seconds=True))):
            with self.subTest(name), self.assertRaisesRegex(rr.RestartRefused, 'sealed SP2-13 bounds'):
                rr.restart_bounds({} if bounds is None else {'sp2_13_bounds': bounds})

    def test_real_process_start_time(self):
        import time
        before = time.time()
        child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])
        self.addCleanup(lambda: child.poll() is None and child.kill())
        after = time.time()
        procs = rr.LinuxProcesses(env={})
        started = procs.start_unix(procs.facts(child.pid)['start_ticks'])
        # btime is whole seconds (truncated) and ticks are 1/CLK_TCK: never later than the real start.
        self.assertGreaterEqual(started, before - 1.0)
        self.assertLessEqual(started, after)
        with self.assertRaises(rr.RestartRefused):
            procs.start_unix(-1)

    def test_f33_02_the_boot_time_is_taken_only_from_a_complete_record(self):
        procs = rr.LinuxProcesses(env={})
        real = Path('/proc/stat').read_text()
        original = Path.read_text
        def serving(text):
            return mock.patch.object(Path, 'read_text', lambda path, *a, **k: text if str(path) == '/proc/stat'
                                     else original(path, *a, **k))
        with serving('cpu 1 2\nbtime 1000\nprocesses 5\n'):
            self.assertEqual(procs.start_unix(0), 1000)
        for name, text in (('no newline at the end', 'cpu 1 2\nbtime 1000'), ('no btime', 'cpu 1 2\n'),
                           ('two btime lines', 'btime 1000\nbtime 1001\n'), ('non-numeric', 'btime 10x0\n'),
                           ('trailing field', 'btime 1000 7\n'), ('empty value', 'btime \n'),
                           ('a second malformed btime line', 'btime 1000\nbtime\n'), ('empty', '')):
            with self.subTest(name), serving(text), self.assertRaisesRegex(rr.RestartRefused, 'start time unavailable'):
                procs.start_unix(0)
        self.assertTrue(real.endswith('\n'))

    def test_first_node_start_is_the_earliest_sealed_process_less_one_second(self):
        class Starts(FakeProcesses):
            def __init__(self, fixture, ticks):
                super().__init__(fixture, 'validator0')
                self.ticks, self.fixture = ticks, fixture

            def running(self, wd, binary):
                role = next(r for r in self.fixture.roles if r['argv'][r['argv'].index('-working-directory') + 1] == wd)
                tick = self.ticks.get(role['id'])
                return [] if tick is None else [{'pid': 1, 'start_ticks': tick}]

            def start_unix(self, ticks):
                return 1000.0 + ticks / 100
        first, starts = rr.first_node_start(self.fx.manifest, Starts(self.fx, {'validator0': 500, 'validator1': 300,
                                                                                'observer0': 900}))
        self.assertEqual(first, 1002.0)
        self.assertEqual(starts, {'validator0': 1005.0, 'validator1': 1003.0, 'observer0': 1009.0})
        with self.assertRaisesRegex(rr.RestartRefused, 'start time unavailable'):
            rr.first_node_start(self.fx.manifest, Starts(self.fx, {'validator0': 500, 'validator1': 300}))

    def test_session_takes_bounds_and_cap_from_the_manifest_and_start_times(self):
        cf = load('restart_procedure_session_under_test', 'lifecycle/restart_procedure.py')
        self.fx.manifest['sp2_13_bounds'] = dict(BOUNDS)
        self.fx.manifest['sp2_13_op05_roles'] = [[0, 'observer'], [0, 'validator']]

        class Running(FakeProcesses):
            def running(self, wd, binary):
                return [{'pid': 1, 'start_ticks': 0}]

            def start_unix(self, ticks):
                return 700.0
        def read(port, path):
            assert path == '/node/status'
            return {'metrics': {'erd_shard_id': 0 if port in (9500, 10000) else 1}}
        persisted = self.fx.persisted()
        clock = lambda: 900.0  # noqa: E731
        ctx, bounds = cf.session('op05', self.fx.manifest, persisted, Running(self.fx, 'validator0'), read,
                                 self.fx.out, lambda row: None, clock=clock, sleep=lambda s: None,
                                 node_runner=self.fx.node_runner)
        self.assertEqual(bounds, BOUNDS)
        self.assertEqual((ctx.reload_seconds, ctx.agreement_seconds, ctx.role_bound_seconds), (2, 6, 46))
        self.assertEqual(ctx.restart_role.__self__.stop_seconds, 14)
        self.assertEqual(ctx.restart_role.__self__.ready_seconds, 24)
        # first start 700 - 1 = 699; 699 + 600 - 60 = 1239; began 900: cap 339 s, of which stop + 2 = 16 s are
        # reserved for the graceful stop of the replacements: the procedure itself ends by 1223.
        self.assertEqual((ctx.budget.cap_deadline, ctx.budget.deadline, ctx.budget.cap_seconds),
                         (1239.0, 1223.0, 339.0))
        # Every exit wait is bounded by the sealed budget: a restarted role by the procedure deadline, the
        # replacements by the cap.
        self.assertEqual((ctx.restart_role.__self__.exit_deadline(), ctx.restart_role.__self__.replacements_deadline()),
                         (1223.0, 1239.0))
        # The live stop floor is the dry preflight's P12 predicate: below it, or unreadable, the session is refused
        # before any role; 8 s (attempt 19) is refused.
        for stop in (8, 13):
            with self.subTest(stop=stop):
                manifest = dict(self.fx.manifest, sp2_13_bounds=dict(BOUNDS, stop_seconds=stop))
                with self.assertRaisesRegex(cf.RestartRefused,
                                            'sealed stop_seconds %d is below the pinned node close floor 14 s' % stop):
                    cf.session('op05', manifest, persisted, Running(self.fx, 'validator0'), read, self.fx.out,
                               lambda row: None, clock=clock, node_runner=self.fx.node_runner)
        for name, runner in (('none', None), ('absent', self.fx.root / 'absent.go')):
            with self.subTest(runner=name), self.assertRaisesRegex(cf.RestartRefused, 'stop floor unavailable'):
                cf.session('op05', self.fx.manifest, persisted, Running(self.fx, 'validator0'), read, self.fx.out,
                           lambda row: None, clock=clock, node_runner=runner)
        self.assertEqual(rr.require_stop_floor(self.fx.manifest, self.fx.node_runner)['close_seconds'], 14)
        self.assertEqual(ctx.stop_replacements, ctx.restart_role.__self__.stop_replacements)
        # The reload check reads the original process's record through the same restarter.
        self.assertEqual(ctx.original_log, ctx.restart_role.__self__.original_log)
        self.assertEqual(sorted(ctx.shards), [0, 1])
        self.assertEqual(ctx.selected_roles, [(0, 'observer'), (0, 'validator')])
        # The sealed role set is required and checked before any role.
        for listed in (None, [], [[0, 'observer'], [0, 'observer']], [[0, 'seednode']], [['0', 'observer']],
                       [[-1, 'observer']], [[0, 'observer', 1]], [[4294967295, 'observer']], 'op05',
                       [[True, 'observer']], [['metachain']], [[0, 'observer'], [0, 'seednode']],
                       [[0, 'observer'], 'validator'], [[0, 'observer'], ['metachain', 'observer'], [0, 'observer']]):
            with self.subTest(listed=listed):
                manifest = dict(self.fx.manifest)
                if listed is None:
                    del manifest['sp2_13_op05_roles']
                else:
                    manifest['sp2_13_op05_roles'] = listed
                with self.assertRaisesRegex(cf.RestartRefused, 'sealed OP-05 role set unavailable'):
                    cf.session('op05', manifest, persisted, Running(self.fx, 'validator0'), read, self.fx.out,
                               lambda row: None, clock=clock, node_runner=self.fx.node_runner)
        self.assertEqual(rr.op05_roles({'sp2_13_op05_roles': [[2, 'observer'], ['metachain', 'validator']]}),
                         [(2, 'observer'), (rr.META, 'validator')])
        # P10 wiring: the pre-restart role check is the restarter's static check of every given role.
        self.assertEqual([s['working_directory'] for s in ctx.check_roles(['validator0', 'observer0'])],
                         [r['argv'][r['argv'].index('-working-directory') + 1] for r in self.fx.roles
                          if r['id'] in ('validator0', 'observer0')])
        with self.assertRaisesRegex(cf.RestartRefused, 'unknown role'):
            ctx.check_roles(['validator0', 'validator9'])
        # P07: a validator whose shard cannot be read refuses the session, so before any role.
        with self.assertRaisesRegex(cf.RestartRefused, 'validator shard unavailable: validator0'):
            cf.session('op05', self.fx.manifest, persisted, Running(self.fx, 'validator0'),
                       lambda port, path: {'metrics': {}} if port == 9500 else read(port, path), self.fx.out,
                       lambda row: None, clock=clock, node_runner=self.fx.node_runner)
        # P06: a sealed role without its running process refuses the session, so before any role.
        class OneStopped(Running):
            def running(self, wd, binary):
                return [] if wd.endswith('/observer0') else super().running(wd, binary)
        with self.assertRaisesRegex(cf.RestartRefused, 'start time unavailable: 0 running processes for observer0'):
            cf.session('op05', self.fx.manifest, persisted, OneStopped(self.fx, 'validator0'), read, self.fx.out,
                       lambda row: None, clock=clock, node_runner=self.fx.node_runner)
        del self.fx.manifest['sp2_13_bounds']
        with self.assertRaisesRegex(cf.RestartRefused, 'sealed SP2-13 bounds'):
            cf.session('op05', self.fx.manifest, persisted, Running(self.fx, 'validator0'), read, self.fx.out,
                       lambda row: None, clock=clock)


# F34-04: the upstream termination record as the node writes it (nodeRunner.go L1153, logger "node", PlainFormatter),
# one whole newline-terminated line, of the form of the attempt-25 role logs.
TERMINATION = ('INFO [2026-12-07 10:00:00.000] %s [0/1/12/(END_ROUND)] %s \n'
               % ('[node]'.ljust(20), "terminating at user's signal...".ljust(40)))


class StoppingProcesses(FakeProcesses):
    """The fake process layer plus the replacement node's reaction to signal 2 (the node is pid 200, its wrapper 300)."""

    def __init__(self, fixture, role_id):
        super().__init__(fixture, role_id)
        self.wrapper_exit, self.exits_on_signal, self.signals = 0, True, []
        self.exit_now = None
        self.stop_log = TERMINATION
        self.refuse_signal = False
        self.node_survives = False        # the wrapper exits but its node process remains
        self.polls_before_exit = 0        # the wrapper exits only after this many further polls
        self.exits_without_signal = None  # a refused signal, yet the wrapper ends on its own with this code

    def exit_code(self, handle):
        if self.exit is not None:
            return self.exit
        if self.exit_now is not None and self.polls_before_exit:
            self.polls_before_exit -= 1
            return None
        return self.exit_now

    def interrupt(self, expected):
        if expected['pid'] != 200:
            return super().interrupt(expected)
        if self.refuse_signal:
            if self.exits_without_signal is not None:
                self.exit_now = self.exits_without_signal
                self.log += self.stop_log
            raise rr.RestartRefused('role process differs from the verified one; no signal sent')
        self.signals.append(dict(expected))
        if self.exits_on_signal:
            self.exit_now = self.wrapper_exit
            self.log += self.stop_log
        return {'signal': 'SIGINT', 'pid': 200}

    def exited(self, expected):
        if expected['pid'] == 200:
            if not self.signals:
                raise rr.RestartFailed('no exit observation for pid 200: it was not signalled here')
            return not (self.exit_now is None or self.node_survives)
        return super().exited(expected)


class ReplacementShutdownTests(unittest.TestCase):
    """Pre10 attempt-14 finding 1 and attempt-20 F20-02: shutdown ownership of the detached replacements, signal 2
    to the node itself so that the wrapper's --kill-after escalation is never armed."""

    setUp = RoleRestartTests.setUp
    restarter = RoleRestartTests.restarter

    def restarted(self, **changes):
        fake = StoppingProcesses(self.fx, 'validator1')
        for k, v in changes.items():
            setattr(fake, k, v)
        restarter, _ = self.restarter(fake)
        evidence = restarter.restart_role('validator1')
        return fake, restarter, evidence

    def node_facts(self, evidence):
        argv = evidence['argv']
        return {'pid': 200, 'start_ticks': 7, 'exe': (1, 2), 'cwd': self.fx.roles[1]['cwd'],
                'argv': argv[argv.index('./node'):]}

    def test_graceful_stop_of_the_replacement(self):
        fake, restarter, evidence = self.restarted()
        ok, rows = restarter.stop_replacements()
        self.assertTrue(ok, rows)
        # Exactly the verified node process is signalled (start ticks, executable, cwd and argv), never the wrapper.
        self.assertEqual(fake.signals, [self.node_facts(evidence)])
        self.assertEqual((rows[0]['role'], rows[0]['wrapper_pid'], rows[0]['exit'], rows[0]['node_alive']),
                         ('validator1', 300, 0, False))
        self.assertEqual(rows[0]['node'], {'pid': 200, 'start_ticks': 7})
        self.assertEqual(rows[0]['signalled_node'], {'pid': 200, 'start_ticks': 7})
        self.assertEqual((rows[0]['exit_measured_seconds'], rows[0]['deadline_unix']), (0.0, 1200.0))

    def test_every_ungraceful_outcome_fails(self):
        cases = {
            'killed by the wrapper escalation': dict(wrapper_exit=-9),
            'killed, status 137': dict(wrapper_exit=137),
            'non-zero node exit': dict(wrapper_exit=1),
            'no upstream termination line': dict(stop_log=''),
            'force closed': dict(stop_log=TERMINATION + 'WARN force closing the node\n'),
            'force close in a line still being written': dict(stop_log=TERMINATION + 'WARN force closing the node'),
            # F34-04: the termination record counts only as a whole upstream line.
            'termination only as a substring': dict(stop_log="DEBUG [x] [node] terminating at user's signal...\n"),
            'termination line still being written': dict(stop_log=TERMINATION[:-1]),
            'termination line cut short': dict(stop_log=TERMINATION[:60] + '\n'),
            'termination by another logger': dict(stop_log=TERMINATION.replace('[node]    ', '[main]    ')),
            'termination at another level': dict(stop_log=TERMINATION.replace('INFO ', 'WARN ', 1)),
            'termination with an argument': dict(stop_log=TERMINATION[:-1] + 'reason = x \n'),
            'still running at the cap': dict(exits_on_signal=False),
            'signal refused': dict(refuse_signal=True),
            'node process remains after its wrapper exited': dict(node_survives=True),
            'signal refused, wrapper ended on its own': dict(refuse_signal=True, exits_without_signal=0),
        }
        for name, changes in cases.items():
            with self.subTest(name):
                fake, restarter, _ = self.restarted(**changes)
                ok, rows = restarter.stop_replacements()
                self.assertFalse(ok, rows)
                self.assertFalse(rows[0]['graceful'])
        # A replacement that already exited before the shutdown is not a graceful stop and is not signalled.
        fake, restarter, _ = self.restarted()
        fake.exit_now = 0
        ok, rows = restarter.stop_replacements()
        self.assertEqual((ok, fake.signals, rows[0]['exit_before_signal']), (False, [], 0))

    def test_one_failing_replacement_never_keeps_the_others_running(self):
        fake, restarter, evidence = self.restarted()
        other = dict(restarter.replacements[0], handle='other', role='observer0',
                     node_facts=dict(restarter.replacements[0]['node_facts'], pid=201))
        restarter.replacements.insert(0, other)
        original = fake.interrupt
        def interrupt(expected):
            if expected['pid'] == 201:
                raise PermissionError('pidfd unavailable')
            return original(expected)
        fake.interrupt = interrupt
        ok, rows = restarter.stop_replacements()
        self.assertFalse(ok)
        self.assertEqual(rows[0]['signal_refused'], 'PermissionError: pidfd unavailable')
        self.assertFalse(rows[0]['graceful'])
        self.assertEqual(fake.signals, [self.node_facts(evidence)])
        self.assertTrue(rows[1]['graceful'], rows[1])

    def test_f34_01_stop_role_stops_only_that_role_and_is_down_only_on_positive_observations(self):
        fake, restarter, evidence = self.restarted()
        other = dict(restarter.replacements[0], handle='other', role='observer0',
                     node_facts=dict(restarter.replacements[0]['node_facts'], pid=201))
        restarter.replacements.insert(0, other)
        seen = []
        fake.running = lambda wd, binary: seen.append((wd, binary)) or []
        down, record = restarter.stop_role('validator1')
        self.assertTrue(down, record)
        static = restarter.static('validator1')
        self.assertEqual(seen, [(static['working_directory'], static['binary'])])
        self.assertEqual(([r['role'] for r in record['replacements']], record['remaining_pids'], record['graceful']),
                         (['validator1'], [], True))
        self.assertEqual(fake.signals, [self.node_facts(evidence)])
        self.assertNotIn('row', other)                           # the other role's replacement is untouched
        # The final shutdown keeps the row of the role stopped before and never signals its node again.
        first = record['replacements'][0]
        fake.interrupt = lambda expected: {'signal': 'SIGINT', 'pid': expected['pid']}
        ok, rows = restarter.stop_replacements()
        self.assertEqual([r['role'] for r in rows], ['observer0', 'validator1'])
        self.assertIs(rows[1], first)
        self.assertEqual(fake.signals, [self.node_facts(evidence)])
        # Stopping the role again signals nothing and still answers from a fresh process observation, with every
        # replacement of the role (the row recorded before included).
        down, record = restarter.stop_role('validator1')
        self.assertEqual((down, len(record['replacements']), len(seen)), (True, 1, 2))
        self.assertIs(record['replacements'][0], first)
        self.assertEqual(record['exits_observed_after_stop'], [])

    def test_f34_01_stop_role_is_not_down_without_positive_observations(self):
        node = {'pid': 200, 'start_ticks': 7, 'exe': (1, 2), 'argv': [], 'cwd': '/w'}
        for name, changes, running in (
                ('a process of the role still runs', {}, [node]),
                ('the wrapper did not exit by the cap', dict(exits_on_signal=False), []),
                ('the node survived its wrapper', dict(node_survives=True), [node]),
                ('the signal was refused', dict(refuse_signal=True), [])):
            with self.subTest(name):
                fake, restarter, _ = self.restarted(**changes)
                fake.running = lambda wd, binary, running=running: running
                down, record = restarter.stop_role('validator1')
                self.assertFalse(down, record)
                self.assertEqual(record['remaining_pids'], [p['pid'] for p in running])
        # An unreadable process table is never "down": the refusal propagates to the caller (leave_down).
        fake, restarter, _ = self.restarted()
        def refused(wd, binary):
            raise rr.RestartRefused('command line of pid 9 unreadable or incomplete')
        fake.running = refused
        with self.assertRaisesRegex(rr.RestartRefused, 'pid 9'):
            restarter.stop_role('validator1')
        # With no replacement at all, the answer is the process observation alone.
        for running, expected in (([], True), ([node], False)):
            fake, restarter, _ = self.restarted()
            restarter.replacements.clear()
            fake.running = lambda wd, binary, running=running: running
            self.assertEqual(restarter.stop_role('validator1')[0], expected)
            self.assertEqual(fake.signals, [])

    def test_f35_01_a_repeated_stop_is_down_only_on_an_observed_exit(self):
        # Pre10 F35-01: a stop that did not observe the wrapper's exit is never answered as down by a later stop
        # that has no new row; the later stop observes that wrapper's exit again (never a second signal).
        fake, restarter, evidence = self.restarted(exits_on_signal=False)
        fake.running = lambda wd, binary: []
        down, record = restarter.stop_role('validator1')
        self.assertFalse(down, record)
        first = record['replacements'][0]
        self.assertEqual((first['exit'], first['graceful']), (None, False))
        down, record = restarter.stop_role('validator1')
        self.assertFalse(down, record)
        self.assertIs(record['replacements'][0], first)
        self.assertEqual(record['exits_observed_after_stop'], [{'wrapper_pid': 300, 'exit': None}])
        self.assertFalse(record['graceful'])
        self.assertEqual(fake.signals, [self.node_facts(evidence)])            # signalled once only
        fake.exit_now = 0                                                       # the wrapper has exited since
        down, record = restarter.stop_role('validator1')
        self.assertTrue(down, record)
        self.assertEqual(record['exits_observed_after_stop'], [{'wrapper_pid': 300, 'exit': 0}])
        self.assertFalse(record['graceful'])                                    # its first stop stays as recorded
        fake.running = lambda wd, binary: [{'pid': 200}]
        self.assertFalse(restarter.stop_role('validator1')[0])
        self.assertEqual(fake.signals, [self.node_facts(evidence)])

    def test_f35_03_a_procedure_stop_in_a_stop_propagates_and_nothing_is_signalled_twice(self):
        # Pre10 F35-03: the cap (a procedure stop) inside the stop is never a replacement's refused signal or an
        # unverifiable stop; the replacement keeps its begun row and a later stop never signals it again.
        def in_signal(fake, restarter):
            def interrupt(expected):
                raise rr.ProcedureStop('fixture cap in the signal')
            fake.interrupt = interrupt
        def in_identification(fake, restarter):
            def node(item):
                raise rr.ProcedureStop('fixture cap in the identification')
            restarter.replacement_node = node
        def in_verification(fake, restarter):
            real = fake.log_names
            def log_names(directory, real=real):
                fake.log_names = real
                raise rr.ProcedureStop('fixture cap in the verification')
            fake.log_names = log_names
        for name, setup, signalled in (('signal', in_signal, 0), ('identification', in_identification, 0),
                                       ('verification', in_verification, 1)):
            for stop in ('stop_role', 'stop_replacements'):
                with self.subTest(name, stop=stop):
                    fake, restarter, evidence = self.restarted()
                    fake.running = lambda wd, binary: []
                    saved_interrupt = fake.interrupt
                    setup(fake, restarter)
                    with self.assertRaisesRegex(rr.ProcedureStop, 'fixture cap'):
                        getattr(restarter, stop)('validator1') if stop == 'stop_role' else restarter.stop_replacements()
                    self.assertEqual(len(fake.signals), signalled)
                    fake.interrupt = saved_interrupt
                    restarter.replacement_node = rr.RoleRestarter.replacement_node.__get__(restarter)
                    ok, rows = restarter.stop_replacements()          # the final shutdown after the cap
                    self.assertEqual(len(fake.signals), signalled)    # never a second signal
                    self.assertNotIn('signal_refused', rows[0])
                    self.assertNotIn('fixture cap', json.dumps(rows[0]))   # the cap is never a row's failure
                    self.assertEqual((rows[0]['signal'] is not None, rows[0]['node_alive']),   # unsignalled: unknown
                                     (True, False) if signalled else (False, None))
                    self.assertEqual(ok, bool(signalled))
                    self.assertEqual(rows[0]['graceful'], bool(signalled))

    def test_an_unverifiable_stop_is_recorded_and_not_graceful(self):
        fake, restarter, _ = self.restarted()
        def unreadable(directory):
            raise OSError('log directory unreadable')
        fake.log_names = unreadable
        ok, rows = restarter.stop_replacements()
        self.assertFalse(ok)
        self.assertEqual(rows[0]['verification_error'], 'OSError: log directory unreadable')
        self.assertEqual(len(fake.signals), 1)

    def test_the_stop_waits_beyond_the_floor_until_the_cap(self):
        # F20-01: the wait is bounded by the sealed cap (replacements_deadline 1200), not by stop_seconds (5 s):
        # an exit after 25 s is still graceful, and its measured time is recorded.
        fake, restarter, _ = self.restarted(polls_before_exit=100)
        began = restarter.clock()
        ok, rows = restarter.stop_replacements()
        self.assertEqual((ok, rows[0]['exit']), (True, 0), rows)
        self.assertEqual(rows[0]['exit_measured_seconds'], 25.0)
        self.assertEqual(rows[0]['waited_seconds'], 25.0)            # ends when every wrapper has exited
        self.assertGreater(rows[0]['waited_seconds'], restarter.stop_seconds)
        # Never beyond the cap: still running there is a failed stop, ended at the cap.
        fake, restarter, _ = self.restarted(exits_on_signal=False)
        ok, rows = restarter.stop_replacements()
        self.assertFalse(ok)
        self.assertIsNone(rows[0]['exit'])
        self.assertNotIn('exit_measured_seconds', rows[0])
        self.assertEqual(restarter.clock(), 1200.25)           # the first check after the cap ends the wait
        # F21-01: a wrapper exit first observed after the cap is recorded, never accepted (cap = began + 10 s,
        # observations every 0.25 s: the 41st observation is at the cap, the 42nd after it).
        for polls, ok in ((40, True), (41, False)):
            with self.subTest(polls=polls):
                fake, restarter, _ = self.restarted(polls_before_exit=polls)
                began = restarter.clock()
                restarter.replacements_deadline = lambda began=began: began + 10
                ok_, rows = restarter.stop_replacements()
                self.assertIs(ok_, ok, rows)
                if not ok:
                    self.assertEqual((rows[0]['exit'], rows[0]['exit_after_deadline']), (None, 0))
                    self.assertNotIn('exit_measured_seconds', rows[0])
                else:
                    self.assertEqual(rows[0]['exit_measured_seconds'], 10.0)
        self.assertGreaterEqual(began, 1000.0)
        # No bound given: one observation, no wait for an exit, and the stop is not graceful.
        fake, restarter, _ = self.restarted(polls_before_exit=3)
        restarter.replacements_deadline = None
        ok, rows = restarter.stop_replacements()
        self.assertEqual((ok, rows[0]['exit'], rows[0]['waited_seconds']), (False, None, 0.25))

    def test_a_status_read_crossing_the_cap_is_late(self):
        # F23-01, Pre10's case: the read starts at 1014.0, returns the exit at 1014.2; the cap is 1014.1. The
        # observation completed after the cap: recorded, not graceful. Returning at 1014.1 is in time.
        for returned, ok in ((1014.2, False), (1014.1, True)):
            with self.subTest(returned=returned):
                fake, restarter, _ = self.restarted()
                fake.exits_on_signal = False
                clock = Clock()
                clock.t = 1014.0
                restarter.clock, restarter.sleep = clock.now, clock.sleep
                restarter.replacements_deadline = lambda: 1014.1
                def exit_code(handle, returned=returned):
                    if not fake.signals:
                        return None
                    clock.t = returned
                    fake.exit_now = 0
                    fake.log += fake.stop_log
                    return 0
                fake.exit_code = exit_code
                ok_, rows = restarter.stop_replacements()
                self.assertIs(ok_, ok, rows)
                if ok:
                    self.assertEqual((rows[0]['exit'], rows[0]['exit_measured_seconds']), (0, returned - 1014.0))
                else:
                    self.assertEqual((rows[0]['exit'], rows[0]['exit_after_deadline'], rows[0]['exit_observed_unix']),
                                     (None, 0, 1014.2))
                    self.assertNotIn('exit_measured_seconds', rows[0])

    def test_replacement_of_a_failed_restart_is_still_stopped(self):
        # Its node never served its status, so its facts were not recorded: the one sealed node process in its
        # working directory whose parent is its wrapper is signalled.
        fake = StoppingProcesses(self.fx, 'observer0')
        restarter, _ = self.restarter(fake, read=lambda port, path: (
            {'metrics': {'erd_shard_id': 0, 'erd_highest_final_nonce': 10}} if not fake.started else None))
        with self.assertRaisesRegex(rr.RestartFailed, 'did not serve its status in time'):
            restarter.restart_role('observer0')
        ok, rows = restarter.stop_replacements()
        self.assertEqual((ok, len(fake.signals), rows[0]['node'], rows[0]['signalled_node']),
                         (True, 1, None, {'pid': 200, 'start_ticks': 7}))
        # The signalled node must be gone too.
        fake = StoppingProcesses(self.fx, 'observer0')
        fake.node_survives = True
        restarter, _ = self.restarter(fake, read=lambda port, path: (
            {'metrics': {'erd_shard_id': 0, 'erd_highest_final_nonce': 10}} if not fake.started else None))
        with self.assertRaises(rr.RestartFailed):
            restarter.restart_role('observer0')
        ok, rows = restarter.stop_replacements()
        self.assertEqual((ok, rows[0]['node_alive']), (False, True))
        # Not exactly one such process (none, two, or one under another parent): nothing is signalled.
        for name, found in (('none', []), ('two', [dict(pid=200, start_ticks=7, cwd=self.fx.roles[2]['cwd'])] * 2),
                            ('other parent', [dict(pid=201, start_ticks=7, cwd=self.fx.roles[2]['cwd'])]),
                            ('other cwd', [dict(pid=200, start_ticks=7, cwd='/elsewhere')])):
            with self.subTest(name):
                fake = StoppingProcesses(self.fx, 'observer0')
                restarter, _ = self.restarter(fake, read=lambda port, path: (
                    {'metrics': {'erd_shard_id': 0, 'erd_highest_final_nonce': 10}} if not fake.started else None))
                with self.assertRaises(rr.RestartFailed):
                    restarter.restart_role('observer0')
                fake.running = lambda wd, binary, found=found: list(found)
                ok, rows = restarter.stop_replacements()
                self.assertFalse(ok)
                self.assertEqual(fake.signals, [])
                self.assertEqual(rows[0]['signal_refused'], 'replacement node process not identified; no signal sent')

    def test_nothing_started_is_nothing_to_stop(self):
        restarter, _ = self.restarter(StoppingProcesses(self.fx, 'validator1'))
        self.assertEqual(restarter.stop_replacements(), (True, []))


class ExitObservationTests(unittest.TestCase):
    """F21-02 on real processes: the exit is observed only through the pidfd of the signal, never from /proc."""

    def child(self, code):
        handle = subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE)
        self.addCleanup(handle.stdout.close)
        self.addCleanup(lambda: handle.poll() is None and (handle.kill(), handle.wait()))
        self.assertEqual(handle.stdout.readline(), b'ready\n')
        return handle

    def test_unreadable_proc_is_never_an_exit(self):
        handle = self.child('import signal, time; signal.signal(signal.SIGINT, signal.SIG_IGN); '
                            'print("ready", flush=True); time.sleep(30)')
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(handle.pid)
        key = {'pid': handle.pid, 'start_ticks': facts['start_ticks']}
        with self.assertRaisesRegex(rr.RestartFailed, 'not signalled here'):
            procs.exited(key)
        self.assertEqual(procs.interrupt(facts)['signal'], 'SIGINT')
        # The child ignores signal 2 and runs on; /proc unreadable or malformed changes nothing.
        procs.facts = lambda pid: None
        self.assertFalse(procs.exited(key))
        # An unusable pidfd is no observation either.
        fd = procs.watches[(handle.pid, facts['start_ticks'])]
        spare = os.dup(fd)
        os.close(fd)
        with self.assertRaisesRegex(rr.RestartFailed, 'exit observation unusable'):
            procs.exited(key)
        procs.watches[(handle.pid, facts['start_ticks'])] = spare
        self.assertFalse(procs.exited(key))
        handle.kill()
        handle.wait()
        deadline = time.monotonic() + 10
        while not procs.exited(key) and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(procs.exited(key))
        self.assertEqual(procs.watches[(handle.pid, facts['start_ticks'])], None)
        with self.assertRaisesRegex(rr.RestartFailed, 'not signalled here'):
            procs.exited(dict(key, start_ticks=key['start_ticks'] + 1))

    def test_unreadable_or_malformed_facts_refuse_the_signal(self):
        handle = self.child('import time; print("ready", flush=True); time.sleep(30)')
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(handle.pid)
        for name, read in (('unreadable', lambda pid: None),
                           ('malformed', lambda pid: dict(facts, start_ticks=-1)),
                           ('other argv', lambda pid: dict(facts, argv=['x']))):
            with self.subTest(name):
                procs.facts = read
                with self.assertRaisesRegex(rr.RestartRefused, 'no signal sent'):
                    procs.interrupt(facts)
                self.assertIsNone(handle.poll())
                self.assertEqual(procs.watches, {})



class RecordParserTests(unittest.TestCase):
    """F33-02: stat_fields and cmdline_argv accept only complete records; every incomplete one raises ValueError."""

    def test_stat_fields_accepts_only_a_complete_record(self):
        full = '123 (no de) S ' + ' '.join(str(i) for i in range(1, 50)) + '\n'
        fields = rr.stat_fields(full, 123)
        self.assertEqual(len(fields), rr.STAT_FIELDS - 2)
        self.assertEqual((fields[0], fields[1], fields[19]), ('S', '1', '19'))
        self.assertEqual(rr.stat_fields(full.replace('(no de)', '(a) b)'), '123')[0], 'S')   # ')' in the name
        self.assertEqual(rr.stat_fields(full.replace(' 1 2 ', ' -1 2 '), 123)[1], '-1')
        for name, text in (('empty', ''), ('no newline', full[:-1]), ('truncated Z', '123 (node) Z'),
                           ('truncated Z with newline', '123 (node) Z\n'), ('short', '123 (node) Z 1 2 3\n'),
                           ('one field missing', full.rsplit(' ', 1)[0] + '\n'), ('one extra', full[:-1] + ' 7\n'),
                           ('another pid', full.replace('123 (', '124 (')), ('no pid', full[4:]),
                           ('no name', '123 S ' + full.split(') ', 1)[1]),
                           ('no space after name', full.replace(') S', ')S')),
                           ('another character instead of the space', full.replace(') S', ')ZS')),
                           ('state not a letter', full.replace(') S', ') 5')),
                           ('two-letter state', full.replace(') S', ') SZ')),
                           ('non-numeric field', full.replace(' 19 ', ' x9 ')),
                           ('blank field', full.replace(' 19 ', '  ')),
                           ('second line', full + 'extra\n')):
            with self.subTest(name), self.assertRaises(ValueError):
                rr.stat_fields(text, 123)

    def test_cmdline_argv_never_drops_a_field(self):
        self.assertEqual(rr.cmdline_argv(b''), [])
        self.assertEqual(rr.cmdline_argv(b'./node\0-working-directory\0/w\0'), ['./node', '-working-directory', '/w'])
        self.assertEqual(rr.cmdline_argv(b'\0'), [''])
        for raw in (b'./node', b'./node\0-working-directory\0/synthetic/role', b'a\0b'):
            with self.subTest(raw), self.assertRaisesRegex(ValueError, 'not NUL-terminated'):
                rr.cmdline_argv(raw)
        # F34-03: there is no second, lenient reader: candidate selection reads the command line with cmdline_argv
        # too, so an incomplete record is never matched field by field and never proves non-membership.
        self.assertFalse(hasattr(rr, 'cmdline_fields'))


class ProcedureStopPropagationTests(unittest.TestCase):
    setUp = RoleRestartTests.setUp
    restarter = RoleRestartTests.restarter

    def test_a_procedure_stop_from_the_exit_observation_propagates_unchanged(self):
        # F33-03: the one-shot cap (and any ProcedureStop) raised inside processes.exited is never turned into a
        # role-local RestartFailed: it leaves restart_role as the same object, nothing started.
        class Cap(rr.ProcedureStop):
            pass
        for error in (Cap('OP-05 cap reached'), rr.ProcedureStop('stop')):
            with self.subTest(type(error).__name__):
                class Capped(FakeProcesses):
                    def exited(self, expected, error=error):
                        raise error
                fake = Capped(self.fx, 'validator1')
                restarter, _ = self.restarter(fake)
                with self.assertRaises(type(error)) as raised:
                    restarter.restart_role('validator1')
                self.assertIs(raised.exception, error)
                self.assertFalse(fake.started)
                self.assertNotIn('start', [c[0] for c in fake.calls])


class UnreadableProcessFactTests(unittest.TestCase):
    """Pre10 attempt-32 sweep of F32-03 on real processes: an unreadable process fact is never absence. running()
    picks candidates on the world-readable command line; a candidate whose facts cannot be read refuses; only a
    positively exited process (its /proc directory gone, or state Z/X) is absent. A log directory that cannot be
    listed refuses instead of listing nothing."""

    def child(self, working_directory):
        handle = subprocess.Popen([sys.executable, '-c', 'import time; print("ready", flush=True); time.sleep(30)',
                                   '-working-directory', working_directory], stdout=subprocess.PIPE)
        self.addCleanup(handle.stdout.close)
        self.addCleanup(lambda: handle.poll() is None and (handle.kill(), handle.wait()))
        self.assertEqual(handle.stdout.readline(), b'ready\n')
        return handle

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.wd = os.path.realpath(tmp.name)

    def raising(self, pid, name, error):
        original = Path.read_bytes
        def read(path):
            if path == Path('/proc', str(pid), name):
                raise error
            return original(path)
        return mock.patch.object(Path, 'read_bytes', read)

    def test_a_running_candidate_is_found(self):
        handle = self.child(self.wd)
        found = rr.LinuxProcesses(env={}).running(self.wd, sys.executable)
        self.assertEqual([f['pid'] for f in found], [handle.pid])
        self.assertEqual(rr.LinuxProcesses(env={}).running(self.wd + '-other', sys.executable), [])
        # The command line is read again with the facts: a candidate whose facts name another directory is not one.
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts
        procs.facts = lambda pid: dict(facts(pid), argv=['./node', '-working-directory', self.wd + '-other'])
        self.assertEqual(procs.running(self.wd, sys.executable), [])

    def test_an_unreadable_command_line_refuses(self):
        handle = self.child(self.wd)
        with self.raising(handle.pid, 'cmdline', PermissionError(13, 'Permission denied')), \
                self.assertRaisesRegex(rr.RestartRefused, 'command line of pid %d unreadable or incomplete: '
                                       'PermissionError' % handle.pid):
            rr.LinuxProcesses(env={}).running(self.wd, sys.executable)      # before: skipped, found nothing

    def test_unreadable_or_malformed_facts_of_a_candidate_refuse(self):
        handle = self.child(self.wd)
        procs = rr.LinuxProcesses(env={})
        identity = procs.identity
        def exe_denied(path):
            if path == Path('/proc', str(handle.pid), 'exe'):
                raise PermissionError(13, 'Permission denied')
            return identity(path)
        stat = Path.read_text
        def malformed(path, *args, **kwargs):
            if path == Path('/proc', str(handle.pid), 'stat'):
                return self.stat_text % handle.pid
            return stat(path, *args, **kwargs)
        for name, patch, error in (('exe', lambda: mock.patch.object(procs, 'identity', exe_denied), 'PermissionError'),
                                   ('cwd', lambda: mock.patch.object(rr.os, 'readlink',
                                                                     side_effect=PermissionError(13, 'denied')),
                                    'PermissionError'),
                                   ('stat', lambda: mock.patch.object(Path, 'read_text', malformed), 'ValueError'),
                                   ('stat Z', lambda: mock.patch.object(Path, 'read_text', malformed), 'ValueError')):
            # F33-02: '<pid> (python3) Z' is the reviewer's truncated record: its Z token is not an exit.
            self.stat_text = '%d (python3) Z' if name == 'stat Z' else '%d (python3) S 1'
            with self.subTest(name), patch():
                with self.assertRaisesRegex(rr.RestartRefused, 'process facts of pid %d unreadable: %s'
                                            % (handle.pid, error)):
                    procs.running(self.wd, sys.executable)
                with self.assertRaisesRegex(rr.RestartRefused, 'unreadable'):
                    procs.facts(handle.pid)
                with self.assertRaisesRegex(rr.RestartRefused, 'unreadable'):
                    procs.parent(handle.pid)

    def test_f33_02_a_command_line_without_its_final_nul_refuses(self):
        # The reviewer's case: the last field of an incomplete command line was dropped and the candidate was not
        # seen. F34-03: an incomplete record proves nothing either way, so it refuses whatever directory it seems to
        # name, unless the entry is positively another image or has positively exited.
        handle = self.child(self.wd)
        other = self.child(self.wd + '-other')
        original = Path.read_bytes
        def truncating(*pids):
            def read(path):
                raw = original(path)
                return raw[:-1] if path in [Path('/proc', str(pid), 'cmdline') for pid in pids] else raw
            return mock.patch.object(Path, 'read_bytes', read)
        procs = rr.LinuxProcesses(env={})
        with truncating(handle.pid), self.assertRaisesRegex(
                rr.RestartRefused, 'command line of pid %d unreadable or incomplete: ValueError: command line record '
                'incomplete' % handle.pid):
            procs.running(self.wd, sys.executable)
        # Before: a same-image process of another working directory whose record lacked its final NUL was matched
        # on its fields and taken as absent. Now it refuses: its record cannot prove it names another directory.
        with truncating(other.pid), self.assertRaisesRegex(
                rr.RestartRefused, 'command line of pid %d unreadable or incomplete: ValueError' % other.pid):
            procs.running(self.wd + '-other-again', sys.executable)
        # Positively another image: skipped. Its executable is read, not its command line.
        identity = procs.identity
        def another_image(path):
            return ('another', 'image') if path == Path('/proc', str(other.pid), 'exe') else identity(path)
        with truncating(other.pid), mock.patch.object(procs, 'identity', another_image):
            self.assertEqual([f['pid'] for f in procs.running(self.wd, sys.executable)], [handle.pid])
        # An unreadable executable is not "another image": it refuses.
        def exe_denied(path):
            if path == Path('/proc', str(other.pid), 'exe'):
                raise PermissionError(13, 'Permission denied')
            return identity(path)
        with truncating(other.pid), mock.patch.object(procs, 'identity', exe_denied), \
                self.assertRaisesRegex(rr.RestartRefused, 'command line of pid %d unreadable or incomplete'
                                       % other.pid):
            procs.running(self.wd, sys.executable)
        # Positively exited: skipped; any other proc_exited answer refuses.
        exited = rr.proc_exited
        with truncating(other.pid), mock.patch.object(rr, 'proc_exited',
                                                      lambda entry: entry == Path('/proc', str(other.pid)) or
                                                      exited(entry)):
            self.assertEqual([f['pid'] for f in procs.running(self.wd, sys.executable)], [handle.pid])
        with truncating(handle.pid), self.assertRaisesRegex(rr.RestartRefused, 'process facts of pid %d unreadable: '
                                                            'ValueError' % handle.pid):
            procs.facts(handle.pid)
        self.assertEqual([f['pid'] for f in procs.running(self.wd, sys.executable)], [handle.pid])

    def test_only_a_positively_exited_process_is_absent(self):
        handle = self.child(self.wd)
        procs = rr.LinuxProcesses(env={})
        self.assertFalse(rr.proc_exited(Path('/proc', str(handle.pid))))
        handle.kill()
        deadline = time.monotonic() + 10                  # killed, not yet reaped: a zombie, state Z
        while 'Z' not in Path('/proc', str(handle.pid), 'stat').read_text().rsplit(')', 1)[1].split()[:1] and \
                time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(rr.proc_exited(Path('/proc', str(handle.pid))))
        self.assertIsNone(procs.facts(handle.pid))
        self.assertEqual(procs.running(self.wd, sys.executable), [])
        handle.wait()                                     # reaped: its /proc directory is gone
        self.assertTrue(rr.proc_exited(Path('/proc', str(handle.pid))))
        self.assertIsNone(procs.facts(handle.pid))
        self.assertFalse(rr.proc_exited(Path('/proc', str(os.getpid()))))
        with mock.patch.object(rr.os, 'lstat', side_effect=PermissionError(13, 'Permission denied')):
            self.assertFalse(rr.proc_exited(Path('/proc', str(handle.pid))))   # gone, but not observed as gone

    def test_a_log_directory_that_cannot_be_listed_refuses(self):
        procs = rr.LinuxProcesses(env={})
        (Path(self.wd) / 'logs').mkdir()
        (Path(self.wd) / 'logs' / 'a.log').write_text('x')
        self.assertEqual(procs.log_names(Path(self.wd) / 'logs'), ['a.log'])
        with self.assertRaisesRegex(rr.RestartRefused, 'log directory unreadable: FileNotFoundError'):
            procs.log_names(Path(self.wd) / 'absent')                        # before: an empty listing
        with mock.patch.object(Path, 'iterdir', side_effect=PermissionError(13, 'denied')), \
                self.assertRaisesRegex(rr.RestartRefused, 'log directory unreadable: PermissionError'):
            procs.log_names(Path(self.wd) / 'logs')


class OriginalRecordTests(unittest.TestCase):
    """The original process's own record of its commits: the one log of its working directory, held open by the
    verified running process, identified before the signal and read after the exit (reload_check)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.fx = Fixture(Path(os.path.realpath(self.tmp.name)))

    def restarter(self, fake):
        clock = Clock()
        return rr.RoleRestarter(self.fx.manifest, self.fx.persisted(), fake, status_reader(fake), self.fx.out,
                                clock=clock.now, sleep=clock.sleep, stop_seconds=5, ready_seconds=5,
                                exit_deadline=lambda: 1100.0, replacements_deadline=lambda: 1200.0)

    def test_the_held_log_is_identified_before_the_signal_and_read_after_the_exit(self):
        fake = FakeProcesses(self.fx, 'validator1')
        restarter = self.restarter(fake)
        evidence = restarter.restart_role('validator1')
        kinds = [c[0] for c in fake.calls]
        self.assertLess(kinds.index('open_logs'), kinds.index('interrupt'))
        self.assertEqual(evidence['original_log'], 'old.log')
        self.assertEqual(restarter.original_log(evidence), fake.original_log)
        self.assertNotIn('loadBlocks', restarter.original_log(evidence))

    def test_an_unidentified_original_log_is_refused_before_the_signal(self):
        cases = (('held none', [], ['old.log']), ('held another file', ['other.log'], ['old.log']),
                 ('held two', ['new.log', 'old.log'], ['new.log', 'old.log']),
                 ('two present', ['old.log'], ['a.log', 'old.log']), ('none present', [], []))
        for name, held, present in cases:
            with self.subTest(name):
                fake = FakeProcesses(self.fx, 'validator1')
                fake.held_logs = held
                fake.log_names = lambda directory, present=present: list(present)
                with self.assertRaisesRegex(rr.RestartRefused, 'not the one log of validator1'):
                    self.restarter(fake).restart_role('validator1')
                self.assertFalse(any(c[0] in ('interrupt', 'start') for c in fake.calls))

    def test_an_unreadable_fd_table_is_refused_before_the_signal(self):
        fake = FakeProcesses(self.fx, 'validator1')
        def unreadable(expected, directory):
            raise rr.RestartRefused('open files of the role process unreadable: denied')
        fake.open_logs = unreadable
        with self.assertRaisesRegex(rr.RestartRefused, 'unreadable'):
            self.restarter(fake).restart_role('validator1')
        self.assertFalse(any(c[0] in ('interrupt', 'start') for c in fake.calls))

    def test_an_unreadable_original_log_raises(self):
        fake = FakeProcesses(self.fx, 'validator1')
        restarter = self.restarter(fake)
        evidence = restarter.restart_role('validator1')
        def unreadable(directory, names):
            raise OSError('log unreadable')
        fake.read_logs = unreadable
        with self.assertRaisesRegex(OSError, 'log unreadable'):
            restarter.original_log(evidence)


class StrictLogReadTests(unittest.TestCase):
    """F27-01: logs are decoded strictly; bytes that are not UTF-8 raise and are never replaced."""

    def test_a_decoding_error_inside_the_latest_commit_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            valid = (b'INFO [2026-12-08 02:22:24.633] [process/block]      [0/2/56/(END_ROUND)] shard block has been '
                     b'committed successfully epoch = 2 shard = 0 round = 56 nonce = 55 hash = ' + b'a1' * 32 + b' \n')
            later = valid.replace(b'nonce = 55', b'nonce = 5\xff6')
            Path(tmp, 'old.log').write_bytes(valid + later)
            Path(tmp, 'good.log').write_bytes(valid)
            procs = rr.LinuxProcesses(env={})
            with self.assertRaises(UnicodeDecodeError):
                procs.read_logs(tmp, ['old.log'])
            self.assertEqual(procs.read_logs(tmp, ['good.log']), valid.decode())


class OpenLogsTests(unittest.TestCase):
    """LinuxProcesses.open_logs on real processes: only files of the directory held open by the verified one."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.logs = Path(os.path.realpath(self.tmp.name)) / 'logs'
        self.logs.mkdir()
        (self.logs / 'old.log').write_text('')
        (self.logs / 'closed.log').write_text('')

    def child(self, code):
        handle = subprocess.Popen([sys.executable, '-c', code, str(self.logs)], stdout=subprocess.PIPE)
        self.addCleanup(handle.stdout.close)
        self.addCleanup(lambda: handle.poll() is None and (handle.kill(), handle.wait()))
        self.assertEqual(handle.stdout.readline(), b'ready\n')
        return handle

    def test_the_files_held_open_by_the_verified_process(self):
        # Like the node file logger: the log open as a file and again as stderr (dup2), one name.
        handle = self.child('import os, sys, time; f = open(sys.argv[1] + "/old.log", "a"); '
                            'os.dup2(f.fileno(), 2); open(sys.argv[1] + "/closed.log").close(); '
                            'print("ready", flush=True); time.sleep(30)')
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(handle.pid)
        self.assertEqual(procs.open_logs(facts, str(self.logs)), ['old.log'])
        self.assertEqual(procs.open_logs(facts, str(self.logs.parent)), [])

    def test_a_process_holding_no_log_holds_none(self):
        handle = self.child('import time; print("ready", flush=True); time.sleep(30)')
        procs = rr.LinuxProcesses(env={})
        self.assertEqual(procs.open_logs(procs.facts(handle.pid), str(self.logs)), [])

    def test_another_process_or_unreadable_facts_are_refused(self):
        handle = self.child('import sys, time; f = open(sys.argv[1] + "/old.log", "a"); '
                            'print("ready", flush=True); time.sleep(30)')
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(handle.pid)
        for name, expected in (('other start', dict(facts, start_ticks=facts['start_ticks'] + 1)),
                               ('other argv', dict(facts, argv=['x']))):
            with self.subTest(name):
                with self.assertRaisesRegex(rr.RestartRefused, 'differs from the verified one'):
                    procs.open_logs(expected, str(self.logs))
        procs.facts = lambda pid: None
        with self.assertRaisesRegex(rr.RestartRefused, 'differs from the verified one'):
            procs.open_logs(facts, str(self.logs))

    def test_a_process_that_changes_during_the_read_is_refused(self):
        handle = self.child('import sys, time; f = open(sys.argv[1] + "/old.log", "a"); '
                            'print("ready", flush=True); time.sleep(30)')
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(handle.pid)
        reads = iter([facts, None])
        procs.facts = lambda pid: next(reads)
        with self.assertRaisesRegex(rr.RestartRefused, 'differs from the verified one'):
            procs.open_logs(facts, str(self.logs))

    def test_an_unreadable_fd_table_is_refused(self):
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(os.getpid())
        real = rr.os.listdir
        def denied(path):
            if str(path).endswith('/fd'):
                raise PermissionError('denied')
            return real(path)
        rr.os.listdir = denied
        self.addCleanup(setattr, rr.os, 'listdir', real)
        with self.assertRaisesRegex(rr.RestartRefused, 'open files of the role process unreadable'):
            procs.open_logs(facts, str(self.logs))

    def test_an_unreadable_fd_link_is_refused(self):
        handle = self.child('import sys, time; f = open(sys.argv[1] + "/old.log", "a"); '
                            'print("ready", flush=True); time.sleep(30)')
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(handle.pid)
        real = rr.os.readlink
        def denied(path):
            if '/fd/' in str(path):
                raise PermissionError('denied')
            return real(path)
        rr.os.readlink = denied
        self.addCleanup(setattr, rr.os, 'readlink', real)
        with self.assertRaisesRegex(rr.RestartRefused, 'open files of the role process unreadable'):
            procs.open_logs(facts, str(self.logs))


# A child that, like the node, needs longer than the wrapper's --kill-after=5s to close after signal 2.
SLOW_CLOSE = ('import signal, sys, time\n'
              'got = []\n'
              'signal.signal(signal.SIGINT, lambda *a: got.append(1))\n'
              'print("ready", flush=True)\n'
              'while not got: time.sleep(0.05)\n'
              'time.sleep(6)\n'
              'print("closed", flush=True)\n'
              'sys.exit(0)\n')


class NativeWrapperTests(unittest.TestCase):
    """F20-02 on the real /usr/bin/timeout with the native arguments (terminal.sh:122)."""

    def start(self):
        argv = rr.wrapped([sys.executable, '-c', SLOW_CLOSE], 60)
        handle = subprocess.Popen(argv, stdout=subprocess.PIPE)
        self.addCleanup(handle.stdout.close)
        self.addCleanup(lambda: handle.poll() is None and (handle.kill(), handle.wait()))
        self.assertEqual(handle.stdout.readline(), b'ready\n')
        children = Path('/proc/%d/task/%d/children' % (handle.pid, handle.pid)).read_text().split()
        self.assertEqual(len(children), 1)
        return handle, int(children[0])

    def test_signal_2_to_the_wrapper_arms_its_kill_after(self):
        # Why the replacements are not stopped through their wrapper: the child is killed after about 5 s.
        handle, child = self.start()
        began = time.monotonic()
        os.kill(handle.pid, signal.SIGINT)
        code = handle.wait(timeout=20)
        self.assertLess(time.monotonic() - began, 6)
        self.assertNotEqual(code, 0)
        self.assertEqual(handle.stdout.read(), b'')

    def test_signal_2_to_the_node_gets_its_full_close_and_the_wrapper_exits_0(self):
        handle, child = self.start()
        procs = rr.LinuxProcesses(env={})
        facts = procs.facts(child)
        self.assertEqual(procs.parent(child), handle.pid)
        with self.assertRaisesRegex(rr.RestartRefused, 'no signal sent'):
            procs.interrupt(dict(facts, start_ticks=facts['start_ticks'] + 1))
        began = time.monotonic()
        self.assertEqual(procs.interrupt(facts)['signal'], 'SIGINT')
        code = handle.wait(timeout=30)
        self.assertGreaterEqual(time.monotonic() - began, 6)
        self.assertEqual((code, handle.stdout.read()), (0, b'closed\n'))
        self.assertTrue(procs.exited(facts))                      # the node's own exit, through its pidfd


class ReadyBoundTests(unittest.TestCase):
    """Pre10 attempt-31 F31-01: readiness counts only when the status read that shows it completed within the ready
    bound (role_restart.py ready loop: the clock is read after the status read)."""

    setUp, restarter = RoleRestartTests.setUp, RoleRestartTests.restarter

    def test_readiness_observed_after_the_ready_bound_fails(self):
        for delay, ready in ((5, True), (5.1, False)):
            with self.subTest(delay=delay):
                fake = FakeProcesses(self.fx, 'observer0')
                clock = []
                def read(port, path):
                    if fake.started:
                        clock[0].t += delay              # the first status read of the new process returns late
                    return status_reader(fake)(port, path)
                restarter, _ = self.restarter(fake, read=read)
                clock.append(restarter.clock.__self__)
                if ready:
                    evidence = restarter.restart_role('observer0')
                    self.assertEqual(evidence['timing']['ready_measured_seconds'], 5)
                else:
                    with self.assertRaisesRegex(rr.RestartFailed, 'within the ready bound'):
                        restarter.restart_role('observer0')


class PersistedRecordRoleGuardTests(unittest.TestCase):
    """persisted_record refuses any role whose main config is not a restart member or whose NativeHistory is not
    the exact positive {Bytes, Entries} pair (aa1c828), independently of PersistedStartup's earlier check."""

    def original(self, role):
        base = {k: 1 for k in rr.CARRIED_SCALARS} | {k: {} for k in rr.CARRIED_TABLES}
        return base | {'Mode': 'original', 'Programmes': [{'x': 1}], 'Roles': [role]}

    def test_each_invalid_role_refuses_with_the_exact_reason(self):
        good = {'WorkingDirectory': '/w', 'OriginalDatabasePath': '/w/db', 'MainConfig': {'Path': 'main'},
                'NativeHistory': {'Bytes': 8388608, 'Entries': 32768}}
        members = {'main': {'Path': 'restart', 'SHA256': 'a' * 64, 'Bytes': 1}}
        record = rr.persisted_record(self.original(good), {'p': 1}, members)
        self.assertEqual(record['Roles'][0]['NativeHistory'], good['NativeHistory'])
        bad = {
            'no history': {k: v for k, v in good.items() if k != 'NativeHistory'},
            'zero bytes': good | {'NativeHistory': {'Bytes': 0, 'Entries': 32768}},
            'string entries': good | {'NativeHistory': {'Bytes': 8388608, 'Entries': '32768'}},
            'extra history key': good | {'NativeHistory': {'Bytes': 1, 'Entries': 1, 'Window': 1}},
            'extra role key': good | {'Extra': 1},
            'main not a restart member': good | {'MainConfig': {'Path': 'other'}},
        }
        for name, role in bad.items():
            with self.subTest(name), self.assertRaisesRegex(
                    rr.RestartRefused, r'^persisted derivation failed: role main config or admitted NativeHistory missing$'):
                rr.persisted_record(self.original(role), {'p': 1}, members)


if __name__ == '__main__':
    unittest.main()
