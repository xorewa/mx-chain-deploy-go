"""The composed-fault dry preflight: the same precondition code as the live step, read only, LIVE never counted as
PASS; the runner's session plan without any network."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dry = load('composed_dry_preflight_under_test', 'composed_dry_preflight.py')


def load_path(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def chain(*rows):
    lines = ''.join('        { EnableEpoch = %d, RoundDuration = 600, ShardConsensusGroupSize = %s, ShardMinNumNodes = %s, '
                    'MetachainConsensusGroupSize = %s, MetachainMinNumNodes = %s, Hysteresis = %s, Adaptivity = %s, '
                    'Offset = 0 },\n' % ((i,) + row) for i, row in enumerate(rows))
    return '[GeneralSettings]\n    ChainParametersByEpoch = [\n' + lines + '    ]\n'


GOOD = ('2', '2', '2', '2', '0.0', 'false')
COUNTS = 'export META_VALIDATORCOUNT=2\nexport SHARD_VALIDATORCOUNT=2\n'


class ConsensusGroupTests(unittest.TestCase):
    def groups(self, configs, overrides=COUNTS):
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for i, text in enumerate(configs):
                paths.append(Path(tmp) / ('config_%d.toml' % i))
                paths[-1].write_text(text)
            (Path(tmp) / 'local-overrides.sh').write_text(overrides)
            return dry.consensus_groups(paths, Path(tmp) / 'local-overrides.sh')

    def test_every_validator_in_every_consensus_group(self):
        ok, evidence = self.groups([chain(GOOD, GOOD), chain(GOOD)])
        self.assertTrue(ok)
        self.assertEqual(evidence['validator_counts'], {'META_VALIDATORCOUNT': 2, 'SHARD_VALIDATORCOUNT': 2})
        for name, row in (('shard consensus below the shard size', ('1', '2', '2', '2', '0.0', 'false')),
                          ('shard size above the validators started', ('3', '3', '2', '2', '0.0', 'false')),
                          ('metachain consensus below its size', ('2', '2', '1', '2', '0.0', 'false')),
                          ('hysteresis', ('2', '2', '2', '2', '0.2', 'false')),
                          ('adaptivity', ('2', '2', '2', '2', '0.0', 'true'))):
            with self.subTest(name):
                self.assertFalse(self.groups([chain(GOOD, row)])[0])
                self.assertFalse(self.groups([chain(GOOD), chain(row)])[0])
        self.assertFalse(self.groups([chain(GOOD)], 'export META_VALIDATORCOUNT=2\nexport SHARD_VALIDATORCOUNT=3\n')[0])
        for name, configs, overrides in (('no counts', [chain(GOOD)], 'export SHARD_VALIDATORCOUNT=2\n'),
                                         ('no block', ['[GeneralSettings]\n'], COUNTS),
                                         ('empty block', [chain()], COUNTS),
                                         ('unparsed entry', [chain(GOOD).replace('{ EnableEpoch = 0', '{ Epoch = 0')],
                                          COUNTS),
                                         ('no config', [], COUNTS)):
            with self.subTest(name), self.assertRaises(ValueError):
                self.groups(configs, overrides)

    def test_real_main_configs(self):
        for assembly in real_assemblies():
            with self.subTest(assembly.name):
                man = json.loads((assembly / 'manifest.json').read_text())
                configs = sorted({r['argv'][r['argv'].index('-config') + 1] for r in man['roles']})
                ok, evidence = dry.consensus_groups(configs, man['operator_env']['LOCAL_OVERRIDES'])
                self.assertTrue(ok, evidence)


F, S, R, N = ('erd1' + x * 58 for x in 'fsrn')
SHARDS = {0: {'observers': [{'id': 'observer0'}]}, 1: {'observers': [{'id': 'observer1'}]},
          2: {'observers': []}, 4294967295: {'observers': [{'id': 'observer3'}]}}
PLAN = {'kind': 'composed-plan', 'funder': F, 'sender': S, 'receiver': R, 'sourceShard': 0, 'destinationShard': 1}
CLOSED = {'kind': 'composed-closed', 'funded': False, 'submitted': False}


class RunnerPlanTests(unittest.TestCase):
    def runner(self, script):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        assembly = Path(os.path.realpath(tmp.name))
        (assembly / 'ordinary-runner-node.txt').write_text(sys.executable + '\n')
        entry = assembly / 'ordinary-runner-source/packages/multiversx-execution-driver/ordinary-composed.mjs'
        entry.parent.mkdir(parents=True)
        entry.write_text(script)
        return assembly

    def test_the_plan_runs_without_network_and_with_closed_input(self):
        import socket
        listener = socket.socket()
        self.addCleanup(listener.close)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        port = listener.getsockname()[1]
        probe = ('def reach(port):\n'
                 '    s = socket.socket()\n'
                 '    s.settimeout(2)\n'
                 '    try:\n'
                 '        s.connect(("127.0.0.1", port)); return "reachable"\n'
                 '    except OSError as e:\n'
                 '        return type(e).__name__\n')
        assembly = self.runner(
            'import json, socket, sys\n' + probe +
            'assert sys.argv[1:] == ["session"]\n'
            'print(json.dumps({"kind": "composed-plan", "net": reach(%d)}), flush=True)\n'
            'print(json.dumps({"kind": "composed-closed", "input": sys.stdin.read()}))\n' % port)
        # Negative control: the same probe outside the namespace reaches the listener.
        scope = {'socket': socket}
        exec(probe, scope)
        self.assertEqual(scope['reach'](port), 'reachable')
        # This process's own input stays open (a pipe whose writer is held): the plan must not inherit it.
        saved, (read_end, write_end) = os.dup(0), os.pipe()
        os.dup2(read_end, 0)
        try:
            code, rows, elapsed = dry.runner_plan(assembly, {}, 20)
        finally:
            os.dup2(saved, 0)
            for fd in (saved, read_end, write_end):
                os.close(fd)
        self.assertEqual(code, 0)
        self.assertEqual([r['kind'] for r in rows], ['composed-plan', 'composed-closed'])
        self.assertNotEqual(rows[0]['net'], 'reachable')
        self.assertEqual(rows[1]['input'], '')
        self.assertLess(elapsed, 20)

    def test_failure_and_extra_output_are_reported(self):
        assembly = self.runner('print("plain")\nraise SystemExit(3)\n')
        code, rows, _ = dry.runner_plan(assembly, {}, 20)
        self.assertEqual((code, rows), (3, [{'kind': 'runner-output', 'message': 'plain'}]))

    def test_f33_02_a_last_row_without_its_newline_is_never_a_row(self):
        assembly = self.runner('import json, sys\n'
                               'print(json.dumps({"kind": "composed-plan"}))\n'
                               'sys.stdout.write(json.dumps({"kind": "composed-closed"}))\n')
        code, rows, _ = dry.runner_plan(assembly, {}, 20)
        self.assertEqual((code, rows), (0, [{'kind': 'composed-plan'}, {'kind': 'runner-output', 'message':
                                                                         '{"kind": "composed-closed"}',
                                                                         'incomplete': True}]))

    def test_plan_holds_only_for_a_genesis_funder_and_a_fresh_pair_closed_unsent(self):
        args = (20, [F], {F, N}, SHARDS)
        self.assertTrue(dry.plan_holds(0, [PLAN, CLOSED], 1.0, *args))
        cases = {
            'exit': (1, [PLAN, CLOSED], 1.0), 'slow': (0, [PLAN, CLOSED], 20.5), 'no plan': (0, [CLOSED], 1.0),
            'two plans': (0, [PLAN, PLAN, CLOSED], 1.0), 'not closed': (0, [PLAN], 1.0),
            'funded': (0, [PLAN, dict(CLOSED, funded=True)], 1.0),
            'submitted': (0, [PLAN, dict(CLOSED, submitted=True)], 1.0),
            'sent a funding': (0, [PLAN, {'kind': 'composed-funding-submitted'}, CLOSED], 1.0),
            'funding observed': (0, [PLAN, {'kind': 'composed-funded'}, CLOSED], 1.0),
            'sent a transfer': (0, [PLAN, {'kind': 'ordinary-submitted'}, CLOSED], 1.0),
            'funder not genesis': (0, [dict(PLAN, funder=N), CLOSED], 1.0),
            'sender reserved': (0, [dict(PLAN, sender=N), CLOSED], 1.0),
            'receiver reserved': (0, [dict(PLAN, receiver=F), CLOSED], 1.0),
            'one account': (0, [dict(PLAN, receiver=S), CLOSED], 1.0),
            'same shard': (0, [dict(PLAN, destinationShard=0), CLOSED], 1.0),
            'metachain': (0, [dict(PLAN, destinationShard=4294967295), CLOSED], 1.0),
            'unknown shard': (0, [dict(PLAN, destinationShard=5), CLOSED], 1.0),
            'no observer': (0, [dict(PLAN, destinationShard=2), CLOSED], 1.0),
        }
        for name, (code, rows, elapsed) in cases.items():
            with self.subTest(name):
                self.assertFalse(dry.plan_holds(code, rows, elapsed, *args))


class LauncherStepTests(unittest.TestCase):
    def test_only_the_composed_phase_with_its_entry(self):
        class Launcher:
            SP213_EXIT = 'sp213exit'

            def __init__(self, phases, entry):
                self.phases, self.entry = phases, entry

            def session_phases(self, man, mode):
                return self.phases

            def sp213_step(self, name, man, path, sha, out, python):
                entry = self.entry if name == 'composed' else 'restart_procedure.py'
                mode = 'exit' if name == 'sp213exit' else name
                return {'argv': [python, '-I', '-B', str(Path('/a') / entry), mode], 'timeout': 600}
        good = ['preflight', 'start', 'composed', 'shutdown', 'sp213exit']
        cases = ((good, 'composed_fault.py', True), (good[:2] + ['op05'] + good[2:], 'composed_fault.py', False),
                 (good, 'restart_procedure.py', False), (good[:2] + ['op05', 'shutdown', 'sp213exit'],
                                                         'composed_fault.py', False))
        for phases, entry, ok in cases:
            with self.subTest(phases=phases, entry=entry):
                original = dry.load
                dry.load = lambda name, path: Launcher(phases, entry)
                try:
                    self.assertIs(dry.launcher_step(Path('/a'), {}, Path('/a/manifest.json'), '0' * 64)[0], ok)
                finally:
                    dry.load = original


def real_assemblies():
    """SP213_REAL_ASSEMBLY, else every assembled c22n* package next to this worktree; none: the tests skip."""
    named = os.environ.get('SP213_REAL_ASSEMBLY')
    if named:
        return [Path(named)]
    if len(HERE.parents) < 4:
        return []
    return sorted(p for p in HERE.parents[3].glob('c22n*') if (p / 'manifest.json').is_file() and
                  (p / 'package/node/config/genesis.json').is_file())


class RealPackageTests(unittest.TestCase):
    """Against a real assembled composed-fault package (read only), with the current procedure code."""

    def test_real_composed_packages(self):
        # Unless one is named, only packages assembled from this code: their sealed procedure and runner entry are
        # these bytes (an older package is retired, never evaluated with code it was not built from).
        def current(a):
            runner = a / 'ordinary-runner-source/packages/multiversx-execution-driver/ordinary-composed.mjs'
            return os.environ.get('SP213_REAL_ASSEMBLY') or (
                (a / 'composed_fault.py').is_file() and runner.is_file() and
                (a / 'composed_fault.py').read_bytes() == (HERE / 'lifecycle/composed_fault.py').read_bytes() and
                runner.read_bytes() == (HERE / 'lifecycle/ordinary-composed.mjs').read_bytes())
        assemblies = [a for a in real_assemblies()
                      if json.loads((a / 'manifest.json').read_text()).get('sp2_13_procedures') == ['composed'] and
                      current(a)]
        if not assemblies:
            self.skipTest('no assembled composed-fault package')
        for assembly in assemblies:
            with self.subTest(assembly.name):
                launcher = load_path('frozen_launcher_' + assembly.name, assembly / 'operator/launch_startup_view.py')
                genesis = json.loads((assembly / 'package/node/config/genesis.json').read_text())
                missing = sorted({0, 1, 2} - {launcher.p9_shard_of(e['address']) for e in genesis})
                before = sorted((str(p), p.stat().st_mtime_ns) for p in assembly.rglob('*') if p.is_file())
                sha, rows = dry.evaluate(assembly, HERE / 'lifecycle')
                by_id = {r['id']: r for r in rows}
                for pid in ('P01', 'P02', 'P03', 'P04', 'P05', 'P08', 'P11', 'P12', 'P14', 'P15', 'P16'):
                    self.assertEqual(by_id[pid]['status'], dry.PASS, by_id[pid])
                for pid in ('P06', 'P07'):
                    self.assertEqual(by_id[pid]['status'], dry.LIVE)
                # The probe precondition from the real sealed genesis, judged independently here; a package lacking a
                # probe account in an execution shard fails P09 and the whole dry preflight.
                self.assertEqual(by_id['P09']['status'], dry.FAIL if missing else dry.PASS, by_id['P09'])
                if missing:
                    self.assertEqual(by_id['P09']['evidence']['unprobed'], missing)
                text, passed = dry.render(assembly, sha, rows)
                self.assertFalse(passed)        # P06 and P07 are LIVE, never counted as PASS
                self.assertEqual(' P09' in text.splitlines()[-1], bool(missing))
                self.assertEqual(sorted((str(p), p.stat().st_mtime_ns) for p in assembly.rglob('*') if p.is_file()),
                                 before)


class ProbePreconditionTests(unittest.TestCase):
    """P09 on the attempt-32 package (Pre10 F32-01: its sealed genesis split {0: 0, 1: 6, 2: 2}), when present."""

    def assembly(self):
        found = [a for a in real_assemblies() if a.name == 'c22n40']
        if not found:
            self.skipTest('the attempt-32 package c22n40 is not present')
        return found[0]

    def test_f32_01_a_shard_without_a_genesis_probe_fails_p09(self):
        sha, rows = dry.evaluate(self.assembly(), HERE / 'lifecycle')
        by_id = {r['id']: r for r in rows}
        self.assertEqual(by_id['P09']['status'], dry.FAIL)
        self.assertEqual(by_id['P09']['evidence'], {'unprobed': [0], 'metachain_probe': None})
        self.assertIn(' P09', dry.render(self.assembly(), sha, rows)[0].splitlines()[-1])

    def test_p09_never_passes_without_the_p08_shards(self):
        original = dry.load
        def load(name, path):
            module = original(name, path)
            if name == 'restart_procedure':
                module.topology = lambda manifest, chain: {}
            return module
        with mock.patch.object(dry, 'load', load):
            _, rows = dry.evaluate(self.assembly(), HERE / 'lifecycle')
        by_id = {r['id']: r for r in rows}
        self.assertEqual((by_id['P09']['status'], by_id['P09']['evidence']), (dry.FAIL, 'needs P08'))


if __name__ == '__main__':
    unittest.main()
