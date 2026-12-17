"""The OP-05 dry preflight: the same precondition code as the live step, read only, LIVE never counted as PASS."""
import importlib.util
import json
import tomllib
import os
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, HERE / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dry = load('op05_dry_preflight_under_test', 'op05_dry_preflight.py')
rr = load('role_restart_floor_under_test', 'lifecycle/role_restart.py')


def real_assemblies():
    """SP213_REAL_ASSEMBLY, else every assembled c22n* package next to this worktree; none: the tests skip."""
    named = os.environ.get('SP213_REAL_ASSEMBLY')
    if named:
        return [Path(named)]
    if len(HERE.parents) < 4:
        return []
    return sorted(p for p in HERE.parents[3].glob('c22n*') if (p / 'manifest.json').is_file() and
                  (p / 'package/node/config/genesis.json').is_file() and (p / 'operator/launch_startup_view.py').is_file())


class RenderTests(unittest.TestCase):
    def test_only_all_pass_is_a_pass(self):
        rows = [{'id': 'P01', 'name': 'a', 'status': dry.PASS, 'evidence': {}}]
        self.assertTrue(dry.render('x', '0' * 64, rows)[1])
        for status in (dry.FAIL, dry.LIVE):
            text, ok = dry.render('x', '0' * 64, rows + [{'id': 'P02', 'name': 'b', 'status': status, 'evidence': 'r'}])
            self.assertFalse(ok)
            self.assertIn('RESULT FAIL', text)
            self.assertIn('not passed: P02', text)

    def test_an_exception_is_a_failed_precondition(self):
        out = dry.Preconditions()
        self.assertFalse(out.run('P01', 'a', lambda: 1 / 0))
        self.assertEqual(out.rows[0]['status'], dry.FAIL)
        self.assertIn('ZeroDivisionError', out.rows[0]['evidence'])


SOURCE = """const (
\tmaxTimeToClose = 10 * time.Second
)
\tcloseComponentsDelay := time.Millisecond * time.Duration(managedCoreComponents.ChainParametersHandler().CurrentChainParameters().RoundDuration)
\ttime.Sleep(closeComponentsDelay)
\tcase <-time.After(maxTimeToClose + closeComponentsDelay):
"""


def config(*rounds):
    lines = ''.join('        { EnableEpoch = %d, RoundDuration = %d, RoundsPerEpoch = 15 },\n' % (i, r)
                    for i, r in enumerate(rounds))
    return ('[GeneralSettings]\n    ProcessConfigsByRound = [\n        {\n            RoundDuration = 99999\n        },\n    ]\n'
            '    ChainParametersByEpoch = [\n' + lines + '    ]\n')


class StopBoundTests(unittest.TestCase):
    """stop_seconds against the pinned node's close path: maxTimeToClose + the largest RoundDuration
    (role_restart.node_close_seconds / stop_floor, shared by dry P12 and the live session)."""

    def derive(self, source, *configs):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'nodeRunner.go').write_text(source)
            paths = []
            for i, text in enumerate(configs):
                paths.append(Path(tmp) / ('config_%d.toml' % i))
                paths[-1].write_text(text)
            return rr.node_close_seconds(Path(tmp) / 'nodeRunner.go', paths)[0]

    def test_derivation(self):
        self.assertEqual(self.derive(SOURCE, config(4000, 4000, 600)), 14)
        self.assertEqual(self.derive(SOURCE, config(600), config(4000, 6500)), 17)
        self.assertEqual(self.derive(SOURCE.replace('10 * time', '12 * time'), config(4000)), 16)
        # Only the ChainParametersByEpoch block counts, not a RoundDuration elsewhere in the file.
        later = config(4000) + '[Other]\n    Rows = [\n        { EnableEpoch = 0, RoundDuration = 9000, X = 1 },\n    ]\n'
        self.assertEqual(self.derive(SOURCE, later), 14)
        broken = {'maxTimeToClose': SOURCE.replace('maxTimeToClose = 10', 'maxTimeToClose = 2 * 5'),
                  'delay': SOURCE.replace('.RoundDuration)', '.RoundDuration / 2)'),
                  'sleep': SOURCE.replace('\ttime.Sleep(closeComponentsDelay)\n', ''),
                  'force close': SOURCE.replace('maxTimeToClose + closeComponentsDelay', 'maxTimeToClose'),
                  'repeated': SOURCE + '\ttime.Sleep(closeComponentsDelay)\n'}
        for name, source in broken.items():
            with self.subTest(name), self.assertRaises(ValueError):
                self.derive(source, config(4000))
        for name, text in {'no block': '[GeneralSettings]\n', 'unreadable value': config(4000).replace('4000', '4e3'),
                           'one unreadable value': config(4000, 600).replace('600', '6e2'),
                           'empty block': config()}.items():
            with self.subTest(name), self.assertRaises(ValueError):
                self.derive(SOURCE, text)

    def test_p12_refuses_a_stop_bound_below_the_close_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / 'nodeRunner.go').write_text(SOURCE)
            (Path(tmp) / 'config.toml').write_text(config(600, 4000))
            for stop, ok in ((13, False), (14, True), (15, True)):
                with self.subTest(stop=stop):
                    manifest = {'sp2_13_bounds': dict(seal_bounds(), stop_seconds=stop),
                                'roles': [{'argv': ['./node', '-config', str(Path(tmp) / 'config.toml')]}] * 2}
                    passed, evidence = rr.stop_floor(manifest, Path(tmp) / 'nodeRunner.go')
                    self.assertIs(passed, ok)
                    self.assertEqual(evidence, {'stop_seconds': stop, 'max_time_to_close_seconds': 10,
                                                'round_duration_ms': {'config.toml': [600, 4000]}, 'close_seconds': 14})

    def test_sealed_stop_bound_covers_every_real_package(self):
        stop = seal_bounds()['stop_seconds']
        assemblies = [a for a in real_assemblies() if (a / 'pinned/node-source/node/nodeRunner.go').is_file()]
        if not assemblies:
            self.skipTest('no assembled package')
        for assembly in assemblies:
            with self.subTest(assembly.name):
                manifest = json.loads((assembly / 'manifest.json').read_text())
                configs = sorted({r['argv'][r['argv'].index('-config') + 1] for r in manifest['roles']})
                seconds = rr.node_close_seconds(assembly / 'pinned/node-source/node/nodeRunner.go', configs)[0]
                self.assertGreaterEqual(stop, seconds)


def seal_bounds():
    import ast
    tree = ast.parse((HERE / 'seal-package.py').read_text())
    return [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
            and [getattr(t, 'id', None) for t in n.targets] == ['SP2_13_BOUNDS']][0]


class UnchangedTests(unittest.TestCase):
    def test_any_change_to_the_assembly_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            package = assembly / 'package'
            package.mkdir()
            (package / 'member').write_text('sealed\n')
            (assembly / 'manifest.json').write_text('{}')
            members = {'member': (dry.sha256(package / 'member'), 7)}
            manifest_sha = dry.sha256(assembly / 'manifest.json')

            def check():
                return dry.unchanged(assembly, package, before, members, manifest_sha)[0]
            before = dry.tree(assembly)
            self.assertTrue(check())
            for change in (lambda: (assembly / 'added').write_text('x'),
                           lambda: (package / 'member').write_text('other\n'),
                           lambda: (assembly / 'manifest.json').write_text('{} ')):
                with self.subTest():
                    change()
                    self.assertFalse(check())
                    for extra in ('added',):
                        if (assembly / extra).exists():
                            (assembly / extra).unlink()
                    (package / 'member').write_text('sealed\n')
                    (assembly / 'manifest.json').write_text('{}')
                    before = dry.tree(assembly)
                    self.assertTrue(check())


class StrictTreeTests(unittest.TestCase):
    """Pre10 F35-04: the assembly tree is taken only as a whole: a directory that cannot be listed raises (pathlib's
    rglob passes over it), and every entry counts, links and directories included."""

    def test_f35_04_every_entry_counts_and_nothing_unreadable_is_absent(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            (assembly / 'package').mkdir()
            (assembly / 'package' / 'member').write_text('sealed\n')
            before = dry.tree(assembly)
            self.assertEqual([e[0] for e in before], ['package', 'package/member'])
            changes = (
                ('an added link', lambda: (assembly / 'link').symlink_to('package/member'),
                 lambda: (assembly / 'link').unlink()),
                ('an added empty directory', lambda: (assembly / 'empty').mkdir(), lambda: (assembly / 'empty').rmdir()),
                ('a directory replaced by a link', lambda: ((assembly / 'package' / 'member').rename(assembly / 'kept'),
                                                             (assembly / 'package').rmdir(),
                                                             (assembly / 'package').symlink_to('elsewhere')),
                 lambda: ((assembly / 'package').unlink(), (assembly / 'package').mkdir(),
                          (assembly / 'kept').rename(assembly / 'package' / 'member'))))
            for name, change, undo in changes:
                with self.subTest(name):
                    change()
                    self.assertNotEqual(dry.tree(assembly), before)
                    undo()
                    self.assertEqual([e[0] for e in dry.tree(assembly)], ['package', 'package/member'])
            link = assembly / 'link'
            link.symlink_to('a')
            first = dry.tree(assembly)
            link.unlink(); link.symlink_to('b')
            self.assertNotEqual(dry.tree(assembly), first)                 # a link retargeted is a change
            link.unlink()
            hidden = assembly / 'package' / 'hidden'
            hidden.mkdir(); (hidden / 'added').write_text('x'); hidden.chmod(0)
            try:
                with self.assertRaises(PermissionError):
                    dry.tree(assembly)
            finally:
                hidden.chmod(0o700)

    def test_listable_but_unsearchable_directory_refuses(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            hidden = assembly / 'unsearchable'
            hidden.mkdir()
            member = hidden / 'member'
            member.write_text('sealed')
            before = dry.tree(assembly)
            self.assertEqual([entry[0] for entry in before], ['unsearchable', 'unsearchable/member'])
            hidden.chmod(0o400)
            try:
                self.assertEqual(os.listdir(hidden), ['member'])
                with self.assertRaises(PermissionError):
                    dry.tree(assembly)
            finally:
                hidden.chmod(0o700)
            self.assertEqual(dry.tree(assembly), before)

    def test_same_size_rewrite_and_mtime_only_change_are_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            member = assembly / 'member'
            member.write_bytes(b'sealed')
            os.utime(member, ns=(1_000_000_000, 1_000_000_000))
            before = dry.tree(assembly)
            original = member.stat()
            member.write_bytes(b'edited')
            rewritten = member.stat()
            self.assertEqual(rewritten.st_size, original.st_size)
            self.assertNotEqual(rewritten.st_mtime_ns, original.st_mtime_ns)
            self.assertNotEqual(dry.tree(assembly), before)
            before = dry.tree(assembly)
            self.assertEqual(dry.tree(assembly), before)
            os.utime(member, ns=(rewritten.st_atime_ns, rewritten.st_mtime_ns + 2_000_000_000))
            self.assertEqual(member.read_bytes(), b'edited')
            self.assertEqual(member.stat().st_size, rewritten.st_size)
            self.assertNotEqual(member.stat().st_mtime_ns, rewritten.st_mtime_ns)
            self.assertNotEqual(dry.tree(assembly), before)

    def test_empty_directory_replaced_by_fifo_is_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            assembly = Path(tmp)
            entry = assembly / 'empty'
            entry.mkdir()
            before = dry.tree(assembly)
            self.assertEqual([item[0] for item in before], ['empty'])
            entry.rmdir()
            os.mkfifo(entry)
            after = dry.tree(assembly)
            self.assertEqual([item[0] for item in after], ['empty'])
            self.assertNotEqual(after, before)
            entry.unlink()
            entry.mkdir()
            self.assertEqual(dry.tree(assembly), before)


class RealPackageTests(unittest.TestCase):
    """Against the real assembled packages (read only), with the current procedure code."""

    def test_real_packages(self):
        assemblies = real_assemblies()
        if not assemblies:
            self.skipTest('no assembled package')
        for assembly in assemblies:
            with self.subTest(assembly.name):
                self.check(assembly)

    def check(self, assembly):
        manifest = json.loads((assembly / 'manifest.json').read_text())
        # Earlier assemblies sealed another entry (composed_fault.py); this precondition set is for the OP-05-only one.
        if manifest.get('sp2_13_procedures') != ['op05'] or not (assembly / 'restart_procedure.py').is_file():
            return
        launcher = load('frozen_launcher_' + assembly.name, assembly / 'operator/launch_startup_view.py')
        genesis = json.loads((assembly / 'package/node/config/genesis.json').read_text())
        shards = {launcher.p9_shard_of(e['address']) for e in genesis}
        missing = sorted({0, 1, 2} - shards)
        before = sorted((str(p), p.stat().st_mtime_ns) for p in assembly.rglob('*') if p.is_file())
        sha, rows = dry.evaluate(assembly, HERE / 'lifecycle')
        by_id = {r['id']: r for r in rows}
        # The probe precondition from the real genesis, judged independently here.
        self.assertEqual(by_id['P09']['status'], dry.FAIL if missing else dry.PASS)
        if missing:
            self.assertEqual(by_id['P09']['evidence']['unprobed'], missing)
        # Packages sealed before every role carried the admitted NativeHistory (aa1c828) cannot be restarted
        # persisted: the derivation refuses exactly that, and passes for packages that carry it.
        roles = tomllib.loads((assembly / 'package/node/config/drwa-startup-record.json').read_text()).get('Roles', [])
        if roles and all(isinstance(role.get('NativeHistory'), dict) for role in roles):
            self.assertEqual(by_id['P03']['status'], dry.PASS, by_id['P03'])
        else:
            self.assertEqual(by_id['P03']['status'], dry.FAIL, by_id['P03'])
            self.assertIn('admitted NativeHistory missing', by_id['P03']['evidence'])
        for pid in ('P01', 'P02', 'P04', 'P05', 'P08', 'P11'):
            self.assertEqual(by_id[pid]['status'], dry.PASS, by_id[pid])
        # Packages sealed with a role set and the derived stop bound (attempt 20 onwards).
        # P12 compares the sealed stop bound itself (8 s before attempt 20: FAIL) with the close path.
        stop = manifest['sp2_13_bounds']['stop_seconds']
        self.assertEqual(by_id['P12']['evidence']['stop_seconds'], stop)
        self.assertEqual(by_id['P12']['status'],
                         dry.PASS if stop >= by_id['P12']['evidence']['close_seconds'] else dry.FAIL)
        if 'sp2_13_op05_roles' in manifest:
            self.assertEqual(by_id['P12']['status'], dry.PASS, by_id['P12'])
            self.assertEqual(by_id['P13']['evidence'], manifest['sp2_13_op05_roles'])
        else:
            self.assertEqual(by_id['P13']['status'], dry.FAIL)
        # Running nodes are needed for these: never a pass before the start.
        for pid in ('P06', 'P07'):
            self.assertEqual(by_id[pid]['status'], dry.LIVE)
        self.assertFalse(dry.render(assembly, sha, rows)[1])
        self.assertEqual(sorted((str(p), p.stat().st_mtime_ns) for p in assembly.rglob('*') if p.is_file()), before)


if __name__ == '__main__':
    unittest.main()
