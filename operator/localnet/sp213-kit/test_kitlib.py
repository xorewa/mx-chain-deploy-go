"""Refusing tests of kitlib.py (Pre10 F34-06): every incomplete scan or record refuses or counts as a hit."""
import ast
import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kitlib  # noqa: E402

TCP_HEAD = ('  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode'
            '                                                     ')
TCP6_HEAD = ('  sl  local_address                         remote_address                        st tx_queue rx_queue'
             ' tr tm->when retrnsmt   uid  timeout inode')


def tcp_row(port, state='0A', slot=0):
    return ('  %d: 0100007F:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000  1000        0 12345 1 '
            '0000000000000000 100 0 0 10 0' % (slot, port, state))


def tcp6_row(port, state='0A'):
    return ('   0: %s:%04X %s:0000 %s 00000000:00000000 00:00000000 00000000  1000        0 9 1 '
            '0000000000000000 100 0 0 10 0' % ('0' * 31 + '1', port, '0' * 32, state))


TIME_WAIT = ('  1: 0100007F:1F90 0100007F:9C40 06 00000000:00000000 03:00000F8B 00000000     0        0 0 3 '
             '0000000000000000')

DRY = ('assembly=c22n99 manifest_sha256=' + 'a' * 64 + '\n'
       '[PASS] P01 launcher lists composed\n    {"phases": []}\n'
       '[LIVE] P06 live only\n    live\n'
       'RESULT FAIL (2 preconditions; not passed: P06)\n')

# Rev17 F35-05: one record per method of the exact gating roster (7 tests), as `unittest -v` writes it.
REAL_RECORDS = ''.join('%s (%s.%s) ... ok\n' % (n, c, n) for c, names in kitlib.REAL_TEST_ROSTER.items() for n in names)
REAL_OK = REAL_RECORDS + '\n' + '-' * 70 + '\nRan 7 tests in 0.512s\n\nOK\n'
STOP = 'test_op05_dry_preflight.StopBoundTests'
DERIVATION = 'test_derivation (%s.test_derivation) ... ok\n' % STOP


class ProcessScanTests(unittest.TestCase):
    def proc(self, entries):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__('shutil').rmtree(root))
        for pid, cmdline in entries.items():
            (root / pid).mkdir()
            if cmdline is not None:
                (root / pid / 'cmdline').write_bytes(cmdline)
        return root

    def test_a_complete_command_line_naming_a_needle_is_a_hit(self):
        root = self.proc({'10': b'bash\0build/c22n40/x\0', '11': b'other\0', '12': b''})
        self.assertEqual(kitlib.process_hits([b'build/c22n40'], root), ['10'])

    def test_an_incomplete_command_line_counts_as_running(self):
        root = self.proc({'10': b'node\0-working-directory\0/somewhere'})
        self.assertEqual(kitlib.process_hits([b'build/c22n40'], root), ['10(incomplete)'])
        # An incomplete record that names a needle is a hit as such.
        root = self.proc({'10': b'node\0build/c22n40/x'})
        self.assertEqual(kitlib.process_hits([b'build/c22n40'], root), ['10'])

    def test_an_unreadable_command_line_counts_as_running_unless_the_entry_is_gone(self):
        root = self.proc({'10': None})               # the entry exists, its cmdline cannot be read
        self.assertEqual(kitlib.process_hits([b'x'], root), ['10(unreadable:FileNotFoundError)'])
        real = os.lstat
        def gone(path):
            if str(path).endswith('/10'):
                raise FileNotFoundError(path)
            return real(path)
        with unittest.mock.patch.object(kitlib.os, 'lstat', gone):
            self.assertEqual(kitlib.process_hits([b'x'], root), [])

    def test_own_processes_are_excluded(self):
        root = self.proc({'10': b'build/c22n40\0'})
        self.assertEqual(kitlib.process_hits([b'build/c22n40'], root, me={10}), [])


class ListenerScanTests(unittest.TestCase):
    def test_complete_tables(self):
        tables = {'tcp': '\n'.join([TCP_HEAD, tcp_row(10001), tcp_row(10002, '01'), TIME_WAIT]) + '\n',
                  'tcp6': '\n'.join([TCP6_HEAD, tcp6_row(9999)]) + '\n'}
        self.assertEqual(kitlib.listening({9999, 10001, 10002}, tables), [9999, 10001])
        self.assertEqual(kitlib.listening({1}, {'tcp': TCP_HEAD + '\n'}), [])    # a header-only table is complete

    def test_every_incomplete_table_refuses(self):
        full = '\n'.join([TCP_HEAD, tcp_row(10001)]) + '\n'
        for name, text in (('empty', ''), ('no final newline', full[:-1]), ('truncated row', full[:-30] + '\n'),
                           ('no header', tcp_row(10001) + '\n'), ('row cut after the state', TCP_HEAD + '\n' +
                                                                  tcp_row(10001)[:44] + '\n'),
                           ('short address', TCP_HEAD + '\n' + tcp_row(10001).replace('0100007F', '01007F') + '\n'),
                           ('lower-case hex', TCP_HEAD + '\n' + tcp_row(10001).replace('0A', '0a') + '\n'),
                           # cut before the final newline only: what remains would otherwise still read as complete
                           ('header only, no final newline', TCP_HEAD),
                           ('last token cut', TCP_HEAD + '\n' + tcp_row(10001)[:-1] + '15')):
            with self.subTest(name), self.assertRaises(ValueError):
                kitlib.listening({10001}, {'tcp': text})
        with self.assertRaises(ValueError):     # an IPv4-width address in the tcp6 table
            kitlib.listening({10001}, {'tcp6': TCP6_HEAD + '\n' + tcp_row(10001) + '\n'})

    def test_sealed_ports_refuse_an_unreadable_port(self):
        self.assertEqual(kitlib.sealed_ports({'roles': [{'argv': ['-port', '21100', '-rest-api-interface',
                                                                 '127.0.0.1:10001']}]}), {7950, 9999, 10001, 21100})
        with self.assertRaises(ValueError):
            kitlib.sealed_ports({'roles': [{'argv': ['-rest-api-interface', '127.0.0.1:']}]})


class DryRecordTests(unittest.TestCase):
    def test_a_complete_record(self):
        assembly, sha, status, evidence = kitlib.dry_status(DRY)
        self.assertEqual((assembly, sha, status), ('c22n99', 'a' * 64, {'P01': 'PASS', 'P06': 'LIVE'}))
        self.assertEqual(evidence['P06'], 'live')

    def test_every_incomplete_record_refuses(self):
        for name, text in (('empty', ''), ('no final newline', DRY[:-1]),
                           ('no RESULT line', DRY.rsplit('RESULT', 1)[0]),
                           ('cut inside a row', DRY.split('[LIVE]')[0] + '[LIVE] P06\n'),
                           ('evidence line missing', DRY.replace('    live\n', '')),
                           ('a row twice', DRY.replace('[LIVE] P06 live only', '[PASS] P01 again')),
                           ('no header', DRY.split('\n', 1)[1]),
                           ('unknown status', DRY.replace('[LIVE]', '[SKIP]')),
                           ('header line malformed', DRY.replace('assembly=c22n99 ', 'assembly c22n99 ')),
                           ('evidence line not indented', DRY.replace('    live\n', 'live\n')),
                           ('RESULT cut at its final newline only', DRY.replace('P06)\n', 'P06))')),
                           ('a row twice, the RESULT counting it once',
                            DRY.replace('[LIVE] P06 live only\n    live\n', '[PASS] P01 again\n    again\n').replace(
                                'FAIL (2 preconditions; not passed: P06)', 'PASS (1 preconditions; not passed: none)')),
                           ('a row without its evidence line before RESULT',
                            DRY.replace('RESULT', '[PASS] P07 unpaired\nRESULT')),
                           ('cut before the final newline only',
                            DRY.replace('not passed: P06)', 'not passed: (P06))')[:-1])):
            with self.subTest(name), self.assertRaises(ValueError):
                kitlib.dry_status(text)


class RealTestGateTests(unittest.TestCase):
    def test_only_a_complete_passing_run_with_nothing_skipped_passes(self):
        self.assertTrue(kitlib.real_tests_ok('0\n', REAL_OK))
        for name, exit_text, output in (
                ('non-zero exit', '1\n', REAL_OK), ('no exit recorded', '', REAL_OK),
                ('skipped', '0\n', REAL_OK.replace('OK\n', 'OK (skipped=1)\n')),
                ('a skipped test line', '0\n', REAL_OK.replace('... ok', "... skipped 'no assembly'", 1)),
                ('failed', '0\n', REAL_OK.replace('OK\n', 'FAILED (failures=1)\n')),
                ('no tests ran', '0\n', REAL_OK.replace('Ran 7 tests', 'Ran 0 tests')),
                ('output cut', '0\n', REAL_OK[:-4]), ('empty output', '0\n', ''),
                ('no final newline', '0\n', REAL_OK[:-1])):
            with self.subTest(name):
                self.assertFalse(kitlib.real_tests_ok(exit_text, output))


class F35RecordTests(unittest.TestCase):
    """Pre10 F35-05: the real-package tests count only as one verbose 'ok' record per test of exactly the gating
    classes; the dry RESULT line must be its rows' own verdict; the Git identity and an exit status only when
    verified complete. Pre10 F35-04: the F1 evidence only through a strict listing."""

    def test_f35_05_real_tests_need_one_ok_record_per_test_of_the_gating_classes(self):
        self.assertTrue(kitlib.real_tests_ok('0\n', REAL_OK))
        summary_only = '\n' + '-' * 70 + '\nRan 1 test in 0.512s\n\nOK\n'
        first = 'test_real_sealed_configs (test_role_restart.RealConfigTests.test_real_sealed_configs) ... ok\n'
        for name, exit_text, output in (
                ('summary without records', '0\n', summary_only),
                ('one unnamed test', '0\n', '.\n' + summary_only.replace('\n', '', 1)),
                ('records fewer than ran', '0\n', REAL_OK.replace(first, '')),
                ('records more than ran', '0\n', REAL_OK.replace('Ran 7', 'Ran 6')),
                ('a record twice', '0\n', REAL_OK.replace(first, first * 2).replace('Ran 7', 'Ran 8')),
                ('a gating class missing', '0\n', REAL_OK.replace(first, first.replace(
                    'test_role_restart.RealConfigTests', 'test_op05_dry_preflight.StopBoundTests'))),
                ('a class that does not gate', '0\n', REAL_OK.replace('StopBoundTests', 'OtherTests')),
                ('a record failed', '0\n', REAL_OK.replace('... ok', '... FAIL', 1)),
                ('a record erred', '0\n', REAL_OK.replace('... ok', '... ERROR', 1)),
                ('an expected failure', '0\n', REAL_OK.replace('... ok', '... expected failure', 1)),
                ('a record without its result', '0\n', REAL_OK.replace(' ... ok', '', 1)),
                ('a method name that differs', '0\n', REAL_OK.replace('RealConfigTests.test_real_sealed_configs',
                                                                         'RealConfigTests.test_z')),
                ('an extra line among the records', '0\n', 'ResourceWarning: unclosed\n' + REAL_OK),
                ('separator cut', '0\n', REAL_OK.replace('-' * 70, '-' * 69)),
                ('exit without its newline', '0', REAL_OK), ('exit padded', ' 0\n', REAL_OK),
                ('exit twice', '0\n0\n', REAL_OK),
                ('separator only', '0\n', '\n' + '-' * 70 + '\n'),
                ('a record of another class too', '0\n', REAL_OK.replace('Ran 7', 'Ran 8') .replace(
                    first, first + 'test_e (test_x.Other.test_e) ... ok\n'))):
            with self.subTest(name):
                self.assertFalse(kitlib.real_tests_ok(exit_text, output))
        self.assertTrue(kitlib.real_tests_ok('0\n', first + '\n' + '-' * 70 + '\nRan 1 test in 0.1s\n\nOK\n',
                                             classes=('test_role_restart.RealConfigTests',)))
        self.assertFalse(kitlib.real_tests_ok('0\n', '\n' + '-' * 70 + '\nRan 0 tests in 0.000s\n\nOK\n', classes=()))

    def test_rev17_f35_05_the_exact_method_roster_passes_in_any_order(self):
        self.assertIsNone(kitlib.real_tests_reason('0\n', REAL_OK))
        self.assertTrue(kitlib.real_tests_ok('0\n', REAL_OK))
        backwards = ''.join(reversed(REAL_RECORDS.splitlines(True))) + REAL_OK[len(REAL_RECORDS):]
        self.assertIsNone(kitlib.real_tests_reason('0\n', backwards))
        self.assertEqual(sum(map(len, kitlib.REAL_TEST_ROSTER.values())), 7)
        self.assertEqual(kitlib.REAL_TEST_CLASSES, tuple(kitlib.REAL_TEST_ROSTER))

    def test_rev17_f35_05_a_missing_method_refuses_by_name(self):
        out = REAL_OK.replace(DERIVATION, '').replace('Ran 7', 'Ran 6')
        self.assertEqual(kitlib.real_tests_reason('0\n', out), 'missing test method in %s: test_derivation' % STOP)
        self.assertFalse(kitlib.real_tests_ok('0\n', out))

    def test_rev17_f35_05_an_extra_method_refuses_by_name(self):
        out = REAL_OK.replace(DERIVATION, DERIVATION + DERIVATION.replace('test_derivation', 'test_new')).replace(
            'Ran 7', 'Ran 8')
        self.assertEqual(kitlib.real_tests_reason('0\n', out), 'extra test method in %s: test_new' % STOP)
        self.assertFalse(kitlib.real_tests_ok('0\n', out))

    def test_rev17_f35_05_a_renamed_method_refuses_by_name(self):
        out = REAL_OK.replace(DERIVATION, DERIVATION.replace('test_derivation', 'test_derivation_v2'))
        self.assertEqual(kitlib.real_tests_reason('0\n', out),
                         'renamed test method in %s: test_derivation_v2 reported for test_derivation' % STOP)
        self.assertFalse(kitlib.real_tests_ok('0\n', out))

    def test_each_roster_class_refuses_missing_extra_and_renamed_methods(self):
        self.assertTrue(kitlib.real_tests_ok('0\n', REAL_OK))
        for cls, methods in kitlib.REAL_TEST_ROSTER.items():
            for method in methods:
                record = '%s (%s.%s) ... ok\n' % (method, cls, method)
                self.assertEqual(REAL_OK.count(record), 1)
                other = method + '_additional'
                self.assertNotIn(other, methods)
                new_record = '%s (%s.%s) ... ok\n' % (other, cls, other)
                if len(methods) == 1:
                    missing_reason = 'test classes differ: extra [], missing %s' % [cls]
                else:
                    missing_reason = 'missing test method in %s: %s' % (cls, method)
                cases = (
                    ('missing', REAL_OK.replace(record, '').replace('Ran 7', 'Ran 6'), missing_reason),
                    ('extra', REAL_OK.replace(record, record + new_record).replace('Ran 7', 'Ran 8'),
                     'extra test method in %s: %s' % (cls, other)),
                    ('renamed', REAL_OK.replace(record, new_record),
                     'renamed test method in %s: %s reported for %s' % (cls, other, method)),
                )
                for name, output, reason in cases:
                    with self.subTest(cls=cls, method=method, change=name):
                        self.assertEqual(kitlib.real_tests_reason('0\n', output), reason)
                        self.assertFalse(kitlib.real_tests_ok('0\n', output))

    def test_rev17_f35_05_each_refusal_has_its_own_reason(self):
        reasons = {kitlib.real_tests_reason('0\n', out) for out in (
            REAL_OK.replace(DERIVATION, '').replace('Ran 7', 'Ran 6'),
            REAL_OK.replace(DERIVATION, DERIVATION + DERIVATION.replace('test_derivation', 'test_new')).replace(
                'Ran 7', 'Ran 8'),
            REAL_OK.replace(DERIVATION, DERIVATION.replace('test_derivation', 'test_derivation_v2')),
            REAL_OK.replace('StopBoundTests', 'OtherTests'))}
        self.assertEqual(len(reasons), 4)
        self.assertNotIn(None, reasons)
        # a whole gating class absent, or one that does not gate, refuses as a class difference, not a method one
        gone = ''.join(l for l in REAL_RECORDS.splitlines(True) if STOP not in l)
        self.assertEqual(kitlib.real_tests_reason('0\n', gone + REAL_OK[len(REAL_RECORDS):].replace('Ran 7', 'Ran 4')),
                         "test classes differ: extra [], missing ['%s']" % STOP)
        self.assertEqual(kitlib.real_tests_reason('0\n', REAL_OK.replace('StopBoundTests', 'OtherTests')),
                         "test classes differ: extra ['test_op05_dry_preflight.OtherTests'], missing ['%s']" % STOP)
        # a gating class without a method roster refuses: no class passes on its class name alone
        partial = {c: m for c, m in kitlib.REAL_TEST_ROSTER.items() if c != STOP}
        self.assertEqual(kitlib.real_tests_reason('0\n', REAL_OK, roster=partial),
                         'no method roster for test class %s' % STOP)
        self.assertFalse(kitlib.real_tests_ok('0\n', REAL_OK, roster=partial))

    def test_rev17_f35_05_the_roster_is_the_gated_package_s_own_test_methods(self):
        # The roster is exactly the test methods unittest loads from the package the build runs (its P=).
        here = Path(kitlib.__file__).resolve().parent
        package = [l for l in (here / 'build-composed.sh').read_text().splitlines() if l.startswith('P=')]
        self.assertEqual(len(package), 1)
        self.assertTrue(package[0].endswith('/operator/localnet/package'), package[0])
        package = here.parent / 'package'           # this commit's own package (the kit is operator/localnet/sp213-kit)
        found = {}
        for cls in kitlib.REAL_TEST_CLASSES:
            module, name = cls.split('.')
            tree = ast.parse((package / (module + '.py')).read_text())
            defs = [n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == name]
            self.assertEqual(len(defs), 1, cls)
            self.assertEqual(len(defs[0].bases), 1, cls)
            base = defs[0].bases[0]
            self.assertIsInstance(base, ast.Attribute, cls)
            self.assertEqual(base.attr, 'TestCase', cls)
            self.assertIsInstance(base.value, ast.Name, cls)
            self.assertEqual(base.value.id, 'unittest', cls)
            found[cls] = tuple(sorted(n.name for n in defs[0].body if isinstance(
                n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith('test')))
        self.assertEqual(found, {c: tuple(sorted(m)) for c, m in kitlib.REAL_TEST_ROSTER.items()})

    def test_f35_05_the_dry_result_line_is_its_rows_verdict(self):
        passing = DRY.replace('[LIVE] P06', '[PASS] P06').replace('FAIL (2 preconditions; not passed: P06)',
                                                                   'PASS (2 preconditions; not passed: none)')
        self.assertEqual(kitlib.dry_status(passing)[2], {'P01': 'PASS', 'P06': 'PASS'})
        for name, text in (
                ('PASS over a row not passed', DRY.replace('RESULT FAIL', 'RESULT PASS')),
                ('FAIL with every row passed', passing.replace('RESULT PASS', 'RESULT FAIL')),
                ('another count', DRY.replace('2 preconditions', '3 preconditions')),
                ('another row named', DRY.replace('not passed: P06', 'not passed: P07')),
                ('a row not named', DRY.replace('[PASS] P01', '[FAIL] P01')),
                ('none named over a failed row', DRY.replace('not passed: P06', 'not passed: none')),
                ('another order', DRY.replace('[PASS] P01', '[FAIL] P01').replace('not passed: P06',
                                                                                  'not passed: P06 P01')),
                ('reason not of the form', DRY.replace('(2 preconditions; not passed: P06)', '(P06 live)'))):
            with self.subTest(name), self.assertRaisesRegex(ValueError, 'RESULT|incomplete'):
                kitlib.dry_status(text)

    def test_f35_05_the_git_identity_only_when_verified(self):
        commit, tree = 'c' * 40, 'd' * 40
        good = '%s %s G\n' % (commit, tree)
        self.assertTrue(kitlib.git_identity_ok(0, good, commit))
        for name, rc, out, want in (('failed', 128, good, commit), ('empty', 0, '', commit),
                                    ('another commit', 0, good, 'e' * 40), ('unsigned', 0, good[:-2] + 'N\n', commit),
                                    ('bad signature', 0, good[:-2] + 'B\n', commit),
                                    ('unknown key', 0, good[:-2] + 'U\n', commit),
                                    ('no final newline', 0, good[:-1], commit), ('two lines', 0, good * 2, commit),
                                    ('short hash', 0, good[1:], commit)):
            with self.subTest(name):
                self.assertFalse(kitlib.git_identity_ok(rc, out, want))
        self.assertTrue(kitlib.exit_zero('0\n'))
        for text in ('', '0', ' 0\n', '00\n', '0\n\n', '1\n'):
            with self.subTest(exit=text):
                self.assertFalse(kitlib.exit_zero(text))

    def test_f35_04_the_f1_windows_only_through_a_strict_listing(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: (os.chmod(root, 0o700), __import__('shutil').rmtree(root)))
        base = root / 'evidence/f_lanes/f1-sp210-d16-count-20261207'
        with self.assertRaises(FileNotFoundError):                    # missing: never "no attempt"
            kitlib.f1_windows(base)
        base.mkdir(parents=True)
        self.assertEqual(kitlib.f1_windows(base), [])
        sealed = 'operator_window=2026-12-08T01:35:59+05:30 — 2026-12-08T01:39:44+05:30 IST\n'
        (base / 'attempt-1').mkdir(); (base / 'attempt-1' / 'SEALED.txt').write_text('x=1\n' + sealed)
        (base / 'attempt-2').mkdir()                                  # not sealed, not admitted: not a window
        (base / 'notes').write_text('')
        windows = kitlib.f1_windows(base)
        self.assertEqual([(n, int(e)) for n, _, e in windows], [('attempt-1', 1796674184)])
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            kitlib.main(['f1end', str(base)])
        self.assertEqual(shown.getvalue(), '1796674184\n')
        f1 = __import__('importlib').util.spec_from_file_location('f1window', Path(kitlib.__file__).parent / 'f1window.py')
        f1window = __import__('importlib').util.module_from_spec(f1); f1.loader.exec_module(f1window)
        self.assertEqual(f1window.check(root, 1796674184 + 900, 1796674184 + 1200, 'after')[0], True)
        self.assertEqual(f1window.check(root, 1796674184 + 899, 1796674184 + 1200, 'after')[0], False)
        bad = (
            ('an attempt that is a file', lambda: (base / 'attempt-3').write_text('')),
            ('an attempt that is a link', lambda: (base / 'attempt-3').symlink_to(base / 'attempt-1')),
            ('an attempt name not attempt-<n>', lambda: (base / 'attempt-x').mkdir()),
            ('admitted without a seal', lambda: (base / 'attempt-2' / 'ADMIT.txt').write_text('')),
            ('a seal without its window', lambda: (base / 'attempt-1' / 'SEALED.txt').write_text('x=1\n')),
            ('a window twice', lambda: (base / 'attempt-1' / 'SEALED.txt').write_text(sealed * 2)),
            ('a window without its zone', lambda: (base / 'attempt-1' / 'SEALED.txt').write_text(
                sealed.replace('+05:30', ''))),
            ('a window that ends before it opens', lambda: (base / 'attempt-1' / 'SEALED.txt').write_text(
                'operator_window=2026-12-08T01:39:44+05:30 — 2026-12-08T01:35:59+05:30 IST\n')),
            ('an unreadable attempt', lambda: os.chmod(base / 'attempt-2', 0)),
            ('an unreadable directory', lambda: os.chmod(base, 0)))
        for name, change in bad:
            with self.subTest(name):
                change()
                with self.assertRaises((ValueError, OSError)):
                    kitlib.f1_windows(base)
                ok, lines = f1window.check(root, 1796674184 + 900, 1796674184 + 1200, 'after')
                self.assertEqual((ok, lines[0].startswith('F1 D16 evidence unreadable')), (False, True))
                for p in (base, base / 'attempt-2'):
                    os.chmod(p, 0o700)
                for extra in ('attempt-3', 'attempt-x', 'attempt-2/ADMIT.txt'):
                    p = base / extra
                    if p.is_symlink() or p.is_file():
                        p.unlink()
                    elif p.is_dir():
                        p.rmdir()
                (base / 'attempt-1' / 'SEALED.txt').write_text('x=1\n' + sealed)
                self.assertEqual(len(kitlib.f1_windows(base)), 1)

    def test_f35_kit_scripts_run_the_gating_tests_verbose_and_read_through_the_kit(self):
        here = Path(kitlib.__file__).parent
        build = (here / 'build-composed.sh').read_text()
        runs = [l for l in build.splitlines() if 'python3 -m unittest' in l]
        self.assertEqual(len(runs), 3)          # the calibration, the assembly's run, and the record of its command
        for line in runs:
            args = re.split(r' >|" &&|"$', line.split('python3 -m unittest ', 1)[1])[0].split()
            self.assertEqual((args[0], tuple(args[1:])), ('-v', kitlib.REAL_TEST_CLASSES), line)
        for name in ('build-composed.sh', 'launch.sh', 'seal-composed.tmpl'):
            self.assertNotIn('c20/', (here / name).read_text(), name)
        seal = (here / 'seal-composed.tmpl').read_text()
        for needle in ('kitlib.git_identity_ok(r.returncode, r.stdout, DEPLOY_COMMIT)', 'kitlib.exit_zero(exit_text)',
                       "str(scratch / 'f1window.py')"):
            self.assertIn(needle, seal)
        self.assertNotIn(".strip() == '0'", seal + build)
        # F35-04: the shell reads fail closed: a failing git status, an unreadable assemble command or runner-tests
        # record stops the build; a failed admission record stops the launch.
        for needle in ('|| { echo WORKTREE_UNREADABLE; exit 2; }', '|| { echo ASSEMBLE_COMMAND_UNREADABLE; exit 2; }',
                       '|| { echo RUNNER_TESTS_TAIL_UNREADABLE; exit 2; }', '{ cat $S/runner-tests.part1c &&'):
            self.assertIn(needle, build)
        self.assertNotIn('bash -c "$(cat', build)
        self.assertNotIn('[[ -z "$(git', build)
        self.assertIn('ADMISSION_RECORD_FAILED', (here / 'launch.sh').read_text())

    def test_the_scripts_refuse_without_the_programme_root(self):
        # The kit names no machine path: build-composed.sh and launch.sh take the programme root only from
        # DRWA_PROGRAMME_ROOT, and refuse before any step when it is unset or empty.
        here = Path(kitlib.__file__).resolve().parent
        env = {k: v for k, v in os.environ.items() if k != 'DRWA_PROGRAMME_ROOT'}
        for name, args in (('build-composed.sh', ['34', 'x', '0', 'b', 'after', '1', '1']),
                           ('launch.sh', ['s', '34', 'c22n99', 'after'])):
            self.assertNotRegex((here / name).read_text(), re.compile(r'^cd "/', re.M), name)   # no absolute root
            for value in (None, ''):
                with self.subTest(name=name, value=value):
                    run_env = env if value is None else dict(env, DRWA_PROGRAMME_ROOT=value)
                    r = subprocess.run(['bash', str(here / name)] + args, env=run_env, capture_output=True,
                                       text=True, timeout=30, cwd=tempfile.gettempdir())
                    self.assertEqual((r.returncode, r.stdout), (2, 'PROGRAMME_ROOT_UNSET\n'))


class CommandTests(unittest.TestCase):
    def test_every_command_fails_closed(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__('shutil').rmtree(root))
        (root / 'dry.txt').write_text(DRY[:-1])
        with self.assertRaises(ValueError):
            kitlib.main(['dry', str(root / 'dry.txt')])
        (root / 'dry.txt').write_text(DRY)
        with contextlib.redirect_stdout(io.StringIO()) as shown:
            self.assertEqual(kitlib.main(['dry', str(root / 'dry.txt')]), 0)
        self.assertEqual(json.loads(shown.getvalue())['status'], {'P01': 'PASS', 'P06': 'LIVE'})
        (root / 'exit').write_text('0\n')
        (root / 'out').write_text(REAL_OK.replace('OK\n', 'OK (skipped=1)\n'))
        self.assertEqual(kitlib.main(['realtests', str(root / 'exit'), str(root / 'out')]), 1)
        (root / 'out').write_text(REAL_OK.replace(DERIVATION, '').replace('Ran 7', 'Ran 6'))
        with contextlib.redirect_stderr(io.StringIO()) as said:
            self.assertEqual(kitlib.main(['realtests', str(root / 'exit'), str(root / 'out')]), 1)
        self.assertEqual(said.getvalue(), 'real-package tests refused: missing test method in %s: test_derivation\n'
                         % STOP)
        (root / 'out').write_text(REAL_OK)
        self.assertEqual(kitlib.main(['realtests', str(root / 'exit'), str(root / 'out')]), 0)
        (root / 'manifest.json').write_text('{"roles": [{"argv": ["-port", "21100"]}]}')
        cut = {'tcp': TCP_HEAD + '\n' + tcp_row(10001), 'tcp6': TCP6_HEAD + '\n'}
        real = Path.read_text
        def read(path, *args, **kwargs):
            parts = Path(path).parts
            return cut[parts[-1]] if parts[:3] == ('/', 'proc', 'net') else real(path, *args, **kwargs)
        with unittest.mock.patch.object(kitlib.Path, 'read_text', read), self.assertRaises(ValueError):
            kitlib.main(['listening', str(root / 'manifest.json')])
        with unittest.mock.patch.object(kitlib.os, 'listdir', side_effect=PermissionError(13, 'denied')), \
                self.assertRaises(PermissionError):
            kitlib.main(['processes', 'build/c22n40'])
        for argv in ([], ['processes'], ['dry'], ['unknown', 'x']):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                kitlib.main(argv)


import unittest.mock  # noqa: E402

if __name__ == '__main__':
    unittest.main()
