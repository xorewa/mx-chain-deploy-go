"""Guard mutants of the kit (Pre10 F34-06, F35-04/05): each applied to a copy of its file (kitlib.py unless named:
f1window.py, build-composed.sh, launch.sh, seal-composed.tmpl) in DIR next to a copy of test_kitlib.py, test_kitlib
run, reverse edit. Usage: kitmut.py DIR (DIR holds copies of every kit file)."""
import os
import subprocess
import sys
from pathlib import Path

DIR = Path(sys.argv[1])
K = DIR / 'kitlib.py'
M = [
    ('processes: incomplete command line not a hit', "        elif raw and not raw.endswith(b'\\0'):\n            hits.append('%s(incomplete)' % entry)\n", ""),
    ('processes: unreadable command line skipped', "            hits.append('%s(unreadable:%s)' % (entry, type(error).__name__))\n", ""),
    ('processes: unreadable taken as gone', "                os.lstat(Path(proc_root) / entry)\n", "                raise FileNotFoundError(entry)\n"),
    ('processes: own processes not excluded', "if not entry.isdigit() or int(entry) in me:", "if not entry.isdigit():"),
    ('socket table: no newline required', "    if not text.endswith('\\n'):\n        raise ValueError('socket table incomplete: ' + name)\n", ""),
    ('socket table: header not checked', "    if lines[0].split()[:2] != ['sl', 'local_address']:\n        raise", "    if False:\n        raise"),
    ('socket row: form not checked', "            raise ValueError('socket row incomplete: ' + name)\n", "            pass\n"),
    ('socket row: token count not checked', "        if len(f) not in NET_TOKENS[name] or ", "        if len(f) < 4 or "),
    ('socket row: address width not checked', "'[0-9A-F]{%d}:[0-9A-F]{4}' % width", "'[0-9A-Fa-f]+:[0-9A-F]{4}'"),
    ('listening: any state', "            if f[3] == '0A' and port in ports:", "            if port in ports:"),
    ('sealed port unreadable skipped', "                    raise ValueError('sealed port unreadable: %r' % value)", "                    continue"),
    ('dry: no newline required', "    if not text.endswith('\\n'):\n        raise ValueError('dry preflight record incomplete')\n", ""),
    ('dry: RESULT line not required', "    if head is None or len(lines) < 3 or result is None:", "    if head is None or len(lines) < 3:"),
    ('dry: header not required', "    if head is None or len(lines) < 3", "    if len(lines) < 3"),
    ('dry: evidence line not required', " or not ev.startswith('    ')", ""),
    ('dry: a row twice accepted', " or m[2] in status:", ":"),
    ('dry: unknown status accepted', "r'\\[(PASS|FAIL|LIVE)\\] (P[0-9]{2}) .+'", "r'\\[([A-Z]+)\\] (P[0-9]{2}) .+'"),
    ('dry: odd body accepted', "    if len(body) % 2:\n        raise", "    if False:\n        raise"),
    ('realtests: exit not checked', "    if not exit_zero(exit_text):\n        return 'exit status", "    if False:\n        return 'exit status"),
    ('realtests: any record result accepted', r"\) \.\.\. ok', line)", r"\) \.\.\. .*', line)"),
    ('realtests: no test ran accepted', "    if not int(ran[1]) == len(ids) > 0:", "    if not int(ran[1]) == len(ids):"),
    ('realtests: OK not required', "or tail[4] != 'OK':", ":"),
    ('realtests: cut output accepted', "    if not output.endswith('\\n'):\n        return 'output incomplete: no final newline'\n    lines = output[:-1].split('\\n')", "    lines = output.rstrip('\\n').split('\\n')"),
    ('command: realtests always passes', "        return 0 if reason is None else 1", "        return 0"),
    ('F35 realtests: record count not matched', "    if not int(ran[1]) == len(ids) > 0:", "    if not len(ids) > 0:"),
    ('F35 realtests: a record twice accepted', "    if len(set(ids)) != len(ids):\n        return", "    if False:\n        return"),
    ('F35 realtests: gating classes not all required', "    if seen_classes != want_classes:\n        return 'test classes", "    if seen_classes - want_classes:\n        return 'test classes"),
    ('F35 realtests: method name not matched', r"\.\1\) \.\.\. ok'", r"\.\w+\) \.\.\. ok'"),
    ('F35 realtests: separator not checked', "or tail[1] != '-' * 70 or", "or"),
    ('F35 realtests: a short output indexed', "    if len(lines) < 5:\n        return 'output shorter than its summary'\n", ""),
    ('F35 realtests: a class that does not gate accepted', "    if seen_classes != want_classes:\n        return 'test classes", "    if want_classes - seen_classes:\n        return 'test classes"),
    # ---- Rev17 F35-05: the exact method roster per gating class ----
    ('Rev17 roster: a missing method accepted', "        if missing:\n            return 'missing", "        if False:\n            return 'missing"),
    ('Rev17 roster: an extra method accepted', "        if extra:\n            return 'extra", "        if False:\n            return 'extra"),
    ('Rev17 roster: a renamed method accepted', "        if missing and extra:\n            return 'renamed", "        if False:\n            return 'renamed"),
    ('Rev17 roster: a renamed method called missing', "        if missing and extra:\n", "        if False:\n"),
    ('Rev17 roster: a class without a roster accepted', "            return 'no method roster for test class %s' % cls", "            continue"),
    ('Rev17 roster: methods of one class only', "    for cls in sorted(want_classes):", "    for cls in sorted(want_classes)[:1]:"),
    ('Rev17 roster: a method set taken as its roster', "seen, want = {n for c, n in ids if c == cls}, set(roster[cls])", "seen = want = {n for c, n in ids if c == cls}"),
    ('Rev17 roster: a method of another class counted', "seen, want = {n for c, n in ids if c == cls}, set(roster[cls])", "seen, want = {n for c, n in ids}, set(roster[cls])"),
    ('Rev17 roster: a method dropped from the roster', "'test_p12_refuses_a_stop_bound_below_the_close_path',\n", "\n"),
    ('Rev17 roster: a method added to the roster', "    'test_role_restart.RealConfigTests': ('test_real_sealed_configs',),", "    'test_role_restart.RealConfigTests': ('test_real_sealed_configs', 'test_more'),"),
    ('Rev17 roster: real_tests_ok passes any reason', "    return real_tests_reason(exit_text, output, classes, roster) is None", "    return True"),
    ('Rev17 roster: the command reason not shown', "            print('real-package tests refused: ' + reason, file=sys.stderr)", "            pass"),
    ('command: dry record not parsed strictly', "        assembly, sha, status, evidence = dry_status(Path(argv[1]).read_text())", "        assembly, sha, status, evidence = dry_status(Path(argv[1]).read_text().rstrip('\\n') + '\\n')"),
    # ---- Pre10 F35-05 / F35-04 guards ----
    ('F35 exit status: padded record accepted', "    return text == '0\\n'", "    return text.strip() == '0'"),
    ('F35 dry: RESULT count not checked', "    if int(result[2]) != len(status) or ", "    if "),
    ('F35 dry: RESULT rows not checked', "result[3] != (' '.join(failed) or 'none') or \\", "False or \\"),
    ('F35 dry: RESULT verdict not checked', "            (result[1] == 'PASS') != (not failed):", "            False:"),
    ('F35 git: exit status not checked', "    return returncode == 0 and m is not None", "    return m is not None"),
    ('F35 git: another commit accepted', " and m[1] == commit and m[3] == 'G'", " and m[3] == 'G'"),
    ('F35 git: any signature accepted', " and m[1] == commit and m[3] == 'G'", " and m[1] == commit"),
    ('F35 git: no newline required', r"([0-9a-f]{40}) (\S)\n'", r"([0-9a-f]{40}) (\S)\n?'"),
    ('F35 git: empty output accepted', "    return returncode == 0 and m is not None and", "    return returncode == 0 and (m is None or"),
    ('F35 f1: attempt name not checked', "        if not re.fullmatch(r'attempt-[0-9]+', name) or not", "        if not"),
    ('F35 f1: a link taken as an attempt', "not stat.S_ISDIR(os.lstat(d).st_mode)", "not d.is_dir()"),
    ('F35 f1: admitted without a seal accepted', "            if 'ADMIT.txt' in entries:\n                raise", "            if False:\n                raise"),
    ('F35 f1: a window twice accepted', "        if len(found) != 1:\n            raise ValueError('%s: operator_window unreadable' % name)", "        if not found:\n            raise ValueError('%s: operator_window unreadable' % name)"),
    ('F35 f1: a naive window accepted', "        if start.tzinfo is None or end.tzinfo is None or start >= end:", "        if start >= end:"),
    ('F35 f1: a reversed window accepted', "end.tzinfo is None or start >= end:", "end.tzinfo is None:"),
    ('F35 f1: a missing directory taken as none', "    for name in sorted(os.listdir(base)):", "    for name in sorted(os.listdir(base) if os.path.isdir(base) else []):"),
    ('F35 f1end: no window read', "        print(max([0] + [int(end) for _, _, end in f1_windows(argv[1])]))", "        print(0)"),
    ('F35 f1window: unreadable taken as clear', "        return False, ['F1 D16 evidence unreadable", "        return True, ['F1 D16 evidence unreadable", 'f1window.py'),
    ('F35 f1window: gap not required', "        after = lo - end >= GAP", "        after = lo - end >= 0", 'f1window.py'),
    ('F35 build: calibration tests not verbose', "python3 -m unittest -v test_role_restart.RealConfigTests test_op05_dry_preflight.StopBoundTests test_composed_dry_preflight.RealPackageTests test_composed_dry_preflight.ConsensusGroupTests > $S/cal/", "python3 -m unittest test_role_restart.RealConfigTests test_op05_dry_preflight.StopBoundTests test_composed_dry_preflight.RealPackageTests test_composed_dry_preflight.ConsensusGroupTests > $S/cal/", 'build-composed.sh'),
    ('F35 build: the c20 F1 reader', "python3 -I -B $S/f1window.py", "python3 -I -B $S/../c20/f1window.py", 'build-composed.sh'),
    ('F35 launch: the c20 F1 reader', "build/sp213-kit/c34/f1window.py", "build/sp213-kit/c20/f1window.py", 'launch.sh'),
    ('F35 seal: git identity unconditional', "kitlib.git_identity_ok(r.returncode, r.stdout, DEPLOY_COMMIT)", "True", 'seal-composed.tmpl'),
    ('F35 seal: assemble exit stripped', "note('assemble.sh exit', kitlib.exit_zero(exit_text)", "note('assemble.sh exit', exit_text.strip() == '0'", 'seal-composed.tmpl'),
    ('F35 seal: the c20 F1 reader', "str(scratch / 'f1window.py')", "str(scratch.parent / 'c20/f1window.py')", 'seal-composed.tmpl'),
    ('F35 build: git status failure taken as clean', "dirty=$(git -C build/claude-sp213-composed-20261207 status --porcelain) || { echo WORKTREE_UNREADABLE; exit 2; }\n[[ -z \"$dirty\" ]]", "[[ -z \"$(git -C build/claude-sp213-composed-20261207 status --porcelain)\" ]]", 'build-composed.sh'),
    ('F35 build: unreadable assemble command run', "  command=$(cat $S/assemble.command) && [[ -n \"$command\" ]] || { echo ASSEMBLE_COMMAND_UNREADABLE; exit 2; }\n  bash -c \"$command\"", "  bash -c \"$(cat $S/assemble.command)\"", 'build-composed.sh'),
    ('F35 build: runner-tests record failure ignored', "    } > $S/runner-tests.tail || { echo RUNNER_TESTS_TAIL_UNREADABLE; exit 2; }", "    } > $S/runner-tests.tail", 'build-composed.sh'),
    ('F35 launch: admission record failure ignored', " || { echo \"$(stamp) ADMISSION_RECORD_FAILED\" | tee -a \"$EV/admission.status\"; exit 4; }", "", 'launch.sh'),
]
M = [m if len(m) == 4 else m + ('kitlib.py',) for m in M]
if os.environ.get('PRECHECK'):
    for name, a, b, f in M:
        text = (DIR / f).read_text()
        print('%-50s %s' % (name, 'ok' if text.count(a) == 1 else 'COUNT %d' % text.count(a)))
    sys.exit(0)
env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
# The unmutated copies pass first, or no mutant result means anything (DIR is the kit directory or a copy beside
# it: the roster test reads the package beside the kit, operator/localnet/package).
base = subprocess.run([sys.executable, '-m', 'unittest', 'test_kitlib'], cwd=DIR, env=env, capture_output=True, text=True,
                      timeout=120)
assert base.returncode == 0, base.stderr[-2000:]
print('baseline: unmutated kit tests pass', flush=True)
for i, (name, a, b, f) in enumerate(M):
    K = DIR / f
    text = K.read_text()
    assert text.count(a) == 1, (name, text.count(a))
    K.write_text(text.replace(a, b))
    try:
        r = subprocess.run([sys.executable, '-m', 'unittest', 'test_kitlib'], cwd=DIR, env=env, capture_output=True,
                           text=True, timeout=120)
    finally:
        K.write_text(text)       # reverse edit
    print('%2d %-50s %s' % (i, name, 'KILLED' if r.returncode != 0 else 'SURVIVED'), flush=True)
