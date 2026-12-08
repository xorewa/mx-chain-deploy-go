"""Attempt 34 kit (Pre10 F34-06): every scan and every record the kit reads is taken only when complete; anything
else raises ValueError (or counts as a hit), never a shorter or empty result. Used by launch.sh, build-composed.sh
and seal-composed.tmpl; tested by test_kitlib.py.

  kitlib.py processes NEEDLE...        pids whose command line names a needle, or cannot be shown not to
  kitlib.py listening MANIFEST         sealed localnet ports with a TCP listener
  kitlib.py dry FILE                   the dry preflight statuses as JSON (complete record only)
  kitlib.py realtests EXITFILE OUTFILE exit 0 only when the real-package tests passed, none skipped
  kitlib.py f1end DIRECTORY            the latest end of a sealed F1 SP2-10 D16 operator window (0: none sealed)
Pre10 F35-05: the dry record's RESULT line must agree with its rows; the real-package tests count only with one
verbose record per test, each 'ok', of exactly the gating classes; the Git identity only when verified; an exit
status only as the complete record '0\n'.
"""
import datetime
import json
import os
import re
import stat
import sys
from pathlib import Path

# The real-package tests that gate the seal (build-composed.sh runs exactly these classes, verbose) and, per class,
# the exact test methods it must report (Rev17 F35-05; test_kitlib checks this roster against the test sources of the
# package at the commit).
REAL_TEST_ROSTER = {
    'test_role_restart.RealConfigTests': ('test_real_sealed_configs',),
    'test_op05_dry_preflight.StopBoundTests': ('test_derivation', 'test_p12_refuses_a_stop_bound_below_the_close_path',
                                               'test_sealed_stop_bound_covers_every_real_package'),
    'test_composed_dry_preflight.RealPackageTests': ('test_real_composed_packages',),
    'test_composed_dry_preflight.ConsensusGroupTests': ('test_every_validator_in_every_consensus_group',
                                                        'test_real_main_configs'),
}
REAL_TEST_CLASSES = tuple(REAL_TEST_ROSTER)
F1_WINDOW = re.compile(r'^operator_window=(\S+) — (\S+) IST$', re.M)

NET_TOKENS = {'tcp': (12, 17), 'tcp6': (12, 17)}


def process_hits(needles, proc_root=Path('/proc'), me=()):
    """Every process whose complete command line (NUL-terminated) names a needle, and every process whose command
    line is unreadable or incomplete, unless its /proc entry is gone (ENOENT): such a process cannot be shown not
    to name one. A listing that fails raises."""
    hits = []
    for entry in os.listdir(proc_root):
        if not entry.isdigit() or int(entry) in me:
            continue
        try:
            raw = (Path(proc_root) / entry / 'cmdline').read_bytes()
        except OSError as error:
            try:
                os.lstat(Path(proc_root) / entry)
            except FileNotFoundError:
                continue
            hits.append('%s(unreadable:%s)' % (entry, type(error).__name__))
            continue
        if any(n in raw for n in needles):
            hits.append(entry)
        elif raw and not raw.endswith(b'\0'):
            hits.append('%s(incomplete)' % entry)
    return hits


def net_rows(name, text):
    """One complete /proc/net/tcp or tcp6 table: newline-terminated, its header, then rows of the kernel's form
    (slot, local and remote address:port of the family's width, state, 12 or 17 tokens)."""
    width = 32 if name.endswith('6') else 8
    if not text.endswith('\n'):
        raise ValueError('socket table incomplete: ' + name)
    lines = text[:-1].split('\n')
    if lines[0].split()[:2] != ['sl', 'local_address']:
        raise ValueError('socket table header differs: ' + name)
    rows = []
    for line in lines[1:]:
        f = line.split()
        if len(f) not in NET_TOKENS[name] or not re.fullmatch(r'[0-9]+:', f[0]) or \
                not all(re.fullmatch('[0-9A-F]{%d}:[0-9A-F]{4}' % width, x) for x in f[1:3]) or \
                not re.fullmatch('[0-9A-F]{2}', f[3]):
            raise ValueError('socket row incomplete: ' + name)
        rows.append(f)
    return rows


def sealed_ports(manifest):
    ports = {7950, 9999, 10001}
    for role in manifest['roles']:
        argv = role['argv']
        for flag in ('-port', '-rest-api-interface'):
            if flag in argv:
                value = argv[argv.index(flag) + 1].rsplit(':', 1)[-1]
                if not re.fullmatch('[0-9]{1,5}', value):
                    raise ValueError('sealed port unreadable: %r' % value)
                ports.add(int(value))
    return ports


def listening(ports, tables):
    """Sealed ports with a TCP listener (state 0A) in complete socket tables {name: text}."""
    hits = set()
    for name, text in tables.items():
        for f in net_rows(name, text):
            port = int(f[1].rsplit(':', 1)[1], 16)
            if f[3] == '0A' and port in ports:
                hits.add(port)
    return sorted(hits)


def dry_status(text):
    """The statuses of one complete composed dry preflight record: its header line, then '[STATUS] Pnn name' each
    followed by its evidence line, each Pnn once, and the final RESULT line, newline-terminated. Returns
    (assembly, manifest_sha256, {Pnn: STATUS}, {Pnn: evidence})."""
    if not text.endswith('\n'):
        raise ValueError('dry preflight record incomplete')
    lines = text[:-1].split('\n')
    head = re.fullmatch(r'assembly=(\S+) manifest_sha256=([0-9a-f]{64})', lines[0])
    result = re.fullmatch(r'RESULT (PASS|FAIL) \(([0-9]+) preconditions; not passed: (.+)\)', lines[-1])
    if head is None or len(lines) < 3 or result is None:
        raise ValueError('dry preflight record incomplete')
    body, status, evidence = lines[1:-1], {}, {}
    if len(body) % 2:
        raise ValueError('dry preflight record incomplete')
    for row, ev in zip(body[0::2], body[1::2]):
        m = re.fullmatch(r'\[(PASS|FAIL|LIVE)\] (P[0-9]{2}) .+', row)
        if m is None or not ev.startswith('    ') or m[2] in status:
            raise ValueError('dry preflight row incomplete: %r' % row)
        status[m[2]], evidence[m[2]] = m[1], ev.strip()
    # The RESULT line is the rows' own verdict (op05_dry_preflight.render): their count, the rows not passed in
    # order, and PASS only when there is none. A RESULT that disagrees with its rows is not a record of them.
    failed = [p for p, s in status.items() if s != 'PASS']
    if int(result[2]) != len(status) or result[3] != (' '.join(failed) or 'none') or \
            (result[1] == 'PASS') != (not failed):
        raise ValueError('dry preflight RESULT line disagrees with its rows: %r' % lines[-1])
    return head[1], head[2], status, evidence


def exit_zero(text):
    """A recorded exit status (echo $? > FILE) is success only as the complete record '0\\n'."""
    return text == '0\n'


def real_tests_reason(exit_text, output, classes=REAL_TEST_CLASSES, roster=REAL_TEST_ROSTER):
    """None when the real-package unittest run (verbose) passed, else the named reason it did not. A pass: exit 0, and
    the complete output is exactly one record 'name (module.Class.name) ... ok' per test, each test once, the classes
    of the records exactly `classes`, the methods of each class exactly its roster entry (Rev17 F35-05: a missing, an
    extra and a renamed method each refuse with their own reason), then the separator, 'Ran N tests in Ts' with N the
    number of records (N > 0), and 'OK'. Anything else (a summary without its records, a skipped, failed or erroring
    test, any other line) is not a pass."""
    if not exit_zero(exit_text):
        return 'exit status not the complete record 0'
    if not output.endswith('\n'):
        return 'output incomplete: no final newline'
    lines = output[:-1].split('\n')
    if len(lines) < 5:
        return 'output shorter than its summary'
    records, tail = lines[:-5], lines[-5:]
    ran = re.fullmatch(r'Ran ([0-9]+) tests? in [0-9]+\.[0-9]+s', tail[2])
    if tail[0] != '' or tail[1] != '-' * 70 or ran is None or tail[3] != '' or tail[4] != 'OK':
        return 'summary not the complete OK summary'
    ids = []
    for line in records:
        m = re.fullmatch(r'(test\w*) \(((\w+)\.(\w+))\.\1\) \.\.\. ok', line)
        if m is None:
            return 'not a passing test record: %r' % line[:120]
        ids.append((m[2], m[1]))
    if not int(ran[1]) == len(ids) > 0:
        return 'Ran %s does not count the %d test records' % (ran[1], len(ids))
    if len(set(ids)) != len(ids):
        return 'a test record twice'
    seen_classes, want_classes = {c for c, _ in ids}, set(classes)
    if seen_classes != want_classes:
        return 'test classes differ: extra %s, missing %s' % (sorted(seen_classes - want_classes),
                                                              sorted(want_classes - seen_classes))
    for cls in sorted(want_classes):
        if cls not in roster:
            return 'no method roster for test class %s' % cls
        seen, want = {n for c, n in ids if c == cls}, set(roster[cls])
        missing, extra = sorted(want - seen), sorted(seen - want)
        if missing and extra:
            return 'renamed test method in %s: %s reported for %s' % (cls, ', '.join(extra), ', '.join(missing))
        if missing:
            return 'missing test method in %s: %s' % (cls, ', '.join(missing))
        if extra:
            return 'extra test method in %s: %s' % (cls, ', '.join(extra))
    return None


def real_tests_ok(exit_text, output, classes=REAL_TEST_CLASSES, roster=REAL_TEST_ROSTER):
    """The real-package tests passed with exactly the expected classes and methods (real_tests_reason is None)."""
    return real_tests_reason(exit_text, output, classes, roster) is None


def git_identity_ok(returncode, stdout, commit):
    """`git show -s --format='%H %T %G?' HEAD` of the deploy worktree: exit 0, exactly one complete line, HEAD the
    sealed deploy commit and a good signature (G). Empty, failed or other output is never the identity."""
    m = re.fullmatch(r'([0-9a-f]{40}) ([0-9a-f]{40}) (\S)\n', stdout)
    return returncode == 0 and m is not None and m[1] == commit and m[3] == 'G'


def f1_windows(base):
    """Every sealed F1 SP2-10 D16 attempt under `base`: [(name, start unix, end unix)]. The directory is listed
    with os.listdir (missing or unreadable: raises; pathlib's glob would pass over it silently); an attempt-* entry
    that is not attempt-<n>, or not a directory by its own lstat, a SEALED.txt without exactly one operator_window of
    two zone-aware times in order, or an ADMIT.txt without a SEALED.txt raises ValueError."""
    out = []
    for name in sorted(os.listdir(base)):
        if not name.startswith('attempt-'):
            continue
        d = Path(base, name)
        if not re.fullmatch(r'attempt-[0-9]+', name) or not stat.S_ISDIR(os.lstat(d).st_mode):
            raise ValueError('F1 D16 entry is not an attempt directory: %s' % name)
        entries = set(os.listdir(d))
        if 'SEALED.txt' not in entries:
            if 'ADMIT.txt' in entries:
                raise ValueError('%s: ADMIT.txt without SEALED.txt' % name)
            continue
        found = F1_WINDOW.findall((d / 'SEALED.txt').read_text())
        if len(found) != 1:
            raise ValueError('%s: operator_window unreadable' % name)
        start, end = (datetime.datetime.fromisoformat(v) for v in found[0])
        if start.tzinfo is None or end.tzinfo is None or start >= end:
            raise ValueError('%s: operator_window unreadable' % name)
        out.append((name, start.timestamp(), end.timestamp()))
    return out


def main(argv):
    if argv[:1] == ['processes'] and len(argv) > 1:
        hits = process_hits([os.fsencode(a) for a in argv[1:]], me={os.getpid(), os.getppid()})
        print(' '.join(hits))
    elif argv[:1] == ['listening'] and len(argv) == 2:
        ports = sealed_ports(json.loads(Path(argv[1]).read_text()))
        print(' '.join(map(str, listening(ports, {n: Path('/proc/net', n).read_text() for n in NET_TOKENS}))))
    elif argv[:1] == ['dry'] and len(argv) == 2:
        assembly, sha, status, evidence = dry_status(Path(argv[1]).read_text())
        print(json.dumps({'assembly': assembly, 'manifest_sha256': sha, 'status': status, 'evidence': evidence}))
    elif argv[:1] == ['realtests'] and len(argv) == 3:
        reason = real_tests_reason(Path(argv[1]).read_text(), Path(argv[2]).read_text())
        if reason is not None:
            print('real-package tests refused: ' + reason, file=sys.stderr)
        return 0 if reason is None else 1
    elif argv[:1] == ['f1end'] and len(argv) == 2:
        print(max([0] + [int(end) for _, _, end in f1_windows(argv[1])]))
    else:
        raise SystemExit(__doc__)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
