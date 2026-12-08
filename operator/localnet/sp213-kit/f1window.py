"""Coordinator 7 Dec: our window opens >= 15 min after the end of every F1 SP2-10 D16 window (attempt-*/SEALED.txt),
and (attempt 21) overlaps none of them with a 15 min gap on either side. Attempt 34 (Pre10 F35-04): the F1 evidence
is read through kitlib.f1_windows, which lists every directory strictly (missing, unreadable or malformed: refused);
the c20 copy passed over an attempt-<n> entry that is not a directory. Fail closed: an unreadable SEALED.txt, a
SEALED.txt without a parsable operator_window, or an ADMIT.txt without such a SEALED.txt refuses.
Usage: f1window.py <programme root> <our open unix> <our close unix> after|clear. Exit 0 with lines; 1 refused."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kitlib  # noqa: E402

GAP = 900


def check(root, lo, hi, mode):
    """(ok, lines) for our window [lo, hi] against every sealed F1 D16 window under root."""
    if mode not in ('after', 'clear') or not lo < hi:
        raise SystemExit(__doc__)
    try:
        windows = kitlib.f1_windows(Path(root) / 'evidence/f_lanes/f1-sp210-d16-count-20261207')
    except Exception as error:   # unreadable directory or file, or a malformed record: fail closed
        return False, ['F1 D16 evidence unreadable (%s: %s): refused' % (type(error).__name__, error)]
    ok, lines = True, []
    for name, start, end in windows:
        after = lo - end >= GAP
        good = after if mode == 'after' else after or start - hi >= GAP
        ok = ok and good
        lines.append('%s: F1 D16 window ends %.0f; ours opens %.0f s after its end, closes %.0f s before its start: %s'
                     % (name, end, lo - end, start - hi, 'ok' if good else 'CONFLICT'))
    return ok, lines or ['no F1 D16 attempt']


if __name__ == '__main__':
    if len(sys.argv) != 5:
        raise SystemExit(__doc__)
    ok, lines = check(sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4])
    print('\n'.join(lines))
    sys.exit(0 if ok else 1)
