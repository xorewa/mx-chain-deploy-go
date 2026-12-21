#!/usr/bin/env python3
"""Copy the existing OP01 run template with bounded timing; no execution."""
from pathlib import Path
import shutil
import sys

REPLACEMENTS = {
    'rehearsal': {'RUN_INNER.sh': ('/usr/bin/timeout 900 ', '/usr/bin/timeout 3900 '),
                  'ORCHESTRATE_REHEARSAL.py': ('deadline = time.monotonic() + 930',
                                               'deadline = time.monotonic() + 4200')},
    'execution': {'RUN_INNER.sh': ('/usr/bin/timeout 1800 ', '/usr/bin/timeout 3900 '),
                  'ORCHESTRATE_R9.py': ('deadline = time.monotonic() + 2100',
                                        'deadline = time.monotonic() + 4200')},
}


def bind(mode, source, target):
    assert mode in REPLACEMENTS and source.is_dir() and not target.exists()
    for name, (old, new) in REPLACEMENTS[mode].items():
        text = (source / name).read_text()
        assert text.count(old) == 1 and new not in text, name + ' baseline drift'
    shutil.copytree(source, target)
    for name, (old, new) in REPLACEMENTS[mode].items():
        path = target / name
        path.write_text(path.read_text().replace(old, new))
    return target


if __name__ == '__main__':
    if len(sys.argv) != 4:
        raise SystemExit('usage: op01-bind-run-timing.py rehearsal|execution SOURCE_TEMPLATE NEW_TARGET')
    bind(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
