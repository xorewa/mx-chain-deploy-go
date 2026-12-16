#!/usr/bin/env python3
"""Use the admitted SP2-13 OP-05 primitive with a sealed DRWA lifecycle runtime.

This entry does not launch a localnet, submit a transaction, or admit an SQ case.
It is called only inside a separately admitted, already running loopback session.
"""
import json
from pathlib import Path
import sys

import uq08_restart_procedure as rp


def main(argv):
    if len(argv) != 4 or argv[0] not in ('op05', 'exit'):
        raise SystemExit('usage: uq08_entry.py op05|exit ASSEMBLY MANIFEST_SHA256 EVIDENCE')
    assembly = Path(argv[1]).resolve(strict=True)
    manifest_path = assembly / 'manifest.json'
    if rp.digest(manifest_path) != argv[2]:
        raise SystemExit('manifest digest differs')
    manifest = json.loads(manifest_path.read_text())
    interface = manifest.get('uq08_interface')
    part = interface.get('op05_part') if isinstance(interface, dict) else None
    expected = {'1': [[0, 'observer'], [0, 'validator'], [1, 'observer'], [1, 'validator']],
                '2': [[2, 'observer'], [2, 'validator'], ['metachain', 'observer'],
                      ['metachain', 'validator']]}
    if part not in expected or interface != {
            'scope': 'preactivation', 'ceb': 'missing-authenticated-input', 'op05_part': part}:
        raise SystemExit('UQ-08 preactivation selection differs')
    if manifest.get('sp2_13_op05_roles') != expected[part]:
        raise SystemExit('UQ-08 OP-05 role selection differs')
    if 'ordinary_runtime_sha256' in manifest or 'lifecycle_runtime_sha256' not in manifest:
        raise SystemExit('UQ-08 lifecycle runtime selection differs')
    return rp.main(argv, runtime_kind='lifecycle')


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
