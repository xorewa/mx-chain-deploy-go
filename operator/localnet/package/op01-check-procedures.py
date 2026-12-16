#!/usr/bin/env python3
"""Reject a procedure archive that differs from the selected reviewed sources."""
import hashlib
import json
from pathlib import Path
import sys


def check(package):
    package = Path(package)
    inventory = package / "p7/op01-procedure-inventory.json"
    selected = json.loads(inventory.read_bytes())
    if selected.get("schema") != "p7-op01-reviewed-procedures-v1":
        raise ValueError("OP01 procedure inventory schema differs")
    members = selected.get("members")
    procedures = package / "p7/procedures"
    if type(members) is not dict or set(members) != {
        "op01-record-common.py", "op01-01a-record.py", "op01-01b-record.py",
        "op01-01c-record.py", "op01-01d-record.py", "op01-breg.py",
        "op01-key-bindings.py"
    } or set(path.name for path in procedures.iterdir()) != set(members):
        raise ValueError("OP01 reviewed procedure members differ")
    for name, digest in members.items():
        path = procedures / name
        if path.is_symlink() or not path.is_file() or len(digest) != 64 or \
                hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError("OP01 reviewed procedure differs: " + name)


if __name__ == "__main__":
    check(sys.argv[1])
