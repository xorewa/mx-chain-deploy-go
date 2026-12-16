#!/usr/bin/env python3
"""Install only pinned, regular P7 procedure members into a fresh package."""
import hashlib
from pathlib import Path
import re
import sys
import tarfile


def install(archive, expected_sha, package):
    raw = Path(archive).read_bytes()
    if not re.fullmatch(r"[0-9a-f]{64}", expected_sha) or hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("P7 procedure archive differs from pin")
    target = Path(package) / "p7/procedures"
    if target.exists():
        raise ValueError("P7 procedure destination already exists")
    target.mkdir(parents=True)
    with tarfile.open(archive, "r:") as source:
        names = set()
        for item in source:
            if not item.isfile() or not re.fullmatch(r"[a-z0-9-]+\.py", item.name) or item.name in names:
                raise ValueError("P7 procedure member is not a unique regular Python file")
            names.add(item.name)
            data = source.extractfile(item).read()
            (target / item.name).write_bytes(data)
        if not names:
            raise ValueError("P7 procedure archive is empty")


if __name__ == "__main__":
    install(sys.argv[1], sys.argv[2], sys.argv[3])
