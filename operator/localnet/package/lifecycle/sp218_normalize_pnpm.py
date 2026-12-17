#!/usr/bin/env python3
"""Bind pnpm's install-clock metadata to the selected SDK source commit.

The two fields below are pnpm bookkeeping, not executable module content.
They are included in the existing sealed runtime inventory, so their wall
clock values would otherwise make same-input SP2-18 exports differ.
"""
import datetime
import json
from pathlib import Path
import re
import sys


def normalize(root: Path, commit_seconds: int):
    if type(commit_seconds) is not int or commit_seconds <= 0:
        raise ValueError("selected SDK source clock differs")
    modules = root / "node_modules/.modules.yaml"
    state = root / "node_modules/.pnpm-workspace-state.json"
    if any(p.is_symlink() or not p.is_file() for p in (modules, state)):
        raise ValueError("pnpm metadata source differs")
    original = modules.read_text()
    line = "prunedAt: " + datetime.datetime.fromtimestamp(
        commit_seconds, datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
    updated, count = re.subn(r"^prunedAt: .+$", line, original, flags=re.MULTILINE)
    if count != 1:
        raise ValueError("pnpm prune clock roster differs")
    record = json.loads(state.read_text())
    if type(record.get("lastValidatedTimestamp")) is not int:
        raise ValueError("pnpm validation clock roster differs")
    record["lastValidatedTimestamp"] = commit_seconds * 1000
    modules.write_text(updated)
    state.write_text(json.dumps(record, indent=2) + "\n")


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3:
            raise ValueError("pnpm normalization operands missing")
        normalize(Path(sys.argv[1]), int(sys.argv[2]))
    except (OSError, ValueError, TypeError) as error:
        print("SP2-18 pnpm metadata refused: " + str(error), file=sys.stderr)
        sys.exit(1)
