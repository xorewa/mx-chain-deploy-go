#!/usr/bin/env python3
"""Bind an explicit fresh genesis clock before profile/release generation."""
import json
from pathlib import Path
import re
import sys
import time


def bind(path, selected, now):
    if not re.fullmatch(r"[1-9][0-9]*", selected):
        raise ValueError("selected SP2-18 genesis clock is not decimal")
    epoch=int(selected)
    if epoch <= int(now)+240:
        raise ValueError("selected SP2-18 operator window already expires")
    if not path.is_file() or path.is_symlink():
        raise ValueError("native nodesSetup is not a regular file")
    raw=path.read_bytes()
    original=json.loads(raw)
    if type(original.get("startTime")) is not int:
        raise ValueError("native genesis clock is malformed")
    pattern=rb'("startTime"\s*:\s*)([0-9]+)'
    match=list(re.finditer(pattern,raw))
    if len(match)!=1:
        raise ValueError("native genesis clock has ambiguous encoding")
    changed=raw[:match[0].start(2)]+selected.encode()+raw[match[0].end(2):]
    updated=json.loads(changed)
    if updated!={**original,"startTime":epoch}:
        raise ValueError("native configuration changed beyond genesis clock")
    if raw!=changed:
        path.write_bytes(changed)
    return epoch


if __name__=="__main__":
    try:
        if len(sys.argv)!=3: raise ValueError("expected native nodesSetup and selected clock")
        print(bind(Path(sys.argv[1]),sys.argv[2],time.time()))
    except Exception as error:
        print("SP2-18 selected clock refused: "+str(error),file=sys.stderr)
        sys.exit(1)
