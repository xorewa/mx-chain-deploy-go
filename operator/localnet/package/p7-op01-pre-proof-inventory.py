#!/usr/bin/env python3
"""The OP01 pre-proof inventory: every file of the assembly as prepare.sh's pre-proof pass left it.

prepare.sh writes it (write) when it stops an OP01 four-step build before the seal. p7-op01-complete.sh verifies it
(verify, against the operator's pin of the inventory) before it adds the signed proof inputs. Every file under the
assembly root must be byte-identical, with no file or link added or removed: the package (every input prepare.sh
pinned and copied in, every tool and binary it built or copied) and everything beside it that the seal or the launch
binds (runner-source with the OP01 signing-bytes codec and p7-runtime.sha256, monitor.sh and monitor.py, the pinned
node source with its launcher scripts and components, sources.json, the archived Deploy, proxy and material sources,
the replay records). Links outside the package are recorded by their target; the package holds none.

Exclusions, each by exact name, with its reason:
- op01-pre-proof-inventory.json: the inventory itself (its digest is the operator's pin);
- entry312-body-selection.json: the unsigned A1 body selection written for the entry-312 proof composer after the
  pre-proof pass; only that composer reads it, never the seal or the launch, and the proofs it leads to are pinned;
Scratch directories exist only while a step runs and are removed by it: .op01-tuple-* and .op01-plan-*
(p7-op01-complete.sh, created only after the verification) and package/.derive-* (prepare.sh's native derivation,
removed before the pre-proof pass ends). None exists when the inventory is written or verified, so one that does is
refused, never skipped (the seal would bind its files)."""
import hashlib
import json
import os
from pathlib import Path
import re
import sys

NAME = "op01-pre-proof-inventory.json"
SCHEMA = "p7-op01-pre-proof-inventory-v2"
EXCLUDED_FILES = (NAME, "entry312-body-selection.json")
SCRATCH = re.compile(r"(?:\.op01-tuple-|\.op01-plan-|package/\.derive-)[A-Za-z0-9_]+")


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def members(assembly):
    assembly = Path(assembly)
    found = {}
    for top, directories, files in os.walk(assembly):
        relative_top = Path(top).relative_to(assembly)
        kept = []
        for name in sorted(directories):
            relative = (relative_top / name).as_posix()
            path = Path(top) / name
            need(not SCRATCH.fullmatch(relative), "OP01 assembly has a scratch directory: " + relative)
            if path.is_symlink():
                need(not relative.startswith("package/"), "OP01 pre-proof package has a symbolic link: " + relative)
                found[relative] = "link:" + os.readlink(path)
                continue
            kept.append(name)
        directories[:] = kept
        for name in sorted(files):
            relative = (relative_top / name).as_posix()
            path = Path(top) / name
            if relative in EXCLUDED_FILES:
                continue
            if path.is_symlink():
                need(not relative.startswith("package/"), "OP01 pre-proof package has a symbolic link: " + relative)
                found[relative] = "link:" + os.readlink(path)
            else:
                need(path.is_file(), "OP01 pre-proof assembly member is not a regular file: " + relative)
                found[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return found


def write(assembly):
    assembly = Path(assembly)
    target = assembly / NAME
    record = {"schema": SCHEMA, "excluded_files": list(EXCLUDED_FILES), "scratch": SCRATCH.pattern,
              "members": members(assembly)}
    with target.open("x") as out:
        json.dump(record, out, indent=2, sort_keys=True)
        out.write("\n")
    return hashlib.sha256(target.read_bytes()).hexdigest()


def verify(assembly, pin):
    assembly = Path(assembly)
    need(type(pin) is str and re.fullmatch(r"[0-9a-f]{64}", pin) is not None,
         "OP01 completion requires the pre-proof inventory pin")
    raw = (assembly / NAME).read_bytes()
    need(hashlib.sha256(raw).hexdigest() == pin, "OP01 pre-proof inventory differs from its pin")
    recorded = json.loads(raw)
    need(recorded.get("schema") == SCHEMA and type(recorded.get("members")) is dict and
         recorded.get("excluded_files") == list(EXCLUDED_FILES) and recorded.get("scratch") == SCRATCH.pattern,
         "OP01 pre-proof inventory is malformed")
    actual = members(assembly)
    changed = sorted(name for name in set(actual) | set(recorded["members"])
                     if actual.get(name) != recorded["members"].get(name))
    need(not changed, "OP01 assembly differs from its pre-proof pass: " + ", ".join(changed[:8]))


def main(argv):
    if len(argv) == 3 and argv[1] == "write":
        print(write(argv[2]))
    elif len(argv) == 4 and argv[1] == "verify":
        verify(argv[2], argv[3])
    else:
        raise SystemExit("usage: p7-op01-pre-proof-inventory.py write ASSEMBLY | verify ASSEMBLY PIN")


if __name__ == "__main__":
    main(sys.argv)
