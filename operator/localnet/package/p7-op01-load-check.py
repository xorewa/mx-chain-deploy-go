#!/usr/bin/env python3
"""Assembly-time acceptance of a sealed OP01 four-step package by the launch-time load itself.

prepare.sh runs this after the seal: the sealed runner's load_selected, the same check the launch runs before
anything is read or signed, must accept the exact package. A package the launch would refuse then fails assembly
instead of the launch window (entry 316 class: launch refuses what assembly accepted). Offline: it reads the
assembly only; no F5 material, key, listener or network."""
import hashlib
import importlib.util
from pathlib import Path
import sys

sys.dont_write_bytecode = True


def main(argv):
    if len(argv) != 2:
        raise SystemExit("usage: p7-op01-load-check.py ASSEMBLY")
    assembly = Path(argv[1]).resolve(strict=True)
    expected = hashlib.sha256((assembly / "manifest.json").read_bytes()).hexdigest()
    spec = importlib.util.spec_from_file_location("p7_op01_sealed_runner", assembly / "package/p7/op01-runner.py")
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    _, _, plan = runner.load_selected(assembly, expected)
    print(f"OP01 sealed package accepted by the launch-time load: manifest {expected} plan node {plan['node_commit']}")


if __name__ == "__main__":
    main(sys.argv)
