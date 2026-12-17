#!/usr/bin/env python3
"""Bind the explicit synthetic SP2-18 issuer before material generation.

The selected EOA remains absent from genesis. A later setup transaction funds
it before registration; this tool grants no transaction or positive admission.
"""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from launch_startup_view import p9_shard_of


def select(config, public_file, expected):
    if not public_file.is_file() or public_file.is_symlink():
        raise ValueError("selected public signers unavailable")
    raw = public_file.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("selected public signers hash differs")
    public = json.loads(raw)
    if (public.get("schema") != "sp218-synthetic-public-signers-r1" or
            public.get("label") != "SYNTHETIC — localnet only; does not satisfy any authentic-source requirement (entry 296)"):
        raise ValueError("selected public signers differ")
    issuer = public.get("addresses", {}).get("issuer", {})
    address = issuer.get("address")
    if issuer.get("shard") != 0 or not isinstance(address, str) or p9_shard_of(address) != 0:
        raise ValueError("selected issuer shard differs")
    genesis = json.loads((config / "genesis.json").read_bytes())
    if not isinstance(genesis, list) or len(genesis) < 2 or any(row.get("address") == address for row in genesis):
        raise ValueError("selected issuer is not a fresh genesis EOA")
    output = config / "drwa-sp218-issuer.json"
    with output.open("x") as stream:
        json.dump({"schema": "sp218-synthetic-issuer-v1", "issuer": address}, stream,
                  sort_keys=True, separators=(",", ":"))
        stream.write("\n")
    return output


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("usage: sp218_select_issuer.py CONFIG PUBLIC_SIGNERS SHA256")
    select(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
