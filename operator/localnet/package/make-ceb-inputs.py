#!/usr/bin/env python3
"""Seal the explicitly selected synthetic CEB inputs, without inventing defaults.

The token ID and authority materials are live registration results, so the
package contains the dependency inputs, not a preselected token's CEB body.
"""
import hashlib
import json
from pathlib import Path
import sys

SCOPE = "synthetic-localnet-only"
FORMAT = "DRWA/CEB/experimental1"

def raw_hex(value, size=None):
    if type(value) is not str or not value or len(value) % 2:
        raise ValueError("CEB byte field must be nonempty lowercase hex")
    raw = bytes.fromhex(value)
    if raw.hex() != value or (size is not None and len(raw) != size):
        raise ValueError("invalid CEB byte field")
    return raw

def reference(kind, selected):
    if set(selected) != {"id_hex", "version_hex", "material_hex"}:
        raise ValueError("invalid selected CEB dependency fields")
    for field in ("id_hex", "version_hex", "material_hex"):
        raw_hex(selected[field])
    return {"kind": kind, **selected,
            "hash_hex": hashlib.blake2b(raw_hex(selected["material_hex"]), digest_size=32).hexdigest()}

def bundle(selected):
    # genesisCEB.go:117-184, and sp238NewCEB. These are opaque selected
    # bytes, not inferred from gas prices or token names.
    if set(selected) != {"supply_origin_hex", "supply_origin_shard",
                         "supply_authority_set_id_hex", "expected_admin_state_hash_hex",
                         "terminal_semantics_hash_hex", "manifest", "gas_schedule", "schema"}:
        raise ValueError("missing or unexpected selected CEB fields")
    raw_hex(selected["supply_origin_hex"], 32)
    raw_hex(selected["supply_authority_set_id_hex"])
    raw_hex(selected["expected_admin_state_hash_hex"], 32)
    raw_hex(selected["terminal_semantics_hash_hex"], 32)
    shard = selected["supply_origin_shard"]
    if type(shard) is not int or not 0 <= shard < 3:
        raise ValueError("synthetic CEB supply origin must name an execution shard")
    return {"scope": SCOPE, "format": FORMAT,
            **{k:v for k,v in selected.items() if k not in ("manifest","gas_schedule","schema")},
            "manifest": reference("manifest-profile", selected["manifest"]),
            "dependencies": [reference("gas-schedule", selected["gas_schedule"]),
                             reference("schema", selected["schema"])]}

def write(cfg):
    selected = json.loads((cfg / "drwa-synthetic-inputs.json").read_text())
    if "ceb" not in selected:
        # Prior entry-154 selections did not define these opaque inputs.
        # A package for the earlier steps remains usable; activation refuses.
        return False
    if selected["lifecycle"]["scope"] != "pending-decision-synthetic-localnet-only":
        raise ValueError("CEB inputs are synthetic-localnet only")
    output = bundle(selected["ceb"])
    target = cfg / "drwa-ceb-inputs.json"
    with target.open("x") as f:
        json.dump(output, f, sort_keys=True, indent=2)
        f.write("\n")
    return True

if __name__ == "__main__":
    write(Path(sys.argv[1]))
