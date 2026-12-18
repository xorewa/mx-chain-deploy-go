#!/usr/bin/env python3
"""Bind the OP01 tuple to one offline native fresh-genesis construction."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import tomllib


HERE = Path(__file__).resolve().parent
source = HERE / "op01-record-common.py"
if not source.is_file():
    source = HERE / "procedures/op01-record-common.py"
spec = importlib.util.spec_from_file_location("op01_tuple_records", source)
records = importlib.util.module_from_spec(spec)
spec.loader.exec_module(records)
# The seal's own role binding: the tuple binds the configuration as seal-package.py will leave it.
binding_spec = importlib.util.spec_from_file_location("op01_tuple_role_binding", HERE / "role_binding.py")
role_binding = importlib.util.module_from_spec(binding_spec)
binding_spec.loader.exec_module(role_binding)
HEX32 = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
G6 = "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908"
PROFILE = "cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tuple_for(assembly, expected_commit):
    assembly = Path(assembly)
    pkg = assembly / "package"
    cfg = pkg / "node/config"
    release = json.loads((cfg / "release.json").read_bytes())
    actual = release["native_source"]["node"]["commit"]
    need(type(expected_commit) is str and COMMIT.fullmatch(expected_commit) and
         actual == expected_commit, "pushed selected node commit differs")
    need(sha(cfg / "initial-programme.bin") == G6 and
         sha(cfg / "drwa-synthetic-inputs.json") == PROFILE,
         "admitted public G6/profile differs from fresh genesis")
    selected = json.loads((pkg / "p7/op01-genesis-hashes.json").read_bytes())
    need(selected.get("chain_id") == "local-testnet" and
         set(selected.get("genesis_shard_hashes", {})) == {"0", "1", "2"} and
         all(type(value) is str and HEX32.fullmatch(value)
             for value in selected["genesis_shard_hashes"].values()) and
         type(selected.get("genesis_meta_hash")) is str and
         HEX32.fullmatch(selected["genesis_meta_hash"]) and
         type(selected.get("domain_hex")) is str and
         HEX32.fullmatch(selected["domain_hex"]),
         "native fresh-genesis hash inventory differs")
    identity = records.fields((cfg / "deployment-identity.bin").read_bytes(), 6)
    header = identity[3]
    need(identity[:3] == [b"DRWA/DEPLOYMENT-IDENTITY/v1", b"local-testnet", bytes(4)] and
         hashlib.blake2b(header, digest_size=32).digest() == identity[4] and
         identity[4].hex() == selected["genesis_meta_hash"] and
         identity[5].hex() == selected["domain_hex"],
         "native deployment identity/genesis/domain differs")
    need(len(header) > 0, "native metachain genesis header absent")
    setup = json.loads((cfg / "nodesSetup.json").read_bytes())
    start = setup["startTime"]
    need(type(start) is int and start > 240 and
         len(set(item["pubkey"] for item in setup["initialNodes"])) == 8,
         "selected eight-validator fresh genesis topology differs")
    costs = tomllib.loads((cfg / "drwa.toml").read_text())["DRWASyntheticLifecycle"]
    chosen_costs = {key: costs[key] for key in
                    ("ProgrammeEnrolmentGas", "IssuerAdmissionGas", "IntentGas")}
    need(chosen_costs == {"ProgrammeEnrolmentGas": 255404800,
                          "IssuerAdmissionGas": 185000000,
                          "IntentGas": 351000000},
         "selected original lifecycle prices differ from X65 admission")
    return {"schema": "p7-op01-exact-node-tuple-v1", "scope": "SYNTHETIC-LOOPBACK-ONLY",
            "node_commit": actual, "chain_id": "local-testnet",
            "profile_sha256": PROFILE, "g6_sha256": G6,
            "issuer_shard": 1,
            "roles": ["validator" + str(i) for i in range(8)] +
                     ["observer" + str(i) for i in range(4)],
            "listener_scope": "127.0.0.1", "db_mode": "original-fresh-no-wipe",
            "genesis_start": start, "operator_window": [start - 240, start - 15],
            "domain_hex": selected["domain_hex"],
            "genesis_meta_hash": selected["genesis_meta_hash"],
            "genesis_shard_hash": selected["genesis_shard_hashes"]["1"],
            "all_genesis_shard_hashes": selected["genesis_shard_hashes"],
            "factory_costs": chosen_costs,
            "source_tuple": release["native_source"],
            "binary_members": release["binary_members"],
            "config_sha256": role_binding.tuple_config_digests(cfg),
            "go_toolchain_sha256":
            "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d"}


def main(argv):
    need(len(argv) == 4, "usage: p7-op01-exact-tuple.py ASSEMBLY EXPECTED_NODE_COMMIT NEW_TUPLE")
    value = tuple_for(argv[1], argv[2])
    with Path(argv[3]).open("x") as output:
        json.dump(value, output, sort_keys=True, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main(sys.argv)
