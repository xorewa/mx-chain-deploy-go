#!/usr/bin/env python3
"""Read-only Y01 public-inventory and configured-time measurement.

This program never opens a key, builds a transaction or starts a network.
It reports only public account/roster indices and the nominal configured
epoch durations; a live epoch boundary is never inferred from this output.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tomllib

sys.dont_write_bytecode = True

def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def shard_for(raw, count=3):
    need(type(raw) is bytes and len(raw) == 32 and count == 3,
         "three-shard user public key required")
    need(raw != bytes(32) and raw[:8] != bytes(8), "non-user address")
    last = raw[-1]
    selected = last & 3
    return selected if selected < 3 else last & 1


def epoch_schedule(config, end=11):
    need(type(end) is int and end >= 6, "epoch target too small")
    pruning = config.get("StoragePruning")
    need(type(pruning) is dict and pruning.get("Enabled") is True and
         pruning.get("ValidatorCleanOldEpochsData") is True and
         pruning.get("NumEpochsToKeep") == 4 and
         pruning.get("NumActivePersisters") == 4,
         "four-epoch validator pruning profile required")
    general = config.get("GeneralSettings")
    rows = general.get("ChainParametersByEpoch") if type(general) is dict else None
    need(type(rows) is list and rows and all(type(r) is dict for r in rows),
         "chain parameters absent")
    starts = [r.get("EnableEpoch") for r in rows]
    need(starts == sorted(set(starts)) and starts[0] == 0 and
         all(type(s) is int for s in starts), "chain epochs unordered")
    for row in rows:
        need(type(row.get("RoundDuration")) is int and row["RoundDuration"] > 0 and
             type(row.get("RoundsPerEpoch")) is int and row["RoundsPerEpoch"] > 0,
             "invalid epoch duration")
    out = [0]
    durations = []
    for epoch in range(end):
        row = next(r for r in reversed(rows) if r["EnableEpoch"] <= epoch)
        ms = row["RoundDuration"] * row["RoundsPerEpoch"]
        durations.append(ms)
        out.append(out[-1] + ms)
    return {"epoch_start_ms_from_genesis_nominal": {str(i): t for i, t in enumerate(out)},
            "epoch_duration_ms_nominal": durations,
            "pruning_epochs_to_keep": 4, "active_persisters": 4,
            "native_expiry_ms": 596000}


def inventory(f5, credits, genesis, decode):
    accounts = f5.get("accounts")
    rosters = f5.get("rosters")
    need(type(accounts) is list and len(accounts) >= 4 and
         type(rosters) is list and len(rosters) >= 4 and
         type(genesis) is list and type(credits.get("credits")) is list,
         "public inventory absent")
    genesis_by_address = {x.get("address"): x for x in genesis if type(x) is dict}
    need(len(genesis_by_address) == len(genesis), "duplicate or malformed genesis account")
    account_rows = []
    for i, account in enumerate(accounts):
        need(type(account) is dict, "malformed F5 account")
        key = bytes.fromhex(account["public_key_hex"])
        address = account["bech32_address"]
        need(decode(address) == key, "F5 address/public-key mismatch")
        entry = genesis_by_address.get(address)
        balance = int(entry["balance"]) if entry is not None else 0
        account_rows.append({"account_index": i, "shard": shard_for(key),
                             "genesis_funded": balance > 0,
                             "genesis_balance_atomic": str(balance),
                             "genesis_nonce": None})
    credit_indices = []
    for credit in credits["credits"]:
        idx = credit["account_index"]
        installed = genesis_by_address.get(credit["address"])
        need(type(idx) is int and 0 <= idx < len(accounts) and
             accounts[idx]["bech32_address"] == credit["address"] and
             installed is not None and installed["balance"] == credit["balance"],
             "A1 credit not installed in genesis")
        credit_indices.append(idx)
    need(len(set(credit_indices)) == len(credit_indices), "duplicate A1 credit")
    member_rows = []
    for ri, roster in enumerate(rosters):
        members = roster.get("ordered_member_public_keys_hex")
        need(type(members) is list and len(members) >= 5, "roster members absent")
        for mi in (0, 2, 4):
            member_rows.append({"roster_index": ri, "member_index": mi,
                                "shard": shard_for(bytes.fromhex(members[mi]))})
    return {"accounts": account_rows, "a1_credit_indices": credit_indices,
            "admitted_proof_member_shards": member_rows,
            "funded_f5_shards": sorted({r["shard"] for r in account_rows if r["genesis_funded"]}),
            "missing_funded_f5_shards": sorted({0, 1, 2} -
                                                {r["shard"] for r in account_rows if r["genesis_funded"]})}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--f5", type=Path, required=True)
    parser.add_argument("--credits", type=Path, required=True)
    parser.add_argument("--genesis", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    args = parser.parse_args()
    raw = {name: getattr(args, name).read_bytes() for name in ("f5", "credits", "genesis", "config")}
    need(digest(raw["f5"]) == json.loads(raw["credits"])["f5_public_manifest_sha256"],
         "F5 digest differs from A1 selection")
    spec = importlib.util.spec_from_file_location("y01_launcher_public", Path(__file__).resolve().parents[1] /
                                                   "launch_startup_view.py")
    launcher = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(launcher)
    result = {"schema": "y01-public-offline-measurement-v1",
              "input_sha256": {name: digest(value) for name, value in raw.items()},
              "inventory": inventory(json.loads(raw["f5"]), json.loads(raw["credits"]),
                                     json.loads(raw["genesis"]), launcher.p9_bech32_decode),
              "configured_time": epoch_schedule(tomllib.loads(raw["config"].decode()))}
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
