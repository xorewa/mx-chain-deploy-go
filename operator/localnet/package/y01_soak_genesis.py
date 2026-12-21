#!/usr/bin/env python3
"""Build and validate the separate Y01 synthetic genesis credit inventory.

The two balances are copied exactly from A1's sealed credit rows. This
generates no keys and does not alter OP01's F5 or A1 files.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path


def need(ok, why):
    if not ok:
        raise ValueError(why)


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def address_for(raw):
    """BIP-173 erd HRP; the decoder below must verify the result."""
    need(type(raw) is bytes and len(raw) == 32, "public key size")
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    bits, acc, payload = 0, 0, []
    for b in raw:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            payload.append((acc >> bits) & 31)
    if bits:
        payload.append((acc << (5 - bits)) & 31)
    hrp = "erd"
    values = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + payload + [0] * 6
    check = 1
    for v in values:
        high = check >> 25
        check = ((check & 0x1ffffff) << 5) ^ v
        for i, generator in enumerate((0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)):
            if (high >> i) & 1:
                check ^= generator
    check ^= 1
    checksum = [(check >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(alphabet[x] for x in payload + checksum)


def inventory(f5, credits, proposed, decode, shard_for):
    need(proposed.get("schema") == "y01-soak-only-genesis-credits-v1" and
         proposed.get("status") == "PROPOSED_NOT_INSTALLED" and
         proposed.get("scope") == "synthetic-loopback-localnet-only", "soak scope")
    source = {r["account_index"]: r for r in credits["credits"]}
    need(set(source) == {0, 1}, "A1 credit source changed")
    selected, result = set(), []
    for row in proposed["payers"]:
        idx, ri, mi = row["soak_account_index"], row["roster_index"], row["member_index"]
        shard = row["shard"]
        need((idx, shard, ri, mi) in ((4, 0, 0, 0), (5, 2, 1, 0)), "payer selection changed")
        need(idx not in selected, "duplicate payer")
        selected.add(idx)
        pub = bytes.fromhex(f5["rosters"][ri]["ordered_member_public_keys_hex"][mi])
        need(shard_for(pub) == shard, "payer maps to wrong shard")
        address = address_for(pub)
        need(decode(address) == pub, "payer address round trip")
        credit = source[row["balance_source_op01_account_index"]]
        balance = credit["balance"]
        need(type(balance) is str and balance.isdecimal() and int(balance) > 0,
             "payer source credit absent")
        result.append({"soak_account_index": idx, "roster_index": ri, "member_index": mi,
                       "shard": shard, "address": address, "public_key_hex": pub.hex(),
                       "balance": balance, "nonce": 0,
                       "balance_source_op01_account_index": row["balance_source_op01_account_index"]})
    need(selected == {4, 5}, "both missing-shard payers required")
    return result


def extend_genesis(base, payers):
    need(type(base) is list and all(type(x) is dict for x in base), "base genesis shape")
    existing = {r.get("address") for r in base}
    need(len(existing) == len(base), "duplicate base address")
    out = list(base)
    for payer in payers:
        need(payer["address"] not in existing, "payer already in base genesis")
        existing.add(payer["address"])
        amount = payer["balance"]
        out.append({"address": payer["address"], "balance": amount,
                    "delegation": {"address": "", "value": "0"},
                    "stakingvalue": "0", "supply": amount})
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("f5", "credits", "base-genesis", "soak-credits"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    paths = {"f5": args.f5, "credits": args.credits, "base": args.base_genesis,
             "soak": args.soak_credits}
    raw = {k: p.read_bytes() for k, p in paths.items()}
    need(hashlib.sha256(raw["f5"]).hexdigest() == json.loads(raw["credits"])["f5_public_manifest_sha256"],
         "F5/A1 selection differs")
    local = Path(__file__).resolve()
    public = module("y01_public", local.with_name("y01_measure_public.py"))
    launcher = module("y01_launcher", local.parents[1] / "launch_startup_view.py")
    payers = inventory(json.loads(raw["f5"]), json.loads(raw["credits"]),
                       json.loads(raw["soak"]), launcher.p9_bech32_decode, public.shard_for)
    base = json.loads(raw["base"])
    installed = extend_genesis(base, payers)
    print(json.dumps({"schema": "y01-soak-genesis-inventory-v1",
                      "status": "OFFLINE_PROPOSAL_ONLY",
                      "input_sha256": {k: hashlib.sha256(v).hexdigest() for k, v in raw.items()},
                      "payers": payers, "genesis": installed}, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
