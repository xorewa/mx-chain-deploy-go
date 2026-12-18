#!/usr/bin/env python3
"""Install X65's synthetic A1 F5 credits into both fresh public genesis copies."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib

HERE = Path(__file__).resolve().parent
SELECTION_SHA = "c358cd067f999b755788c67d5d014f42df19bdef3da74b726bd963f0016bf599"
F5_SHA = "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1"
NODE = "095c1e2cf16ea12fc1e31e754fa35ed22ec96d04"
TREE = "a7370acf6685df1f11c7b904c46b1c919e0ec4bb"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def install(genesis_raw, selection_raw, f5_raw):
    need(sha(selection_raw) == SELECTION_SHA and sha(f5_raw) == F5_SHA,
         "A1 admitted public input differs")
    selection, f5, genesis = map(json.loads, (selection_raw, f5_raw, genesis_raw))
    need(selection["node_commit"] == NODE and selection["node_tree"] == TREE and
         selection["f5_public_manifest_sha256"] == F5_SHA and
         selection["x65_verdict_sha256"] ==
         "4093cb1d6132238268ed884f8eed84ebac159538cf89d42d58492d440a7c3f92",
         "A1 current source or admission differs")
    need(type(genesis) is list and len(genesis) == selection["existing_entries"] == 8 and
         all(type(row) is dict and set(row) ==
             {"address", "supply", "balance", "stakingvalue", "delegation"}
             for row in genesis), "fresh base genesis shape differs")
    need(len({row["address"] for row in genesis}) == 8 and
         sum(int(row["supply"]) for row in genesis) == int(selection["existing_supply"]) and
         all(int(row["supply"]) == int(row["balance"]) + int(row["stakingvalue"]) and
             row["delegation"] == {"address": "", "value": "0"}
             for row in genesis), "fresh base genesis supply or validator differs")
    credits = selection["credits"]
    need(len(credits) == 2 and [c["account_index"] for c in credits] == [0, 1] and
         [c["address"] for c in credits] ==
         [f5["accounts"][i]["bech32_address"] for i in (0, 1)] and
         [int(c["supply"]) for c in credits] ==
         [630000000000000000, 7140000000000000000] and
         all(c["balance"] == c["supply"] and c["stakingvalue"] == "0" and
             c["delegation"] == {"address": "", "value": "0"} for c in credits) and
         not ({c["address"] for c in credits} & {row["address"] for row in genesis}),
         "F5 credit or base overlap differs")
    result = genesis + [{key: value for key, value in credit.items() if key != "account_index"}
                        for credit in credits]
    need(sum(int(row["supply"]) for row in result) == int(selection["new_total_supply"]) and
         all(a == b for a, b in zip(genesis, result[:8])),
         "A1 total supply or validator preservation differs")
    return (json.dumps(result, indent=2) + "\n").encode()


def economics(economics_raw, selection_raw):
    need(sha(selection_raw) == SELECTION_SHA, "A1 admitted economic input differs")
    selected = json.loads(selection_raw)
    parsed = tomllib.loads(economics_raw.decode())
    need(parsed["GlobalSettings"]["GenesisTotalSupply"] == selected["existing_supply"],
         "fresh base economics supply differs")
    old = 'GenesisTotalSupply = "' + selected["existing_supply"] + '"'
    new = 'GenesisTotalSupply = "' + selected["new_total_supply"] + '"'
    replaced, count = re.subn(re.escape(old), new, economics_raw.decode())
    need(count == 1 and tomllib.loads(replaced)["GlobalSettings"]["GenesisTotalSupply"] ==
         selected["new_total_supply"], "A1 funded economics supply differs")
    return replaced.encode()


def main(argv):
    need(len(argv) == 4, "usage: a1-genesis-credits.py PACKAGE F5_PUBLIC SELECTION")
    package, f5, selection = map(Path, argv[1:])
    cfg = package / "node/config/genesis.json"
    generated = package / "filegen/output/genesis.json"
    prices = package / "node/config/economics.toml"
    need(all(path.is_file() and not path.is_symlink() for path in (cfg, generated, prices, f5, selection)),
         "A1 public input or genesis path differs")
    before = cfg.read_bytes()
    need(generated.read_bytes() == before, "filegen and node genesis differ before A1 credits")
    selected = selection.read_bytes()
    after = install(before, selected, f5.read_bytes())
    funded_prices = economics(prices.read_bytes(), selected)
    cfg.write_bytes(after)
    generated.write_bytes(after)
    prices.write_bytes(funded_prices)
    need(cfg.read_bytes() == generated.read_bytes() == after,
         "A1 funded genesis copies differ")
    need(prices.read_bytes() == funded_prices, "A1 funded economics differs")


if __name__ == "__main__":
    main(sys.argv)
