#!/usr/bin/env python3
"""Rebind only OP01 read routes and oracle pointers to Round 49 DTO fields.

This is an offline selection transform. It never contacts a node or signs.
The numerical oracle values and original bodies remain byte-identical.
"""
import copy
import json
import sys
from pathlib import Path

OLD_POINTERS = {
    "header-root": ("right", "/header/rootHash", "/header/stateRootHash"),
    "refund": ("left", "/receipt/transaction/refund", "/settlement/refund"),
    "fee-accumulator": ("left", "/readbacks/accumulator/data/fee_delta",
                        "/readbacks/accumulator/data/block/accumulatedFees"),
}
OLD_BLOCK_ROUTE = "/block/by-hash/{block_hash}?withTxs=true"


def rebind(plan, c04):
    result, numbers = copy.deepcopy(plan), copy.deepcopy(c04)
    assert result["binding_schema"] == "op01-native-keys-v1"
    assert [step["id"] for step in result["steps"]] == ["01A", "01B", "01C", "01D"]
    assert [step["id"] for step in numbers["steps"]] == ["01A", "01B", "01C", "01D"]
    for step, numeric in zip(result["steps"], numbers["steps"]):
        assert {entry["id"] for entry in step["readbacks"]} == {
            "payer", "native", "account-proof", "accumulator"}
        for entry in step["readbacks"]:
            if entry["id"] in ("native", "accumulator"):
                assert entry["source"] == "gateway" and entry["route"] == OLD_BLOCK_ROUTE
                entry["source"] = "observer3"
        for oracle in (step["oracle"], numeric["oracle"]):
            for entry in oracle:
                if entry["id"] in OLD_POINTERS:
                    key, old, new = OLD_POINTERS[entry["id"]]
                    assert entry[key] == old
                    entry[key] = new
        # The accepted numeric values, gas, body and signer selection are copied,
        # never recomputed by this route transform.
    return result, numbers


def main(argv):
    if len(argv) != 5:
        raise SystemExit("usage: p7-op01-route-rebind.py PLAN C04 OUT_PLAN OUT_C04")
    source_plan, source_c04, output_plan, output_c04 = map(Path, argv[1:])
    plan, c04 = rebind(json.loads(source_plan.read_bytes()), json.loads(source_c04.read_bytes()))
    for path, value in ((output_plan, plan), (output_c04, c04)):
        with path.open("x") as stream:
            json.dump(value, stream, sort_keys=True, indent=2)
            stream.write("\n")


if __name__ == "__main__":
    main(sys.argv)
