"""Offline acceptance check for passive OP-10 public monitor observations.

This validates evidence only. It cannot launch, change, or contact a node.
A passing receipt is not admission or a substitute for the required session.
"""
import hashlib
import json
from pathlib import Path
import re
import sys

from templates.monitor import block_coordinates, observed_reassignments, validate_reassignment_roles


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate public evidence field")
        result[key] = value
    return result


def require(condition, message):
    if not condition:
        raise ValueError(message)


def placement(row, role):
    require(isinstance(row, dict) and row.get("role") == role and row.get("available") is True,
            "validator placement unavailable")
    require(isinstance(row.get("identitySha256"), str) and
            re.fullmatch(r"[0-9a-f]{64}", row["identitySha256"]), "validator identity unavailable")
    require(all(type(row.get(k)) is int and row[k] >= 0
                for k in ("epoch", "shard", "round", "nonce", "highestFinalNonce")) and
            row["shard"] in (0, 1, 2, 4294967295) and 0 < row["highestFinalNonce"] <= row["nonce"],
            "validator placement coordinates unavailable")
    return row


def verify(manifest_bytes, expected_sha, health_bytes):
    """Return public receipt metadata only if the observation is complete."""
    require(hashlib.sha256(manifest_bytes).hexdigest() == expected_sha,
            "manifest digest differs")
    manifest = json.loads(manifest_bytes, object_pairs_hook=unique_object)
    validate_reassignment_roles(manifest["roles"])
    rows = {}
    previous = None
    derived = []
    def sample(value):
        require(isinstance(value,list), "placement sample unavailable")
        require(len(value)==8 and {r.get("role") for r in value}=={f"validator{i}" for i in range(8)},
                "placement sample role census differs")
        identities=[]
        for row in value:
            require(isinstance(row,dict) and type(row.get("available")) is bool,
                    "placement availability unavailable")
            if row["available"]:
                identities.append(placement(row,row["role"])["identitySha256"])
        require(len(identities)==len(set(identities)), "placement sample identities ambiguous")
        return value
    for line in health_bytes.splitlines():
        if not line:
            continue
        row = json.loads(line, object_pairs_hook=unique_object)
        require(isinstance(row, dict), "public health row malformed")
        kind = row.get("kind")
        if kind == "passive-epoch-initial-placements":
            require(previous is None and not rows, "duplicate initial placement sample")
            previous = sample(row.get("validatorPlacements"))
        elif "sample_unix" in row and "validatorPlacements" in row:
            require(previous is not None and not rows, "placement sample out of order")
            current = sample(row["validatorPlacements"])
            derived.extend(observed_reassignments(previous,current))
            previous = current
        if kind in ("passive-epoch-reassignment", "passive-epoch-reassignment-reconciliation"):
            require(kind not in rows, "duplicate reassignment evidence")
            if kind=="passive-epoch-reassignment-reconciliation":
                require("passive-epoch-reassignment" in rows,"reconciliation precedes observation")
            rows[kind] = row
    observed = rows.get("passive-epoch-reassignment", {})
    reconciliation = rows.get("passive-epoch-reassignment-reconciliation", {})
    require(observed.get("status") == "OBSERVED" and reconciliation.get("status") == "PASS",
            "no demonstrated reassignment and continuation")
    changes, results = observed.get("changes"), reconciliation.get("validators")
    require(isinstance(changes, list) and changes and isinstance(results, list),
            "incomplete reassignment observations")
    require(changes==derived,"reassignment summary differs from public placement samples")
    latest = {}
    for change in changes:
        role = change["role"]
        require(isinstance(role, str) and re.fullmatch(r"validator[0-7]", role),
                "unselected validator")
        before, after = placement(change["before"], role), placement(change["after"], role)
        require(before["identitySha256"] == after["identitySha256"] and
                before["epoch"] + 1 == after["epoch"] and before["round"] < after["round"] and
                before["shard"] != after["shard"], "placement change not established")
        if role in latest:
            previous = latest[role]
            require(previous["identitySha256"] == before["identitySha256"] and
                    previous["epoch"] <= before["epoch"] and previous["round"] <= before["round"] and
                    previous["shard"] == before["shard"], "placement history inconsistent")
        latest[role] = after
    seen = set()
    for result in results:
        role = result["role"]
        require(role in latest and role not in seen, "reconciliation role census differs")
        seen.add(role)
        after = latest[role]
        current = placement(result["validator"], role)
        shard = after["shard"]
        require(result["status"] == "PASS" and type(result.get("shard")) is int and
                result["shard"] == shard and current["identitySha256"] == after["identitySha256"] and
                current["shard"] == shard and current["epoch"] >= after["epoch"] and
                current["round"] >= after["round"], "validator continuation unavailable")
        observer = result["observer"]
        require(type(observer.get("shard")) is int and observer["shard"] == shard and
                type(observer.get("syncing")) is int and observer["syncing"] == 0 and
                type(observer.get("highestFinalNonce")) is int, "observer continuation unavailable")
        common = result.get("commonFinalNonce")
        require(type(common) is int and common == min(current["highestFinalNonce"], observer["highestFinalNonce"]) and
                common > after["highestFinalNonce"] and
                result.get("changeFinalNonce") == after["highestFinalNonce"],
                "finality did not advance")
        validator_block = block_coordinates(result.get("validatorBlock"), shard, common)
        observer_block = block_coordinates(result.get("observerBlock"), shard, common)
        require(validator_block is not None and validator_block == observer_block,
                "canonical observer agreement unavailable")
    require(seen == set(latest), "incomplete reassignment reconciliation")
    return {"status": "PASS", "manifest_sha256": expected_sha,
            "health_sha256": hashlib.sha256(health_bytes).hexdigest(),
            "observed_changes": len(changes), "reconciled_validators": len(seen)}


def main(argv):
    if len(argv) != 3:
        raise SystemExit("usage: reassignment_receipt.py MANIFEST EXPECTED_SHA256 HEALTH_PUBLIC_OUTPUT")
    manifest, expected_sha, health = argv
    try:
        print(json.dumps(verify(Path(manifest).read_bytes(), expected_sha, Path(health).read_bytes()),
                         sort_keys=True))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise SystemExit("reassignment evidence refused: " + str(error)) from None


if __name__ == "__main__":
    main(sys.argv[1:])
