#!/usr/bin/env python3
"""Offline SP2-24 field checks over sealed native evaluated-header logs.

DRWA_SP224_TIME_V1 has the seven fields emitted by the native hook. The
DRWA_SP224_PATH_V1 observations come from the native processing branches.
Role comes from the sealed log path; line order binds the scheduled skip to
the single typed proposal evaluation and proposal path.
"""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
import tomllib


CHAINS = ("0", "1", "2", "meta")
STEPS = ("01A", "01B", "01C", "01D", "C0", "C1", "C2", "R1",
         *(f"R2-{effect}-{shard}" for effect in range(2) for shard in range(3)),
         "R3", "R4-0", "R4-1", "R4-2", "M1")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
MARKER = b"DRWA_SP224_TIME_V1 "
PATH_MARKER = b"DRWA_SP224_PATH_V1 "
MARKER_FIELDS = frozenset(("schema", "hash", "shard", "epoch", "round", "nonce", "timestamp_ms"))
PATH_FIELDS = frozenset(("schema", "hash", "shard", "epoch", "round", "nonce", "path"))
LOG_TIME = re.compile(rb"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3})\]")
IST = timezone(timedelta(hours=5, minutes=30))
UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON field: " + key)
        result[key] = value
    return result


def read_json(path):
    need(not path.is_symlink() and path.is_file(), "missing or linked input: " + path.name)
    raw = path.read_bytes()
    need(0 < len(raw) <= 32 * 1024 * 1024, "input size: " + path.name)
    return json.loads(raw, object_pairs_hook=unique)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def log_milliseconds(prefix):
    """Read the native logger's local timestamp, never a JSON clock claim."""
    matches = LOG_TIME.findall(prefix)
    need(len(matches) == 1, "native marker log timestamp absent or ambiguous")
    logged = datetime.strptime(matches[0].decode(), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=IST)
    delta = logged - UNIX_EPOCH
    return delta.days * 86400000 + delta.seconds * 1000 + delta.microseconds // 1000


def sealed(run_root, ref, label):
    need(isinstance(ref, dict) and set(ref) == {"artifact", "sha256"}, label + ": seal absent")
    rel, digest = ref["artifact"], ref["sha256"]
    need(type(rel) is str and rel and type(digest) is str and HEX64.fullmatch(digest),
         label + ": seal malformed")
    path = run_root / rel
    need(not path.is_symlink() and path.is_file() and run_root.resolve() in path.resolve().parents,
         label + ": artifact outside run or absent")
    raw = path.read_bytes()
    need(raw and sha(raw) == digest, label + ": digest differs")
    return json.loads(raw, object_pairs_hook=unique)


def config(package, pin):
    names = ("drwa.toml", "enableEpochs.toml", "enableRounds.toml")
    root = package / "pinned" / "config"
    members = sorted(root.rglob("*"))
    need(root.is_dir() and not root.is_symlink() and members and
         all(not path.is_symlink() for path in members),
         "effective config absent or linked")
    files = [path for path in members if path.is_file()]
    tree = "".join(f"{path.relative_to(root)} {sha(path.read_bytes())}\n" for path in files)
    need(sha(tree.encode()) == pin.get("config_sha256") and
         all(pin.get("files", {}).get(str(path.relative_to(package))) == sha(path.read_bytes())
             for path in files), "effective config tree pin differs")
    values = []
    for name in names:
        rel = "pinned/config/" + name
        path = package / rel
        need(not path.is_symlink() and path.is_file() and
             pin.get("files", {}).get(rel) == sha(path.read_bytes()),
             name + ": effective config pin differs")
        values.append(tomllib.loads(path.read_text()))
    enforcement = values[0]["DRWAEnforcementEnableEpoch"]
    super_epoch = values[1]["EnableEpochs"]["SupernovaEnableEpoch"]
    super_round = int(values[2]["RoundActivations"]["SupernovaEnableRound"]["Round"])
    need(all(type(x) is int and x >= 0 for x in (enforcement, super_epoch, super_round)) and
         super_epoch <= enforcement, "effective Supernova/DRWA activation invalid")
    return enforcement, super_epoch, super_round


def load(package, run_root):
    pin = read_json(package / "PIN.json")
    run = read_json(run_root / "RUN.json")
    obs = read_json(run_root / "OBSERVATIONS.json")
    manifest_path = run_root / "manifest.json"
    manifest = read_json(manifest_path)
    need(pin.get("soak_scope") == run.get("soak_scope") == "entry329-installed-v1",
         "Y01 installed scope differs")
    for field in ("node_commit", "deploy_commit", "node_binary_sha256",
                  "deploy_binary_sha256", "config_sha256"):
        need(run.get(field) == pin.get(field), field + ": exact pair or package differs")
    need(HEX40.fullmatch(pin.get("node_commit", "")) and
         HEX40.fullmatch(pin.get("deploy_commit", "")), "source commit absent")
    manifest_hash = sha(manifest_path.read_bytes())
    need(obs.get("manifest_sha256") == manifest_hash and
         run.get("start_ms") == obs.get("start_ms") and
         run.get("stop_ms") == obs.get("stop_ms") and
         type(run.get("start_ms")) is int and type(run.get("stop_ms")) is int and
         run["start_ms"] < run["stop_ms"] and
         "first_stop_ms" not in run and "first_stop_ms" not in obs,
         "manifest, run clock, or stop rule differs")
    need(manifest.get("node", {}).get("commit") == pin["node_commit"] and
         manifest.get("frozen_operator", {}).get("canonical_deploy_commit") == pin["deploy_commit"],
         "manifest source pair differs")
    role_rows = manifest.get("roles")
    need(isinstance(role_rows, list) and role_rows and
         all(isinstance(row, dict) and type(row.get("id")) is str for row in role_rows),
         "manifest roles absent")
    roles = [row["id"] for row in role_rows]
    need(len(set(roles)) == len(roles), "manifest role duplicated")
    history = sealed(run_root, obs.get("commit_history_capture"), "final history")
    receipt = sealed(run_root, obs.get("receipt_equality_capture"), "receipt equality")
    restart = sealed(run_root, obs.get("ext3_restart"), "persisted restart")
    need(history.get("schema") == "y01-final-commit-history-v1" and
         receipt.get("schema") == "y01-receipt-equality-v1" and
         restart.get("schema") == "y01-ext3-persisted-observer-restart-v1" and
         all(x.get("manifest_sha256") == manifest_hash for x in (history, receipt, restart)) and
         receipt.get("roles") == role_rows and
         set(receipt.get("node_logs", {})) == set(roles),
         "Y01 capture schema, manifest, or role census differs")
    commits = {}
    chains = history.get("chains")
    need(isinstance(chains, dict) and set(chains) == set(CHAINS), "four-chain history absent")
    for chain in CHAINS:
        rows = chains[chain].get("headers")
        need(isinstance(rows, list) and rows, chain + ": final headers absent")
        for row in rows:
            need(isinstance(row, dict) and row.get("status") == "final" and
                 type(row.get("nonce")) is int and type(row.get("time_ms")) is int and
                 type(row.get("epoch")) is int and type(row.get("round")) is int and
                 type(row.get("hash")) is str and HEX64.fullmatch(row["hash"]) and
                 type(row.get("root_hash")) is str and HEX64.fullmatch(row["root_hash"]) and
                 run["start_ms"] <= row["time_ms"] <= run["stop_ms"],
                 chain + ": epoch/round/final-header capture missing")
            key = (chain, row["hash"])
            need(key not in commits, chain + ": duplicate final header")
            commits[key] = row
    marks, mark_orders, paths = {}, {}, {}
    for role, refs in receipt["node_logs"].items():
        need(isinstance(refs, list) and refs, role + ": log census absent")
        directory = run_root / "nodes" / role / "logs"
        files = sorted(directory.glob("*.log"))
        need(not directory.is_symlink() and
             [str(p.relative_to(run_root)) for p in files] ==
             [r.get("artifact") for r in refs], role + ": log file census differs")
        line_offset = 0
        for ref in refs:
            # Logs are raw bytes; use the same digest and complete file census
            # as Y01's receipt comparator, without trusting a copied summary.
            rel = ref["artifact"]
            path = run_root / rel
            need(not path.is_symlink() and path.is_file() and
                 run_root.resolve() in path.resolve().parents,
                 role + ": log outside run")
            raw = path.read_bytes()
            need(raw and sha(raw) == ref.get("sha256"), role + ": log digest differs")
            lines = raw.splitlines()
            for index, line in enumerate(lines):
                if PATH_MARKER in line:
                    need(line.count(PATH_MARKER) == 1 and MARKER not in line,
                         role + ": repeated SP2-24 path marker")
                    at_ms = log_milliseconds(line.split(PATH_MARKER, 1)[0])
                    need(run["start_ms"] <= at_ms <= run["stop_ms"],
                         role + ": path marker outside supervised run")
                    event = json.loads(line.split(PATH_MARKER, 1)[1], object_pairs_hook=unique)
                    need(isinstance(event, dict) and set(event) == PATH_FIELDS and
                         event.get("schema") == "drwa-sp224-path-v1" and
                         event.get("path") in ("scheduled", "proposal") and
                         all(type(event.get(field)) is int and event[field] >= 0 for field in
                             ("shard", "epoch", "round", "nonce")) and
                         type(event.get("hash")) is str and HEX64.fullmatch(event["hash"]),
                         role + ": malformed native path marker")
                    chain = "meta" if event["shard"] == 4294967295 else str(event["shard"])
                    need(chain in CHAINS, role + ": foreign path shard")
                    paths.setdefault((role, chain, event["hash"]), []).append((event, line_offset + index))
                    continue
                if MARKER not in line:
                    continue
                need(line.count(MARKER) == 1, role + ": repeated SP2-24 marker")
                at_ms = log_milliseconds(line.split(MARKER, 1)[0])
                need(run["start_ms"] <= at_ms <= run["stop_ms"],
                     role + ": native marker outside supervised run")
                event = json.loads(line.split(MARKER, 1)[1], object_pairs_hook=unique)
                need(isinstance(event, dict) and set(event) == MARKER_FIELDS and
                     event.get("schema") == "drwa-sp224-time-v1" and
                     all(type(event.get(field)) is int and event[field] >= 0 for field in
                         ("shard", "nonce", "epoch", "round", "timestamp_ms")) and
                     type(event.get("hash")) is str and HEX64.fullmatch(event["hash"]),
                     role + ": malformed native time marker")
                chain = "meta" if event["shard"] == 4294967295 else str(event["shard"])
                need(chain in CHAINS, role + ": foreign marker shard")
                key = (role, chain, event["hash"])
                mark_orders.setdefault(key, []).append(line_offset + index)
                if key in marks:
                    need(marks[key][0] == event, role + ": conflicting repeated marker")
                    marks[key] = (event, max(marks[key][1], at_ms))
                else:
                    marks[key] = (event, at_ms)
            line_offset += len(lines)
    return {"pin": pin, "run": run, "obs": obs, "history": history, "receipt": receipt,
            "restart": restart, "commits": commits, "marks": marks,
            "mark_orders": mark_orders, "paths": paths,
            "activation": config(package, pin)}


def active(row, activation):
    enforcement, super_epoch, super_round = activation
    return row["epoch"] >= enforcement and row["epoch"] >= super_epoch and row["round"] >= super_round


def marker(context, role, chain, header):
    value = context["marks"].get((role, chain, header["hash"]))
    need(value is not None, role + "/" + chain + ": native marker absent")
    event, at_ms = value
    need(bound_context_matches(event, chain, header),
         role + "/" + chain + ": native/final coordinate differs")
    return event, at_ms


def bound_context_matches(event, chain, header):
    """Compare every native field that binds an evaluated final header."""
    expected = {"hash": header["hash"], "shard": 4294967295 if chain == "meta" else int(chain),
                "epoch": header["epoch"], "round": header["round"],
                "nonce": header["nonce"], "timestamp_ms": header["time_ms"]}
    return all(event.get(field) == value for field, value in expected.items())


def path_context_matches(event, chain, header):
    expected = {"hash": header["hash"], "shard": 4294967295 if chain == "meta" else int(chain),
                "epoch": header["epoch"], "round": header["round"], "nonce": header["nonce"]}
    return all(event.get(field) == value for field, value in expected.items())


def require_bound_context(event, chain, header, reason):
    need(bound_context_matches(event, chain, header), reason)


def selected(context):
    operations = context["receipt"].get("operations")
    need(isinstance(operations, list) and
         [op.get("id") for op in operations if isinstance(op, dict)] == list(STEPS),
         "installed operation census differs")
    result = {}
    for op in operations:
        chain, block = op.get("chain"), op.get("block")
        need(chain in CHAINS and isinstance(block, dict) and
             type(block.get("hash")) is str and
             (chain, block["hash"]) in context["commits"] and
             isinstance(op.get("nodes"), dict) and len(op["nodes"]) >= 2 and
             set(op["nodes"]) <= set(context["receipt"]["node_logs"]),
             "operation/final block/peer cohort absent")
        header = context["commits"][(chain, block["hash"])]
        need(all(block.get(field) == header[field] for field in ("hash", "nonce", "root_hash", "time_ms")),
             "operation block differs from final history")
        result.setdefault(chain, (op, header))
    need(set(result) == set(CHAINS), "selected shard/meta operation absent")
    return result


def check_header(context):
    selected_rows = selected(context)
    for chain, (op, header) in selected_rows.items():
        need(active(header, context["activation"]), chain + ": selected block before activation")
        for role in op["nodes"]:
            event, _ = marker(context, role, chain, header)
            require_bound_context(event, chain, header,
                                  role + "/" + chain + ": hook identity or milliseconds differ")
    return "native V3 evaluated hash/shard/nonce/epoch/round/ms equals the final header on each peer"


def check_activation(context):
    for chain, role in (("0", "observer0"), ("meta", "observer3")):
        headers = context["history"]["chains"][chain]["headers"]
        first = next((i for i, row in enumerate(headers) if active(row, context["activation"])), None)
        need(first is not None and first > 0, chain + ": activation boundary not captured")
        before, after = headers[first - 1], headers[first]
        need(not active(before, context["activation"]), chain + ": pre-activation coordinate differs")
        need((role, chain, before["hash"]) not in context["marks"],
             chain + ": inactive boundary emitted a typed marker")
        event, _ = marker(context, role, chain, after)
        require_bound_context(event, chain, after, chain + ": first active header not bound")
    return "pinned epoch/round config against first active and preceding final shard/meta blocks"


def check_scheduled(context):
    for chain, (op, header) in selected(context).items():
        for role in op["nodes"]:
            key = (role, chain, header["hash"])
            path_rows = context["paths"].get(key, [])
            scheduled = [order for event, order in path_rows if event["path"] == "scheduled"]
            proposal = [order for event, order in path_rows if event["path"] == "proposal"]
            need(len(scheduled) == len(proposal) == 1,
                 role + "/" + chain + ": scheduled/proposal path pair absent or repeated")
            need(all(path_context_matches(event, chain, header) for event, _ in path_rows),
                 role + "/" + chain + ": native path/final identity differs")
            times = context["mark_orders"].get(key, [])
            need(len(times) == 1 and scheduled[0] < times[0] < proposal[0],
                 role + "/" + chain + ": scheduled-null then proposal-bound order differs")
            marker(context, role, chain, header)
    return "sealed native scheduled skip precedes one bound proposal time and proposal path on every peer"


def check_validator_agreement(context):
    for chain, (op, header) in selected(context).items():
        roles = set(op["nodes"])
        need(any(role.startswith("validator") for role in roles) and
             any(role.startswith("observer") for role in roles),
             chain + ": validator/observer pair absent")
        values = []
        for role in roles:
            event, _ = marker(context, role, chain, header)
            require_bound_context(event, chain, header,
                                  role + "/" + chain + ": evaluated context absent or differs")
            values.append(tuple(event[field] for field in
                                ("hash", "shard", "epoch", "round", "nonce", "timestamp_ms")))
        need(all(value == values[0] for value in values[1:]),
             chain + ": validator/observer evaluated time differs")
    return "validator and observer native evaluated coordinates on each selected chain"


def check_restart(context):
    record = context["restart"]
    need(record.get("role") == "observer3" and record.get("mode") == "persisted" and
         record.get("status") == "success" and
         type(record.get("old_pid")) is int and type(record.get("new_pid")) is int and
         0 < record["old_pid"] != record["new_pid"] and
         type(record.get("restart_at_ms")) is int and
         type(record.get("resumed_at_ms")) is int and
         record["restart_at_ms"] < record["resumed_at_ms"] and
         type(record.get("persisted_anchor")) is str and record["persisted_anchor"],
         "persisted observer process identity differs")
    before, after = record.get("pre_stop_final"), record.get("resumed_final")
    need(isinstance(before, dict) and isinstance(after, dict) and
         ("meta", before.get("hash")) in context["commits"] and
         ("meta", after.get("hash")) in context["commits"] and
         before.get("nonce") == context["commits"][("meta", before["hash"])]["nonce"] and
         after.get("nonce") == context["commits"][("meta", after["hash"])]["nonce"] and
         before["nonce"] < after["nonce"], "restart final coordinates differ")
    header = context["commits"][("meta", after["hash"])]
    need(record["resumed_at_ms"] <= header["time_ms"], "resumed final before restart")
    event, observed_at = marker(context, "observer3", "meta", header)
    require_bound_context(event, "meta", header, "post-restart evaluated context differs")
    need(observed_at >= record["resumed_at_ms"], "observer3 marker predates restart")
    need("validator3" in context["receipt"]["node_logs"],
         "post-restart metachain peer role absent")
    peer, peer_at = marker(context, "validator3", "meta", header)
    require_bound_context(peer, "meta", header,
                          "post-restart metachain peer context differs")
    need(peer_at >= record["resumed_at_ms"], "metachain peer marker predates restart")
    return "persisted PID/anchor and resumed final meta header/time against peer marker"


def evaluate(package, run_root):
    context = load(Path(package), Path(run_root))
    checks = (("selected_v3_header", check_header), ("supernova_activation", check_activation),
              ("scheduled_handoff", check_scheduled),
              ("validator_agreement", check_validator_agreement),
              ("retained_restart", check_restart))
    verdict = {}
    for name, check in checks:
        try:
            compared = check(context)
            verdict[name] = {"status": "PASS", "compared": compared}
        except (KeyError, TypeError, ValueError, IndexError) as exc:
            verdict[name] = {"status": "FAIL", "reason": str(exc)}
    for name, reason in (
        ("sp222_canonical_original_result", "R58 installed scope lacks the selected SP2-22 canonical original/result"),
        ("closed_receiving_route", "receiving route remains closed on this R58 installed scope"),
        ("f06_authentic_expiry", "lawful authority, funding, certificate and grant are not supplied by Y01"),
        ("ordinary_enabled_disabled", "Y01 is one enabled localnet, without the matched disabled network"),
    ):
        verdict[name] = {"status": "NOT EVALUABLE", "reason": reason}
    return verdict


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path)
    parser.add_argument("run", type=Path)
    args = parser.parse_args(argv)
    try:
        result = evaluate(args.package, args.run)
    except (OSError, UnicodeError, KeyError, TypeError, ValueError, IndexError) as exc:
        print(json.dumps({"status": "FAIL", "reason": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return int(any(row["status"] == "FAIL" for row in result.values()))


if __name__ == "__main__":
    sys.exit(main())
