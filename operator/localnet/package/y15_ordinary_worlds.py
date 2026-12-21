#!/usr/bin/env python3
"""Read-only, three-world ordinary-flow capture for the step-4 review.

The operator supplies already committed transaction hashes. This tool never
signs, broadcasts, starts or stops a node. It reads loopback APIs only.
"""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


WORLDS = ("upstream", "node_unconfigured", "node_configured")
FLOW_IDS = ("esdt_issue", "esdt_transfer", "sc_call", "contract_config_query",
            "post_restart_transfer")
ESDT_SC_ADDRESS = "erd1qqqqqqqqqqqqqqqpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzllls8a5w6u"
SDK_MEMBERS = ("runner-source/pnpm-lock.yaml",
               "runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs",
               "runner-source/packages/multiversx-execution-driver/dist/index.js")
SDK_SIGNING_MEMBER = "runner-source/packages/multiversx-execution-driver/p7-op01-signing-bytes.mjs"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
ADDRESS = re.compile(r"erd1[023456789acdefghjklmnpqrstuvwxyz]{58}\Z")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def pairs_unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=pairs_unique)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def loopback_base(url):
    parsed = urlsplit(url)
    require(parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "::1") and
            parsed.port is not None and parsed.port > 0 and
            not parsed.username and not parsed.password and
            not parsed.path and not parsed.query and not parsed.fragment and
            url == f"http://{parsed.netloc}", "API base must be an exact loopback HTTP origin")
    return url


def validate_plan(plan):
    require(isinstance(plan, dict) and plan.get("schema") == 1, "plan schema differs")
    for key in ("upstream_commit", "node_commit", "deploy_commit", "genesis_sha256",
                "enable_epochs_sha256", "prestate_sha256", "sdk_runtime_sha256"):
        require(isinstance(plan.get(key), str) and HEX64.fullmatch(plan[key]),
                f"plan {key} missing")
    worlds = plan.get("worlds")
    require(isinstance(worlds, dict) and set(worlds) == set(WORLDS),
            "exactly three named worlds required")
    for name in WORLDS:
        require(isinstance(worlds[name], dict) and set(worlds[name]) == {"api"},
                f"{name} API definition differs")
        loopback_base(worlds[name]["api"])
    require(len({worlds[name]["api"] for name in WORLDS}) == len(WORLDS),
            "three worlds must use distinct loopback origins")
    flows = plan.get("flows")
    require(isinstance(flows, list) and len(flows) == len(FLOW_IDS) and
            [f.get("id") for f in flows if isinstance(f, dict)] == list(FLOW_IDS),
            "fixed ordinary flow set differs")
    for flow in flows:
        ident = flow["id"]
        if ident == "contract_config_query":
            require(set(flow) == {"id", "request", "block_hash", "address"} and
                    isinstance(flow["request"], dict) and
                    set(flow["request"]) == {"scAddress", "funcName", "args", "value",
                                              "shouldBeSynced", "sameScState"} and
                    flow["request"]["funcName"] == "getContractConfig" and
                    flow["request"]["value"] == "0" and
                    flow["request"]["shouldBeSynced"] is True and
                    flow["request"]["sameScState"] is True and
                    isinstance(flow["request"]["args"], list) and
                    all(isinstance(v, str) and re.fullmatch(r"(?:[0-9a-f]{2})*", v)
                        for v in flow["request"]["args"]) and
                    isinstance(flow["block_hash"], str) and HEX64.fullmatch(flow["block_hash"]) and
                    isinstance(flow["address"], str) and ADDRESS.fullmatch(flow["address"]) and
                    flow["address"] == ESDT_SC_ADDRESS and
                    flow["request"]["scAddress"] == flow["address"],
                    "getContractConfig query differs")
        else:
            require(set(flow) == {"id", "encoded_transaction_hex", "tx_hash", "block_nonce"} and
                    isinstance(flow["encoded_transaction_hex"], str) and
                    re.fullmatch(r"(?:[0-9a-f]{2})+", flow["encoded_transaction_hex"]) and
                    isinstance(flow["tx_hash"], str) and HEX64.fullmatch(flow["tx_hash"]) and
                    type(flow["block_nonce"]) is int and flow["block_nonce"] >= 0,
                    f"{ident} encoded input or committed coordinates missing")
            signed = parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))
            require(isinstance(signed, dict) and
                    {"nonce", "value", "receiver", "sender", "gasPrice", "gasLimit",
                     "chainID", "version", "signature"} <= set(signed) and
                    type(signed["nonce"]) is int and signed["nonce"] >= 0 and
                    type(signed["gasLimit"]) is int and signed["gasLimit"] > 0 and
                    signed["chainID"] == "local-testnet" and
                    signed["version"] == 1 and
                    isinstance(signed["signature"], str) and
                    re.fullmatch(r"[0-9a-f]{128}", signed["signature"]),
                    f"{ident} signed encoded transaction missing")
    return digest(canonical({key: plan[key] for key in
                             ("upstream_commit", "node_commit", "deploy_commit",
                              "genesis_sha256", "enable_epochs_sha256", "prestate_sha256",
                              "sdk_runtime_sha256",
                              "flows")}))


def native_original_hash(signed, runtime_sha256):
    """Use the already sealed P7 SDK hash codec; never hash raw JSON bytes."""
    assembly_name = os.environ.get("DRWA_STEP4_SDK_ASSEMBLY")
    require(assembly_name, "sealed SDK assembly unavailable")
    try:
        assembly = Path(assembly_name).resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError("sealed SDK assembly unavailable") from None
    manifest = assembly / "p7-runtime.sha256"
    require(manifest.is_file() and not manifest.is_symlink(), "SDK runtime seal unavailable")
    try:
        listing = manifest.read_bytes()
    except OSError:
        raise ValueError("SDK runtime seal unavailable") from None
    require(digest(listing) == runtime_sha256, "SDK runtime seal differs")
    rows = [line.split("  ", 1) for line in listing.decode("ascii").splitlines()]
    names = {name for _, name in rows}
    require(len(rows) == len(names) and
            names in (set(SDK_MEMBERS), set(SDK_MEMBERS) | {SDK_SIGNING_MEMBER}),
            "SDK runtime member census differs")
    codec_bytes = None
    for expected, name in rows:
        path = assembly / name
        require(HEX64.fullmatch(expected) and path.is_file() and not path.is_symlink(),
                "SDK runtime member differs")
        try:
            member = path.read_bytes()
        except OSError:
            raise ValueError("SDK runtime member differs") from None
        require(digest(member) == expected, "SDK runtime member differs")
        if name == SDK_MEMBERS[1]:
            codec_bytes = member
    codec = assembly / SDK_MEMBERS[1]
    require(codec_bytes == (Path(__file__).parent / "p7-hash-original.mjs").read_bytes(),
            "SDK hash codec differs from pinned Deploy source")
    try:
        result = subprocess.run(["node", str(codec)], input=canonical(signed), capture_output=True,
                                cwd=codec.parent, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("native SDK hash unavailable") from None
    require(result.returncode == 0 and HEX64.fullmatch(result.stdout.decode("ascii").strip()),
            "native SDK hash unavailable")
    return result.stdout.decode("ascii").strip()


def bind_transactions(plan):
    for flow in plan["flows"]:
        if flow["id"] == "contract_config_query":
            continue
        signed = parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))
        require(native_original_hash(signed, plan["sdk_runtime_sha256"]) == flow["tx_hash"],
                f"{flow['id']}: signed bytes do not produce fetched native hash")


def requests_for(plan):
    requests = {}
    for flow in plan["flows"]:
        ident = flow["id"]
        if ident == "contract_config_query":
            requests[ident + ".query"] = ("POST", "/vm-values/query?blockHash=" +
                                           flow["block_hash"], canonical(flow["request"]))
            requests[ident + ".account"] = ("GET", "/address/" + flow["address"] +
                                             "?onFinalBlock=true", None)
        else:
            requests[ident + ".transaction"] = ("GET", "/transaction/" + flow["tx_hash"] +
                                                 "?withResults=true", None)
            requests[ident + ".block"] = ("GET", "/block/by-nonce/" +
                                           str(flow["block_nonce"]) +
                                           "?withTxs=true&withLogs=true", None)
        if ident == "post_restart_transfer":
            requests[ident + ".status"] = ("GET", "/node/status", None)
    return requests


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        raise ValueError("API redirect refused")


def fetch_world(base, requests):
    loopback_base(base)
    opener = build_opener(ProxyHandler({}), NoRedirect())
    result = {}
    for key, (method, path, body) in requests.items():
        request = Request(base + path, data=body, method=method,
                          headers={"Content-Type": "application/json"} if body else {})
        with opener.open(request, timeout=15) as response:
            require(response.geturl() == base + path and response.status == 200,
                    "API origin, path or status differs")
            raw = response.read(64 * 1024 * 1024 + 1)
        require(len(raw) <= 64 * 1024 * 1024, "API response exceeds capture bound")
        result[key] = raw.hex()
    return result


def block_transaction_hashes(block):
    miniblocks = block.get("miniBlocks")
    require(isinstance(miniblocks, list), "block miniblocks missing")
    rows = []
    for miniblock in miniblocks:
        require(isinstance(miniblock, dict) and isinstance(miniblock.get("transactions", []), list),
                "block miniblock transaction list malformed")
        rows.extend(miniblock.get("transactions", []))
    return [row if isinstance(row, str) else row.get("hash") if isinstance(row, dict) else None
            for row in rows]


def validate_response(key, response, plan):
    require(isinstance(response, str) and re.fullmatch(r"(?:[0-9a-f]{2})+", response),
            f"{key}: raw API bytes missing")
    response = parse_json(bytes.fromhex(response))
    require(isinstance(response, dict) and response.get("code") == "successful" and
            response.get("error") in (None, "") and isinstance(response.get("data"), dict),
            f"{key}: successful API response missing")
    data = response["data"]
    flow = next(item for item in plan["flows"] if key.startswith(item["id"] + "."))
    if key.endswith(".transaction"):
        tx = data.get("transaction")
        require(isinstance(tx, dict) and tx.get("hash") == flow["tx_hash"] and
                isinstance(tx.get("blockHash"), str) and HEX64.fullmatch(tx["blockHash"]) and
                "gasUsed" in tx and "fee" in tx and "smartContractResults" in tx and
                "logs" in tx and "receipt" in tx and
                ("refund" in tx or "initiallyPaidFee" in tx or
                 isinstance(tx["receipt"], dict) and "value" in tx["receipt"]),
                f"{key}: transaction or ordinary fee/result fields missing")
    elif key.endswith(".block"):
        block = data.get("block")
        require(isinstance(block, dict) and isinstance(block.get("stateRootHash"), str) and
                block["stateRootHash"] and block.get("nonce") == flow["block_nonce"],
                f"{key}: block nonce or state root missing")
        require(isinstance(block.get("hash"), str) and HEX64.fullmatch(block["hash"]) and
                block_transaction_hashes(block).count(flow["tx_hash"]) == 1,
                f"{key}: signed transaction absent from block")
    elif key.endswith(".query"):
        require(isinstance(data.get("data"), dict), f"{key}: VM query result missing")
    elif key.endswith(".account"):
        require(isinstance(data.get("account"), dict) and
                data["account"].get("address") == ESDT_SC_ADDRESS,
                f"{key}: system-contract account identity missing")
    elif key.endswith(".status"):
        require(isinstance(data.get("metrics"), dict), f"{key}: node status missing")


def compare(plan, captures):
    input_hash = validate_plan(plan)
    bind_transactions(plan)
    expected = set(requests_for(plan))
    require(isinstance(captures, dict) and set(captures) == set(WORLDS),
            "missing or extra world capture")
    encoded = {}
    for name in WORLDS:
        record = captures[name]
        require(isinstance(record, dict) and record.get("world") == name and
                record.get("input_set_sha256") == input_hash and
                isinstance(record.get("responses"), dict) and
                set(record["responses"]) == expected,
                f"{name}: input set or response census differs")
        encoded[name] = {}
        for key, response in record["responses"].items():
            validate_response(key, response, plan)
            encoded[name][key] = bytes.fromhex(response)
        for flow in plan["flows"]:
            if flow["id"] == "contract_config_query":
                continue
            stem = flow["id"]
            tx = parse_json(encoded[name][stem + ".transaction"])["data"]["transaction"]
            block = parse_json(encoded[name][stem + ".block"])["data"]["block"]
            require(tx["blockHash"] == block["hash"],
                    f"{name}: transaction and block identity differ")
    for key in sorted(expected):
        reference = encoded[WORLDS[0]][key]
        for name in WORLDS[1:]:
            require(encoded[name][key] == reference,
                    f"ordinary parity differs: {key}: upstream vs {name}")
    return {"schema": 1, "status": "PASS", "input_set_sha256": input_hash,
            "collector_sha256": digest(Path(__file__).read_bytes()),
            "candidate": {key: plan[key] for key in
                          ("upstream_commit", "node_commit", "deploy_commit")},
            "response_sha256": {name: {key: digest(raw) for key, raw in sorted(encoded[name].items())}
                                for name in WORLDS}}


def seal(output, plan, captures):
    result = compare(plan, captures)
    output = Path(output)
    require(not output.exists(), "output path already exists")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".ordinary-worlds-", dir=output.parent) as tmp:
        stage = Path(tmp)
        members = {"PLAN.json": canonical(plan) + b"\n",
                   "COMPARISON.json": canonical(result) + b"\n"}
        for name in WORLDS:
            members[name.upper() + ".json"] = canonical(captures[name]) + b"\n"
        for name, raw in members.items():
            (stage / name).write_bytes(raw)
        sums = "".join(f"{digest(raw)}  {name}\n" for name, raw in sorted(members.items()))
        (stage / "SHA256SUMS").write_text(sums, encoding="utf-8")
        os.rename(stage, output)
    return result


def main(argv):
    require(len(argv) == 4 and argv[0] in ("collect", "compare"),
            "usage: y15_ordinary_worlds.py collect|compare PLAN FIXTURE_DIR|'-' OUTPUT")
    mode, plan_file, fixture_dir, output = argv
    plan = parse_json(Path(plan_file).read_bytes())
    input_hash = validate_plan(plan)
    bind_transactions(plan)
    if mode == "collect":
        require(fixture_dir == "-", "collect takes '-' as fixture argument")
        requests = requests_for(plan)
        captures = {name: {"world": name, "input_set_sha256": input_hash,
                           "responses": fetch_world(plan["worlds"][name]["api"], requests)}
                    for name in WORLDS}
    else:
        base = Path(fixture_dir)
        captures = {name: parse_json((base / (name + ".json")).read_bytes())
                    for name in WORLDS}
    print(json.dumps(seal(output, plan, captures), sort_keys=True))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, TypeError, KeyError) as error:
        raise SystemExit("ordinary capture refused: " + str(error)) from None
