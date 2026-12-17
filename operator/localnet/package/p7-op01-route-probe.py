#!/usr/bin/env python3
"""Read-only OP01 route rehearsal. No signer, proof frame or transaction send."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
ABSENT = "00" * 32
SYSTEM = "erd1lllllllllllllllllllllllllllllllllllllllllllllllllllsckry7t"
HASH = re.compile(r"[0-9a-f]{64}\Z")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def http_fetch(manifest, role, route, method="GET", payload=None):
    if role == "gateway":
        endpoint = "127.0.0.1:7950"
    else:
        require(role in {f"observer{i}" for i in range(4)}, "unselected probe role")
        selected = [item for item in manifest["roles"] if item["id"] == role]
        require(len(selected) == 1, "probe role identity differs")
        argv = selected[0]["argv"]
        require(argv.count("-rest-api-interface") == 1, "probe listener differs")
        endpoint = argv[argv.index("-rest-api-interface") + 1]
        require(endpoint == f"127.0.0.1:{10000 + int(role[-1])}", "probe is not loopback")
    require(route.startswith("/") and "//" not in route and ".." not in route,
            "probe path differs")
    url = "http://" + endpoint + route

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None,
                                     headers={"Content-Type": "application/json"} if payload is not None else {},
                                     method=method)
    try:
        response = opener.open(request, timeout=5)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        require(response.url == url, "probe redirect refused")
        raw = response.read(2097153)
        require(len(raw) <= 2097152, "probe response byte limit exceeded")
        return response.status, raw, url


def run_probe(manifest, plan, root, fetch=http_fetch):
    root = Path(root)
    root.mkdir(mode=0o700)
    require(not any(root.iterdir()), "probe output is not fresh")
    results = []

    def read(label, role, route, method="GET", payload=None, absent=False):
        require(re.fullmatch(r"[A-Z0-9-]+", label), "probe label differs")
        status, raw, url = fetch(manifest, role, route, method, payload)
        record = {"label": label, "role": role, "method": method, "url": url,
                  "http_status": status, "raw_base64": base64.b64encode(raw).decode(),
                  "raw_sha256": hashlib.sha256(raw).hexdigest()}
        with (root / (label + ".json")).open("x") as output:
            json.dump(record, output, sort_keys=True, indent=2)
            output.write("\n")
        results.append(record)
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeError):
            raise ValueError("probe route returned non-JSON: " + label) from None
        require(type(body) is dict and type(body.get("code")) is str and
                type(body.get("error")) is str,
                "probe API envelope differs: " + label)
        if absent:
            structured_error = (body["code"] != "successful" and status == 500 and
                                body["error"] != "" and body.get("data") is None)
            structured_pending = (body["code"] == "successful" and status == 200 and
                                  type(body.get("data")) is dict and
                                  (type(body["data"].get("status")) is str
                                   if label == "ABSENT-PROCESS-STATUS" else
                                   body["data"].get("transaction") is None))
            require(structured_error or structured_pending,
                    "probe absent-hash response differs: " + label)
        else:
            require(status == 200 and body["code"] == "successful" and
                    body["error"] == "" and type(body.get("data")) is dict,
                    "probe route refused: " + label)
        return body.get("data")

    meta = plan["breg_selection"]["genesis_meta_hash"]
    shard = plan["breg_selection"]["genesis_shard_hash"]
    require(HASH.fullmatch(meta) and HASH.fullmatch(shard), "probe genesis hashes differ")
    status = read("META-STATUS", "observer3", "/network/status")
    require(type(status.get("status")) is dict, "probe meta status shape differs")
    for role in ("observer0", "observer1", "observer2", "observer3"):
        health = read("HEALTH-" + role.upper(), role, "/node/status")
        require(type(health.get("metrics")) is dict, "probe node health shape differs")
    for role in ("observer0", "observer1", "observer2"):
        read("STATUS-" + role.upper(), role, "/network/status")
    meta_block = read("META-BLOCK", "observer3",
                      f"/block/by-hash/{meta}?withTxs=true")["block"]
    shard_block = read("SHARD-BLOCK", "observer1",
                       f"/block/by-hash/{shard}?withTxs=true")["block"]
    require(meta_block.get("hash") == meta and shard_block.get("hash") == shard,
            "probe native block-by-hash differs")
    for label, role, chosen in (("META", "observer3", meta),
                                ("SHARD", "observer1", shard)):
        by_nonce = read(f"{label}-NONCE", role,
                        "/block/by-nonce/0?withTxs=true&withLogs=true")
        require(by_nonce.get("block", {}).get("hash") == chosen,
                "probe native block-by-nonce differs")
    for label, role, kind, block_hash in (("META", "observer3", "metablock", meta),
                                          ("SHARD", "observer1", "shardblock", shard)):
        for fmt in ("raw", "json"):
            data = read(f"{label}-{fmt.upper()}", role,
                        f"/internal/{fmt}/{kind}/by-hash/{block_hash}")
            require("block" in data, "probe internal block shape differs")
    config = read("GATEWAY-CONFIG", "gateway", "/network/config")
    require(config.get("config", {}).get("erd_chain_id") == "local-testnet",
            "probe gateway chain differs")
    read("ABSENT-PROCESS-STATUS", "gateway",
         f"/transaction/{ABSENT}/process-status", absent=True)
    read("ABSENT-RECEIPT", "gateway",
         f"/transaction/{ABSENT}?withResults=true", absent=True)
    for index, row in enumerate(plan["steps"][:2]):
        address, role = row["sender"], row["payer_observer"]
        account = read(f"PAYER-{index}-ACCOUNT", role,
                       f"/address/{address}?onFinalBlock=true")
        account_data, info = account.get("account"), account.get("blockInfo")
        require(type(account_data) is dict and account_data.get("address") == address and
                type(account_data.get("nonce")) is int and
                type(account_data.get("balance")) is str and
                type(info) is dict and HASH.fullmatch(info.get("rootHash", "")),
                "probe payer account coordinate differs")
        balance = read(f"PAYER-{index}-BALANCE", role,
                       f"/address/{address}/balance?onFinalBlock=true")
        require(type(balance.get("balance")) is str and type(balance.get("blockInfo")) is dict,
                "probe payer balance shape differs")
        proof = read(f"PAYER-{index}-PROOF", role,
                     f"/proof/root-hash/{info['rootHash']}/address/{address}")
        require(type(proof.get("proof")) is list and type(proof.get("value")) is str,
                "probe account proof shape differs")
        verified = read(f"PAYER-{index}-VERIFY", role, "/proof/verify", "POST",
                        {"roothash": info["rootHash"], "address": address,
                         "proof": proof["proof"]})
        require(verified.get("ok") is True, "probe account proof verification failed")
    root_hash = meta_block.get("stateRootHash")
    key = plan["genesis_install"]["key_hex"]
    require(HASH.fullmatch(root_hash or "") and re.fullmatch(r"[0-9a-f]+", key),
            "probe G6 root/key differs")
    g6 = read("G6-FINAL-KEY", "observer3",
              f"/address/{SYSTEM}/key/{key}?onFinalBlock=true")
    require(type(g6.get("value")) is str and type(g6.get("blockInfo")) is dict,
            "probe native key response differs")
    read("G6-PROOF", "observer3",
         f"/proof/root-hash/{root_hash}/address/{SYSTEM}/key/{key}")
    with (root / "RESULT.json").open("x") as output:
        json.dump({"status": "READ-ROUTES-PROBED; NO SIGNING OR SUBMISSION",
                   "responses": len(results)}, output, sort_keys=True)
        output.write("\n")
    return results


def main(argv):
    if len(argv) != 4:
        raise SystemExit("usage: p7-op01-route-probe.py ASSEMBLY MANIFEST_SHA OUTPUT")
    assembly = Path(argv[1]).resolve(strict=True)
    spec = importlib.util.spec_from_file_location("op01", assembly / "package/p7/op01-runner.py")
    runner = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(runner)
    _, manifest, plan = runner.load_selected(assembly, argv[2])
    run_probe(manifest, plan, argv[3])


if __name__ == "__main__":
    main(sys.argv)
