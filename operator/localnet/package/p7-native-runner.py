#!/usr/bin/env python3
"""One-shot P7 native original sender for a sealed synthetic loopback package.

The signer supplies exact signed proxy transaction JSON before sealing. This
runner never generates a signature, chooses gas, or retries a POST. Its output
is capture evidence, not an affirmative P7 oracle or transaction authority.
"""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
import urllib.request
import urllib.error

sys.dont_write_bytecode = True

GATEWAY = "http://127.0.0.1:7950"
PLAN = "p7/selected-originals.json"
HEX = re.compile(r"(?:[0-9a-f]{2})+")
HASH = re.compile(r"[0-9a-f]{64}")
ADDRESS = re.compile(r"erd1[0-9a-z]{58}")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def load(assembly, operation, expected_manifest, mode="campaign"):
    root = Path(assembly).resolve(strict=True)
    manifest_raw = (root / "manifest.json").read_bytes()
    require(HASH.fullmatch(expected_manifest) and sha(manifest_raw) == expected_manifest,
            "selected manifest hash differs")
    resolver = root / "public_manifest_paths.py"
    if not resolver.is_file(): resolver = Path(__file__).resolve().parent.parent / "public_manifest_paths.py"
    spec = importlib.util.spec_from_file_location("p7_selected_public_paths", resolver)
    paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
    manifest = paths.selected_runtime_manifest(root / "manifest.json", manifest_raw)
    verifier = Path(__file__).with_name("p7-static-review.py")
    spec = importlib.util.spec_from_file_location("p7_static_review", verifier)
    review_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(review_module)
    review = review_module.review(root)
    require(review["manifest_sha256"] == expected_manifest, "static package review differs")
    runtime = root / "p7-runtime.sha256"
    require(sha(runtime.read_bytes()) == manifest.get("p7_runtime_sha256"),
            "P7 SDK runtime inventory differs")
    checked = set()
    for line in runtime.read_text().splitlines():
        digest, name = line.split("  ", 1)
        require(HASH.fullmatch(digest) and name.startswith("runner-source/") and
                ".." not in Path(name).parts and sha((root / name).read_bytes()) == digest,
                "P7 SDK runtime member differs")
        checked.add(name)
    helper = "runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs"
    require(helper in checked and
            "runner-source/packages/multiversx-execution-driver/dist/index.js" in checked,
            "P7 SDK hash helper is not sealed")
    package = (root / "package").resolve(strict=True)
    require(Path(manifest["package_root"]).resolve(strict=True) == package, "package root differs")
    require(re.fullmatch(r"[0-9a-f]{40}", manifest["node"]["commit"]),
            "sealed node identity unavailable")
    member = manifest["members"].get(PLAN)
    require(member is not None, "selected P7 original packet is not sealed")
    packet_raw = (package / PLAN).read_bytes()
    require(sha(packet_raw) == member["sha256"] and len(packet_raw) == member["bytes"],
            "selected original packet differs")
    packet = json.loads(packet_raw)
    require(packet.get("schema") == "p7-selected-native-originals-v1" and
            packet.get("scope") == "SYNTHETIC-LOOPBACK-ONLY", "P7 packet scope differs")
    rows = packet.get("operations")
    require(isinstance(rows, list) and rows and all(isinstance(x, dict) and
            type(x.get("id")) is str and re.fullmatch(r"[a-z0-9-]+", x["id"]) for x in rows) and
            len({x["id"] for x in rows}) == len(rows), "selected P7 operation IDs differ")
    if mode == "op01":
        require(len(rows) == 1 and rows[0]["id"] == "op01-registration" and
                rows[0].get("kind") == "registration" and operation == "op01-registration",
                "OP01 requires one selected registration original")
    elif mode == "campaign":
        require({"registration", "holder", "paid-transfer"} <= {x.get("kind") for x in rows},
                "registration, holder and paid originals required")
    else:
        raise ValueError("unrecognised original selection mode")
    for item in rows:
        validate(item)
        result = subprocess.run(["node", str(root / helper)],
                                input=json.dumps(item["signed_transaction"]), text=True,
                                capture_output=True, timeout=10, check=False,
                                cwd=root / "runner-source/packages/multiversx-execution-driver")
        require(result.returncode == 0 and result.stdout.strip() == item["expected_hash"],
                "selected signed original hash differs")
    selected = [x for x in rows if x["id"] == operation]
    require(len(selected) == 1, "selected P7 operation is absent")
    row = selected[0]
    return root, sha(manifest_raw), sha(packet_raw), row


def validate(row):
    kind = row["kind"]
    tx = row["signed_transaction"]
    require(isinstance(tx, dict) and set(tx) == {"nonce", "value", "receiver", "sender",
            "gasPrice", "gasLimit", "data", "chainID", "version", "signature"},
            "signed native transaction fields differ")
    require(tx["chainID"] == "local-testnet" and type(tx["version"]) is int and tx["version"] > 0,
            "local chain/version required")
    require(all(type(tx[x]) is int and tx[x] >= 0 for x in ("nonce", "gasPrice", "gasLimit")) and
            tx["gasPrice"] > 0 and tx["gasLimit"] > 0, "native nonce/gas unavailable")
    require(type(tx["value"]) is str and re.fullmatch(r"0|[1-9][0-9]*", tx["value"]),
            "native value unavailable")
    require(all(type(tx[x]) is str and ADDRESS.fullmatch(tx[x]) for x in ("sender", "receiver")),
            "native sender/receiver unavailable")
    require(type(tx["signature"]) is str and re.fullmatch(r"[0-9a-f]{128}", tx["signature"]),
            "signed original unavailable")
    require(type(tx["data"]) is str, "native call data unavailable")
    data = base64.b64decode(tx["data"], validate=True)
    require(base64.b64encode(data).decode() == tx["data"] and data.isascii(), "noncanonical call data")
    parts = data.decode("ascii").split("@")
    require(all(HEX.fullmatch(x) for x in parts[1:]), "noncanonical native arguments")
    if kind == "registration":
        require(len(parts) == 4 and parts[0] == "DRWARegisterToken" and
                HASH.fullmatch(parts[1]) and int(tx["value"]) > 0,
                "registration original differs")
    elif kind == "holder":
        require(len(parts) == 3 and parts[0] in
                ("DRWASetEligibilityDecision", "DRWASetFinancialCrimeDecision") and tx["value"] == "0",
                "holder original differs")
    elif kind == "paid-transfer":
        require(len(parts) == 3 and parts[0] == "ESDTTransfer" and tx["value"] == "0" and
                int(parts[2], 16) > 0, "paid transfer original differs")
    elif kind == "open":
        require(len(parts) == 3 and parts[0] == "DRWAOpenProgram" and tx["value"] == "0",
                "OPEN original differs")
    elif kind == "selected-call":
        require(type(row.get("expected_call")) is str and
                re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,127}", row["expected_call"]) and
                row["expected_call"] not in ("DRWARegisterToken", "DRWASetEligibilityDecision",
                                             "DRWASetFinancialCrimeDecision", "ESDTTransfer",
                                             "DRWAOpenProgram") and
                parts[0] == row["expected_call"],
                "selected native call differs")
    else:
        raise ValueError("unrecognised protected original")
    require(type(row.get("expected_hash")) is str and HASH.fullmatch(row["expected_hash"]),
            "signed original hash unavailable")
    require(type(row.get("receipt_poll_attempts")) is int and
            1 <= row["receipt_poll_attempts"] <= 3600 and
            type(row.get("receipt_poll_interval_seconds")) is int and
            1 <= row["receipt_poll_interval_seconds"] <= 3600,
            "selected receipt observation bound unavailable")
    reads = row.get("native_readbacks")
    require(isinstance(reads, list) and reads and all(type(x) is str and
            (re.fullmatch(r"/address/erd1lllllllllllllllllllllllllllllllllllllllllllllllllllsckry7t/key/[0-9a-f]+\?forced-shard-id=(?:[0-2]|4294967295)&blockNonce=[0-9]+", x) or
             re.fullmatch(r"/address/erd1[0-9a-z]{58}/key/[0-9a-f]+\?blockNonce=[0-9]+", x) or
             re.fullmatch(r"/block/(?:[0-2]|4294967295)/by-hash/[0-9a-f]{64}\?withTxs=true", x)) for x in reads),
            "selected native readback routes unavailable")


def require_remaining(deadline, label):
    remaining = deadline - time.monotonic()
    require(remaining > 0, label + " wall limit exceeded")
    return remaining


def retain_late(path, destination, raw):
    selected = Path(destination)
    require(re.fullmatch(r"LATE-(?:PROCESS-STATUS-[0-9]{4}|RECEIPT)\.json", selected.name)
            and selected.parent.is_dir() and not selected.is_symlink(),
            "native late-response evidence path differs")
    with selected.open("x") as output:
        json.dump({"status": "AMBIGUOUS; NO RESEND", "route": path,
                   "raw_response_base64": base64.b64encode(raw).decode(),
                   "raw_sha256": hashlib.sha256(raw).hexdigest()}, output, sort_keys=True)
        output.write("\n")


def request(path, payload=None, *, deadline=None, late_path=None):
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    req = urllib.request.Request(GATEWAY + path, data=payload,
                                 headers={"Content-Type": "application/json"} if payload else {})
    if deadline is not None:
        require(late_path is not None, "native late-response destination absent")
        require_remaining(deadline, "native receipt observation")
    if deadline is not None:
        previous_timer = signal.getitimer(signal.ITIMER_REAL)
        require(previous_timer[0] == 0, "native receipt wall timer already occupied")
        previous_handler = signal.getsignal(signal.SIGALRM)
        def expired(_signum, _frame):
            raise TimeoutError("native receipt observation wall limit exceeded")
        signal.signal(signal.SIGALRM, expired)
    raw = None
    try:
        try:
            if deadline is not None:
                remaining = require_remaining(deadline, "native receipt observation")
                signal.setitimer(signal.ITIMER_REAL, remaining)
            with opener.open(req, timeout=min(5, remaining) if deadline is not None else 5) as response:
                require(response.url == GATEWAY + path, "gateway redirect refused")
                raw = response.read(2097153)
                require(len(raw) <= 2097152, "native gateway response byte limit exceeded")
        finally:
            if deadline is not None:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, previous_handler)
    except TimeoutError:
        if deadline is not None and raw is not None:
            retain_late(path, late_path, raw)
        raise
    if deadline is not None and time.monotonic() >= deadline:
        retain_late(path, late_path, raw)
        raise TimeoutError("native receipt observation wall limit exceeded")
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeError):
        if deadline is not None and time.monotonic() >= deadline:
            retain_late(path, late_path, raw)
            raise TimeoutError("native receipt observation wall limit exceeded")
        raise
    if deadline is not None and time.monotonic() >= deadline:
        retain_late(path, late_path, raw)
        raise TimeoutError("native receipt observation wall limit exceeded")
    require(body.get("code") == "successful" and not body.get("error"), "native gateway refused " + path)
    return body["data"]


# The gateway's exact answer while no observer knows an accepted original yet
# (proxy ErrTransactionNotFound -> HTTP 500 internal_issue).
NOT_YET_KNOWN = {"data": None, "error": "transaction not found", "code": "internal_issue"}


def not_yet_known(exc):
    """A PENDING record for exactly that answer; None for every other error."""
    if not isinstance(exc, urllib.error.HTTPError) or exc.code != 500 or exc.fp is None:
        return None
    raw = exc.read(4097)
    try:
        body = json.loads(raw)
    except (ValueError, UnicodeError):
        return None
    if len(raw) > 4096 or body != NOT_YET_KNOWN:
        return None
    return {"status": "PENDING-NOT-YET-KNOWN", "gateway_http_status": 500, "gateway_body": body,
            "gateway_body_sha256": hashlib.sha256(raw).hexdigest()}


def submit(root, manifest_sha, packet_sha, row, output):
    output = Path(output)
    output.mkdir(mode=0o700)
    # An exclusive attempt marker is created before the sole POST. Rerunning
    # after an ambiguous response cannot silently submit the same original.
    attempts = root / "p7-attempts"
    attempts.mkdir(mode=0o700, exist_ok=True)
    attempt = attempts / (row["id"] + ".json")
    with attempt.open("x") as f:
        json.dump({"manifest_sha256": manifest_sha, "packet_sha256": packet_sha,
                   "operation": row["id"], "expected_hash": row["expected_hash"],
                   "status": "SUBMISSION MAY BE AMBIGUOUS"}, f, sort_keys=True)
        f.write("\n")
    (output / "ATTEMPT.json").write_bytes(attempt.read_bytes())
    config = request("/network/config")["config"]
    require(config.get("erd_chain_id") == "local-testnet", "gateway chain differs")
    payload = json.dumps(row["signed_transaction"], separators=(",", ":")).encode()
    posted = False
    try:
        posted = True
        sent = request("/transaction/send", payload)
        require(sent.get("txHash") == row["expected_hash"], "gateway hash differs from signed original")
    except Exception as exc:
        (output / "SEND_ERROR.txt").write_text(type(exc).__name__ + ": " + str(exc) + "\n")
        raise
    finally:
        require(posted, "no native submission attempted")
    receipt = None
    deadline = time.monotonic() + row["receipt_poll_attempts"] * 5 + \
        max(0, row["receipt_poll_attempts"] - 1) * row["receipt_poll_interval_seconds"]
    for attempt in range(row["receipt_poll_attempts"]):
        require_remaining(deadline, "native receipt observation")
        try:
            status = request("/transaction/" + row["expected_hash"] + "/process-status",
                             deadline=deadline,
                             late_path=output / f"LATE-PROCESS-STATUS-{attempt:04d}.json")
        except urllib.error.HTTPError as exc:
            status = not_yet_known(exc)
            if status is None:
                raise
            (output / f"PENDING-PROCESS-STATUS-{attempt:04d}.json").write_text(
                json.dumps(status, sort_keys=True) + "\n")
        if time.monotonic() >= deadline:
            (output / f"LATE-PROCESS-STATUS-{attempt:04d}.json").write_text(
                json.dumps({"status": "AMBIGUOUS; NO RESEND", "response": status}, sort_keys=True) + "\n")
            raise ValueError("native receipt observation wall limit exceeded")
        if status.get("status") in ("success", "fail", "invalid"):
            require_remaining(deadline, "native receipt observation")
            receipt = request("/transaction/" + row["expected_hash"] + "?withResults=true",
                              deadline=deadline, late_path=output / "LATE-RECEIPT.json")
            if time.monotonic() >= deadline:
                (output / "LATE-RECEIPT.json").write_text(
                    json.dumps({"status": "AMBIGUOUS; NO RESEND", "response": receipt}, sort_keys=True) + "\n")
                raise ValueError("native receipt observation wall limit exceeded")
            break
        if attempt + 1 < row["receipt_poll_attempts"]:
            remaining = require_remaining(deadline, "native receipt observation")
            time.sleep(min(row["receipt_poll_interval_seconds"], remaining))
    require(receipt is not None, "native result unavailable; no resend")
    tx = receipt["transaction"]
    expected = row["signed_transaction"]
    for field in ("nonce", "value", "receiver", "sender", "gasPrice", "gasLimit", "data", "chainID", "version"):
        require(str(tx.get(field)) == str(expected[field]), "native receipt original differs: " + field)
    require(tx.get("hash") == row["expected_hash"], "native receipt hash differs")
    reads = {path: request(path) for path in row["native_readbacks"]}
    result = {"manifest_sha256": manifest_sha, "packet_sha256": packet_sha,
              "operation": row["id"], "hash": row["expected_hash"],
              "status": "CAPTURED; OWNER ORACLE PENDING", "receipt": receipt, "native_readbacks": reads}
    with (output / "CAPTURE.json").open("x") as f:
        json.dump(result, f, sort_keys=True, indent=2)
        f.write("\n")


def campaign_gate(manifest=None):
    """The campaign runner beside this file, which holds the shared DRWA enforcement gate.

    In the sealed package layout (p7/campaign-runner.py) the bytes must be the sealed member."""
    here = Path(__file__).resolve().parent
    for name in ("campaign-runner.py", "p7-campaign-runner.py"):
        source = here / name
        if source.is_file() and not source.is_symlink():
            if name == "campaign-runner.py" and manifest is not None:
                raw = source.read_bytes()
                require(manifest.get("members", {}).get("p7/campaign-runner.py") ==
                        {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)},
                        "DRWA enforcement gate is not the sealed member; nothing submitted")
            spec = importlib.util.spec_from_file_location("p7_native_enforcement_campaign", source)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise ValueError("DRWA enforcement gate unavailable; nothing submitted")


def main(argv):
    require(len(argv) in (5, 6) and argv[1] in ("preflight", "submit"),
            "usage: p7-native-runner.py preflight|submit ASSEMBLY OPERATION MANIFEST_SHA256 [NEW_OUTPUT]")
    require((argv[1] == "submit") == (len(argv) == 6), "submit requires a new output directory")
    root, manifest_sha, packet_sha, row = load(argv[2], argv[3], argv[4])
    if argv[1] == "preflight":
        print(json.dumps({"status": "OFFLINE-READY; NO SUBMISSION", "operation": row["id"],
                          "manifest_sha256": manifest_sha, "packet_sha256": packet_sha}, sort_keys=True))
    else:
        # C-META01: never send a DRWA original before an enforced chain; refuse at the bound.
        gate_root = Path(argv[5] + ".enforcement")
        gate_root.mkdir(mode=0o700)
        resolver = root / "public_manifest_paths.py"
        if not resolver.is_file(): resolver = Path(__file__).resolve().parent.parent / "public_manifest_paths.py"
        spec = importlib.util.spec_from_file_location("p7_selected_public_paths", resolver)
        paths = importlib.util.module_from_spec(spec); spec.loader.exec_module(paths)
        manifest = paths.selected_runtime_manifest(root / "manifest.json")
        campaign_gate(manifest).await_drwa_enforcement(root, manifest, gate_root)
        submit(root, manifest_sha, packet_sha, row, argv[5])


if __name__ == "__main__":
    main(sys.argv)
