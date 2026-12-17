#!/usr/bin/env python3
"""Exact-candidate P7 campaign driver. A plan is selected and sealed separately.

Each operation runs once into a fresh directory. A failed or ambiguous step is
never retried by this driver. The plan supplies originals, procedures and
numeric oracles; this code does not choose any of them.
"""
import csv
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import urllib.error
import urllib.request

# A sealed package must stay byte-identical even when this file is imported.
sys.dont_write_bytecode = True

HERE = Path(__file__).resolve().parent
native_path = HERE / "native-runner.py"
if not native_path.exists():
    native_path = HERE / "p7-native-runner.py"
spec = importlib.util.spec_from_file_location("p7_native_runner", native_path)
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
IDS = [f"{number:02d}" for number in range(1, 21)]
HASH = re.compile(r"[0-9a-f]{64}")
HEX = re.compile(r"(?:[0-9a-f]{2})+")
READ = re.compile(r"/(?:address/erd1lllllllllllllllllllllllllllllllllllllllllllllllllllsckry7t/(?:key/[0-9a-f]+|balance|nonce|esdt/[A-Za-z0-9-]+)\?forced-shard-id=(?:[0-2]|4294967295)&blockNonce=[0-9]+|address/erd1[0-9a-z]{58}/(?:key/[0-9a-f]+|balance|nonce|esdt/[A-Za-z0-9-]+)\?blockNonce=[0-9]+|block/(?:[0-2]|4294967295)/by-hash/[0-9a-f]{64}\?withTxs=true|transaction/[0-9a-f]{64}\?withResults=true)")
OBSERVER_READ = re.compile(r"/(?:block/by-nonce/[0-9]+\?withTxs=true&withLogs=true|block/by-hash/[0-9a-f]{64}\?withTxs=true|transaction/[0-9a-f]{64}\?withResults=true|node/status|network/status|address/erd1[0-9a-z]{58}(?:/(?:key/[0-9a-f]+|balance))?\?onFinalBlock=true|proof/root-hash/[0-9a-f]{64}/address/erd1[0-9a-z]{58}(?:/key/[0-9a-f]+)?)")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def member(root, manifest, name):
    require(name in manifest["members"] and not Path(name).is_absolute() and
            ".." not in Path(name).parts, "campaign member is not sealed: " + name)
    raw = (root / "package" / name).read_bytes()
    info = manifest["members"][name]
    require(info == {"sha256": digest(raw), "bytes": len(raw)}, "campaign member differs: " + name)
    return raw


def selected(root, manifest_sha, mode="campaign"):
    root = Path(root).resolve(strict=True)
    raw = (root / "manifest.json").read_bytes()
    require(HASH.fullmatch(manifest_sha) and digest(raw) == manifest_sha,
            "selected manifest differs")
    manifest = json.loads(raw)
    # Full member, native identity, loopback and topology review precedes
    # parsing any plan or evaluating any operation.
    review_spec = importlib.util.spec_from_file_location("p7_review", HERE / "p7-static-review.py")
    review = importlib.util.module_from_spec(review_spec)
    review_spec.loader.exec_module(review)
    require(review.review(root)["manifest_sha256"] == manifest_sha,
            "static review differs")
    require(mode in ("campaign", "op01"), "unrecognised campaign selection mode")
    operations_raw = member(root, manifest, "p7/operations.tsv")
    plan_raw = member(root, manifest, "p7/op01-plan.json" if mode == "op01" else "p7/campaign-plan.json")
    operations = list(csv.DictReader(operations_raw.decode().splitlines(), delimiter="\t"))
    required_ids = ["01"] if mode == "op01" else IDS
    require([row.get("op_id") for row in operations] == required_ids,
            "campaign operations order differs")
    plan = json.loads(plan_raw)
    require(plan.get("schema") == ("p7-op01-plan-v1" if mode == "op01" else "p7-round47-campaign-plan-v1") and
            plan.get("scope") == "SYNTHETIC-LOOPBACK-ONLY" and
            plan.get("operations_sha256") == digest(operations_raw),
            "campaign plan or operations pin differs")
    rows = plan.get("operations")
    require(type(rows) is list and [row.get("id") for row in rows] == required_ids,
            "campaign plan operation order differs")
    if mode == "op01":
        selection_raw = member(root, manifest, "p7/op01-selection.json")
        require(plan.get("selection_sha256") == digest(selection_raw),
                "OP01 selection differs from plan")
        validate_op01(plan, json.loads(selection_raw), root, manifest_sha)
    for row in rows:
        validate_operation(row, manifest)
        for step in row["steps"]:
            if step["kind"] == "submit":
                native.load(root, step["original"], manifest_sha, mode=mode)
    return root, manifest, plan, digest(plan_raw)


def validate_op01(plan, selection, root, manifest_sha):
    require(selection.get("schema") == "x68-p7-step01-c01-c02-synthetic-r1-v1",
            "OP01 R1 selection schema differs")
    c01, c02, economics = (selection.get(name) for name in ("C01", "C02", "C03_C04"))
    require(all(type(x) is dict for x in (c01, c02, economics)), "OP01 selection fields absent")
    target = c01.get("target_ceb")
    require(type(target) is dict and target.get("current_pointer_installed") is True and
            c01.get("fresh_native_creation_token_match") is True and
            all(type(c01.get(name)) is str and HEX.fullmatch(c01[name])
                for name in ("consumed_intent_id_hex", "type_specific_body_hex", "certificate_frame_hex")) and
            c01.get("D1_consent_and_all_shard_role_effect") is not None and
            c01.get("D2_current_profile_manifest_lineage") is not None,
            "OP01 current C01 intent/frame/pointer unavailable")
    require(type(target.get("token")) is str and target["token"] and
            type(plan.get("target_ceb_sha256")) is str and
            plan.get("target_token") == target["token"] and
            plan.get("target_ceb_sha256") == target.get("sha256") and
            HASH.fullmatch(plan["target_ceb_sha256"]), "OP01 target CEB/token differs")
    issuer = c02.get("public_issuer_address_bech32")
    require(type(issuer) is str and re.fullmatch(r"erd1[0-9a-z]{58}", issuer) and
            plan.get("issuer_address") == issuer and
            c02.get("matching_signer_possession_proof") is not None and
            c02.get("package_scoped_custody_appointment") is not None and
            c02.get("funded_payer_prestate") is not None and
            economics.get("numerical_fee_refund_and_post_balance") is not None,
            "OP01 signer custody or numeric payer oracle unavailable")
    row = plan["operations"][0]
    steps = row.get("steps")
    require(type(steps) is list and
            len([s for s in steps if s.get("kind") == "submit"]) == 1 and
            any(s.get("kind") == "read" for s in steps) and
            any(s.get("id") == "breg" and s.get("kind") == "procedure" and
                s.get("member") == "p7/procedures/op01-breg.py" for s in steps),
            "OP01 receipt, B_reg and readback path incomplete")
    send_index = next(i for i, s in enumerate(steps) if s.get("kind") == "submit")
    breg_index = next(i for i, s in enumerate(steps) if s.get("id") == "breg")
    require(steps[send_index].get("original") == "op01-registration" and
            breg_index > send_index and
            any(i < send_index and s.get("kind") == "read" for i, s in enumerate(steps)) and
            any(i > breg_index and s.get("kind") == "read" for i, s in enumerate(steps)),
            "OP01 prestate, original or retained poststate ordering differs")
    _, _, _, original = native.load(root, "op01-registration", manifest_sha, mode="op01")
    tx = original["signed_transaction"]
    parts = base64.b64decode(tx["data"], validate=True).decode().split("@")
    require(tx["sender"] == issuer and original["expected_hash"] == economics.get("signed_original_hash") and
            parts[1:] == [c01["consumed_intent_id_hex"], c01["type_specific_body_hex"],
                          c01["certificate_frame_hex"]],
            "OP01 signed original does not bind issuer and C01 arguments")


def validate_operation(row, manifest):
    require(set(row) == {"id", "steps", "assertions", "authority"} and
            isinstance(row["authority"], str) and row["authority"],
            "operation authority reference is absent")
    steps = row["steps"]
    require(type(steps) is list and steps and len({s.get("id") for s in steps}) == len(steps),
            "operation steps absent or duplicated")
    for step in steps:
        require(type(step) is dict and type(step.get("id")) is str and
                re.fullmatch(r"[a-z][a-z0-9-]*", step["id"]), "step id differs")
        kind = step.get("kind")
        if kind == "submit":
            require(set(step) == {"id", "kind", "original"} and
                    re.fullmatch(r"[a-z0-9-]+", step["original"]),
                    "selected signed original reference differs")
        elif kind == "read":
            require(set(step) == {"id", "kind", "paths"} and type(step["paths"]) is list and
                    step["paths"] and all(type(p) is str and READ.fullmatch(p) for p in step["paths"]),
                    "native read route differs")
        elif kind == "observer-read":
            require(set(step) == {"id", "kind", "role", "paths"} and
                    step["role"] in {f"observer{i}" for i in range(4)} and
                    type(step["paths"]) is list and step["paths"] and
                    all(type(p) is str and OBSERVER_READ.fullmatch(p) for p in step["paths"]),
                    "sealed observer read route differs")
        elif kind == "procedure":
            path = step.get("member")
            require(set(step) == {"id", "kind", "member", "args", "timeout_seconds"} and type(path) is str and
                    re.fullmatch(r"p7/procedures/[a-z0-9-]+\.py", path) and
                    path in manifest["members"] and type(step["args"]) is list and
                    all(type(a) is str and re.fullmatch(r"[a-zA-Z0-9_./:-]+", a) for a in step["args"]) and
                    type(step["timeout_seconds"]) is int and 1 <= step["timeout_seconds"] <= 3600,
                    "selected sealed procedure differs")
        else:
            raise ValueError("unrecognised campaign step")
    assertions = row["assertions"]
    require(type(assertions) is list and assertions, "source-bound assertions required")
    for assertion in assertions:
        require(type(assertion) is dict and assertion.get("kind") in ("eq", "integer-delta", "integer-eq") and
                type(assertion.get("left")) is str,
                "campaign assertion differs")
        valid = ({"kind", "left", "expected"} if assertion["kind"] == "integer-eq" else
                 {"kind", "left", "right", "expected"} if assertion["kind"] == "integer-delta" else
                 {"kind", "left", "right"})
        require(set(assertion) == valid, "campaign assertion fields differ")
        pointers = [assertion["left"]] + ([assertion["right"]] if "right" in assertion else [])
        require(all(type(pointer) is str and
                    (any(pointer.startswith("/" + step["id"] + "/") for step in steps) or
                     any(pointer.startswith("/OP" + old + "/") for old in IDS[:IDS.index(row["id"])]))
                    for pointer in pointers),
                "campaign assertion references an absent step")
        if assertion["kind"] in ("integer-delta", "integer-eq"):
            require(type(assertion.get("expected")) is int, "numeric oracle is not selected")


def field(capture, pointer):
    require(pointer.startswith("/") and "~" not in pointer, "capture pointer differs")
    value = capture
    for part in pointer.split("/")[1:]:
        if type(value) is list:
            require(part.isdecimal() and int(part) < len(value), "capture list item is absent: " + pointer)
            value = value[int(part)]
        else:
            require(type(value) is dict and part in value, "capture field is absent: " + pointer)
            value = value[part]
    return value


def assert_results(capture, assertions):
    def decimal(value):
        require((type(value) is int and value >= 0) or
                (type(value) is str and re.fullmatch(r"0|[1-9][0-9]*", value)),
                "numeric source is not a canonical nonnegative integer")
        return int(value)
    for item in assertions:
        left = field(capture, item["left"])
        if item["kind"] == "eq":
            right = field(capture, item["right"])
            require(left == right, "campaign equality oracle failed")
        elif item["kind"] == "integer-eq":
            require(decimal(left) == item["expected"], "campaign numeric oracle failed")
        else:
            right = field(capture, item["right"])
            require(decimal(left) - decimal(right) == item["expected"],
                    "campaign numeric oracle failed")


def observer_request(manifest, role_id, path):
    require(role_id in {f"observer{i}" for i in range(4)} and OBSERVER_READ.fullmatch(path),
            "observer route differs")
    roles = [role for role in manifest["roles"] if role["id"] == role_id]
    require(len(roles) == 1, "sealed observer role differs")
    argv = roles[0]["argv"]
    require(argv.count("-rest-api-interface") == 1, "sealed observer listener differs")
    endpoint = argv[argv.index("-rest-api-interface") + 1]
    require(endpoint == "127.0.0.1:" + str(10000 + int(role_id[-1])),
            "sealed observer listener is not selected loopback")
    url = "http://" + endpoint + path

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)

    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    with opener.open(urllib.request.Request(url, method="GET"), timeout=5) as response:
        require(response.url == url, "observer redirect refused")
        body = json.load(response)
    require(body.get("code") == "successful" and not body.get("error"),
            "native observer refused " + role_id + path)
    return body["data"]


def verify_op01_breg(plan, manifest, receipt_hash, observed):
    require(type(observed) is dict and observed.get("schema") == "p7-op01-breg-v1" and
            observed.get("original_hash") == receipt_hash and
            observed.get("token") == plan["target_token"] and
            observed.get("first_leg") == "REGISTRATION_APPLIED",
            "OP01 first native registration LEG is unavailable")
    block = observed.get("b_reg")
    context = observed.get("selected_context")
    require(type(block) is dict and type(context) is dict and
            all(type(block.get(name)) is str and HASH.fullmatch(block[name])
                for name in ("hash", "parent_hash", "root_hash")) and
            type(block.get("nonce")) is int and block["nonce"] >= 0 and
            type(block.get("shard")) is int and 0 <= block["shard"] <= 2 and
            context.get("complete") is True and
            context.get("b_reg_hash") == block["hash"] and
            context.get("parent_hash") == block["parent_hash"] and
            context.get("shard") == block["shard"] and
            all(type(context.get(name)) is str and HASH.fullmatch(context[name])
                for name in ("pre_hash", "post_hash", "genesis_hash")) and
            all(type(context.get(name)) is int and context[name] >= 0
                for name in ("pre_nonce", "post_nonce")) and
            type(context.get("domain_hex")) is str and
            context["domain_hex"] == plan["breg_selection"]["domain_hex"] and
            type(observed.get("applied")) is dict and
            all(type(observed["applied"].get(name)) is str and
                HASH.fullmatch(observed["applied"][name])
                for name in ("effect_id", "leg_id")) and
            observed["applied"].get("function") in
            ("ESDTSetTokenType", "ESDTUnSetBurnRoleForAll"),
            "OP01 complete B_reg selected-meta context unavailable")
    role = "observer" + str(block["shard"])
    header = observer_request(manifest, role,
                              "/block/by-nonce/" + str(block["nonce"]) + "?withTxs=true&withLogs=true")["block"]
    metrics = observer_request(manifest, role, "/network/status")["status"]
    require(header.get("hash") == block["hash"] and
            header.get("nonce") == block["nonce"] and
            header.get("shard") == block["shard"] and
            header.get("stateRootHash") == block["root_hash"] and
            header.get("status") == "on-chain" and
            type(metrics.get("erd_highest_final_nonce")) is int and
            metrics["erd_highest_final_nonce"] >= block["nonce"],
            "OP01 B_reg is not independently final at selected observer")
    observed["observer_block"] = header
    observed["observer_final_nonce"] = metrics["erd_highest_final_nonce"]


def drwa_enforcement_gate(manifest=None):
    """The OP01 runner's enforcement gate, beside this file (package or source name).

    In the sealed package layout (p7/op01-runner.py) the bytes must be the sealed member."""
    here = Path(__file__).resolve().parent
    for name in ("op01-runner.py", "p7-op01-runner.py"):
        source = here / name
        if source.is_file() and not source.is_symlink():
            if name == "op01-runner.py" and manifest is not None:
                raw = source.read_bytes()
                require(manifest.get("members", {}).get("p7/op01-runner.py") ==
                        {"sha256": digest(raw), "bytes": len(raw)},
                        "DRWA enforcement gate is not the sealed member; nothing submitted")
            spec = importlib.util.spec_from_file_location("p7_op01_enforcement_gate", source)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise ValueError("DRWA enforcement gate unavailable; nothing submitted")


def await_drwa_enforcement(root, manifest, run_root):
    """C-META01: never submit a DRWA original before every shard and the metachain
    show the enforced, consecutive V3 blocks the OP01 runner requires."""
    gate = drwa_enforcement_gate(manifest)

    class EnforcementIO:
        def observe(self, selected_manifest, role, path):
            return observer_request(selected_manifest, role, path)

        def enforcement_requirement(self, selected_manifest):
            return gate.enforcement_requirement(root, selected_manifest)

    return gate.await_enforcement(EnforcementIO(), manifest, run_root)


def run(root, manifest, plan_sha, row, run_root, authority_file, authority_sha,
        plan=None):
    require(HASH.fullmatch(authority_sha), "authority packet SHA-256 required")
    authority_raw = Path(authority_file).read_bytes()
    require(digest(authority_raw) == authority_sha, "authority packet differs")
    authority = json.loads(authority_raw)
    require(authority.get("schema") == "p7-round47-authority-v1" and
            authority.get("manifest_sha256") == digest((root / "manifest.json").read_bytes()) and
            authority.get("plan_sha256") == plan_sha and
            row["authority"] in authority.get("grants", []),
            "exact operation authority absent")
    run_root = Path(run_root)
    run_root.mkdir(mode=0o700, parents=False)
    index = IDS.index(row["id"])
    prior_captures = {}
    for old in IDS[:index]:
        previous = run_root.parent / ("OP" + old) / "RESULT.json"
        require(previous.is_file(), "preceding operation evidence absent")
        prior = json.loads(previous.read_text())
        prior_raw = (previous.parent / "CAPTURE.json").read_bytes()
        require(prior.get("status") == "ORACLES-PASS" and
                prior.get("manifest_sha256") == authority["manifest_sha256"] and
                prior.get("plan_sha256") == plan_sha and
                prior.get("capture_sha256") == digest(prior_raw),
                "preceding operation has not passed")
        prior_captures["OP" + old] = json.loads(prior_raw)
    if any(step["kind"] == "submit" for step in row["steps"]):
        # Before any attempt marker: a refused gate leaves nothing to resubmit.
        await_drwa_enforcement(root, manifest, run_root)
    attempts = root / "p7-campaign-attempts"
    attempts.mkdir(mode=0o700, exist_ok=True)
    with (attempts / ("OP" + row["id"] + ".json")).open("x") as f:
        json.dump({"manifest_sha256": authority["manifest_sha256"],
                   "plan_sha256": plan_sha, "authority_sha256": authority_sha,
                   "status": "EXECUTION MAY BE AMBIGUOUS"}, f, sort_keys=True)
        f.write("\n")
    capture = {}
    for step in row["steps"]:
        target = run_root / step["id"]
        if step["kind"] == "submit":
            selected_root, manifest_sha, packet_sha, original = native.load(
                root, step["original"], authority["manifest_sha256"],
                mode="op01" if plan and plan.get("schema") == "p7-op01-plan-v1" else "campaign")
            native.submit(selected_root, manifest_sha, packet_sha, original, target)
            capture[step["id"]] = json.loads((target / "CAPTURE.json").read_text())
        elif step["kind"] == "read":
            capture[step["id"]] = [{"path": path, "data": native.request(path)}
                                    for path in step["paths"]]
        elif step["kind"] == "observer-read":
            capture[step["id"]] = [{"role": step["role"], "path": path,
                                    "data": observer_request(manifest, step["role"], path)}
                                   for path in step["paths"]]
        else:
            # Procedures are package members checked by the full static review.
            # Their exact scope and source-bound expected result are plan inputs.
            target.mkdir(mode=0o700)
            result = subprocess.run([sys.executable, str(root / "package" / step["member"]),
                                     str(root), str(target), *step["args"]],
                                    cwd=root, capture_output=True, text=True,
                                    timeout=step["timeout_seconds"],
                                    check=False)
            (target / "stdout.txt").write_text(result.stdout)
            (target / "stderr.txt").write_text(result.stderr)
            require(result.returncode == 0 and (target / "RESULT.json").is_file(),
                    "selected procedure failed")
            capture[step["id"]] = json.loads((target / "RESULT.json").read_text())
            if plan and plan.get("schema") == "p7-op01-plan-v1" and step["id"] == "breg":
                sent = next(s["id"] for s in row["steps"] if s["kind"] == "submit")
                verify_op01_breg(plan, manifest, capture[sent]["hash"], capture["breg"])
        with (run_root / "CAPTURE.json").open("w") as f:
            json.dump(capture, f, sort_keys=True, indent=2)
            f.write("\n")
    assert_results({**prior_captures, **capture}, row["assertions"])
    result = {"status": "ORACLES-PASS", "operation": row["id"],
              "manifest_sha256": authority["manifest_sha256"], "plan_sha256": plan_sha,
              "capture_sha256": digest((run_root / "CAPTURE.json").read_bytes())}
    with (run_root / "RESULT.json").open("x") as f:
        json.dump(result, f, sort_keys=True, indent=2)
        f.write("\n")


def main(argv):
    require(len(argv) in (4, 8) and argv[1] in ("preflight", "run", "preflight-op01", "run-op01"),
            "usage: campaign preflight|preflight-op01 ASSEMBLY MANIFEST_SHA | run|run-op01 ASSEMBLY MANIFEST_SHA OP_ID NEW_RUN_DIR AUTHORITY_FILE AUTHORITY_SHA")
    op01 = argv[1].endswith("-op01")
    root, manifest, plan, plan_sha = selected(argv[2], argv[3], mode="op01" if op01 else "campaign")
    if argv[1].startswith("preflight"):
        require(len(argv) == 4, "preflight arguments differ")
        print(json.dumps({"status": "OFFLINE-PLAN-VALID; NO SUBMISSION", "plan_sha256": plan_sha}, sort_keys=True))
    else:
        require(len(argv) == 8 and argv[4] in (["01"] if op01 else IDS),
                "selected campaign operation differs")
        row = plan["operations"][0] if op01 else plan["operations"][IDS.index(argv[4])]
        run(root, manifest, plan_sha, row, argv[5], argv[6], argv[7], plan=plan)


if __name__ == "__main__":
    main(sys.argv)
