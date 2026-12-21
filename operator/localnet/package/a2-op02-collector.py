#!/usr/bin/env python3
"""Offline A2 handoff and OP02 cold-read collector. Never signs or sends."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re


STEPS = (("01A", "01A-enrolment"), ("01B", "01B-issuer-admission"),
         ("01C", "01C-bootstrap-intent"), ("01D", "01D-registration-B_reg"))
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
DEC = re.compile(r"(?:0|[1-9][0-9]*)\Z")


def need(ok, why):
    if not ok:
        raise ValueError("A2 refused: " + why)


def pinned(path, digest=None):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), "missing or linked member: " + path.name)
    raw = path.read_bytes()
    actual = hashlib.sha256(raw).hexdigest()
    if digest is not None:
        need(HEX64.fullmatch(digest) and actual == digest, "member SHA-256 differs: " + path.name)
    return raw, actual


def read(path):
    raw, digest = pinned(path)
    return json.loads(raw), digest


def hex64(value):
    return type(value) is str and HEX64.fullmatch(value) is not None


def decimal(value):
    return type(value) in (int, str) and DEC.fullmatch(str(value)) is not None


def binding(assembly, run_root, manifest_digest, node_commit, deploy_commit):
    assembly, run_root = Path(assembly), Path(run_root)
    manifest_raw, _ = pinned(assembly / "manifest.json", manifest_digest)
    resolver = assembly / "public_manifest_paths.py"
    if not resolver.is_file(): resolver = Path(__file__).resolve().parent.parent / "public_manifest_paths.py"
    paths_spec = importlib.util.spec_from_file_location("a2_selected_public_paths", resolver)
    paths = importlib.util.module_from_spec(paths_spec); paths_spec.loader.exec_module(paths)
    manifest = paths.selected_runtime_manifest(assembly / "manifest.json", manifest_raw)
    guard_spec = importlib.util.spec_from_file_location(
        "a2_package_guard", Path(__file__).with_name("a2-chain-handoff.py"))
    guard = importlib.util.module_from_spec(guard_spec)
    guard_spec.loader.exec_module(guard)
    need(Path(manifest.get("package_root", "")).resolve() == (assembly / "package").resolve(),
         "OP01 sealed package root differs")
    guard.verify_sealed_package(manifest)
    guard.role_paths(manifest)
    sources, sources_digest = read(assembly / "sources.json")
    need(re.fullmatch(r"[0-9a-f]{40}", node_commit) is not None, "Node commit absent")
    need(re.fullmatch(r"[0-9a-f]{40}", deploy_commit) is not None, "Deploy commit absent")
    need(sources.get("node", {}).get("commit") == node_commit and
         sources.get("deploy", {}).get("commit") == deploy_commit,
         "source commits differ from OP01 assembly")
    identity = manifest.get("native_package_identity", {}).get("sha256")
    genesis_start = manifest.get("clock", {}).get("genesis_start")
    need(manifest.get("schema") == "f3-sealed-localnet-manifest-v1" and
         manifest.get("node", {}).get("commit") == node_commit and
         hex64(identity) and type(genesis_start) is int and genesis_start > 0,
         "sealed OP01 node, identity or genesis clock absent")
    result, result_digest = read(run_root / "RESULT.json")
    need(result.get("status") == "FOUR-STEP-CAPTURED; OWNER REVIEW PENDING",
         "OP01 four-step result absent")
    genesis, genesis_digest = read(run_root / "GENESIS-READBACK.json")
    need(all(hex64(genesis.get(name)) for name in
             ("genesis_meta_hash", "genesis_shard_hash", "root_hash", "shard_root_hash")),
         "actual OP01 genesis hashes absent")
    index = {"schema": "a2-op01-original-index-v1", "status": "ACTUAL-CAPTURE-ONLY",
             "op01_manifest_sha256": manifest_digest, "sources_sha256": sources_digest,
             "node_commit": node_commit, "deploy_commit": deploy_commit,
             "native_package_identity_sha256": identity,
             "genesis_start": genesis_start, "genesis_readback": genesis,
             "genesis_readback_sha256": genesis_digest,
             "result_sha256": result_digest, "steps": {}, "b_reg": None}
    chain_id = None
    last_nonce = {}
    version_id = None
    intent_id = None
    payload_digest = None
    for step, folder in STEPS:
        base = run_root / folder
        files = {}
        for name in ("ATTEMPT.json", "CAPTURE.json", "DECODED_RECORD.json", "ORACLE.json",
                     "RECEIPT.json", "HEADER.json", "NETWORK_CONFIG.json", "SETTLEMENT.json"):
            _, files[name] = pinned(base / name)
        attempt, _ = read(base / "ATTEMPT.json")
        capture, _ = read(base / "CAPTURE.json")
        decoded, _ = read(base / "DECODED_RECORD.json")
        oracle, _ = read(base / "ORACLE.json")
        receipt, _ = read(base / "RECEIPT.json")
        header, _ = read(base / "HEADER.json")
        network, _ = read(base / "NETWORK_CONFIG.json")
        settlement, _ = read(base / "SETTLEMENT.json")
        for member in base.rglob("*"):
            if member.is_dir() and not member.is_symlink():
                continue
            need(member.is_file() and not member.is_symlink(), step + " linked or nonregular capture member")
            _, files[str(member.relative_to(base))] = pinned(member)
        tx = receipt.get("transaction", {})
        h = attempt.get("hash")
        need(attempt.get("id") == step and hex64(h) and
             attempt.get("signed_original") == capture.get("tx") and
             capture.get("tx_hash") == h and
             tx.get("hash") == h and capture.get("receipt") == receipt and
             capture.get("header") == header and capture.get("settlement") == settlement and
             capture.get("decoded_record") == decoded and
             oracle == {"id": step, "status": "PASS"}, step + " capture/receipt/oracle differs")
        need(tx.get("status") == "success" and decoded.get("verified") is True and
             capture.get("finality", {}).get("canonical") is True,
             step + " native success/finality/decoded proof absent")
        block_hash, nonce, root = tx.get("blockHash"), tx.get("blockNonce"), header.get("stateRootHash")
        shard = header.get("shard")
        need(hex64(block_hash) and header.get("hash") == block_hash and
             type(nonce) is int and nonce >= 0 and header.get("nonce") == nonce and
             type(shard) is int and shard >= 0 and hex64(root) and
             capture.get("root_hash") == root and header.get("status") == "on-chain" and
             capture["finality"].get("highest_final_nonce", -1) >= nonce and
             capture["finality"].get("committed_nonce") == nonce,
             step + " canonical header/root/nonce absent")
        current_chain = network.get("erd_chain_id")
        need(type(current_chain) is str and current_chain == "local-testnet" and
             (chain_id is None or current_chain == chain_id), "foreign chain")
        chain_id = current_chain
        need(shard not in last_nonce or nonce >= last_nonce[shard], "shard nonce regressed")
        last_nonce[shard] = nonce
        pre = capture.get("prestate", {})
        payer = capture.get("readbacks", {}).get("payer", {}).get("data", {})
        proof = capture.get("readbacks", {}).get("account-proof", {}).get("data", {}).get("proof")
        need(decimal(pre.get("balance")) and type(pre.get("nonce")) is int and
             type(capture.get("tx")) is dict and capture["tx"].get("nonce") == pre["nonce"] and
             decimal(payer.get("balance")) and type(proof) is list and bool(proof) and
             decimal(tx.get("fee")) and settlement.get("fee") == int(tx["fee"]) and
             decimal(settlement.get("refund")) and
             settlement.get("initially_paid_fee") == settlement["fee"] + settlement["refund"],
             step + " payer/fee/refund/proof absent")
        native = capture.get("native_record", {})
        need(native.get("proof_verified") is True and
             native.get("block_info", {}).get("hash") == block_hash and
             native.get("block_info", {}).get("rootHash") == root,
             step + " rooted native record absent")
        record = decoded.get("record", {})
        need(type(record) is dict, step + " decoded native record absent")
        if step == "01A":
            version_id = record.get("version_id")
            need(hex64(version_id), "01A actual version head absent")
        elif step == "01B":
            need(hex64(record.get("decision_id")) and
                 record.get("authority_version") == version_id and
                 hex64(record.get("issuer")) and
                 type(record.get("valid_until_ms")) is int and
                 all(native.get("related", {}).get(name, {}).get("proof_verified") is True
                     for name in ("head", "version", "standing")),
                 "01B actual issuer decision/standing/version absent")
        elif step == "01C":
            intent_id, payload_digest = record.get("intent_id"), record.get("payload_digest")
            need(hex64(intent_id) and hex64(payload_digest) and record.get("status") == "OPEN",
                 "01C actual OPEN intent absent")
        else:
            need(record.get("intent_id") == intent_id and
                 record.get("payload_digest") == payload_digest and
                 record.get("status") == "CONSUMED" and
                 all(native.get("related", {}).get(name, {}).get("proof_verified") is True
                     for name in ("intent", "activation")),
                 "01D actual consumed intent/association absent")
        index["steps"][step] = {"original_hash": h, "receipt_status": tx["status"],
                                "header_hash": block_hash, "header_nonce": nonce,
                                "header_root": root, "shard": shard,
                                "decoded_record": decoded.get("record"),
                                "payer_pre_nonce": pre["nonce"],
                                "payer_pre_balance": str(pre["balance"]),
                                "payer_post_balance": str(payer["balance"]),
                                "fee": settlement["fee"], "refund": settlement["refund"],
                                "members_sha256": files}
        if step == "01D":
            breg, files["BREG.json"] = read(base / "BREG.json")
            post, files["REGISTRATION-POSTFLIGHT.json"] = read(base / "REGISTRATION-POSTFLIGHT.json")
            b = breg.get("b_reg", {})
            token = breg.get("token")
            need(breg.get("schema") == "p7-op01-breg-v1" and
                 breg.get("original_hash") == h and breg.get("first_leg") == "REGISTRATION_APPLIED" and
                 type(token) is str and token and decoded.get("record", {}).get("token") == token and
                 post.get("token") == token and post.get("zero_supply") is True and
                 hex64(b.get("hash")) and hex64(b.get("parent_hash")) and
                 hex64(b.get("root_hash")) and type(b.get("nonce")) is int and
                 type(b.get("shard")) is int and breg.get("applied", {}).get("effect_id") and
                 breg.get("applied", {}).get("leg_id") and
                 breg.get("selected_context") and breg.get("key_proof", {}).get("committed"),
                 "B_reg/token/first LEG/postflight absent")
            index["b_reg"] = {"original_hash": h, "token": token, "hash": b["hash"],
                              "parent_hash": b["parent_hash"], "root_hash": b["root_hash"],
                              "nonce": b["nonce"], "shard": b["shard"],
                              "effect_id": breg["applied"]["effect_id"],
                              "leg_id": breg["applied"]["leg_id"],
                              "selected_context": breg["selected_context"],
                              "key_proof": breg["key_proof"],
                              "breg_sha256": files["BREG.json"],
                              "postflight_sha256": files["REGISTRATION-POSTFLIGHT.json"]}
    need(index["b_reg"] is not None, "B_reg absent")
    index["chain_id"] = chain_id
    return index


def trie_attachment(run_root, index):
    base = Path(run_root) / STEPS[-1][1]
    breg, breg_sha = read(base / "BREG.json")
    capture, capture_sha = read(base / "CAPTURE.json")
    post, post_sha = read(base / "REGISTRATION-POSTFLIGHT.json")
    need(breg_sha == index["b_reg"]["breg_sha256"] and
         capture_sha == index["steps"]["01D"]["members_sha256"]["CAPTURE.json"] and
         post_sha == index["b_reg"]["postflight_sha256"], "OP01 trie attachment source differs")
    return {"schema": "a2-op01-trie-attachment-v1", "status": "ACTUAL-CAPTURE-ONLY",
            "op01_manifest_sha256": index["op01_manifest_sha256"],
            "b_reg": breg, "registration_postflight": post,
            "registration_native_record": capture["native_record"],
            "source_sha256": {"BREG.json": breg_sha, "CAPTURE.json": capture_sha,
                              "REGISTRATION-POSTFLIGHT.json": post_sha}}


def collect_op02(index, trie_proof, cold_input, readback, finality):
    """Verify one sealed read-only cold result; native proof validation remains in Node."""
    cold, cold_sha = read(cold_input)
    trie, trie_sha = read(trie_proof)
    result, result_sha = read(readback)
    s_final, final_sha = read(finality)
    breg = index["b_reg"]
    index_sha = hashlib.sha256((json.dumps(index, sort_keys=True, indent=2) + "\n").encode()).hexdigest()
    need(trie.get("schema") == "a2-op01-trie-attachment-v1" and
         trie.get("op01_manifest_sha256") == index["op01_manifest_sha256"] and
         trie.get("b_reg", {}).get("b_reg", {}).get("hash") == breg["hash"] and
         cold.get("files", {}).get("op01_original_index", {}).get("sha256") == index_sha and
         cold.get("files", {}).get("op01_trie_proof", {}).get("sha256") == trie_sha,
         "OP01 cold attachments differ")
    need(cold.get("schema") == "drwa-op02-cold-v1" and
         cold.get("chain_id") == index["chain_id"] and
         cold.get("b_reg_hash") == breg["hash"] and
         cold.get("shard_genesis_hash") == index["genesis_readback"]["genesis_shard_hash"] and
         cold.get("s_hash") == cold.get("finalized_s_hash") and
         hex64(cold.get("s_hash")) and
         s_final.get("canonical") is True and s_final.get("hash") == cold["s_hash"] and
         type(s_final.get("nonce")) is int and s_final["nonce"] > breg["nonce"] and
         s_final.get("shard") == breg["shard"] and hex64(s_final.get("root_hash")),
         "OP02 selected S/finality/chain/B_reg differs")
    need(result.get("status") == "INITIAL_READBACK" and result.get("input_sha256") == cold_sha and
         result.get("s_hash") == cold["s_hash"] and result.get("b_reg_hash") == breg["hash"] and
         result.get("cold_reopen_equal") is True and
         hex64(result.get("selected_parent_hash")) and
         hex64(result.get("selected_parent_root")) and
         hex64(result.get("selected_meta_predecessor")) and
         hex64(result.get("initial_proof_root")) and
         hex64(result.get("initial_proof_child_root")) and
         type(result.get("initial_proof_physical_key")) is str and
         re.fullmatch(r"(?:[0-9a-f]{2})+", result["initial_proof_physical_key"]) and
         hex64(result.get("active_profile_digest")) and
         type(result.get("domain")) is str and result["domain"] and
         hex64(result.get("meta_genesis_hash")) and
         result.get("initial_account_proof") and result.get("initial_data_proof") and
         result.get("op01_original_index_sha256") == index_sha and
         result.get("op01_trie_proof_sha256") == trie_sha,
         "OP02 cold native readback differs")
    return {"schema": "a2-op02-readback-link-v1", "status": "READ_ONLY_COLD_REOPEN_MATCH",
            "op01_manifest_sha256": index["op01_manifest_sha256"],
            "op01_b_reg_hash": breg["hash"], "s_hash": cold["s_hash"],
            "selected_parent_hash": result["selected_parent_hash"],
            "selected_meta_predecessor": result["selected_meta_predecessor"],
            "input_sha256": cold_sha, "readback_sha256": result_sha,
            "s_finality_sha256": final_sha}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    bind = commands.add_parser("bind-op01")
    for name in ("assembly", "run_root", "manifest_sha256", "node_commit", "deploy_commit", "output"):
        bind.add_argument(name)
    collect = commands.add_parser("collect-op02")
    for name in ("op01_index", "op01_trie_proof", "cold_input", "readback", "s_finality", "output"):
        collect.add_argument(name)
    args = parser.parse_args()
    if args.command == "bind-op01":
        record = binding(args.assembly, args.run_root, args.manifest_sha256,
                         args.node_commit, args.deploy_commit)
        companion = trie_attachment(args.run_root, record)
    else:
        index, _ = read(args.op01_index)
        need(index.get("schema") == "a2-op01-original-index-v1", "OP01 index absent")
        record = collect_op02(index, args.op01_trie_proof, args.cold_input,
                              args.readback, args.s_finality)
    output = Path(args.output)
    need(not output.exists(), "output already exists")
    if args.command == "bind-op01":
        attachment = output.with_name("OP01_TRIE_PROOF.json")
        need(not attachment.exists(), "trie attachment already exists")
        attachment.write_text(json.dumps(companion, sort_keys=True, indent=2) + "\n")
    output.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
