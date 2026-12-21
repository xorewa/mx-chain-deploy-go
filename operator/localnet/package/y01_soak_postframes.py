#!/usr/bin/env python3
"""Offline unsigned post-01D templates. No signature, journal, or send path.

Canonical shard witnesses remain opaque to this module: the consuming Node's
S/result/root/H/M/B verifier must accept each live witness before a caller may
use the returned bytes. Synthetic fixtures exercise only this gate's shape.
"""
import base64
import importlib.util
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    item = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(item)
    return item


first = load("y01_post_first", "y01_soak_frames.py")
plan_rules = load("y01_post_plan", "y01_soak_plan.py")
assembly = load("y01_post_assembly", "y01_soak_assembly.py")
records = first.records
need = first.need
sha = first.sha
canonical = first.canonical


def hx(value, label, size=None):
    return first.hex_bytes(value, label, size)


def witness(proof, shard, kind, verifier):
    need(type(proof) is dict and proof.get("kind") == kind and
         proof.get("shard") == shard and
         type(proof.get("final_block")) is dict and
         type(proof["final_block"].get("nonce")) is int and
         proof["final_block"]["nonce"] > 0 and
         type(proof["final_block"].get("hash")) is str and
         first.HASH.fullmatch(proof["final_block"]["hash"]) and
         type(proof["final_block"].get("root_hash")) is str and
         first.HASH.fullmatch(proof["final_block"]["root_hash"]) and
         callable(verifier) and verifier(proof) is True,
         "canonical final witness missing or refused")
    raw = hx(proof.get("witness_hex"), kind + " witness")
    fields = records.fields(raw, 7)  # convergenceCanonicalHost.go:399-417,634-645.
    need(all(fields[i] for i in (0, 1, 2, 5, 6)),
         "canonical witness header/account/data proof missing")
    return raw.hex()


def build_specs(first_packet, plan, budget_raw):
    """Bind the 15 ordered post-01D calls to one sealed OP01 frame packet."""
    need(type(first_packet) is dict and
         first_packet.get("packet_sha256") ==
         sha(canonical({k: v for k, v in first_packet.items() if k != "packet_sha256"})) and
         first_packet.get("schema") == "y01-soak-unsigned-frames-v1" and
         first_packet.get("status") == "UNSIGNED; NO SEND", "OP01 frame packet differs")
    need(type(plan) is dict and plan.get("soak_scope") == "entry329-installed-v1" and
         all(plan.get(k) == first_packet.get(k) for k in
             ("manifest_sha256", "node_commit", "deploy_commit", "genesis_sha256")),
         "post-01D frozen tuple differs")
    need(type(budget_raw) is bytes and sha(budget_raw) == assembly.BUDGET_SHA,
         "cited BUDGET_BOUND seal differs")
    budget = json.loads(budget_raw)
    need(type(budget) is dict and budget.get("schema") == "y01-soak-bound-proposal-v1" and
         budget.get("all_calls") == 19 and budget.get("post_01d_calls") == 15 and
         budget.get("max_gas_limit_per_tx") == 600000000 and
         budget.get("min_gas_price") == 1000000000,
         "post-01D cited bound differs")
    need(plan_rules.validate(plan, budget["min_gas_price"],
                             budget["max_gas_limit_per_tx"]) is True,
         "post-01D plan differs")
    g = first_packet["genesis_start"]
    need(first_packet["frame_specs"]["01D"]["not_before_ms"] == (g + 1920) * 1000 and
         first_packet["frame_specs"]["01D"]["not_after_ms"] == (g + 2516) * 1000,
         "entry-340 01D anchor differs")
    # SOAK_CAP.md: G+4411 after five complete quiet epochs; launch G-60.
    low, high = (g + 4411) * 1000, (g - 60 + 21279) * 1000
    need(low < high, "post-expiry runtime window absent")
    specs = {}
    for row in plan["steps"][4:]:
        specs[row["id"]] = {"call": row["operation"], "signer_index": row["signer_index"],
                            "sender": first.op01.ADDR[row["signer_index"]],
                            "receiver": first.op01.ESDT_SYSTEM_CONTRACT,
                            "nonce": row["nonce"], "value": row["value"],
                            "gas_price": row["gas_price"], "gas_limit": row["gas_limit"],
                            "not_before_ms": low, "not_after_ms": high}
    packet = {"schema": "y01-soak-post-unsigned-v1", "status": "UNSIGNED; NO SEND",
              "manifest_sha256": plan["manifest_sha256"],
              "node_commit": plan["node_commit"], "deploy_commit": plan["deploy_commit"],
              "genesis_sha256": plan["genesis_sha256"],
              "tuple_sha256": first_packet["tuple_sha256"],
              "budget_sha256": sha(budget_raw),
              "entry340_01d": first_packet["frame_specs"]["01D"],
              "specs": specs}
    packet["packet_sha256"] = sha(canonical(packet))
    return packet


def predecessors(ident):
    if ident == "C0": return ["01D"]
    if ident in ("C1", "C2"): return ["C" + str(int(ident[1]) - 1)]
    if ident == "R1": return ["C0", "C1", "C2"]
    if ident.startswith("R2-"):
        effect, shard = map(int, ident.split("-")[1:])
        return ["R1" if (effect, shard) == (0, 0) else
                f"R2-{effect}-{shard-1}" if shard else "R2-0-2"]
    if ident == "R3": return [f"R2-{e}-{s}" for e in range(2) for s in range(3)]
    if ident.startswith("R4-"):
        shard = int(ident.split("-")[1])
        return ["R3" if shard == 0 else f"R4-{shard-1}"]
    if ident == "M1": return ["R4-0", "R4-1", "R4-2"]
    raise ValueError("unknown post-01D step")


def materialize(packet, ident, evidence, now_ms, verify_final):
    """Build one unsigned body only after every named predecessor verifies."""
    need(type(packet) is dict and packet.get("schema") == "y01-soak-post-unsigned-v1" and
         packet.get("status") == "UNSIGNED; NO SEND" and
         packet.get("packet_sha256") ==
         sha(canonical({k: v for k, v in packet.items() if k != "packet_sha256"})) and
         ident in packet.get("specs", {}), "post-01D packet seal differs")
    spec = packet["specs"][ident]
    need(type(now_ms) is int and spec["not_before_ms"] <= now_ms <= spec["not_after_ms"],
         "post-expiry frame not active")
    need(type(evidence) is dict and evidence.get("manifest_sha256") == packet["manifest_sha256"] and
         evidence.get("node_commit") == packet["node_commit"] and
         evidence.get("deploy_commit") == packet["deploy_commit"] and
         evidence.get("genesis_sha256") == packet["genesis_sha256"] and
         type(evidence.get("predecessors")) is list and
         [x.get("step") for x in evidence["predecessors"] if type(x) is dict] == predecessors(ident) and
         len(evidence["predecessors"]) == len(predecessors(ident)) and
         callable(verify_final), "post-01D predecessor proof missing")
    token = hx(evidence.get("token_hex"), "registered token")
    need(records.TOKEN.fullmatch(token.decode("ascii", errors="ignore")) is not None,
         "registered token shape differs")
    for prior in evidence["predecessors"]:
        block = prior.get("final_block", {})
        need(prior.get("status") == "final" and prior.get("token_hex") == token.hex() and
             type(block.get("nonce")) is int and block["nonce"] > 0 and
             type(block.get("hash")) is str and first.HASH.fullmatch(block["hash"]) and
             type(block.get("root_hash")) is str and first.HASH.fullmatch(block["root_hash"]) and
             verify_final(prior) is True,
             "verified final predecessor missing")
    shard = None
    parts = ident.split("-")
    if ident.startswith("C"): shard = int(ident[1])
    elif parts[0] in ("R2", "R4"): shard = int(parts[-1])
    if shard is not None: need(shard in (0, 1, 2), "shard index differs")
    proofs = evidence.get("proofs")
    need(type(proofs) is list, "canonical proof list missing")
    if ident.startswith("C"):
        need(len(proofs) == 2, "member and marker proofs required")
        args = [token.hex(), shard.to_bytes(4, "big").hex(),
                witness(proofs[0], shard, "member", verify_final),
                witness(proofs[1], shard, "marker", verify_final)]
        need(proofs[0]["final_block"] == proofs[1]["final_block"],
             "member/marker final header differs")
    elif ident == "R1":
        need(not proofs, "R1 has no witness arguments")
        args = [token.hex()]
    elif ident.startswith("R2-"):
        effect = int(parts[1])
        need(effect in (0, 1) and len(proofs) == 1 and
             type(evidence.get("effect_ids")) is list and len(evidence["effect_ids"]) == 2,
             "R2 effect evidence missing")
        args = [hx(evidence["effect_ids"][effect], "effect ID", 32).hex(),
                shard.to_bytes(4, "big").hex(),
                witness(proofs[0], shard, "admin-leg", verify_final)]
    elif ident == "R3":
        need(not proofs, "R3 has no witness arguments")
        args = [token.hex()]
    elif ident.startswith("R4-"):
        need(len(proofs) == 2, "phase ack and state proofs required")
        presentation = evidence.get("phase_presentation", {})
        need(type(presentation) is dict, "phase presentation missing")
        args = [b"BOOTSTRAP_READINESS".hex(), b"TYPE_PROFILE_READINESS".hex(), token.hex(),
                shard.to_bytes(4, "big").hex(),
                hx(presentation.get("executed_header_hash"), "executed header hash", 32).hex(),
                witness(proofs[0], shard, "phase-ack", verify_final),
                witness(proofs[1], shard, "phase-state", verify_final)]
        need(proofs[0]["final_block"] == proofs[1]["final_block"] and
             all(proof.get("executed_header_hash") == args[4] for proof in proofs),
             "phase proof final header differs")
        extra = presentation.get("extra_hex")
        need(type(extra) is list and len(extra) == 4,
             "phase presentation extra fields differ")
        need(hx(extra[1], "phase zero") == bytes(1), "phase zero marker differs")
        records.fields(hx(extra[2], "applied effect pair"), 4)
        args += [hx(extra[0], "type effect hash", 32).hex(), extra[1], extra[2],
                 hx(extra[3], "member hash", 32).hex()]
    else:  # M1: activationIngress.go:72-73,133-175.
        need(ident == "M1" and not proofs, "M1 proof list differs")
        genesis = hx(evidence.get("genesis_ceb_hex"), "genesis CEB")
        cert = hx(evidence.get("certificates_hex"), "activation certificates")
        materials = hx(evidence.get("materials_hex"), "activation materials")
        need(records.parse_fields(materials), "activation materials frame missing")
        items = records.fields(cert, 3)
        windows = []
        for item in items:
            fields = records.fields(item, 7)
            begin, end = fields[3], fields[4]
            need(len(begin) == len(end) == 8 and fields[5] and fields[6],
                 "activation certificate window or signatures missing")
            windows.append((int.from_bytes(begin, "big"), int.from_bytes(end, "big")))
        need(all(start <= now_ms <= end and end - start <= 596000 for start, end in windows) and
             verify_final({"kind": "activation-certificates", "token_hex": token.hex(),
                           "certificates_hex": cert.hex(), "genesis_ceb_hex": genesis.hex(),
                           "materials_hex": materials.hex()}) is True,
             "activation certificates refused or expired")
        args = [token.hex(), genesis.hex(), cert.hex(), materials.hex()]
    need(verify_final({"kind": "operation-binding", "step": ident,
                       "manifest_sha256": packet["manifest_sha256"],
                       "token_hex": token.hex(), "arguments_hex": args,
                       "predecessors": evidence["predecessors"]}) is True,
         "operation inputs differ from final predecessor records")
    data = (spec["call"] + "@" + "@".join(args)).encode()
    original = {"nonce": spec["nonce"], "value": spec["value"],
                "receiver": spec["receiver"], "sender": spec["sender"],
                "gasPrice": spec["gas_price"], "gasLimit": spec["gas_limit"],
                "data": base64.b64encode(data).decode(), "chainID": "local-testnet", "version": 1}
    return original


if __name__ == "__main__":
    raise SystemExit("Offline unsigned builder only: no signing or send path")
