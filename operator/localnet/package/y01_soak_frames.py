#!/usr/bin/env python3
"""Offline candidate-bound OP01 body/frame builder for the separate Y01 soak.

This module never signs or sends. Its predecessor verifier is required when a
template is materialized from a live final proof. OP01's own builder is intact.
"""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
WINDOWS = (("01A", 280, 876), ("01B", 810, 1406),
           ("01C", 1420, 2016), ("01D", 1920, 2516))  # Y05 TIMING_FIT.md:25-43, entry 340.
HEX = re.compile(r"(?:[0-9a-f]{2})+\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
REQUIRED_CONFIG = {"nodesSetup.json", "genesis.json", "profile.json", "release.json",
                   "drwa-synthetic-inputs.json", "initial-programme.bin",
                   "deployment-identity.bin", "drwa.toml", "config_validator.toml",
                   "config_observer.toml"}  # OP01 load_selected tuple census.


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


op01 = load("y01_frames_op01", "p7-op01-runner.py")
records = load("y01_frames_records", "op01-record-common.py")
plan_module = load("y01_frames_plan", "y01_soak_plan.py")
runtime = load("y01_frames_runtime", "y01_soak_runtime.py")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(raw):
    return json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()


def member(assembly, manifest, name):
    path = assembly / "package" / name
    need(path.is_file() and not path.is_symlink(), "candidate member missing: " + name)
    raw = path.read_bytes()
    need(manifest.get("members", {}).get(name) == {"sha256": sha(raw), "bytes": len(raw)},
         "candidate member seal differs: " + name)
    return raw


def hex_bytes(value, label, size=None):
    need(type(value) is str and len(value) <= 2097152 and HEX.fullmatch(value) and
         (size is None or len(value) == 2 * size), label + " is not exact hex")
    return bytes.fromhex(value)


def public_arguments(materials, roster, g6, selected):
    """Same four signed-window arguments for the sealed plan and frame packet."""
    need(type(materials) is dict and set(materials) == {"schema", "steps"} and
         materials["schema"] == "y01-soak-public-frame-material-v1" and
         type(materials["steps"]) is dict and set(materials["steps"]) ==
         {x[0] for x in WINDOWS}, "public frame material census differs")
    need(type(roster.get("programme_ascii")) is str and
         roster["programme_ascii"].isascii() and roster["programme_ascii"],
         "programme is not ASCII")
    programme = roster["programme_ascii"].encode()
    owner = hex_bytes(roster.get("scope_owner_public_key_hex"), "scope owner", 32)
    issuer = hex_bytes(roster.get("issuer_public_key_hex"), "issuer", 32)
    commitment = hex_bytes(roster.get("commitment_hex"), "commitment", 32)
    domain = bytes.fromhex(selected["domain_hex"])
    args = {}
    a = materials["steps"]["01A"]
    args["01A"] = [programme.hex(), g6.hex(),
                   hex_bytes(a.get("admission_possession_hex"), "admission possession").hex(),
                   hex_bytes(a.get("independent_possession_hex"), "independent possession").hex()]
    b = materials["steps"]["01B"]
    valid = hex_bytes(b.get("valid_until_hex"), "01B validity", 8)
    args["01B"] = [owner.hex(), programme.hex(), "00" * 32, commitment.hex(), valid.hex(),
                   hex_bytes(b.get("certificate_hex"), "01B certificate").hex()]
    c = materials["steps"]["01C"]
    intent = hex_bytes(c.get("intent_body_hex"), "01C intent")
    need(records.fields(intent, 16)[:3] == [domain, issuer, programme],
         "01C intent candidate identity differs")
    args["01C"] = [intent.hex(), hex_bytes(c.get("proof_frame_hex"), "01C proof frame").hex()]
    d = materials["steps"]["01D"]
    creator = hex_bytes(d.get("creator_body_hex"), "01D creator")
    need(len(records.fields(creator, 6)) == 6, "01D creator body differs")
    args["01D"] = ["00" * 32, creator.hex(),
                   hex_bytes(d.get("certificate_frame_hex"), "01D certificate frame").hex()]
    return args


def build(assembly, plan, materials):
    """Return sealed unsigned templates and the four entry-340 frame specs."""
    assembly = Path(assembly)
    manifest_raw = (assembly / "manifest.json").read_bytes()
    need(sha(manifest_raw) == plan.get("manifest_sha256"), "frozen manifest differs")
    manifest = runtime.selected_manifest(assembly, manifest_raw)
    need(manifest.get("schema") == "f3-sealed-localnet-manifest-v1" and
         manifest.get("package_root") == str(assembly / "package"), "frozen package scope differs")
    release = json.loads(member(assembly, manifest, "node/config/release.json"))
    setup = json.loads(member(assembly, manifest, "node/config/nodesSetup.json"))
    tuple_raw = member(assembly, manifest, "p7/op01-node-tuple.json")
    selected = json.loads(tuple_raw)
    genesis_raw = member(assembly, manifest, "node/config/genesis.json")
    economics_raw = member(assembly, manifest, "node/config/economics.toml")
    g6 = member(assembly, manifest, "node/config/initial-programme.bin")
    identity = records.fields(member(assembly, manifest, "node/config/deployment-identity.bin"), 6)
    roster = json.loads(member(assembly, manifest, "p7/op01-f5-r1-selection.json"))
    binary = member(assembly, manifest, "node/node")
    signer = member(assembly, manifest, "p7/op01-f5-signer")
    overlay = member(assembly, manifest, "node/config/drwa.toml")
    maximum, price = plan_module.effective_economics(economics_raw)
    plan_module.validate(plan, price, maximum)
    source = release.get("native_source", {})
    genesis_start = setup.get("startTime")
    need(plan["soak_scope"] == "entry329-installed-v1" and
         plan["node_commit"] == selected.get("node_commit") ==
         source.get("node", {}).get("commit") == manifest.get("node", {}).get("commit") and
         plan["deploy_commit"] == source.get("deploy", {}).get("commit") ==
         manifest.get("frozen_operator", {}).get("canonical_deploy_commit") and
         plan["genesis_sha256"] == sha(genesis_raw) ==
         selected.get("config_sha256", {}).get("genesis.json") and
         plan["economics_sha256"] == sha(economics_raw) and
         plan["node_binary_sha256"] == sha(binary) ==
         release.get("binary_members", {}).get("node", {}).get("binary_sha256") and
         plan["deploy_binary_sha256"] == sha(signer) and
         plan["config_sha256"] == sha(overlay) and
         selected.get("source_tuple") == source and
         selected.get("binary_members") == release.get("binary_members") and
         set(selected.get("config_sha256", {})) == REQUIRED_CONFIG and
         selected.get("g6_sha256") == sha(g6) and
         selected.get("genesis_start") == genesis_start ==
         manifest.get("clock", {}).get("genesis_start") and
         type(genesis_start) is int and genesis_start > 0 and
         selected.get("domain_hex") and HASH.fullmatch(selected["domain_hex"]) and
         type(selected.get("genesis_meta_hash")) is str and
         HASH.fullmatch(selected["genesis_meta_hash"]) and
         type(selected.get("genesis_shard_hash")) is str and
         HASH.fullmatch(selected["genesis_shard_hash"]) and
         selected.get("all_genesis_shard_hashes", {}).get("1") ==
         selected["genesis_shard_hash"] and
         identity[:3] == [b"DRWA/DEPLOYMENT-IDENTITY/v1", b"local-testnet", bytes(4)] and
         hashlib.blake2b(identity[3], digest_size=32).digest() == identity[4] and
         identity[4].hex() == selected["genesis_meta_hash"] and
         identity[5].hex() == selected["domain_hex"],
         "frozen Node/Deploy/genesis tuple differs")
    for name, digest in selected.get("config_sha256", {}).items():
        need(type(name) is str and "/" not in name and
             sha(member(assembly, manifest, "node/config/" + name)) == digest,
             "candidate tuple config differs")
    args = public_arguments(materials, roster, g6, selected)
    parsed = op01.proof_windows_unix({"steps": [{"id": ident, "arguments": args[ident]}
                                               for ident, _, _ in WINDOWS]})
    frames, templates = {}, {}
    for (ident, before, after), step in zip(WINDOWS, plan["steps"][:4]):
        begin_ms, end_ms = ((genesis_start + offset) * 1000 for offset in (before, after))
        need(parsed[ident] == (begin_ms / 1000, end_ms / 1000),
             ident + " proof frame differs from entry-340 window")
        frames[ident] = {"not_before_ms": begin_ms, "not_after_ms": end_ms,
                         "node_commit": plan["node_commit"], "deploy_commit": plan["deploy_commit"],
                         "genesis_sha256": plan["genesis_sha256"], "tuple_sha256": sha(tuple_raw)}
        fields = list(args[ident])
        if ident == "01B":
            fields[2] = {"from_step": "01A", "proof_value": "version_id"}
        elif ident == "01D":
            fields[0] = {"from_step": "01C", "proof_value": "intent_id"}
        templates[ident] = {"id": ident, "call": step["operation"], "signer_index": step["signer_index"],
                            "sender": op01.ADDR[step["signer_index"]],
                            "receiver": op01.ESDT_SYSTEM_CONTRACT, "value": step["value"],
                            "gas_price": step["gas_price"], "gas_limit": step["gas_limit"],
                            "nonce": step["nonce"], "arguments": fields}
    packet = {"schema": "y01-soak-unsigned-frames-v1", "status": "UNSIGNED; NO SEND",
              "manifest_sha256": sha(manifest_raw), "node_commit": plan["node_commit"],
              "deploy_commit": plan["deploy_commit"], "genesis_sha256": sha(genesis_raw),
              "tuple_sha256": sha(tuple_raw), "genesis_start": genesis_start,
              "frame_specs": frames, "unsigned_templates": templates}
    packet["packet_sha256"] = sha(canonical(packet))
    return packet


def materialize(packet, ident, predecessor, now_ms, verifier):
    """Build one unsigned original only after the previous final proof verifies."""
    need(type(packet) is dict and packet.get("schema") == "y01-soak-unsigned-frames-v1" and
         packet.get("status") == "UNSIGNED; NO SEND" and
         packet.get("packet_sha256") == sha(canonical({k: v for k, v in packet.items()
                                                      if k != "packet_sha256"})),
         "unsigned packet seal differs")
    need(ident in packet["frame_specs"] and ident in packet["unsigned_templates"],
         "unknown OP01 step")
    frame = packet["frame_specs"][ident]
    need(type(now_ms) is int and frame["not_before_ms"] <= now_ms <= frame["not_after_ms"],
         "entry-340 proof frame expired or not yet active")
    row = packet["unsigned_templates"][ident]
    args = list(row["arguments"])
    previous = {"01A": None, "01B": "01A", "01C": "01B", "01D": "01C"}[ident]
    if previous is not None:
        need(type(predecessor) is dict and predecessor.get("step") == previous and
             predecessor.get("status") == "final" and
             predecessor.get("manifest_sha256") == packet["manifest_sha256"] and
             type(predecessor.get("tx_hash")) is str and HASH.fullmatch(predecessor["tx_hash"]) and
             type(predecessor.get("block_hash")) is str and HASH.fullmatch(predecessor["block_hash"]) and
             type(predecessor.get("root_hash")) is str and HASH.fullmatch(predecessor["root_hash"]) and
             callable(verifier) and verifier(predecessor) is True,
             "verified final predecessor proof missing")
        if ident in ("01B", "01D"):
            value = hex_bytes(predecessor.get("value_hex"), "predecessor value", 32).hex()
            args[2 if ident == "01B" else 0] = value
    else:
        need(predecessor is None, "01A has no predecessor proof")
    need(all(type(x) is str and HEX.fullmatch(x) for x in args),
         "materialized arguments incomplete")
    data = base64.b64encode((row["call"] + "@" + "@".join(args)).encode()).decode()
    return {"nonce": row["nonce"], "value": row["value"], "receiver": row["receiver"],
            "sender": row["sender"], "gasPrice": row["gas_price"], "gasLimit": row["gas_limit"],
            "data": data, "chainID": "local-testnet", "version": 1}


def verify_live_predecessor(io, manifest, step, captured, folder):
    """Re-read one final native key via OP01's unchanged account/trie proof verifier."""
    need(step in ("01A", "01B", "01C") and type(captured) is dict and
         type(manifest) is dict and hasattr(io, "assembly"),
         "live predecessor input missing")
    manifest_raw = (Path(io.assembly) / "manifest.json").read_bytes()
    need(manifest == runtime.selected_manifest(Path(io.assembly), manifest_raw), "live predecessor manifest differs")
    tx_hash = captured.get("tx_hash")
    header = captured.get("header", {})
    receipt = captured.get("receipt", {}).get("transaction", {})
    native = captured.get("native_record", {})
    decoded = captured.get("decoded_record", {})
    value_name = {"01A": "version_id", "01B": None, "01C": "intent_id"}[step]
    value = (decoded.get("record", {}).get(value_name) if value_name else native.get("value"))
    need(type(tx_hash) is str and HASH.fullmatch(tx_hash) and
         receipt.get("hash") == tx_hash and receipt.get("status") == "success" and
         receipt.get("blockHash") == header.get("hash") and
         receipt.get("blockNonce") == header.get("nonce") and
         type(header.get("stateRootHash")) is str and HASH.fullmatch(header["stateRootHash"]) and
         captured.get("root_hash") == header["stateRootHash"] and
         captured.get("finality", {}).get("canonical") is True and
         decoded.get("verified") is True and
         type(native.get("key")) is str and HEX.fullmatch(native["key"]) and
         native.get("observer") == "observer3" and native.get("proof_verified") is True and
         type(value) is str and HEX.fullmatch(value),
         "live predecessor final native record missing")
    read = op01.native_record_key(io, manifest, "observer3", native["key"],
                                  captured, folder, "Y01-PREDECESSOR")
    need(type(read) is dict and type(read.get("block_info")) is dict and
         read.get("proof_verified") is True and read.get("value") == native.get("value") and
         read.get("key") == native["key"] and
         read.get("block_info") == native.get("block_info") and
         read["block_info"].get("hash") == header["hash"] and
         read["block_info"].get("rootHash") == header["stateRootHash"],
         "live predecessor proof or final root changed")
    fresh = dict(captured)
    fresh["native_record"] = {**native, **read}
    confirmed = {"01A": records.decode_01a, "01B": records.decode_01b,
                 "01C": records.decode_01c}[step](fresh)
    need(confirmed == decoded, "live predecessor decoded record changed")
    return {"step": step, "status": "final", "manifest_sha256": sha(manifest_raw),
            "tx_hash": tx_hash, "block_hash": header["hash"],
            "root_hash": header["stateRootHash"], "value_hex": value}


def materialize_live(packet, ident, now_ms, io, manifest, captured, folder):
    """The only live materialization path; there is still no send path."""
    need(type(packet) is dict and type(manifest) is dict and hasattr(io, "assembly"),
         "live candidate packet missing")
    manifest_raw = (Path(io.assembly) / "manifest.json").read_bytes()
    need(sha(manifest_raw) == packet.get("manifest_sha256") and
         manifest == runtime.selected_manifest(Path(io.assembly), manifest_raw) and
         packet.get("node_commit") == manifest.get("node", {}).get("commit") and
         packet.get("deploy_commit") ==
         manifest.get("frozen_operator", {}).get("canonical_deploy_commit"),
         "live candidate manifest differs")
    previous = {"01A": None, "01B": "01A", "01C": "01B", "01D": "01C"}.get(ident)
    need(ident in packet.get("frame_specs", {}), "unknown OP01 step")
    if previous is None:
        need(captured is None, "01A predecessor supplied")
        return materialize(packet, ident, None, now_ms, None)
    proof = verify_live_predecessor(io, manifest, previous, captured, folder)
    return materialize(packet, ident, proof, now_ms, lambda item: item is proof)


if __name__ == "__main__":
    raise SystemExit("Offline builder only: no signing or send path")
