#!/usr/bin/env python3
"""Offline OP01 four-original template and exact-input composer; no signing or I/O to a node."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys


HERE = Path(__file__).resolve().parent
binding_source = HERE / "op01-key-bindings.py"
if not binding_source.is_file():
    binding_source = HERE / "procedures/op01-key-bindings.py"
spec = importlib.util.spec_from_file_location("op01_compose_bindings", binding_source)
bound = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bound)
records = bound.records
SHA = re.compile(r"[0-9a-f]{64}\Z")
ESDT = "erd1qqqqqqqqqqqqqqqpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzllls8a5w6u"
ADDR = ("erd1zthlgn2d5vrznvqtshvvchekzaqjhg7dl4fqgqkayhvw6njqq46strkq9h",
        "erd14mxsq2u4ant9qefny87jfn8uvw836lcwx6qmyafdf7ly4pawufesx5g574")
CALLS = ("DRWAEnrolProgrammeAuthorities", "DRWAAdmitIssuer",
         "DRWARegisterBootstrapIntent", "DRWARegisterToken")
F5_PUBLIC = "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1"
F5_SEAL = "cea4bf4c38c39d501714d478fbaf87c3a524ee643e2fd7edac1d8df1d6e6cbe2"
F5_SELECTION = "9320500a59c9f9a83f7ef62f5ac529cdeb410616ccd6713a9442677389ae38dd"
G6 = "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908"
PROFILE = "cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c"
MEMBERS = [0, 2, 4]


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact_hex(value, why, length=None):
    raw = records.raw(value, why)
    need(length is None or len(raw) == length, why + " length differs")
    return raw


def template():
    return {"schema": "p7-op01-preseal-template-v1", "scope": "SYNTHETIC-LOOPBACK-ONLY",
            "status": "INPUT-TEMPLATE; NO EXECUTION AUTHORITY",
            "admitted_public": {"f5_manifest_sha256": F5_PUBLIC,
                                "f5_seal_sha256": F5_SEAL,
                                "f5_selection_sha256": F5_SELECTION,
                                "g6_sha256": G6, "profile_sha256": PROFILE,
                                "scope_owner_account": 0, "issuer_account": 1,
                                "admission_roster_index": 0,
                                "independent_roster_index": 9,
                                "member_indices_each_roster": MEMBERS},
            "genesis_install": {"key_hex": bound.genesis_key().hex(),
                                "value_sha256": G6,
                                "owner_hex": bound.OWNER.hex(),
                                "programme_hex": bound.PROGRAMME.hex(),
                                "genesis_metachain_observer": "observer3",
                                "readback": "raw-finalized-genesis-header-and-local-patricia-proof"},
            "originals": [
                {"id": "01A", "call": CALLS[0], "signer_index": 0,
                 "arguments": ["admitted-programme", "admitted-G6", "admission-possession-proof",
                               "independent-possession-proof"]},
                {"id": "01B", "call": CALLS[1], "signer_index": 1,
                 "arguments": ["admitted-scope-owner", "admitted-programme",
                               "01A-rooted-admission-version", "admitted-G6-commitment",
                               "selected-valid-until", "admission-certificate"]},
                {"id": "01C", "call": CALLS[2], "signer_index": 1,
                 "arguments": ["selected-intent-body", "three-purpose-proof-frame"]},
                {"id": "01D", "call": CALLS[3], "signer_index": 1,
                 "arguments": ["01C-rooted-OPEN-intent-id", "selected-creator-body",
                               "three-certificate-frame"]}],
            "breg": {"issuer_execution_shard": 1,
                     "genesis_shard_hash": "ROUND48-EXACT-FRESH-GENESIS",
                     "genesis_meta_hash": "ROUND48-EXACT-FRESH-GENESIS",
                     "domain_hex": "ROUND48-DEPLOYMENT-IDENTITY",
                     "poll_attempts": 120, "poll_interval_seconds": 1,
                     "max_scanned_blocks": 128, "max_replay_blocks": 128,
                     "max_requests": 1024, "max_total_bytes": 33554432,
                     "max_wall_seconds": 240,
                     "bounds_status": "SYNTHETIC R1 ENGINEERING PROPOSAL; X65 REVIEW PENDING"},
            "unbound_inputs": ["pushed Round48 exact node tuple", "X70 exact C04 packet",
                               "OP01 package-bound proof and creator input packet",
                               "fresh owner signing custody and execution authority"]}


def template_sha():
    return sha((json.dumps(template(), sort_keys=True, indent=2) + "\n").encode())


def load(path):
    raw = Path(path).read_bytes()
    return json.loads(raw), sha(raw)


def economic(row):
    labels = ("pre-balance", "pre-nonce", "payer-balance", "fee", "refund", "fee-accumulator")
    paths = ("/prestate/balance", "/prestate/nonce", "/readbacks/payer/data/balance",
             "/receipt/transaction/fee", "/settlement/refund",
             "/readbacks/accumulator/data/block/accumulatedFees")
    found = row.get("oracle")
    need(type(found) is list and [item.get("id") for item in found] == list(labels),
         "X70 exact C04 oracle fields absent")
    need(all(item.get("left") == path and item.get("kind") == "integer-eq" and
             type(item.get("expected")) is int and item["expected"] >= 0
             for item, path in zip(found, paths)), "X70 exact C04 number unavailable")
    return found


def oracle(econ, last):
    assertions = [
        {"id": "native-result", "kind": "eq", "left": "/receipt/transaction/status", "expected": "success"},
        {"id": "finality", "kind": "eq", "left": "/finality/canonical", "expected": True},
        {"id": "header-root", "kind": "same", "left": "/root_hash", "right": "/header/stateRootHash"},
        {"id": "native-record", "kind": "present", "left": "/native_record/value"},
        {"id": "receipt", "kind": "same", "left": "/tx_hash", "right": "/receipt/transaction/hash"},
        {"id": "account-proof", "kind": "present", "left": "/readbacks/account-proof/data/proof"},
        {"id": "native-decoded", "kind": "eq", "left": "/decoded_record/verified", "expected": True},
    ] + econ
    if last:
        assertions += [
            {"id": "b-reg", "kind": "eq", "left": "/breg/first_leg", "expected": "REGISTRATION_APPLIED"},
            {"id": "selected-meta", "kind": "present", "left": "/breg/selected_context"},
        ]
    return assertions


def compose(node, c04, proofs, g6, selection, node_sha, c04_sha, proof_sha):
    need(sha(g6) == G6 and selection.get("initial_programme_bin_sha256") == G6 and
         selection.get("f5_public_manifest_sha256") == F5_PUBLIC and
         selection.get("admission_proof_member_indices") == MEMBERS and
         selection.get("independent_proof_member_indices") == MEMBERS and
         selection.get("scope_owner_public_key_hex") == bound.OWNER.hex() and
         selection.get("issuer_public_key_hex") == bound.ISSUER.hex() and
         selection.get("commitment_hex") is not None,
         "X65 admitted F5 public selection differs")
    need(type(node) is dict and node.get("schema") == "p7-op01-exact-node-tuple-v1" and
         re.fullmatch(r"[0-9a-f]{40}", node.get("node_commit", "")) and
         node.get("chain_id") == "local-testnet" and node.get("scope") == "SYNTHETIC-LOOPBACK-ONLY" and
         node.get("listener_scope") == "127.0.0.1" and
         node.get("db_mode") == "original-fresh-no-wipe" and
         node.get("profile_sha256") == PROFILE and node.get("g6_sha256") == G6 and
         node.get("issuer_shard") == 1 and node.get("roles") ==
         ["validator" + str(i) for i in range(8)] +
         ["observer" + str(i) for i in range(4)] and
         all(type(node.get(k)) is str and SHA.fullmatch(node[k])
             for k in ("domain_hex", "genesis_shard_hash", "genesis_meta_hash")) and
         node.get("all_genesis_shard_hashes", {}).get("1") == node.get("genesis_shard_hash") and
         type(node.get("genesis_start")) is int and node["genesis_start"] > 240 and
         node.get("operator_window") == [node["genesis_start"] - 240,
                                         node["genesis_start"] - 15] and
         node.get("source_tuple", {}).get("node", {}).get("commit") == node.get("node_commit") and
         type(node.get("config_sha256")) is dict and
         all(type(digest) is str and SHA.fullmatch(digest)
             for digest in node["config_sha256"].values()) and
         node.get("go_toolchain_sha256") ==
         "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d" and
         type(node.get("factory_costs")) is dict and
         node["factory_costs"] == {"ProgrammeEnrolmentGas": 255404800,
                                   "IssuerAdmissionGas": 185000000,
                                   "IntentGas": 351000000},
         "pushed exact fresh Round49 tuple or X65 tariff differs")
    need(type(c04) is dict and c04.get("schema") == "p7-op01-c04-v1" and
         type(c04.get("steps")) is list and len(c04["steps"]) == 4 and
         type(proofs) is dict and proofs.get("schema") == "p7-op01-proof-inputs-v1" and
         proofs.get("scope") == "SYNTHETIC-LOOPBACK-ONLY" and
         proofs.get("f5_public_manifest_sha256") == F5_PUBLIC and
         proofs.get("f5_selection_sha256") == F5_SELECTION and
         proofs.get("target_token") == "TOKEN-a45040" and
         proofs.get("member_indices_each_roster") == MEMBERS and
         proofs.get("admission_member_public_keys_hex") ==
         selection.get("admission_proof_public_keys_hex") and
         proofs.get("independent_member_public_keys_hex") ==
         selection.get("independent_proof_public_keys_hex") and
         type(proofs.get("steps")) is dict,
         "exact C04 or package-bound proof inputs absent")
    domain = bytes.fromhex(node["domain_hex"])
    rows = []
    for index, (ident, call) in enumerate(zip(("01A", "01B", "01C", "01D"), CALLS)):
        numbers = c04["steps"][index]
        supplied = proofs["steps"].get(ident)
        need(numbers.get("id") == ident and type(supplied) is dict and
             type(numbers.get("gas_price")) is int and numbers["gas_price"] > 0 and
             type(numbers.get("gas_limit")) is int and numbers["gas_limit"] > 0 and
             type(numbers.get("value")) is str and re.fullmatch(r"(?:0|[1-9][0-9]*)", numbers["value"]) and
             (int(numbers["value"]) > 0) == (ident == "01D"),
             "selected original economics or proof slot absent: " + ident)
        if ident == "01A":
            args = [bound.PROGRAMME.hex(), g6.hex(),
                    exact_hex(supplied.get("admission_possession_hex"), "01A admission possession").hex(),
                    exact_hex(supplied.get("independent_possession_hex"), "01A independent possession").hex()]
        elif ident == "01B":
            valid = exact_hex(supplied.get("valid_until_hex"), "01B validity", 8)
            args = [bound.OWNER.hex(), bound.PROGRAMME.hex(),
                    {"from_step": "01A", "pointer": "/decoded_record/record/version_id"},
                    exact_hex(selection["commitment_hex"], "G6 commitment", 32).hex(),
                    valid.hex(), exact_hex(supplied.get("certificate_hex"), "01B certificate").hex()]
        elif ident == "01C":
            intent = exact_hex(supplied.get("intent_body_hex"), "01C intent body")
            body = records.fields(intent, 16)
            need(body[:3] == [domain, bound.ISSUER, bound.PROGRAMME],
                 "01C intent does not name exact deployment and F5 issuer")
            args = [intent.hex(), exact_hex(supplied.get("proof_frame_hex"), "01C proof frame").hex()]
        else:
            certificate = exact_hex(supplied.get("certificate_frame_hex"), "01D certificate frame")
            need(all(records.fields(certificate, 3)), "01D three certificates absent")
            args = [{"from_step": "01C", "pointer": "/decoded_record/record/intent_id"},
                    exact_hex(supplied.get("creator_body_hex"), "01D creator body").hex(),
                    certificate.hex()]
        signer = 0 if ident == "01A" else 1
        address = ADDR[signer]
        econ = economic(numbers)
        rows.append({"id": ident, "call": call, "signer_index": signer,
                     "sender": address, "receiver": ESDT, "arguments": args,
                     "nonce": {"selected": "final-prestate-nonce"},
                     "value": numbers["value"], "gas_price": numbers["gas_price"],
                     "gas_limit": numbers["gas_limit"], "poll_attempts": 120,
                     "poll_interval_seconds": 1, "observer": "observer3",
                     "native_record_key": bound.descriptor(ident, "primary"),
                     "native_record_observer": "observer3",
                     "record_decoder": f"p7/procedures/op01-{ident.lower()}-record.py",
                     "related_record_keys": {label: bound.descriptor(ident, label)
                                             for label in bound.LABELS[ident][1:]},
                     "record_context": bound.expected_context(ident, {
                         "programme_hex": bound.PROGRAMME.hex(),
                         "breg_selection": {"domain_hex": node["domain_hex"]},
                         "target_token": proofs.get("target_token")}),
                     "payer_observer": "observer1", "oracle": oracle(econ, ident == "01D"),
                     "readbacks": [
                         {"id": "payer", "source": "observer1", "route":
                          f"/address/{address}/balance?onFinalBlock=true"},
                         {"id": "native", "source": "observer3", "route":
                          "/block/by-hash/{block_hash}?withTxs=true"},
                         {"id": "account-proof", "source": "observer1", "route":
                          f"/proof/root-hash/{{payer_root_hash}}/address/{address}"},
                         {"id": "accumulator", "source": "observer3", "route":
                          "/block/by-hash/{block_hash}?withTxs=true"}]})
    plan = {"schema": "p7-op01-four-step-v1", "scope": "SYNTHETIC-LOOPBACK-ONLY",
            "binding_schema": "op01-native-keys-v1", "programme_hex": bound.PROGRAMME.hex(),
            "preseal_template_sha256": template_sha(),
            "f5_public_manifest_sha256": F5_PUBLIC, "f5_seal_receipt_sha256": F5_SEAL,
            "genesis_appointment_sha256": G6, "genesis_install": template()["genesis_install"],
            "x70_c04_sha256": c04_sha, "proof_inputs_sha256": proof_sha,
            "node_tuple_sha256": node_sha, "node_commit": node["node_commit"],
            "factory_costs": node["factory_costs"], "system_contract_address": ESDT,
            "chain_id": "local-testnet", "version": 1,
            "target_token": proofs.get("target_token"),
            "breg_procedure": "p7/procedures/op01-breg.py",
            "breg_selection": {"shard": 1,
                               "genesis_shard_hash": node["genesis_shard_hash"],
                               "genesis_meta_hash": node["genesis_meta_hash"],
                               "domain_hex": node["domain_hex"],
                               "poll_attempts": 120, "poll_interval_seconds": 1,
                               "max_scanned_blocks": 128, "max_replay_blocks": 128,
                               "max_requests": 1024, "max_total_bytes": 33554432,
                               "max_wall_seconds": 240},
            "steps": rows}
    return plan


def main(argv):
    if len(argv) == 2 and argv[1] == "template":
        print(json.dumps(template(), sort_keys=True, indent=2))
        return
    need(len(argv) == 8 and argv[1] == "compose",
         "usage: p7-op01-compose.py template | compose NODE_TUPLE C04 PROOFS G6 F5_SELECTION NEW_PLAN")
    node, node_sha = load(argv[2])
    c04, c04_sha = load(argv[3])
    proofs, proof_sha = load(argv[4])
    g6 = Path(argv[5]).read_bytes()
    selection, selection_sha = load(argv[6])
    need(selection_sha == F5_SELECTION, "F5 selection SHA-256 differs")
    plan = compose(node, c04, proofs, g6, selection, node_sha, c04_sha, proof_sha)
    with Path(argv[7]).open("x") as output:
        json.dump(plan, output, sort_keys=True, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main(sys.argv)
