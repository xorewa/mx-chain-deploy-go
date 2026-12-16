#!/usr/bin/env python3
"""Derive public A1 body candidates; never sign or submit an original."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("a1_native_records", HERE / "op01-record-common.py")
records = importlib.util.module_from_spec(spec)
spec.loader.exec_module(records)

F5_SHA = "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1"
SELECTION_SHA = "9320500a59c9f9a83f7ef62f5ac529cdeb410616ccd6713a9442677389ae38dd"
TUPLE_SHA = "03e3a53c555a080251000ca43841cebb682d2de54b1648f3b3ed0759c3cae99b"
PROFILE_SHA = "cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c"
RELEASE_SHA = "ede26e2cdd4b7ca413fed8b02258a242b2d7c39dc8ad833d10e05837a2a66354"
TREE = "e29e2f09115cf3ca80269e342a5427d9ff3ee334"
PA_ROSTERS = (1, 2, 3, 4, 5, 6, 7, 9)
EXPIRY_MS = 1893456000000  # 2030-01-01T00:00:00Z, synthetic R1 choice.
FAMILY = b"FungibleESDT"
NAME = b"RegulatedToken"
TICKER = b"TOKEN"
DECIMALS = (6).to_bytes(4, "big")
INTENT_NONCE = b"A1-R49-F5-0001"
MANAGER = bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 1] + [0] * 19 + [7, 255, 255])


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def blake(raw):
    return hashlib.blake2b(raw, digest_size=32).digest()


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path, expected):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), "public input absent or symlink")
    raw = path.read_bytes()
    need(sha(raw) == expected, "public input digest differs")
    return raw


def derive(f5_raw, selection_raw, tuple_raw, profile_raw, release_raw, genesis_raw):
    need(sha(f5_raw) == F5_SHA and sha(selection_raw) == SELECTION_SHA and
         sha(tuple_raw) == TUPLE_SHA and sha(profile_raw) == PROFILE_SHA and
         sha(release_raw) == RELEASE_SHA,
         "F5 admitted public selection differs")
    f5, selection, node, genesis = (json.loads(x) for x in
                                    (f5_raw, selection_raw, tuple_raw, genesis_raw))
    need(node["source_tuple"]["node"]["tree"] == TREE and
         node["source_tuple"]["node"]["commit"] == "8fc4787aa65859ea1ecdd56529a3898854da8f7d" and
         node["domain_hex"] == node["domain_hex"].lower() and
         node["issuer_shard"] == 1 and node["scope"] == "SYNTHETIC-LOOPBACK-ONLY" and
         node["factory_costs"] == {"ProgrammeEnrolmentGas": 255404800,
                                   "IssuerAdmissionGas": 185000000,
                                   "IntentGas": 351000000} and
         node["config_sha256"]["genesis.json"] == sha(genesis_raw) and
         len(genesis) == 10 and
         [int(row["balance"]) for row in genesis[8:]] ==
         [630000000000000000, 7140000000000000000] and
         sum(int(row["supply"]) for row in genesis) == 20000007770000000000000000,
         "funded Round 49 native tuple or genesis differs")
    need(selection["scope_owner_account_index"] == 0 and
         selection["issuer_account_index"] == 1 and
         selection["admission_roster_index"] == 0 and
         selection["independent_roster_index"] == 9 and
         selection["admission_proof_member_indices"] == [0, 2, 4] and
         selection["independent_proof_member_indices"] == [0, 2, 4],
         "admitted F5 account or signer selection differs")
    rosters = f5["rosters"]
    need(len(rosters) == 10 and len(f5["accounts"]) >= 2 and
         [rosters[i]["purpose_role"] for i in PA_ROSTERS] ==
         ["Program Administration Authority", "Supply Authority",
          "Compliance Decision Authority", "Financial-Crime Authority",
          "Emergency Authority", "Transfer-Authorization Authority",
          "Administrative-Transfer Authority", "Program Recovery Authority"],
         "F5 public roster inventory differs")
    owner = bytes.fromhex(selection["scope_owner_public_key_hex"])
    issuer = bytes.fromhex(selection["issuer_public_key_hex"])
    programme = selection["programme_ascii"].encode()
    domain = bytes.fromhex(node["domain_hex"])
    need(len(owner) == len(issuer) == len(domain) == len(MANAGER) == 32 and
         f5["accounts"][0]["public_key_hex"] == owner.hex() and
         f5["accounts"][1]["public_key_hex"] == issuer.hex() and
         len(programme) > 0,
         "F5 identity or domain differs")
    selected = [bytes.fromhex(rosters[i]["authority_set_version_body_hex"])
                for i in PA_ROSTERS]
    hashes = [bytes.fromhex(rosters[i]["authority_set_hash_hex"]) for i in PA_ROSTERS]
    for i, body, digest in zip(PA_ROSTERS, selected, hashes):
        need(blake(records.frame(b"DRWA/AUTHORITY_SET_VERSION_HASH/candidate1", body)) == digest and
             sha(body) == rosters[i]["body_sha256"],
             "F5 proposed authority body differs")
    admission = bytes.fromhex(rosters[0]["authority_set_version_body_hex"])
    need(blake(records.frame(b"DRWA/AUTHORITY_SET_VERSION_HASH/candidate1", admission)).hex() ==
         selection["admission_body_native_hash"],
         "F5 admission body differs")
    scope = records.frame(domain, owner, programme)
    version = records.digest(domain, b"VERSION", scope, b"", admission)
    decision = records.frame(scope, issuer, version,
                             bytes.fromhex(selection["commitment_hex"]), version,
                             EXPIRY_MS.to_bytes(8, "big"))
    creation_profile = records.frame(b"DRWA/CREATION_PROFILE/v2", domain, MANAGER, FAMILY,
                                     *[bytes([1 if i == 1 else 0]) for i in range(10)])
    profile_hash = blake(creation_profile)
    name_hash = blake(records.frame(b"DRWA/CREATION_NAME/v1", NAME))
    ticker_hash = blake(records.frame(b"DRWA/CREATION_TICKER/v1", TICKER))
    property_hash = blake(records.frame(b"DRWA/CREATION_PROPERTIES/v1", profile_hash, DECIMALS))
    creation = records.frame(b"DRWA/TOKEN_CREATION_BODY/v1", FAMILY, profile_hash,
                             NAME, TICKER, DECIMALS)
    intent = records.frame(domain, issuer, programme, INTENT_NONCE, FAMILY,
                           profile_hash, name_hash, ticker_hash, property_hash,
                           bytes.fromhex(PROFILE_SHA), decision,
                           records.frame(*selected), records.frame(*hashes),
                           b"burn-and-retire", bytes.fromhex(RELEASE_SHA),
                           EXPIRY_MS.to_bytes(8, "big"))
    need(len(intent) <= 4096 and len(creation) <= 4096 and
         records.fields(intent, 16)[10] == decision and
         records.fields(creation, 6)[2] == profile_hash and
         records.intent_identity(intent)[0][0] == domain,
         "native bounded body or identity differs")
    return {
        "schema": "x74-a1-r49-bodies-r1-v1", "status": "SYNTHETIC R1 PROPOSAL; X65 REVIEW PENDING",
        "full_node_tree": TREE,
        "f5_public_sha256": F5_SHA, "selection_sha256": SELECTION_SHA,
        "funded_genesis_sha256": sha(genesis_raw),
        "domain_hex": domain.hex(), "scope_owner_hex": owner.hex(),
        "issuer_hex": issuer.hex(), "programme_hex": programme.hex(),
        "manager_hex": MANAGER.hex(), "family": FAMILY.decode(),
        "name_hex": NAME.hex(), "ticker_hex": TICKER.hex(), "decimals": 6,
        "intent_nonce_hex": INTENT_NONCE.hex(), "expiry_ms": EXPIRY_MS,
        "proposed_roster_indices": list(PA_ROSTERS), "proof_member_indices": [0, 2, 4],
        "expected_01a_admission_version_hex": version.hex(),
        "expected_01b_decision_sha256": sha(decision),
        "creation_profile_sha256": sha(creation_profile),
        "creation_profile_hex": creation_profile.hex(),
        "creator_body_sha256": sha(creation), "creator_body_hex": creation.hex(),
        "intent_body_sha256": sha(intent), "intent_body_hex": intent.hex(),
        "intent_id_hex": records.intent_identity(intent)[2].hex(),
        "decision_body_hex": decision.hex(),
        "profile_input_sha256": PROFILE_SHA, "release_sha256": RELEASE_SHA,
        "recipe": [
            {"step": "01A", "call": "DRWAEnrolProgrammeAuthorities", "signer_account": 0,
             "args": ["programme_hex", "admitted G6 bytes", "admission possession: roster 0 members 0/2/4",
                      "independent possession: roster 9 members 0/2/4"], "nonce": "final authenticated payer prestate",
             "value_atomic": "0", "gas_limit": 600000000, "gas_price_atomic": "1000000000",
             "selected_reserve_units": 255404800,
             "proof": "native install-form possession envelopes; BA-030 signatures"},
            {"step": "01B", "call": "DRWAAdmitIssuer", "signer_account": 1,
             "args": ["scope_owner_hex", "programme_hex", "01A rooted admission VERSION checked against expected_01a_admission_version_hex",
                      "F5 commitment", "expiry_ms as uint64 big-endian", "current admission certificate"],
             "nonce": "final authenticated payer prestate", "value_atomic": "0",
             "gas_limit": 600000000, "gas_price_atomic": "1000000000",
             "selected_reserve_units": 185000000,
             "proof": "roster 0 members 0/2/4; BA-030 signatures"},
            {"step": "01C", "call": "DRWARegisterBootstrapIntent", "signer_account": 1,
             "args": ["intent_body_hex; 01B rooted decision bytes must hash to expected_01b_decision_sha256",
                      "admission/PA/independent proof frame in native order"],
             "nonce": "final authenticated payer prestate", "value_atomic": "0",
             "gas_limit": 600000000, "gas_price_atomic": "1000000000",
             "selected_reserve_units": 351000000,
             "proof": "current admission, proposed PA roster 1, current independent roster 9; BA-030 signatures"},
            {"step": "01D", "call": "DRWARegisterToken", "signer_account": 1,
             "args": ["01C rooted OPEN intent ID checked against intent_id_hex",
                      "creator_body_hex", "native three-certificate frame"],
             "nonce": "final authenticated payer prestate", "value_atomic": "5000000000000000000",
             "gas_limit": 600000000, "gas_price_atomic": "1000000000",
             "selected_reserve_units": 570000000,
             "proof": "current admission, proposed PA, independent approval; BA-030 signatures"},
        ],
        "unfilled_separate_fields": ["BA-010 exact F5 C04 economics", "BA-030 custody/signatures",
                                     "BA-007 live genesis readback", "BA-012 live predecessor readback"],
    }


def main(argv):
    if len(argv) != 8:
        raise SystemExit("usage: a1-r1-bodies.py F5 SELECTION TUPLE PROFILE RELEASE GENESIS OUTPUT")
    _, f5, selection, node, profile, release, genesis, output = argv
    result = derive(read(f5, F5_SHA), read(selection, SELECTION_SHA),
                    Path(node).read_bytes(), Path(profile).read_bytes(),
                    Path(release).read_bytes(), Path(genesis).read_bytes())
    path = Path(output)
    if path.exists() or path.is_symlink():
        raise ValueError("R1 proposal output already exists")
    path.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv)
