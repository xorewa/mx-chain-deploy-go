#!/usr/bin/env python3
"""Public-only deterministic R1 candidate construction; never accesses F5 secrets."""
import hashlib
import json
from pathlib import Path
import sys

MANIFEST_SHA = "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1"
BASE_SHA = "446cfa4327cbe10ff6591b39563da4e76cd8d9e09d9a4af3773cd5fe6fd95489"
G6_SHA = "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908"
PROFILE_SHA = "cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c"
OWNER = "12eff44d4da30629b00b85d8cc5f3617412ba3cdfd520402dd25d8ed4e400575"
ISSUER = "aecd002b95ecd650653321fd24ccfc638f1d7f0e3681b2752d4fbe4a87aee273"
PROGRAMME = "synthetic-sp2-03-programme-2"
ADMISSION = "programme-scoped Issuer/Program Admission Authority"
INDEPENDENT = "Program Recovery Authority"


def frame(*fields):
    out = bytearray()
    for field in fields:
        n = len(field)
        out.append(0x0a)
        while n > 127:
            out.append((n & 127) | 128)
            n >>= 7
        out.append(n)
        out.extend(field)
    return bytes(out)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    if len(sys.argv) != 4:
        raise SystemExit("usage: BUILD_PROPOSAL.py F5_PUBLIC_MANIFEST BASE_DRWA_SYNTHETIC_INPUTS OUTPUT_DIRECTORY")
    manifest_raw = Path(sys.argv[1]).read_bytes()
    if digest(manifest_raw) != MANIFEST_SHA:
        raise ValueError("F5 public manifest differs")
    manifest = json.loads(manifest_raw)
    rosters = manifest["rosters"]
    accounts = manifest["accounts"]
    if not (manifest["programme"] == PROGRAMME and len(rosters) == 10 and len(accounts) == 4 and
            accounts[0]["public_key_hex"] == OWNER and accounts[1]["public_key_hex"] == ISSUER and
            rosters[0]["purpose_role"] == ADMISSION and rosters[9]["purpose_role"] == INDEPENDENT):
        raise ValueError("F5 actor or role differs")
    selected = (rosters[0], rosters[9])
    all_members = []
    for item in selected:
        body = bytes.fromhex(item["authority_set_version_body_hex"])
        if not (item["version"] == 0 and item["threshold"] == 3 and
                len(item["ordered_member_public_keys_hex"]) == 5 and
                digest(body) == item["body_sha256"] and
                item["optional_role_fixture_only"] is False):
            raise ValueError("selected F5 body differs")
        all_members.extend(item["ordered_member_public_keys_hex"])
    if len(set(all_members)) != 10 or OWNER in all_members or ISSUER in all_members:
        raise ValueError("selected signer sets are not disjoint from actors")

    owner = bytes.fromhex(OWNER)
    programme = PROGRAMME.encode()
    commitment_preimage = frame(b"DRWA/OP01/SYNTHETIC_APPOINTMENT_COMMITMENT/v1",
                                bytes.fromhex(MANIFEST_SHA), owner, programme,
                                bytes.fromhex(selected[0]["authority_set_hash_hex"]),
                                bytes.fromhex(selected[1]["authority_set_hash_hex"]))
    commitment = hashlib.sha256(commitment_preimage).digest()
    appointment = frame(b"DRWA/INITIAL_PROGRAMME_APPOINTMENT/candidate1", owner, programme,
                        bytes.fromhex(selected[0]["authority_set_version_body_hex"]),
                        bytes.fromhex(selected[1]["authority_set_version_body_hex"]), commitment)
    if digest(appointment) != G6_SHA:
        raise ValueError("selected G6 differs")

    raw_base = Path(sys.argv[2]).read_bytes()
    if digest(raw_base) != BASE_SHA:
        raise ValueError("Round 47 full base differs")
    base = json.loads(raw_base)
    if not (base["initial_programme_limits"]["Members"] == 5 and
            bytes(base["initial_programme_limits"]["AdmissionRole"]) == b"refdemo-admission" and
            bytes(base["initial_programme_limits"]["IndependentRole"]) == b"refdemo-independent"):
        raise ValueError("Round 47 synthetic base differs")
    base["initial_programme_limits"]["AdmissionRole"] = list(ADMISSION.encode())
    base["initial_programme_limits"]["IndependentRole"] = list(INDEPENDENT.encode())
    base["initial_programme_id"] = PROGRAMME
    base["lifecycle"]["gasReserveByStep"]["admit"] = "185000000"
    base["lifecycle"]["gasReserveByStep"]["intent"] = "351000000"
    base["profile_source"] = {
        "scope": "SYNTHETIC OP01 Programme 2 R1 proposal; execution held",
        "max_ever_regulated_tokens": 64,
        "registry_proof_bytes": 1048576,
        "genesis_plane": {"state": "NORMAL", "transition_id": 0},
        "release_scope": "SYNTHETIC OP01 Programme 2 R1 release preimage; execution held",
    }
    profile = (json.dumps(base, sort_keys=True, indent=2) + "\n").encode()
    if digest(profile) != PROFILE_SHA:
        raise ValueError("selected profile differs")
    out = Path(sys.argv[3])
    cfg = out / "PROPOSED_CONFIG/node/config"
    cfg.mkdir(parents=True, exist_ok=False)
    (cfg / "initial-programme.bin").write_bytes(appointment)
    (cfg / "drwa-synthetic-inputs.json").write_bytes(profile)
    (out / "COMMITMENT_PREIMAGE.bin").write_bytes(commitment_preimage)
    proposal = {
        "schema": "x74-op01-f5-genesis-r1-proposal-v1",
        "status": "SYNTHETIC R1 PROPOSAL; X65 REVIEW PENDING; NOT INSTALLED",
        "f5_public_manifest_sha256": MANIFEST_SHA,
        "round47_base_profile_sha256": BASE_SHA,
        "scope_owner_account_index": 0,
        "scope_owner_public_key_hex": OWNER,
        "issuer_account_index": 1,
        "issuer_public_key_hex": ISSUER,
        "programme_ascii": PROGRAMME,
        "admission_roster_index": 0,
        "independent_roster_index": 9,
        "admission_roster_fixture_id": selected[0]["fixture_roster_id"],
        "independent_roster_fixture_id": selected[1]["fixture_roster_id"],
        "admission_body_sha256": selected[0]["body_sha256"],
        "independent_body_sha256": selected[1]["body_sha256"],
        "admission_body_native_hash": selected[0]["authority_set_hash_hex"],
        "independent_body_native_hash": selected[1]["authority_set_hash_hex"],
        "admission_proof_member_indices": [0, 2, 4],
        "independent_proof_member_indices": [0, 2, 4],
        "admission_proof_public_keys_hex": [selected[0]["ordered_member_public_keys_hex"][j] for j in (0, 2, 4)],
        "independent_proof_public_keys_hex": [selected[1]["ordered_member_public_keys_hex"][j] for j in (0, 2, 4)],
        "commitment_rule": "SHA-256 of COMMITMENT_PREIMAGE.bin; synthetic R1 proposal, not a protocol rule",
        "commitment_hex": commitment.hex(),
        "initial_programme_bin_sha256": digest(appointment),
        "drwa_synthetic_inputs_sha256": digest(profile),
    }
    (out / "SELECTION.json").write_text(json.dumps(proposal, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
