#!/usr/bin/env python3
"""Select the admitted public F5 appointment; verify private custody in place."""
import hashlib
import json
from pathlib import Path
import stat
import subprocess
import sys

PUBLIC_SHA = "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1"
SEAL_SHA = "cea4bf4c38c39d501714d478fbaf87c3a524ee643e2fd7edac1d8df1d6e6cbe2"
SELECTION_SHA = "9320500a59c9f9a83f7ef62f5ac529cdeb410616ccd6713a9442677389ae38dd"
G6_SHA = "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908"
PROFILE_SHA = "cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c"
OWNER = "12eff44d4da30629b00b85d8cc5f3617412ba3cdfd520402dd25d8ed4e400575"
ISSUER = "aecd002b95ecd650653321fd24ccfc638f1d7f0e3681b2752d4fbe4a87aee273"
PROGRAMME = "synthetic-sp2-03-programme-2"
ADMISSION = "programme-scoped Issuer/Program Admission Authority"
INDEPENDENT = "Program Recovery Authority"


class SelectionError(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise SelectionError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def exact_file(path, expected, mode=None):
    path = Path(path)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and (mode is None or stat.S_IMODE(info.st_mode) == mode),
            "selected regular member or mode differs")
    raw = path.read_bytes()
    require(sha(raw) == expected, "selected member SHA-256 differs")
    return raw


def fields(raw):
    result = []
    at = 0
    while at < len(raw):
        require(raw[at] == 10, "selected G6 framing differs")
        at += 1
        size = 0
        shift = 0
        while True:
            require(at < len(raw) and shift < 28, "selected G6 length differs")
            value = raw[at]
            at += 1
            size |= (value & 127) << shift
            if value < 128:
                break
            shift += 7
        require(at + size <= len(raw), "selected G6 member length differs")
        result.append(raw[at:at + size])
        at += size
    require(len(result) == 6, "selected G6 member count differs")
    return result


def select(material, verifier, selection_path, g6_path, profile_path, cfg, p7):
    material, cfg, p7 = Path(material), Path(cfg), Path(p7)
    info = material.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o700,
            "F5 sealed directory or mode differs")
    require({p.name for p in material.iterdir()} == {
        "programme2-public-manifest.json", "programme2-private-material.json", "programme2-material-seal.json"},
        "F5 sealed member inventory differs")
    # The private member is never read by this selector. The signed native F5
    # verifier opens it only in its original sealed directory.
    private_mode = (material / "programme2-private-material.json").lstat().st_mode
    require(stat.S_ISREG(private_mode) and stat.S_IMODE(private_mode) == 0o600,
            "F5 private member type or mode differs")
    public = exact_file(material / "programme2-public-manifest.json", PUBLIC_SHA, 0o600)
    exact_file(material / "programme2-material-seal.json", SEAL_SHA, 0o600)
    selected = json.loads(exact_file(selection_path, SELECTION_SHA))
    g6 = exact_file(g6_path, G6_SHA)
    profile = json.loads(exact_file(profile_path, PROFILE_SHA))
    manifest = json.loads(public)
    rosters = manifest["rosters"]
    account = manifest["accounts"]
    require(len(account) == 4 and len(rosters) == 10 and
            selected["f5_public_manifest_sha256"] == PUBLIC_SHA and
            selected["initial_programme_bin_sha256"] == G6_SHA and
            selected["drwa_synthetic_inputs_sha256"] == PROFILE_SHA and
            account[0]["public_key_hex"] == OWNER and account[1]["public_key_hex"] == ISSUER and
            selected["scope_owner_account_index"] == 0 and selected["issuer_account_index"] == 1 and
            selected["scope_owner_public_key_hex"] == OWNER and selected["issuer_public_key_hex"] == ISSUER and
            selected["admission_roster_index"] == 0 and selected["independent_roster_index"] == 9 and
            selected["admission_proof_member_indices"] == [0, 2, 4] and
            selected["independent_proof_member_indices"] == [0, 2, 4] and
            selected["programme_ascii"] == PROGRAMME and manifest["programme"] == PROGRAMME,
            "F5 admitted actor, roster or proof-member selection differs")
    for item, role, prefix in ((rosters[0], ADMISSION, "admission"),
                               (rosters[9], INDEPENDENT, "independent")):
        require(item["purpose_role"] == role and item["version"] == 0 and
                item["threshold"] == 3 and len(item["ordered_member_public_keys_hex"]) == 5 and
                item["optional_role_fixture_only"] is False and
                selected[prefix + "_body_sha256"] == item["body_sha256"] and
                selected[prefix + "_body_native_hash"] == item["authority_set_hash_hex"] and
                selected[prefix + "_proof_public_keys_hex"] ==
                [item["ordered_member_public_keys_hex"][j] for j in (0, 2, 4)],
                "F5 admitted body or possession-member keys differ")
    frame = fields(g6)
    require(frame == [b"DRWA/INITIAL_PROGRAMME_APPOINTMENT/candidate1", bytes.fromhex(OWNER),
                      PROGRAMME.encode(), bytes.fromhex(rosters[0]["authority_set_version_body_hex"]),
                      bytes.fromhex(rosters[9]["authority_set_version_body_hex"]),
                      bytes.fromhex(selected["commitment_hex"])] and
            profile["initial_programme_id"] == PROGRAMME and
            bytes(profile["initial_programme_limits"]["AdmissionRole"]) == ADMISSION.encode() and
            bytes(profile["initial_programme_limits"]["IndependentRole"]) == INDEPENDENT.encode(),
            "F5 G6 or profile differs from admitted selection")
    v = Path(verifier)
    require(stat.S_ISREG(v.lstat().st_mode), "F5 native verifier absent")
    result = subprocess.run([str(v), "verify-programme2-seal", str(material)],
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, timeout=15, check=False)
    require(result.returncode == 0, "F5 in-place seal verification refused")
    require(cfg.is_dir() and p7.is_dir(), "OP01 destination absent")
    require(not (cfg / "initial-programme.bin").exists() and
            not (p7 / "op01-f5-public-manifest.json").exists() and
            not (p7 / "op01-f5-r1-selection.json").exists(),
            "OP01 selected destination already exists")
    for path, raw in ((cfg / "initial-programme.bin", g6),
                      (p7 / "op01-f5-public-manifest.json", public),
                      (p7 / "op01-f5-r1-selection.json", exact_file(selection_path, SELECTION_SHA))):
        with path.open("xb") as out:
            out.write(raw)
    require(sha((cfg / "initial-programme.bin").read_bytes()) == G6_SHA and
            sha((p7 / "op01-f5-public-manifest.json").read_bytes()) == PUBLIC_SHA and
            sha((p7 / "op01-f5-r1-selection.json").read_bytes()) == SELECTION_SHA,
            "copied OP01 selected public members differ")


def main(argv):
    require(len(argv) == 8, "usage: p7-op01-select-f5.py MATERIAL VERIFIER SELECTION G6 PROFILE CONFIG P7")
    select(*argv[1:])


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (OSError, KeyError, TypeError, ValueError, subprocess.TimeoutExpired):
        # No source path, private byte or verifier output is printed.
        raise SystemExit("OP01 exact F5 material selection refused")
