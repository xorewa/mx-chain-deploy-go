#!/usr/bin/env python3
"""Offline, public-only Batch A inputs for one frozen product tree.

The result is a preseal input packet. It never creates an original, chooses an
unadmitted value, signs, contacts a node, or treats a mirror as a live oracle.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

G6 = "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908"
PROFILE = "cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c"
SELECTION = "9320500a59c9f9a83f7ef62f5ac529cdeb410616ccd6713a9442677389ae38dd"
PUBLIC = "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1"
TEMPLATE = "757b6287bee24bd9ec8bb47bf0f157c3e1d10953de854009a8f44c8a35bc8f5d"
HASH = re.compile(r"[0-9a-f]{64}\Z")
COMMIT_HASH = re.compile(r"[0-9a-f]{40}\Z")


def need(value, reason):
    if not value:
        raise ValueError(reason)


def digest(path):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), "selected member is not a regular file")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip()


def frozen_node(repo, commit, tree):
    need(type(commit) is str and COMMIT_HASH.fullmatch(commit) and
         type(tree) is str and COMMIT_HASH.fullmatch(tree) and
         git(repo, "rev-parse", "HEAD") == commit and
         git(repo, "rev-parse", "HEAD^{tree}") == tree and
         git(repo, "status", "--porcelain") == "" and
         git(repo, "show", "-s", "--format=%G?", "HEAD") == "G",
         "Round 49 reduced signed frozen product tree differs")
    return {"commit_before_squash_repin": commit, "tree": tree}


def public_selection(root):
    root = Path(root)
    files = {"g6": ("initial-programme.bin", G6),
             "profile": ("drwa-synthetic-inputs.json", PROFILE),
             "selection": ("SELECTION.json", SELECTION),
             "f5_public_manifest": ("f5-public-manifest.json", PUBLIC)}
    result = {}
    for role, (name, expected) in files.items():
        path = root / name
        need(digest(path) == expected, "admitted public " + role + " differs")
        result[role] = {"sha256": expected, "bytes": path.stat().st_size}
    selection = json.loads((root / "SELECTION.json").read_bytes())
    need(selection.get("scope_owner_account_index") == 0 and
         selection.get("issuer_account_index") == 1 and
         selection.get("admission_roster_index") == 0 and
         selection.get("independent_roster_index") == 9 and
         selection.get("admission_proof_member_indices") == [0, 2, 4] and
         selection.get("independent_proof_member_indices") == [0, 2, 4],
         "F5 admitted public roster selection differs")
    return result


def binary(path, command, receipt=None):
    path = Path(path)
    value = digest(path)
    info = subprocess.check_output(["go", "version", "-m", str(path)], text=True)
    lines = info.splitlines()
    need("\tpath\tgithub.com/multiversx/mx-chain-go/cmd/" + command in lines and
         not any(line.startswith("\tbuild\tvcs.") for line in lines) and
         "\tbuild\t-trimpath=true" in lines,
         "binary metadata differs from the no-VCS exact build")
    actual = {"sha256": value, "bytes": path.stat().st_size,
              "command": "github.com/multiversx/mx-chain-go/cmd/" + command,
              "go_version_m_sha256": hashlib.sha256(info.encode()).hexdigest()}
    if receipt is not None:
        need(actual == receipt, "binary differs from frozen-tree build receipt")
    return actual


def record_build(node_repo, commit, tree, toolchain, binary_root):
    node = frozen_node(node_repo, commit, tree)
    need(digest(toolchain) ==
         "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d",
         "selected Go toolchain differs")
    return {"schema": "x74-r49-reduced-build-receipt-v1", "product": node,
            "go_toolchain_sha256":
            "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d",
            "build_flags": ["-buildvcs=false", "-trimpath", "-p 1"],
            "binaries": {name: binary(Path(binary_root) / name, name)
                         for name in ("node", "termui")}}


def operations():
    # Each input is a typed, fail-closed slot. "mirror" is accepted only by
    # offline validation tests; it can never satisfy a live/original slot.
    return [
        {"id": "01", "ordered_steps": ["01A", "01B", "01C", "01D"],
         "native_interfaces": ["DRWAEnrolProgrammeAuthorities", "DRWAAdmitIssuer",
                               "DRWARegisterBootstrapIntent", "DRWARegisterToken",
                               "first registration LEG B_reg"],
         "evidence_root": "operations/01/",
         "dynamic": ["01A.root->01B", "01B.root->01C", "01C.root->01D",
                     "01D.finalized-first-LEG->B_reg"],
         "oracles": ["each receipt is canonical and matches its finalized raw-header root",
                     "each native record proof verifies at that header root",
                     "01D first finalized LEG is REGISTRATION_APPLIED",
                     "each payer debit/refund equals the selected numerical oracle"],
         "slots": ["fresh-native-genesis-and-domain", "F5-in-place-custody",
                   "intent-and-creator-bodies", "proof-signatures", "C04-four-step-numbers",
                   "R2-B_reg-bounds"],
         "stop": "abort-and-preserve-before-next-signature; no resend"},
        {"id": "02", "ordered_steps": ["select-later-final-S", "read-raw-parent-P",
                     "prove-P-to-OP01-B_reg", "read-INITIAL-and-profile",
                     "cold-restart-no-wipe", "repeat-same-context"],
         "native_interfaces": ["read-only selected predecessor", "native INITIAL history"],
         "evidence_root": "operations/02/",
         "dynamic": ["OP01.B_reg->S.previous-ancestry", "S.previous->P"],
         "oracles": ["S is finalized and raw S.previousHash equals P.hash",
                     "P has complete authenticated INITIAL ancestry to OP01 B_reg",
                     "selected active profile and INITIAL result match at one evaluated context before and after no-wipe restart"],
         "slots": ["OP01-final-B_reg", "callable-selected-predecessor-reader"],
         "stop": "missing/partial/stale/pruned/foreign ancestry aborts"},
        {"id": "03", "ordered_steps": ["verify-installed-appointment",
                     "issue-each-selected-family-once", "read-standing-and-root",
                     "withdraw-each-selected-family-once", "read-withdrawn-standing-and-root"],
         "native_interfaces": ["DRWAInstallProgramAuthority",
                               "DRWAEnrolProgrammeAuthorities", "DRWAAdmitIssuer",
                               "DRWAWithdrawAdmission"],
         "evidence_root": "operations/03/",
         "dynamic": ["installed-appointment->each-issue",
                     "each-issue.result->same-family-withdrawal"],
         "oracles": ["every selected family has committed issue then withdrawal",
                     "current standing and roots are read at the same evaluated header",
                     "stale or out-of-scope standing refuses",
                     "readmission occurs only for an admitted family mechanism"],
         "slots": ["admitted-family-roster", "lawful-readmission-if-required",
                   "C04-OP03-numbers", "funded-signed-originals"],
         "stop": "missing family/mandate/tariff or changed evaluated context aborts"},
        {"id": "04", "ordered_steps": ["bind-one-token-header-CEB-roster",
                     "activate-once", "commit-root-once", "ACK-once",
                     "read-S-H-M-B-and-first-consumer"],
         "native_interfaces": ["DRWAActivateProgram", "DRWAApplyRootReplica",
                               "DRWAAcknowledgePhase", "actual receiving producer"],
         "evidence_root": "operations/04/",
         "dynamic": ["OP01.token->C7", "C7.root->ACK",
                     "ACK.parent->first-consumer"],
         "oracles": ["appointed C7 bytes and C8 physical credit root match pins",
                     "exactly one canonical ACK credit per shard",
                     "S H M B and first-consumer parent/root are hash-linked",
                     "duplicate foreign-family or wrong-header ACK refuses"],
         "slots": ["appointed-C7-record", "reviewed-C8-credit-source",
                   "installed-first-consumer", "C04-OP04-numbers",
                   "funded-signed-originals"],
         "stop": "duplicate/foreign/wrong-header ACK or missing credit aborts"},
        {"id": "05", "ordered_steps": ["bind-one-proposed-body-and-original",
                     "compare-receipt-present-absent", "compare-scheduled-ordinary",
                     "approved-rollback-readd", "approved-replay-reorg",
                     "cold-restart-no-wipe", "read-first-consumer"],
         "native_interfaces": ["scheduled V3 original route", "node-local receipt pool",
                               "actual receipt-independent first consumer"],
         "evidence_root": "operations/05/",
         "dynamic": ["same-proposal-hash->receipt-present-absent",
                     "same-prestate->scheduled-ordinary"],
         "oracles": ["same proposed block has equal validity native result and committed root with or without pool receipt",
                     "scheduled and ordinary operation-specific results match from equivalent authenticated prestate",
                     "rollback re-add replay reorg and no-wipe restart retain the canonical branch and first consumer",
                     "unexpected fee or double credit refuses"],
         "slots": ["admitted-schedulable-original", "receipt-independent-first-consumer",
                   "C04-OP05-numbers", "owner-fault-scope"],
         "stop": "ambiguous POST or unapproved fault aborts; no resend"},
    ]


def op01_templates(tree):
    source = Path(__file__).with_name("OP01_PRESEAL_TEMPLATE.json")
    need(digest(source) == TEMPLATE, "reviewed OP01 template differs")
    value = json.loads(source.read_bytes())
    originals = value.get("originals")
    need(type(originals) is list and
         [row.get("id") for row in originals] == ["01A", "01B", "01C", "01D"] and
         [row.get("signer_index") for row in originals] == [0, 1, 1, 1] and
         [row.get("call") for row in originals] == [
             "DRWAEnrolProgrammeAuthorities", "DRWAAdmitIssuer",
             "DRWARegisterBootstrapIntent", "DRWARegisterToken"],
         "reviewed original order or signer differs")
    return {"source_sha256": TEMPLATE, "product_tree": tree,
            "originals": originals,
            "dynamic_bindings": [
                {"consumer": "01B", "source": "01A.finalized.native_admission_version"},
                {"consumer": "01C", "source": "01B.finalized.native_issuer_version"},
                {"consumer": "01D", "source": "01C.finalized.OPEN_intent_id"},
                {"consumer": "B_reg", "source": "01D.finalized.first_registration_LEG"}],
            "proof_status": "PUBLIC TEMPLATE ONLY; NO SIGNATURE OR ORIGINAL"}


def validate_slots(rows, selected, offline=False):
    """A mirror exercises the interface but cannot make a campaign runnable."""
    need(type(selected) is dict and set(selected) == {row["id"] for row in rows},
         "operation input selection differs")
    for row in rows:
        inputs = selected[row["id"]]
        need(type(inputs) is dict and set(inputs) == set(row["slots"]),
             "required operation input slot absent or extra")
        for slot, item in inputs.items():
            need(type(item) is dict and set(item) == {"sha256", "source_kind"} and
                 type(item["sha256"]) is str and HASH.fullmatch(item["sha256"]) and
                 item["source_kind"] in ("AUTHENTIC", "SYNTHETIC_MIRROR"),
                 "operation input slot malformed: " + slot)
            need(offline or item["source_kind"] == "AUTHENTIC",
                 "synthetic mirror cannot satisfy live input: " + slot)
    return True


def packet(node_repo, commit, tree, public_root, binary_root, receipt_path):
    node = frozen_node(node_repo, commit, tree)
    public = public_selection(public_root)
    receipt = json.loads(Path(receipt_path).read_bytes())
    need(receipt.get("schema") == "x74-r49-reduced-build-receipt-v1" and
         receipt.get("product") == node and
         receipt.get("go_toolchain_sha256") ==
         "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d" and
         receipt.get("build_flags") == ["-buildvcs=false", "-trimpath", "-p 1"] and
         set(receipt.get("binaries", {})) == {"node", "termui"},
         "frozen-tree build receipt differs")
    bins = {name: binary(Path(binary_root) / name, name, receipt["binaries"][name])
            for name in ("node", "termui")}
    members = ("p7-op01-runner.py", "p7-native-runner.py", "p7-campaign-runner.py",
               "op01-breg.py", "p7-op01-compose.py", "op01-key-bindings.py")
    sources = {name: digest(Path(__file__).with_name(name)) for name in members}
    round49 = [{**row, "product_tree": tree} for row in operations()[:2]]
    round50 = [{**row, "product_tree": "ROUND50-PENDING",
                "binary_binding": "ROUND50-PENDING"} for row in operations()[2:]]
    return {"schema": "x74-batch-a-round49-static-v1", "scope": "SYNTHETIC-LOOPBACK-ONLY",
            "status": "OFFLINE-PRESEAL; NO ORIGINALS OR EXECUTION AUTHORITY",
            "product": node, "binary_members": bins, "admitted_public": public,
            "build_receipt_sha256": digest(receipt_path),
            "runner_source_sha256": sources,
            "op01_templates": op01_templates(tree),
            "round49_procedures": round49,
            "round50_interface_procedures": round50,
            "pending_input_slots": {row["id"]: {slot: "PENDING-AUTHENTIC"
                                                 for slot in row["slots"]}
                                    for row in round49 + round50},
            "mirror_rule": "synthetic mirrors exercise slot rejection only; never a live oracle"}


def main(argv):
    if len(argv) == 8 and argv[1] == "record":
        result = record_build(*argv[2:7])
        output = argv[7]
    else:
        need(len(argv) == 9 and argv[1] == "packet",
             "usage: batch-a-round49.py record NODE_REPO COMMIT TREE TOOLCHAIN BINARY_DIR NEW_RECEIPT | packet NODE_REPO COMMIT TREE PUBLIC_DIR BINARY_DIR BUILD_RECEIPT NEW_PACKET")
        result = packet(*argv[2:8])
        output = argv[8]
    with Path(output).open("x") as out:
        json.dump(result, out, sort_keys=True, indent=2)
        out.write("\n")


if __name__ == "__main__":
    main(sys.argv)
