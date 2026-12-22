#!/usr/bin/env python3
"""Reseal an admitted SP2-10 Stage A package for an exact Node/Deploy pair.

The explicitly selected, hash-pinned gate remains the builder and authority
checker. This entry point never launches a localnet or sends a transaction.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

HEX40 = re.compile(r"[0-9a-f]{40}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
ABSOLUTE_FRAGMENT = re.compile(r"(^|[=:,;\s()\[\]{}\"'])(?:[/\\]|[A-Za-z]:[\\/]|~|file://)", re.IGNORECASE)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def checked_source_commit(checkout, commit, label):
    require(checkout.is_dir() and not checkout.is_symlink(), f"{label} checkout missing")
    for command, expected, failure in (
            (["git", "-C", str(checkout), "rev-parse", "HEAD"], commit,
             f"{label} checkout names a different commit"),
            (["git", "-C", str(checkout), "log", "-1", "--format=%G?", "HEAD"], "G",
             f"{label} commit is not verified signed")):
        result = subprocess.run(command, capture_output=True, text=True, timeout=30)
        require(result.returncode == 0 and result.stdout.strip() == expected, failure)


def checked_gate(gate, digest):
    require(HEX64.fullmatch(digest), "full gate SHA-256 required")
    require(gate.is_file() and not gate.is_symlink() and sha(gate.read_bytes()) == digest,
            "selected gate missing or digest differs")


def checked_packet(packet, node, deploy):
    require(packet.is_dir() and not packet.is_symlink(), "built packet missing")
    d16_file = packet / "D16_DERIVATION_SEAL.json"
    e05_file = packet / "E05_DERIVATION_SEAL.json"
    require(d16_file.is_file() and e05_file.is_file(), "derivation seals missing")
    d16 = json.loads(d16_file.read_bytes())
    e05 = json.loads(e05_file.read_bytes())
    for label, seal in (("D16", d16), ("E05", e05)):
        require(seal.get("status") == "BUILT_UNADMITTED" and
                seal.get("node", {}).get("commit") == node and
                seal.get("deploy", {}).get("commit") == deploy,
                f"{label} derivation seal names a different pair")
    sums = packet / "SHA256SUMS"
    require(sums.is_file() and not sums.is_symlink(), "built packet SHA256SUMS missing")
    listed = set()
    for line in sums.read_text().splitlines():
        digest, sep, relative = line.partition("  ")
        require(sep and HEX64.fullmatch(digest) and relative and relative not in listed,
                "invalid built packet SHA256SUMS")
        member = packet / relative
        require(not PurePosixPath(relative).is_absolute() and ".." not in PurePosixPath(relative).parts and
                member.is_file() and not member.is_symlink() and sha(member.read_bytes()) == digest,
                "built packet member differs: " + relative)
        listed.add(relative)
    require({"D16_DERIVATION_SEAL.json", "E05_DERIVATION_SEAL.json"} <= listed,
            "derivation seals not covered by SHA256SUMS")
    return d16, e05


def checked_public(value, home):
    if isinstance(value, dict):
        for key, child in value.items():
            checked_public(key, home)
            checked_public(child, home)
    elif isinstance(value, list):
        for child in value:
            checked_public(child, home)
    elif isinstance(value, str):
        require(home not in value and not value.startswith(("/", "\\", "~")) and
                re.search(r"file://", value, re.IGNORECASE) is None and
                ABSOLUTE_FRAGMENT.search(value) is None,
                "public manifest contains an absolute or private path")


def run(node, deploy, packet, admission, destination, output, gate, gate_sha256,
        programme_root, build_root, evidence_root, node_checkout, deploy_checkout):
    require(HEX40.fullmatch(node) and HEX40.fullmatch(deploy), "full Node and Deploy SHAs required")
    require(programme_root.is_dir() and not programme_root.is_symlink(), "programme root missing")
    require(build_root.is_dir() and not build_root.is_symlink() and
            build_root.is_relative_to(programme_root), "selected build root missing")
    require(evidence_root.is_dir() and not evidence_root.is_symlink() and
            evidence_root.is_relative_to(programme_root), "selected evidence root missing")
    checked_gate(gate, gate_sha256)
    require(destination.is_absolute() and not destination.exists() and
            destination.is_relative_to(build_root), "fresh build destination required")
    require(output.is_absolute() and not output.exists() and
            output.is_relative_to(evidence_root), "fresh evidence output required")
    checked_source_commit(node_checkout, node, "Node")
    checked_source_commit(deploy_checkout, deploy, "Deploy")
    checked_packet(packet, node, deploy)
    result = subprocess.run(["bash", str(gate), node, deploy, "--assemble-after-admission",
                             str(admission), packet.name], cwd=programme_root,
                            env=dict(os.environ, DRWA_SP210_ASSEMBLY_DESTINATION=str(destination)),
                            capture_output=True, text=True, timeout=3700)
    require(result.returncode == 0, "reviewed Stage A gate refused: " + result.stderr[-1000:])
    rows = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
    require(len(rows) == 1 and rows[0].get("status") == "ASSEMBLED_UNRUN" and
            rows[0].get("destination") == str(destination.relative_to(programme_root)),
            "Stage A result is not the selected destination")
    manifest_file = destination / "manifest.json"
    require(manifest_file.is_file() and not manifest_file.is_symlink(), "public manifest missing")
    raw = manifest_file.read_bytes()
    require(sha(raw) == rows[0].get("manifest_sha256"), "public manifest differs from builder result")
    manifest = json.loads(raw)
    require(manifest.get("node", {}).get("commit") == node and
            manifest.get("frozen_operator", {}).get("canonical_deploy_commit") == deploy,
            "public manifest names a different pair")
    checked_public(manifest, str(Path.home()))
    output.mkdir(mode=0o700)
    record = {"status": "ASSEMBLED_UNRUN", "node": node, "deploy": deploy,
              "built_packet": packet.name, "manifest_sha256": sha(raw),
              "manifest": str(manifest_file.relative_to(programme_root)),
              "d16_derivation_seal_sha256": sha((packet / "D16_DERIVATION_SEAL.json").read_bytes()),
              "e05_derivation_seal_sha256": sha((packet / "E05_DERIVATION_SEAL.json").read_bytes())}
    seal = output / "STAGE_A_RESEAL.json"
    seal.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n")
    (output / "SHA256SUMS").write_text(sha(seal.read_bytes()) + "  STAGE_A_RESEAL.json\n")
    return record


def main():
    p = argparse.ArgumentParser()
    p.add_argument("node_sha")
    p.add_argument("deploy_sha")
    p.add_argument("--packet", type=Path, required=True)
    p.add_argument("--admission", type=Path, required=True)
    p.add_argument("--destination", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--gate", type=Path, required=True)
    p.add_argument("--gate-sha256", required=True)
    p.add_argument("--programme-root", type=Path, required=True)
    p.add_argument("--build-root", type=Path, required=True)
    p.add_argument("--evidence-root", type=Path, required=True)
    p.add_argument("--node-checkout", type=Path, required=True)
    p.add_argument("--deploy-checkout", type=Path, required=True)
    a = p.parse_args()
    try:
        print(json.dumps(run(a.node_sha, a.deploy_sha, a.packet, a.admission,
                             a.destination, a.out, a.gate, a.gate_sha256,
                             a.programme_root, a.build_root, a.evidence_root,
                             a.node_checkout, a.deploy_checkout), sort_keys=True))
    except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
        print("STAGE_A_RESEAL REFUSED: " + str(exc), file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
