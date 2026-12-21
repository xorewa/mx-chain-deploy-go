#!/usr/bin/env python3
"""Post-01D capture primitive; caller must supply a measured canonical original.

This module has no CLI and does not authorize a send. The eventual admitted
runner must gate construction, authority and final dependencies before calling.
"""
import base64
import binascii
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import time
import secrets


HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


plan_module = load("y01_soak_plan_capture", "y01_soak_plan.py")
op01 = load("y01_op01_capture", "p7-op01-runner.py")
runtime = load("y01_soak_runtime_capture", "y01_soak_runtime.py")
funding = load("y01_soak_funding_capture", "y01_soak_funding.py")
PAYER = op01.ADDR[1]
READBACKS = [
    {"id": "native", "route": "/block/by-hash/{block_hash}?withTxs=true", "source": "observer3"},
    {"id": "payer", "route": f"/address/{PAYER}/balance?onFinalBlock=true", "source": "observer1"},
    {"id": "account-proof", "route": f"/proof/root-hash/{{payer_root_hash}}/address/{PAYER}",
     "source": "observer1"},
]

# A one-use, process-local capability. The runner issues it only after the
# sealed packet's materializer has verified the final predecessor and argument
# witnesses. Public capture_signed cannot create a send from caller data alone.
_gate_secret = secrets.token_bytes(32)
_live_gates = set()


class _VerifiedGate:
    __slots__ = ("_seal", "manifest_sha256", "ident", "unsigned", "expires_ms")

    def __init__(self, seal, manifest_sha256, ident, unsigned, expires_ms):
        require(seal is _gate_secret, "verified send gate absent")
        self._seal = seal
        self.manifest_sha256 = manifest_sha256
        self.ident = ident
        self.unsigned = dict(unsigned)
        self.expires_ms = expires_ms


def _issue_verified_gate(manifest_sha256, ident, unsigned, expires_ms):
    """Called only by the runner after real sealed-frame materialization."""
    require(type(unsigned) is dict and type(expires_ms) is int and
            type(manifest_sha256) is str and re.fullmatch(r"[0-9a-f]{64}", manifest_sha256),
            "verified send gate input differs")
    gate = _VerifiedGate(_gate_secret, manifest_sha256, ident, unsigned, expires_ms)
    _live_gates.add(gate)
    return gate


def _consume_verified_gate(gate, plan, ident, signed):
    require(type(gate) is _VerifiedGate and gate in _live_gates and
            gate._seal is _gate_secret and gate.manifest_sha256 == plan.get("manifest_sha256") and
            gate.ident == ident and type(signed) is dict and
            {k: v for k, v in signed.items() if k != "signature"} == gate.unsigned and
            time.time_ns() // 1000000 <= gate.expires_ms,
            "sealed frame or verified predecessor gate absent")
    _live_gates.remove(gate)


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sealed_member(assembly, manifest, name):
    path = assembly / "package" / name
    require(path.is_file() and not path.is_symlink(), "sealed member missing: " + name)
    raw = path.read_bytes()
    require(manifest.get("members", {}).get(name) ==
            {"sha256": runtime.digest(raw), "bytes": len(raw)},
            "sealed member differs: " + name)
    return raw


def signed_original_hash(assembly, manifest, signed):
    """Recompute from the sealed SDK codec before any durable send marker."""
    runtime_file = assembly / "p7-runtime.sha256"
    require(runtime_file.is_file() and not runtime_file.is_symlink(), "P7 runtime missing")
    listing = runtime_file.read_bytes()
    require(runtime.digest(listing) == manifest.get("p7_runtime_sha256"),
            "P7 runtime seal differs")
    name = "runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs"
    entries = [line.split("  ", 1) for line in listing.decode().splitlines()]
    require(len(entries) == len({member for _, member in entries}), "P7 runtime duplicate member")
    for expected, member in entries:
        path = assembly / member
        require(re.fullmatch(r"[0-9a-f]{64}", expected) and
                member.startswith("runner-source/") and ".." not in Path(member).parts and
                path.is_file() and not path.is_symlink() and
                runtime.digest(path.read_bytes()) == expected,
                "P7 runtime member differs")
    matches = [digest for digest, member in entries if member == name]
    script = assembly / name
    require(len(matches) == 1 and script.is_file() and not script.is_symlink() and
            runtime.digest(script.read_bytes()) == matches[0], "signed hash codec differs")
    sdk = script.parent
    result = subprocess.run(["node", str(script)], input=json.dumps(signed), text=True,
                            capture_output=True, cwd=sdk, timeout=10, check=True)
    digest = result.stdout.strip()
    require(re.fullmatch(r"[0-9a-f]{64}", digest), "signed original hash unavailable")
    return digest


def capture_signed(io, manifest_path, plan, ident, signed, tx_hash, prestate,
                   row, journal, output, effective_gas_price, effective_max_gas,
                   verified_gate=None):
    """One durable marker, one inherited OP01 send/capture, no rebroadcast."""
    # This check is deliberately before any package read, journal or transport.
    _consume_verified_gate(verified_gate, plan, ident, signed)
    manifest_path = Path(manifest_path)
    require(manifest_path.name == "manifest.json", "frozen manifest path differs")
    runtime.verify_sealed_assembly(manifest_path.parent, plan["manifest_sha256"])
    manifest = json.loads(manifest_path.read_bytes())
    package = manifest_path.parent / "package"
    release = json.loads(sealed_member(manifest_path.parent, manifest, "node/config/release.json"))
    source = release.get("native_source", {})
    binary = release.get("binary_members", {}).get("node", {})
    require(plan["node_commit"] == manifest.get("node", {}).get("commit") ==
            source.get("node", {}).get("commit") and
            plan["deploy_commit"] == manifest.get("frozen_operator", {}).get("canonical_deploy_commit") ==
            source.get("deploy", {}).get("commit") and
            plan["node_binary_sha256"] == binary.get("binary_sha256") ==
            manifest.get("members", {}).get("node/node", {}).get("sha256") ==
            runtime.digest(sealed_member(manifest_path.parent, manifest, "node/node")) and
            plan["deploy_binary_sha256"] ==
            runtime.digest(sealed_member(manifest_path.parent, manifest, "p7/op01-f5-signer")) and
            plan["config_sha256"] ==
            runtime.digest(sealed_member(manifest_path.parent, manifest, "node/config/drwa.toml")),
            "frozen source, binary or config pin differs")
    require(manifest.get("y01_soak_funding") ==
            funding.verify(manifest_path.parent / "package", manifest.get("members", {})),
            "frozen soak funding/native tuple differs")
    require(manifest.get("members", {}).get("node/config/genesis.json", {}).get("sha256") ==
            plan["genesis_sha256"], "frozen genesis differs")
    require(manifest.get("members", {}).get("node/config/economics.toml", {}).get("sha256") ==
            plan["economics_sha256"], "frozen economics differs")
    economics = sealed_member(manifest_path.parent, manifest, "node/config/economics.toml")
    maximum, price = plan_module.effective_economics(economics)
    require((effective_max_gas, effective_gas_price) == (maximum, price),
            "caller economics differs from sealed epoch-2 economics")
    plan_module.validate(plan, price, maximum)
    selected = {r[0]: r for r in plan_module.expected_installed()[4:]}
    require(ident in selected, "post-01D operation not selected")
    rows = [r for r in plan["steps"] if r["id"] == ident]
    require(len(rows) == 1 and type(signed) is dict and type(prestate) is dict and
            type(row) is dict and row.get("id") == ident and
            row.get("call") == selected[ident][1], "capture original differs")
    selected_plan = rows[0]
    require(type(tx_hash) is str and re.fullmatch(r"[0-9a-f]{64}", tx_hash) and
            type(signed.get("signature")) is str and
            re.fullmatch(r"[0-9a-f]{128}", signed["signature"]),
            "signed original missing")
    require(signed.get("sender") == PAYER and
            signed.get("receiver") == op01.ESDT_SYSTEM_CONTRACT and
            signed.get("value") == selected_plan["value"] and
            signed.get("nonce") == selected_plan["nonce"] == prestate.get("nonce") and
            signed.get("gasPrice") == selected_plan["gas_price"] and
            signed.get("gasLimit") == selected_plan["gas_limit"] and
            row.get("sender") == signed["sender"] and
            row.get("signer_index") == selected_plan["signer_index"] == 1 and
            row.get("observer") == "observer3" and
            row.get("payer_observer") == "observer1" and
            row.get("readbacks") == READBACKS and
            type(row.get("poll_attempts")) is int and 1 <= row["poll_attempts"] <= 3600 and
            type(row.get("poll_interval_seconds")) is int and 1 <= row["poll_interval_seconds"] <= 3600 and
            signed.get("chainID") == "local-testnet" and signed.get("version") == 1,
            "payer, nonce, budget or observer differs")
    data = signed.get("data")
    try:
        raw = base64.b64decode(data, validate=True)
    except (TypeError, ValueError, binascii.Error):
        raise ValueError("canonical original data missing") from None
    require(raw == row.get("canonical_data") and
            raw.startswith((selected[ident][1] + "@").encode()),
            "canonical original data differs")
    require(tx_hash == signed_original_hash(manifest_path.parent, manifest, signed),
            "signed original hash differs before journal")
    if ident in ("C0", "C1", "C2"):
        fields = raw.split(b"@")
        require(len(fields) == 5 and fields[0] == b"DRWARedriveRegistryDelta" and
                re.fullmatch(rb"[0-9a-f]+", fields[1]) and len(fields[1]) % 2 == 0 and
                fields[2] == f"{int(ident[1:]):08x}".encode() and
                all(re.fullmatch(rb"[0-9a-f]+", proof) and len(proof) % 2 == 0
                    for proof in fields[3:]),
                "canonical registry proof arguments missing")
    output = Path(output)
    require(output.is_dir() and not output.is_symlink() and not any(output.iterdir()),
            "capture output must be new and empty")
    plan_module.journal_once(journal, ident, signed, tx_hash)
    try:
        if hasattr(io, "guard_capture_step"):
            io._soak_send_ready = (ident, tx_hash, runtime.digest(json.dumps(
                signed, sort_keys=True, separators=(",", ":")).encode()))
        start_ns = time.monotonic_ns()
        start_unix_ms = time.time_ns() // 1000000
        captured = op01.capture_step(io, manifest, row, signed, tx_hash, prestate, output)
        end_ns = time.monotonic_ns()
        end_unix_ms = time.time_ns() // 1000000
        require(type(captured) is dict and captured.get("tx_hash") == tx_hash and
                captured.get("tx") == signed and
                captured.get("receipt", {}).get("transaction", {}).get("hash") == tx_hash and
                captured.get("finality", {}).get("canonical") is True and
                captured.get("header", {}).get("hash") ==
                captured.get("receipt", {}).get("transaction", {}).get("blockHash") and
                captured.get("header", {}).get("nonce") ==
                captured.get("receipt", {}).get("transaction", {}).get("blockNonce") and
                captured.get("root_hash") == captured.get("header", {}).get("stateRootHash"),
                "operation-to-finality link differs")
        finality = {"id": ident, "tx_hash": tx_hash,
                    "source_observer": captured["finality"]["observer"],
                    "final_block": {"nonce": captured["header"]["nonce"],
                                    "hash": captured["header"]["hash"],
                                    "root_hash": captured["root_hash"]},
                    "send_to_final_capture_ms": max(1, (end_ns - start_ns + 999999) // 1000000),
                    "started_unix_ms": start_unix_ms, "captured_unix_ms": end_unix_ms}
        op01.put_new(output / "SOAK_OPERATION_FINALITY.json", finality)
        captured["soak_operation_finality"] = finality
        op01.put_new(output / "CAPTURE.json", captured)
        return captured
    except Exception as exc:
        op01.put_new(output / "ABORT.json", {"id": ident, "status": "STOP; NO REBROADCAST",
                                                  "error_type": type(exc).__name__, "error": str(exc)})
        raise
