#!/usr/bin/env python3
"""Exact-package, one-send Y01 supervisor. No unattended launch CLI."""
import importlib.util
import base64
import json
from pathlib import Path
import re
import time

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


op01 = load("y01_op01_runtime", "p7-op01-runner.py")
runtime = load("y01_runtime_adapter", "y01_soak_runtime.py")
plan_module = load("y01_plan_adapter", "y01_soak_plan.py")
postframes = load("y01_postframes_runner", "y01_soak_postframes.py")
canonical_gate = load("y01_canonical_gate_runner", "y01_soak_canonical_gate.py")
frames = load("y01_frames_runner", "y01_soak_frames.py")
capture = load("y01_capture_runner", "y01_soak_capture.py")
assembly_module = load("y01_assembly_runner", "y01_soak_assembly.py")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def authority(raw, manifest_sha256, owner_raw):
    """An owner decision must select all 19 originals and this exact package."""
    record = json.loads(raw)
    need(type(record) is dict and record.get("schema") == "y01-soak-execution-authority-v1" and
         record.get("manifest_sha256") == manifest_sha256 and
         record.get("approved_steps") == [row[0] for row in plan_module.expected_installed()] and
         record.get("runtime_seconds") == runtime.SOAK_CAP_SECONDS and
         record.get("owner_execution_decision") is True and
         type(record.get("owner_decision_sha256")) is str and
         len(record["owner_decision_sha256"]) == 64 and
         record["owner_decision_sha256"] == runtime.digest(owner_raw) and
         manifest_sha256.encode() in owner_raw,
         "exact-package owner soak authority absent")
    return record


def materialize_post(assembly, packet, ident, evidence, now_ms,
                     prior_final, op01_assembly, op01_run_root,
                     fetch=canonical_gate.collector.breg.path,
                     roster_fetch=canonical_gate.collector.roster_path,
                     for_send=False):
    """Unsigned post-01D body only after the pinned Node R1 verdict accepts.

    OP01/A2 readback authenticates predecessor and operation-binding records
    through prior_final. The canonical gate independently collects each shard
    witness and calls the tag-only binary; materialize refuses on any gap.
    """
    assembly = Path(assembly)
    manifest_raw = (assembly / "manifest.json").read_bytes()
    need(packet.get("manifest_sha256") == runtime.digest(manifest_raw),
         "post-01D frozen manifest differs")
    runtime.verify_sealed_assembly(assembly, packet["manifest_sha256"])
    manifest = runtime.selected_manifest(assembly, manifest_raw)
    package = assembly / "package"
    callback = canonical_gate.make_verifier(
        manifest, package, package / "soak/drwasoakcanonicalverify", prior_final,
        op01_assembly, op01_run_root, fetch, roster_fetch)
    unsigned = postframes.materialize(packet, ident, evidence, now_ms, callback)
    if for_send:
        # The capability is minted only on this branch, after all final proofs,
        # operation binding and the sealed frame have passed materialization.
        return unsigned, capture._issue_verified_gate(
            packet["manifest_sha256"], ident, unsigned,
            packet["specs"][ident]["not_after_ms"])
    return unsigned


class Supervision:
    """Positive four-chain commits and selected public fault/restart log bytes."""

    def __init__(self, io, manifest, log_reader, clock=time.time):
        need(callable(log_reader) and callable(clock), "public health source absent")
        self.io, self.manifest, self.log_reader, self.clock = io, manifest, log_reader, clock
        self.last = {}

    def check(self):
        logs = self.log_reader()
        roles = {row.get("id") for row in self.manifest.get("roles", [])
                 if type(row) is dict and type(row.get("id")) is str}
        required = roles
        need({f"observer{i}" for i in range(4)} <= required and
             any(role.startswith("validator") for role in required) and
             type(logs) is dict and set(logs) == required,
             "selected validator/observer public health logs absent")
        for role, raw in logs.items():
            need(type(raw) is bytes and raw and len(raw) <= 67108864,
                 role + " public health log absent")
            lower = raw.lower()
            # node/nodeRunner.go:81,1051-1057,1089-1094: only a ShuffledOut
            # internal stop emits this soft restart. Destination recovery is
            # required by the finished-run EXT-4 checker for every shuffle.
            lines = lower.splitlines()
            natural = b"shuffled out - soft restart"
            need(all((natural in line and role.startswith("validator") and
                      b"restart" not in line.replace(natural, b"")) or
                     b"restart" not in line for line in lines) and
                 not any(x in lower for x in
                         (b"vm.errdrwaexecution", b"drwa fault",
                          b"stall", b"retry storm", b"the block is retried",
                          b"pending on this node", b"panic", b"fatal")) and
                 not any(b"drwa" in line and b"error" in line
                         for line in lower.splitlines()),
                 role + " DRWA fault, retry, stall or refused restart")
        now = self.clock()
        need(type(now) in (int, float), "supervision clock absent")
        current = {}
        for chain in range(4):
            role = f"observer{chain}"
            status = self.io.observe(self.manifest, role, "/network/status")
            high = status.get("status", {}).get("erd_highest_final_nonce")
            need(type(high) is int and high > 0, role + " finality stalled")
            old = self.last.get(role)
            need(old is None or high >= old["nonce"], role + " finality regressed")
            start = high if old is None else old["nonce"]
            prior = old
            for nonce in range(start, high + 1):
                block = self.io.observe(self.manifest, role,
                    f"/block/by-nonce/{nonce}?withTxs=true&withLogs=true").get("block", {})
                stamp = block.get("timestamp")
                need(block.get("nonce") == nonce and block.get("status") == "on-chain" and
                     type(block.get("hash")) is str and re.fullmatch(r"[0-9a-f]{64}", block["hash"]) and
                     type(stamp) is int and stamp > 0,
                     role + " finalized header differs")
                if prior is not None:
                    need(nonce != prior["nonce"] or block["hash"] == prior["hash"],
                         role + " final block moved")
                    need(0 <= stamp - prior["timestamp"] <= 60,
                         role + " commit gap >60 s")
                prior = {"nonce": nonce, "hash": block["hash"], "timestamp": stamp}
            need(prior is not None and 0 <= now - prior["timestamp"] <= 60,
                 role + " commit gap >60 s or stall")
            current[role] = prior
        self.last = current
        return current


def _payer_prestate(io, manifest, row, unsigned):
    """Authenticate the final payer coordinate and reserve before signature."""
    pre = io.prestate(manifest, row)
    info = pre.get("block_info", {})
    role, sender = row["payer_observer"], unsigned["sender"]
    nonce, block_hash, root = info.get("nonce"), info.get("hash"), info.get("rootHash")
    need(type(nonce) is int and nonce > 0 and type(block_hash) is str and
         re.fullmatch(r"[0-9a-f]{64}", block_hash) and type(root) is str and
         re.fullmatch(r"[0-9a-f]{64}", root) and
         pre.get("nonce") == unsigned["nonce"] and
         type(pre.get("balance")) is str and pre["balance"].isdecimal(),
         "authenticated payer balance or nonce absent")
    status = io.observe(manifest, role, "/network/status")
    block = io.observe(manifest, role,
        f"/block/by-nonce/{nonce}?withTxs=true&withLogs=true").get("block", {})
    proof = io.observe(manifest, role, f"/proof/root-hash/{root}/address/{sender}").get("proof")
    need(status.get("status", {}).get("erd_highest_final_nonce", -1) >= nonce and
         block.get("hash") == block_hash and block.get("stateRootHash") == root and
         block.get("status") == "on-chain" and type(proof) is list and proof and
         io.verify_account_proof(manifest, role, root, sender, proof),
         "authenticated payer final proof absent")
    reserve = unsigned["gasLimit"] * unsigned["gasPrice"] + int(unsigned["value"])
    need(int(pre["balance"]) >= reserve, "payer reserve insufficient")
    return pre


def _settled(captured, pre, unsigned):
    """Require final original, gas, fee, refund and payer delta before next send."""
    receipt = captured.get("receipt", {}).get("transaction", {})
    settlement = captured.get("settlement", {})
    read = captured.get("readbacks", {}).get("payer", {}).get("data", {})
    initial = unsigned["gasLimit"] * unsigned["gasPrice"]
    used = receipt.get("gasUsed")
    fee = receipt.get("fee")
    need(receipt.get("status") == "success" and
         type(used) is int and 0 <= used <= unsigned["gasLimit"] and
         type(fee) is str and fee.isdecimal() and 0 <= int(fee) <= initial and
         settlement.get("initially_paid_fee") == initial and
         settlement.get("fee") == int(fee) and
         settlement.get("refund") == initial - int(fee) and
         type(read.get("balance")) is str and read["balance"].isdecimal() and
         int(pre["balance"]) - int(read["balance"]) == int(unsigned["value"]) + int(fee) and
         captured.get("finality", {}).get("canonical") is True and
         receipt.get("blockHash") == captured.get("header", {}).get("hash") and
         receipt.get("blockNonce") == captured.get("header", {}).get("nonce"),
         "final fee/refund/gas/payer or block discrepancy")
    return {"used_gas": used, "fee": int(fee), "refund": initial - int(fee)}


class SoakNativeIO(op01.NativeIO):
    """Use OP01's signer/transport with the separately sealed soak lifetime."""

    def guard_capture_step(self, row, signed, tx_hash):
        ready = getattr(self, "_soak_send_ready", None)
        self._soak_send_ready = None
        body = runtime.digest(json.dumps(signed, sort_keys=True,
                                        separators=(",", ":")).encode())
        need(ready == (row.get("id"), tx_hash, body),
             "soak send gate absent before network request")
        return True

    def guard_signed_original(self, row, signed, tx_hash):
        """Require Y01's one-use frame verdict before inherited OP01 journals."""
        gate = getattr(self, "_verified_first_gate", None)
        self._verified_first_gate = None
        assembly = Path(self.assembly)
        manifest_raw = (assembly / "manifest.json").read_bytes()
        manifest_sha = runtime.digest(manifest_raw)
        capture._consume_verified_gate(gate, {"manifest_sha256": manifest_sha},
                                       row.get("id"), signed)
        runtime.verify_sealed_assembly(assembly, manifest_sha)
        need(tx_hash == capture.signed_original_hash(
                 assembly, runtime.selected_manifest(assembly, manifest_raw), signed),
             "OP01 signed hash differs before journal")
        self._soak_send_ready = (row.get("id"), tx_hash,
            runtime.digest(json.dumps(signed, sort_keys=True,
                                      separators=(",", ":")).encode()))
        return True

    def time_limits(self, manifest, plan):
        assembly = Path(self.assembly)
        manifest_raw = (assembly / "manifest.json").read_bytes()
        expected_manifest = runtime.digest(manifest_raw)
        need(manifest == runtime.selected_manifest(assembly, manifest_raw), "caller manifest differs from frozen package")
        runtime.verify_sealed_assembly(assembly, expected_manifest)
        override = assembly / "package/local-overrides.sh"
        need(override.is_file() and not override.is_symlink() and
             manifest.get("members", {}).get("local-overrides.sh") ==
             {"sha256": runtime.digest(override.read_bytes()), "bytes": override.stat().st_size},
             "sealed soak override differs")
        completion_path = assembly / "owner203-completion.json"
        need(completion_path.is_file() and not completion_path.is_symlink(),
             "recorded launch completion unavailable; nothing signed")
        completion = json.loads(completion_path.read_bytes())
        clock = manifest.get("clock", {})
        window = clock.get("operator_window")
        checked = completion.get("checked_unix")
        need(completion.get("status") == "WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED" and
             completion.get("manifest_sha256") == expected_manifest and
             completion.get("clock") == clock and
             type(window) is list and len(window) == 2 and
             type(checked) in (int, float) and window[0] <= checked <= window[1],
             "recorded launch completion unavailable; nothing signed")
        return {"launch_unix": checked, "lifetime_seconds": runtime.SOAK_CAP_SECONDS,
                "node_end_unix": checked + runtime.SOAK_CAP_SECONDS,
                "proof_end_unix": op01.proof_validity_end_unix(plan),
                "proof_windows_unix": op01.proof_windows_unix(plan)}


def execute_19(assembly, plan, first_plan, first_packet, post_packet,
               authority_raw, owner_raw, io, run_root, evidence_provider,
               prior_final, op01_assembly, op01_run_root, log_reader):
    """One supervised 19-step attempt; never signs the next after a discrepancy.

    The caller must supply the selected public-log reader and final-proof source
    from the frozen launch. Missing bindings refuse before the first signature.
    """
    assembly, run_root = Path(assembly), Path(run_root)
    raw = (assembly / "manifest.json").read_bytes()
    manifest_sha = runtime.digest(raw)
    runtime.verify_sealed_assembly(assembly, manifest_sha)
    assembly_module.verify(assembly, manifest_sha)
    manifest = runtime.selected_manifest(assembly, raw)
    need(type(io) is SoakNativeIO and Path(io.assembly) == assembly and
         callable(evidence_provider) and callable(prior_final) and
         type(first_plan) is dict and type(plan) is dict and
         type(first_packet) is dict and type(post_packet) is dict,
         "sealed runner input or final-proof source absent")
    authority(authority_raw, manifest_sha, owner_raw)
    maximum, price = plan_module.effective_economics(
        capture.sealed_member(assembly, manifest, "node/config/economics.toml"))
    plan_module.validate(plan, price, maximum)
    need(json.loads(capture.sealed_member(assembly, manifest,
         "soak/first-steps.json")) == plan["steps"][:4],
         "candidate OP01 selected steps differ")
    need(first_plan == json.loads(capture.sealed_member(
             assembly, manifest, "soak/op01-four-step.json")) and
         op01.validate_plan(first_plan) is None and
         first_plan.get("node_commit") == plan["node_commit"] and
         first_plan.get("node_tuple_sha256") == first_packet.get("tuple_sha256"),
         "selected four-step executable plan differs")
    materials = json.loads(capture.sealed_member(
        assembly, manifest, "soak/first-materials.json"))
    need(first_packet == frames.build(assembly, plan, materials) and
         post_packet == postframes.build_specs(first_packet, plan,
             capture.sealed_member(assembly, manifest, "soak/budget-bound.json")),
         "sealed entry-340 frames or post-01D dependencies differ")
    need(plan["manifest_sha256"] == manifest_sha and
         [x["id"] for x in first_plan.get("steps", [])] ==
         [x[0] for x in plan_module.expected_installed()[:4]] and
         set(post_packet.get("specs", {})) ==
         {x[0] for x in plan_module.expected_installed()[4:]} and
         all(p.get("manifest_sha256") == manifest_sha and
             p.get("node_commit") == plan["node_commit"] and
             p.get("deploy_commit") == plan["deploy_commit"] and
             p.get("genesis_sha256") == plan["genesis_sha256"]
             for p in (first_packet, post_packet)) and
         post_packet.get("tuple_sha256") == first_packet.get("tuple_sha256") and
         post_packet.get("entry340_01d") == first_packet.get("frame_specs", {}).get("01D"),
         "nineteen-step sealed packet or frozen tuple differs")
    limits = io.time_limits(manifest, first_plan)
    need(limits.get("lifetime_seconds") == runtime.SOAK_CAP_SECONDS and
         type(limits.get("node_end_unix")) in (int, float),
         "soak runtime cap unavailable")
    supervision = Supervision(io, manifest, log_reader)
    # All checks above precede the first output directory and first signature.
    run_root.mkdir(mode=0o700)
    completed = {}
    try:
        supervision.check()

        def before_sign(row, unsigned, earlier, prestate, folder):
            ident = row["id"]
            need(ident in first_packet.get("frame_specs", {}) and
                 ident == plan["steps"][len(earlier)]["id"],
                 "OP01 selected frame/order differs")
            previous = None if ident == "01A" else earlier.get(
                {"01B": "01A", "01C": "01B", "01D": "01C"}[ident])
            verified = frames.materialize_live(first_packet, ident,
                time.time_ns() // 1000000, io, manifest, previous, folder)
            need(verified == unsigned, "OP01 signed body differs from verified frame")
            need(_payer_prestate(io, manifest, row, unsigned) == prestate,
                 "OP01 payer final prestate moved")
            supervision.check()
            io._verified_first_gate = capture._issue_verified_gate(
                manifest_sha, ident, unsigned,
                first_packet["frame_specs"][ident]["not_after_ms"])
            return True

        def after_step(row, captured, earlier):
            ident = row["id"]
            _settled(captured, captured["prestate"], captured["tx"])
            completed[ident] = captured
            supervision.check()
            need(time.time() < limits["node_end_unix"],
                 "supervised runtime expired after final capture")
            return True

        first = op01.execute(first_plan, manifest, io, run_root / "op01",
                             before_sign=before_sign, after_step=after_step)
        need(list(first) == [x[0] for x in plan_module.expected_installed()[:4]] and
             list(completed) == list(first), "01A-01D final sequence incomplete")
        attempts = op01.attempt_journal(assembly)
        for position, selected in enumerate(plan["steps"][4:], start=4):
            ident = selected["id"]
            need(list(completed) == [x["id"] for x in plan["steps"][:position]],
                 "final predecessor sequence incomplete")
            supervision.check()
            need(time.time() + 974 < limits["node_end_unix"],
                 "supervised runtime cannot fit sourced step bound")
            need(not (attempts / (ident + ".json")).exists(),
                 "previous original may have been submitted; no rebroadcast")
            evidence = evidence_provider(ident, dict(completed))
            now_ms = time.time_ns() // 1000000
            unsigned, gate = materialize_post(assembly, post_packet, ident, evidence, now_ms,
                prior_final, op01_assembly, op01_run_root, for_send=True)
            spec = post_packet["specs"][ident]
            need(now_ms <= spec["not_after_ms"] and
                 unsigned["nonce"] == selected["nonce"] and
                 unsigned["sender"] == op01.ADDR[selected["signer_index"]] and
                 unsigned["value"] == selected["value"] and
                 unsigned["gasPrice"] == selected["gas_price"] and
                 unsigned["gasLimit"] == selected["gas_limit"],
                 "post-01D sealed frame or operation differs")
            row = {"id": ident, "call": selected["operation"],
                   "sender": unsigned["sender"], "signer_index": selected["signer_index"],
                   "observer": "observer3", "payer_observer": "observer1",
                   "readbacks": capture.READBACKS,
                   "poll_attempts": first_plan["steps"][-1]["poll_attempts"],
                   "poll_interval_seconds": first_plan["steps"][-1]["poll_interval_seconds"],
                   "canonical_data": base64.b64decode(unsigned["data"], validate=True)}
            prestate = _payer_prestate(io, manifest, row, unsigned)
            supervision.check()
            need(time.time_ns() // 1000000 <= spec["not_after_ms"] and
                 time.time() + 974 < limits["node_end_unix"],
                 "post-01D frame or runtime expired before signature")
            signed, tx_hash = io.sign(selected["signer_index"], unsigned)
            folder = run_root / ident
            folder.mkdir(mode=0o700)
            captured = capture.capture_signed(io, assembly / "manifest.json", plan,
                ident, signed, tx_hash, prestate, row, attempts, folder, price, maximum,
                verified_gate=gate)
            _settled(captured, prestate, unsigned)
            completed[ident] = captured
            supervision.check()
            need(time.time() < limits["node_end_unix"],
                 "supervised runtime expired after final capture")
        need(len(completed) == 19, "nineteen final operations absent")
        op01.put_new(run_root / "RESULT.json",
            {"status": "NINETEEN FINAL CAPTURES; CHECKER REQUIRED",
             "steps": list(completed), "manifest_sha256": manifest_sha,
             "completed_at_ms": time.time_ns() // 1000000})
        return completed
    except Exception as exc:
        op01.put_new(run_root / "ABORT.json",
            {"status": "STOP; NO REBROADCAST", "completed": list(completed),
             "error_type": type(exc).__name__, "error": str(exc)})
        raise


if __name__ == "__main__":
    raise SystemExit("Owner admission and exact frozen launch binding required")
