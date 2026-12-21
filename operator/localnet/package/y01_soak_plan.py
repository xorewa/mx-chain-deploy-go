#!/usr/bin/env python3
"""Fail-closed schema and one-send journal for the separate Y01 soak.

This module is offline only. It supplies no transaction builder, signature,
network transport, or authority to run. OP01's journal primitive is reused.
"""
import importlib.util
import json
from pathlib import Path
import re
import tomllib


def need(ok, why):
    if not ok:
        raise ValueError(why)


def expected():
    """Carried-open holder scope; retained unchanged for the SP2-56 candidate."""
    rows = [("01A", "DRWAEnrolProgrammeAuthorities", 0, "0"),
            ("01B", "DRWAAdmitIssuer", 1, "0"),
            ("01C", "DRWARegisterBootstrapIntent", 1, "0"),
            ("01D", "DRWARegisterToken", 1, "5000000000000000000")]
    rows += [(f"C{shard}", "DRWARedriveRegistryDelta", 1, "0")
             for shard in range(3)]
    rows.append(("R1", "DRWAOpenRegistrationReadiness", 1, "0"))
    rows += [(f"R2-{effect}-{shard}", "DRWAAcknowledgeAdminEffect", 1, "0")
             for effect in range(2) for shard in range(3)]
    rows.append(("R3", "DRWAReplicateBootstrapState", 1, "0"))
    rows += [(f"R4-{shard}", "DRWAAcknowledgePhase", 1, "0") for shard in range(3)]
    rows += [("M1", "DRWAActivateProgram", 1, "0"),
             ("H1", "DRWASetEligibilityDecision", 4, "0"),
             ("H2", "DRWASetEligibilityDecision", 4, "0"),
             ("H3", "DRWASetEligibilityDecision", 4, "0"),
             ("H4", "DRWASetEligibilityDecision", 0, "0"),
             ("H5", "DRWASetEligibilityDecision", 5, "0")]
    need(len(rows) == 24, "operation census internal error")
    return rows


def expected_installed():
    """Entry-329 installed-only proposal: OP01, readiness, activation."""
    rows = [row for row in expected() if not row[0].startswith("H")]
    need(len(rows) == 19, "installed operation census internal error")
    return rows


def effective_economics(raw):
    """Read the post-quiet gas ceiling and price from sealed TOML bytes."""
    settings = tomllib.loads(raw.decode())["FeeSettings"]
    rows = [r for r in settings["GasLimitSettings"] if r["EnableEpoch"] <= 2]
    need(rows and rows[-1]["EnableEpoch"] == 2, "epoch-2 gas setting missing")
    return int(rows[-1]["MaxGasLimitPerTx"]), int(settings["MinGasPrice"])


def validate(plan, effective_gas_price, effective_max_gas_limit):
    need(type(plan) is dict and plan.get("schema") == "y01-soak-plan-v1", "plan schema")
    need(plan.get("scope") == "synthetic-loopback-localnet-only" and
         plan.get("deliberate_restarts") == [], "scope or restart changed")
    for field in ("node_commit", "deploy_commit", "node_binary_sha256",
                  "deploy_binary_sha256", "config_sha256", "manifest_sha256",
                  "genesis_sha256", "economics_sha256"):
        need(type(plan.get(field)) is str and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", plan[field]),
             field + " not pinned")
    need(type(effective_gas_price) is int and effective_gas_price > 0,
         "effective gas price missing")
    need(type(effective_max_gas_limit) is int and effective_max_gas_limit > 0,
         "effective maximum gas limit missing")
    scope = plan.get("soak_scope")
    need(scope in ("holder-full-v1", "entry329-installed-v1"), "soak scope missing")
    steps = plan.get("steps")
    want = expected_installed() if scope == "entry329-installed-v1" else expected()
    need(type(steps) is list and len(steps) == len(want), "scope operation census missing")
    next_nonce = {0: 0, 1: 0, 4: 0, 5: 0}
    for row, (ident, operation, signer, value) in zip(steps, want):
        need(type(row) is dict and row.get("id") == ident and row.get("operation") == operation and
             row.get("signer_index") == signer and row.get("value") == value,
             "operation/order/signer/value differs: " + ident)
        need(type(row.get("gas_limit")) is int and 0 < row["gas_limit"] <= effective_max_gas_limit and
             row.get("gas_price") == effective_gas_price,
             "measured effective gas budget missing: " + ident)
        need(type(row.get("nonce")) is int and row["nonce"] == next_nonce[signer],
             "payer nonce sequence differs: " + ident)
        next_nonce[signer] += 1
        if scope == "entry329-installed-v1" and ident not in {"01A", "01B", "01C", "01D"}:
            need(row.get("budget_basis") == "config-max" and
                 row.get("budget_source_sha256") == plan["economics_sha256"] and
                 row["gas_limit"] == effective_max_gas_limit,
                 "config maximum budget unbound: " + ident)
        else:
            need(type(row.get("measurement_sha256")) is str and
                 re.fullmatch(r"[0-9a-f]{64}", row["measurement_sha256"]),
                 "sealed budget measurement unbound: " + ident)
    return True


def journal_once(folder, ident, signed_original, tx_hash):
    """Persist a no-rebroadcast marker before any caller can send."""
    need(ident in {row[0] for row in expected()}, "unplanned step")
    need(type(tx_hash) is str and re.fullmatch(r"[0-9a-f]{64}", tx_hash), "transaction hash")
    need(type(signed_original) is dict and signed_original, "signed original missing")
    folder = Path(folder)
    need(folder.exists() and folder.is_dir(), "journal folder absent")
    primitive = Path(__file__).with_name("p7-op01-runner.py")
    spec = importlib.util.spec_from_file_location("y01_op01_journal", primitive)
    op01 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(op01)
    marker = {"id": ident, "hash": tx_hash, "signed_original": signed_original,
              "status": "POST MAY BE AMBIGUOUS; NO REBROADCAST"}
    op01.put_durable(folder / (ident + ".json"), marker)
    return marker
