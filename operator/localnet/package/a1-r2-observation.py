#!/usr/bin/env python3
"""Measure the exact A1 B_reg collector with synthetic finalized responses."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import time
from unittest import mock

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


breg = load("a1_r2_breg", "op01-breg.py")
fixture = load("a1_r2_fixture", "test_op01_breg.py")
transport = load("a1_r2_transport", "p7-native-runner.py")
SOURCE_SHA = "6c23d24b043c71d82a2e90f64c56c2585a19cf21868f54bd88bdec4ff40c8f0e"
SELECTION_SHA = "6fb72f15ce050e0efd8484a074673c5b5f2eacfc3619656a5aef52caf3bb00ac"
TREE = "e29e2f09115cf3ca80269e342a5427d9ff3ee334"


def measured(selected, quiet):
    choice = selected["selection"]
    world = fixture.PublicChain(height=501, shard=choice["shard"],
                                domain=bytes.fromhex(choice["domain_hex"]),
                                genesis_shard=choice["genesis_shard_hash"],
                                genesis_meta=choice["genesis_meta_hash"])
    if quiet:
        world.block.pop("miniBlocks")
    payload = world.input()
    payload["plan"]["breg_selection"] = choice
    routes = []
    sizes = []

    def fetch(manifest, role, route, request_payload=None):
        response = world.get(manifest, role, route, request_payload)
        routes.append((role, route))
        sizes.append(len(json.dumps(response, separators=(",", ":")).encode()))
        return response

    started = time.perf_counter()
    with mock.patch.object(breg.time, "sleep"):
        if quiet:
            try:
                breg.collect(payload, fetch)
            except ValueError as exc:
                if str(exc) != "B_reg first finalized LEG unavailable":
                    raise
            else:
                raise ValueError("quiet B_reg mutant falsely accepted")
        else:
            result = breg.collect(payload, fetch)
            if result["first_leg"] != "REGISTRATION_APPLIED" or result["b_reg"]["shard"] != 1:
                raise ValueError("first LEG result differs")
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    nonce_routes = [route for role, route in routes if role == "observer1" and
                    "/block/by-nonce/" in route]
    return {"case": "quiet-120-polls" if quiet else "first-LEG-at-submission-plus-one",
            "status": "REFUSED-NO-RESEND" if quiet else "REGISTRATION_APPLIED",
            "requests": len(routes), "response_bytes": sum(sizes),
            "largest_response_bytes": max(sizes), "distinct_nonce_routes": sorted(set(nonce_routes)),
            "elapsed_offline_ms": elapsed_ms,
            "note": "Synthetic finalized fixture at exact selected shard/domain/genesis; sleep suppressed. No live latency claim."}


def report(source, selection):
    if hashlib.sha256((HERE / "op01-breg.py").read_bytes()).hexdigest() != SOURCE_SHA:
        raise ValueError("signed B_reg collector source differs")
    raw = Path(selection).read_bytes()
    if hashlib.sha256(raw).hexdigest() != SELECTION_SHA:
        raise ValueError("selected A1 B_reg input differs")
    selected = json.loads(raw)
    if selected["selection"]["shard"] != 1 or selected["bounds_status"] != (
            "SYNTHETIC R1; exact-component R2 measurement pending"):
        raise ValueError("A1 selected R1 component differs")
    if source != TREE:
        raise ValueError("full Round 49 source tree differs")
    cases = [measured(selected, False), measured(selected, True)]
    caps = selected["selection"]
    for case in cases:
        if case["requests"] > caps["max_requests"] or case["response_bytes"] > caps["max_total_bytes"] or (
                case["largest_response_bytes"] > 2097152):
            raise ValueError("measured component exceeds configured cap")
    receipt = measured_transport()
    return {"schema": "x74-a1-r49-r2-observation-v1",
            "status": "MEASURED SYNTHETIC EXACT-COMPONENT R2 PROPOSAL; X42 REVIEW PENDING",
            "full_node_tree": TREE, "collector_sha256": SOURCE_SHA,
            "selection_sha256": SELECTION_SHA, "caps": caps,
            "cases": cases,
            "receipt_component": {
                "source": "p7-op01-runner.py:477-500; p7-native-runner.py:181-229",
                "poll_attempts": 120, "poll_interval_seconds": 1,
                "per_request_transport_bytes": 2097152,
                "deadline_seconds": 719,
                "transport_fixture_measurement": receipt,
                "late_complete": "LATE-* AMBIGUOUS; NO RESEND",
                "status": "SOURCE-BOUND HARD LIMITS; LIVE RECEIPT SIZE/LATENCY UNMEASURED"},
            "not_claimed": ["live block cadence", "live response size", "run finality",
                            "proof validity of selected-meta cache", "sufficient tariff"]}


def measured_transport():
    responses = [json.dumps({"code": "successful", "data": {"status": "pending"}},
                            separators=(",", ":")).encode()] * 119 + [
                 json.dumps({"code": "successful", "data": {"status": "success"}},
                            separators=(",", ":")).encode(),
                 json.dumps({"code": "successful", "data": {"transaction": {
                     "hash": "aa" * 32, "status": "success"}}},
                            separators=(",", ":")).encode()]
    calls = []

    class Response:
        def __init__(self, url, raw):
            self.url, self.raw = url, raw

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, limit):
            if len(self.raw) > limit:
                raise ValueError("synthetic response exceeds transport cap")
            return self.raw

    class Opener:
        def open(self, request, timeout):
            calls.append((request.full_url, timeout))
            return Response(request.full_url, responses[len(calls) - 1])

    started = time.perf_counter()
    with tempfile.TemporaryDirectory() as temporary, \
            mock.patch.object(transport.urllib.request, "build_opener", return_value=Opener()), \
            mock.patch.object(transport, "GATEWAY", "http://127.0.0.1:7950"):
        for index in range(121):
            path = "/transaction/" + "aa" * 32 + (
                "/process-status" if index < 120 else "?withResults=true")
            observed = transport.request(path, deadline=time.monotonic() + 1,
                                         late_path=Path(temporary) / (
                                             f"LATE-PROCESS-STATUS-{index:04d}.json" if index < 120
                                             else "LATE-RECEIPT.json"))
            if (index < 119 and observed.get("status") != "pending") or (
                    index == 119 and observed.get("status") != "success") or (
                    index == 120 and observed.get("transaction", {}).get("status") != "success"):
                raise ValueError("real transport fixture differs")
        if list(Path(temporary).iterdir()):
            raise ValueError("on-time transport wrote late evidence")
    return {"requests": len(calls), "response_bytes": sum(map(len, responses)),
            "largest_response_bytes": max(map(len, responses)),
            "max_selected_request_timeout_seconds": max(timeout for _, timeout in calls),
            "elapsed_offline_ms": round((time.perf_counter() - started) * 1000, 3),
            "note": "120 status polls plus one receipt through real HTTP transport parser with in-process responses; no network or original; sleep suppressed."}


def main(argv):
    if len(argv) != 4:
        raise SystemExit("usage: a1-r2-observation.py FULL_TREE BREG_SELECTION OUTPUT")
    output = Path(argv[3])
    if output.exists() or output.is_symlink():
        raise ValueError("R2 output already exists")
    value = report(argv[1], argv[2])
    output.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv)
