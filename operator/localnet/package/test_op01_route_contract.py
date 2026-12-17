"""Offline Round 49 OP01 route contract; no listeners or signers."""
import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qsl

HERE = Path(__file__).parent
CONTRACT = json.loads((HERE / "ROUND49_OP01_HTTP.json").read_bytes())
spec = importlib.util.spec_from_file_location("op01_route_rebind", HERE / "p7-op01-route-rebind.py")
rebind = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebind)

ADDRESS = "erd1zthlgn2d5vrznvqtshvvchekzaqjhg7dl4fqgqkayhvw6njqq46strkq9h"
SYSTEM = "erd1lllllllllllllllllllllllllllllllllllllllllllllllllllsckry7t"
ROOT = "a" * 64
HASH = "b" * 64
KEY = "454c524f4e444452574140726567697374727940636f756e74"


def route_found(target, method, path):
    parsed = urlsplit(path)
    query = {key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)}
    for entry in CONTRACT["routes"]:
        host, verb, template, params, _fields = entry
        if (host, verb) != (target, method) or query != set(filter(None, params.split(","))):
            continue
        pattern = "/".join("[^/]+" if part.startswith(":") else re.escape(part)
                           for part in template.split("/"))
        if re.fullmatch(pattern, parsed.path):
            return entry
    return None


def selected_errors(runner_source, plan):
    errors = []
    # This detects the reported R4 call directly, including before a package is
    # assembled. The source must perform one account read for all three facts.
    if 'f"/address/{address}/nonce?onFinalBlock=true"' in runner_source:
        errors.append("R4 direct Node nonce route absent")
    if 'f"/address/{address}?onFinalBlock=true"' not in runner_source:
        errors.append("single-coordinate account prestate absent")
    for step in plan["steps"]:
        readback_fields = {}
        for read in step["readbacks"]:
            path = (read["route"].replace("{block_hash}", HASH)
                    .replace("{payer_root_hash}", ROOT).replace("{root_hash}", ROOT))
            target = "proxy" if read["source"] == "gateway" else "node"
            entry = route_found(target, "GET", path)
            if entry is None:
                errors.append(f"{step['id']} {read['id']} {target} GET {path}")
            else:
                readback_fields[read["id"]] = {
                    field.split(":", 1)[0] for field in entry[4].split(",")
                }
        receipt = route_found("proxy", "GET", f"/transaction/{HASH}?withResults=true")
        receipt_fields = {item.split(":", 1)[0] for item in receipt[4].split(",")}
        local_fields = {
            "/finality/canonical", "/root_hash", "/header/stateRootHash",
            "/native_record/value", "/tx_hash", "/decoded_record/verified",
            "/prestate/balance", "/prestate/nonce", "/settlement/refund",
            "/breg/first_leg", "/breg/selected_context",
        }
        for oracle in step["oracle"]:
            for side in ("left", "right"):
                pointer = oracle.get(side)
                if pointer is None or pointer in local_fields:
                    continue
                parts = pointer.strip("/").split("/")
                if parts[:2] == ["receipt", "transaction"]:
                    field = "transaction." + ".".join(parts[2:])
                    allowed = field in receipt_fields
                elif parts[:1] == ["readbacks"] and len(parts) >= 4 and parts[2] == "data":
                    field = ".".join(parts[3:])
                    allowed = field in readback_fields.get(parts[1], set())
                else:
                    allowed = False
                if not allowed:
                    errors.append(f"{step['id']} {oracle['id']} unsupported DTO field {pointer}")
    return errors


CALLSITE_SURFACES = {
    "p7-op01-runner.py": {"request", "observe", "path", "observer_request", "open"},
    "op01-breg.py": {"fetch", "limited", "open"},
    "p7-campaign-runner.py": {"observer_request", "request", "open"},
    "p7-native-runner.py": {"request", "open"},
    "p7-op01-route-probe.py": {"read", "open"},
}


def callsite_fingerprint(override=None):
    """Hash exact parsed call spans, independent of ast.unparse formatting."""
    override = override or {}
    calls = []
    for filename, names in CALLSITE_SURFACES.items():
        source = override.get(filename)
        if source is None:
            source = (HERE / filename).read_text()
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            function = node.func
            name = (function.id if isinstance(function, ast.Name) else
                    function.attr if isinstance(function, ast.Attribute) else None)
            if name not in names:
                continue
            if name == "read" and not isinstance(function, ast.Name):
                continue
            segment = ast.get_source_segment(source, node)
            if segment is None:
                raise ValueError("selected request call has no source span: " + filename)
            calls.append(filename + "\t" + segment)
    return hashlib.sha256("\n".join(sorted(calls)).encode()).hexdigest()


class Round49RouteContract(unittest.TestCase):
    def test_transport_callsite_inventory_has_no_unlisted_request(self):
        # The route table covers these complete caller surfaces. A newly added
        # request must update the table and the signed callsite fingerprint.
        self.assertEqual(callsite_fingerprint(), CONTRACT["callsite_sha256"])

    def test_callsite_fingerprint_refuses_new_or_changed_request(self):
        original = (HERE / "p7-op01-runner.py").read_text()
        mutated = original.replace('f"/address/{address}?onFinalBlock=true"',
                                   'f"/address/{address}/nonce?onFinalBlock=true"', 1)
        self.assertNotEqual(mutated, original)
        for label, changed in (("new call", original + '\nobserve({}, "observer1", "/new/request")\n'),
                               ("changed call", mutated)):
            with self.subTest(label=label):
                self.assertNotEqual(callsite_fingerprint({"p7-op01-runner.py": changed}),
                                    CONTRACT["callsite_sha256"])

    def test_callsite_fingerprint_does_not_use_interpreter_unparse(self):
        with patch.object(ast, "unparse", side_effect=AssertionError("unparse called")):
            self.assertEqual(callsite_fingerprint(), CONTRACT["callsite_sha256"])

    def test_route_stub_is_sourced_from_exact_go_files_when_supplied(self):
        node = os.environ.get("OP01_ROUND49_NODE_SOURCE")
        proxy = os.environ.get("OP01_ROUND49_PROXY_SOURCE")
        if not node or not proxy:
            self.skipTest("source paths supplied for exact candidate replay")
        for member, digest in CONTRACT["source_sha256"].items():
            base = Path(node if member.startswith("node/") else proxy)
            path = base / member.split("/", 1)[1]
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, member)
        # These assertions tie the stub to the route registrations, not just
        # identical files somewhere else in the tree.
        addr = (Path(node) / "api/groups/addressGroup.go").read_text()
        block = (Path(node) / "api/groups/blockGroup.go").read_text()
        proxy_block = (Path(proxy) / "api/groups/baseBlockGroup.go").read_text()
        self.assertIn('getAccountPath                 = "/:address"', addr)
        self.assertIn('getBalancePath                 = "/:address/balance"', addr)
        self.assertNotIn('getNoncePath', addr)
        self.assertIn('getBlockByHashPath        = "/by-hash/:hash"', block)
        self.assertIn('Path: "/:shard/by-hash/:hash"', proxy_block)
        self.assertNotIn('Path: "/by-hash/:hash"', proxy_block)

    def test_every_op01_transport_call_has_a_route(self):
        calls = [
            ("node", "GET", f"/address/{ADDRESS}?onFinalBlock=true"),
            ("node", "GET", f"/address/{ADDRESS}/balance?onFinalBlock=true"),
            ("node", "GET", f"/address/{SYSTEM}/key/{KEY}?onFinalBlock=true"),
            ("node", "GET", f"/proof/root-hash/{ROOT}/address/{ADDRESS}"),
            ("node", "GET", f"/proof/root-hash/{ROOT}/address/{SYSTEM}/key/{KEY}"),
            ("node", "POST", "/proof/verify"),
            ("node", "GET", "/block/by-nonce/7?withTxs=true&withLogs=true"),
            ("node", "GET", f"/block/by-hash/{HASH}?withTxs=true"),
            ("node", "GET", f"/internal/raw/metablock/by-hash/{HASH}"),
            ("node", "GET", f"/internal/raw/shardblock/by-hash/{HASH}"),
            ("node", "GET", f"/internal/json/metablock/by-hash/{HASH}"),
            ("node", "GET", f"/internal/json/shardblock/by-hash/{HASH}"),
            ("node", "GET", "/network/status"),
            ("node", "GET", "/node/status"),
            ("proxy", "GET", "/network/config"),
            ("proxy", "POST", "/transaction/send"),
            ("proxy", "GET", f"/transaction/{HASH}/process-status"),
            ("proxy", "GET", f"/transaction/{HASH}?withResults=true"),
        ]
        for call in calls:
            with self.subTest(call=call):
                self.assertIsNotNone(route_found(*call))
        self.assertIsNone(route_found("node", "GET", f"/address/{ADDRESS}/nonce?onFinalBlock=true"))
        self.assertIsNone(route_found("proxy", "GET", f"/block/by-hash/{HASH}?withTxs=true"))

    def test_r4_red_and_rebound_green(self):
        path = os.environ.get("OP01_R4_ASSEMBLY")
        repo = os.environ.get("OP01_DEPLOY_REPO")
        if not path or not repo:
            self.skipTest("R4 assembly and Deploy source supplied for replay")
        plan = json.loads((Path(path) / "package/p7/op01-four-step.json").read_bytes())
        c04 = json.loads((Path(path) / "package/p7/op01-c04.json").read_bytes())
        old = subprocess.check_output(["git", "-C", repo, "show",
                                       "22605fdba70f0e695957074ceff03abd978accd0:operator/localnet/package/p7-op01-runner.py"], text=True)
        red = selected_errors(old, plan)
        self.assertTrue(any("nonce" in item for item in red), red)
        self.assertTrue(any("proxy GET /block/by-hash" in item for item in red), red)
        self.assertTrue(any("unsupported DTO field" in item for item in red), red)
        updated, numeric = rebind.rebind(plan, c04)
        self.assertEqual(selected_errors((HERE / "p7-op01-runner.py").read_text(), updated), [])
        for before, after in zip(plan["steps"], updated["steps"]):
            for field in ("arguments", "gas_limit", "gas_price", "nonce", "value",
                          "signer_index", "sender", "receiver"):
                self.assertEqual(before[field], after[field], field)
        for before, after in zip(c04["steps"], numeric["steps"]):
            self.assertEqual([row["expected"] for row in before["oracle"]],
                             [row["expected"] for row in after["oracle"]])


if __name__ == "__main__":
    unittest.main()
