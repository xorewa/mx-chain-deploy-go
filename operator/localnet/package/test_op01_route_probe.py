"""No-network rehearsal of every later OP01 read-route class."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).parent
spec = importlib.util.spec_from_file_location("op01_route_probe", HERE / "p7-op01-route-probe.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.meta, self.shard, self.root = "a" * 64, "b" * 64, "c" * 64
        self.plan = {"breg_selection": {"genesis_meta_hash": self.meta,
                                          "genesis_shard_hash": self.shard},
                     "genesis_install": {"key_hex": "abcd"},
                     "steps": [{"sender": f"erd1{'q' * 58}", "payer_observer": "observer1"},
                               {"sender": f"erd1{'p' * 58}", "payer_observer": "observer1"}]}
        self.calls = []

    def fetch(self, _manifest, role, route, method, payload):
        self.calls.append((role, route, method, payload))
        data = {}
        code, status, error = "successful", 200, ""
        if route == "/network/status":
            data = {"status": {"erd_highest_final_nonce": 0}}
        elif route == "/node/status":
            data = {"metrics": {}}
        elif route.startswith("/block/"):
            chosen = self.meta if role == "observer3" else self.shard
            data = {"block": {"hash": chosen, "stateRootHash": self.root}}
        elif route.startswith("/internal/"):
            data = {"block": "AA==" if "/raw/" in route else {}}
        elif route == "/network/config":
            data = {"config": {"erd_chain_id": "local-testnet"}}
        elif route.startswith("/transaction/"):
            code, status, error = "internal_issue", 500, "absent hash"
            data = None
        elif route.startswith("/address/") and "/key/" in route:
            data = {"value": "abcd", "blockInfo": {"rootHash": self.root}}
        elif route.startswith("/address/") and "/balance" in route:
            data = {"balance": "100", "blockInfo": {"rootHash": self.root}}
        elif route.startswith("/address/"):
            address = route.split("/", 3)[2].split("?", 1)[0]
            data = {"account": {"address": address, "nonce": 0, "balance": "100"},
                    "blockInfo": {"rootHash": self.root}}
        elif route.startswith("/proof/root-hash/") and "/key/" in route:
            data = {"proofs": {"mainProof": ["aa"], "dataTrieProof": ["bb"]},
                    "value": "abcd", "dataTrieRootHash": self.root}
        elif route.startswith("/proof/root-hash/"):
            data = {"proof": ["aa"], "value": "abcd"}
        elif route == "/proof/verify":
            data = {"ok": True}
        else:
            raise AssertionError(route)
        raw = json.dumps({"code": code, "data": data, "error": error}).encode()
        return status, raw, "http://127.0.0.1:10001" + route

    def test_all_read_classes_and_no_sign_or_send(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder) / "probe"
            results = probe.run_probe({}, self.plan, folder, self.fetch)
            self.assertEqual(len(results), len(self.calls))
            self.assertEqual(json.loads((Path(folder) / "RESULT.json").read_text())["status"],
                             "READ-ROUTES-PROBED; NO SIGNING OR SUBMISSION")
        routes = [route for _, route, _, _ in self.calls]
        self.assertTrue(any("/process-status" in route for route in routes))
        self.assertTrue(any("?withResults=true" in route for route in routes))
        self.assertTrue(any("/internal/json/" in route for route in routes))
        self.assertTrue(any("/proof/root-hash/" in route for route in routes))
        self.assertTrue(any("/address/" in route and "?onFinalBlock=true" in route
                            for route in routes))
        self.assertFalse(any(route == "/transaction/send" for route in routes))
        self.assertEqual({method for _, _, method, _ in self.calls}, {"GET", "POST"})
        self.assertTrue(all(method != "POST" or route == "/proof/verify"
                            for _, route, method, _ in self.calls))

    def test_plain_404_is_preserved_and_refused(self):
        def broken(manifest, role, route, method, payload):
            if route.endswith("/process-status"):
                return 404, b"404 page not found", "http://127.0.0.1:7950" + route
            return self.fetch(manifest, role, route, method, payload)

        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder) / "probe"
            with self.assertRaisesRegex(ValueError, "non-JSON"):
                probe.run_probe({}, self.plan, folder, broken)
            record = json.loads((Path(folder) / "ABSENT-PROCESS-STATUS.json").read_text())
            self.assertEqual(record["http_status"], 404)
            self.assertEqual(record["raw_base64"], "NDA0IHBhZ2Ugbm90IGZvdW5k")
            self.assertFalse((Path(folder) / "RESULT.json").exists())


if __name__ == "__main__":
    unittest.main()
