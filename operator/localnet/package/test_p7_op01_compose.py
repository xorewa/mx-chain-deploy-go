"""Offline exact-input composer fixtures; test signatures are never run originals."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("p7_op01_compose", HERE / "p7-op01-compose.py")
composer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(composer)
runner_spec = importlib.util.spec_from_file_location("p7_op01_compose_runner", HERE / "p7-op01-runner.py")
runner = importlib.util.module_from_spec(runner_spec)
runner_spec.loader.exec_module(runner)
selection = json.loads((HERE / "testdata/op01-r1/r1-selection.json").read_text())
g6 = (HERE / "testdata/op01-r1/initial-programme.bin").read_bytes()


def fixture():
    domain = bytes(range(32))
    node = {"schema": "p7-op01-exact-node-tuple-v1",
            "node_commit": "ab" * 20, "chain_id": "local-testnet",
            "scope": "SYNTHETIC-LOOPBACK-ONLY", "profile_sha256": composer.PROFILE,
            "g6_sha256": composer.G6, "issuer_shard": 1,
            "listener_scope": "127.0.0.1", "db_mode": "original-fresh-no-wipe",
            "genesis_start": 100000, "operator_window": [99760, 99985],
            "source_tuple": {"node": {"commit": "ab" * 20}},
            "config_sha256": {"nodesSetup.json": "ab" * 32},
            "go_toolchain_sha256":
            "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d",
            "roles": ["validator" + str(i) for i in range(8)] +
                     ["observer" + str(i) for i in range(4)],
            "domain_hex": domain.hex(), "genesis_shard_hash": "cd" * 32,
            "genesis_meta_hash": "ef" * 32,
            "all_genesis_shard_hashes": {"0": "bc" * 32, "1": "cd" * 32,
                                         "2": "de" * 32},
            "factory_costs": {"ProgrammeEnrolmentGas": 255404800,
                              "IssuerAdmissionGas": 185000000, "IntentGas": 351000000}}
    labels = ("pre-balance", "pre-nonce", "payer-balance", "fee", "refund", "fee-accumulator")
    paths = ("/prestate/balance", "/prestate/nonce", "/readbacks/payer/data/balance",
             "/receipt/transaction/fee", "/settlement/refund",
             "/readbacks/accumulator/data/block/accumulatedFees")
    c04 = {"schema": "p7-op01-c04-v1", "steps": [
        {"id": ident, "gas_price": 1, "gas_limit": 1000000,
         "value": "1000" if ident == "01D" else "0",
         "oracle": [{"id": name, "kind": "integer-eq", "left": path, "expected": 1}
                    for name, path in zip(labels, paths)]}
        for ident in ("01A", "01B", "01C", "01D")]}
    r = composer.records
    intent = r.frame(domain, composer.bound.ISSUER, composer.bound.PROGRAMME,
                     b"nonce", b"FungibleESDT", b"profile", b"name", b"ticker",
                     b"property", b"schema", b"decision", r.frame(b"authority"),
                     r.frame(bytes([4]) * 32), b"burn-and-retire", b"network",
                     (123456).to_bytes(8, "big"))
    proofs = {"schema": "p7-op01-proof-inputs-v1", "scope": "SYNTHETIC-LOOPBACK-ONLY",
              "f5_public_manifest_sha256": composer.F5_PUBLIC,
              "f5_selection_sha256": composer.F5_SELECTION,
              "target_token": "TOKEN-a45040", "member_indices_each_roster": [0, 2, 4],
              "admission_member_public_keys_hex": selection["admission_proof_public_keys_hex"],
              "independent_member_public_keys_hex": selection["independent_proof_public_keys_hex"],
              "steps": {"01A": {"admission_possession_hex": "aa",
                                "independent_possession_hex": "bb"},
                        "01B": {"valid_until_hex": (123456).to_bytes(8, "big").hex(),
                                "certificate_hex": "cc"},
                        "01C": {"intent_body_hex": intent.hex(), "proof_frame_hex": "dd"},
                        "01D": {"creator_body_hex": "ee",
                                "certificate_frame_hex": r.frame(b"a", b"b", b"c").hex()}}}
    return node, c04, proofs


class Compose(unittest.TestCase):
    def compose(self, node, c04, proofs):
        return composer.compose(node, c04, proofs, g6, selection,
                                "ab" * 32, "cd" * 32, "ef" * 32)

    def test_templates_bind_all_four_and_native_keys(self):
        node, c04, proofs = fixture()
        plan = self.compose(node, c04, proofs)
        runner.validate_plan(plan)
        self.assertEqual([row["id"] for row in plan["steps"]],
                         ["01A", "01B", "01C", "01D"])
        self.assertEqual(plan["breg_selection"]["shard"], 1)
        self.assertEqual(plan["genesis_install"]["key_hex"],
                         composer.bound.genesis_key().hex())
        self.assertEqual(plan["steps"][1]["arguments"][2],
                         {"from_step": "01A", "pointer": "/decoded_record/record/version_id"})
        self.assertEqual(plan["steps"][3]["related_record_keys"]["intent"],
                         {"binding": "01d-intent"})

    def test_missing_tuple_c04_or_proof_refuses(self):
        node, c04, proofs = fixture()
        changed = copy.deepcopy(node)
        changed["factory_costs"]["IntentGas"] = 104173600
        with self.assertRaisesRegex(ValueError, "X65 tariff"):
            self.compose(changed, c04, proofs)
        changed = copy.deepcopy(node)
        changed["issuer_shard"] = 0
        with self.assertRaisesRegex(ValueError, "Round49 tuple"):
            self.compose(changed, c04, proofs)
        changed = copy.deepcopy(c04)
        changed["steps"][2]["oracle"][4]["expected"] = None
        with self.assertRaisesRegex(ValueError, "C04 number unavailable"):
            self.compose(node, changed, proofs)
        changed = copy.deepcopy(proofs)
        changed["steps"]["01A"].pop("admission_possession_hex")
        with self.assertRaisesRegex(ValueError, "invalid hex"):
            self.compose(node, c04, changed)
        changed = copy.deepcopy(proofs)
        changed["steps"]["01D"]["certificate_frame_hex"] = r"aa"
        with self.assertRaises(ValueError):
            self.compose(node, c04, changed)


if __name__ == "__main__":
    unittest.main()
