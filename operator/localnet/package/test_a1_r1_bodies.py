"""Source-bound synthetic A1 body proposal; no private signer or network."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("a1_r1_bodies", HERE / "a1-r1-bodies.py")
body = importlib.util.module_from_spec(spec)
spec.loader.exec_module(body)
F5 = HERE / "testdata/op01-r1"
A1 = HERE / "testdata/op01-a1"


def inputs():
    return [p.read_bytes() for p in (
        F5 / "f5-public-manifest.json", F5 / "r1-selection.json",
        A1 / "node-tuple.json", F5 / "selected-profile.json",
        A1 / "release.json", A1 / "genesis.json")]


class A1Bodies(unittest.TestCase):
    def test_exact_bodies_and_native_linkage(self):
        selected = body.derive(*inputs())
        creator = bytes.fromhex(selected["creator_body_hex"])
        intent = bytes.fromhex(selected["intent_body_hex"])
        self.assertEqual(selected["creator_body_sha256"], body.sha(creator))
        self.assertEqual(selected["intent_body_sha256"], body.sha(intent))
        self.assertEqual(selected["creator_body_sha256"],
                         "ead452aea66b3aabe8e614f92c772d3f37c36707d8fabd64e96803c2dd7be793")
        self.assertEqual(selected["intent_body_sha256"],
                         "35836fb739108a8b556f0a758632f022001f2223d51215cec8ad15e74bfc4fb8")
        self.assertEqual(len(creator), 106)
        self.assertEqual(len(intent), 3954)
        fields = body.records.fields(intent, 16)
        self.assertEqual(fields[0], bytes.fromhex(selected["domain_hex"]))
        self.assertEqual(fields[1], bytes.fromhex(selected["issuer_hex"]))
        self.assertEqual(fields[10], bytes.fromhex(selected["decision_body_hex"]))
        self.assertEqual(len(body.records.fields_variable(fields[11])), 8)
        self.assertEqual(len(body.records.fields_variable(fields[12])), 8)
        self.assertEqual([row["step"] for row in selected["recipe"]],
                         ["01A", "01B", "01C", "01D"])
        self.assertEqual([row["signer_account"] for row in selected["recipe"]],
                         [0, 1, 1, 1])
        self.assertEqual(selected["proof_member_indices"], [0, 2, 4])
        self.assertEqual(selected["intent_id_hex"], body.records.intent_identity(intent)[2].hex())
        self.assertEqual(selected["funded_genesis_sha256"], body.sha(inputs()[-1]))
        self.assertEqual([row["selected_reserve_units"] for row in selected["recipe"]],
                         [255404800, 185000000, 351000000, 570000000])
        self.assertEqual([row["value_atomic"] for row in selected["recipe"]],
                         ["0", "0", "0", "5000000000000000000"])
        self.assertTrue(all(row["gas_limit"] == 600000000 and
                            row["gas_price_atomic"] == "1000000000"
                            for row in selected["recipe"]))

    def test_every_public_input_is_pinned(self):
        original = inputs()
        for index in range(len(original)):
            changed = original.copy()
            if index == 5:
                funded = json.loads(changed[index])
                funded[8]["balance"] = "0"
                changed[index] = json.dumps(funded).encode()
            else:
                changed[index] += b"x"
            reason = "funded Round 49" if index == 5 else "F5 admitted public selection differs"
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, reason):
                body.derive(*changed)

    def test_roster_and_domain_mutants_refuse(self):
        original = inputs()
        changed = original.copy()
        manifest = json.loads(changed[0])
        manifest["rosters"][1]["purpose_role"] = "foreign"
        changed[0] = json.dumps(manifest).encode()
        with patch.object(body, "F5_SHA", body.sha(changed[0])):
            with self.assertRaisesRegex(ValueError, "roster inventory"):
                body.derive(*changed)
        changed = original.copy()
        tuple_data = json.loads(changed[2])
        tuple_data["source_tuple"]["node"]["tree"] = "00" * 20
        changed[2] = json.dumps(tuple_data).encode()
        with patch.object(body, "TUPLE_SHA", body.sha(changed[2])):
            with self.assertRaisesRegex(ValueError, "native tuple or genesis differs"):
                body.derive(*changed)


if __name__ == "__main__":
    unittest.main()
