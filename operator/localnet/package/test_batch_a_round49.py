"""Frozen-tree Batch A static packet refusal tests; no network or signing."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).with_name("batch-a-round49.py")
spec = importlib.util.spec_from_file_location("batch_a_round49", SOURCE)
batch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(batch)
FIXTURES = Path(__file__).parent / "testdata/op01-r1"


class Round49Tests(unittest.TestCase):
    def test_public_selection_and_mutants(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mapping = {"initial-programme.bin": "initial-programme.bin",
                       "drwa-synthetic-inputs.json": "selected-profile.json",
                       "SELECTION.json": "r1-selection.json",
                       "f5-public-manifest.json": "f5-public-manifest.json"}
            for target, source in mapping.items():
                (root / target).write_bytes((FIXTURES / source).read_bytes())
            chosen = batch.public_selection(root)
            self.assertEqual(chosen["g6"]["sha256"], batch.G6)
            for name in mapping:
                path = root / name
                original = path.read_bytes()
                path.write_bytes(original + b"x")
                with self.assertRaisesRegex(ValueError, "admitted public"):
                    batch.public_selection(root)
                path.write_bytes(original)
            (root / "SELECTION.json").unlink()
            (root / "SELECTION.json").symlink_to(FIXTURES / "r1-selection.json")
            with self.assertRaisesRegex(ValueError, "regular file"):
                batch.public_selection(root)

    def test_tree_and_binary_mutants(self):
        commit, tree = "a" * 40, "b" * 40
        with patch.object(batch, "git", side_effect=[commit, tree, "", "G"]):
            self.assertEqual(batch.frozen_node("repo", commit, tree)["tree"], tree)
        for values in (("0" * 40, tree, "", "G"),
                       (commit, "0" * 40, "", "G"),
                       (commit, tree, " M file", "G"),
                       (commit, tree, "", "N")):
            with patch.object(batch, "git", side_effect=values):
                with self.assertRaisesRegex(ValueError, "frozen product tree"):
                    batch.frozen_node("repo", commit, tree)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "node"
            path.write_bytes(b"inert offline binary")
            info = ("node: go1.26\n\tpath\tgithub.com/multiversx/mx-chain-go/cmd/node\n"
                    "\tbuild\t-trimpath=true\n")
            with patch.object(batch.subprocess, "check_output", return_value=info):
                observed = batch.binary(path, "node")
                self.assertEqual(observed["bytes"], path.stat().st_size)
                self.assertEqual(batch.binary(path, "node", observed), observed)
                with self.assertRaisesRegex(ValueError, "build receipt"):
                    batch.binary(path, "node", {**observed, "sha256": "0" * 64})
            for mutant in (info + "\tbuild\tvcs.revision=" + commit + "\n",
                           info.replace("-trimpath=true", "-trimpath=false"),
                           info.replace("/cmd/node", "/cmd/seednode")):
                with patch.object(batch.subprocess, "check_output", return_value=mutant):
                    with self.assertRaisesRegex(ValueError, "binary metadata differs"):
                        batch.binary(path, "node")

    def test_one_shot_order_and_unfilled_slots(self):
        templates = batch.op01_templates("b" * 40)
        self.assertEqual(templates["product_tree"], "b" * 40)
        self.assertEqual([row["signer_index"] for row in templates["originals"]],
                         [0, 1, 1, 1])
        self.assertEqual(templates["dynamic_bindings"][-1]["source"],
                         "01D.finalized.first_registration_LEG")
        with patch.object(batch, "digest", return_value="0" * 64):
            with self.assertRaisesRegex(ValueError, "reviewed OP01 template"):
                batch.op01_templates("b" * 40)
        ops = batch.operations()
        self.assertEqual([row["id"] for row in ops], ["01", "02", "03", "04", "05"])
        self.assertEqual(ops[0]["ordered_steps"], ["01A", "01B", "01C", "01D"])
        self.assertEqual(len(ops[0]["dynamic"]), 4)
        self.assertIn("OP01.B_reg->S.previous-ancestry", ops[1]["dynamic"])
        self.assertIn("same-proposal-hash->receipt-present-absent", ops[4]["dynamic"])
        self.assertTrue(all("slots" in row and row["slots"] and "stop" in row
                            for row in ops))
        self.assertTrue(all(row["evidence_root"] == "operations/" + row["id"] + "/"
                            and row["native_interfaces"] and row["oracles"] for row in ops))
        self.assertEqual(ops[2]["native_interfaces"], ["DRWAInstallProgramAuthority",
                         "DRWAEnrolProgrammeAuthorities", "DRWAAdmitIssuer",
                         "DRWAWithdrawAdmission"])
        self.assertIn("DRWAAcknowledgePhase", ops[3]["native_interfaces"])
        self.assertIn("node-local receipt pool", ops[4]["native_interfaces"])
        self.assertNotIn("ReceiptBlock", json.dumps(ops[4]))
        self.assertIn("same proposed block has equal validity native result and committed root with or without pool receipt",
                      ops[4]["oracles"])
        self.assertNotIn("whole block hashes match", json.dumps(ops[4]))
        self.assertFalse(any("signed_transaction" in json.dumps(row) for row in ops))

    def test_slots_refuse_mirror_and_missing_sources(self):
        rows = batch.operations()
        selected = {row["id"]: {slot: {"sha256": "a" * 64,
                                           "source_kind": "SYNTHETIC_MIRROR"}
                                for slot in row["slots"]} for row in rows}
        self.assertTrue(batch.validate_slots(rows, selected, offline=True))
        with self.assertRaisesRegex(ValueError, "synthetic mirror cannot satisfy live"):
            batch.validate_slots(rows, selected)
        selected["03"].pop("C04-OP03-numbers")
        with self.assertRaisesRegex(ValueError, "required operation input slot"):
            batch.validate_slots(rows, selected, offline=True)
        selected["03"]["C04-OP03-numbers"] = {"sha256": "a" * 64,
                                                   "source_kind": "SYNTHETIC_MIRROR"}
        selected["04"]["appointed-C7-record"]["sha256"] = "bad"
        with self.assertRaisesRegex(ValueError, "operation input slot malformed"):
            batch.validate_slots(rows, selected, offline=True)

    def test_round49_round50_split(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipt = Path(tmp) / "receipt.json"
            receipt.write_text(json.dumps({"schema": "x74-r49-reduced-build-receipt-v1",
                "product": {"tree": "b" * 40},
                "go_toolchain_sha256": "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d",
                "build_flags": ["-buildvcs=false", "-trimpath", "-p 1"],
                "binaries": {"node": {}, "termui": {}}}))
            with patch.object(batch, "frozen_node", return_value={"tree": "b" * 40}), \
                 patch.object(batch, "public_selection", return_value={}), \
                 patch.object(batch, "binary", return_value={}), \
                 patch.object(batch, "op01_templates", return_value={}), \
                 patch.object(batch, "digest", return_value="a" * 64):
                result = batch.packet("repo", "a" * 40, "b" * 40, "public", "bins", receipt)
        self.assertEqual([row["id"] for row in result["round49_procedures"]], ["01", "02"])
        self.assertEqual([row["id"] for row in result["round50_interface_procedures"]],
                         ["03", "04", "05"])
        self.assertTrue(all(row["product_tree"] == "b" * 40
                            for row in result["round49_procedures"]))
        self.assertTrue(all(row["product_tree"] == "ROUND50-PENDING" and
                            row["binary_binding"] == "ROUND50-PENDING"
                            for row in result["round50_interface_procedures"]))
        self.assertEqual(result["pending_input_slots"]["03"]["C04-OP03-numbers"],
                         "PENDING-AUTHENTIC")

    def test_build_receipt_toolchain_refusal(self):
        expected = "95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d"
        with patch.object(batch, "frozen_node", return_value={"tree": "b" * 40}), \
             patch.object(batch, "digest", return_value=expected), \
             patch.object(batch, "binary", return_value={}):
            receipt = batch.record_build("repo", "a" * 40, "b" * 40, "go", "bins")
        self.assertEqual(receipt["go_toolchain_sha256"], expected)
        self.assertEqual(set(receipt["binaries"]), {"node", "termui"})
        with patch.object(batch, "frozen_node", return_value={"tree": "b" * 40}), \
             patch.object(batch, "digest", return_value="0" * 64):
            with self.assertRaisesRegex(ValueError, "selected Go toolchain"):
                batch.record_build("repo", "a" * 40, "b" * 40, "go", "bins")


if __name__ == "__main__":
    unittest.main()
