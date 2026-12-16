"""Offline exact F5 public-input selection and assembly refusal checks."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
DATA = HERE / "testdata/op01-r1"
BUILDER = HERE / "p7-op01-build-proposal.py"
F5 = DATA / "f5-public-manifest.json"
BASE = DATA / "round47-base-profile.json"
G6_SHA = "b94947e31e64bc753360eac3ba7cd63fe991a229f7b232331bed5df6606ca908"
PROFILE_SHA = "cb7056bf4d5a61248cd548176f478c659ff31dec825d1a2a076c38c1bfc9b69c"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ExactOP01InputsTest(unittest.TestCase):
    def build(self, base, out):
        return subprocess.run([sys.executable, "-B", str(BUILDER), str(F5), str(base), str(out)],
                              capture_output=True, text=True)

    def test_exact_public_base_reproduces_admitted_outputs(self):
        self.assertEqual(sha(F5), "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1")
        self.assertEqual(sha(BASE), "446cfa4327cbe10ff6591b39563da4e76cd8d9e09d9a4af3773cd5fe6fd95489")
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "candidate"
            result = self.build(BASE, out)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sha(out / "PROPOSED_CONFIG/node/config/initial-programme.bin"), G6_SHA)
            self.assertEqual(sha(out / "PROPOSED_CONFIG/node/config/drwa-synthetic-inputs.json"), PROFILE_SHA)
            self.assertEqual(json.loads((out / "SELECTION.json").read_text())["round47_base_profile_sha256"],
                             "446cfa4327cbe10ff6591b39563da4e76cd8d9e09d9a4af3773cd5fe6fd95489")

    def test_x65_filebytes_drift_refuses_before_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            base = json.loads(BASE.read_text())
            base["initial_programme_limits"]["FileBytes"] = 4095
            hostile = root / "hostile.json"
            hostile.write_text(json.dumps(base, sort_keys=True, indent=2) + "\n")
            out = root / "candidate"
            result = self.build(hostile, out)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Round 47 full base differs", result.stderr)
            self.assertFalse(out.exists())

    def test_both_final_hash_guards_refuse_before_output(self):
        spec = importlib.util.spec_from_file_location("p7_op01_build_proposal", BUILDER)
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)
        for guard, message in (("G6_SHA", "selected G6 differs"),
                               ("PROFILE_SHA", "selected profile differs")):
            with self.subTest(guard=guard), tempfile.TemporaryDirectory() as temp:
                out = Path(temp) / "candidate"
                with patch.object(builder, guard, "0" * 64), patch.object(sys, "argv", [str(BUILDER), str(F5), str(BASE), str(out)]):
                    with self.assertRaisesRegex(ValueError, message):
                        builder.main()
                self.assertFalse(out.exists())

    def test_assembly_requires_admitted_g6_and_profile_before_other_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out = root / "candidate"
            self.assertEqual(self.build(BASE, out).returncode, 0)
            g6 = out / "PROPOSED_CONFIG/node/config/initial-programme.bin"
            profile = out / "PROPOSED_CONFIG/node/config/drwa-synthetic-inputs.json"
            material = root / "sealed-public-fixture"
            material.mkdir()
            (material / "programme2-public-manifest.json").write_bytes(F5.read_bytes())
            env = dict(os.environ, DRWA_P7_OP01_FOUR_STEP="1", DRWA_P7_NATIVE_RUNNER="1",
                       DRWA_P7_F5_BUILDER_REPO="", DRWA_P7_GO_BIN="",
                       DRWA_P7_F5_MATERIAL_DIR=str(material),
                       DRWA_P7_F5_R1_SELECTION_INPUT=str(DATA / "r1-selection.json"),
                       DRWA_SELECTED_PROFILE_INPUT=str(profile), DRWA_SELECTED_PROFILE_SHA256=PROFILE_SHA,
                       DRWA_P7_OP01_BASE_INPUT=str(BASE),
                       DRWA_P7_OP01_BASE_SHA256="446cfa4327cbe10ff6591b39563da4e76cd8d9e09d9a4af3773cd5fe6fd95489",
                       DRWA_P7_OP01_GENESIS_APPOINTMENT=str(g6), DRWA_P7_OP01_GENESIS_APPOINTMENT_SHA256=G6_SHA)
            args = ["bash", str(HERE / "prepare.sh"), *["/nonexistent"] * 6]
            exact = subprocess.run(args, env=env, capture_output=True, text=True)
            self.assertIn("OP01 requires the exact sealed F5 material and admitted selection", exact.stderr)
            for variable in ("DRWA_SELECTED_PROFILE_SHA256", "DRWA_P7_OP01_GENESIS_APPOINTMENT_SHA256",
                             "DRWA_P7_OP01_BASE_SHA256"):
                with self.subTest(variable=variable):
                    drift = dict(env, **{variable: "0" * 64})
                    result = subprocess.run(args, env=drift, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("OP01 requires the exact base, admitted G6 and selected profile inputs", result.stderr)
            changed = root / "changed-profile.json"
            changed.write_bytes(profile.read_bytes().replace(b'"FileBytes": 4096', b'"FileBytes": 4095'))
            drift = dict(env, DRWA_SELECTED_PROFILE_INPUT=str(changed))
            result = subprocess.run(args, env=drift, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("OP01 requires the exact base, admitted G6 and selected profile inputs", result.stderr)
            hostile = root / "hostile-base.json"
            hostile.write_bytes(BASE.read_bytes().replace(b'"FileBytes": 4096', b'"FileBytes": 4095'))
            drift = dict(env, DRWA_P7_OP01_BASE_INPUT=str(hostile))
            result = subprocess.run(args, env=drift, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("OP01 requires the exact base, admitted G6 and selected profile inputs", result.stderr)


if __name__ == "__main__":
    unittest.main()
