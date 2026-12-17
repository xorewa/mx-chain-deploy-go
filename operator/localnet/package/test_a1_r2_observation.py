"""A1 exact collector and real transport synthetic-bound probes."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("a1_r2_observation", HERE / "a1-r2-observation.py")
measure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(measure)
CHOICE = HERE / "testdata/op01-a1/breg-selection.json"


class A1Observation(unittest.TestCase):
    def test_selected_shard_and_genesis_component_bounds(self):
        result = measure.report(measure.TREE, CHOICE)
        self.assertEqual([case["status"] for case in result["cases"]],
                         ["REGISTRATION_APPLIED", "REFUSED-NO-RESEND"])
        self.assertEqual(result["cases"][0]["requests"], 13)
        self.assertEqual(result["cases"][1]["requests"], 126)
        self.assertEqual(result["cases"][0]["response_bytes"], 8049)
        self.assertEqual(result["cases"][1]["response_bytes"], 7047)
        self.assertEqual(result["caps"]["shard"], 1)
        self.assertEqual(result["receipt_component"]["deadline_seconds"], 719)
        self.assertEqual(result["receipt_component"]["transport_fixture_measurement"]["requests"], 121)
        self.assertIn("LIVE RECEIPT SIZE/LATENCY UNMEASURED",
                      result["receipt_component"]["status"])

    def test_tree_source_and_cap_mutants_refuse(self):
        with self.assertRaisesRegex(ValueError, "source tree differs"):
            measure.report("0" * 40, CHOICE)
        with patch.object(measure, "SOURCE_SHA", "0" * 64):
            with self.assertRaisesRegex(ValueError, "collector source differs"):
                measure.report(measure.TREE, CHOICE)
        original = measure.breg.WorkBudget
        class Narrow(original):
            def __init__(self, choice, fetch, capture=None):
                super().__init__(choice, fetch, capture)
                self.requests = 1
        with patch.object(measure.breg, "WorkBudget", Narrow):
            with self.assertRaisesRegex(ValueError, "request limit"):
                measure.report(measure.TREE, CHOICE)


if __name__ == "__main__":
    unittest.main()
