import importlib.util
from pathlib import Path
import unittest

P = Path(__file__).with_name("y01_soak_timing.py")
S = importlib.util.spec_from_file_location("y01_soak_timing", P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)


class SoakTiming(unittest.TestCase):
    def config(self):
        return {"StoragePruning": {"Enabled": True, "ValidatorCleanOldEpochsData": True,
                                   "NumEpochsToKeep": 4, "NumActivePersisters": 4},
                "GeneralSettings": {"ChainParametersByEpoch": [
                    {"EnableEpoch": 0, "RoundDuration": 6000, "RoundsPerEpoch": 50},
                    {"EnableEpoch": 2, "RoundDuration": 600, "RoundsPerEpoch": 500}]}}

    def test_y05_end_then_two_quiet_intervals(self):
        result = M.lower_bound(self.config(), 2911000)
        self.assertEqual(result["epoch11_start_ms_nominal"], 3300000)
        self.assertEqual(result["first_quiet_end_ms_earliest"], 4411000)
        self.assertEqual(result["second_quiet_end_ms_earliest"], 5911000)
        self.assertEqual(result["earliest_required_process_lifetime_ms"], 5971000)
        self.assertTrue(result["integrated_cap_insufficient"])

    def test_missing_or_changed_inputs_refuse(self):
        for end in (0, -1, None):
            with self.subTest(end=end), self.assertRaises(ValueError):
                M.lower_bound(self.config(), end)
        config = self.config()
        config["StoragePruning"]["NumEpochsToKeep"] = 3
        with self.assertRaises(ValueError):
            M.lower_bound(config, 2911000)

    def test_reduced_installed_scope_has_one_quiet_interval(self):
        result = M.lower_bound(self.config(), 2911000, quiet_intervals=1)
        self.assertEqual(result["epoch11_start_ms_nominal"], 3300000)
        self.assertEqual(result["first_quiet_end_ms_earliest"], 4411000)
        self.assertIsNone(result["second_quiet_end_ms_earliest"])
        self.assertEqual(result["earliest_required_process_lifetime_ms"], 4471000)
        self.assertTrue(result["integrated_cap_insufficient"])


if __name__ == "__main__":
    unittest.main()
