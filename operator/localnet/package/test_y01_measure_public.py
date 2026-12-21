import importlib.util
import json
from pathlib import Path
import unittest


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("y01_measure_public", HERE / "y01_measure_public.py")
measure = importlib.util.module_from_spec(spec)
spec.loader.exec_module(measure)


class PublicMeasurementTests(unittest.TestCase):
    def test_upstream_three_shard_mask_and_invalid_keys(self):
        self.assertEqual([measure.shard_for(bytes([1] * 31 + [x])) for x in range(4)],
                         [0, 1, 2, 1])
        for bad in (bytes(32), bytes(31), bytes([0] * 8 + [1] * 24)):
            with self.assertRaises(ValueError):
                measure.shard_for(bad)

    def test_nominal_epoch_schedule_and_pruning_mismatch(self):
        config = {"GeneralSettings": {"ChainParametersByEpoch": [
            {"EnableEpoch": 0, "RoundDuration": 6000, "RoundsPerEpoch": 50},
            {"EnableEpoch": 2, "RoundDuration": 600, "RoundsPerEpoch": 500}]},
            "StoragePruning": {"Enabled": True, "ValidatorCleanOldEpochsData": True,
                               "NumEpochsToKeep": 4, "NumActivePersisters": 4}}
        result = measure.epoch_schedule(config)
        self.assertEqual(result["epoch_start_ms_from_genesis_nominal"]["11"], 3300000)
        config["StoragePruning"]["ValidatorCleanOldEpochsData"] = False
        with self.assertRaises(ValueError):
            measure.epoch_schedule(config)

    def test_sealed_f5_has_no_funded_shard_zero_or_two(self):
        f5 = json.loads((HERE / "testdata/op01-r1/f5-public-manifest.json").read_text())
        credits = json.loads((HERE / "A1_GENESIS_CREDITS.json").read_text())
        genesis = json.loads((HERE / "testdata/op01-a1/genesis.json").read_text())
        launcher_spec = importlib.util.spec_from_file_location("y01_launcher", HERE.parent /
                                                               "launch_startup_view.py")
        launcher = importlib.util.module_from_spec(launcher_spec)
        launcher_spec.loader.exec_module(launcher)
        result = measure.inventory(f5, credits, genesis, launcher.p9_bech32_decode)
        self.assertEqual(result["a1_credit_indices"], [0, 1])
        self.assertEqual(result["missing_funded_f5_shards"], [0, 2])
        self.assertEqual([r["genesis_nonce"] for r in result["accounts"]], [None] * 4)
        stripped = [entry for entry in genesis if entry["address"] != credits["credits"][0]["address"]]
        with self.assertRaises(ValueError):
            measure.inventory(f5, credits, stripped, launcher.p9_bech32_decode)
        with self.assertRaises(ValueError):
            measure.inventory(f5, credits, genesis, lambda _: bytes(32))


if __name__ == "__main__":
    unittest.main()
