"""Current-base F5 credit installation and refusal probes."""
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("a1_genesis_credits", HERE / "a1-genesis-credits.py")
credits = importlib.util.module_from_spec(spec)
spec.loader.exec_module(credits)
data = HERE / "testdata/op01-a1"


class GenesisCredits(unittest.TestCase):
    def inputs(self):
        return ((data / "base-genesis.json").read_bytes(),
                (HERE / "A1_GENESIS_CREDITS.json").read_bytes(),
                (HERE / "testdata/op01-r1/f5-public-manifest.json").read_bytes())

    def test_current_base_preserved_and_f5_funded(self):
        base, selection, f5 = self.inputs()
        result = json.loads(credits.install(base, selection, f5))
        self.assertEqual(result[:8], json.loads(base))
        self.assertEqual(len(result), 10)
        self.assertEqual([int(x["balance"]) for x in result[8:]],
                         [630000000000000000, 7140000000000000000])
        self.assertEqual(sum(int(x["supply"]) for x in result),
                         20000007770000000000000000)

    def test_changed_selection_and_existing_account_refuse(self):
        base, selection, f5 = self.inputs()
        with self.assertRaisesRegex(ValueError, "admitted public input differs"):
            credits.install(base, selection + b" ", f5)
        rows = json.loads(base)
        rows[0]["address"] = json.loads(f5)["accounts"][0]["bech32_address"]
        with self.assertRaisesRegex(ValueError, "overlap differs"):
            credits.install(json.dumps(rows).encode(), selection, f5)

    def test_changed_validator_and_total_supply_refuse(self):
        base, selection, f5 = self.inputs()
        rows = json.loads(base)
        rows[0]["balance"] = str(int(rows[0]["balance"]) + 1)
        with self.assertRaisesRegex(ValueError, "base genesis supply"):
            credits.install(json.dumps(rows).encode(), selection, f5)
        selected = json.loads(selection)
        selected["new_total_supply"] = "0"
        hostile = (json.dumps(selected, sort_keys=True, indent=2) + "\n").encode()
        with patch.object(credits, "SELECTION_SHA", credits.sha(hostile)):
            with self.assertRaisesRegex(ValueError, "total supply"):
                credits.install(base, hostile, f5)

    def test_economics_total_must_follow_funded_genesis(self):
        _, selection, _ = self.inputs()
        source = (HERE / "testdata/op01-a1/base-economics.toml").read_bytes()
        updated = credits.economics(source, selection)
        self.assertIn(b'GenesisTotalSupply = "20000007770000000000000000"', updated)
        self.assertEqual(updated.count(b"GenesisTotalSupply = "), 1)
        with self.assertRaisesRegex(ValueError, "base economics supply differs"):
            credits.economics(updated, selection)


if __name__ == "__main__":
    unittest.main()
