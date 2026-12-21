import importlib.util
import json
from pathlib import Path
import unittest

P = Path(__file__).with_name("y01_soak_genesis.py")
S = importlib.util.spec_from_file_location("y01_soak_genesis", P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)
Q = importlib.util.spec_from_file_location("y01_public", P.with_name("y01_measure_public.py"))
PUBLIC = importlib.util.module_from_spec(Q)
Q.loader.exec_module(PUBLIC)


class SoakGenesis(unittest.TestCase):
    def setUp(self):
        root = Path(__file__).parent
        self.f5 = json.loads((root / "testdata/op01-r1/f5-public-manifest.json").read_text())
        self.credits = json.loads((root / "A1_GENESIS_CREDITS.json").read_text())
        self.proposed = json.loads((root / "Y01_GENESIS_CREDITS.json").read_text())

    def selected(self, proposed=None):
        return M.inventory(self.f5, self.credits, proposed or self.proposed,
                           self.decode, PUBLIC.shard_for)

    @staticmethod
    def decode(address):
        # Use the existing launcher decoder, not a second implementation.
        spec = importlib.util.spec_from_file_location("launcher", P.parents[1] / "launch_startup_view.py")
        launcher = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(launcher)
        return launcher.p9_bech32_decode(address)

    def test_funded_payers_map_to_shards_zero_and_two(self):
        rows = self.selected()
        self.assertEqual([(r["soak_account_index"], r["shard"], r["nonce"]) for r in rows],
                         [(4, 0, 0), (5, 2, 0)])
        self.assertEqual([r["balance"] for r in rows],
                         [self.credits["credits"][1]["balance"], self.credits["credits"][0]["balance"]])
        base = [{"address": "base", "balance": "1"}]
        self.assertEqual(len(M.extend_genesis(base, rows)), 3)
        self.assertEqual(len(base), 1)

    def test_missing_or_wrong_shard_refuses(self):
        for mutation in (lambda x: x["payers"].pop(),
                         lambda x: x["payers"][0].update(shard=2),
                         lambda x: x["payers"][1].update(balance_source_op01_account_index=7)):
            proposed = json.loads(json.dumps(self.proposed))
            mutation(proposed)
            with self.assertRaises((ValueError, KeyError)):
                self.selected(proposed)

    def test_duplicate_genesis_refuses(self):
        rows = self.selected()
        with self.assertRaises(ValueError):
            M.extend_genesis([{"address": rows[0]["address"]}], rows)


if __name__ == "__main__":
    unittest.main()
