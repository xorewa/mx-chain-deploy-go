"""A new shard-2 donor conserves the native genesis balance and supply."""
import importlib.util
from pathlib import Path
import unittest


HERE=Path(__file__).resolve().parent
SPEC=importlib.util.spec_from_file_location("sp218_genesis_donor",HERE/"sp218_genesis_donor.py")
DONOR=importlib.util.module_from_spec(SPEC)


class DonorTests(unittest.TestCase):
    def test_selected_shard2_donor_covers_reserve_plus_funding_fee(self):
        SPEC.loader.exec_module(DONOR)
        reserve, fee, total = DONOR.funding_ceiling(9, 5_000_000_000_000_000_000,
                                                    1_500_000_000, 50_000, 1_000_000_000)
        self.assertEqual(reserve, 65_000_000_000_000_000_000)
        self.assertEqual(fee, 50_000_000_000_000)
        self.assertEqual(total, reserve + fee)

    def test_redistribution_conserves_supply_and_rejects_duplicate_or_shortfall(self):
        SPEC.loader.exec_module(DONOR)
        original=[{"address":"source","supply":"1100","balance":"1000","stakingvalue":"100",
                   "delegation":{"address":"","value":"0"}}]
        result=DONOR.redistribute(original,"shard2",200)
        self.assertEqual(result[0]["supply"],"900")
        self.assertEqual(result[0]["balance"],"800")
        self.assertEqual(result[1]["supply"],"200")
        self.assertEqual(result[1]["balance"],"200")
        self.assertEqual(result[1]["stakingvalue"],"0")
        self.assertEqual(sum(int(x["supply"]) for x in result),1100)
        self.assertEqual(sum(int(x["balance"]) for x in result),1000)
        self.assertEqual(original[0]["balance"],"1000")
        with self.assertRaises(ValueError): DONOR.redistribute(original,"source",200)
        with self.assertRaises(ValueError): DONOR.redistribute(original,"shard2",1000)


if __name__=="__main__": unittest.main()
