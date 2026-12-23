"""Offline paired checker controls for the unguarded ordinary FT transfer."""
import copy
import csv
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "lifecycle"))
import sp218_observations as observations


def projected_pair():
    def transfer(name):
        return (name, {
            "before": [{"balance": "1000", "nonce": 2}, {"balance": "0", "nonce": 0}],
            "after": [{"balance": "993", "nonce": 3}, {"balance": "7", "nonce": 0}],
            "result": {
                "request": {"data": "ESDTTransfer", "nonce": 2},
                "process_status": {"status": "success"},
                "history": {"gasUsed": 50000, "returnMessage": "", "receipt": "receipt"},
                "ordered_results": [],
                "ordered_logs": [{"events": [{"identifier": "ESDTTransfer"}]}],
                "receipt_commitments": ["receipt-hash"],
            },
        })

    return {
        "segment": "plain-esdt-transfer",
        "wallets": ["issuer", "same", "remote1"],
        "network": {"erd_chain_id": "local-testnet"},
        "funding": [],
        "setup_token_state_sha256": "0" * 64,
        "results": [("A", {}), transfer("plain.esdt.same"),
                    transfer("plain.esdt.cross")],
    }


class PlainESDTTransferPairTest(unittest.TestCase):
    def test_both_feature_modes_have_fresh_pairs(self):
        cases = observations.package_u_cases()
        self.assertEqual(len(cases), 80)
        self.assertEqual(len({row["case"] for row in cases}), 80)
        with (HERE / "SP218_U_CASE_MATRIX.tsv").open(newline="") as stream:
            self.assertEqual(list(csv.DictReader(stream, delimiter="\t")), cases)
        for mode in ("disabled", "enabled"):
            self.assertIn({"case": f"{mode}.unmarked.plain-esdt-transfer",
                           "segment": "plain-esdt-transfer", "feature": mode,
                           "account": "unmarked", "arms": "upstream,candidate",
                           "fresh_genesis": "Y"}, cases)

    def test_identical_outputs_pass_and_each_single_field_difference_refuses(self):
        reference = projected_pair()
        self.assertTrue(observations.compare_segment_results(reference,
                                                               copy.deepcopy(reference)))
        changes = {
            "balance": lambda row: row["after"][0].__setitem__("balance", "992"),
            "nonce": lambda row: row["after"][0].__setitem__("nonce", 4),
            "gas": lambda row: row["result"]["history"].__setitem__("gasUsed", 50001),
            "receipt": lambda row: row["result"]["receipt_commitments"].__setitem__(0, "other"),
            "log": lambda row: row["result"]["ordered_logs"][0]["events"][0].__setitem__(
                "identifier", "other"),
        }
        for field, change in changes.items():
            with self.subTest(field=field):
                candidate = copy.deepcopy(reference)
                change(candidate["results"][1][1])
                with self.assertRaisesRegex(observations.ObservationFailure,
                                            "plain unguarded ESDTTransfer"):
                    observations.compare_segment_results(reference, candidate)


if __name__ == "__main__":
    unittest.main()
