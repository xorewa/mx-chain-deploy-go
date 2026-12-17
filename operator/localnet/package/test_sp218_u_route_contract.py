"""Offline contract for U's public account prestate read on Round 52."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("op01_route_under_test", HERE / "p7-op01-runner.py")
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
campaign_spec = importlib.util.spec_from_file_location("campaign_route_under_test", HERE / "p7-campaign-runner.py")
campaign = importlib.util.module_from_spec(campaign_spec)
campaign_spec.loader.exec_module(campaign)
setup_spec = importlib.util.spec_from_file_location("u_setup_route_under_test", HERE / "sp218-u-setup.py")
setup = importlib.util.module_from_spec(setup_spec)
setup_spec.loader.exec_module(setup)
obs_spec = importlib.util.spec_from_file_location("u_observations_route_under_test", HERE / "lifecycle/sp218_observations.py")
obs = importlib.util.module_from_spec(obs_spec)
obs_spec.loader.exec_module(obs)


class AccountPrestateRoute(unittest.TestCase):
    def test_genesis_account_read_accepts_omitted_zero_block_nonce(self):
        block_hash, root = "ab" * 32, "cd" * 32
        address = runner.ADDR[0]
        read = {"kind": "account", "wallet": "issuer", "token": None, "expected": {}}
        observed = {"response": {"code": "successful", "error": "", "data": {
            "blockInfo": {"hash": block_hash, "rootHash": root},
            "account": {"address": address, "nonce": 0, "balance": "0"}}},
            "block": {"hash": block_hash, "nonce": 0}, "status": {}, "rootProof": {}}
        bindings = {"$shard:issuer": 0, "$wallet:issuer": address}
        with patch.object(obs, "canonical_block"), patch.object(obs, "reward_query_coordinate",
            return_value={"hash": block_hash, "nonce": 0, "rootHash": root}):
            self.assertEqual(obs.projection(read, observed, bindings)["nonce"], 0)

    def test_selected_shard2_donor_reads_own_observer(self):
        donor = runner.ADDR[0]
        issuer = runner.ADDR[1]
        owner = type("Owner", (), {"donor_address": donor, "issuer_address": issuer,
                                   "observer_for_sender": setup.UOpsIO.observer_for_sender})()
        self.assertEqual(setup.UOpsIO.payer_observer(owner, "01A"), "observer2")
        self.assertEqual(setup.UOpsIO.payer_observer(owner, "01B"), "observer0")
        self.assertEqual(setup.UOpsIO.observer_for_sender(owner, donor), "observer2")
        self.assertEqual(setup.UOpsIO.observer_for_sender(owner, issuer), "observer0")
        reads = setup.UOpsIO.readbacks(owner, "ordinary-fund", donor)
        self.assertEqual([r["source"] for r in reads[:2]], ["observer2", "observer2"])

    def test_observer_allowlist_matches_round52_account_not_missing_nonce(self):
        account = f"/address/{runner.ADDR[0]}?onFinalBlock=true"
        nonce = f"/address/{runner.ADDR[0]}/nonce?onFinalBlock=true"
        self.assertIsNotNone(campaign.OBSERVER_READ.fullmatch(account))
        self.assertIsNone(campaign.OBSERVER_READ.fullmatch(nonce))

    def test_ordinary_role_inventory_reads_metachain_registry(self):
        source = (HERE / "lifecycle/sp218-runner.mjs").read_text()
        self.assertIn('10003/address/${bindings["$wallet:"+name]}/esdts/roles?onFinalBlock=true', source)
        self.assertNotIn('${port}/address/${bindings["$wallet:"+name]}/esdts/roles', source)

    def test_payer_nonce_and_balance_share_one_final_account_response(self):
        address = runner.ADDR[0]
        block = {"nonce": 12, "hash": "ab" * 32, "rootHash": "cd" * 32}
        seen = []

        class Native:
            def observe(self, _manifest, role, path):
                seen.append((role, path))
                if path == f"/address/{address}?onFinalBlock=true":
                    return {"account": {"address": address, "nonce": 4, "balance": "900"},
                            "blockInfo": block}
                raise AssertionError("Round 52 has no route: " + path)

        result = runner.NativeIO.prestate(Native(), {}, {"payer_observer": "observer0",
                                                       "sender": address})
        self.assertEqual(result, {"balance": "900", "nonce": 4, "block_info": block,
                                  "observer": "observer0"})
        self.assertEqual(seen, [("observer0", f"/address/{address}?onFinalBlock=true")])
        for missing in ("balance", "nonce"):
            with self.subTest(missing=missing):
                class MissingNative(Native):
                    def observe(self, manifest, role, path):
                        value = super().observe(manifest, role, path)
                        value["account"].pop(missing)
                        return value
                with self.assertRaisesRegex(ValueError, "one final coordinate"):
                    runner.NativeIO.prestate(MissingNative(), {}, {"payer_observer": "observer0",
                                                                   "sender": address})


if __name__ == "__main__":
    unittest.main()
