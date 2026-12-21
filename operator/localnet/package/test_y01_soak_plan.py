import importlib.util
from pathlib import Path
import tempfile
import unittest

P = Path(__file__).with_name("y01_soak_plan.py")
S = importlib.util.spec_from_file_location("y01_soak_plan", P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)


class SoakPlan(unittest.TestCase):
    def plan(self, scope="holder-full-v1"):
        pinned = "a" * 64
        plan = {"schema": "y01-soak-plan-v1", "scope": "synthetic-loopback-localnet-only",
                "soak_scope": scope,
                "deliberate_restarts": [],
                **{k: pinned for k in ("node_commit", "deploy_commit", "node_binary_sha256",
                                        "deploy_binary_sha256", "config_sha256", "manifest_sha256",
                                        "genesis_sha256", "economics_sha256")}}
        next_nonce = {0: 0, 1: 0, 4: 0, 5: 0}
        plan["steps"] = []
        rows = M.expected_installed() if scope == "entry329-installed-v1" else M.expected()
        for i, o, s, v in rows:
            budget = ({"budget_basis": "config-max", "budget_source_sha256": pinned}
                      if scope == "entry329-installed-v1" and i not in {"01A", "01B", "01C", "01D"}
                      else {"measurement_sha256": pinned})
            plan["steps"].append({"id": i, "operation": o, "signer_index": s, "value": v,
                                  "gas_limit": 600000000, "gas_price": 1000000000,
                                  "nonce": next_nonce[s], **budget})
            next_nonce[s] += 1
        return plan

    def test_census_and_pins(self):
        self.assertTrue(M.validate(self.plan(), 1000000000, 600000000))
        for mutate in (lambda p: p["steps"].pop(),
                       lambda p: p["steps"][5].update(id="R2-1-1"),
                       lambda p: p["steps"][18].update(signer_index=0),
                       lambda p: p["steps"][18].update(gas_limit=0),
                       lambda p: p["steps"][18].update(nonce=0),
                       lambda p: p["steps"][18].update(measurement_sha256=""),
                       lambda p: p.update(deliberate_restarts=["validator0"]),
                       lambda p: p.update(config_sha256="")):
            plan = self.plan()
            mutate(plan)
            with self.assertRaises(ValueError):
                M.validate(plan, 1000000000, 600000000)
        with self.assertRaises(ValueError):
            M.validate(self.plan(), 1000000000, 599999999)
        with self.assertRaises(ValueError):
            M.validate(self.plan(), 999999999, 600000000)

    def test_one_durable_marker_never_rebroadcasts(self):
        with tempfile.TemporaryDirectory() as folder:
            marker = M.journal_once(folder, "H1", {"signature": "synthetic-test"}, "a" * 64)
            self.assertEqual(marker["status"], "POST MAY BE AMBIGUOUS; NO REBROADCAST")
            with self.assertRaises(FileExistsError):
                M.journal_once(folder, "H1", {"signature": "synthetic-test"}, "a" * 64)

    def test_installed_scope_excludes_holder_and_retains_guards(self):
        plan = self.plan("entry329-installed-v1")
        self.assertEqual(len(plan["steps"]), 19)
        self.assertTrue(M.validate(plan, 1000000000, 600000000))
        plan["steps"].append(self.plan()["steps"][-1])
        with self.assertRaises(ValueError):
            M.validate(plan, 1000000000, 600000000)
        for mutate in (lambda p: p["steps"][18].update(budget_basis="measured"),
                       lambda p: p["steps"][18].update(budget_source_sha256="b" * 64),
                       lambda p: p["steps"][18].update(gas_limit=599999999)):
            plan = self.plan("entry329-installed-v1")
            mutate(plan)
            with self.assertRaises(ValueError):
                M.validate(plan, 1000000000, 600000000)

    def test_effective_epoch_two_ceiling_and_price(self):
        raw = b'[FeeSettings]\nMinGasPrice = "1000000000"\nGasLimitSettings = [{EnableEpoch = 0, MaxGasLimitPerTx = "1500000000"}, {EnableEpoch = 2, MaxGasLimitPerTx = "600000000"}]\n'
        self.assertEqual(M.effective_economics(raw), (600000000, 1000000000))


if __name__ == "__main__":
    unittest.main()
