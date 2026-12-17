import importlib.util
import hashlib
import base64
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("p7_campaign", Path(__file__).with_name("p7-campaign-runner.py"))
campaign = importlib.util.module_from_spec(spec)
spec.loader.exec_module(campaign)


def operation():
    return {"id": "01", "authority": "F09-01", "steps": [
        {"id": "before", "kind": "read", "paths": ["/block/4294967295/by-hash/" + "ab" * 32 + "?withTxs=true"]},
        {"id": "after", "kind": "read", "paths": ["/block/4294967295/by-hash/" + "cd" * 32 + "?withTxs=true"]}],
        "assertions": [{"kind": "integer-delta", "left": "/after/balance",
                        "right": "/before/balance", "expected": 4}]}


class CampaignTest(unittest.TestCase):
    def test_op01_current_pointer_custody_and_original_are_required(self):
        issuer = "erd1" + "a" * 58
        intent, body, frame = "aa" * 32, "bb", "cc"
        operation = {"id": "01", "authority": "F09-01", "steps": [
            {"id": "pre", "kind": "read", "paths": []},
            {"id": "registration", "kind": "submit", "original": "op01-registration"},
            {"id": "breg", "kind": "procedure", "member": "p7/procedures/op01-breg.py"},
            {"id": "post", "kind": "read", "paths": []}], "assertions": []}
        plan = {"target_token": "TOKEN-a45040", "target_ceb_sha256": "cd" * 32,
                "issuer_address": issuer, "operations": [operation]}
        selection = {"schema": "x68-p7-step01-c01-c02-synthetic-r1-v1",
                     "C01": {"target_ceb": {"token": "TOKEN-a45040", "sha256": "cd" * 32,
                                             "current_pointer_installed": False},
                             "fresh_native_creation_token_match": True,
                             "consumed_intent_id_hex": intent,
                             "type_specific_body_hex": body, "certificate_frame_hex": frame,
                             "D1_consent_and_all_shard_role_effect": {},
                             "D2_current_profile_manifest_lineage": {}},
                     "C02": {"public_issuer_address_bech32": issuer,
                             "matching_signer_possession_proof": None,
                             "package_scoped_custody_appointment": {},
                             "funded_payer_prestate": {}},
                     "C03_C04": {"numerical_fee_refund_and_post_balance": {},
                                  "signed_original_hash": "ef" * 32}}
        with self.assertRaisesRegex(ValueError, "current C01"):
            campaign.validate_op01(plan, selection, Path("."), "ab" * 32)
        selection["C01"]["target_ceb"]["current_pointer_installed"] = True
        with self.assertRaisesRegex(ValueError, "signer custody"):
            campaign.validate_op01(plan, selection, Path("."), "ab" * 32)
        selection["C02"]["matching_signer_possession_proof"] = {"public": "proof"}
        tx = {"sender": issuer, "data": base64.b64encode(
            ("DRWARegisterToken@" + intent + "@" + body + "@" + frame).encode()).decode()}
        with patch.object(campaign.native, "load", return_value=(None, None, None,
                          {"signed_transaction": tx, "expected_hash": "ef" * 32})):
            campaign.validate_op01(plan, selection, Path("."), "ab" * 32)
            tx["sender"] = "erd1" + "b" * 58
            with self.assertRaisesRegex(ValueError, "does not bind issuer"):
                campaign.validate_op01(plan, selection, Path("."), "ab" * 32)

    def test_op01_breg_needs_first_leg_complete_context_and_final_observer(self):
        block_hash, parent = "ab" * 32, "cd" * 32
        observed = {"schema": "p7-op01-breg-v1", "original_hash": "ef" * 32,
                    "token": "TOKEN-a45040", "first_leg": "REGISTRATION_APPLIED",
                    "applied": {"effect_id": "01" * 32, "leg_id": "02" * 32,
                                "function": "ESDTUnSetBurnRoleForAll"},
                    "b_reg": {"hash": block_hash, "parent_hash": parent,
                              "root_hash": "12" * 32, "nonce": 9, "shard": 1},
                    "selected_context": {"complete": True, "b_reg_hash": block_hash,
                                         "parent_hash": parent, "shard": 1,
                                         "pre_hash": "34" * 32, "post_hash": "56" * 32,
                                         "genesis_hash": "78" * 32,
                                         "pre_nonce": 8, "post_nonce": 9,
                                         "domain_hex": "646f6d61696e"}}
        plan = {"target_token": "TOKEN-a45040",
                "breg_selection": {"domain_hex": "646f6d61696e"}}
        def read(_, role, path):
            self.assertEqual(role, "observer1")
            if path.startswith("/block/"):
                return {"block": {"hash": block_hash, "nonce": 9,
                                  "stateRootHash": "12" * 32,
                                  "shard": 1, "status": "on-chain"}}
            return {"status": {"erd_highest_final_nonce": 10}}
        with patch.object(campaign, "observer_request", read):
            campaign.verify_op01_breg(plan, {}, "ef" * 32, observed)
            observed["selected_context"]["complete"] = False
            with self.assertRaisesRegex(ValueError, "complete B_reg"):
                campaign.verify_op01_breg(plan, {}, "ef" * 32, observed)
            observed["selected_context"]["complete"] = True
            observed["first_leg"] = "REGISTRATION_CREDIT"
            with self.assertRaisesRegex(ValueError, "first native registration LEG"):
                campaign.verify_op01_breg(plan, {}, "ef" * 32, observed)
            observed["first_leg"] = "REGISTRATION_APPLIED"
            with patch.object(campaign, "observer_request", side_effect=[
                {"block": {"hash": "ff" * 32, "nonce": 9,
                           "shard": 1, "status": "on-chain"}},
                {"status": {"erd_highest_final_nonce": 10}}]):
                with self.assertRaisesRegex(ValueError, "independently final"):
                    campaign.verify_op01_breg(plan, {}, "ef" * 32, observed)

    def test_runner_invocation_does_not_mutate_sealed_members(self):
        source = Path(__file__).parent
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            for name, selected in (("p7-campaign-runner.py", "campaign-runner.py"),
                                   ("p7-native-runner.py", "native-runner.py"),
                                   ("p7-static-review.py", "p7-static-review.py")):
                shutil.copyfile(source / name, target / selected)
            (target / "manifest.json").write_text("{}")
            manifest_sha = hashlib.sha256((target / "manifest.json").read_bytes()).hexdigest()
            result = subprocess.run([sys.executable, str(target / "campaign-runner.py"),
                                     "preflight", str(target), manifest_sha],
                                    env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse((target / "__pycache__").exists())

    def test_numeric_oracle_catches_wrong_fee_or_credit(self):
        selected = operation()
        campaign.validate_operation(selected, {"members": {}})
        capture = {"before": {"balance": "10"}, "after": {"balance": "14"}}
        campaign.assert_results(capture, selected["assertions"])
        capture["after"]["balance"] = 15
        with self.assertRaisesRegex(ValueError, "numeric oracle failed"):
            campaign.assert_results(capture, selected["assertions"])
        capture["after"]["balance"] = "014"
        with self.assertRaisesRegex(ValueError, "canonical nonnegative integer"):
            campaign.assert_results(capture, selected["assertions"])
        self.assertEqual(campaign.assert_results({"after": {"balance": "14"}},
                         [{"kind": "integer-eq", "left": "/after/balance", "expected": 14}]), None)
        with self.assertRaisesRegex(ValueError, "numeric oracle failed"):
            campaign.assert_results({"after": {"balance": "15"}},
                                    [{"kind": "integer-eq", "left": "/after/balance", "expected": 14}])

    def test_missing_or_unselected_oracle_refuses(self):
        selected = operation()
        selected["assertions"][0].pop("expected")
        with self.assertRaisesRegex(ValueError, "assertion fields differ"):
            campaign.validate_operation(selected, {"members": {}})
        selected = operation()
        selected["assertions"][0]["left"] = "/missing/balance"
        with self.assertRaisesRegex(ValueError, "absent step"):
            campaign.validate_operation(selected, {"members": {}})
        selected = operation()
        selected["id"] = "02"
        selected["assertions"] = [{"kind": "eq", "left": "/after/token",
                                   "right": "/OP01/send/token"}]
        campaign.validate_operation(selected, {"members": {}})
        campaign.assert_results({"after": {"token": "TOKEN-1"},
                                 "OP01": {"send": {"token": "TOKEN-1"}}}, selected["assertions"])
        selected["assertions"][0]["right"] = "/OP03/send/token"
        with self.assertRaisesRegex(ValueError, "absent step"):
            campaign.validate_operation(selected, {"members": {}})

    def test_fault_requires_sealed_procedure(self):
        selected = operation()
        selected["steps"].append({"id": "fault", "kind": "procedure",
                                  "member": "p7/procedures/receipt-fault.py", "args": [],
                                  "timeout_seconds": 60})
        with self.assertRaisesRegex(ValueError, "sealed procedure differs"):
            campaign.validate_operation(selected, {"members": {}})

    def test_observer_route_stays_on_selected_loopback_role(self):
        selected = operation()
        selected["steps"].append({"id": "head", "kind": "observer-read", "role": "observer3",
                                  "paths": ["/block/by-nonce/12?withTxs=true&withLogs=true",
                                            "/node/status"]})
        campaign.validate_operation(selected, {"members": {}})
        manifest = {"roles": [{"id": "observer3", "argv": ["-rest-api-interface", "0.0.0.0:10003"]}]}
        with patch.object(campaign.urllib.request, "build_opener") as opener:
            with self.assertRaisesRegex(ValueError, "not selected loopback"):
                campaign.observer_request(manifest, "observer3", "/node/status")
            opener.assert_not_called()
        selected["steps"][-1]["paths"] = ["http://public.example/node/status"]
        with self.assertRaisesRegex(ValueError, "sealed observer read route differs"):
            campaign.validate_operation(selected, {"members": {}})

    def test_authority_refusal_precedes_any_native_request(self):
        selected = operation()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "manifest.json").write_text("{}")
            authority = root / "authority.json"
            authority.write_text('{"schema":"p7-round47-authority-v1","grants":[]}')
            with patch.object(campaign.native, "request") as request:
                with self.assertRaisesRegex(ValueError, "exact operation authority absent"):
                    campaign.run(root, {}, "ab" * 32, selected, root / "OP01",
                                 authority, campaign.digest(authority.read_bytes()))
                request.assert_not_called()

    def test_no_drwa_original_is_submitted_before_an_enforced_chain(self):
        """Same class as R8 OP01 (C-META01): the campaign submitted DRWA originals ungated."""
        selected = {"id": "01", "authority": "F09-01", "steps": [
            {"id": "registration", "kind": "submit", "original": "op01-registration"}], "assertions": []}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "manifest.json").write_text("{}")
            authority = root / "authority.json"
            authority.write_text('{"schema":"p7-round47-authority-v1","grants":["F09-01"],"manifest_sha256":"'
                                 + campaign.digest(b"{}") + '","plan_sha256":"' + "ab" * 32 + '"}')
            refused = ValueError("DRWA enforcement not observed within the sealed bound; nothing signed")
            with patch.object(campaign, "await_drwa_enforcement", side_effect=refused) as gate, \
                    patch.object(campaign.native, "submit") as submit, patch.object(campaign.native, "load") as load:
                with self.assertRaisesRegex(ValueError, "DRWA enforcement not observed"):
                    campaign.run(root, {}, "ab" * 32, selected, root / "OP01",
                                 authority, campaign.digest(authority.read_bytes()))
                gate.assert_called_once()
                submit.assert_not_called()
                load.assert_not_called()
            self.assertFalse((root / "p7-campaign-attempts").exists())

    def test_campaign_gate_is_the_op01_enforcement_gate(self):
        calls = []

        class Gate:
            @staticmethod
            def enforcement_requirement(root, manifest):
                calls.append(("requirement", root, manifest))
                return {"rounds": 1}

            @staticmethod
            def await_enforcement(io, manifest, run_root):
                calls.append(("await", io.enforcement_requirement(manifest), run_root))
                return {"status": "fixture"}

        with patch.object(campaign, "drwa_enforcement_gate", return_value=Gate):
            self.assertEqual(campaign.await_drwa_enforcement(Path("assembly"), {"m": 1}, Path("run")),
                             {"status": "fixture"})
        self.assertEqual(calls, [("requirement", Path("assembly"), {"m": 1}),
                                 ("await", {"rounds": 1}, Path("run"))])
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(campaign, "__file__", str(Path(directory) / "campaign-runner.py")):
            with self.assertRaisesRegex(ValueError, "DRWA enforcement gate unavailable"):
                campaign.drwa_enforcement_gate()
        gate = campaign.drwa_enforcement_gate()
        self.assertTrue(callable(gate.await_enforcement) and callable(gate.enforcement_requirement))


if __name__ == "__main__":
    unittest.main()
