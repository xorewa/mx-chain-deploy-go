#!/usr/bin/env python3
"""Independent replay of the U setup input before any paired funding release."""
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

source = Path(__file__).with_name("sp218_observations.py")
spec = importlib.util.spec_from_file_location("sp218_observations", source)
observations = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observations)


class PairedPrestateTest(unittest.TestCase):
    def test_native_readback_matches_on_both_arms_and_refuses_mismatch(self):
        manifests=[]
        rows=[]
        token_hash=hashlib.sha256(b'{"issuer":{},"same":{}}').hexdigest()
        coordinate={"hash":"a"*64,"nonce":4,"rootHash":"b"*64}
        meta_coordinate={"hash":"c"*64,"nonce":6,"rootHash":"d"*64}
        for schema in ("sp218-upstream-reference-v1", "f3-sealed-localnet-manifest-v1"):
            raw=(json.dumps({"schema":schema,"sp218_observation_segment":"ac-supply",
                             "sp218_feature_mode":"enabled"},sort_keys=True)+"\n").encode()
            manifests.append(raw)
            reads=[]
            for wallet in ("issuer","same"):
                for kind in ("account","guardian"):
                    value=({"address":wallet,"nonce":3 if wallet=="issuer" else 0,"balance":"7" if wallet=="issuer" else "0"}
                           if kind=="account" else {"guarded":False,"activeGuardian":None,"pendingGuardian":None})
                    reads.append({"spec":{"kind":kind,"wallet":wallet,"token":None,"nonce":None,
                                          "expected":{} if kind=="account" else {"guarded":False}},
                                  "observed":{"fixture":value,"response":{"data":{"blockInfo":coordinate}}},
                                  "projection":copy.deepcopy(value)})
            token_reads=[{"wallet":wallet,
                          "response":{"code":"successful","error":"","data":{"blockInfo":coordinate,"esdts":{}}},
                          "roles":{"code":"successful","error":"","data":{"blockInfo":meta_coordinate,"roles":{}}},
                          "role_status":{"erd_highest_final_nonce":6}}
                         for wallet in ("issuer","same")]
            rows.append({"kind":"sp218-prestate","manifest_sha256":hashlib.sha256(raw).hexdigest(),
                         "segment":"ac-supply","bindings":{},"reads":reads,"token_reads":token_reads,
                         "setup_token_state_sha256":token_hash})
        with patch.object(observations,"projection",side_effect=lambda spec,observed,bindings:observed["fixture"]):
            left=observations.paired_prestate_projection(rows[0],manifests[0],["issuer","same"])
            right=observations.paired_prestate_projection(rows[1],manifests[1],["issuer","same"])
            self.assertEqual(left,right)
            rows[1]["setup_token_state_sha256"]="b"*64
            with self.assertRaisesRegex(observations.ObservationFailure,"token state commitment"):
                observations.paired_prestate_projection(rows[1],manifests[1],["issuer","same"])
            rows[1]["setup_token_state_sha256"]=token_hash
            rows[1]["token_reads"][0]["roles"]["data"]["roles"]={"B-TOKEN":["ESDTRoleLocalBurn"]}
            with self.assertRaisesRegex(observations.ObservationFailure,"role metachain inventory"):
                observations.paired_prestate_projection(rows[1],manifests[1],["issuer","same"])
            rows[1]["token_reads"][0]["roles"]["data"]["roles"]={}
            rows[1]["token_reads"][0]["role_status"]["erd_highest_final_nonce"]=5
            with self.assertRaisesRegex(observations.ObservationFailure,"role metachain finality"):
                observations.paired_prestate_projection(rows[1],manifests[1],["issuer","same"])
            rows[1]["token_reads"][0]["role_status"]["erd_highest_final_nonce"]=6
            # Round 52 BlockInfo encodes nonce zero with `omitempty` at genesis.
            rows[1]["token_reads"][0]["roles"]["data"]["blockInfo"]={
                "hash":"c"*64,"rootHash":"d"*64}
            rows[1]["token_reads"][0]["role_status"]["erd_highest_final_nonce"]=0
            observations.paired_prestate_projection(rows[1],manifests[1],["issuer","same"])
            rows[1]["token_reads"][0]["role_status"]["erd_highest_final_nonce"]=6
            rows[1]["token_reads"][0]["roles"]["data"]["blockInfo"]=meta_coordinate
            rows[1]["reads"][0]["projection"]["nonce"]=4
            with self.assertRaisesRegex(observations.ObservationFailure,"prestate"):
                observations.paired_prestate_projection(rows[1],manifests[1],["issuer","same"])


def row(schema, feature):
    native = schema == "f3-sealed-localnet-manifest-v1" and feature == "enabled"
    receipt = {
        "schema": ("sp218-native-unmarked-setup-receipt-v1" if native else
                   "sp218-disabled-ordinary-prestate-receipt-v1" if schema == "f3-sealed-localnet-manifest-v1" else
                   "sp218-reference-ordinary-prestate-receipt-v1"),
        "manifest_sha256": "a" * 64,
        "segment": "ac-supply",
        "ordinary_token_state_sha256": "b" * 64,
        "issuer_nonce_before": 0,
        "setup_steps": [dict(id=(["01B", "01C", "01D"][i] if native else f"ordinary-{i+1}"),
                             signer="issuer", nonce=i, hash="c" * 64) for i in range(3)],
        "ordinary_accounts": {"issuer": {"nonce": 3, "balance": "7"},
                              "same": {"nonce": 0, "balance": "0"}},
    }
    if native:
        receipt["b_registration_hash"] = "c" * 64
    raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
    funding = {"setupReceiptRawBase64": base64.b64encode(raw).decode(),
               "setupReceiptSHA256": hashlib.sha256(raw).hexdigest()}
    manifest = {"schema": schema, "sp218_feature_mode": feature,
                "sp218_account_mode": "unmarked"}
    selected = {"name": "ac-supply", "wallets": ["issuer", "same"]}
    return receipt, funding, manifest, selected


class SetupPrestateTest(unittest.TestCase):
    def test_legacy_has_zero_prestate_and_no_receipt(self):
        selected = {"wallets": ["issuer", "same"]}
        self.assertEqual(observations.setup_prestate_for_funding({}, selected, "a" * 64, {}),
                         ({"issuer": {"nonce": 0, "balance": "0"},
                           "same": {"nonce": 0, "balance": "0"}}, None))
        with self.assertRaises(ValueError):
            observations.setup_prestate_for_funding({}, selected, "a" * 64,
                {"setupReceiptSHA256": "a" * 64})

    def test_enabled_registration_and_ordinary_reference_replay(self):
        for schema in ("f3-sealed-localnet-manifest-v1", "sp218-upstream-reference-v1"):
            receipt, funding, manifest, selected = row(schema, "enabled")
            accounts, token = observations.setup_prestate_for_funding(manifest, selected,
                                                                       "a" * 64, funding)
            self.assertEqual(accounts, receipt["ordinary_accounts"])
            self.assertEqual(token, receipt["ordinary_token_state_sha256"])
            if schema == "sp218-upstream-reference-v1":
                credited = {**receipt, "b_registration_hash": "c" * 64}
                raw = (json.dumps(credited, sort_keys=True, separators=(",", ":")) + "\n").encode()
                with self.assertRaises(ValueError):
                    observations.setup_prestate_for_funding(manifest, selected, "a" * 64,
                        {"setupReceiptRawBase64": base64.b64encode(raw).decode(),
                         "setupReceiptSHA256": hashlib.sha256(raw).hexdigest()})

    def test_disabled_candidate_uses_fresh_ordinary_genesis(self):
        receipt, funding, manifest, selected = row("f3-sealed-localnet-manifest-v1", "disabled")
        self.assertEqual(observations.setup_prestate_for_funding(manifest, selected,
                         "a" * 64, {}),
                         ({"issuer": {"nonce": 0, "balance": "0"},
                           "same": {"nonce": 0, "balance": "0"}}, None))
        with self.assertRaises(ValueError):
            observations.setup_prestate_for_funding(manifest, selected, "a" * 64, funding)
        for change in (dict(b_registration_hash="c" * 64),
                       dict(schema="sp218-native-unmarked-setup-receipt-v1")):
            bad = {**receipt, **change}
            raw = (json.dumps(bad, sort_keys=True, separators=(",", ":")) + "\n").encode()
            mutated = {"setupReceiptRawBase64": base64.b64encode(raw).decode(),
                       "setupReceiptSHA256": hashlib.sha256(raw).hexdigest()}
            with self.assertRaises(ValueError):
                observations.setup_prestate_for_funding(manifest, selected, "a" * 64, mutated)

    def test_receipt_is_pinned_and_nonce_chain_is_derived(self):
        receipt, funding, manifest, selected = row("f3-sealed-localnet-manifest-v1", "enabled")
        for mutated in ({**funding, "setupReceiptSHA256": "d" * 64},
                        {**funding, "setupReceiptRawBase64": "not base64"}):
            with self.assertRaises(ValueError):
                observations.setup_prestate_for_funding(manifest, selected, "a" * 64, mutated)
        receipt["setup_steps"][1]["nonce"] = 8
        raw = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
        funding = {"setupReceiptRawBase64": base64.b64encode(raw).decode(),
                   "setupReceiptSHA256": hashlib.sha256(raw).hexdigest()}
        with self.assertRaises(ValueError):
            observations.setup_prestate_for_funding(manifest, selected, "a" * 64, funding)

    def test_paired_projection_requires_same_ordinary_token_state(self):
        before = dict(segment="ac-supply", wallets=["issuer"], network={},
                      setup_token_state_sha256="a" * 64, funding=[], results=[])
        self.assertTrue(observations.compare_segment_results(before, dict(before)))
        with self.assertRaises(ValueError):
            observations.compare_segment_results(before,
                {**before, "setup_token_state_sha256": "b" * 64})
        with self.assertRaises(ValueError):
            observations.compare_segment_results({k:v for k,v in before.items() if k!="funding"},
                                                 {k:v for k,v in before.items() if k!="funding"})


if __name__ == "__main__":
    unittest.main()
