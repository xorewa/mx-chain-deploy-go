"""Offline in-process four-step OP01 transport; no key or listener is used."""
import ast
import copy
import io as bytes_io
import urllib.error
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import test_p7_op01_compose

MODULE = Path(__file__).with_name("p7-op01-runner.py")
spec = importlib.util.spec_from_file_location("p7_op01_runner", MODULE)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)
proof_spec = importlib.util.spec_from_file_location("op01_breg_proof", MODULE.with_name("op01-breg.py"))
proof_module = importlib.util.module_from_spec(proof_spec)
proof_spec.loader.exec_module(proof_module)


def leaf_value(value, key_hex, address):
    owner = (bytes([255]) * 32 if address == runner.SYSTEM_ACCOUNT else
             bytes([0] * 9 + [1] + [0] * 19 + [2, 255, 255]))
    raw = bytes.fromhex(value) + bytes.fromhex(key_hex) + owner
    return (proof_module.records.varint(2 << 3 | 2) +
            proof_module.records.varint(len(raw)) + raw + b"\x01").hex()
native_spec = importlib.util.spec_from_file_location("p7_native_op01_transport", MODULE.with_name("p7-native-runner.py"))
native_transport = importlib.util.module_from_spec(native_spec)
native_spec.loader.exec_module(native_transport)


def plan():
    rows = []
    for number, (ident, call, signer, count) in enumerate(runner.STEPS, 1):
        args = ["aa"] * count
        if ident == "01B":
            args[2] = {"from_step": "01A", "pointer": "/readbacks/native/data/value"}
        if ident == "01C":
            args[0] = {"from_step": "01B", "pointer": "/readbacks/native/data/value"}
        if ident == "01D":
            args[0] = {"from_step": "01C", "pointer": "/readbacks/native/data/value"}
        oracle = [
            {"id": "native-result", "kind": "eq", "left": "/receipt/transaction/status", "expected": "success"},
            {"id": "finality", "kind": "eq", "left": "/finality/canonical", "expected": True},
            {"id": "header-root", "kind": "same", "left": "/root_hash", "right": "/header/stateRootHash"},
            {"id": "payer-balance", "kind": "integer-eq", "left": "/readbacks/payer/data/balance", "expected": 1000 - number * 10},
            {"id": "fee", "kind": "integer-eq", "left": "/receipt/transaction/fee", "expected": 10},
            {"id": "refund", "kind": "integer-eq", "left": "/settlement/refund", "expected": 2},
            {"id": "native-record", "kind": "present", "left": "/native_record/value"},
            {"id": "receipt", "kind": "same", "left": "/tx_hash", "right": "/receipt/transaction/hash"},
            {"id": "account-proof", "kind": "present", "left": "/readbacks/account-proof/data/proof"},
            {"id": "native-decoded", "kind": "eq", "left": "/decoded_record/verified", "expected": True},
            {"id": "pre-balance", "kind": "integer-eq", "left": "/prestate/balance", "expected": 1000 - (number - 1) * 10},
            {"id": "pre-nonce", "kind": "integer-eq", "left": "/prestate/nonce", "expected": number},
            {"id": "fee-accumulator", "kind": "integer-eq", "left": "/readbacks/accumulator/data/block/accumulatedFees", "expected": 10},
        ]
        if ident == "01D":
            oracle += [
                {"id": "b-reg", "kind": "eq", "left": "/breg/first_leg", "expected": "REGISTRATION_APPLIED"},
                {"id": "selected-meta", "kind": "present", "left": "/breg/selected_context"},
            ]
        rows.append({"id": ident, "call": call, "signer_index": signer,
                     "sender": runner.ADDR[signer], "receiver": runner.ESDT_SYSTEM_CONTRACT,
                     "arguments": args, "nonce": number, "value": "1000" if ident == "01D" else "0",
                     "gas_price": 1, "gas_limit": 12, "poll_attempts": 2,
                     "poll_interval_seconds": 1, "observer": "observer0", "oracle": oracle,
                     "native_record_key": "aa", "native_record_observer": "observer3",
                     "record_context": {"fixture": "synthetic in-process only"},
                     "related_record_keys": {},
                     "record_decoder": f"p7/procedures/op01-{ident.lower()}-record.py",
                     "payer_observer": "observer0",
                     "readbacks": [
                         {"id": "payer", "source": "observer0", "route": "/address/" + runner.ADDR[signer] + "/balance?onFinalBlock=true"},
                         {"id": "native", "source": "gateway", "route": "/block/by-hash/{block_hash}?withTxs=true"},
                         {"id": "account-proof", "source": "observer0", "route": "/proof/root-hash/{payer_root_hash}/address/" + runner.ADDR[signer]},
                         {"id": "accumulator", "source": "gateway", "route": "/block/by-hash/{block_hash}?withTxs=true"},
                         {"id": "breg", "source": "gateway", "route": "/block/by-hash/{block_hash}?withTxs=true"},
                     ]})
    return {"schema": "p7-op01-four-step-v1", "scope": "SYNTHETIC-LOOPBACK-ONLY",
            "f5_public_manifest_sha256": "9524eda9abf03fd67d5013d223d8332140a8bfd4c483e95dcf76428de3acb5d1",
            "f5_seal_receipt_sha256": "cea4bf4c38c39d501714d478fbaf87c3a524ee643e2fd7edac1d8df1d6e6cbe2",
            "genesis_appointment_sha256": "a" * 64, "x70_c04_sha256": "b" * 64,
            "node_commit": "88dcbe365e42e2750b36285aea2024328127c1f0",
            "factory_costs": {"ProgrammeEnrolmentGas": 255404800,
                              "IssuerAdmissionGas": 185000000, "IntentGas": 351000000},
            "system_contract_address": runner.ESDT_SYSTEM_CONTRACT, "chain_id": "local-testnet",
            "version": 1, "target_token": "TOKEN-a45040",
            "breg_procedure": "p7/procedures/op01-breg.py",
            "breg_selection": {"shard": 0, "genesis_shard_hash": "aa" * 32,
                               "genesis_meta_hash": "bb" * 32,
                               "domain_hex": "73796e7468657469632d66697874757265", "poll_attempts": 2,
                               "poll_interval_seconds": 1, "max_wall_seconds": 240}, "steps": rows}


def provisioned(out):
    """The launch view provisions the assembly's attempt journal before the runner starts."""
    (Path(out).parent / "p7-op01-attempts").mkdir(mode=0o700, exist_ok=True)
    return out


class FixtureIO:
    op01_breg = proof_module
    def __init__(self):
        self.signed = []
        self.posted = []
        self.current = None

    def time_limits(self, manifest, plan):
        # Far from both ends: the time budget never binds unless a test sets it.
        self.time_limit_calls = getattr(self, "time_limit_calls", 0) + 1
        now = time.time()
        return {"launch_unix": now - 60, "lifetime_seconds": 600, "node_end_unix": now + 10 ** 6,
                "proof_end_unix": now + 10 ** 6}

    def sign(self, index, tx):
        self.signed.append((index, tx))
        return {**tx, "signature": "ab" * 64}, f"{len(self.signed):064x}"

    def request(self, path, payload=None, *, deadline=None, late_path=None):
        if path == "/network/config":
            return {"config": {"erd_chain_id": "local-testnet"}}
        if path == "/transaction/send":
            self.current = json.loads(payload)
            self.posted.append(self.current)
            return {"txHash": f"{len(self.posted):064x}"}
        if path == "/transaction/" + "00" * 32 + "/process-status":
            # The gateway's captured answer for a hash no observer knows (R8 READ-ROUTES).
            raise urllib.error.HTTPError("http://127.0.0.1:7950" + path, 500, "Internal Server Error", {},
                                         bytes_io.BytesIO(b'{"data":null,"error":"transaction not found",'
                                                          b'"code":"internal_issue"}'))
        if path.endswith("/process-status"):
            return {"status": "success"}
        if path.startswith("/transaction/") and path.endswith("?withResults=true"):
            index = len(self.posted)
            return {"transaction": {**self.current, "hash": f"{index:064x}",
                    "status": "success", "blockHash": f"{index + 100:064x}",
                    "blockNonce": index, "fee": "10", "initiallyPaidFee": "12"}}
        if path.endswith("/balance?onFinalBlock=true"):
            return {"balance": str(1000 - len(self.posted) * 10),
                    "blockInfo": {"nonce": len(self.posted), "hash": f"{len(self.posted) + 100:064x}", "rootHash": "dc" * 32}}
        if path.startswith("/block/by-hash/"):
            index = len(self.posted)
            return {"value": f"{index + 10:02x}", "first_leg": "REGISTRATION_APPLIED",
                    "block": {"accumulatedFees": "10"},
                    "selected_meta_context": "ab"}
        if path.startswith("/proof/root-hash/"):
            return {"proof": ["ab"]}
        raise AssertionError(path)

    # An already enforced chain: V3 blocks of epoch 2 on every round (C-META01).
    enforcement_observers = {"observerE": 0}

    def enforcement_requirement(self, manifest):
        return {"enforcement_epoch": 2, "rounds": 3, "missed_round_allowance": 0, "bound_seconds": 30, "poll_seconds": 0,
                "observers": dict(self.enforcement_observers)}

    def enforced_chain(self, role, path):
        if path == "/network/status":
            return {"status": {"erd_highest_final_nonce": 40}}
        nonce = int(path.split("/block/by-nonce/", 1)[1].split("?", 1)[0])
        return {"block": {"nonce": nonce, "shard": self.enforcement_observers[role], "epoch": 2,
                          "round": nonce + 5, "lastExecutionResult": {"headerNonce": nonce - 1}}}

    def observe(self, manifest, role, path):
        if role in self.enforcement_observers:
            return self.enforced_chain(role, path)
        index = len(self.posted)
        if path == "/network/status":
            return {"status": {"erd_highest_final_nonce": index}}
        if path.startswith("/address/"):
            if path.endswith("?onFinalBlock=true") and "/address/" in path and "/" not in path.split("/address/", 1)[1].split("?", 1)[0]:
                return {"account": {"address": path.split("/address/", 1)[1].split("?", 1)[0],
                                    "nonce": index + 1, "balance": str(1000 - index * 10)},
                        "blockInfo": {
                        "nonce": index, "hash": f"{index + 100:064x}", "rootHash": "dc" * 32}}
            if path.endswith("/balance?onFinalBlock=true"):
                return {"balance": str(1000 - index * 10), "blockInfo": {
                        "nonce": index, "hash": f"{index + 100:064x}", "rootHash": "dc" * 32}}
            return {"value": f"{index + 10:02x}", "blockInfo": {
                    "nonce": index, "hash": f"{index + 100:064x}", "rootHash": "cd" * 32}}
        if path.startswith("/proof/root-hash/"):
            if "/key/" not in path:
                return {"proof": ["ab"], "value": "cd"}
            account = bytes([0x22, 32]) + bytes.fromhex("ef" * 32)
            main = (bytes([0x12, len(account)]) + account + b"\x01").hex()
            address = path.split("/address/", 1)[1].split("/key/", 1)[0]
            data = leaf_value(f"{index + 10:02x}", path.rsplit("/key/", 1)[1], address)
            return {"value": f"{index + 10:02x}", "dataTrieRootHash": "ef" * 32,
                    "proofs": {"mainProof": [main], "dataTrieProof": [data]}}
        return {"block": {"hash": f"{index + 100:064x}", "status": "on-chain",
                          "stateRootHash": "cd" * 32, "nonce": index}}

    def prestate(self, manifest, row):
        index = len(self.posted)
        return {"balance": str(1000 - index * 10), "nonce": index + 1,
                "block_info": {"nonce": index, "hash": f"{index + 100:064x}",
                               "rootHash": "dc" * 32}, "observer": "observer0"}

    def breg(self, manifest, plan, tx_hash, capture, folder):
        return {"schema": "p7-op01-breg-v1", "original_hash": tx_hash,
                "token": plan["target_token"], "first_leg": "REGISTRATION_APPLIED",
                "selected_context": {"complete": True}}

    def breg_prestate(self, manifest):
        return {"observer0": 0, "observer1": 0, "observer2": 0}

    def native_record(self, manifest, row, earlier, folder):
        return {"key": "aa", "value": "01", "proof_verified": True,
                "related": {}, "block_info": {"nonce": len(self.posted)}}

    def verify_account_proof(self, manifest, role, root, address, proof):
        return bool(proof) and root in ("dc" * 32, "cd" * 32, "ef" * 32)

    def decode_record(self, row, capture):
        return {"verified": True, "record": {"value": capture["native_record"]["value"]}}


class FourStepFixtureTest(unittest.TestCase):
    def test_round49_account_prestate_uses_one_response_and_refuses_wrong_coordinate(self):
        selected = plan()["steps"][0]
        address = selected["sender"]
        route = f"/address/{address}?onFinalBlock=true"
        io = runner.NativeIO.__new__(runner.NativeIO)
        replies = []

        def observe(_manifest, role, path):
            replies.append((role, path))
            return {"account": {"address": address, "nonce": 0, "balance": "1000"},
                    "blockInfo": {"nonce": 2, "hash": "ab" * 32, "rootHash": "cd" * 32}}

        io.observe = observe
        observed = io.prestate({}, selected)
        self.assertEqual((observed["nonce"], observed["balance"]), (0, "1000"))
        self.assertEqual(replies, [(selected["payer_observer"], route)])
        for mutant in (lambda value: value["account"].update(address=runner.ADDR[1]),
                       lambda value: value["blockInfo"].pop("rootHash")):
            altered = observe(None, None, None)
            mutant(altered)
            io.observe = lambda _manifest, _role, _path, item=altered: item
            with self.assertRaisesRegex(ValueError, "one final coordinate"):
                io.prestate({}, selected)

    def test_round49_receipt_has_derived_refund_and_node_block_fee_field(self):
        class DirectBlock(FixtureIO):
            def observe(self, manifest, role, path):
                if path.startswith("/block/by-hash/"):
                    self.assert_role = role
                    return {"block": {"accumulatedFees": "10"}, "value": "0b"}
                return super().observe(manifest, role, path)

        selected = plan()["steps"][0]
        for entry in selected["readbacks"]:
            if entry["id"] in ("native", "accumulator"):
                entry["source"] = "observer3"
        io = DirectBlock()
        signed, tx_hash = io.sign(0, runner.unsigned(selected, plan(), {}, io.prestate({}, selected)))
        with tempfile.TemporaryDirectory() as folder:
            capture = runner.capture_step(io, {}, selected, signed, tx_hash,
                                          io.prestate({}, selected), Path(folder))
            self.assertEqual(capture["settlement"]["refund"], 2)
            self.assertNotIn("refund", capture["receipt"]["transaction"])
            self.assertEqual(capture["readbacks"]["accumulator"]["data"]["block"]["accumulatedFees"], "10")
            self.assertEqual(io.assert_role, "observer3")
            self.assertTrue((Path(folder) / "SETTLEMENT.json").is_file())

    def test_preflight_reaches_unsigned_first_step_without_sign_or_send(self):
        class ReadOnly(FixtureIO):
            def __init__(self, assembly):
                super().__init__()
                self.assembly = assembly

            def genesis_preflight(self, manifest, selected):
                return {"verified": True}

            def sign(self, index, tx):
                raise AssertionError("preflight signed")

            def request(self, path, payload=None, *, deadline=None, late_path=None):
                if path == "/transaction/send":
                    raise AssertionError("preflight submitted")
                return super().request(path, payload, deadline=deadline, late_path=late_path)

        selected = plan()
        selected["binding_schema"] = "op01-native-keys-v1"
        with tempfile.TemporaryDirectory() as temp:
            io = ReadOnly(Path(temp))
            out = provisioned(Path(temp) / "preflight")
            runner.preflight_before_sign(selected, {}, io, out)
            result = json.loads((out / "RESULT.json").read_text())
            self.assertEqual(result["status"], "PRE-SIGNATURE-READY; NO SIGNING OR SUBMISSION")
            self.assertEqual(result["step"], "01A")
            self.assertFalse(io.signed)
            self.assertFalse(io.posted)
            self.assertEqual(list((Path(temp) / "p7-op01-attempts").iterdir()), [])
            self.assertEqual(result["receipt_window_rehearsal"]["pending_polls"], 2)
            self.assertEqual(sorted(p.name for p in (out / "01A-enrolment").iterdir()),
                             ["PRESTATE.json", "REHEARSAL-PROCESS-STATUS-0000.json",
                              "REHEARSAL-PROCESS-STATUS-0001.json"])

        class KnowsEverything(ReadOnly):
            def request(self, path, payload=None, *, deadline=None, late_path=None):
                if path.endswith("/process-status"):
                    return {"status": "success"}
                return super().request(path, payload, deadline=deadline, late_path=late_path)

        with tempfile.TemporaryDirectory() as temp:
            io = KnowsEverything(Path(temp))
            with self.assertRaisesRegex(ValueError, "did not observe the pending answer"):
                runner.preflight_before_sign(selected, {}, io, provisioned(Path(temp) / "preflight"))
            self.assertFalse(io.signed or io.posted)

    def test_preflight_refuses_prior_attempt_and_wrong_c04(self):
        class ReadOnly(FixtureIO):
            def __init__(self, assembly):
                super().__init__()
                self.assembly = assembly

            def genesis_preflight(self, manifest, selected):
                return {"verified": True}

        selected = plan()
        selected["binding_schema"] = "op01-native-keys-v1"
        with tempfile.TemporaryDirectory() as temp:
            io = ReadOnly(Path(temp))
            selected["steps"][0]["oracle"][-2]["expected"] = 999
            with self.assertRaisesRegex(ValueError, "selected C04 payer prestate differs"):
                runner.preflight_before_sign(selected, {}, io, provisioned(Path(temp) / "wrong"))
            self.assertTrue((Path(temp) / "wrong/ABORT.json").is_file())
        with tempfile.TemporaryDirectory() as temp:
            io = ReadOnly(Path(temp))
            (Path(temp) / "p7-op01-attempts").mkdir()
            (Path(temp) / "p7-op01-attempts/01A.json").write_text("ambiguous")
            with self.assertRaisesRegex(ValueError, "previous OP01 original"):
                runner.preflight_before_sign(plan(), {}, io, Path(temp) / "attempt")
            self.assertFalse((Path(temp) / "attempt/RESULT.json").exists())

    def test_invalid_01b_certificate_or_01c_proof_stops_before_next_signature(self):
        class RefusedNative(FixtureIO):
            def __init__(self, refused_step):
                super().__init__()
                self.refused_step = refused_step

            def request(self, path, payload=None, *, deadline=None, late_path=None):
                result = super().request(path, payload, deadline=deadline, late_path=late_path)
                if path.startswith("/transaction/") and path.endswith("?withResults=true") and \
                        len(self.posted) == self.refused_step:
                    result["transaction"]["status"] = "fail"
                return result

        for step, completed in ((2, ["01A"]), (3, ["01A", "01B"])):
            with self.subTest(refused_step=step), tempfile.TemporaryDirectory() as temp:
                io = RefusedNative(step)
                out = Path(temp) / "STEP-01"
                with self.assertRaisesRegex(ValueError, "native receipt execution status differs"):
                    runner.execute(plan(), {}, io, provisioned(out))
                self.assertEqual(len(io.signed), step)
                self.assertEqual(len(io.posted), step)
                self.assertEqual(json.loads((out / "ABORT.json").read_text())["completed"],
                                 completed)
                self.assertFalse((out / runner.FOLDERS["01D"]).exists())

    def test_wrong_01b_standing_or_01c_current_lineage_stops_next_signature(self):
        class RefusedRecord(FixtureIO):
            def __init__(self, refused_step):
                super().__init__()
                self.refused_step = refused_step

            def decode_record(self, row, capture):
                if row["id"] == self.refused_step:
                    raise ValueError("native record current lineage or standing differs")
                return super().decode_record(row, capture)

        for step, count in (("01B", 2), ("01C", 3)):
            with self.subTest(refused_step=step), tempfile.TemporaryDirectory() as temp:
                io = RefusedRecord(step)
                out = Path(temp) / "STEP-01"
                with self.assertRaisesRegex(ValueError, "current lineage or standing differs"):
                    runner.execute(plan(), {}, io, provisioned(out))
                self.assertEqual(len(io.signed), count)
                self.assertFalse((out / runner.FOLDERS["01D"]).exists())
                self.assertTrue((out / "ABORT.json").is_file())

    def test_exact_01d_postflight_refusal_preserves_without_completion(self):
        class ExactFixture(FixtureIO):
            def genesis_preflight(self, manifest, selected):
                return {"verified": True}

        packet = plan()
        packet["binding_schema"] = "op01-native-keys-v1"
        io = ExactFixture()
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(runner, "native_record", side_effect=lambda io, manifest,
                                  selected, row, earlier, captured, folder:
                                  io.native_record(manifest, row, earlier, folder)), \
                mock.patch.object(runner, "registration_postflight",
                                  side_effect=ValueError("creator-returned token differs")):
            out = Path(temp) / "STEP-01"
            with self.assertRaisesRegex(ValueError, "creator-returned token differs"):
                runner.execute(packet, {}, io, provisioned(out))
            self.assertEqual(len(io.signed), 4)
            self.assertEqual(json.loads((out / "ABORT.json").read_text())["completed"],
                             ["01A", "01B", "01C"])
            self.assertTrue((out / runner.FOLDERS["01D"] / "DECODED_RECORD.json").is_file())
            self.assertFalse((out / "RESULT.json").exists())

    def test_r8_no_signature_before_an_enforced_chain(self):
        """R8 sent 01A in epoch 0; with the C-META01 Node fix that is a denial, before it a metachain halt."""
        class Chain(FixtureIO):
            enforcement_observers = {"gate-observer0": 0, "gate-observer3": 4294967295}

            def __init__(self, blocks):
                super().__init__()
                self.blocks, self.reads = blocks, []

            def genesis_preflight(self, manifest, selected):
                return {"verified": True}

            def enforced_chain(self, role, path):
                self.reads.append((role, path))
                shard = self.enforcement_observers[role]
                final, blocks = self.blocks(shard)
                if path == "/network/status":
                    return {"status": {"erd_highest_final_nonce": final}}
                nonce = int(path.split("/block/by-nonce/", 1)[1].split("?", 1)[0])
                return {"block": dict(blocks(nonce), nonce=nonce, shard=shard)}

        def chain(epoch, v3=True, gap=0, meta_epoch=None, final=40):
            def blocks(shard):
                e = meta_epoch if (shard == 4294967295 and meta_epoch is not None) else epoch
                def at(nonce):
                    block = {"epoch": e, "round": nonce + 5 + (gap if nonce == final else 0)}
                    if v3:
                        block["lastExecutionResult"] = {"headerNonce": nonce - 1}
                    return block
                return final, at
            return blocks

        selected = plan()
        selected["binding_schema"] = "op01-native-keys-v1"
        for label, blocks, ok in (
                ("epoch 0 legacy (R8)", chain(0, v3=False), False),
                ("enforcement epoch without V3 headers", chain(2, v3=False), False),
                ("metachain still before enforcement", chain(2, meta_epoch=1), False),
                ("a missed round inside the window (fixture allowance 0)", chain(2, gap=1), False),
                ("too few committed blocks", chain(2, final=2), False),
                ("enforced and consecutive", chain(2), True)):
            for entry in (runner.preflight_before_sign, runner.execute):
                clock = [0.0]

                def sleep(seconds):
                    clock[0] += max(seconds, 1.0)

                with self.subTest(label=label, entry=entry.__name__), tempfile.TemporaryDirectory() as temp, \
                        mock.patch.object(runner.time, "sleep", side_effect=sleep), \
                        mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]):
                    io = Chain(blocks)
                    out = provisioned(Path(temp) / "op01")
                    packet = selected if entry is runner.preflight_before_sign else plan()
                    if ok:
                        entry(packet, {}, io, out)
                        self.assertEqual(len(io.signed), 0 if entry is runner.preflight_before_sign else 4)
                        record = json.loads((out / "ENFORCEMENT.json").read_text())
                        self.assertEqual(record["status"], "ENFORCED; COMMITTED V3 BLOCKS WITHIN THE MISSED-ROUND ALLOWANCE")
                        self.assertEqual(sorted(row["shard"] for row in record["observed"]), [0, 4294967295])
                    else:
                        with self.assertRaisesRegex(ValueError, "DRWA enforcement not observed within the sealed bound"):
                            entry(packet, {}, io, out)
                        self.assertFalse(io.signed)
                        self.assertFalse(io.posted)
                        self.assertEqual(list((Path(temp) / "p7-op01-attempts").iterdir()), [])
                        self.assertEqual(json.loads((out / "ENFORCEMENT.json").read_text())["status"],
                                         "NOT ENFORCED WITHIN BOUND; NOTHING SIGNED")
                    self.assertTrue(all(role in Chain.enforcement_observers for role, _ in io.reads))

    def test_every_await_enforcement_condition_refuses_on_its_own(self):
        """C-REV-DR55 recheck: one refusing case per guard; each kills that guard's mutant."""
        E, N, FINAL = 2, 3, 40
        observers = {"gate-a": 0, "gate-b": 4294967295}

        def good(role, nonce):
            return {"nonce": nonce, "shard": observers[role], "epoch": E, "round": nonce + 5,
                    "lastExecutionResult": {"headerNonce": nonce - 1}}

        def at(role_selected, which, change):
            # change applies to the "top" (nonce FINAL) or "base" (nonce FINAL - N) block of one role
            def blocks(role, nonce):
                block = good(role, nonce)
                target = FINAL if which == "top" else FINAL - N
                if role == role_selected and nonce == target:
                    block = change(block)
                return block
            return blocks

        def without(key):
            return lambda block: {k: v for k, v in block.items() if k != key}

        cases = (
            ("C1 no block object", at("gate-a", "top", lambda b: None)),
            ("C2 stale top nonce", at("gate-a", "top", lambda b: dict(b, nonce=FINAL - 1))),
            ("C3 top from the wrong shard", at("gate-a", "top", lambda b: dict(b, shard=1))),
            ("C3 base from the wrong shard", at("gate-b", "base", lambda b: dict(b, shard=0))),
            ("C4 epoch not an integer", at("gate-a", "top", lambda b: dict(b, epoch="2"))),
            ("C5/C9 base in epoch enforcement-1", at("gate-a", "base", lambda b: dict(b, epoch=E - 1))),
            ("C6 round not an integer", at("gate-a", "top", lambda b: dict(b, round=None))),
            ("C7/C9 base without lastExecutionResult", at("gate-a", "base", without("lastExecutionResult"))),
            ("C8 top without lastExecutionResult", at("gate-b", "top", without("lastExecutionResult"))),
            ("C10 a missed round beyond the allowance (0 here)", at("gate-a", "top", lambda b: dict(b, round=b["round"] + 1))),
            ("C13 first observer unready, last ready", at("gate-a", "top", lambda b: dict(b, epoch=E - 1))),
        )

        class Chain(FixtureIO):
            def __init__(self, blocks, final=FINAL, status=None):
                super().__init__()
                self.blocks, self.final, self.status, self.reads = blocks, final, status, []

            def enforcement_requirement(self, manifest):
                return {"enforcement_epoch": E, "rounds": N, "missed_round_allowance": 0, "bound_seconds": 5, "poll_seconds": 1,
                        "observers": dict(observers)}

            def genesis_preflight(self, manifest, selected):
                return {"verified": True}

            def observe(self, manifest, role, path):
                self.reads.append((role, path))
                if path == "/network/status":
                    return self.status if self.status is not None else {"status": {"erd_highest_final_nonce": self.final}}
                nonce = int(path.split("/block/by-nonce/", 1)[1].split("?", 1)[0])
                return {"block": self.blocks(role, nonce)}

        def refused(io, message="DRWA enforcement not observed within the sealed bound"):
            clock = [0.0]

            def sleep(seconds):
                clock[0] += 1
                if clock[0] > 50:
                    raise AssertionError("the bounded wait did not stop at its bound")

            with tempfile.TemporaryDirectory() as temp, \
                    mock.patch.object(runner.time, "sleep", side_effect=sleep), \
                    mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]):
                out = provisioned(Path(temp) / "op01")
                with self.assertRaisesRegex(ValueError, message):
                    runner.execute(plan(), {}, io, out)
                self.assertFalse(io.signed)
                self.assertFalse(io.posted)
                self.assertEqual(list((Path(temp) / "p7-op01-attempts").iterdir()), [])
                status = json.loads((out / "ENFORCEMENT.json").read_text())["status"] if (out / "ENFORCEMENT.json").exists() else None
                return status

        for label, blocks in cases:
            with self.subTest(case=label):
                self.assertEqual(refused(Chain(blocks)), "NOT ENFORCED WITHIN BOUND; NOTHING SIGNED")
        with self.subTest(case="C11 fewer committed blocks than the window: no negative read"):
            io = Chain(at("gate-a", "top", lambda b: b), final=N - 1)
            self.assertEqual(refused(io), "NOT ENFORCED WITHIN BOUND; NOTHING SIGNED")
            self.assertFalse(any("/block/by-nonce/-" in path for _, path in io.reads))
        with self.subTest(case="C12 observer without a final nonce"):
            self.assertIsNone(refused(Chain(at("gate-a", "top", lambda b: b), status={"status": {}}),
                                      "observer final nonce unavailable"))
            self.assertIsNone(refused(Chain(at("gate-a", "top", lambda b: b), final=-1),
                                      "observer final nonce unavailable"))
        with self.subTest(case="all conditions met"):
            io = Chain(at("gate-a", "top", lambda b: b))
            with tempfile.TemporaryDirectory() as temp, mock.patch.object(runner.time, "sleep"):
                out = provisioned(Path(temp) / "op01")
                runner.preflight_before_sign(dict(plan(), binding_schema="op01-native-keys-v1"), {}, io, out)
                self.assertEqual(json.loads((out / "ENFORCEMENT.json").read_text())["status"],
                                 "ENFORCED; COMMITTED V3 BLOCKS WITHIN THE MISSED-ROUND ALLOWANCE")

    def test_enforcement_requirement_comes_from_the_sealed_package_configuration(self):
        with tempfile.TemporaryDirectory() as temp:
            cfg = Path(temp) / "package/node/config"
            cfg.mkdir(parents=True)
            (cfg / "drwa.toml").write_text("# fixture\nDRWAEnforcementEnableEpoch = 2\n")
            (cfg / "enableEpochs.toml").write_text("[EnableEpochs]\n    SupernovaEnableEpoch = 2\n")
            (cfg / "enableRounds.toml").write_text('[RoundActivations]\n    [RoundActivations.SupernovaEnableRound]\n        Options = []\n        Round = "40"\n')
            (cfg / "config_validator.toml").write_text(
                "[GeneralSettings]\n    ChainParametersByEpoch = [\n"
                "        { EnableEpoch = 0, RoundDuration = 4000, RoundsPerEpoch = 15, MinRoundsBetweenEpochs = 15 },\n"
                "        { EnableEpoch = 1, RoundDuration = 4000, RoundsPerEpoch = 15, MinRoundsBetweenEpochs = 15 },\n"
                "        { EnableEpoch = 2, RoundDuration = 600, RoundsPerEpoch = 100, MinRoundsBetweenEpochs = 50 }\n"
                "    ]\n")
            roles = [{"id": "observer" + str(i), "argv": ["./node", "-destination-shard-as-observer", shard]}
                     for i, shard in enumerate(("0", "1", "2", "metachain"))]
            roles.append({"id": "validator0", "argv": ["./node"]})
            manifest = {"roles": roles}
            selected = runner.enforcement_requirement(Path(temp), manifest)
            # 200 = max(200, 2 x 100 rounds of epoch 2); bound = 2 x (2 x 15 x 4 s + 200 x 0.6 s) + 120 s.
            self.assertEqual(selected["rounds"], 200)
            self.assertEqual(selected["missed_round_allowance"], 17)
            self.assertEqual(selected["enforcement_epoch"], 2)
            self.assertEqual(selected["bound_seconds"], 600)
            self.assertEqual(selected["observers"], {"observer0": 0, "observer1": 1, "observer2": 2,
                                                     "observer3": 4294967295})
            (cfg / "drwa.toml").write_text("DRWAEnforcementEnableEpoch = 1\n")
            with self.assertRaisesRegex(ValueError, "enforcement before Supernova"):
                runner.enforcement_requirement(Path(temp), manifest)
            (cfg / "drwa.toml").write_text("DRWAEnforcementEnableEpoch = 2\n")
            manifest["roles"].pop(0)
            with self.assertRaisesRegex(ValueError, "observer for every shard"):
                runner.enforcement_requirement(Path(temp), manifest)

    def test_r8_gateway_transaction_not_found_is_pending_and_polling_continues(self):
        """R8 20:30:27: the first process-status poll got this exact HTTP 500 body (sha256 5423e602...)."""
        body = b'{"data":null,"error":"transaction not found","code":"internal_issue"}'
        self.assertEqual(hashlib.sha256(body).hexdigest(),
                         "5423e602ff9cf415e2bfdce4c60ce899cc3c3bb6c15a35810fc3dfe19dad89c5")

        class NotYetKnown(FixtureIO):
            def __init__(self, misses, reply=body, code=500):
                super().__init__()
                self.misses, self.reply, self.code, self.polls = misses, reply, code, 0

            def request(self, path, payload=None, *, deadline=None, late_path=None):
                if path.endswith("/process-status"):
                    self.polls += 1
                    if self.polls <= self.misses:
                        raise urllib.error.HTTPError("http://127.0.0.1:7950" + path, self.code,
                                                     "Internal Server Error", {}, bytes_io.BytesIO(self.reply))
                return super().request(path, payload, deadline=deadline, late_path=late_path)

        selected = plan()["steps"][0]
        selected["poll_attempts"] = 3
        tx = runner.unsigned(selected, plan(), {})
        io = NotYetKnown(2)
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(runner.time, "sleep"):
            folder = Path(temp)
            runner.capture_step(io, {}, selected, tx, f"{1:064x}", io.prestate({}, selected), folder)
            self.assertEqual(len(io.posted), 1)
            self.assertEqual(io.polls, 3)
            for attempt in (0, 1):
                pending = json.loads((folder / f"PROCESS_STATUS-{attempt:04d}.json").read_text())
                self.assertEqual(pending["status"], "PENDING-NOT-YET-KNOWN")
                self.assertEqual(pending["gateway_http_status"], 500)
                self.assertEqual(pending["gateway_body_sha256"], hashlib.sha256(body).hexdigest())
            self.assertTrue((folder / "RECEIPT.json").is_file())
        # Still unknown when the selected poll count is spent: stop and preserve; never resend.
        io = NotYetKnown(99)
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(runner.time, "sleep"):
            with self.assertRaisesRegex(ValueError, "native receipt unavailable; no resend"):
                runner.capture_step(io, {}, selected, tx, f"{1:064x}", io.prestate({}, selected), Path(temp))
            self.assertEqual((len(io.posted), io.polls), (1, 3))
        # Every other gateway error stays fatal at once.
        for code, reply in ((500, b'{"data":null,"error":"internal","code":"internal_issue"}'),
                            (400, body), (500, b'{"data":null,"error":"transaction not found","code":"internal_issue","more":1}'), (500, b"not json"),
                            (404, b'{"data":null,"error":"transaction not found","code":"internal_issue"}')):
            io = NotYetKnown(1, reply, code)
            with self.subTest(code=code, reply=reply), tempfile.TemporaryDirectory() as temp, \
                    mock.patch.object(runner.time, "sleep"):
                with self.assertRaises(urllib.error.HTTPError):
                    runner.capture_step(io, {}, selected, tx, f"{1:064x}", io.prestate({}, selected), Path(temp))
                self.assertEqual((len(io.posted), io.polls), (1, 1))

    def test_no_path_posts_one_original_twice(self):
        """One send site, after the durable marker; every failure after it stops without a resend."""
        tree = ast.parse(MODULE.read_text())
        sends = [node for node in ast.walk(tree) if isinstance(node, ast.Constant)
                 and node.value == "/transaction/send"]
        self.assertEqual(len(sends), 1)
        functions = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
        holder = [name for name, node in functions.items()
                  if any(child is sends[0] for child in ast.walk(node))]
        self.assertEqual(holder, ["capture_step"])
        callers = [name for name, node in functions.items()
                   if any(isinstance(c, ast.Call) and getattr(c.func, "id", None) == "capture_step"
                          for c in ast.walk(node))]
        self.assertEqual(callers, ["execute"])
        loops = [node for node in ast.walk(functions["execute"]) if isinstance(node, (ast.For, ast.While))]
        self.assertEqual(len(loops), 1)
        self.assertNotIn("submit(", MODULE.read_text())

        class Failing(FixtureIO):
            def __init__(self, where):
                super().__init__()
                self.where = where

            def request(self, path, payload=None, *, deadline=None, late_path=None):
                if self.where in path:
                    if self.where == "/transaction/send":
                        # The POST is accepted, then its response is lost.
                        super().request(path, payload, deadline=deadline, late_path=late_path)
                    raise urllib.error.URLError("fixture failure at " + self.where)
                return super().request(path, payload, deadline=deadline, late_path=late_path)

        for where in ("/transaction/send", "/process-status", "?withResults=true"):
            io = Failing(where)
            with self.subTest(where=where), tempfile.TemporaryDirectory() as temp, \
                    mock.patch.object(runner.time, "sleep"):
                out = provisioned(Path(temp) / "STEP-01")
                with self.assertRaises(Exception):
                    runner.execute(plan(), {}, io, out)
                self.assertEqual(len(io.posted), 1)
                for again in ("again", "again-2"):
                    with self.assertRaisesRegex(FileExistsError, "previous OP01 original may have been submitted"):
                        runner.execute(plan(), {}, io, provisioned(Path(temp) / again))
                    with self.assertRaisesRegex(FileExistsError, "previous OP01 original may have been submitted"):
                        runner.preflight_before_sign(plan(), {}, io, provisioned(Path(temp) / (again + "-pre")))
                self.assertEqual(len(io.posted), 1)
                self.assertEqual(len(io.signed), 1)

    def test_receipt_observer_budget_stops_and_preserves_ambiguous_send(self):
        class Pending(FixtureIO):
            def request(self, path, payload=None, *, deadline=None, late_path=None):
                if path.endswith("/process-status"):
                    return {"status": "pending"}
                return super().request(path, payload, deadline=deadline, late_path=late_path)
        selected = plan()["steps"][0]
        selected["poll_attempts"] = 1
        io = Pending()
        tx = runner.unsigned(selected, plan(), {})
        with tempfile.TemporaryDirectory() as temp, mock.patch.object(runner.time, "sleep") as sleep:
            folder = Path(temp)
            with self.assertRaisesRegex(ValueError, "native receipt unavailable"):
                runner.capture_step(io, {}, selected, tx, f"{1:064x}",
                                    io.prestate({}, selected), folder)
            sleep.assert_not_called()
            self.assertEqual(len(io.posted), 1)
            self.assertTrue((folder / "SEND.json").is_file())
        io = Pending()
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(runner.time, "monotonic", side_effect=(0, 100)):
            with self.assertRaisesRegex(ValueError, "wall limit exceeded"):
                runner.capture_step(io, {}, selected, tx, f"{1:064x}",
                                    io.prestate({}, selected), Path(temp))
            self.assertEqual(len(io.posted), 1)

    def test_x65_late_terminal_and_late_receipt_never_complete(self):
        selected = plan()["steps"][0]
        selected["poll_attempts"] = 1
        tx = runner.unsigned(selected, plan(), {})
        for late_route in ("status", "receipt"):
            clock = [0]
            class Late(FixtureIO):
                def __init__(self):
                    super().__init__()
                    self.receipt_calls = 0
                def request(self, path, payload=None, *, deadline=None, late_path=None):
                    if path.endswith("/process-status"):
                        clock[0] = 100 if late_route == "status" else 1
                        return {"status": "success"}
                    if path.endswith("?withResults=true"):
                        self.receipt_calls += 1
                        clock[0] = 100
                    return super().request(path, payload, deadline=deadline, late_path=late_path)
            io = Late()
            with tempfile.TemporaryDirectory() as temp, \
                    mock.patch.object(runner.time, "monotonic", lambda: clock[0]):
                folder = Path(temp)
                with self.assertRaisesRegex(ValueError, "wall limit exceeded"):
                    runner.capture_step(io, {}, selected, tx, f"{1:064x}",
                                        io.prestate({}, selected), folder)
                self.assertEqual(len(io.posted), 1)
                self.assertTrue((folder / "SEND.json").is_file())
                self.assertFalse((folder / "RECEIPT.json").exists())
                self.assertTrue((folder / ("LATE-PROCESS-STATUS-0000.json" if
                                          late_route == "status" else "LATE-RECEIPT.json")).is_file())
            self.assertEqual(io.receipt_calls, int(late_route == "receipt"))

    def test_x65_complete_late_body_survives_real_op01_transport(self):
        selected = plan()["steps"][0]
        selected["poll_attempts"] = 1
        tx = runner.unsigned(selected, plan(), {})
        for delayed in ("status", "receipt"):
            clock = [0]
            routes = []
            class NativeFixture(FixtureIO):
                p7_native = native_transport
                def request(self, path, payload=None, *, deadline=None, late_path=None):
                    if deadline is not None:
                        return runner.NativeIO.request(self, path, payload,
                                                       deadline=deadline, late_path=late_path)
                    return super().request(path, payload, deadline=deadline, late_path=late_path)
            class Response:
                def __init__(self, url):
                    self.url = url
                def __enter__(self):
                    return self
                def __exit__(self, *_):
                    return False
                def read(self, _limit):
                    route = self.url.removeprefix(native_transport.GATEWAY)
                    routes.append(route)
                    if route.endswith("/process-status"):
                        clock[0] = 100 if delayed == "status" else 1
                        data = {"status": "success"}
                    else:
                        clock[0] = 100
                        data = {"transaction": {"hash": f"{1:064x}"}}
                    return json.dumps({"code": "successful", "data": data}).encode()
            class Opener:
                def open(self, request, timeout):
                    assert 0 < timeout <= 5
                    return Response(request.full_url)
            io = NativeFixture()
            with tempfile.TemporaryDirectory() as temp, \
                    mock.patch.object(native_transport.urllib.request, "build_opener", return_value=Opener()), \
                    mock.patch.object(runner.time, "monotonic", lambda: clock[0]):
                folder = Path(temp)
                with self.assertRaisesRegex(TimeoutError, "wall limit exceeded"):
                    runner.capture_step(io, {}, selected, tx, f"{1:064x}",
                                        io.prestate({}, selected), folder)
                late = folder / ("LATE-PROCESS-STATUS-0000.json" if delayed == "status"
                                 else "LATE-RECEIPT.json")
                evidence = json.loads(late.read_bytes())
                self.assertEqual(evidence["status"], "AMBIGUOUS; NO RESEND")
                raw = base64.b64decode(evidence["raw_response_base64"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), evidence["raw_sha256"])
                self.assertTrue((folder / "SEND.json").is_file())
                self.assertFalse((folder / "RECEIPT.json").exists())
                self.assertEqual(len(io.posted), 1)
            self.assertEqual(sum("?withResults=true" in route for route in routes),
                             int(delayed == "receipt"))

    def assert_first_step_abort(self, io, message):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "STEP-01"
            with self.assertRaisesRegex(ValueError, message):
                runner.execute(plan(), {}, io, provisioned(out))
            self.assertEqual(len(io.signed), 1)
            self.assertEqual(len(io.posted), 1)
            self.assertFalse((out / "01B-issuer-admission").exists())
            self.assertEqual(json.loads((out / "ABORT.json").read_text()), {
                "completed": [], "error_type": "ValueError",
                "error": message, "status": "STOP; NO RETRY"})
            self.assertTrue((out / "01A-enrolment" / "RECEIPT.json").is_file())
            self.assertTrue((out / "01A-enrolment" / "HEADER.json").is_file())
            self.assertTrue((out / "01A-enrolment" / "NATIVE-BLOCK.json").is_file())
            self.assertTrue((out / "01A-enrolment" / "NATIVE-FINAL-READ.json").is_file())

    def test_x47_mutant_native_header_root_refuses_before_next_signature(self):
        class BrokenHeaderIO(FixtureIO):
            def observe(self, manifest, role, path):
                value = super().observe(manifest, role, path)
                if role == "observer3" and path.startswith("/block/by-nonce/"):
                    value["block"]["stateRootHash"] = "ef" * 32
                return value
        self.assert_first_step_abort(
            BrokenHeaderIO(),
            "native record block state root differs from canonical header")

    def test_late_header_root_mismatch_preserves_earlier_steps_and_stops_01d(self):
        class LateBrokenHeaderIO(FixtureIO):
            def observe(self, manifest, role, path):
                value = super().observe(manifest, role, path)
                if len(self.posted) == 3 and role == "observer3" and path.startswith("/block/by-nonce/"):
                    value["block"]["stateRootHash"] = "ef" * 32
                return value
        io = LateBrokenHeaderIO()
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "STEP-01"
            with self.assertRaisesRegex(ValueError, "native record block state root differs from canonical header"):
                runner.execute(plan(), {}, io, provisioned(out))
            self.assertEqual(len(io.signed), 3)
            self.assertEqual(len(io.posted), 3)
            self.assertEqual(json.loads((out / "ABORT.json").read_text())["completed"], ["01A", "01B"])
            self.assertTrue((out / "01C-bootstrap-intent" / "NATIVE-BLOCK.json").is_file())
            self.assertFalse((out / "01D-registration-B_reg").exists())

    def test_mutant_native_account_root_refuses_before_next_signature(self):
        class BrokenAccountRootIO(FixtureIO):
            def observe(self, manifest, role, path):
                value = super().observe(manifest, role, path)
                if role == "observer3" and path.startswith("/address/") and "/key/" in path:
                    value["blockInfo"]["rootHash"] = "ef" * 32
                return value
        self.assert_first_step_abort(
            BrokenAccountRootIO(),
            "native final account root differs from receipt committed header root")

    def test_mutant_foreign_receipt_block_refuses_before_next_signature(self):
        class ForeignBlockIO(FixtureIO):
            def observe(self, manifest, role, path):
                value = super().observe(manifest, role, path)
                if role == "observer3" and path.startswith("/address/") and "/key/" in path:
                    value["blockInfo"]["hash"] = "ef" * 32
                if role == "observer3" and path.startswith("/block/by-nonce/"):
                    value["block"]["hash"] = "ef" * 32
                return value
        self.assert_first_step_abort(
            ForeignBlockIO(), "native record block hash differs from receipt")

    def test_mutant_invalid_native_proof_refuses_before_next_signature(self):
        class InvalidProofIO(FixtureIO):
            def verify_account_proof(self, manifest, role, root, address, proof):
                if address == runner.SYSTEM_ACCOUNT:
                    self.asserted_root = root
                    return False
                return super().verify_account_proof(manifest, role, root, address, proof)
        io = InvalidProofIO()
        self.assert_first_step_abort(io, "native system record account proof verification differs")
        self.assertEqual(io.asserted_root, "cd" * 32)

    def test_regressions_kill_three_disabled_finality_guards(self):
        # A mutant with one guard removed signs every dependent original.
        # Each negative fixture above must therefore fail against that mutant.
        class WrongHeaderRoot(FixtureIO):
            def observe(self, manifest, role, path):
                value = super().observe(manifest, role, path)
                if role == "observer3" and path.startswith("/block/by-nonce/"):
                    value["block"]["stateRootHash"] = "ef" * 32
                return value

        class ForeignReceiptBlock(FixtureIO):
            def observe(self, manifest, role, path):
                value = super().observe(manifest, role, path)
                if role == "observer3" and path.startswith("/address/") and "/key/" in path:
                    value["blockInfo"]["hash"] = "ef" * 32
                if role == "observer3" and path.startswith("/block/by-nonce/"):
                    value["block"]["hash"] = "ef" * 32
                return value

        class UnverifiedRecord(FixtureIO):
            def verify_account_proof(self, manifest, role, root, address, proof):
                if address == runner.SYSTEM_ACCOUNT:
                    return False
                return super().verify_account_proof(manifest, role, root, address, proof)

        source = MODULE.read_text()
        mutants = (
            ("header-root equality", (
                ('block.get("stateRootHash") == canonical_root,', 'True,'),
                ('root == canonical_root,', 'True,'),
                ('block.get("stateRootHash") == root,', 'True,'),
            ), WrongHeaderRoot),
            ("receipt-block binding", (
                ('block_hash == committed.get("blockHash"),', 'True,'),
                ('block_hash == header.get("hash") and block.get("hash") == block_hash,', 'True,'),
            ), ForeignReceiptBlock),
            ("proof verification", (
                ('io.verify_account_proof(manifest, verifier_role, canonical_root, address, p["mainProof"])', 'True'),
            ), UnverifiedRecord),
        )
        for label, edits, fixture in mutants:
            with self.subTest(mutant=label):
                mutated = source
                for target, replacement in edits:
                    self.assertEqual(mutated.count(target), 1)
                    mutated = mutated.replace(target, replacement)
                namespace = {"__name__": "p7_op01_finality_mutant", "__file__": str(MODULE)}
                exec(compile(mutated, str(MODULE), "exec"), namespace)
                io = fixture()
                with tempfile.TemporaryDirectory() as temp:
                    result = namespace["execute"](plan(), {}, io, provisioned(Path(temp) / "STEP-01"))
                self.assertEqual(list(result), ["01A", "01B", "01C", "01D"])
                self.assertEqual(len(io.signed), 4)
    def test_native_record_value_must_match_verified_data_leaf(self):
        class ProofIO:
            op01_breg = proof_module

            def __init__(self, changed):
                self.changed = changed

            def observe(self, manifest, role, path):
                account = bytes([0x22, 32]) + bytes.fromhex("ef" * 32)
                main = (bytes([0x12, len(account)]) + account + b"\x01").hex()
                data = leaf_value("01", "aa", runner.SYSTEM_ACCOUNT)
                if path == "/network/status":
                    return {"status": {"erd_highest_final_nonce": 3}}
                if path.startswith("/block/by-nonce/"):
                    return {"block": {"hash": "ab" * 32, "nonce": 3,
                                      "stateRootHash": "cd" * 32, "status": "on-chain"}}
                if path.startswith("/proof/root-hash/"):
                    return {"value": "02" if self.changed else "01", "dataTrieRootHash": "ef" * 32,
                            "proofs": {"mainProof": [main], "dataTrieProof": [data]}}
                return {"value": "02" if self.changed else "01",
                        "blockInfo": {"nonce": 3, "hash": "ab" * 32,
                                      "rootHash": "cd" * 32}}

            def verify_account_proof(self, manifest, role, root, address, proof):
                return bool(proof)

        with tempfile.TemporaryDirectory() as temp:
            captured = {"receipt": {"transaction": {"blockHash": "ab" * 32,
                                                      "blockNonce": 3}},
                        "header": {"hash": "ab" * 32, "nonce": 3,
                                   "stateRootHash": "cd" * 32}}
            checked = runner.native_record_key(ProofIO(False), {}, "observer3", "aa",
                                               captured, Path(temp), "GOOD")
            self.assertTrue(checked["proof_verified"])
            with self.assertRaisesRegex(ValueError, "proof leaf value"):
                runner.native_record_key(ProofIO(True), {}, "observer3", "aa",
                                         captured, Path(temp), "BAD")

    def test_c04_source_binding_refuses_changed_fee(self):
        packet = plan()
        names = {"pre-balance", "pre-nonce", "payer-balance", "fee", "refund", "fee-accumulator"}
        measured = {"schema": "p7-op01-c04-v1", "steps": [
            {"id": row["id"], "oracle": copy.deepcopy([x for x in row["oracle"] if x["id"] in names])}
            for row in packet["steps"]]}
        runner.check_c04(packet, measured)
        next(x for x in measured["steps"][1]["oracle"] if x["id"] == "fee")["expected"] = 123
        with self.assertRaisesRegex(ValueError, "economics differ"):
            runner.check_c04(packet, measured)

    def test_wrong_actor_and_missing_execution_authority_refuse(self):
        packet = plan()
        packet["steps"][0]["signer_index"] = 1
        with self.assertRaisesRegex(ValueError, "selected original shape"):
            runner.validate_plan(packet)
        packet = plan()
        packet["factory_costs"]["IssuerAdmissionGas"] = 159765600
        with self.assertRaisesRegex(ValueError, "native route unavailable"):
            runner.validate_plan(packet)
        with self.assertRaisesRegex(ValueError, "exact-package owner decision"):
            runner.execution_authority(b"{}", "ab" * 32, b"", b"", b"")

    def test_exact_prestate_mismatch_aborts_before_first_signature(self):
        class PrestateIO(FixtureIO):
            def genesis_preflight(self, manifest, selected):
                return {"verified": True}

        packet = plan()
        packet["binding_schema"] = "op01-native-keys-v1"
        packet["steps"][0]["oracle"] = copy.deepcopy(packet["steps"][0]["oracle"])
        next(item for item in packet["steps"][0]["oracle"]
             if item["id"] == "pre-balance")["expected"] += 1
        io = PrestateIO()
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "STEP-01"
            with self.assertRaisesRegex(ValueError, "prestate differs before signature"):
                runner.execute(packet, {}, io, provisioned(out))
            self.assertEqual(io.signed, [])
            self.assertEqual(io.posted, [])
            self.assertTrue((out / "ABORT.json").is_file())

    def test_execute_and_rehearsal_share_one_writable_durable_journal(self):
        """R7 stopped at the journal on the read-only assembly mount after preflight had passed."""
        class ReadOnly(FixtureIO):
            def __init__(self, assembly):
                super().__init__()
                self.assembly = assembly

            def genesis_preflight(self, manifest, selected):
                return {"verified": True}

        selected = plan()
        selected["binding_schema"] = "op01-native-keys-v1"
        for entry in (runner.preflight_before_sign, runner.execute):
            with self.subTest(entry=entry.__name__), tempfile.TemporaryDirectory() as temp:
                io = ReadOnly(Path(temp))
                with self.assertRaisesRegex(ValueError, "attempt journal is not provisioned"):
                    entry(selected, {}, io, Path(temp) / "unprovisioned")
                self.assertFalse((Path(temp) / "p7-op01-attempts").exists())
                self.assertTrue((Path(temp) / "unprovisioned/ABORT.json").is_file())
                provisioned(Path(temp) / "x")
                real_open = runner.os.open

                def read_only(path, flags, mode=0o777):
                    if Path(path).parent.name == "p7-op01-attempts":
                        raise OSError(30, "Read-only file system", str(path))
                    return real_open(path, flags, mode)

                with mock.patch.object(runner.os, "open", side_effect=read_only), \
                        self.assertRaisesRegex(ValueError, "attempt journal is not writable"):
                    entry(selected, {}, io, Path(temp) / "read-only")
                self.assertFalse(io.signed)
                self.assertFalse(io.posted)
                self.assertFalse((Path(temp) / "read-only/RESULT.json").exists())
                self.assertEqual(list((Path(temp) / "p7-op01-attempts").iterdir()), [])
                for name in ("01C.json", ".writable-1"):
                    (Path(temp) / "p7-op01-attempts" / name).write_text("left by an earlier launch")
                    with self.assertRaisesRegex(FileExistsError, "previous OP01 original may have been submitted"):
                        entry(selected, {}, io, Path(temp) / ("earlier-" + name))
                    (Path(temp) / "p7-op01-attempts" / name).unlink()
                self.assertFalse(io.signed)

    def test_entry_point_checks_the_journal_before_reading_anything(self):
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(runner, "load_selected", side_effect=AssertionError("package read first")):
            for argv in (["runner", "execute", temp, "ab" * 32, temp, "a", "c", "o", "r", temp + "/out"],
                         ["runner", "preflight-before-sign", temp, "ab" * 32, temp, temp + "/out"]):
                with self.assertRaisesRegex(ValueError, "attempt journal is not provisioned"):
                    runner.main(argv)
                (Path(temp) / "p7-op01-attempts").mkdir()
                (Path(temp) / "p7-op01-attempts/01A.json").write_text("ambiguous")
                with self.assertRaisesRegex(FileExistsError, "previous OP01 original may have been submitted"):
                    runner.main(argv)
                (Path(temp) / "p7-op01-attempts/01A.json").unlink()
                (Path(temp) / "p7-op01-attempts").rmdir()
            self.assertFalse((Path(temp) / "out").exists())

    def test_attempt_marker_is_durable_before_the_only_send(self):
        fsynced = []
        real_fsync = runner.os.fsync

        def fsync(fd):
            fsynced.append(Path(runner.os.readlink(f"/proc/self/fd/{fd}")))
            return real_fsync(fd)

        class Durable(FixtureIO):
            def request(self, path, payload=None, *, deadline=None, late_path=None):
                if path == "/transaction/send":
                    marker = self.journal / (runner.STEPS[len(self.posted)][0] + ".json")
                    assert marker in fsynced and self.journal in fsynced, "marker not durable before send"
                return super().request(path, payload, deadline=deadline, late_path=late_path)

        io = Durable()
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(runner.os, "fsync", side_effect=fsync):
            out = provisioned(Path(temp) / "STEP-01")
            io.journal = Path(temp).resolve() / "p7-op01-attempts"
            self.assertEqual(list(runner.execute(plan(), {}, io, out)), ["01A", "01B", "01C", "01D"])
            self.assertEqual(sorted(p.name for p in io.journal.iterdir()),
                             ["01A.json", "01B.json", "01C.json", "01D.json"])

    def test_soak_signed_gate_refuses_before_inherited_journal_and_send(self):
        class Gated(FixtureIO):
            def guard_signed_original(self, row, signed, tx_hash):
                self.gated = row['id']
                raise ValueError('verified soak frame absent')

        io = Gated()
        with tempfile.TemporaryDirectory() as temp:
            out = provisioned(Path(temp) / 'STEP-01')
            with self.assertRaisesRegex(ValueError, 'verified soak frame absent'):
                runner.execute(plan(), {}, io, out)
            self.assertEqual(io.gated, '01A')
            self.assertEqual(len(io.signed), 1)
            self.assertFalse(io.posted)
            self.assertEqual(list((Path(temp) / 'p7-op01-attempts').iterdir()), [])

    def test_four_step_dry_run(self):
        packet = plan()
        runner.validate_plan(packet)
        io = FixtureIO()
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "STEP-01"
            result = runner.execute(packet, {}, io, provisioned(out))
            self.assertEqual(list(result), ["01A", "01B", "01C", "01D"])
            self.assertEqual([i for i, _ in io.signed], [0, 1, 1, 1])
            self.assertEqual(len(io.posted), 4)
            self.assertEqual(json.loads((out / "RESULT.json").read_text())["steps"], list(result))
            self.assertEqual(io.posted[3]["data"], runner.unsigned(packet["steps"][3], packet, result)["data"])
            with self.assertRaises(FileExistsError):
                runner.execute(packet, {}, io, provisioned(out))
            self.assertEqual(len(io.posted), 4)
            with self.assertRaises(FileExistsError):
                runner.execute(packet, {}, io, provisioned(Path(temp) / "STEP-01-second-output"))
            self.assertEqual(len(io.posted), 4)

    def test_forced_01b_oracle_abort_preserves_and_does_not_continue(self):
        packet = plan()
        packet["steps"][1]["oracle"][4]["expected"] = 11
        io = FixtureIO()
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "STEP-01"
            with self.assertRaisesRegex(ValueError, "numeric oracle failed: fee"):
                runner.execute(packet, {}, io, provisioned(out))
            self.assertEqual(len(io.signed), 2)
            self.assertEqual(len(io.posted), 2)
            abort = json.loads((out / "ABORT.json").read_text())
            self.assertEqual(abort["completed"], ["01A"])
            self.assertEqual(abort["status"], "STOP; NO RETRY")
            self.assertTrue((out / "01B-issuer-admission" / "CAPTURE.json").is_file())
            self.assertFalse((out / "01C-bootstrap-intent").exists())


class EnforcementGateObserverErrorsAndAllowanceTest(unittest.TestCase):
    """C-OP01 R9 rehearsal follow-up (18 Dec): G-1, an observer HTTP error is 'not enforced in this sample';
    G-2, N committed V3 blocks of epochs >= E with an explicit missed-round allowance."""
    E, N, A = 2, 10, 3
    OBSERVERS = {"gate-a": 0, "gate-b": 4294967295}
    REHEARSAL_500 = b'{"data":null,"error":"getting block failed: block not found","code":"internal_issue"}'

    class Chain:
        def __init__(self, owner, missed=0, epochs=None, fault=None, final=40):
            self.owner, self.missed, self.final = owner, missed, final
            self.epochs = epochs or (lambda role, nonce: owner.E)
            self.fault, self.samples, self.reads = fault, {}, []

        def enforcement_requirement(self, manifest):
            return {"enforcement_epoch": self.owner.E, "rounds": self.owner.N,
                    "missed_round_allowance": self.owner.A, "bound_seconds": 20, "poll_seconds": 1,
                    "observers": dict(self.owner.OBSERVERS)}

        def observe(self, manifest, role, path):
            self.reads.append((role, path))
            if path == "/network/status":
                self.samples[role] = self.samples.get(role, 0) + 1
            if self.fault is not None:
                exc = self.fault(role, self.samples[role], path)
                if exc is not None:
                    raise exc
            if path == "/network/status":
                return {"status": {"erd_highest_final_nonce": self.final}}
            nonce = int(path.split("/block/by-nonce/", 1)[1].split("?", 1)[0])
            return {"block": {"nonce": nonce, "shard": self.owner.OBSERVERS[role], "epoch": self.epochs(role, nonce),
                              "round": nonce + 5 + (self.missed if nonce == self.final else 0),
                              "lastExecutionResult": {"headerNonce": nonce - 1}}}

    def http_500(self, path):
        return urllib.error.HTTPError("http://127.0.0.1:10003" + path, 500, "Internal Server Error", {},
                                      bytes_io.BytesIO(self.REHEARSAL_500))

    def wait(self, io):
        clock = [0.0]

        def sleep(seconds):
            clock[0] += seconds
            if clock[0] > 1000:
                raise AssertionError("the bounded wait did not stop at its bound")

        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(runner.time, "sleep", side_effect=sleep), \
                mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]):
            root = Path(temp) / "gate"
            root.mkdir()
            try:
                runner.await_enforcement(io, {}, root)
                error = None
            except ValueError as exc:
                error = str(exc)
            record = json.loads((root / "ENFORCEMENT.json").read_text()) if (root / "ENFORCEMENT.json").exists() else None
            return error, record

    def test_g1_a_transient_observer_error_then_success_proceeds(self):
        faults = {
            "HTTP 500 (the rehearsal's block-not-found body)": lambda path: self.http_500(path),
            "connection refused": lambda path: urllib.error.URLError(ConnectionRefusedError(111, "Connection refused")),
            "read timeout": lambda path: TimeoutError("timed out"),
        }
        for label, make in faults.items():
            for failing_path in ("/network/status", "/block/by-nonce/"):
                with self.subTest(fault=label, read=failing_path):
                    io = self.Chain(self, fault=lambda role, sample, path: (
                        make(path) if role == "gate-b" and sample == 1 and path.startswith(failing_path) else None))
                    error, record = self.wait(io)
                    self.assertIsNone(error)
                    self.assertEqual(record["status"], "ENFORCED; COMMITTED V3 BLOCKS WITHIN THE MISSED-ROUND ALLOWANCE")
                    self.assertEqual(record["samples"], 2)
                    self.assertEqual(record["observer_errors"]["gate-b"]["failed_samples"], 1)
                    self.assertEqual(record["observer_errors"]["gate-b"]["trailing_failed_samples"], 0)

    def test_g1_errors_through_to_the_bound_refuse_and_name_the_observer(self):
        io = self.Chain(self, fault=lambda role, sample, path: self.http_500(path) if role == "gate-b" else None)
        error, record = self.wait(io)
        self.assertRegex(error, r"DRWA enforcement not observed within the sealed bound; observer gate-b failed on "
                                r"the last 20 of 20 samples \(HTTP 500: .*getting block failed: block not found.*\); "
                                r"nothing signed$")
        self.assertEqual(record["status"], "NOT ENFORCED WITHIN BOUND; NOTHING SIGNED")
        self.assertEqual(record["observer_errors"]["gate-b"]["trailing_failed_samples"], 20)
        row = [row for row in record["observed"] if row["role"] == "gate-b"][0]
        self.assertFalse(row["enforced"])
        self.assertIn("block not found", row["error"])
        # The other observer was enforced on every sample; the error alone kept the gate shut.
        self.assertTrue([row for row in record["observed"] if row["role"] == "gate-a"][0]["enforced"])
        with self.subTest("an observer that recovers before the bound is not named as persistent"):
            io = self.Chain(self, epochs=lambda role, nonce: self.E - 1,
                            fault=lambda role, sample, path: self.http_500(path) if sample < 5 else None)
            error, record = self.wait(io)
            self.assertEqual(error, "DRWA enforcement not observed within the sealed bound; nothing signed")
            self.assertEqual(record["observer_errors"]["gate-a"],
                             {"failed_samples": 4, "trailing_failed_samples": 0,
                              "last_error": record["observer_errors"]["gate-a"]["last_error"]})

    def test_g1_a_non_http_observer_fault_is_still_fatal_at_once(self):
        def fault(role, sample, path):
            return ValueError("native observer refused " + role + path) if role == "gate-b" else None
        io = self.Chain(self, fault=fault)
        error, record = self.wait(io)
        self.assertEqual(error, "native observer refused gate-b/network/status")
        self.assertEqual(io.samples["gate-b"], 1)
        self.assertIsNone(record)

    def test_g2_missed_rounds_up_to_the_allowance_proceed(self):
        for missed in (0, 1, self.A):
            with self.subTest(missed=missed):
                error, record = self.wait(self.Chain(self, missed=missed))
                self.assertIsNone(error)
                self.assertEqual(record["committed_blocks"], self.N)
                self.assertEqual(record["missed_round_allowance"], self.A)
                self.assertEqual({row["missed_rounds"] for row in record["observed"]}, {missed})

    def test_g2_a_gap_longer_than_the_allowance_refuses(self):
        error, record = self.wait(self.Chain(self, missed=self.A + 1))
        self.assertEqual(error, "DRWA enforcement not observed within the sealed bound; nothing signed")
        self.assertEqual(record["status"], "NOT ENFORCED WITHIN BOUND; NOTHING SIGNED")
        for row in record["observed"]:
            self.assertFalse(row["enforced"])
            self.assertEqual(row["reason"], f"{self.A + 1} missed rounds in the window exceed the allowance {self.A}")

    def test_g2_a_window_before_epoch_e_refuses(self):
        cases = {
            "the whole window before epoch E": lambda role, nonce: self.E - 1,
            "the window starting before epoch E": lambda role, nonce: self.E if nonce > 40 - self.N else self.E - 1,
        }
        for label, epochs in cases.items():
            with self.subTest(label):
                error, record = self.wait(self.Chain(self, epochs=epochs))
                self.assertEqual(error, "DRWA enforcement not observed within the sealed bound; nothing signed")
                self.assertTrue(all(not row["enforced"] for row in record["observed"]))

    def test_g2_the_rehearsal_record_replays_without_abort_and_is_held_only_by_its_length(self):
        """The 18 Dec rehearsal's 505 gate exchanges, in order (testdata/op01-r9h). The runner then aborted on the
        last one (metachain observer HTTP 500 at its epoch-4 start). Replayed against the sealed rehearsal
        requirement (E 2, N 200), the gate keeps waiting through that error; every sample is held only because
        the window still starts before the first V3 block of epoch 2 (the run ended at round 240), never by the
        missed-round allowance."""
        fixture = json.loads((MODULE.parent / "testdata/op01-r9h/enforcement-gate-exchanges.json").read_text())
        exchanges = fixture["exchanges"]
        samples = sum(1 for role, path, *_ in exchanges if role == "observer0" and path == "/network/status")
        allowance = runner.ENFORCEMENT_MISSED_ROUND_ALLOWANCE
        test = self

        class Replay:
            position = 0

            def enforcement_requirement(self, manifest):
                return {"enforcement_epoch": 2, "rounds": 200, "missed_round_allowance": allowance,
                        "bound_seconds": samples, "poll_seconds": 1,
                        "observers": {"observer0": 0, "observer1": 1, "observer2": 2, "observer3": 4294967295}}

            def observe(self, manifest, role, path):
                expected_role, expected_path, status, body = exchanges[self.position]
                self.position += 1
                test.assertEqual((role, path), (expected_role, expected_path))
                if status != 200:
                    raise urllib.error.HTTPError("http://127.0.0.1" + path, status, "", {},
                                                 bytes_io.BytesIO(json.dumps(body, separators=(",", ":")).encode()))
                return body

        replay = Replay()
        error, record = self.wait(replay)
        self.assertEqual(replay.position, len(exchanges))
        self.assertEqual(record["samples"], samples)
        self.assertRegex(error, r"^DRWA enforcement not observed within the sealed bound; observer observer3 failed "
                                r"on the last 1 of \d+ samples \(HTTP 500: .*block not found.*\); nothing signed$")
        rows = {row["role"]: row for row in record["observed"]}
        self.assertIn("block not found", rows["observer3"]["error"])
        for role in ("observer0", "observer1", "observer2"):
            self.assertEqual(rows[role]["reason"], "the window starts before an enforced V3 block of epoch >= 2")
            self.assertEqual(rows[role]["base"]["epoch"], 1)
            self.assertFalse(rows[role]["base"]["v3"])
        # Every window the rehearsal showed (top and base both read) is within the allowance.
        blocks = {}
        for role, path, status, body in exchanges:
            if status == 200 and "block" in body:
                blocks.setdefault(role, []).append(body["block"])
        spans = [top["round"] - base["round"] - 200 for chain in blocks.values()
                 for top, base in zip(chain[0::2], chain[1::2])]
        self.assertTrue(spans)
        self.assertLessEqual(max(spans), allowance)


class JournalAndRehearsalRefusalTests(unittest.TestCase):
    def test_unprovisioned_or_used_journal_refuses_before_any_probe(self):
        with tempfile.TemporaryDirectory() as temp:
            assembly = Path(temp)
            with self.assertRaisesRegex(ValueError, "OP01 attempt journal is not provisioned by the launch view"):
                runner.attempt_journal(assembly)
            (assembly / "elsewhere").mkdir()
            (assembly / runner.ATTEMPTS).symlink_to(assembly / "elsewhere")
            with self.assertRaisesRegex(ValueError, "OP01 attempt journal is not provisioned by the launch view"):
                runner.attempt_journal(assembly)
            (assembly / runner.ATTEMPTS).unlink()
            (assembly / runner.ATTEMPTS).mkdir()
            (assembly / runner.ATTEMPTS / "01A").write_text("{}")
            with self.assertRaisesRegex(runner.PriorAttempt, "previous OP01 original may have been submitted: 01A"):
                runner.attempt_journal(assembly)
            self.assertEqual(sorted(p.name for p in (assembly / runner.ATTEMPTS).iterdir()), ["01A"])

    def test_rehearsal_refuses_any_answer_other_than_pending_and_a_spent_window(self):
        row = {"poll_attempts": 3, "poll_interval_seconds": 0}

        class Known:
            def request(self, path, payload=None, *, deadline=None, late_path=None):
                return {"status": "success"}

        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError, "^rehearsal receipt window did not observe the pending answer$"):
                runner.rehearse_receipt_window(Known(), row, Path(temp))
        with tempfile.TemporaryDirectory() as temp, \
                mock.patch.object(runner.time, "monotonic", side_effect=[0.0, 1e9]):
            with self.assertRaisesRegex(ValueError, "^OP01 rehearsal receipt window wall limit exceeded$"):
                runner.rehearse_receipt_window(Known(), row, Path(temp))
            self.assertEqual(list(Path(temp).iterdir()), [])


class TimeBudgetTest(unittest.TestCase):
    """Independent review F of C-OP01 R9: 01A is signed only if every step fits before the earlier of the node
    process lifetime and the proof-frame expiry, under the runner's own bounds; the enforcement wait is capped at the
    last moment that still holds; once signing has started the attempt never refuses on time."""

    class Limited(FixtureIO):
        def __init__(self, node_left, proof_left, enforced=True):
            super().__init__()
            self.node_left, self.proof_left, self.enforced = node_left, proof_left, enforced
            self.time_limit_calls = 0

        def time_limits(self, manifest, plan):
            self.time_limit_calls += 1
            now = time.time()
            return {"launch_unix": now - 60, "lifetime_seconds": 600, "node_end_unix": now + self.node_left,
                    "proof_end_unix": now + self.proof_left}

        def enforced_chain(self, role, path):
            if self.enforced:
                return super().enforced_chain(role, path)
            if path == "/network/status":
                return {"status": {"erd_highest_final_nonce": 40}}
            nonce = int(path.split("/block/by-nonce/", 1)[1].split("?", 1)[0])
            return {"block": {"nonce": nonce, "shard": 0, "epoch": 0, "round": nonce}}

        def genesis_preflight(self, manifest, selected):
            return {"verified": True}

    def needed(self):
        return sum(runner.step_bound_seconds(plan(), row) for row in plan()["steps"])

    def refused(self, io, message, entry=runner.execute):
        with tempfile.TemporaryDirectory() as temp:
            out = provisioned(Path(temp) / "op01")
            with self.assertRaisesRegex(ValueError, message):
                entry(plan(), {}, io, out)
            self.assertFalse(io.signed)
            self.assertFalse(io.posted)
            self.assertEqual(list((Path(temp) / "p7-op01-attempts").iterdir()), [])
            return {p.name: json.loads(p.read_text()) for p in out.glob("*.json")}

    def test_refuses_before_the_first_signature_when_the_time_left_is_short(self):
        need = self.needed()
        for label, node_left, proof_left, binding in (
                ("node lifetime binds", need - 30, need + 10 ** 6, "node process lifetime"),
                ("proof expiry binds", need + 10 ** 6, need - 30, "proof frame validity")):
            with self.subTest(case=label):
                io = self.Limited(node_left, proof_left)
                records = self.refused(io, "OP01 time budget insufficient before the first signature; nothing signed")
                budget = records["TIME-BUDGET.json"]
                self.assertFalse(budget["sufficient"])
                self.assertEqual(budget["binding_limit"], binding)
                self.assertEqual(budget["needed_seconds"], need)
                self.assertLess(budget["left_seconds"], need)
                self.assertEqual(records["ABORT.json"]["status"], "STOP; NO RETRY")

    def test_proceeds_when_the_time_left_is_sufficient(self):
        need = self.needed()
        io = self.Limited(need + 60, need + 120)
        with tempfile.TemporaryDirectory() as temp:
            out = provisioned(Path(temp) / "op01")
            runner.execute(plan(), {}, io, out)
            budget = json.loads((out / "TIME-BUDGET.json").read_text())
            self.assertTrue(budget["sufficient"])
            self.assertEqual(budget["binding_limit"], "node process lifetime")
            self.assertEqual(len(io.signed), 4)

    def test_never_refuses_on_time_after_signing_has_started(self):
        need = self.needed()
        io = self.Limited(need + 60, need + 60)
        real = time.time
        jumped = []

        def later():
            # After the first signature the clock runs past both ends; the attempt still completes.
            return real() + (10 ** 6 if io.signed else 0)

        with tempfile.TemporaryDirectory() as temp, mock.patch.object(runner.time, "time", side_effect=later):
            out = provisioned(Path(temp) / "op01")
            runner.execute(plan(), {}, io, out)
            self.assertEqual(len(io.signed), 4)
            self.assertEqual(io.time_limit_calls, 1)
            self.assertEqual(json.loads((out / "RESULT.json").read_text())["steps"], ["01A", "01B", "01C", "01D"])

    def test_enforcement_wait_is_capped_at_the_last_moment_every_step_still_fits(self):
        need = self.needed()
        # Not enforced, and only a few seconds of slack beyond the time every step needs: the wait stops there,
        # long before the sealed bound (30 s in the fixture is not reached either).
        class Polling(self.Limited):
            def enforcement_requirement(self, manifest):
                return dict(super().enforcement_requirement(manifest), poll_seconds=2)
        io = Polling(need + 4, need + 10 ** 6, enforced=False)
        clock = [0.0]
        with mock.patch.object(runner.time, "sleep", side_effect=lambda s: clock.__setitem__(0, clock[0] + s)), \
                mock.patch.object(runner.time, "monotonic", side_effect=lambda: clock[0]):
            records = self.refused(io, "DRWA enforcement not observed before the OP01 time budget runs out")
        self.assertEqual(records["ENFORCEMENT.json"]["deadline"], "time budget")
        self.assertLessEqual(clock[0], 4)

    def test_rehearsal_records_the_budget_and_never_signs(self):
        need = self.needed()
        io = self.Limited(need - 30, need + 10 ** 6)
        with tempfile.TemporaryDirectory() as temp:
            out = provisioned(Path(temp) / "op01")
            runner.preflight_before_sign(dict(plan(), binding_schema="op01-native-keys-v1"), {}, io, out)
            budget = json.loads((out / "TIME-BUDGET.json").read_text())
            self.assertFalse(budget["sufficient"])
            self.assertEqual(json.loads((out / "RESULT.json").read_text())["status"],
                             "PRE-SIGNATURE-READY; NO SIGNING OR SUBMISSION")
            self.assertFalse(io.signed)
            self.assertFalse(io.posted)
            # The rehearsal's enforcement wait runs to the earlier end, not the budget's last moment.
            self.assertEqual(json.loads((out / "ENFORCEMENT.json").read_text())["deadline"], "sealed bound")

    def test_step_bounds_are_the_runners_own_for_the_selected_plan(self):
        node, c04, proofs = test_p7_op01_compose.fixture()
        selected = test_p7_op01_compose.composer.compose(node, c04, proofs, test_p7_op01_compose.g6,
                                                         test_p7_op01_compose.selection, "ab" * 32, "cd" * 32,
                                                         "ef" * 32)
        runner.validate_plan(selected)
        for row in selected["steps"]:
            with self.subTest(step=row["id"]):
                # capture_step: poll_attempts x 5 s + (poll_attempts - 1) x interval; plus every 5 s read, the
                # three 10 s signing subprocesses, the 30 s decoder and, for 01D, B_reg and the postflight.
                window = row["poll_attempts"] * 5 + (row["poll_attempts"] - 1) * row["poll_interval_seconds"]
                # Each account-proof readback is verified with one more read (capture_step).
                proofs = sum(1 for entry in row["readbacks"] if entry["id"] == "account-proof")
                self.assertEqual(proofs, 1)
                reads = 5 + len(row["readbacks"]) + proofs + 7 * (1 + len(row["related_record_keys"]))
                expected = reads * 5 + 30 + window + 30
                if row["id"] == "01D":
                    expected += 3 * 5 + 4 * 7 * 5 + selected["breg_selection"]["max_wall_seconds"] + 5
                self.assertEqual(runner.step_bound_seconds(selected, row), expected)
                self.assertEqual(window, 359)
        # The selected four-step run still cannot fit the existing 600 s node lifetime.
        self.assertEqual([runner.step_bound_seconds(selected, row) for row in selected["steps"]],
                         [539, 609, 504, 974])
        self.assertGreater(sum(runner.step_bound_seconds(selected, row) for row in selected["steps"]), 600)

    @staticmethod
    def frames(not_before, not_afters):
        """Plan arguments carrying entry-312-shaped proof frames with the given not-after values (ms)."""
        frame = test_p7_op01_compose.composer.records.frame
        ends = iter(not_afters)

        def envelope():
            message = frame(b"DRWA/TEST/candidate1", b"domain", not_before.to_bytes(8, "big"),
                            next(ends).to_bytes(8, "big"))
            return frame(message, frame(b"\0" * 8), frame(b"\1" * 64))

        certificate = frame(b"id", b"hash", b"version", not_before.to_bytes(8, "big"), next(ends).to_bytes(8, "big"),
                            frame(b"\0" * 8), frame(b"\1" * 64))
        rows = {"01A": ["aa", "bb", envelope().hex(), envelope().hex()],
                "01B": ["aa", "bb", {}, "cc", "dd", certificate.hex()],
                "01C": ["aa", frame(envelope(), envelope(), envelope()).hex()],
                "01D": [{}, "ee", frame(envelope(), envelope(), envelope()).hex()]}
        return {"steps": [{"id": ident, "arguments": rows[ident]} for ident in ("01A", "01B", "01C", "01D")]}

    def test_proof_end_is_the_earliest_not_after_of_every_sealed_frame(self):
        genesis_ms = 1797595200 * 1000
        normal = [genesis_ms + 596000] * 9
        self.assertEqual(runner.proof_validity_end_unix(self.frames(genesis_ms, normal)), 1797595200 + 596)
        for index in range(9):
            with self.subTest(frame=index):
                ends = list(normal)
                ends[index] = genesis_ms + 300000
                self.assertEqual(runner.proof_validity_end_unix(self.frames(genesis_ms, ends)), 1797595200 + 300)
        for label, change in (("not a frame", lambda plan: plan["steps"][0]["arguments"].__setitem__(2, "ff")),
                              ("short certificate", lambda plan: plan["steps"][1]["arguments"].__setitem__(5, "0a0100")),
                              ("validity reversed", None)):
            with self.subTest(case=label):
                plan = self.frames(genesis_ms, normal) if change else self.frames(genesis_ms + 10 ** 6, normal)
                if change:
                    change(plan)
                with self.assertRaises(ValueError):
                    runner.proof_validity_end_unix(plan)

    def test_native_time_limits_come_from_the_sealed_lifetime_and_the_recorded_launch(self):
        genesis = 1797595200
        clock = {"genesis_start": genesis, "operator_window": [genesis - 240, genesis - 15]}
        plan = self.frames(genesis * 1000, [(genesis + 596) * 1000] * 9)
        with tempfile.TemporaryDirectory() as temp:
            assembly = Path(temp)
            (assembly / "package").mkdir()
            (assembly / "manifest.json").write_text(json.dumps({"clock": clock}))
            manifest = {"clock": clock}
            manifest_sha = hashlib.sha256((assembly / "manifest.json").read_bytes()).hexdigest()
            overrides = assembly / "package/local-overrides.sh"
            completion = assembly / "owner203-completion.json"
            io = mock.Mock(assembly=assembly)

            def record(**change):
                value = {"status": "WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED", "manifest_sha256": manifest_sha,
                         "clock": clock, "checked_unix": genesis - 60.25}
                value.update(change)
                completion.write_text(json.dumps(value))

            overrides.write_text("export LOCALNET_MAX_SECONDS=600\n")
            record()
            with mock.patch.dict(runner.os.environ, {"OP01_LAUNCH_UNIX": str(genesis - 15)}):
                # An operator environment value plays no part: only the recorded completion counts.
                limits = runner.NativeIO.time_limits(io, manifest, plan)
            self.assertEqual(limits, {"launch_unix": genesis - 60.25, "lifetime_seconds": 600,
                                      "node_end_unix": genesis + 539.75, "proof_end_unix": genesis + 596,
                                      "proof_windows_unix": {ident: (genesis, genesis + 596)
                                                             for ident in ("01A", "01B", "01C", "01D")}})

            unavailable = "recorded launch completion unavailable for this package"
            for label, overrides_text, change, message in (
                    ("completion before the window", None, {"checked_unix": genesis - 241}, unavailable),
                    ("completion after the window", None, {"checked_unix": genesis - 14}, unavailable),
                    ("completion of another manifest", None, {"manifest_sha256": "0" * 64}, unavailable),
                    ("completion of another clock", None, {"clock": dict(clock, genesis_start=genesis + 1)}, unavailable),
                    ("completion not validated", None, {"status": "STATIC"}, unavailable),
                    ("completion time missing", None, {"checked_unix": None}, unavailable),
                    ("lifetime above the Node cap", "export LOCALNET_MAX_SECONDS=601\n", {},
                     "sealed node lifetime unavailable"),
                    ("two lifetimes", "export LOCALNET_MAX_SECONDS=600\nexport LOCALNET_MAX_SECONDS=300\n", {},
                     "sealed node lifetime unavailable")):
                with self.subTest(case=label):
                    overrides.write_text(overrides_text or "export LOCALNET_MAX_SECONDS=600\n")
                    record(**change)
                    with self.assertRaisesRegex(ValueError, message):
                        runner.NativeIO.time_limits(io, manifest, plan)
            overrides.write_text("export LOCALNET_MAX_SECONDS=600\n")
            completion.unlink()
            with self.assertRaisesRegex(ValueError, unavailable):
                runner.NativeIO.time_limits(io, manifest, plan)

    def test_extended_lifetime_requires_selected_node_launcher(self):
        genesis = 1797595200
        plan = self.frames(genesis * 1000, [(genesis + 596) * 1000] * 9)
        clock = {"genesis_start": genesis, "operator_window": [genesis - 240, genesis - 15]}
        with tempfile.TemporaryDirectory() as temp:
            assembly = Path(temp)
            (assembly / "package").mkdir()
            (assembly / "manifest.json").write_text(json.dumps({"clock": clock}))
            (assembly / "package/local-overrides.sh").write_text("export LOCALNET_MAX_SECONDS=3600\n")
            (assembly / "owner203-completion.json").write_text(json.dumps({
                "status": "WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED",
                "manifest_sha256": hashlib.sha256((assembly / "manifest.json").read_bytes()).hexdigest(),
                "clock": clock, "checked_unix": genesis - 60}))
            io = mock.Mock(assembly=assembly)
            with self.assertRaisesRegex(ValueError, "3600 s launcher not present"):
                runner.NativeIO.time_limits(io, {"clock": clock}, plan)
            launcher = assembly / "pinned/node-source/scripts/testnet/include/terminal.sh"
            launcher.parent.mkdir(parents=True)
            launcher.write_text('[[ "$seconds" -ge 1 && "$seconds" -le 3600 ]]\n')
            self.assertEqual(runner.NativeIO.time_limits(io, {"clock": clock}, plan)["lifetime_seconds"], 3600)
            launcher.write_text('''nativeRuntimeLimit() {
  local limit=3600 profile_file actual
  case ${LOCALNET_RUNTIME_PROFILE:-legacy} in
    legacy|op01) ;;
    ordinary) limit=600 ;;
  esac
  [[ "$seconds" -ge 1 && "$seconds" -le "$limit" ]] || return 1
}
''')
            self.assertEqual(runner.NativeIO.time_limits(io, {"clock": clock}, plan)["lifetime_seconds"], 3600)
            launcher.write_text(launcher.read_text().replace('legacy|op01) ;;', 'legacy) ;;'))
            with self.assertRaisesRegex(ValueError, "3600 s launcher not present"):
                runner.NativeIO.time_limits(io, {"clock": clock}, plan)

    def test_staggered_frames_budget_each_inclusion_and_final_capture(self):
        now = time.time()
        selected = plan()
        for row in selected["steps"]:
            row["poll_attempts"] = 30
        bounds = [runner.step_bound_seconds(selected, row) for row in selected["steps"]]
        starts = [now - 1, now + bounds[0] - 1, now + sum(bounds[:2]) - 1,
                  now + sum(bounds[:3]) - 1]
        windows = {row["id"]: (start, start + 596)
                   for row, start in zip(selected["steps"], starts)}
        limits = {"node_end_unix": now + sum(bounds) + 60,
                  "proof_end_unix": windows["01A"][1], "proof_windows_unix": windows}
        budget = runner.time_budget(limits, selected)
        self.assertTrue(budget["sufficient"])
        self.assertAlmostEqual(budget["schedule"]["01D"]["latest_inclusion_unix"] -
                               budget["schedule"]["01D"]["start_unix"], 239)
        limits["node_end_unix"] = now + sum(bounds) - 10
        self.assertFalse(runner.time_budget(limits, selected)["sufficient"])
        limits["node_end_unix"] = now + sum(bounds) + 60
        windows["01C"] = (starts[0], starts[0] + 596)
        self.assertFalse(runner.time_budget(limits, selected)["sufficient"])

    def test_selected_sixty_poll_schedule_charges_01d_prestate_and_final_capture(self):
        node, c04, proofs = test_p7_op01_compose.fixture()
        selected = test_p7_op01_compose.composer.compose(node, c04, proofs, test_p7_op01_compose.g6,
                                                         test_p7_op01_compose.selection, "ab" * 32, "cd" * 32,
                                                         "ef" * 32)
        genesis = 1797595200
        windows = {ident: (genesis + start, genesis + end) for ident, start, end in
                   (("01A", 280, 876), ("01B", 810, 1406), ("01C", 1420, 2016), ("01D", 1920, 2516))}
        limits = {"node_end_unix": genesis + 3540, "proof_end_unix": genesis + 876,
                  "proof_windows_unix": windows}
        with mock.patch.object(runner.time, "time", return_value=genesis + 285):
            budget = runner.time_budget(limits, selected)
        self.assertTrue(budget["sufficient"])
        self.assertEqual(list(budget["per_step_seconds"].values()), [539, 609, 504, 974])
        self.assertEqual([budget["schedule"][ident]["latest_inclusion_unix"] - genesis
                          for ident in ("01A", "01B", "01C", "01D")], [689, 1228, 1837, 2356])
        self.assertEqual(budget["left_seconds"] - budget["needed_seconds"], 629)
        self.assertEqual(windows["01D"][1] - budget["schedule"]["01D"]["latest_inclusion_unix"], 160)

if __name__ == "__main__":
    unittest.main()
