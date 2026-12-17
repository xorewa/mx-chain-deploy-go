"""Offline in-process four-step OP01 transport; no key or listener is used."""
import copy
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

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
                               "poll_interval_seconds": 1}, "steps": rows}


class FixtureIO:
    op01_breg = proof_module
    def __init__(self):
        self.signed = []
        self.posted = []
        self.current = None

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

    def observe(self, manifest, role, path):
        index = len(self.posted)
        if path == "/network/status":
            return {"status": {"erd_highest_final_nonce": index}}
        if path.startswith("/address/"):
            if path.endswith("/nonce?onFinalBlock=true"):
                return {"nonce": index + 1, "blockInfo": {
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
            out = Path(temp) / "preflight"
            runner.preflight_before_sign(selected, {}, io, out)
            result = json.loads((out / "RESULT.json").read_text())
            self.assertEqual(result["status"], "PRE-SIGNATURE-READY; NO SIGNING OR SUBMISSION")
            self.assertEqual(result["step"], "01A")
            self.assertFalse(io.signed)
            self.assertFalse(io.posted)
            self.assertFalse((Path(temp) / "p7-op01-attempts").exists())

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
                runner.preflight_before_sign(selected, {}, io, Path(temp) / "wrong")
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
                with self.assertRaisesRegex(ValueError, "native result or original differs"):
                    runner.execute(plan(), {}, io, out)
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
                    runner.execute(plan(), {}, io, out)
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
                runner.execute(packet, {}, io, out)
            self.assertEqual(len(io.signed), 4)
            self.assertEqual(json.loads((out / "ABORT.json").read_text())["completed"],
                             ["01A", "01B", "01C"])
            self.assertTrue((out / runner.FOLDERS["01D"] / "DECODED_RECORD.json").is_file())
            self.assertFalse((out / "RESULT.json").exists())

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
                runner.execute(plan(), {}, io, out)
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
            "native final account/proof root differs from receipt committed header root")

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
            with self.assertRaisesRegex(ValueError, "native final account/proof root differs"):
                runner.execute(plan(), {}, io, out)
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
            "native final account/proof root differs from receipt committed header root")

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
            ForeignBlockIO(), "native record block is not receipt committed block")

    def test_mutant_invalid_native_proof_refuses_before_next_signature(self):
        class InvalidProofIO(FixtureIO):
            def verify_account_proof(self, manifest, role, root, address, proof):
                if address == runner.SYSTEM_ACCOUNT:
                    self.asserted_root = root
                    return False
                return super().verify_account_proof(manifest, role, root, address, proof)
        io = InvalidProofIO()
        self.assert_first_step_abort(io, "native system record proof or repeated final read differs")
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
            ("header-root equality",
             'block.get("stateRootHash") == canonical_root and root == canonical_root,',
             'True,', WrongHeaderRoot),
            ("receipt-block binding",
             'block_hash == committed.get("blockHash") == header.get("hash") and\n'
             '            nonce == committed.get("blockNonce") == header.get("nonce") and\n'
             '            block.get("hash") == header.get("hash") and block.get("nonce") == header.get("nonce"),',
             'True,', ForeignReceiptBlock),
            ("proof verification",
             'io.verify_account_proof(manifest, verifier_role, canonical_root, address, p["mainProof"])',
             'True', UnverifiedRecord),
        )
        for label, target, replacement, fixture in mutants:
            with self.subTest(mutant=label):
                self.assertEqual(source.count(target), 1)
                mutated = source.replace(target, replacement)
                if label == "header-root equality":
                    # The merged reader has a second public-root equality at
                    # the proof gate; disable both guards for this mutant.
                    extra = 'block.get("stateRootHash") == root and'
                    self.assertEqual(mutated.count(extra), 1)
                    mutated = mutated.replace(extra, 'True and')
                namespace = {"__name__": "p7_op01_finality_mutant", "__file__": str(MODULE)}
                exec(compile(mutated, str(MODULE), "exec"), namespace)
                io = fixture()
                with tempfile.TemporaryDirectory() as temp:
                    result = namespace["execute"](plan(), {}, io, Path(temp) / "STEP-01")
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
                runner.execute(packet, {}, io, out)
            self.assertEqual(io.signed, [])
            self.assertEqual(io.posted, [])
            self.assertTrue((out / "ABORT.json").is_file())

    def test_four_step_dry_run(self):
        packet = plan()
        runner.validate_plan(packet)
        io = FixtureIO()
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "STEP-01"
            result = runner.execute(packet, {}, io, out)
            self.assertEqual(list(result), ["01A", "01B", "01C", "01D"])
            self.assertEqual([i for i, _ in io.signed], [0, 1, 1, 1])
            self.assertEqual(len(io.posted), 4)
            self.assertEqual(json.loads((out / "RESULT.json").read_text())["steps"], list(result))
            self.assertEqual(io.posted[3]["data"], runner.unsigned(packet["steps"][3], packet, result)["data"])
            with self.assertRaises(FileExistsError):
                runner.execute(packet, {}, io, out)
            self.assertEqual(len(io.posted), 4)
            with self.assertRaises(FileExistsError):
                runner.execute(packet, {}, io, Path(temp) / "STEP-01-second-output")
            self.assertEqual(len(io.posted), 4)

    def test_forced_01b_oracle_abort_preserves_and_does_not_continue(self):
        packet = plan()
        packet["steps"][1]["oracle"][4]["expected"] = 11
        io = FixtureIO()
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "STEP-01"
            with self.assertRaisesRegex(ValueError, "numeric oracle failed: fee"):
                runner.execute(packet, {}, io, out)
            self.assertEqual(len(io.signed), 2)
            self.assertEqual(len(io.posted), 2)
            abort = json.loads((out / "ABORT.json").read_text())
            self.assertEqual(abort["completed"], ["01A"])
            self.assertEqual(abort["status"], "STOP; NO RETRY")
            self.assertTrue((out / "01B-issuer-admission" / "CAPTURE.json").is_file())
            self.assertFalse((out / "01C-bootstrap-intent").exists())


if __name__ == "__main__":
    unittest.main()
