import base64
import hashlib
import importlib.util
import io as bytes_io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.error

spec = importlib.util.spec_from_file_location("p7_native_runner", Path(__file__).with_name("p7-native-runner.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def row(kind, data, value="0"):
    address = "erd1" + "a" * 58
    return {"id": kind, "kind": kind, "expected_hash": "ab" * 32,
            "receipt_poll_attempts": 2, "receipt_poll_interval_seconds": 1,
            "native_readbacks": [f"/address/{address}/key/aa?blockNonce=1"],
            "signed_transaction": {"nonce": 1, "value": value, "receiver": address,
                                   "sender": address, "gasPrice": 1, "gasLimit": 100000,
                                   "data": base64.b64encode(data.encode()).decode(),
                                   "chainID": "local-testnet", "version": 2,
                                   "signature": "cd" * 64}}


class P7NativeRunnerTest(unittest.TestCase):
    def test_round49_proxy_routes_refuse_missing_shard_and_forced_ordinary_shard(self):
        selected = row("holder", "DRWASetEligibilityDecision@01@0a0178")
        selected["native_readbacks"] = ["/block/by-hash/" + "ab" * 32 + "?withTxs=true"]
        with self.assertRaisesRegex(ValueError, "readback routes unavailable"):
            runner.validate(selected)
        selected["native_readbacks"] = ["/block/4294967295/by-hash/" + "ab" * 32 + "?withTxs=true"]
        runner.validate(selected)
        selected["native_readbacks"] = ["/address/erd1" + "a" * 58 +
                                         "/key/aa?forced-shard-id=0&blockNonce=1"]
        with self.assertRaisesRegex(ValueError, "readback routes unavailable"):
            runner.validate(selected)

    def test_selected_original_shapes(self):
        for item in (row("registration", "DRWARegisterToken@" + "aa" * 32 + "@0a0178@0a0178", "1"),
                     row("holder", "DRWASetEligibilityDecision@01@0a0178"),
                     row("paid-transfer", "ESDTTransfer@544f4b454e2d616263646566@01"),
                     row("open", "DRWAOpenProgram@01@0a0178")):
            runner.validate(item)
        bad = row("paid-transfer", "ESDTTransfer@544f4b454e2d616263646566@00")
        with self.assertRaisesRegex(ValueError, "paid transfer"):
            runner.validate(bad)
        bad = row("holder", "DRWASetEligibilityDecision@01@0a0178")
        bad["signed_transaction"]["chainID"] = "public-chain"
        with self.assertRaisesRegex(ValueError, "local chain"):
            runner.validate(bad)
        selected = row("selected-call", "DRWAEmergencyAdd@01")
        selected["expected_call"] = "DRWAEmergencyAdd"
        runner.validate(selected)
        selected["expected_call"] = "DRWAEmergencyLift"
        with self.assertRaisesRegex(ValueError, "selected native call differs"):
            runner.validate(selected)
        selected["expected_call"] = "DRWAEmergencyAdd"
        selected["receipt_poll_attempts"] = 0
        with self.assertRaisesRegex(ValueError, "observation bound unavailable"):
            runner.validate(selected)
        selected = row("selected-call", "DRWARegisterToken@" + "aa" * 32 + "@0a0178@0a0178")
        selected["expected_call"] = "DRWARegisterToken"
        with self.assertRaisesRegex(ValueError, "selected native call differs"):
            runner.validate(selected)

    def test_ambiguous_post_is_one_attempt(self):
        selected = row("registration", "DRWARegisterToken@" + "aa" * 32 + "@0a0178@0a0178", "1")
        calls = []

        def request(path, payload=None, *, deadline=None, late_path=None):
            calls.append((path, payload is not None))
            if path == "/network/config":
                return {"config": {"erd_chain_id": "local-testnet"}}
            raise TimeoutError("ambiguous send")

        with tempfile.TemporaryDirectory() as directory, patch.object(runner, "request", request):
            output = Path(directory) / "attempt"
            with self.assertRaisesRegex(TimeoutError, "ambiguous send"):
                runner.submit(Path(directory), "ab" * 32, "cd" * 32, selected, output)
            self.assertEqual(calls, [("/network/config", False), ("/transaction/send", True)])
            self.assertTrue((output / "ATTEMPT.json").is_file())
            self.assertTrue((output / "SEND_ERROR.txt").is_file())
            with self.assertRaises(FileExistsError):
                runner.submit(Path(directory), "ab" * 32, "cd" * 32, selected, Path(directory) / "second")
            self.assertEqual(len(calls), 2)

    def test_gateway_transaction_not_found_is_pending_never_a_resend(self):
        """Same class as R8 OP01: the exact proxy HTTP 500 body while no observer knows the original."""
        body = b'{"data":null,"error":"transaction not found","code":"internal_issue"}'
        selected = row("registration", "DRWARegisterToken@" + "aa" * 32 + "@0a0178@0a0178", "1")
        selected["receipt_poll_attempts"] = 3

        def run(replies):
            calls = []

            def request(path, payload=None, *, deadline=None, late_path=None):
                calls.append(path)
                if path == "/network/config":
                    return {"config": {"erd_chain_id": "local-testnet"}}
                if path == "/transaction/send":
                    return {"txHash": selected["expected_hash"]}
                if path.endswith("/process-status"):
                    code, reply = replies.pop(0)
                    if code != 200:
                        raise urllib.error.HTTPError(runner.GATEWAY + path, code, "error", {}, bytes_io.BytesIO(reply))
                    return reply
                return {"transaction": {}}
            with tempfile.TemporaryDirectory() as directory, \
                    patch.object(runner, "request", request), patch.object(runner.time, "sleep"):
                try:
                    runner.submit(Path(directory), "ab" * 32, "cd" * 32, selected, Path(directory) / "output")
                except Exception as exc:
                    return calls, exc, sorted(p.name for p in (Path(directory) / "output").iterdir())
            return calls, None, []

        calls, exc, files = run([(500, body), (500, body), (200, {"status": "pending"})])
        self.assertEqual(calls.count("/transaction/send"), 1)
        self.assertEqual(sum(c.endswith("/process-status") for c in calls), 3)
        self.assertRegex(str(exc), "native result unavailable; no resend")
        self.assertIn("PENDING-PROCESS-STATUS-0000.json", files)
        for code, reply in ((500, b'{"data":null,"error":"internal","code":"internal_issue"}'), (404, body)):
            calls, exc, _ = run([(code, reply)])
            self.assertIsInstance(exc, urllib.error.HTTPError)
            self.assertEqual(calls.count("/transaction/send"), 1)
            self.assertEqual(sum(c.endswith("/process-status") for c in calls), 1)

    def test_cli_submit_waits_for_the_drwa_enforcement_gate_first(self):
        """Same class as R8 OP01 (C-META01): the CLI submitted a DRWA original ungated."""
        events = []

        class Campaign:
            @staticmethod
            def await_drwa_enforcement(root, manifest, run_root):
                events.append(("gate", Path(run_root).name, manifest))
                raise ValueError("DRWA enforcement not observed within the sealed bound; nothing signed")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "manifest.json").write_text('{"roles": []}')
            row = {"id": "registration"}
            with patch.object(runner, "load", return_value=(root, "ab" * 32, "cd" * 32, row)), \
                    patch.object(runner, "campaign_gate", return_value=Campaign) as loader, \
                    patch.object(runner, "submit", side_effect=lambda *a: events.append(("submit",))) as submit:
                with self.assertRaisesRegex(ValueError, "DRWA enforcement not observed"):
                    runner.main(["p7-native-runner.py", "submit", str(root), "registration", "ab" * 32,
                                 str(root / "out")])
                submit.assert_not_called()
                # The sealed manifest goes to the loader, which binds the gate member bytes to it.
                loader.assert_called_once_with({"roles": []})
            self.assertEqual(events, [("gate", "out.enforcement", {"roles": []})])
            self.assertFalse((root / "out").exists())
            self.assertFalse((root / "p7-attempts").exists())
            Campaign.await_drwa_enforcement = staticmethod(lambda r, m, d: events.append(("gate-ok",)))
            with patch.object(runner, "load", return_value=(root, "ab" * 32, "cd" * 32, row)), \
                    patch.object(runner, "campaign_gate", return_value=Campaign), \
                    patch.object(runner, "submit", side_effect=lambda *a: events.append(("submit",))):
                runner.main(["p7-native-runner.py", "submit", str(root), "registration", "ab" * 32,
                             str(root / "out2")])
            self.assertEqual(events[-2:], [("gate-ok",), ("submit",)])
        gate = runner.campaign_gate()
        self.assertTrue(callable(gate.await_drwa_enforcement))
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(runner, "__file__", str(Path(directory) / "native-runner.py")):
            with self.assertRaisesRegex(ValueError, "DRWA enforcement gate unavailable"):
                runner.campaign_gate()

    def test_receipt_budget_stops_without_final_sleep_or_resend(self):
        selected = row("registration", "DRWARegisterToken@" + "aa" * 32 + "@0a0178@0a0178", "1")
        selected["receipt_poll_attempts"] = 1
        calls = []
        def request(path, payload=None, *, deadline=None, late_path=None):
            calls.append(path)
            if path == "/network/config":
                return {"config": {"erd_chain_id": "local-testnet"}}
            if path == "/transaction/send":
                return {"txHash": selected["expected_hash"]}
            return {"status": "pending"}
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(runner, "request", request), \
                patch.object(runner.time, "sleep") as sleep:
            with self.assertRaisesRegex(ValueError, "native result unavailable"):
                runner.submit(Path(directory), "ab" * 32, "cd" * 32, selected,
                              Path(directory) / "output")
            sleep.assert_not_called()
        self.assertEqual(calls.count("/transaction/send"), 1)

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(runner, "request", request), \
                patch.object(runner.time, "monotonic", side_effect=(0, 100)):
            with self.assertRaisesRegex(ValueError, "wall limit exceeded"):
                runner.submit(Path(directory), "ab" * 32, "cd" * 32, selected,
                              Path(directory) / "output")

    def test_x65_late_terminal_and_late_receipt_never_complete(self):
        selected = row("registration", "DRWARegisterToken@" + "aa" * 32 + "@0a0178@0a0178", "1")
        selected["receipt_poll_attempts"] = 1
        for late_route in ("status", "receipt"):
            clock = [0]
            calls = []
            def request(path, payload=None, *, deadline=None, late_path=None):
                calls.append(path)
                if path == "/network/config":
                    return {"config": {"erd_chain_id": "local-testnet"}}
                if path == "/transaction/send":
                    return {"txHash": selected["expected_hash"]}
                if path.endswith("/process-status"):
                    clock[0] = 100 if late_route == "status" else 1
                    return {"status": "success"}
                clock[0] = 100
                return {"transaction": {}}
            with tempfile.TemporaryDirectory() as directory, \
                    patch.object(runner, "request", request), \
                    patch.object(runner.time, "monotonic", lambda: clock[0]):
                with self.assertRaisesRegex(ValueError, "wall limit exceeded"):
                    runner.submit(Path(directory), "ab" * 32, "cd" * 32, selected,
                                  Path(directory) / "output")
                self.assertTrue((Path(directory) / "output/ATTEMPT.json").is_file())
                self.assertTrue((Path(directory) / "output" /
                                 ("LATE-PROCESS-STATUS-0000.json" if late_route == "status"
                                  else "LATE-RECEIPT.json")).is_file())
            self.assertEqual(calls.count("/transaction/send"), 1)
            self.assertEqual(sum("?withResults=true" in route for route in calls),
                             int(late_route == "receipt"))

    def test_slow_stream_is_interrupted_by_absolute_deadline(self):
        class SlowResponse:
            url = runner.GATEWAY + "/transaction/" + "ab" * 32 + "/process-status"
            def __enter__(self):
                return self
            def __exit__(self, *_):
                return False
            def read(self, _limit):
                time.sleep(0.2)
                return b'{"code":"successful","data":{"status":"success"}}'
        class Opener:
            def __init__(self):
                self.timeout = None
            def open(self, _request, timeout):
                self.timeout = timeout
                return SlowResponse()
        opener = Opener()
        with tempfile.TemporaryDirectory() as temp, \
                patch.object(runner.urllib.request, "build_opener", return_value=opener):
            with self.assertRaisesRegex(TimeoutError, "wall limit exceeded"):
                runner.request("/transaction/" + "ab" * 32 + "/process-status",
                               deadline=time.monotonic() + 0.03,
                               late_path=Path(temp) / "LATE-PROCESS-STATUS-0000.json")
            self.assertFalse((Path(temp) / "LATE-PROCESS-STATUS-0000.json").exists())
        self.assertGreater(opener.timeout, 0)
        self.assertLessEqual(opener.timeout, 0.03)

    def test_x65_complete_late_body_is_retained_through_real_transport(self):
        selected = row("registration", "DRWARegisterToken@" + "aa" * 32 + "@0a0178@0a0178", "1")
        selected["receipt_poll_attempts"] = 1
        for delayed in ("status", "receipt"):
            clock = [0]
            routes = []
            class Response:
                def __init__(self, url):
                    self.url = url
                def __enter__(self):
                    return self
                def __exit__(self, *_):
                    return False
                def read(self, _limit):
                    route = self.url.removeprefix(runner.GATEWAY)
                    routes.append(route)
                    if route == "/network/config":
                        data = {"config": {"erd_chain_id": "local-testnet"}}
                    elif route == "/transaction/send":
                        data = {"txHash": selected["expected_hash"]}
                    elif route.endswith("/process-status"):
                        clock[0] = 100 if delayed == "status" else 1
                        data = {"status": "success"}
                    else:
                        clock[0] = 100
                        data = {"transaction": {"hash": selected["expected_hash"]}}
                    return json.dumps({"code": "successful", "data": data}).encode()
            class Opener:
                def open(self, request, timeout):
                    self.assert_timeout(timeout)
                    return Response(request.full_url)
                def assert_timeout(self, timeout):
                    assert 0 < timeout <= 5
            with tempfile.TemporaryDirectory() as temp, \
                    patch.object(runner.urllib.request, "build_opener", return_value=Opener()), \
                    patch.object(runner.time, "monotonic", lambda: clock[0]):
                with self.assertRaisesRegex(TimeoutError, "wall limit exceeded"):
                    runner.submit(Path(temp), "ab" * 32, "cd" * 32, selected,
                                  Path(temp) / "output")
                late = Path(temp) / "output" / ("LATE-PROCESS-STATUS-0000.json" if
                                                 delayed == "status" else "LATE-RECEIPT.json")
                evidence = json.loads(late.read_bytes())
                self.assertEqual(evidence["status"], "AMBIGUOUS; NO RESEND")
                raw = base64.b64decode(evidence["raw_response_base64"])
                self.assertEqual(hashlib.sha256(raw).hexdigest(), evidence["raw_sha256"])
                self.assertEqual(json.loads(raw)["data"].get("status", "success"), "success")
                self.assertTrue((Path(temp) / "output/ATTEMPT.json").is_file())
                self.assertFalse((Path(temp) / "output/CAPTURE.json").exists())
            self.assertEqual(routes.count("/transaction/send"), 1)
            self.assertEqual(sum("?withResults=true" in route for route in routes),
                             int(delayed == "receipt"))


if __name__ == "__main__":
    unittest.main()
