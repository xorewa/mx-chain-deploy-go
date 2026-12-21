"""Recorded, inert API fixtures for the three-world ordinary comparison."""

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import y15_ordinary_worlds as worlds


FIXTURES = Path(__file__).parent / "testdata" / "y15_ordinary_worlds"
REAL_NATIVE_HASH = worlds.native_original_hash


def recorded():
    plan = worlds.parse_json((FIXTURES / "plan.json").read_bytes())
    captures = {name: worlds.parse_json((FIXTURES / (name + ".json")).read_bytes())
                for name in worlds.WORLDS}
    return plan, captures


class OrdinaryWorldsTest(unittest.TestCase):
    def setUp(self):
        # The fixture hashes were computed once with the sealed SDK codec.
        # The unit test uses a fixed lookup so it has no private SDK runtime
        # dependency; unknown or changed bytes cannot return the old hash.
        plan = worlds.parse_json((FIXTURES / "plan.json").read_bytes())
        known = {worlds.canonical(worlds.parse_json(bytes.fromhex(flow["encoded_transaction_hex"]))):
                 flow["tx_hash"] for flow in plan["flows"] if "encoded_transaction_hex" in flow}
        patcher = mock.patch.object(worlds, "native_original_hash",
                                    side_effect=lambda signed, _: known.get(
                                        worlds.canonical(signed),
                                        hashlib.sha256(worlds.canonical(signed)).hexdigest()))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_recorded_pass_is_sealed_and_checks_every_response(self):
        plan, captures = recorded()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "sealed"
            result = worlds.seal(output, plan, captures)
            self.assertEqual(result["status"], "PASS")
            self.assertEqual(len(result["response_sha256"]["upstream"]), 11)
            for line in (output / "SHA256SUMS").read_text().splitlines():
                expected, member = line.split("  ", 1)
                self.assertEqual(worlds.digest((output / member).read_bytes()), expected)

    def test_one_byte_output_difference_refused_without_seal(self):
        plan, captures = recorded()
        key = "esdt_transfer.transaction"
        raw = bytes.fromhex(captures["node_configured"]["responses"][key])
        changed = raw.replace(b'"gasUsed":1234', b'"gasUsed":1235')
        self.assertEqual(sum(a != b for a, b in zip(raw, changed)), 1)
        captures["node_configured"]["responses"][key] = changed.hex()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "sealed"
            with self.assertRaisesRegex(ValueError, "ordinary parity differs: esdt_transfer.transaction"):
                worlds.seal(output, plan, captures)
            self.assertFalse(output.exists())

    def test_missing_world_refused(self):
        plan, captures = recorded()
        del captures["node_unconfigured"]
        with self.assertRaisesRegex(ValueError, "missing or extra world"):
            worlds.compare(plan, captures)

    def test_mismatched_input_set_refused(self):
        plan, captures = recorded()
        captures["node_configured"]["input_set_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "input set"):
            worlds.compare(plan, captures)

    def test_one_byte_signed_signature_change_refused_even_with_updated_input_seals(self):
        plan, captures = recorded()
        flow = plan["flows"][0]
        before = bytes.fromhex(flow["encoded_transaction_hex"])
        changed = before.replace(b'"signature":"ab', b'"signature":"bb')
        self.assertEqual(sum(a != b for a, b in zip(before, changed)), 1)
        flow["encoded_transaction_hex"] = changed.hex()
        for capture in captures.values():
            capture["input_set_sha256"] = worlds.validate_plan(plan)
        with self.assertRaisesRegex(ValueError, "signed bytes do not produce fetched native hash"):
            worlds.compare(plan, captures)

    def test_transaction_missing_from_block_refused(self):
        plan, captures = recorded()
        key = "esdt_issue.block"
        raw = bytes.fromhex(captures["node_configured"]["responses"][key])
        body = worlds.parse_json(raw)
        body["data"]["block"]["miniBlocks"][0]["transactions"] = []
        captures["node_configured"]["responses"][key] = worlds.canonical(body).hex()
        with self.assertRaisesRegex(ValueError, "signed transaction absent from block"):
            worlds.compare(plan, captures)

    def test_wrong_system_contract_refused(self):
        plan, captures = recorded()
        flow = plan["flows"][3]
        other = "erd1" + "q" * 58
        flow["address"] = flow["request"]["scAddress"] = other
        for capture in captures.values():
            capture["input_set_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "getContractConfig query differs"):
            worlds.compare(plan, captures)

    def test_unsealed_sdk_runtime_refused(self):
        plan, _ = recorded()
        signed = worlds.parse_json(bytes.fromhex(plan["flows"][0]["encoded_transaction_hex"]))
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(ValueError, "sealed SDK assembly unavailable"):
                REAL_NATIVE_HASH(signed, plan["sdk_runtime_sha256"])

    def test_loopback_only(self):
        for url in ("https://127.0.0.1:10000", "http://example.com:10000",
                    "http://127.0.0.1:10000/path", "http://127.0.0.1:10000@remote.test",
                    "http://localhost:10000", "http://127.0.0.1:10000#fragment"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                worlds.loopback_base(url)
        self.assertEqual(worlds.loopback_base("http://127.0.0.1:10000"),
                         "http://127.0.0.1:10000")

    def test_worlds_cannot_share_endpoint(self):
        plan, _ = recorded()
        plan["worlds"]["node_configured"]["api"] = plan["worlds"]["upstream"]["api"]
        with self.assertRaisesRegex(ValueError, "distinct loopback origins"):
            worlds.validate_plan(plan)

    def test_redirect_refused(self):
        with self.assertRaisesRegex(ValueError, "redirect refused"):
            worlds.NoRedirect().redirect_request(None, None, 302, "moved", {},
                                                 "http://example.com/")


if __name__ == "__main__":
    unittest.main()
