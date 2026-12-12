import base64
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "lifecycle"))
import sp218_observations as obs


class ReceiptDonorTest(unittest.TestCase):
    def test_native_v3_receipt_is_independently_verified(self):
        def h(c): return c * 64
        def b(c): return base64.b64encode(bytes.fromhex(h(c))).decode()
        for shard in (0, obs.META):
            block = dict(hash=h("a"), nonce=10, round=12, epoch=2, shard=shard)
            projection = dict(headerHash=h("a"), headerNonce=10, headerRound=12, headerEpoch=2, rootHash=h("b"))
            execution = dict(hash=h("c"), nonce=11, round=13, epoch=2, shard=shard,
                             prevBlockHash=h("a"), executionResults=[projection])
            base = dict(headerHash=b("a"), headerNonce=10, headerRound=12, headerEpoch=2, rootHash=b("b"))
            result = (dict(executionResult=dict(baseExecutionResult=base), receiptsHash=b("d"))
                      if shard == obs.META else dict(baseExecutionResult=base, receiptsHash=b("d")))
            header = dict(nonce=11, round=13, epoch=2, shardID=shard, prevHash=b("a"), executionResults=[result])
            def rpc(native):
                return obs.runner_rpc(dict(command="receipt", block=block, execution_block=execution,
                                           execution_native_header=native))
            self.assertEqual(rpc(header), h("d"))
            # Recheck the persisted raw data, not the previously computed result.
            for key, value in (("headerHash", b("e")), ("headerNonce", 9), ("rootHash", b("e"))):
                wrong = copy.deepcopy(header)
                r = wrong["executionResults"][0]
                (r["executionResult"] if shard == obs.META else r)["baseExecutionResult"][key] = value
                with self.subTest(shard=shard, key=key), self.assertRaises(obs.ObservationFailure):
                    rpc(wrong)
            for value in (None, "bad", base64.b64encode(bytes(31)).decode()):
                wrong = copy.deepcopy(header)
                wrong["executionResults"][0]["receiptsHash"] = value
                with self.subTest(shard=shard, value=value), self.assertRaises(obs.ObservationFailure):
                    rpc(wrong)
            with self.assertRaises(obs.ObservationFailure):
                rpc(None)

    def test_preparation_requires_funded_native_donor_in_each_shard(self):
        # Public synthetic addresses for bytes(31 times 1, then 0/1/2).
        addresses = [
            "erd1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqq2m3h5d",
            "erd1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqsl6e0p7",
            "erd1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqypq9x7dlt",
        ]
        config = "[GeneralSettings]\n    SetGuardianEpochsDelay = 2\n    ChainParametersByEpoch = [\n"
        for epoch, duration, rounds in obs.EPOCH_SCHEDULE:
            config += f"        {{ EnableEpoch = {epoch}, RoundDuration = {duration}, RoundsPerEpoch = {rounds} }},\n"
        config += "    ]\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = [root / ("config_" + role + ".toml") for role in ("observer", "validator")]
            genesis = root / "genesis.json"
            cmd = [sys.executable, "-I", "-B", str(HERE / "lifecycle/sp218_observations.py"),
                   "configure-guardian", str(root)]
            for missing in (True, False):
                for path in files:
                    path.write_text(config)
                genesis.write_text(json.dumps([dict(address=a, balance="0" if missing and i == 0 else "1")
                                               for i, a in enumerate(addresses)]))
                res = subprocess.run(cmd, capture_output=True, text=True)
                if missing:
                    self.assertNotEqual(res.returncode, 0)
                    self.assertIn("SP2-18 preparation refused: no positive-balance genesis donor in shard(s) 0", res.stderr)
                    self.assertTrue(all(p.read_text() == config for p in files))
                else:
                    self.assertEqual(res.returncode, 0, res.stderr)
                    self.assertTrue(all(obs.guardian_config_delay(p.read_text()) == 1 for p in files))


if __name__ == "__main__":
    unittest.main()
