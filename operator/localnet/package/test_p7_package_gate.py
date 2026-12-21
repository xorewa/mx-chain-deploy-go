"""Offline: every P7 runner package carries the sealed DRWA enforcement gate.

C-REV-DR55 recheck finding 2 ("launch refuses what assembly accepted"): prepare.sh copied
p7/op01-runner.py only for the OP01 four-step, seal-package.py treated it as optional, and the
campaign and native runners need it for the gate of every DRWA original. These tests seal a P7
package with the real seal-package.py and run the gate from the sealed package layout, not the
source tree. No node, operator, credentials or network: observer replies are in-process fixtures."""
import hashlib
import importlib.util
import io
import json
import re
from pathlib import Path
import shutil
import time
import unittest
from unittest import mock
import urllib.request

import test_package
from test_package import HERE, run
import test_reseal_receipts

METACHAIN = 4294967295
P7_SOURCES = {"native-runner.py": "p7-native-runner.py", "campaign-runner.py": "p7-campaign-runner.py",
              "p7-static-review.py": "p7-static-review.py", "op01-runner.py": "p7-op01-runner.py"}
SHARD_OF_PORT = {10000: 0, 10001: 1, 10002: 2, 10003: METACHAIN}


def chain(final=400, wrong=None):
    """Observer replies: every shard and the metachain in epoch 2 with V3 headers, consecutive rounds.

    wrong=(shard, nonce, change) alters one block, for the refusal cases."""
    requests = []

    class Response(io.BytesIO):
        def __init__(self, url, body):
            super().__init__(json.dumps({"code": "successful", "error": "", "data": body}).encode())
            self.url = url

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    class Opener:
        def open(self, request, timeout):
            url = request.full_url
            requests.append(url)
            endpoint, path = url[len("http://"):].split("/", 1)
            host, port = endpoint.split(":")
            assert host == "127.0.0.1", url
            shard = SHARD_OF_PORT[int(port)]
            if path == "network/status":
                return Response(url, {"status": {"erd_highest_final_nonce": final}})
            nonce = int(path.split("block/by-nonce/", 1)[1].split("?", 1)[0])
            block = {"nonce": nonce, "shard": shard, "epoch": 2, "round": nonce + 7,
                     "lastExecutionResult": {"headerNonce": nonce - 1}}
            if wrong and wrong[0] == shard and wrong[1] == nonce:
                block = wrong[2](block)
            return Response(url, {"block": block})

    return requests, (lambda *handlers: Opener())


class SealedP7GateTests(unittest.TestCase):
    setUp = test_package.PackageTests.setUp
    config_fixture = test_package.PackageTests.config_fixture
    prepared_fixture = test_reseal_receipts.ResealReceiptTests.prepared_fixture

    def gate_inputs(self):
        # The enforcement inputs the gate reads from the sealed configuration (R8 values: epoch 2).
        with (self.cfg / "drwa.toml").open("a") as out:
            out.write("\nDRWAEnforcementEnableEpoch = 2\n")
        # The node's ChainParametersByEpoch rows carry MinRoundsBetweenEpochs after RoundsPerEpoch.
        main = self.cfg / "config_validator.toml"
        rows = main.read_text().count("RoundsPerEpoch = ")
        main.write_text(re.sub(r"(RoundsPerEpoch = (\d+)) \}", r"\1, MinRoundsBetweenEpochs = \2 }", main.read_text()))
        self.assertEqual(main.read_text().count("MinRoundsBetweenEpochs"), rows)
        text = (self.cfg / "enableEpochs.toml").read_text()
        (self.cfg / "enableEpochs.toml").write_text(text.replace("[EnableEpochs]\n", "[EnableEpochs]\nSupernovaEnableEpoch = 2\n", 1))

    def seal_p7(self, omit=()):
        self.prepared_fixture(int(time.time()) + 86400, before_profile=self.gate_inputs)
        p7 = self.pkg / "p7"
        p7.mkdir(exist_ok=True)
        for name, source in P7_SOURCES.items():
            if name not in omit:
                shutil.copy(HERE / source, p7 / name)
        (self.root / "p7-runtime.sha256").write_text("isolated test fixture\n")
        return run("seal-package.py", self.root, self.root)

    def sealed_native(self):
        spec = importlib.util.spec_from_file_location("sealed_layout_native", self.pkg / "p7/native-runner.py")
        native = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(native)
        return native

    def gate(self, native, manifest, wrong=None, name="gate"):
        requests, opener = chain(wrong=wrong)
        clock = [0.0]

        def sleep(seconds):
            clock[0] += seconds

        run_root = self.root / name
        run_root.mkdir()
        with mock.patch.object(urllib.request, "build_opener", side_effect=opener), \
                mock.patch.object(time, "sleep", side_effect=sleep), \
                mock.patch.object(time, "monotonic", side_effect=lambda: clock[0]):
            try:
                return native.campaign_gate(manifest).await_drwa_enforcement(self.root, manifest, run_root), requests
            finally:
                self.record = run_root / "ENFORCEMENT.json"

    def test_seal_refuses_a_p7_package_without_the_enforcement_gate(self):
        r = self.seal_p7(omit=("op01-runner.py",))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"P7 runner packages require the sealed DRWA enforcement gate", r.stderr)
        self.assertFalse((self.root / "manifest.json").exists())

    def test_seal_refuses_a_p7_package_without_the_campaign_runner(self):
        r = self.seal_p7(omit=("campaign-runner.py",))
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"P7 runner packages require the sealed DRWA enforcement gate", r.stderr)
        self.assertFalse((self.root / "manifest.json").exists())

    def test_gate_runs_from_the_sealed_p7_package_layout(self):
        r = self.seal_p7()
        self.assertEqual(r.returncode, 0, r.stderr)
        manifest = json.loads((self.root / "manifest.json").read_text())
        for name in P7_SOURCES:
            raw = (self.pkg / "p7" / name).read_bytes()
            self.assertEqual(manifest["members"]["p7/" + name], {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)})
        # A P7 package without the OP01 four-step members is not judged as an OP01 four-step package.
        self.assertFalse(any((self.pkg / "p7" / n).exists() for n in ("op01-compose.py", "op01-preseal-template.json")))
        native = self.sealed_native()
        record, requests = self.gate(native, manifest, name="enforced")
        self.assertEqual(record["enforcement_epoch"], 2)
        self.assertEqual(record["committed_blocks"], 200)
        self.assertEqual(record["missed_round_allowance"], 17)
        self.assertEqual(sorted(row["shard"] for row in record["observed"]), [0, 1, 2, METACHAIN])
        self.assertEqual(json.loads(self.record.read_text())["status"], "ENFORCED; COMMITTED V3 BLOCKS WITHIN THE MISSED-ROUND ALLOWANCE")
        self.assertTrue(all(url.startswith("http://127.0.0.1:1000") for url in requests))
        self.assertIn("http://127.0.0.1:10003/block/by-nonce/200?withTxs=true&withLogs=true", requests)
        # Not enforced: the metachain base block is still in epoch 1; refusal at the sealed bound.
        with self.assertRaisesRegex(ValueError, "DRWA enforcement not observed within the sealed bound"):
            self.gate(native, manifest, wrong=(METACHAIN, 200, lambda b: dict(b, epoch=1)), name="refused")
        self.assertEqual(json.loads(self.record.read_text())["status"], "NOT ENFORCED WITHIN BOUND; NOTHING SIGNED")

    def test_sealed_layout_without_or_with_altered_gate_members_refuses(self):
        r = self.seal_p7()
        self.assertEqual(r.returncode, 0, r.stderr)
        manifest = json.loads((self.root / "manifest.json").read_text())
        p7 = self.pkg / "p7"
        for member in ("op01-runner.py", "campaign-runner.py"):
            original = (p7 / member).read_bytes()
            with self.subTest(member=member, change="altered"):
                (p7 / member).write_bytes(original + b"\n# altered\n")
                with self.assertRaisesRegex(ValueError, "DRWA enforcement gate is not the sealed member"):
                    self.gate(self.sealed_native(), manifest, name="altered-" + member)
                self.assertFalse(self.record.exists())
            with self.subTest(member=member, change="absent"):
                (p7 / member).unlink()
                with self.assertRaisesRegex(ValueError, "DRWA enforcement gate unavailable"):
                    self.gate(self.sealed_native(), manifest, name="absent-" + member)
                self.assertFalse(self.record.exists())
            (p7 / member).write_bytes(original)

    def lifecycle_seal(self, gate):
        self.prepared_fixture(int(time.time()) + 86400, before_profile=self.gate_inputs)
        names = ["lifecycle-proof.py"] + (["p7-op01-runner.py"] if gate else [])
        shutil.copy(HERE / "lifecycle/lifecycle-proof.py", self.root / "lifecycle-proof.py")
        shutil.copy(HERE / "p7-op01-runner.py", self.root / "p7-op01-runner.py")
        (self.root / "lifecycle-runtime.sha256").write_text("".join(
            hashlib.sha256((self.root / n).read_bytes()).hexdigest() + "  " + n + "\n" for n in names))
        return run("seal-package.py", self.root, self.root)

    def test_seal_refuses_a_lifecycle_runtime_without_the_sealed_gate(self):
        r = self.lifecycle_seal(gate=False)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"lifecycle runtime requires the sealed DRWA enforcement gate: p7-op01-runner.py", r.stderr)
        self.assertFalse((self.root / "manifest.json").exists())

    def test_seal_accepts_a_lifecycle_runtime_with_the_sealed_gate(self):
        r = self.lifecycle_seal(gate=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        manifest = json.loads((self.root / "manifest.json").read_text())
        self.assertEqual(manifest["lifecycle_runtime_sha256"],
                         hashlib.sha256((self.root / "lifecycle-runtime.sha256").read_bytes()).hexdigest())

    def test_prepare_ships_the_gate_in_every_p7_package(self):
        text = (HERE / "prepare.sh").read_text()
        block = text.split('if [[ "$p7_runner" == 1 ]]; then\n', 1)[1]
        unconditional = block.split(' if [[ "$p7_op01_four_step" == 1 ]]; then\n', 1)[0]
        for source, name in (("p7-native-runner.py", "native-runner.py"), ("p7-campaign-runner.py", "campaign-runner.py"),
                             ("p7-static-review.py", "p7-static-review.py"), ("p7-op01-runner.py", "op01-runner.py")):
            self.assertIn(f' cp "$here/{source}" "$pkg/p7/{name}"\n', unconditional)
        self.assertEqual(text.count('cp "$here/p7-op01-runner.py" "$pkg/p7/op01-runner.py"'), 1)


if __name__ == "__main__":
    unittest.main()
