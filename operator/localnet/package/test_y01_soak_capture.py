import base64
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

P = Path(__file__).with_name("y01_soak_capture.py")
S = importlib.util.spec_from_file_location("y01_soak_capture", P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)


class Capture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "journal").mkdir()
        (self.root / "out").mkdir()
        pinned = "a" * 64
        self.plan = {"schema": "y01-soak-plan-v1", "scope": "synthetic-loopback-localnet-only",
                     "soak_scope": "entry329-installed-v1", "deliberate_restarts": [],
                     **{k: pinned for k in ("node_commit", "deploy_commit", "node_binary_sha256",
                                               "deploy_binary_sha256", "config_sha256", "manifest_sha256",
                                               "genesis_sha256", "economics_sha256")}}
        nonce = {0: 0, 1: 0}
        self.plan["steps"] = []
        for ident, operation, signer, value in M.plan_module.expected_installed():
            budget = ({"budget_basis": "config-max", "budget_source_sha256": pinned}
                      if ident not in {"01A", "01B", "01C", "01D"}
                      else {"measurement_sha256": pinned})
            self.plan["steps"].append({"id": ident, "operation": operation,
                                       "signer_index": signer, "value": value,
                                       "gas_limit": 600000000, "gas_price": 1000000000,
                                       "nonce": nonce[signer], **budget})
            nonce[signer] += 1
        package = self.root / "package"
        package.mkdir()
        for name in ("node/config", "filegen/output", "p7"):
            (package / name).mkdir(parents=True, exist_ok=True)
        base = "export NATIVE_CONFIG_PREFLIGHT=1\nexport LOCALNET_MAX_SECONDS=600\n"
        override = M.runtime.prepare_package_overrides(package, base)
        (package / "local-overrides.sh").write_text(override)
        source = Path(__file__).parent
        selection = (source / "A1_GENESIS_CREDITS.json").read_bytes()
        genesis = (source / "testdata/op01-a1/genesis.json").read_bytes()
        a1 = M.load("y01_a1_capture_fixture", "a1-genesis-credits.py")
        economics = a1.economics((source / "testdata/op01-a1/base-economics.toml").read_bytes(), selection)
        for name, raw in (("node/config/genesis.json", genesis),
                          ("filegen/output/genesis.json", genesis),
                          ("node/config/economics.toml", economics),
                          ("p7/a1-genesis-credits.json", selection)):
            (package / name).write_bytes(raw)
        M.funding.apply(package)
        genesis_sha = M.funding.sha((package / "node/config/genesis.json").read_bytes())
        (package / "p7/op01-node-tuple.json").write_text(
            json.dumps({"config_sha256": {"genesis.json": genesis_sha}}))
        self.plan["genesis_sha256"] = genesis_sha
        self.plan["economics_sha256"] = M.funding.sha((package / "node/config/economics.toml").read_bytes())
        node_binary, signer_binary, drwa = b"node fixture", b"signer fixture", b"config fixture"
        (package / "node/node").write_bytes(node_binary)
        (package / "p7/op01-f5-signer").write_bytes(signer_binary)
        (package / "node/config/drwa.toml").write_bytes(drwa)
        release = {"native_source": {"node": {"commit": "a" * 40},
                                     "deploy": {"commit": "b" * 40}},
                   "binary_members": {"node": {"binary_sha256": M.runtime.digest(node_binary)}}}
        (package / "node/config/release.json").write_text(json.dumps(release))
        self.plan.update(node_commit="a" * 40, deploy_commit="b" * 40,
                         node_binary_sha256=M.runtime.digest(node_binary),
                         deploy_binary_sha256=M.runtime.digest(signer_binary),
                         config_sha256=M.runtime.digest(drwa))
        for step in self.plan["steps"][4:]:
            step["budget_source_sha256"] = self.plan["economics_sha256"]
        members = {}
        for name in ("local-overrides.sh", "soak/runtime-seconds", "soak/runtime-scope", "soak/funding.json",
                     "node/config/genesis.json", "node/config/economics.toml", "p7/op01-node-tuple.json",
                     "node/node", "p7/op01-f5-signer", "node/config/drwa.toml", "node/config/release.json"):
            content = (package / name).read_bytes()
            members[name] = {"sha256": M.runtime.digest(content), "bytes": len(content)}
        sdk = self.root / "runner-source/packages/multiversx-execution-driver"
        sdk.mkdir(parents=True)
        codec = sdk / "p7-hash-original.mjs"
        codec.write_bytes(b"// synthetic codec seal fixture\n")
        runtime_line = (M.runtime.digest(codec.read_bytes()) + "  " +
                        "runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs\n")
        (self.root / "p7-runtime.sha256").write_text(runtime_line)
        manifest = {"schema": "f3-sealed-localnet-manifest-v1", "package_root": str(package),
                    "members": members, "node": {"commit": "a" * 40},
                    "frozen_operator": {"canonical_deploy_commit": "b" * 40},
                    "p7_runtime_sha256": M.runtime.digest(runtime_line.encode()),
                    "y01_soak_runtime": M.runtime.validate_sealed_selection(package, members),
                    "y01_soak_funding": M.funding.verify(package, members)}
        raw = json.dumps(manifest, sort_keys=True).encode()
        (self.root / "manifest.json").write_bytes(raw)
        self.plan["manifest_sha256"] = M.runtime.digest(raw)
        data = b"DRWAOpenRegistrationReadiness@01"
        self.row = {"id": "R1", "call": "DRWAOpenRegistrationReadiness",
                    "sender": M.op01.ADDR[1], "signer_index": 1,
                    "observer": "observer3", "payer_observer": "observer1",
                    "readbacks": M.READBACKS, "poll_attempts": 1,
                    "poll_interval_seconds": 1,
                    "canonical_data": data}
        self.signed = {"sender": M.op01.ADDR[1], "receiver": M.op01.ESDT_SYSTEM_CONTRACT,
                       "value": "0", "nonce": 6, "gasPrice": 1000000000,
                       "gasLimit": 600000000, "data": base64.b64encode(data).decode(),
                       "chainID": "local-testnet", "version": 1,
                       "signature": "b" * 128}
        self.calls = 0
        self.real_hash = M.signed_original_hash
        patcher = mock.patch.object(M, "signed_original_hash", return_value="c" * 64)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_capture(self, output=None):
        return M.capture_signed(None, self.root / "manifest.json", self.plan, "R1", self.signed, "c" * 64,
                                {"nonce": 6}, self.row, self.root / "journal",
                                output or self.root / "out", 1000000000, 600000000,
                                verified_gate=self.gate("R1"))

    def gate(self, ident):
        return M._issue_verified_gate(self.plan["manifest_sha256"], ident,
                                      {k: v for k, v in self.signed.items() if k != "signature"},
                                      9999999999999)

    def test_direct_capture_without_verified_gate_refuses_before_journal_and_send(self):
        with mock.patch.object(M.op01, "capture_step") as send:
            with self.assertRaisesRegex(ValueError, "verified predecessor gate absent"):
                M.capture_signed(None, self.root / "manifest.json", self.plan, "R1",
                                 self.signed, "c" * 64, {"nonce": 6}, self.row,
                                 self.root / "journal", self.root / "out", 1000000000, 600000000)
            send.assert_not_called()
        self.assertEqual(list((self.root / "journal").iterdir()), [])

    def test_gate_is_one_use_and_binds_exact_unsigned_body(self):
        gate = self.gate("R1")
        changed = {**self.signed, "nonce": 7}
        with mock.patch.object(M.op01, "capture_step") as send:
            with self.assertRaisesRegex(ValueError, "verified predecessor gate absent"):
                M.capture_signed(None, self.root / "manifest.json", self.plan, "R1",
                                 changed, "c" * 64, {"nonce": 7}, self.row,
                                 self.root / "journal", self.root / "out", 1000000000,
                                 600000000, verified_gate=gate)
            send.assert_not_called()
        self.assertEqual(list((self.root / "journal").iterdir()), [])

    def final_capture(self, tx_hash="c" * 64, block_hash="d" * 64):
        return {"tx": dict(self.signed), "tx_hash": tx_hash,
                "receipt": {"transaction": {"hash": tx_hash, "blockHash": block_hash,
                                            "blockNonce": 12}},
                "finality": {"observer": "observer3", "canonical": True},
                "header": {"hash": block_hash, "nonce": 12,
                           "stateRootHash": "e" * 64}, "root_hash": "e" * 64}

    def test_marker_precedes_one_inherited_capture(self):
        def capture(*_):
            self.calls += 1
            self.assertTrue((self.root / "journal/R1.json").is_file())
            return self.final_capture()
        with mock.patch.object(M.op01, "capture_step", side_effect=capture):
            result = self.run_capture()
            self.assertEqual(result["soak_operation_finality"]["final_block"]["hash"], "d" * 64)
            self.assertTrue((self.root / "out/SOAK_OPERATION_FINALITY.json").is_file())
            (self.root / "later").mkdir()
            with self.assertRaises(FileExistsError):
                self.run_capture(self.root / "later")
        self.assertEqual(self.calls, 1)

    def test_post_send_arms_one_use_inherited_capture_gate(self):
        class Guarded:
            def guard_capture_step(self, row, signed, tx_hash):
                body = M.runtime.digest(json.dumps(signed, sort_keys=True,
                                                   separators=(',', ':')).encode())
                self_result = getattr(self, '_soak_send_ready', None) == (row['id'], tx_hash, body)
                self._soak_send_ready = None
                return self_result

        io = Guarded()

        def guarded_capture(io, _manifest, row, signed, tx_hash, _prestate, _output):
            self.assertTrue((self.root / 'journal/R1.json').is_file())
            self.assertTrue(io.guard_capture_step(row, signed, tx_hash))
            return self.final_capture()

        with mock.patch.object(M.op01, 'capture_step', side_effect=guarded_capture) as send:
            M.capture_signed(io, self.root / 'manifest.json', self.plan, 'R1',
                             self.signed, 'c' * 64, {'nonce': 6}, self.row,
                             self.root / 'journal', self.root / 'out',
                             1000000000, 600000000, verified_gate=self.gate('R1'))
            send.assert_called_once()
        self.assertIsNone(io._soak_send_ready)

    def test_missing_final_block_stops_after_one_send(self):
        invalid = self.final_capture()
        invalid["header"].pop("hash")
        with mock.patch.object(M.op01, "capture_step", return_value=invalid) as send:
            with self.assertRaisesRegex(ValueError, "operation-to-finality link differs"):
                self.run_capture()
            send.assert_called_once()
        self.assertTrue((self.root / "out/ABORT.json").is_file())
        (self.root / "later").mkdir()
        with self.assertRaises(FileExistsError):
            self.run_capture(self.root / "later")

    def test_ambiguous_capture_stops_and_never_rebroadcasts(self):
        def fail(*_):
            self.calls += 1
            raise RuntimeError("ambiguous POST")
        with mock.patch.object(M.op01, "capture_step", side_effect=fail):
            with self.assertRaises(RuntimeError):
                self.run_capture()
            self.assertTrue((self.root / "out/ABORT.json").is_file())
            (self.root / "later").mkdir()
            with self.assertRaises(FileExistsError):
                self.run_capture(self.root / "later")
        self.assertEqual(self.calls, 1)

    def test_mismatch_refuses_before_journal_or_capture(self):
        for change in (lambda: self.signed.update(gasLimit=1),
                       lambda: self.row.update(canonical_data=b"different"),
                       lambda: self.row.update(readbacks=[]),
                       lambda: self.signed.update(chainID="other"),
                       lambda: self.signed.update(nonce=4)):
            with self.subTest(change=change):
                original_signed, original_row = dict(self.signed), dict(self.row)
                change()
                with mock.patch.object(M.op01, "capture_step") as capture:
                    with self.assertRaises(ValueError):
                        self.run_capture()
                    capture.assert_not_called()
                self.assertEqual(list((self.root / "journal").iterdir()), [])
                self.signed, self.row = original_signed, original_row

    def test_changed_manifest_refuses_before_journal_or_capture(self):
        manifest = self.root / "manifest.json"
        manifest.write_bytes(manifest.read_bytes() + b"changed")
        with mock.patch.object(M.op01, "capture_step") as capture:
            with self.assertRaises(ValueError):
                self.run_capture()
            capture.assert_not_called()
        self.assertEqual(list((self.root / "journal").iterdir()), [])

    def test_missing_economics_member_refuses_before_journal(self):
        manifest_path = self.root / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        del manifest["members"]["node/config/economics.toml"]
        raw = json.dumps(manifest, sort_keys=True).encode()
        manifest_path.write_bytes(raw)
        self.plan["manifest_sha256"] = M.runtime.digest(raw)
        with mock.patch.object(M.op01, "capture_step") as capture:
            with self.assertRaises(ValueError):
                self.run_capture()
            capture.assert_not_called()
        self.assertEqual(list((self.root / "journal").iterdir()), [])

    def test_missing_funding_binding_refuses_before_journal(self):
        manifest_path = self.root / "manifest.json"
        manifest = json.loads(manifest_path.read_bytes())
        del manifest["y01_soak_funding"]
        raw = json.dumps(manifest, sort_keys=True).encode()
        manifest_path.write_bytes(raw)
        self.plan["manifest_sha256"] = M.runtime.digest(raw)
        with mock.patch.object(M.op01, "capture_step") as capture:
            with self.assertRaises(ValueError):
                self.run_capture()
            capture.assert_not_called()
        self.assertEqual(list((self.root / "journal").iterdir()), [])

    def test_changed_source_and_binary_pins_refuse_before_journal(self):
        for field in ("node_commit", "deploy_commit", "node_binary_sha256",
                      "deploy_binary_sha256", "config_sha256"):
            with self.subTest(field=field), mock.patch.object(M.op01, "capture_step") as capture:
                old = self.plan[field]
                self.plan[field] = "f" * len(old)
                with self.assertRaises(ValueError):
                    self.run_capture()
                self.plan[field] = old
                capture.assert_not_called()
                self.assertEqual(list((self.root / "journal").iterdir()), [])

    def test_wrong_signed_hash_refuses_before_journal(self):
        with mock.patch.object(M, "signed_original_hash", return_value="d" * 64), \
             mock.patch.object(M.op01, "capture_step") as capture:
            with self.assertRaisesRegex(ValueError, "signed original hash differs"):
                self.run_capture()
            capture.assert_not_called()
        self.assertEqual(list((self.root / "journal").iterdir()), [])

    def test_hash_deriver_uses_sealed_codec_and_refuses_tamper(self):
        manifest = json.loads((self.root / "manifest.json").read_bytes())
        result = mock.Mock(stdout="c" * 64 + "\n")
        with mock.patch.object(M.subprocess, "run", return_value=result) as invoke:
            self.assertEqual(self.real_hash(self.root, manifest, self.signed), "c" * 64)
            self.assertIn("p7-hash-original.mjs", invoke.call_args.args[0][1])
            self.assertEqual(json.loads(invoke.call_args.kwargs['input']), self.signed)
        codec = self.root / "runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs"
        codec.write_bytes(codec.read_bytes() + b"altered")
        with mock.patch.object(M.subprocess, "run") as invoke:
            with self.assertRaisesRegex(ValueError, "runtime member differs"):
                self.real_hash(self.root, manifest, self.signed)
            invoke.assert_not_called()

    def test_hash_codec_and_runtime_listing_must_both_be_pinned(self):
        manifest = json.loads((self.root / 'manifest.json').read_bytes())
        listing = self.root / 'p7-runtime.sha256'
        original = listing.read_bytes()
        # The listing can be internally well formed yet omit the selected codec.
        listing.write_bytes(b'')
        manifest['p7_runtime_sha256'] = M.runtime.digest(b'')
        with mock.patch.object(M.subprocess, 'run') as invoke:
            with self.assertRaisesRegex(ValueError, 'signed hash codec differs'):
                self.real_hash(self.root, manifest, self.signed)
            invoke.assert_not_called()
        listing.write_bytes(original)
        codec = self.root / 'runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs'
        codec.write_bytes(codec.read_bytes() + b'changed')
        listing.write_text(M.runtime.digest(codec.read_bytes()) +
                           '  runner-source/packages/multiversx-execution-driver/p7-hash-original.mjs\n')
        original_manifest = json.loads((self.root / 'manifest.json').read_bytes())
        with mock.patch.object(M.subprocess, 'run') as invoke:
            with self.assertRaisesRegex(ValueError, 'P7 runtime seal differs'):
                self.real_hash(self.root, original_manifest, self.signed)
            invoke.assert_not_called()

    def test_plan_economics_digest_must_equal_sealed_member(self):
        self.plan['economics_sha256'] = 'f' * 64
        for row in self.plan['steps'][4:]:
            row['budget_source_sha256'] = 'f' * 64
        with mock.patch.object(M.op01, 'capture_step') as send:
            with self.assertRaisesRegex(ValueError, 'frozen economics differs'):
                self.run_capture()
            send.assert_not_called()
        self.assertEqual(list((self.root / 'journal').iterdir()), [])

    def test_each_operation_to_finality_field_refuses_after_one_send(self):
        mutations = {
            'canonical': lambda result: result['finality'].update(canonical=False),
            'tx_hash': lambda result: result.update(tx_hash='f' * 64),
            'root': lambda result: result.update(root_hash='f' * 64),
            'signed_tx': lambda result: result['tx'].update(nonce=99),
        }
        for label, mutate in mutations.items():
            with self.subTest(label=label):
                bad = self.final_capture()
                mutate(bad)
                journal, output = self.root / ('journal-' + label), self.root / ('out-' + label)
                journal.mkdir(); output.mkdir()
                with mock.patch.object(M.op01, 'capture_step', return_value=bad) as send:
                    with self.assertRaisesRegex(ValueError, 'operation-to-finality link differs'):
                        M.capture_signed(None, self.root / 'manifest.json', self.plan, 'R1',
                            self.signed, 'c' * 64, {'nonce': 6}, self.row, journal, output,
                            1000000000, 600000000, verified_gate=self.gate('R1'))
                    send.assert_called_once()
                self.assertTrue((journal / 'R1.json').is_file())
                self.assertTrue((output / 'ABORT.json').is_file())

    def test_caller_economics_must_match_real_sealed_member(self):
        with mock.patch.object(M.op01, "capture_step") as capture:
            with self.assertRaisesRegex(ValueError, "caller economics differs"):
                M.capture_signed(None, self.root / "manifest.json", self.plan, "R1", self.signed,
                                 "c" * 64, {"nonce": 6}, self.row, self.root / "journal",
                                 self.root / "out", 999999999, 600000000,
                                 verified_gate=self.gate("R1"))
            capture.assert_not_called()
        self.assertEqual(list((self.root / "journal").iterdir()), [])

    def test_registry_credit_requires_four_canonical_arguments_before_marker(self):
        self.row["id"] = "C1"
        self.row["call"] = "DRWARedriveRegistryDelta"
        self.signed["nonce"] = 4
        valid = b"DRWARedriveRegistryDelta@544f4b454e@00000001@aabb@ccdd"
        for data in (b"DRWARedriveRegistryDelta@544f4b454e@00000001@aabb",
                     b"DRWARedriveRegistryDelta@544f4b454e@00000000@aabb@ccdd",
                     b"DRWARedriveRegistryDelta@544f4b454e@00000001@@ccdd",
                     b"DRWARedriveRegistryDelta@544f4b454e@00000001@aabb@ccdd@ee"):
            with self.subTest(data=data), mock.patch.object(M.op01, "capture_step") as capture:
                self.row["canonical_data"] = data
                self.signed["data"] = base64.b64encode(data).decode()
                with self.assertRaises(ValueError):
                    M.capture_signed(None, self.root / "manifest.json", self.plan, "C1", self.signed,
                                     "c" * 64, {"nonce": 4}, self.row, self.root / "journal",
                                     self.root / "out", 1000000000, 600000000,
                                     verified_gate=self.gate("C1"))
                capture.assert_not_called()
                self.assertEqual(list((self.root / "journal").iterdir()), [])
        self.row["canonical_data"] = valid
        self.signed["data"] = base64.b64encode(valid).decode()
        with mock.patch.object(M.op01, "capture_step", return_value=self.final_capture()):
            result = M.capture_signed(None, self.root / "manifest.json", self.plan, "C1", self.signed,
                                      "c" * 64, {"nonce": 4}, self.row, self.root / "journal",
                                      self.root / "out", 1000000000, 600000000,
                                      verified_gate=self.gate("C1"))
        self.assertEqual(result["soak_operation_finality"]["id"], "C1")
        self.assertTrue((self.root / "journal/C1.json").is_file())


if __name__ == "__main__":
    unittest.main()
