import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

P = Path(__file__).with_name('y01_soak_runner.py')
S = importlib.util.spec_from_file_location('y01_soak_runner', P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)


class RuntimeAndAuthority(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.package = self.root / 'package'
        self.package.mkdir()
        overrides = M.runtime.prepare_package_overrides(
            self.package, 'export LOCALNET_MAX_SECONDS=600\n')
        (self.package / 'local-overrides.sh').write_text(overrides)
        members = {}
        for name in ('local-overrides.sh', 'soak/runtime-seconds', 'soak/runtime-scope'):
            raw = (self.package / name).read_bytes()
            members[name] = {'sha256': M.runtime.digest(raw), 'bytes': len(raw)}
        self.manifest = {'schema': 'f3-sealed-localnet-manifest-v1',
                         'package_root': str(self.package), 'members': members,
                         'y01_soak_runtime': M.runtime.validate_sealed_selection(self.package, members),
                         'clock': {'operator_window': [100, 200]}}
        raw = json.dumps(self.manifest).encode()
        (self.root / 'manifest.json').write_bytes(raw)
        self.sha = M.runtime.digest(raw)
        self.completion = {'status': 'WINDOW-VALIDATED-NOT-EXECUTION-AUTHORIZED',
                           'manifest_sha256': self.sha, 'clock': self.manifest['clock'],
                           'checked_unix': 150}
        (self.root / 'owner203-completion.json').write_text(json.dumps(self.completion))
        self.io = M.SoakNativeIO.__new__(M.SoakNativeIO)
        self.io.assembly = self.root

    def time_limits(self):
        with mock.patch.object(M.op01, 'proof_validity_end_unix', return_value=600), \
             mock.patch.object(M.op01, 'proof_windows_unix', return_value={}):
            return self.io.time_limits(self.manifest, {})

    def test_exact_sealed_soak_lifetime(self):
        result = self.time_limits()
        self.assertEqual(result['lifetime_seconds'], 21279)
        self.assertEqual(result['node_end_unix'], 21429)

    def test_missing_or_changed_profile_and_completion_refuse(self):
        with self.assertRaisesRegex(ValueError, 'caller manifest differs'):
            self.io.time_limits({**self.manifest, 'clock': {'operator_window': [0, 300]}}, {})
        for name in ('soak/runtime-seconds', 'soak/runtime-scope', 'local-overrides.sh'):
            with self.subTest(name=name):
                path = self.package / name
                old = path.read_bytes()
                path.write_bytes(old + b'bad')
                with self.assertRaises(ValueError):
                    self.time_limits()
                path.write_bytes(old)
        path = self.root / 'owner203-completion.json'
        path.write_text(json.dumps({**self.completion, 'checked_unix': 201}))
        with self.assertRaisesRegex(ValueError, 'completion unavailable'):
            self.time_limits()

    def test_authority_binds_owner_source_manifest_and_19_steps(self):
        owner = ('owner admission for ' + self.sha).encode()
        record = {'schema': 'y01-soak-execution-authority-v1',
                  'manifest_sha256': self.sha, 'runtime_seconds': 21279,
                  'owner_execution_decision': True,
                  'owner_decision_sha256': M.runtime.digest(owner),
                  'approved_steps': [x[0] for x in M.plan_module.expected_installed()]}
        self.assertEqual(M.authority(json.dumps(record).encode(), self.sha, owner), record)
        for field, value in (('manifest_sha256', 'f' * 64), ('runtime_seconds', 3600),
                             ('owner_execution_decision', False), ('approved_steps', []),
                             ('owner_decision_sha256', 'f' * 64)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                M.authority(json.dumps({**record, field: value}).encode(), self.sha, owner)
        with self.assertRaises(ValueError):
            M.authority(json.dumps(record).encode(), self.sha, b'wrong owner source')

    def test_post_materialization_uses_tagged_verifier_callback(self):
        prior_final = lambda _: False  # Distinct from the Node-gated callback.
        callback = lambda _: True  # SYNTHETIC-FIXTURE dispatch only.
        packet = {'manifest_sha256': self.sha}
        with mock.patch.object(M.runtime, 'verify_sealed_assembly'), \
             mock.patch.object(M.canonical_gate, 'make_verifier', return_value=callback) as gate, \
             mock.patch.object(M.postframes, 'materialize', return_value={'status': 'UNSIGNED'}) as frames:
            result = M.materialize_post(self.root, packet, 'C0', {}, 1, prior_final,
                                        self.root, self.root)
        self.assertEqual(result, {'status': 'UNSIGNED'})
        self.assertIs(frames.call_args.args[-1], callback)
        self.assertIsNot(frames.call_args.args[-1], prior_final)
        self.assertIs(gate.call_args.args[3], prior_final)
        self.assertEqual(gate.call_count, 1)
        with mock.patch.object(M.runtime, 'verify_sealed_assembly'), \
             mock.patch.object(M.canonical_gate, 'make_verifier', side_effect=ValueError('Node refused')), \
             mock.patch.object(M.postframes, 'materialize') as frames:
            with self.assertRaisesRegex(ValueError, 'Node refused'):
                M.materialize_post(self.root, packet, 'C0', {}, 1, prior_final,
                                   self.root, self.root)
            frames.assert_not_called()

    def test_send_gate_is_issued_only_after_materialization(self):
        callback = lambda _: True
        packet = {'manifest_sha256': self.sha,
                  'specs': {'C0': {'not_after_ms': 9999999999999}}}
        unsigned = {'nonce': 4, 'data': 'fixture'}
        with mock.patch.object(M.runtime, 'verify_sealed_assembly'), \
             mock.patch.object(M.canonical_gate, 'make_verifier', return_value=callback), \
             mock.patch.object(M.postframes, 'materialize', return_value=unsigned):
            body, gate = M.materialize_post(self.root, packet, 'C0', {}, 1, callback,
                                            self.root, self.root, for_send=True)
        self.assertEqual(body, unsigned)
        self.assertEqual(gate.ident, 'C0')
        self.assertEqual(gate.unsigned, unsigned)
        with mock.patch.object(M.runtime, 'verify_sealed_assembly'), \
             mock.patch.object(M.canonical_gate, 'make_verifier', return_value=callback), \
             mock.patch.object(M.postframes, 'materialize', side_effect=ValueError('final proof refused')):
            with self.assertRaisesRegex(ValueError, 'final proof refused'):
                M.materialize_post(self.root, packet, 'C0', {}, 1, callback,
                                   self.root, self.root, for_send=True)

    def test_post_packet_manifest_mismatch_refuses_before_verifier(self):
        packet = {'manifest_sha256': 'f' * 64}
        with mock.patch.object(M.canonical_gate, 'make_verifier') as gate, \
             mock.patch.object(M.postframes, 'materialize') as frames:
            with self.assertRaisesRegex(ValueError, 'post-01D frozen manifest differs'):
                M.materialize_post(self.root, packet, 'C0', {}, 1, lambda _: True,
                                   self.root, self.root)
            gate.assert_not_called()
            frames.assert_not_called()

    def test_post_manifest_mismatch_refuses_before_gate(self):
        packet = {'manifest_sha256': 'f' * 64}
        with mock.patch.object(M.runtime, 'verify_sealed_assembly') as verify, \
             mock.patch.object(M.canonical_gate, 'make_verifier') as gate, \
             mock.patch.object(M.postframes, 'materialize') as frames:
            with self.assertRaisesRegex(ValueError, 'post-01D frozen manifest differs'):
                M.materialize_post(self.root, packet, 'C0', {}, 1,
                                   mock.Mock(return_value=True), self.root, self.root)
            verify.assert_not_called()
            gate.assert_not_called()
            frames.assert_not_called()


if __name__ == '__main__':
    unittest.main()
