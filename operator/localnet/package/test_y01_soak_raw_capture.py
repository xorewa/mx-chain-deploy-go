import importlib.util
import json
from pathlib import Path
import unittest

P = Path(__file__).with_name('y01_soak_raw_capture.py')
S = importlib.util.spec_from_file_location('y01_raw', P)
M = importlib.util.module_from_spec(S)
S.loader.exec_module(M)
H = 'a' * 64


def line(shard, kind):
    return ('DRWA_SOAK_PATH_EVENT_V1 ' + json.dumps({
        'schema': 'drwa-soak-path-event-v1', 'kind': kind, 'shard': shard,
        'nonce': 101, 'hash': H, 'executing_hash': '' if kind == 'initial_checkpoint_saved' else H,
        'at_unix_ms': 2000000}) + ' \n').encode()


class Raw(unittest.TestCase):
    def fixture(self):
        roles, logs = [], {}
        for i in range(4):
            role = f'observer{i}'
            roles.append({'id': role, 'argv': ['./node', '-destination-shard-as-observer',
                                               'metachain' if i == 3 else str(i)]})
            shard = 4294967295 if i == 3 else i
            logs[role] = line(shard, 'initial_checkpoint_saved') + line(shard, 'initial_checkpoint_splice')
            if i < 3:
                logs[role] += line(shard, 'selected_meta_checkpoint_extension')
        manifest = {'schema': 'f3-sealed-localnet-manifest-v1', 'node': {'commit': 'b' * 40},
                    'frozen_operator': {'canonical_deploy_commit': 'c' * 40},
                    'native_package_identity': {'sha256': H}, 'roles': roles}
        raw = json.dumps(manifest).encode()
        receipt = {'manifest_sha256': M.sha(raw), 'native_identity': H,
                   'sources': {'node': 'b' * 40, 'builder': 'c' * 40},
                   'role_log_sha256': {role: [M.sha(data)] for role, data in logs.items()}}
        return raw, receipt, logs

    def call(self, raw, receipt, logs):
        return M.capture(raw, M.sha(raw), json.dumps(receipt).encode(), logs)

    def test_four_chain_capture(self):
        raw, receipt, logs = self.fixture()
        result = self.call(raw, receipt, logs)
        self.assertEqual(set(result['chains']), {'0', '1', '2', 'meta'})
        self.assertEqual(result['chains']['meta']['pending_lines'], 0)

    def test_empty_missing_roster_and_missing_path_refuse(self):
        for mutate in (lambda r, l: l.clear(),
                       lambda r, l: r['role_log_sha256'].pop('observer0'),
                       lambda r, l: l.update(observer0=b''),
                       lambda r, l: l.update(observer1=line(1, 'initial_checkpoint_splice')),
                       lambda r, l: l.update(observer2=line(2, 'initial_checkpoint_saved') +
                                                       line(2, 'initial_checkpoint_splice'))):
            raw, receipt, logs = self.fixture()
            mutate(receipt, logs)
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                self.call(raw, receipt, logs)
        raw, receipt, logs = self.fixture()
        manifest = json.loads(raw)
        manifest['roles'].pop()
        raw = json.dumps(manifest).encode()
        receipt['manifest_sha256'] = M.sha(raw)
        with self.assertRaises(ValueError):
            self.call(raw, receipt, logs)

    def test_duplicate_field_and_wrong_shard_refuse(self):
        for extra in (b'DRWA_SOAK_PATH_EVENT_V1 {"schema":"x","schema":"y"}\n',
                      line(2, 'initial_checkpoint_splice')):
            raw, receipt, logs = self.fixture()
            logs['observer0'] += extra
            receipt['role_log_sha256']['observer0'] = [M.sha(logs['observer0'])]
            with self.assertRaises(ValueError):
                self.call(raw, receipt, logs)

    def test_metachain_selected_meta_event_is_impossible(self):
        raw, receipt, logs = self.fixture()
        logs['observer3'] += line(4294967295, 'selected_meta_checkpoint_extension')
        receipt['role_log_sha256']['observer3'] = [M.sha(logs['observer3'])]
        with self.assertRaisesRegex(ValueError, 'metachain selected-meta path is impossible'):
            self.call(raw, receipt, logs)

    def test_digest_consistent_shard_missing_selected_meta_extension_refuses(self):
        raw, receipt, logs = self.fixture()
        logs['observer2'] = (line(2, 'initial_checkpoint_saved') +
                             line(2, 'initial_checkpoint_splice'))
        receipt['role_log_sha256']['observer2'] = [M.sha(logs['observer2'])]
        with self.assertRaisesRegex(ValueError, 'selected-meta extension absent'):
            self.call(raw, receipt, logs)


if __name__ == '__main__':
    unittest.main()
