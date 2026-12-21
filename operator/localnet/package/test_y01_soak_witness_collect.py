"""SYNTHETIC-FIXTURE read-only route and refusal tests."""
import base64
import importlib.util
from pathlib import Path
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('y01_witness', Path(__file__).with_name('y01_soak_witness_collect.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class WitnessCollector(unittest.TestCase):
    def setUp(self):
        self.raw = {n: f'SYNTHETIC-FIXTURE-{n}'.encode()
                    for n in ('s', 'h', 'b', 'p', 'm0', 'm1', 'm2')}
        self.ids = {n: m.breg.h(raw) for n, raw in self.raw.items()}
        self.claim = {n: {'nonce': i, 'hash': self.ids[n]}
                      for n, i in {'s': 1, 'h': 2, 'b': 7, 'p': 6,
                                   'm0': 5, 'm1': 4, 'm2': 3}.items()}
        self.spec = {'producer_shard': 1, 's': self.claim['s'], 'h': self.claim['h'],
                     'b': self.claim['b'], 'parent': self.claim['p'],
                     'meta_link_entries': 149,
                     'meta': [self.claim['m0'], self.claim['m1'],
                                                   self.claim['m2']],
                     'item_key_hex': 'abcd'}
        self.root = 'a' * 64
        self.blocks = {}
        for n, chain in (('s', 1), ('h', 1), ('b', 4294967295), ('p', 4294967295),
                         ('m0', 4294967295), ('m1', 4294967295), ('m2', 4294967295)):
            prior = self.ids[{'b': 'p', 'p': 'm0', 'm0': 'm1', 'm1': 'm2'}[n]] if n in ('b', 'p', 'm0', 'm1') else 'f' * 64
            self.blocks[self.claim[n]['nonce']] = {
                'hash': self.ids[n], 'nonce': self.claim[n]['nonce'],
                'shard': chain, 'status': 'on-chain', 'stateRootHash': self.root,
                'prevBlockHash': prior,
                'proof': {'headerHash': self.ids[n], 'headerNonce': self.claim[n]['nonce'],
                          'headerShardId': chain, 'pubKeysBitmap': '07',
                          'aggregatedSignature': 'aa'}}

    def fetch(self, manifest, role, route):
        if route == '/network/status':
            return {'status': {'erd_highest_final_nonce': 10}}
        if route.startswith('/block/by-nonce/'):
            return {'block': self.blocks[int(route.split('/')[3].split('?')[0])]}
        if route.startswith('/internal/raw/'):
            ident = route.rsplit('/', 1)[-1]
            name = next(n for n, digest in self.ids.items() if digest == ident)
            return {'block': base64.b64encode(self.raw[name]).decode()}
        raise AssertionError('unexpected route ' + route)

    def native(self, manifest, kind, hash_hex, role, fetch, **kwargs):
        name = next(n for n, digest in self.ids.items() if digest == hash_hex)
        block = self.blocks[self.claim[name]['nonce']]
        return {'nonce': block['nonce'], 'stateRootHash': self.root,
                'prevHash': bytes.fromhex(block['prevBlockHash']),
                'shardID': block['shard'], 'metaBlockHashes': []}

    def proof(self, manifest, shard, root, key, fetch):
        if shard == 4294967295:
            nonce = int.from_bytes(bytes.fromhex(key)[-8:], 'big')
            name = next(n for n in ('m0', 'm1', 'm2') if self.claim[n]['nonce'] == nonce)
            return {'value': self.claim[name]['nonce'].to_bytes(8, 'big').hex() + self.ids[name],
                    'proofs': {'mainProof': ['aa'], 'dataTrieProof': ['bb']}}
        self.assertEqual((shard, root, key), (1, self.root, 'abcd'))
        return {'value': '1234', 'dataTrieRootHash': 'c' * 64,
                'proofs': {'mainProof': ['aa'], 'dataTrieProof': ['bb']}}

    def collect(self):
        with mock.patch.object(m.breg, 'native_header', side_effect=self.native), \
                mock.patch.object(m.breg, 'proof', side_effect=self.proof):
            return m.collect({}, self.spec, self.fetch)

    def test_complete_chain_capture(self):
        captured = self.collect()
        self.assertEqual(captured['schema'], 'y01-soak-canonical-witness-v1')
        self.assertEqual(captured['b']['prev_hash'], self.ids['p'])
        self.assertEqual(len(captured['meta_link_slots']), 3)
        self.assertEqual(captured['value_hex'], '1234')

    def test_each_changed_identity_refuses(self):
        for name in ('s', 'h', 'b', 'p', 'm0', 'm1', 'm2'):
            with self.subTest(name=name):
                self.claim[name]['hash'] = '0' * 64
                with self.assertRaisesRegex(ValueError, 'identity/root differs'):
                    self.collect()
                self.claim[name]['hash'] = self.ids[name]

    def test_foreign_chain_nonfinal_and_missing_meta_refuse(self):
        self.blocks[1]['shard'] = 2
        with self.assertRaisesRegex(ValueError, 'identity/root differs'):
            self.collect()
        self.blocks[1]['shard'] = 1
        self.blocks[3]['nonce'] = 11
        with self.assertRaisesRegex(ValueError, 'identity/root differs'):
            self.collect()
        self.blocks[3]['nonce'] = 3
        self.spec['meta'] = []
        with self.assertRaisesRegex(ValueError, 'specification absent'):
            self.collect()

    def test_nonfinal_head_refuses(self):
        self.claim['m2']['nonce'] = 11
        with self.assertRaisesRegex(ValueError, 'non-final header'):
            self.collect()

    def test_moved_final_block_refuses(self):
        count = 0
        def moving(manifest, role, route):
            nonlocal count
            answer = self.fetch(manifest, role, route)
            if route.startswith('/block/by-nonce/7?'):
                count += 1
                if count == 2:
                    return {'block': {**answer['block'], 'hash': '0' * 64}}
            return answer
        with mock.patch.object(m.breg, 'native_header', side_effect=self.native), \
             mock.patch.object(m.breg, 'proof', side_effect=self.proof):
            with self.assertRaisesRegex(ValueError, 'final block moved'):
                m.collect({}, self.spec, moving)

    def test_changed_raw_header_and_proof_refuse(self):
        original = self.raw['h']
        self.raw['h'] = b'changed'
        with self.assertRaisesRegex(ValueError, 'raw header rehash differs'):
            self.collect()
        self.raw['h'] = original
        self.blocks[2]['proof']['headerHash'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'native header proof missing'):
            self.collect()

    def test_changed_result_root_refuses(self):
        self.blocks[2]['stateRootHash'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'raw native header differs'):
            self.collect()

    def test_altered_rooted_meta_link_refuses(self):
        def bad_proof(manifest, shard, root, key, fetch):
            answer = self.proof(manifest, shard, root, key, fetch)
            if shard == 4294967295:
                answer['value'] = '00' * 40
            return answer
        with mock.patch.object(m.breg, 'native_header', side_effect=self.native), \
             mock.patch.object(m.breg, 'proof', side_effect=bad_proof):
            with self.assertRaisesRegex(ValueError, 'rooted R1 metachain link differs'):
                m.collect({}, self.spec, self.fetch)

    def test_selected_ancestry_result_presence_sh_order_and_b_parent_refuse(self):
        original = self.blocks[6]['prevBlockHash']
        self.blocks[6]['prevBlockHash'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'selected M/B ancestry differs'):
            self.collect()
        self.blocks[6]['prevBlockHash'] = original
        def absent_result(manifest, shard, root, key, fetch):
            result = self.proof(manifest, shard, root, key, fetch)
            if shard == 1:
                result.pop('value')
            return result
        with mock.patch.object(m.breg, 'native_header', side_effect=self.native), \
             mock.patch.object(m.breg, 'proof', side_effect=absent_result):
            with self.assertRaisesRegex(ValueError, 'result account item absent'):
                m.collect({}, self.spec, self.fetch)
        old_s, old_h = self.spec['s'], self.spec['h']
        self.spec['s'], self.spec['h'] = old_h, old_s
        with self.assertRaisesRegex(ValueError, 'S/H order differs'):
            self.collect()
        self.spec['s'], self.spec['h'] = old_s, old_h
        original = self.blocks[7]['prevBlockHash']
        self.blocks[7]['prevBlockHash'] = 'f' * 64
        with self.assertRaisesRegex(ValueError, 'rooted metachain predecessor differs'):
            self.collect()
        self.blocks[7]['prevBlockHash'] = original

    def test_selected_ancestry_and_predecessor_refuse(self):
        self.blocks[6]['prevBlockHash'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'selected M/B ancestry differs'):
            self.collect()
        self.blocks[6]['prevBlockHash'] = self.ids['m0']
        self.blocks[7]['prevBlockHash'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'rooted metachain predecessor differs'):
            self.collect()

    def test_missing_result_and_wrong_shard_order_refuse(self):
        def missing_item(*args, **kwargs):
            result = self.proof(*args, **kwargs)
            if args[1] == 1:
                result.pop('value')
            return result
        with mock.patch.object(m.breg, 'native_header', side_effect=self.native), \
             mock.patch.object(m.breg, 'proof', side_effect=missing_item):
            with self.assertRaisesRegex(ValueError, 'result account item absent'):
                m.collect({}, self.spec, self.fetch)
        self.claim['s']['nonce'] = 10
        self.blocks[10] = self.blocks.pop(1)
        self.blocks[10]['nonce'] = self.blocks[10]['proof']['headerNonce'] = 10
        with self.assertRaisesRegex(ValueError, 'S/H order differs'):
            self.collect()

    def test_required_producer_and_meta_rosters_refuse(self):
        captured = self.collect()
        for part in (captured['s'], captured['h'], captured['b'], captured['parent'], *captured['meta']):
            part['header_proof']['headerEpoch'] = 6
        for missing in (1, 4294967295):
            roster = [{'publicKey': base64.b64encode(b'key-' + bytes([i])).decode(),
                       'list': 'eligible', 'index': i, 'shardId': shard}
                      for shard in (1, 4294967295) if shard != missing for i in range(2)]
            with self.subTest(missing=missing), self.assertRaisesRegex(ValueError, 'required chain roster missing'):
                m.collect_rosters({}, captured, lambda *_: {'validators': roster})

    def test_four_observer_roster_agreement_and_refusals(self):
        captured = self.collect()
        for part in (captured['s'], captured['h'], captured['b'], captured['parent'],
                     *captured['meta']):
            part['header_proof']['headerEpoch'] = 6
        roster = [{'publicKey': base64.b64encode(b'fixture-key-' + bytes([i])).decode(),
                   'list': 'eligible', 'index': i, 'shardId': shard}
                  for shard in (1, 4294967295) for i in range(4)]
        def fetch(_manifest, _role, _route):
            return {'validators': roster}
        result = m.collect_rosters({}, captured, fetch)
        self.assertEqual(len(result['rosters']['6']['1']), 4)
        self.assertEqual(len(result['response_sha256']), 4)
        def disagree(manifest, role, route):
            if role == 'observer2':
                return {'validators': roster[:-1]}
            return fetch(manifest, role, route)
        with self.assertRaisesRegex(ValueError, 'roster disagreement'):
            m.collect_rosters({}, captured, disagree)
        with self.assertRaisesRegex(ValueError, 'roster absent'):
            m.collect_rosters({}, captured, lambda *_: {'validators': []})
        for shard in (1, 4294967295):
            only_other = [entry for entry in roster if entry['shardId'] != shard]
            with self.subTest(missing_shard=shard), self.assertRaisesRegex(ValueError,
                    'required chain roster missing'):
                m.collect_rosters({}, captured, lambda *_: {'validators': only_other})
        roster[0]['shardId'] = 7
        with self.assertRaisesRegex(ValueError, 'roster entry differs'):
            m.collect_rosters({}, captured, fetch)


if __name__ == '__main__':
    unittest.main()
