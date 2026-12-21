import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HERE=Path(__file__).parent

def load(name):
    spec=importlib.util.spec_from_file_location(name,HERE/name)
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m); return m
F=load('y01_soak_funding.py')
A=load('a1-genesis-credits.py')

class Funding(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.pkg=Path(self.tmp.name)
        for path in ('node/config','filegen/output','p7','soak'): (self.pkg/path).mkdir(parents=True)
        selection=(HERE/'A1_GENESIS_CREDITS.json').read_bytes()
        genesis=(HERE/'testdata/op01-a1/genesis.json').read_bytes()
        economics=A.economics((HERE/'testdata/op01-a1/base-economics.toml').read_bytes(),selection)
        for name,raw in (('node/config/genesis.json',genesis),('filegen/output/genesis.json',genesis),
                         ('node/config/economics.toml',economics),('p7/a1-genesis-credits.json',selection)):
            (self.pkg/name).write_bytes(raw)
    def tuple(self):
        digest=F.sha((self.pkg/'node/config/genesis.json').read_bytes())
        (self.pkg/'p7/op01-node-tuple.json').write_text(json.dumps({'config_sha256':{'genesis.json':digest}}))
    def members(self):
        names=('soak/funding.json','node/config/genesis.json','node/config/economics.toml','p7/op01-node-tuple.json')
        return {n:{'sha256':F.sha((self.pkg/n).read_bytes()),'bytes':(self.pkg/n).stat().st_size} for n in names}
    def test_bound_and_verified_tuple(self):
        r=F.apply(self.pkg); self.tuple()
        self.assertEqual((r['issuer_required'],r['issuer_topup'],r['soak_total_supply']),
                         (15800000000000000000,8660000000000000000,'20000016430000000000000000'))
        self.assertEqual(F.verify(self.pkg,self.members())['issuer_balance'],r['issuer_required'])
        with self.assertRaises(ValueError): F.apply(self.pkg)
    def test_tamper_and_missing_member_refuse(self):
        F.apply(self.pkg); self.tuple(); members=self.members()
        for name in ('node/config/genesis.json','node/config/economics.toml','p7/op01-node-tuple.json','soak/funding.json'):
            p=self.pkg/name; old=p.read_bytes(); p.write_bytes(old+b'changed')
            with self.subTest(name=name), self.assertRaises(ValueError): F.verify(self.pkg,members)
            p.write_bytes(old)
        members.pop('soak/funding.json')
        with self.assertRaises(ValueError): F.verify(self.pkg,members)
    def test_changed_a1_source_refuses(self):
        p=self.pkg/'p7/a1-genesis-credits.json'; p.write_bytes(p.read_bytes()+b'changed')
        with self.assertRaises(ValueError): F.apply(self.pkg)

if __name__=='__main__': unittest.main()
