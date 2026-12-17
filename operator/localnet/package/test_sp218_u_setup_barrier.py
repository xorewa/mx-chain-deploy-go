"""No live send: paired setup release fixture checks."""
import importlib.util
from pathlib import Path
import unittest

source=Path(__file__).with_name('upstream-reference.py')
spec=importlib.util.spec_from_file_location('reference',source)
reference=importlib.util.module_from_spec(spec);spec.loader.exec_module(reference)


class SetupBarrierTest(unittest.TestCase):
    def test_equalization_is_derived_and_mismatch_refuses(self):
        issuer='erd1'+'a'*58
        rows=[{'arm':'reference','manifest_sha256':'a'*64,'issuer':issuer,
               'balance':'6790000000000000000','nonce':3,'fund_hash':'d'*64,
               'b_registration_hash':None},
              {'arm':'candidate','manifest_sha256':'b'*64,'issuer':issuer,
               'balance':'1700000000000000000','nonce':3,'fund_hash':'e'*64,
               'b_registration_hash':'f'*64}]
        grant=reference.setup_equalize_grant('a'*64,'b'*64,rows)
        self.assertEqual(grant['target_balance'],rows[0]['balance'])
        self.assertEqual(int(grant['target_balance'])-int(rows[1]['balance']),
                         5090000000000000000)
        for bad in ({**rows[1],'nonce':2},{**rows[1],'balance':'6800000000000000001'},
                    {**rows[1],'b_registration_hash':None}):
            with self.assertRaises(ValueError):
                reference.setup_equalize_grant('a'*64,'b'*64,[rows[0],bad])


if __name__=='__main__':unittest.main()
