"""Synthetic public inputs only, no node or network."""
import copy
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import hashlib
import json
import unittest
import test_reassignment_prerequisites as fixtures
from reassignment_receipt import main, verify


def raw(value):
    return json.dumps(value, sort_keys=True).encode()


class ReceiptTests(unittest.TestCase):
    def inputs(self):
        manifest = raw({'roles': fixtures.ReassignmentPrerequisitesTests.roles()})
        before = {'role':'validator0', 'available':True, 'identitySha256':'a'*64,
                  'epoch':0,'shard':0,'round':15,'nonce':5,'highestFinalNonce':4}
        after = dict(before, epoch=1, shard=1, round=16, nonce=7, highestFinalNonce=6)
        current = dict(after,round=17,nonce=8,highestFinalNonce=7)
        block = {'shard':1,'nonce':7,'round':17,'hash':'b'*64,'stateRootHash':'c'*64}
        others=[{'role':f'validator{i}','available':False} for i in range(1,8)]
        rows = [
            {'kind':'passive-epoch-initial-placements','validatorPlacements':[before,*others]},
            {'sample_unix':100,'validatorPlacements':[after,*others]},
            {'kind':'passive-epoch-reassignment','status':'OBSERVED',
             'changes':[{'role':'validator0','before':before,'after':after}]},
            {'kind':'passive-epoch-reassignment-reconciliation','status':'PASS',
             'validators':[{'role':'validator0','shard':1,'status':'PASS','changeFinalNonce':6,
                            'validator':current,'observer':{'shard':1,'syncing':0,'highestFinalNonce':8},
                            'commonFinalNonce':7,'validatorBlock':block,'observerBlock':dict(block)}]},
        ]
        return manifest, hashlib.sha256(manifest).hexdigest(), rows

    def check(self, manifest, digest, rows):
        return verify(manifest,digest,b'\n'.join(raw(r) for r in rows)+b'\n')

    def test_complete_receipt(self):
        manifest,digest,rows=self.inputs()
        result=self.check(manifest,digest,rows)
        self.assertEqual((result['status'],result['observed_changes'],result['reconciled_validators']),
                         ('PASS',1,1))
        with self.assertRaisesRegex(ValueError,'manifest digest differs'):
            self.check(manifest,'0'*64,rows)

    def test_cli_and_malformed_public_input(self):
        manifest, digest, rows = self.inputs()
        health = b'\n'.join(raw(r) for r in rows) + b'\n'
        with self.assertRaisesRegex(ValueError, 'duplicate public evidence field'):
            verify(manifest, digest, health+b'{"kind":"x","kind":"y"}\n')
        with self.assertRaises(SystemExit):
            main([])
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            m=root/'manifest.json'; m.write_bytes(manifest)
            h=root/'health.jsonl'; h.write_bytes(health+b'\n')
            with redirect_stdout(StringIO()) as output:
                main([str(m),digest,str(h)])
            self.assertEqual(json.loads(output.getvalue())['status'],'PASS')
            h.write_bytes(b'{}\n')
            with self.assertRaisesRegex(SystemExit,'no demonstrated reassignment'):
                main([str(m),digest,str(h)])

    def test_no_credit_for_incomplete_or_ambiguous_receipts(self):
        manifest,digest,rows=self.inputs()
        variants = {
            'missing observation': lambda r:r.pop(2),
            'missing initial sample':lambda r:r.pop(0),
            'missing role from sample':lambda r:r[1]['validatorPlacements'].pop(),
            'different observation summary':lambda r:r[2]['changes'][0].update(role='validator1'),
            'not observed':lambda r:r[2].update(status='NOT_OBSERVED'),
            'duplicate observation':lambda r:r.append(copy.deepcopy(r[2])),
            'reconciliation before observation':lambda r:r.__setitem__(slice(2,4),[r[3],r[2]]),
            'no move':lambda r:r[2]['changes'][0]['after'].update(shard=0),
            'incomplete reconciliation':lambda r:r[3].update(validators=[]),
            'wrong validator':lambda r:r[3]['validators'][0].update(role='validator1'),
            'stale epoch':lambda r:r[3]['validators'][0]['validator'].update(epoch=0),
            'no final advance':lambda r:r[3]['validators'][0].update(commonFinalNonce=6),
            'missing state root':lambda r:r[3]['validators'][0]['observerBlock'].pop('stateRootHash'),
            'mismatched block':lambda r:r[3]['validators'][0]['observerBlock'].update(hash='d'*64),
            'duplicate result':lambda r:r[3]['validators'].append(copy.deepcopy(r[3]['validators'][0])),
            'observer not ready':lambda r:r[3]['validators'][0]['observer'].update(syncing=1),
        }
        for name,mutate in variants.items():
            with self.subTest(name=name):
                bad=copy.deepcopy(rows); mutate(bad)
                with self.assertRaises(ValueError):
                    self.check(manifest,digest,bad)


if __name__=='__main__':
    unittest.main()
