"""U setup orchestration fixture; network and signer are injected."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock,patch
import json

SOURCE = Path(__file__).with_name('sp218-u-setup.py')
spec = importlib.util.spec_from_file_location('sp218_u_setup', SOURCE)
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)

class SetupTest(unittest.TestCase):
    def test_candidate_receipt_derives_three_nonce_chain_and_equalized_balance(self):
        issuer='erd1'+'a'*58
        owner='erd1'+'b'*58
        public={name:{'address':issuer if name=='issuer' else 'erd1'+'c'*58}
                for name in ('issuer','same','remote1','remote2')}
        final_balance='6790000000000000000'
        class FakeIO:
            def __init__(self,assembly,manifest_hash,private,address,reference=False):
                self.package=Path(assembly)/'package';self.balance='1700000000000000000'
                self.issuer=address
            def material(self,*args): return {'sender':owner}
            def ordinary_original(self,ident,sender,signer,value,*args):
                if ident=='ordinary-equalize': self.balance=str(int(self.balance)+value)
                return {'tx_hash':'d'*64}
            def prestate(self,manifest,row):
                return {'nonce':3 if row['sender']==self.issuer else 0,
                        'balance':self.balance if row['sender']==self.issuer else '0'}
        captures={ident:{'tx':{'nonce':i},'tx_hash':str(i+1)*64}
                  for i,ident in enumerate(('01B','01C','01D'))}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);pkg=root/'assembly/package/node/config';pkg.mkdir(parents=True)
            (pkg/'genesis.json').write_text(json.dumps([{'address':owner}]))
            (pkg/'drwa-sp218-issuer.json').write_text(json.dumps({'issuer':issuer}))
            pair=root/'pair';pair.mkdir()
            (pair/'SETUP_EQUALIZE.json').write_text(json.dumps({
                'schema':'sp218-u-equalize-v1','candidate_manifest_sha256':'a'*64,
                'reference_manifest_sha256':'b'*64,'issuer':issuer,
                'target_balance':final_balance,'candidate_balance':'1700000000000000000',
                'reference_balance':final_balance,'candidate_nonce':3,'reference_nonce':3}))
            (pair/'SETUP_RELEASE.json').write_text(json.dumps({
                'schema':'sp218-u-setup-release-v1','candidate_manifest_sha256':'a'*64,
                'reference_manifest_sha256':'b'*64,'issuer':issuer,'nonce':3,'balance':final_balance}))
            evidence=root/'evidence';evidence.mkdir()
            with patch.object(u,'UOpsIO',FakeIO),patch.object(u,'execute',return_value=captures),\
                 patch.object(u,'wait_activation',return_value={'config':{},'points':[]}):
                path=u.run_pair_setup(root/'assembly',{'schema':'f3-sealed-localnet-manifest-v1',
                    'sp218_feature_mode':'enabled','sp218_account_mode':'unmarked'},'a'*64,
                    {'name':'ac-supply','wallets':['issuer','same']},
                    {'issuer':'1'*64,'same':'2'*64},public,evidence,pair,10**12)
            receipt=json.loads(path.read_text())
            self.assertEqual([x['nonce'] for x in receipt['setup_steps']],[0,1,2])
            self.assertEqual(receipt['ordinary_accounts']['issuer'],
                             {'nonce':3,'balance':final_balance})
            self.assertEqual(receipt['b_registration_hash'],'3'*64)

    def test_reference_receipt_uses_three_ordinary_originals_without_b_credit(self):
        issuer='erd1'+'a'*58;owner='erd1'+'b'*58
        public={name:{'address':issuer if name=='issuer' else 'erd1'+'c'*58}
                for name in ('issuer','same','remote1','remote2')}
        class FakeIO:
            def __init__(self,assembly,manifest_hash,private,address,reference=False):
                self.package=Path(assembly)/'package';self.issuer=address;self.balance='6790000000000000000';self.index=0
                assert reference
            def ordinary_original(self,ident,sender,signer,value,*args):
                if ident.startswith('ordinary-') and ident[-1:].isdigit():
                    nonce=self.index;self.index+=1
                    return {'tx':{'nonce':nonce},'tx_hash':str(nonce+1)*64}
                return {'tx_hash':'d'*64}
            def prestate(self,manifest,row):
                return {'nonce':self.index if row['sender']==self.issuer else 0,
                        'balance':self.balance if row['sender']==self.issuer else '0'}
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);pkg=root/'assembly/package/node/config';pkg.mkdir(parents=True)
            (pkg/'genesis.json').write_text(json.dumps([{'address':owner}]))
            pair=root/'pair';pair.mkdir()
            (pair/'SETUP_EQUALIZE.json').write_text(json.dumps({
                'schema':'sp218-u-equalize-v1','candidate_manifest_sha256':'a'*64,
                'reference_manifest_sha256':'b'*64,'issuer':issuer,
                'target_balance':'6790000000000000000','candidate_balance':'1700000000000000000',
                'reference_balance':'6790000000000000000','candidate_nonce':3,'reference_nonce':3}))
            (pair/'SETUP_RELEASE.json').write_text(json.dumps({
                'schema':'sp218-u-setup-release-v1','candidate_manifest_sha256':'a'*64,
                'reference_manifest_sha256':'b'*64,'issuer':issuer,'nonce':3,'balance':'6790000000000000000'}))
            evidence=root/'evidence';evidence.mkdir()
            with patch.object(u,'UOpsIO',FakeIO),\
                 patch.object(u,'wait_activation',return_value={'config':{},'points':[]}):
                path=u.run_pair_setup(root/'assembly',{'schema':'sp218-upstream-reference-v1',
                    'sp218_feature_mode':'enabled','sp218_account_mode':'unmarked'},'b'*64,
                    {'name':'ac-supply','wallets':['issuer','same']},
                    {'issuer':'1'*64,'same':'2'*64},public,evidence,pair,10**12)
            receipt=json.loads(path.read_text())
            self.assertEqual([x['id'] for x in receipt['setup_steps']],
                             ['ordinary-1','ordinary-2','ordinary-3'])
            self.assertNotIn('b_registration_hash',receipt)

    def test_native_token_comes_from_unique_registration_return_scr(self):
        token=b'TOKEN-a45040'
        returned='@6f6b@'+token.hex()
        capture={'tx_hash':'f'*64,'receipt':{'transaction':{'smartContractResults':[{'data':returned,
                        'originalTxHash':'f'*64}],
                                           'logs':{'events':[]}}}}
        self.assertEqual(u.selected_token(capture,b'TOKEN'),'TOKEN-a45040')
        with self.assertRaisesRegex(ValueError,'native issue token'):
            u.selected_token({'receipt':{'transaction':{'smartContractResults':[]}}},b'TOKEN')
        capture['receipt']['transaction']['smartContractResults'].append({'data':'@6f6b@'+b'TOKEN-bbbbbb'.hex(),
                                                                           'originalTxHash':'f'*64})
        with self.assertRaisesRegex(ValueError,'native issue token'):
            u.selected_token(capture,b'TOKEN')

    def test_four_exact_steps_use_op01_collector_and_stop_before_resend(self):
        io=Mock()
        io.material.side_effect=[dict(argumentsHex=['aa']*4,verifyKeys=['aa'],verifyRecords=['bb'],sender='owner'),
                                 dict(argumentsHex=['aa']*6,verifyKeys=['aa'],verifyRecords=['bb'],sender='issuer'),
                                 dict(argumentsHex=['aa']*2,verifyKeys=['aa'],verifyRecords=['bb'],sender='issuer'),
                                 dict(argumentsHex=['aa']*3,verifyKeys=[],verifyRecords=[],sender='issuer')]
        io.prestate.return_value={'nonce':0,'balance':'10000000000000000000'}
        io.sign.side_effect=lambda index,tx: ({**tx,'signature':'ab'*64},'a'*64)
        io.gas_price.return_value=1
        io.gas_limit.return_value=600000000
        io.poll_attempts=2
        io.poll_interval_seconds=1
        io.metachain_observer='observer3'
        io.breg_prestate.return_value={'observer0':1,'observer1':1,'observer2':1}
        io.read_native.return_value={'value':'bb','proof_verified':True,'block_info':{'rootHash':'b'*64}}
        io.breg.return_value={'token':'TOKEN-a45040','first_leg':'REGISTRATION_APPLIED'}
        io.native_ready.return_value={'verified':True}
        collector=Mock()
        collector.ESDT_SYSTEM_CONTRACT='system'
        collector.put_new=u.op01.put_new
        collector.unsigned=u.op01.unsigned
        collector.sha=u.op01.sha
        collector.capture_step.return_value={'receipt':{'transaction':{'status':'success'}},'header':{'stateRootHash':'b'*64}}
        collector.native_record_key.return_value={'value':'bb','proof_verified':True,'block_info':{'rootHash':'b'*64}}
        collector.registration_postflight.return_value={'token':'TOKEN-a45040','zero_supply':True}
        with tempfile.TemporaryDirectory() as tmp:
            io.assembly=Path(tmp)
            with patch.object(u.op01,'await_enforcement',return_value={'status':'fixture'}):
                result=u.execute({'chain_id':'local-testnet','version':1,'steps':u.STEPS}, {}, io, Path(tmp)/"attempt", collector)
            self.assertFalse((Path(tmp)/'sp218-u-attempts').exists())
            self.assertEqual(sorted(p.name for p in (Path(tmp)/'attempt/ATTEMPTS').iterdir()),
                             ['01A.json','01B.json','01C.json','01D.json'])
            with self.assertRaisesRegex(ValueError,'previous U original may have been submitted'), patch.object(u.op01,'await_enforcement',return_value={'status':'fixture'}):
                u.execute({'chain_id':'local-testnet','version':1,'steps':u.STEPS}, {}, io, Path(tmp)/"attempt", collector)
        self.assertEqual(list(result),['01A','01B','01C','01D'])
        self.assertEqual(collector.capture_step.call_count,4)
        self.assertEqual([c.args[2]['id'] for c in collector.capture_step.call_args_list],list(result))
        collector.registration_postflight.assert_called_once()
        self.assertEqual(result['01D']['registration_postflight']['zero_supply'], True)

    def test_native_read_mismatch_stops_without_next_original(self):
        io=Mock()
        io.material.return_value=dict(argumentsHex=['aa']*4,verifyKeys=['aa'],verifyRecords=['bb'],sender='owner')
        io.prestate.return_value={'nonce':0,'balance':'10000000000000000000'}
        io.sign.side_effect=lambda index,tx: ({**tx,'signature':'ab'*64},'a'*64)
        io.gas_price.return_value=1
        io.gas_limit.return_value=600000000
        io.poll_attempts=2
        io.poll_interval_seconds=1
        io.metachain_observer='observer3'
        io.breg_prestate.return_value={'observer0':1,'observer1':1,'observer2':1}
        collector=Mock()
        collector.ESDT_SYSTEM_CONTRACT='system'
        collector.put_new=u.op01.put_new
        collector.unsigned=u.op01.unsigned
        collector.sha=u.op01.sha
        collector.capture_step.return_value={'receipt':{'transaction':{'status':'success'}},'header':{'stateRootHash':'b'*64}}
        collector.native_record_key.return_value={'value':'cc','proof_verified':True,'block_info':{'rootHash':'b'*64}}
        with tempfile.TemporaryDirectory() as tmp:
            io.assembly=Path(tmp)
            with self.assertRaisesRegex(ValueError,'native record differs'), patch.object(u.op01,'await_enforcement',return_value={'status':'fixture'}):
                u.execute({'chain_id':'local-testnet','version':1,'steps':u.STEPS}, {}, io, Path(tmp)/"attempt", collector)
        self.assertEqual(collector.capture_step.call_count,1)

    def test_no_u_original_before_the_op01_enforcement_gate(self):
        """Same class as R8 OP01 (C-META01): U sent 01A at activation, with no committed-round margin."""
        io=Mock()
        collector=Mock()
        calls=[]
        refused=ValueError('DRWA enforcement not observed within the sealed bound; nothing signed')
        def gate(selected_io,manifest,root):
            calls.append((selected_io,manifest,Path(root).name,sorted(p.name for p in Path(root).iterdir())))
            raise refused
        with tempfile.TemporaryDirectory() as tmp, patch.object(u.op01,'await_enforcement',side_effect=gate):
            with self.assertRaisesRegex(ValueError,'DRWA enforcement not observed'):
                u.execute({'chain_id':'local-testnet','version':1,'steps':u.STEPS},{'m':1},io,Path(tmp)/'attempt',collector)
            self.assertFalse((Path(tmp)/'attempt/ATTEMPTS').exists())
        self.assertEqual(calls,[(io,{'m':1},'attempt',[])])
        io.material.assert_not_called(); io.sign.assert_not_called(); collector.capture_step.assert_not_called()

    def test_u_gate_is_the_op01_function_over_the_package_chain(self):
        """Real gate, real requirement source: the U native IO is the OP01 native IO."""
        self.assertIs(u.UOpsIO.enforcement_requirement,u.op01.NativeIO.enforcement_requirement)
        class Chain:
            def __init__(self,epoch): self.epoch,self.signed=epoch,[]
            def enforcement_requirement(self,manifest):
                return {'enforcement_epoch':2,'rounds':3,'bound_seconds':4,'poll_seconds':1,
                        'observers':{'observer0':0,'observer3':4294967295}}
            def observe(self,manifest,role,path):
                shard={'observer0':0,'observer3':4294967295}[role]
                if path=='/network/status': return {'status':{'erd_highest_final_nonce':40}}
                n=int(path.split('/block/by-nonce/')[1].split('?')[0])
                return {'block':{'nonce':n,'shard':shard,'epoch':self.epoch,'round':n+5,'lastExecutionResult':{}}}
            def material(self,*a): raise AssertionError('material before the gate')
        clock=[0.0]
        with tempfile.TemporaryDirectory() as tmp, \
                patch.object(u.op01.time,'sleep',side_effect=lambda s: clock.__setitem__(0,clock[0]+1)), \
                patch.object(u.op01.time,'monotonic',side_effect=lambda: clock[0]):
            with self.assertRaisesRegex(ValueError,'DRWA enforcement not observed'):
                u.execute({'chain_id':'local-testnet','version':1,'steps':u.STEPS},{},Chain(1),Path(tmp)/'refused',Mock())
            self.assertEqual(json.loads((Path(tmp)/'refused/ENFORCEMENT.json').read_text())['status'],
                             'NOT ENFORCED WITHIN BOUND; NOTHING SIGNED')
            with self.assertRaisesRegex(AssertionError,'material before the gate'):
                u.execute({'chain_id':'local-testnet','version':1,'steps':u.STEPS},{},Chain(2),Path(tmp)/'enforced',Mock())
            self.assertEqual(json.loads((Path(tmp)/'enforced/ENFORCEMENT.json').read_text())['status'],
                             'ENFORCED; CONSECUTIVE ROUNDS COMMITTED')

if __name__=='__main__': unittest.main()
