"""No-network U rehearsal, raw-response custody and pre-original refusal."""
import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest

HERE=Path(__file__).resolve().parent
spec=importlib.util.spec_from_file_location('u_setup_probe',HERE/'sp218-u-setup.py')
setup=importlib.util.module_from_spec(spec);spec.loader.exec_module(setup)
reference_spec=importlib.util.spec_from_file_location('u_reference_probe_test',HERE/'upstream-reference.py')
reference=importlib.util.module_from_spec(reference_spec);reference_spec.loader.exec_module(reference)
ISSUER='erd1'+'q'*58
DONOR='erd1'+'p'*58
ROOT='c'*64
META='a'*64
SHARD='b'*64
ABSENT='0'*64

class RouteProbeTests(unittest.TestCase):
    def setUp(self):
        self.calls=[]
        self.manifest={'schema':'f3-sealed-localnet-manifest-v1','roles':[
            {'id':f'observer{i}','argv':['./node','-rest-api-interface',f'127.0.0.1:{10000+i}']}
            for i in range(4)]+[{'id':'validator0','argv':['./node']}]}
        self.public={'issuer':{'address':ISSUER},'same':{'address':DONOR},
                     'remote1':{'address':DONOR},'remote2':{'address':DONOR}}

    def fetch(self,manifest,role,route,method='GET',payload=None):
        self.calls.append((role,route,method,payload))
        status,code,error,data=200,'successful','',{}
        info={'hash':META if role=='observer3' else SHARD,'rootHash':ROOT,'nonce':0}
        if route=='/node/status':data={'metrics':{'erd_chain_id':'local-testnet','erd_is_syncing':0}}
        elif route=='/network/status' or route.startswith('/network/status/'):
            data={'status':{'erd_highest_final_nonce':1,'erd_chain_id':'local-testnet'}}
        elif route=='/network/config':data={'config':{'erd_chain_id':'local-testnet'}}
        elif route.startswith('/block/by-nonce/') or route.startswith('/block/by-hash/'):
            data={'block':{'hash':info['hash'],'nonce':0,'stateRootHash':ROOT,'status':'on-chain'}}
        elif route.startswith('/internal/'):data={'block':'AA==' if '/raw/' in route else {}}
        elif route.endswith('/process-status') or (route.startswith('/transaction/') and ABSENT in route):
            status,code,error,data=500,'internal_issue','absent hash',None
        elif route.startswith('/address/') and '/balance?' in route:data={'balance':'100','blockInfo':info}
        elif route.startswith('/address/') and '/key/' in route:data={'value':'','blockInfo':info}
        elif route.startswith('/address/') and '/esdts/roles?' in route:data={'roles':{},'blockInfo':info}
        elif route.startswith('/address/') and route.endswith('/esdt?blockHash='+SHARD):
            data={'esdts':{},'blockInfo':info}
        elif route.startswith('/address/') and ('/esdt/' in route or '/nft/' in route):
            status,code,error,data=500,'internal_issue','absent token',None
        elif route.startswith('/address/') and '/guardian-data?' in route:
            data={'guardianData':{},'blockInfo':info}
        elif route.startswith('/address/'):
            address=route.split('/')[2].split('?')[0]
            data={'account':{'address':address,'nonce':0,'balance':'100'},'blockInfo':info}
        elif route.startswith('/proof/root-hash/') and '/key/' in route:
            status,code,error,data=500,'internal_issue','absent key',None
        elif route.startswith('/proof/root-hash/'):data={'proof':['aa'],'value':'00'}
        elif route=='/proof/verify':data={'ok':True}
        elif route.startswith('/vm-values/query?'):
            data={'data':{'returnCode':'user error','returnMessage':'absent','returnData':[]},'blockInfo':info}
        elif route in ('/network/direct-staked-info','/network/delegated-info'):data={'list':[]}
        else:raise AssertionError((role,route))
        raw=json.dumps({'code':code,'error':error,'data':data},sort_keys=True).encode()
        endpoint='127.0.0.1:7950' if role=='gateway' else f'127.0.0.1:{10000+int(role[-1])}'
        return status,raw,'http://'+endpoint+route

    def test_all_read_classes_and_raw_custody_before_signing(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)/'probe'
            result=setup.run_route_probe(self.manifest,self.public,DONOR,folder,self.fetch)
            self.assertEqual(result['status'],'READ-ROUTES-PROBED; NO SIGNING OR SUBMISSION')
            self.assertGreaterEqual(result['responses'],30)
            self.assertEqual(len(list(folder.glob('*.json'))),result['responses']+1)
            first=json.loads((folder/'META-STATUS.json').read_text())
            self.assertEqual(first['raw_sha256'],hashlib.sha256(base64.b64decode(first['raw_base64'])).hexdigest())
            self.assertFalse(any(route=='/transaction/send' for _,route,_,_ in self.calls))
            self.assertTrue(any('/process-status' in route for _,route,_,_ in self.calls))
            self.assertTrue(any('/esdts/roles' in route and role=='observer3' for role,route,_,_ in self.calls))
            self.assertTrue(any(route.startswith('/address/'+DONOR) and role=='observer2' for role,route,_,_ in self.calls))
            routes=[route for _,route,_,_ in self.calls]
            for marker in ('/node/status','/network/config','/network/status','/network/status/0',
                           '/block/by-nonce/0','/block/by-hash/','/internal/raw/metablock/',
                           '/internal/raw/shardblock/','/internal/json/metablock/',
                           '/internal/json/shardblock/','/address/'+ISSUER+'?onFinalBlock=true',
                           '/address/'+DONOR+'/balance?onFinalBlock=true','/proof/root-hash/',
                           '/proof/verify','/process-status','?withResults=true',
                           '/esdt?blockHash=','/esdts/roles?onFinalBlock=true',
                           '/esdt/ABSENT-abcdef','/nft/ABSENT-abcdef/nonce/1',
                           '/guardian-data?','/vm-values/query?blockHash=',
                           '/network/direct-staked-info','/network/delegated-info'):
                with self.subTest(marker=marker):
                    self.assertTrue(any(marker in route for route in routes))

    def test_plain_404_preserves_raw_and_refuses(self):
        def broken(manifest,role,route,method='GET',payload=None):
            if route.endswith('/process-status'):
                return 404,b'404 page not found','http://127.0.0.1:7950'+route
            return self.fetch(manifest,role,route,method,payload)
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)/'probe'
            with self.assertRaisesRegex(ValueError,'non-JSON|absent-hash'):
                setup.run_route_probe(self.manifest,self.public,DONOR,folder,broken)
            record=json.loads((folder/'ABSENT-PROCESS-STATUS.json').read_text())
            self.assertEqual(record['http_status'],404)
            self.assertFalse((folder/'RESULT.json').exists())

    def test_missing_field_or_wrong_observer_refuses_with_raw_record(self):
        def broken(manifest,role,route,method='GET',payload=None):
            status,raw,url=self.fetch(manifest,role,route,method,payload)
            if route.endswith('/esdts/roles?onFinalBlock=true'):
                body=json.loads(raw);body['data'].pop('roles');raw=json.dumps(body).encode()
            return status,raw,url
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)/'probe'
            with self.assertRaisesRegex(ValueError,'response field absent'):
                setup.run_route_probe(self.manifest,self.public,DONOR,folder,broken)
            self.assertTrue((folder/'ROLE-INVENTORY.json').is_file())
            self.assertFalse((folder/'RESULT.json').exists())

    def test_unselected_role_refuses_before_probe_output(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError,'probe role identity differs'):
                setup.run_route_probe({'schema':'f3-sealed-localnet-manifest-v1','roles':[]},
                                      self.public,DONOR,Path(temp)/'probe',self.fetch)
            self.assertFalse((Path(temp)/'probe').exists())

    def test_supervisor_requires_both_arm_probe_receipts(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaisesRegex(ValueError,'paired probe deadline'):
                reference.run_probe_barrier(Path(temp),'a'*64,'b'*64,[],0)

    def test_supervisor_releases_only_two_verified_raw_rosters(self):
        class Running:
            def poll(self):return None
        with tempfile.TemporaryDirectory() as temp:
            work=Path(temp)
            for arm,sub,sha in (('reference','reference/sp218','a'*64),
                                ('candidate','candidate/out/sp218','b'*64)):
                evidence=work/sub;evidence.mkdir(parents=True)
                manifest={**self.manifest,'schema':('sp218-upstream-reference-v1' if arm=='reference'
                                                 else 'f3-sealed-localnet-manifest-v1')}
                result=setup.run_route_probe(manifest,self.public,DONOR,evidence/'ROUTE_PROBE',self.fetch)
                (evidence/'PROBE_READY.json').write_text(json.dumps({
                    'schema':'sp218-u-route-probe-ready-v1','arm':arm,
                    'manifest_sha256':sha,'responses':result['responses'],
                    'raw_records_sha256':result['raw_records_sha256']}))
            reference.run_probe_barrier(work,'a'*64,'b'*64,[Running(),Running()],time.monotonic()+1)
            released=json.loads((work/'PROBE_RELEASE.json').read_text())
            self.assertEqual(released['schema'],'sp218-u-route-probe-release-v1')
            (work/'PROBE_RELEASE.json').unlink()
            damaged=work/'candidate/out/sp218/ROUTE_PROBE/META-STATUS.json'
            row=json.loads(damaged.read_text());row['raw_sha256']='0'*64;damaged.write_text(json.dumps(row))
            with self.assertRaisesRegex(ValueError,'raw response differs'):
                reference.run_probe_barrier(work,'a'*64,'b'*64,[Running(),Running()],time.monotonic()+1)
            self.assertFalse((work/'PROBE_RELEASE.json').exists())

if __name__=='__main__':unittest.main()
