#!/usr/bin/env python3
"""SP2-18 U native setup using the retained OP01 transport and record collector.

SYNTHETIC — localnet only; does not satisfy any authentic-source requirement
(entry 296). Importing this module never signs, reads or sends a transaction.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

sys.dont_write_bytecode = True
SOURCE = Path(__file__).with_name('p7-op01-runner.py')
spec = importlib.util.spec_from_file_location('p7_op01_runner_u', SOURCE)
op01 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(op01)

STEPS = (
    {'id':'01A','call':'DRWAEnrolProgrammeAuthorities','signer_index':0,'argument_count':4,'value':'0'},
    {'id':'01B','call':'DRWAAdmitIssuer','signer_index':1,'argument_count':6,'value':'0'},
    {'id':'01C','call':'DRWARegisterBootstrapIntent','signer_index':1,'argument_count':2,'value':'0'},
    {'id':'01D','call':'DRWARegisterToken','signer_index':1,'argument_count':3,'value':'5000000000000000000'},
)

def require(ok, message):
    if not ok: raise ValueError(message)

def execute(plan, manifest, io, root, collector=op01):
    """One irreversible sequence. All native reads are rooted by X74's collector."""
    require(plan.get('chain_id')=='local-testnet' and plan.get('version')==1 and
            plan.get('steps')==STEPS and manifest.get('schema')!='sp218-upstream-reference-v1',
            'selected U setup plan or native arm differs')
    root=Path(root)
    require(not root.exists() and not root.is_symlink(),
            'previous U original may have been submitted')
    root.mkdir(mode=0o700)
    # C-META01: the OP01 enforcement gate itself (same function), before any
    # material read or signature: every shard and the metachain show N
    # consecutive committed V3 blocks of enforced epochs, or nothing is sent.
    op01.await_enforcement(io,manifest,root)
    # The assembly is an immutable launch input. Every generated marker and
    # collector byte belongs to the pair's writable evidence tree.
    attempts=root/'ATTEMPTS'
    attempts.mkdir(mode=0o700,exist_ok=True)
    earlier={}
    try:
        for chosen in STEPS:
            ident=chosen['id']
            require(not (attempts/(ident+'.json')).exists(),
                    'previous U original may have been submitted: '+ident)
            folder=root/ident
            folder.mkdir(mode=0o700)
            material=io.material(ident,earlier,manifest,folder,collector)
            args=material.get('argumentsHex')
            require(type(args) is list and len(args)==chosen['argument_count'] and
                    all(type(a) is str and op01.HEX.fullmatch(a) for a in args) and
                    type(material.get('sender')) is str,
                    'selected native material differs: '+ident)
            require(len(material.get('verifyKeys',[]))==len(material.get('verifyRecords',[])),
                    'native record roster differs: '+ident)
            prestate=io.prestate(manifest,{'payer_observer':io.payer_observer(ident),
                                           'sender':material['sender']})
            collector.put_new(folder/'PRESTATE.json',prestate)
            row={'id':ident,'call':chosen['call'],'signer_index':chosen['signer_index'],
                 'sender':material['sender'],'receiver':collector.ESDT_SYSTEM_CONTRACT,
                 'arguments':args,'nonce':{'selected':'final-prestate-nonce'},
                 'value':chosen['value'],'gas_price':io.gas_price(ident),
                 'gas_limit':io.gas_limit(ident,len(chosen['call'])+len('@'.join(args))+1),
                 'poll_attempts':io.poll_attempts,'poll_interval_seconds':io.poll_interval_seconds,
                 'observer':io.metachain_observer,'readbacks':io.readbacks(ident,material['sender'])}
            breg_pre=io.breg_prestate(manifest) if ident=='01D' else None
            if breg_pre is not None: collector.put_new(folder/'BREG-PREHEIGHTS.json',breg_pre)
            tx=collector.unsigned(row,plan,earlier,prestate)
            signed,tx_hash=io.sign(chosen['signer_index'],tx)
            require(signed.get('sender')==material['sender'] and signed.get('nonce')==prestate['nonce'],
                    'U signer or prestate nonce differs')
            marker={'id':ident,'hash':tx_hash,'signed_original':signed,
                    'status':'POST MAY BE AMBIGUOUS'}
            collector.put_new(attempts/(ident+'.json'),marker)
            collector.put_new(folder/'ATTEMPT.json',marker)
            captured=collector.capture_step(io,manifest,row,signed,tx_hash,prestate,folder)
            if breg_pre is not None: captured['breg_pre_heights']=breg_pre
            checked=[]
            for i,(key,want) in enumerate(zip(material['verifyKeys'],material['verifyRecords'])):
                record=collector.native_record_key(io,manifest,io.metachain_observer,key,
                                                   captured,folder,'NATIVE-'+str(i))
                require(record.get('value')==want and record.get('proof_verified') is True,
                        'native record differs: '+ident)
                checked.append(record)
            if ident=='01D':
                captured['breg']=io.breg(manifest,plan,tx_hash,captured,folder)
                require(captured['breg'].get('first_leg')=='REGISTRATION_APPLIED',
                        'native B registration result differs')
                captured['native_ready']=io.native_ready(manifest,captured,folder,earlier,collector)
                require(captured['native_ready'].get('verified') is True,
                        'native B registration readback differs')
                # The X74 collector binds the returned token to the first
                # registry entry, exact issuer account and zero native supply.
                # Keep that postflight before releasing an ordinary pair.
                captured['decoded_record']=captured['native_ready']
                selected={**plan,'target_token':captured['breg']['token']}
                captured['registration_postflight']=collector.registration_postflight(
                    io,manifest,selected,captured,folder)
                require(captured['registration_postflight'].get('zero_supply') is True,
                        'native registration postflight differs')
            captured['native_records']=checked
            captured['material_sha256']=collector.sha(__import__('json').dumps(material,sort_keys=True,separators=(',',':')).encode())
            collector.put_new(folder/'CAPTURE.json',captured)
            earlier[ident]=captured
        collector.put_new(root/'RESULT.json',{'status':'FOUR-STEP-CAPTURED; PAIRED PRESTATE PENDING',
                                              'steps':list(earlier)})
        return earlier
    except BaseException as exc:
        collector.put_new(root/'ABORT.json',{'completed':list(earlier),'error_type':type(exc).__name__,
                                             'status':'STOP; NO RETRY'})
        raise

def selected_token(capture, ticker):
    """Bound native VM return SCR; DRWARegisterToken emits no issue event."""
    require(type(ticker) is bytes and re.fullmatch(rb'[A-Z0-9]{3,10}',ticker),
            'selected U ticker absent')
    tx=capture.get('receipt',{}).get('transaction',{})
    results=tx.get('smartContractResults')
    require(type(results) is list and op01.HASH.fullmatch(capture.get('tx_hash','')),
            'native issue token result absent')
    values=[]
    for result in results:
        if type(result) is not dict or result.get('originalTxHash')!=capture['tx_hash']:
            continue
        data=result.get('data')
        if type(data) is not str or re.fullmatch(r'@6f6b@(?:[0-9a-f]{2})+',data) is None:
            continue
        try: token=bytes.fromhex(data[len('@6f6b@'):]).decode('ascii')
        except (ValueError,UnicodeDecodeError) as exc: raise ValueError('native issue token encoding differs') from exc
        if token.startswith(ticker.decode()+'-'):
            values.append(token)
    require(len(values)==1 and re.fullmatch(r'[A-Z0-9]+-[0-9a-f]{6}',values[0]) and
            values[0].startswith(ticker.decode()+'-'), 'native issue token differs')
    return values[0]

class UOpsIO(op01.NativeIO):
    """SP2-18 actor/material adapter to X74's unchanged OP01 transport."""
    poll_attempts = 120  # Existing OP01 preseal template, not a retry count.
    poll_interval_seconds = 1
    metachain_observer = 'observer3'

    def __init__(self, assembly, manifest_sha256, issuer_private_hex, issuer_address, reference=False):
        self.assembly = Path(assembly).resolve(strict=True)
        self.package = (self.assembly/'package').resolve(strict=True)
        require(re.fullmatch(r'[0-9a-f]{64}', manifest_sha256) is not None and
                re.fullmatch(r'[0-9a-f]{64}', issuer_private_hex) is not None and
                re.fullmatch(r'erd1[0-9a-z]{58}', issuer_address) is not None and
                op01.sha((self.assembly/'manifest.json').read_bytes()) == manifest_sha256,
                'selected U package or private pipe differs')
        self.manifest_sha256 = manifest_sha256
        self.issuer_private_hex = issuer_private_hex
        self.issuer_address = issuer_address
        self.reference = reference
        donor = json.loads((self.assembly/'sp218-donor-public.json').read_bytes())
        genesis = json.loads((self.package/'node/config/genesis.json').read_bytes())
        require(type(donor) is dict and donor.get('shard') == 2 and
                type(genesis) is list and genesis and
                donor.get('source_address') == genesis[0].get('address') and
                donor['source_address'] != issuer_address,
                'selected shard-2 donor source differs')
        self.donor_address = donor['source_address']
        self._load('p7-native-runner.py','p7_native')
        self._load('p7-campaign-runner.py','p7_campaign')
        self._load('op01-breg.py','op01_breg')
        self._load('op01-record-common.py','op01_records')
        self.node = (self.assembly/'ordinary-runner-node.txt').read_text().strip()
        self.driver = self.assembly/'ordinary-runner-source/packages/multiversx-execution-driver'
        if reference:
            return
        require(json.loads((self.package/'node/config/drwa-sp218-issuer.json').read_bytes())['issuer'] == issuer_address,
                'selected U issuer differs')
        start = json.loads((self.package/'node/config/nodesSetup.json').read_bytes()).get('startTime')
        require(type(start) is int and start > 0 and start <= (2**64-1-597000)//1000,
                'selected U certificate clock absent')
        self.not_before = start*1000
        self.not_after = self.not_before + 596000  # Selected synthetic profile; see material window test.
        self.expiry = self.not_after + 1000
        self.material_bin = self.package/'synthetic-material-tool'
        require(self.material_bin.is_file() and not self.material_bin.is_symlink(),
                'sealed U material reader absent')

    def _load(self, filename, name):
        path = self.assembly/filename
        require(path.is_file() and not path.is_symlink(), 'sealed OP01 collector absent: '+filename)
        spec = importlib.util.spec_from_file_location('sp218_'+name,path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        setattr(self,name,module)

    def material_call(self, command, *args):
        raw = subprocess.run([str(self.material_bin),command,str(self.package),*map(str,args)],
                             cwd=self.package, capture_output=True, timeout=20, check=True).stdout
        require(0 < len(raw) <= 1048576, 'U material result absent or oversized')
        return json.loads(raw)

    def material(self, ident, earlier, manifest, folder, collector):
        nb,na,expiry = self.not_before,self.not_after,self.expiry
        if ident == '01A':
            out = self.material_call('material','enrol',nb,na)
        else:
            prior = {'01B':'01A','01C':'01B','01D':'01C'}[ident]
            previous = earlier[prior]
            if ident == '01B':
                live = [r['value'] for r in previous['native_records'][:3]]
                require(len(live)==3, '01A native admission predecessor absent')
                out = self.material_call('material','admit',nb,na,*live)
            else:
                phase = 'intent' if ident=='01C' else 'register'
                planned = self.material_call('later-reads',phase,expiry,'')
                keys = planned.get('keys')
                require(type(keys) is list and keys and all(type(k) is str and collector.HEX.fullmatch(k) for k in keys),
                        'selected later-read key roster absent')
                live=[]
                for i,key in enumerate(keys):
                    record = collector.native_record_key(self,manifest,self.metachain_observer,
                                                         key,previous,folder,'PREDECESSOR-'+str(i))
                    require(record.get('proof_verified') is True,
                            'U predecessor native proof unavailable')
                    live.append(record['value'])
                require(live==planned.get('records'), 'U predecessor selected-history record differs')
                out = self.material_call('material',phase,nb,na,expiry,'',*live)
        require(type(out) is dict and out.get('scope')=='synthetic-localnet-only' and
                out.get('roles',{}).get('issuer')==json.loads((self.package/'node/config/drwa-sp218-issuer.json').read_bytes())['issuer'],
                'U selected material actor differs')
        return out

    def payer_observer(self, ident):
        require(ident in ('01A','01B','01C','01D'), 'U step differs')
        return 'observer2' if ident == '01A' else 'observer0'

    def observer_for_sender(self, sender):
        require(sender in (self.donor_address, self.issuer_address),
                'U payer is not a selected source-shard actor')
        return 'observer2' if sender == self.donor_address else 'observer0'

    def gas_price(self, ident):
        require(ident in ('01A','01B','01C','01D'), 'U gas step differs')
        return 1000000000

    def gas_limit(self, ident, call_bytes):
        require(ident in ('01A','01B','01C','01D') and
                call_bytes=={'01A':4569,'01B':897,'01C':7763,'01D':6218}[ident],
                'U exact call shape changed; R2 remeasurement required')
        return 600000000

    def readbacks(self, ident, sender):
        require((ident in ('01A','01B','01C','01D') or ident.startswith('ordinary-')) and
                re.fullmatch(r'erd1[0-9a-z]{58}',sender),
                'U readback actor differs')
        payer_role = self.observer_for_sender(sender)
        return [{'id':'payer','source':payer_role,'route':f'/address/{sender}/balance?onFinalBlock=true'},
                {'id':'account-proof','source':payer_role,'route':f'/proof/root-hash/{{payer_root_hash}}/address/{sender}'},
                {'id':'native','source':'observer3','route':'/block/by-hash/{block_hash}?withTxs=true'},
                {'id':'receipt','source':'gateway','route':'/transaction/{tx_hash}?withResults=true'}]

    def sign(self, index, tx):
        raw = subprocess.run([self.node,str(self.driver/'sp218-u-sign.mjs')],
                             input=json.dumps({'index':index,'issuer_private_hex':self.issuer_private_hex,'tx':tx}),
                             text=True,capture_output=True,cwd=self.driver,timeout=10,
                             env={**os.environ,'RWA_DRWA_LOCALNET_PACKAGE':str(self.package),
                                  'RWA_DRWA_LOCALNET_MANIFEST':str(self.assembly/'manifest.json'),
                                  'RWA_SP218_MANIFEST_SHA256':self.manifest_sha256},check=True).stdout
        require(0<len(raw)<32768,'U signer result unavailable')
        signed=json.loads(raw)
        require({k:v for k,v in signed.items() if k!='signature'}==tx and
                re.fullmatch(r'[0-9a-f]{128}',signed.get('signature','')),
                'U signed original differs')
        digest=subprocess.run([self.node,str(self.driver/'p7-hash-original.mjs')],
                              input=json.dumps(signed),text=True,capture_output=True,
                              cwd=self.driver,timeout=10,check=True).stdout.strip()
        require(op01.HASH.fullmatch(digest), 'U original hash unavailable')
        return signed,digest

    def ordinary_original(self, ident, sender, signer, value, root, manifest):
        """One ordinary funding/nonce-alignment original through X74's collector."""
        require(ident in ('ordinary-fund','ordinary-equalize','ordinary-1','ordinary-2','ordinary-3') and
                signer in ('donor','issuer') and type(value) is int and value >= 0 and
                (signer == 'donor' or value == 0) and
                re.fullmatch(r'erd1[0-9a-z]{58}',sender) is not None,
                'ordinary setup shape differs')
        root=Path(root)
        require(not root.exists() and not root.is_symlink(), 'previous ordinary original may have been submitted')
        root.mkdir(mode=0o700)
        payer_role=self.observer_for_sender(sender)
        pre=self.prestate(manifest,{'payer_observer':payer_role,'sender':sender})
        op01.put_new(root/'PRESTATE.json',pre)
        plain={'nonce':pre['nonce'],'value':str(value),'receiver':self.issuer_address,
               'sender':sender,'gasPrice':1000000000,'gasLimit':50000,
               'chainID':'local-testnet','version':1}
        raw=subprocess.run([self.node,str(self.driver/'sp218-u-ordinary-sign.mjs')],
                           input=json.dumps({'signer':signer,'issuer_private_hex':self.issuer_private_hex,
                                             'issuer_address':self.issuer_address,'tx':plain}),
                           text=True,capture_output=True,cwd=self.driver,timeout=10,
                           env={**os.environ,'RWA_DRWA_LOCALNET_PACKAGE':str(self.package)},check=True).stdout
        signed=json.loads(raw)
        require({k:v for k,v in signed.items() if k!='signature'}==plain and
                re.fullmatch(r'[0-9a-f]{128}',signed.get('signature','')),
                'ordinary signed original differs')
        digest=subprocess.run([self.node,str(self.driver/'p7-hash-original.mjs')],
                              input=json.dumps(signed),text=True,capture_output=True,
                              cwd=self.driver,timeout=10,check=True).stdout.strip()
        require(op01.HASH.fullmatch(digest),'ordinary original hash unavailable')
        op01.put_new(root/'ATTEMPT.json',{'id':ident,'tx_hash':digest,
                    'original':signed,'status':'POST MAY BE AMBIGUOUS; NO REBROADCAST'})
        row={'id':ident,'poll_attempts':120,'poll_interval_seconds':1,
             'observer':payer_role,'readbacks':self.readbacks(ident,sender)}
        capture=op01.capture_step(self,manifest,row,signed,digest,pre,root)
        fee=capture['receipt']['transaction'].get('fee')
        actual=capture['readbacks']['payer']['data'].get('balance')
        require(type(fee) is str and op01.DEC.fullmatch(fee) and int(fee)>0,
                'ordinary setup receipt fee unavailable')
        require(type(actual) is str and op01.DEC.fullmatch(actual),
                'ordinary setup rooted payer balance unavailable')
        require(int(actual)==int(pre['balance'])-value-int(fee),
                'ordinary setup rooted payer balance differs from prestate less value and fee')
        final=self.prestate(manifest,{'payer_observer':payer_role,'sender':sender})
        require(final['nonce']==pre['nonce']+1,
                'ordinary setup final payer nonce differs')
        require(final['balance']==actual,
                'ordinary setup final payer balance differs from rooted readback')
        capture['final_payer']=final
        op01.put_new(root/'CAPTURE.json',capture)
        return capture

    def breg(self, manifest, plan, tx_hash, capture, folder):
        """Reuse X74's bounded first LEG collector after deriving the B token."""
        args=self.op01_records.arguments(capture,'DRWARegisterToken',3)
        creator=self.op01_records.fields(args[1],6)
        token=selected_token(capture,creator[4])
        identity=self.op01_records.fields((self.package/'node/config/deployment-identity.bin').read_bytes(),6)
        require(identity[1]==b'local-testnet' and len(identity[4])==len(identity[5])==32,
                'U deployment identity/domain differs')
        genesis={}
        for role in ('observer0','observer3'):
            row=self.observe(manifest,role,'/block/by-nonce/0?withTxs=true&withLogs=true')['block']
            require(row.get('nonce')==0 and op01.HASH.fullmatch(row.get('hash','')) and
                    op01.HASH.fullmatch(row.get('stateRootHash','')) and row.get('status')=='on-chain',
                    'U native genesis root unavailable')
            genesis[role]=row['hash']
        require(genesis['observer3']==identity[4].hex(), 'U selected genesis identity differs')
        choice={'shard':0,'genesis_shard_hash':genesis['observer0'],
                'genesis_meta_hash':genesis['observer3'],'domain_hex':identity[5].hex(),
                'poll_attempts':120,'poll_interval_seconds':1,'max_scanned_blocks':128,
                'max_replay_blocks':128,'max_requests':1024,'max_total_bytes':33554432,
                'max_wall_seconds':240}
        selected={**plan,'target_token':token,'breg_selection':choice}
        op01.put_new(folder/'BREG_SELECTION.json',{'token':token,'choice':choice})
        payload={'original_hash':tx_hash,'target_token':token,'capture':capture,
                 'manifest':manifest,'plan':selected}
        try:
            raw=subprocess.run([sys.executable,'-I','-B',str(self.assembly/'op01-breg.py'),
                                str(folder.resolve()/'BREG-PROGRESS.json'),
                                str(folder.resolve()/'BREG-LAST-RESPONSE.json')],
                               input=json.dumps(payload),text=True,capture_output=True,
                               cwd=self.assembly,timeout=choice['max_wall_seconds']+5,
                               check=True).stdout
        except (subprocess.CalledProcessError,subprocess.TimeoutExpired) as exc:
            op01.put_new(folder/'BREG-STOP.json',{'status':'AMBIGUOUS READ-ONLY OBSERVATION; NO RESEND',
                                                   'type':type(exc).__name__})
            raise
        require(0<len(raw)<=33554432, 'U B registration collector output differs')
        observed=json.loads(raw)
        self.p7_campaign.verify_op01_breg(selected,manifest,tx_hash,observed)
        return observed

    def native_ready(self, manifest, captured, folder, earlier, collector):
        """Root-read X74's 01D association, intent and activation records."""
        token=captured['breg']['token']
        args=self.op01_records.arguments(captured,'DRWARegisterToken',3)
        intent=args[0]
        require(len(intent)==32 and re.fullmatch(r'[A-Z0-9]+-[0-9a-f]{6}',token),
                'U registration identity absent')
        keys={'primary':self.op01_records.REG+b'token@'+token.encode(),
              'intent':self.op01_records.REG+b'intent@'+intent,
              'activation':self.op01_records.REG+b'activation@'+token.encode()}
        read={}
        for name,key in keys.items():
            read[name]=collector.native_record_key(self,manifest,self.metachain_observer,
                                                   key.hex(),captured,folder,'REG-'+name)
        identity=self.op01_records.fields((self.package/'node/config/deployment-identity.bin').read_bytes(),6)
        enrol=self.op01_records.arguments(earlier['01A'],'DRWAEnrolProgrammeAuthorities',4)
        g6=self.op01_records.fields(enrol[1],6)
        intent_args=self.op01_records.arguments(earlier['01C'],'DRWARegisterBootstrapIntent',2)
        intent_body=self.op01_records.fields(intent_args[0],16)
        issuer_address=json.loads((self.package/'node/config/drwa-sp218-issuer.json').read_bytes())['issuer']
        captured['record_context']={'domain_hex':identity[5].hex(),'issuer_hex':intent_body[1].hex(),
                                    'issuer_address':issuer_address,'token':token}
        captured['native_record']={**read['primary'],'related':{'intent':read['intent'],
                                                                'activation':read['activation']}}
        decoded=self.op01_records.decode_01d(captured)
        require(decoded.get('verified') is True and decoded.get('record',{}).get('token')==token and
                decoded['record'].get('status')=='CONSUMED' and g6[2]==intent_body[2],
                'U rooted B registration readback differs')
        return decoded


def _new(path, value):
    op01.put_new(path,value)


def _wait(path, deadline):
    while time.monotonic() < deadline:
        require(not path.is_symlink(), 'paired setup grant symlink refused')
        if path.is_file():
            return json.loads(path.read_bytes())
        time.sleep(.05)
    raise ValueError('paired setup grant absent before procedure deadline')


def _account(io, manifest, address):
    return io.prestate(manifest,{'payer_observer':'observer0','sender':address})


def _empty_token_hash(wallets):
    return op01.sha(json.dumps({name:{} for name in sorted(wallets)},
                              sort_keys=True,separators=(',',':')).encode())


def wait_activation(io, manifest, deadline):
    """Use the installed ordinary predicate before the first setup original."""
    source=io.driver/'sp218_observations.py'
    spec=importlib.util.spec_from_file_location('sp218_u_activation',source)
    predicates=importlib.util.module_from_spec(spec);spec.loader.exec_module(predicates)
    candidate=manifest['schema']=='f3-sealed-localnet-manifest-v1'
    names=['enableEpochs.toml','enableRounds.toml']+(['drwa.toml'] if candidate else [])
    config=predicates.feature_config({name:(io.package/'node/config'/name).read_text()
                                      for name in names},candidate,'enabled')
    while time.monotonic()<deadline:
        points=[]
        for index,shard in enumerate((0,1,2,4294967295)):
            role=f'observer{index}'
            status=io.observe(manifest,role,'/network/status')['status']
            nonce=status.get('erd_highest_final_nonce')
            if type(nonce) is not int or nonce<=0:
                break
            block=io.observe(manifest,role,
                    f'/block/by-nonce/{nonce}?withTxs=true&withLogs=true')['block']
            points.append({'shard':shard,'status':status,'block':block})
        if len(points)==4 and predicates.check_feature_points('enabled',config,points):
            return {'config':config,'points':points}
        time.sleep(.5)
    raise ValueError('U native activation unavailable before setup deadline')


def run_pair_setup(assembly, manifest, manifest_hash, segment, keys, public, evidence,
                   pair_root, deadline):
    """Produce a run-bound receipt; outer pair supervisor alone releases each barrier.

    This function has no retries after an attempt marker. The candidate uses
    X74's native OP01 collector; the upstream arm sends only ordinary originals.
    """
    arm = ('reference' if manifest.get('schema')=='sp218-upstream-reference-v1' else
           'candidate' if manifest.get('schema')=='f3-sealed-localnet-manifest-v1' else None)
    require(arm is not None and manifest.get('sp218_feature_mode')=='enabled' and
            manifest.get('sp218_account_mode')=='unmarked', 'U enabled arm differs')
    require(set(keys)==set(segment['wallets']) and set(public)==set(('issuer','same','remote1','remote2')) and
            all(type(entry) is dict and re.fullmatch(r'erd1[0-9a-z]{58}',entry.get('address',''))
                for entry in public.values()) and
            (arm=='reference' or public['issuer']['address']==
             json.loads((Path(assembly)/'package/node/config/drwa-sp218-issuer.json').read_bytes())['issuer']),
            'U selected public issuer differs')
    issuer=public['issuer']['address']
    io=UOpsIO(assembly,manifest_hash,keys['issuer'],issuer,reference=arm=='reference')
    _new(evidence/'ACTIVATION.json',wait_activation(io,manifest,deadline))
    genesis=json.loads((io.package/'node/config/genesis.json').read_bytes())
    owner=genesis[0]['address']
    require(owner!=issuer and re.fullmatch(r'erd1[0-9a-z]{58}',owner) is not None,
            'selected ordinary donor differs')
    if arm=='candidate':
        selected_owner=io.material('01A',{},manifest,evidence,op01)['sender']
        require(selected_owner==owner,'selected material owner and ordinary donor differ')
    # Reserve is derived from the sealed 01D value and three measured 600M
    # limits at the selected 1G price. The owner pays the funding transfer fee.
    reserve=5_000_000_000_000_000_000+3*600_000_000*1_000_000_000
    fund=io.ordinary_original('ordinary-fund',owner,'donor',reserve,
                              evidence/'ordinary-fund',manifest)
    if arm=='candidate':
        captured=execute({'chain_id':'local-testnet','version':1,'steps':STEPS},manifest,io,
                         evidence/'native-01A-01D')
        steps=[{'id':ident,'signer':'issuer','nonce':captured[ident]['tx']['nonce'],
                'hash':captured[ident]['tx_hash']} for ident in ('01B','01C','01D')]
        b_hash=captured['01D']['tx_hash']
    else:
        captured={}
        for index in range(1,4):
            ident=f'ordinary-{index}'
            captured[ident]=io.ordinary_original(ident,issuer,'issuer',0,
                                                 evidence/ident,manifest)
        steps=[{'id':ident,'signer':'issuer','nonce':captured[ident]['tx']['nonce'],
                'hash':captured[ident]['tx_hash']} for ident in captured]
        b_hash=None
    require([step['nonce'] for step in steps]==list(range(steps[0]['nonce'],steps[0]['nonce']+3)),
            'selected issuer original nonce chain differs')
    before=_account(io,manifest,issuer)
    require(before['nonce']==steps[0]['nonce']+3,'selected issuer setup nonce differs')
    ready={'arm':arm,'manifest_sha256':manifest_hash,'issuer':issuer,
           'balance':before['balance'],'nonce':before['nonce'],
           'fund_hash':fund['tx_hash'],'setup_steps':steps,
           'b_registration_hash':b_hash}
    _new(evidence/'SETUP_READY.json',ready)
    grant=_wait(pair_root/'SETUP_EQUALIZE.json',deadline)
    require(grant.get('schema')=='sp218-u-equalize-v1' and
            grant.get('candidate_manifest_sha256' if arm=='candidate' else 'reference_manifest_sha256')==manifest_hash and
            grant.get('issuer')==issuer and grant.get('target_balance') in
            (grant.get('candidate_balance'),grant.get('reference_balance')) and
            grant.get(arm+'_balance')==before['balance'] and grant.get(arm+'_nonce')==before['nonce'],
            'paired setup equalization grant differs')
    target=int(grant['target_balance'])
    require(target>=int(before['balance']),'paired setup target balance below actual')
    if target>int(before['balance']):
        io.ordinary_original('ordinary-equalize',owner,'donor',target-int(before['balance']),
                             evidence/'ordinary-equalize',manifest)
    final=_account(io,manifest,issuer)
    require(final['nonce']==before['nonce'] and int(final['balance'])==target,
            'paired setup issuer final balance differs')
    _new(evidence/'SETUP_EQUALIZED.json',{'arm':arm,'manifest_sha256':manifest_hash,
          'issuer':issuer,'nonce':final['nonce'],'balance':final['balance']})
    release=_wait(pair_root/'SETUP_RELEASE.json',deadline)
    require(release=={'schema':'sp218-u-setup-release-v1',
                    'candidate_manifest_sha256':grant['candidate_manifest_sha256'],
                    'reference_manifest_sha256':grant['reference_manifest_sha256'],
                    'issuer':issuer,'nonce':final['nonce'],'balance':final['balance']},
            'paired setup release differs')
    accounts={}
    for name in segment['wallets']:
        observed=_account(io,manifest,public[name]['address'])
        require(observed['nonce']==(final['nonce'] if name=='issuer' else 0) and
                observed['balance']==(final['balance'] if name=='issuer' else '0'),
                'selected wallet setup state differs')
        accounts[name]={'nonce':observed['nonce'],'balance':observed['balance']}
    receipt={'schema':('sp218-native-unmarked-setup-receipt-v1' if arm=='candidate' else
                       'sp218-reference-ordinary-prestate-receipt-v1'),
             'manifest_sha256':manifest_hash,'segment':segment['name'],
             'ordinary_token_state_sha256':_empty_token_hash(segment['wallets']),
             'issuer_nonce_before':steps[0]['nonce'],'setup_steps':steps,
             'ordinary_accounts':accounts}
    if b_hash is not None: receipt['b_registration_hash']=b_hash
    _new(evidence/'SETUP_RECEIPT.json',receipt)
    return evidence/'SETUP_RECEIPT.json'

# The read-only transport and raw-response format follow X74's
# p7-op01-route-probe.py. This runs on both U arms after native health and
# before any funding, setup or paired original. A transaction send is never a
# probe: its registration is checked offline in ROUTE_CENSUS.tsv instead.
def _probe_fetch(manifest, role, route, method='GET', payload=None):
    import urllib.error
    import urllib.request
    if role == 'gateway':
        endpoint = '127.0.0.1:7950'
    else:
        require(role in {f'observer{i}' for i in range(4)}, 'unselected probe role')
        selected = [item for item in manifest['roles'] if item['id'] == role]
        require(len(selected) == 1, 'probe role identity differs')
        argv = selected[0]['argv']
        require(argv.count('-rest-api-interface') == 1, 'probe listener differs')
        endpoint = argv[argv.index('-rest-api-interface') + 1]
        require(endpoint == f'127.0.0.1:{10000 + int(role[-1])}', 'probe is not loopback')
    require(route.startswith('/') and '//' not in route and '..' not in route,
            'probe path differs')
    url = 'http://' + endpoint + route
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(req.full_url, code, 'redirect refused', headers, fp)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, data=json.dumps(payload).encode() if payload is not None else None,
                                     headers={'Content-Type':'application/json'} if payload is not None else {},
                                     method=method)
    try:
        response = opener.open(request, timeout=5)
    except urllib.error.HTTPError as exc:
        response = exc
    with response:
        require(response.url == url, 'probe redirect refused')
        raw = response.read(2097153)
        require(len(raw) <= 2097152, 'probe response byte limit exceeded')
        return response.status, raw, url


def run_route_probe(manifest, public, donor, root, fetch=None):
    """Rehearse all U read-route classes; preserve raw replies before refusing.

    Every arm writes its own fresh output. The caller bars originals until
    both arm receipts have passed the shared probe barrier.
    """
    import base64
    import urllib.parse
    fetch = fetch or _probe_fetch
    require(type(manifest) is dict and manifest.get('schema') in
            ('f3-sealed-localnet-manifest-v1','sp218-upstream-reference-v1'),
            'probe arm identity differs')
    roles = manifest.get('roles')
    require(type(roles) is list and all(type(row) is dict and type(row.get('id')) is str
                                              for row in roles), 'probe role identity differs')
    observers=[row['id'] for row in roles if row['id'].startswith('observer')]
    require(sorted(observers)==[f'observer{i}' for i in range(4)],
            'probe role identity differs')
    require(type(public) is dict and set(public) == {'issuer','same','remote1','remote2'} and
            all(type(row) is dict and re.fullmatch(r'erd1[0-9a-z]{58}',row.get('address',''))
                for row in public.values()) and
            re.fullmatch(r'erd1[0-9a-z]{58}',donor), 'probe public address selection differs')
    root = Path(root)
    require(not root.exists() and not root.is_symlink(), 'probe output is not fresh')
    root.mkdir(mode=0o700)
    limit=time.monotonic()+45
    results=[]
    def read(label, role, route, method='GET', payload=None, absent=False, field=None):
        require(re.fullmatch(r'[A-Z0-9-]+',label), 'probe label differs')
        require(time.monotonic()<limit, 'probe wall budget exhausted before route: '+label)
        status,raw,url=fetch(manifest,role,route,method,payload)
        require(type(status) is int and type(raw) is bytes and type(url) is str,
                'probe transport result differs')
        expected='http://'+('127.0.0.1:7950' if role=='gateway' else
                           f'127.0.0.1:{10000+int(role[-1])}')+route
        record={'label':label,'role':role,'method':method,'url':url,'http_status':status,
                'raw_base64':base64.b64encode(raw).decode(),
                'raw_sha256':hashlib.sha256(raw).hexdigest()}
        with (root/(label+'.json')).open('x') as output:
            json.dump(record,output,sort_keys=True,indent=2);output.write('\n')
        results.append(record)
        require(time.monotonic()<limit, 'probe wall budget exhausted after route: '+label)
        require(url==expected, 'probe route or observer differs: '+label)
        try:body=json.loads(raw)
        except (ValueError,UnicodeError):raise ValueError('probe route returned non-JSON: '+label) from None
        require(type(body) is dict and type(body.get('code')) is str and
                type(body.get('error')) is str, 'probe API envelope differs: '+label)
        if absent and status==500 and body['code']!='successful' and body['error'] and body.get('data') is None:
            return None
        require(status==200 and body['code']=='successful' and body['error']=='' and
                type(body.get('data')) is dict, ('probe absent-hash response differs: ' if absent else
                'probe route refused: ')+label)
        data=body['data']
        if field is not None:
            require(field in data, 'probe response field absent: '+label+'/'+field)
        return data
    meta_status=read('META-STATUS','observer3','/network/status',field='status')['status']
    require(type(meta_status) is dict and type(meta_status.get('erd_highest_final_nonce')) is int,
            'probe meta finality field differs')
    for index in range(4):
        role=f'observer{index}'
        health=read('HEALTH-'+role.upper(),role,'/node/status',field='metrics')
        require(type(health['metrics']) is dict, 'probe node health field differs: '+role)
        if index!=3:
            state=read('STATUS-'+role.upper(),role,'/network/status',field='status')
            require(type(state['status']) is dict, 'probe shard status field differs: '+role)
    config=read('GATEWAY-CONFIG','gateway','/network/config',field='config')
    require(type(config['config']) is dict and config['config'].get('erd_chain_id')=='local-testnet',
            'probe gateway chain field differs')
    for shard in (0,1,2,4294967295):
        state=read('GATEWAY-STATUS-'+str(shard),'gateway',f'/network/status/{shard}',field='status')
        require(type(state['status']) is dict, 'probe gateway shard status differs: '+str(shard))
    blocks={}
    for role in ('observer0','observer3'):
        label='SHARD' if role=='observer0' else 'META'
        data=read(label+'-GENESIS',role,'/block/by-nonce/0?withTxs=true&withLogs=true',field='block')
        block=data['block']
        require(type(block) is dict and op01.HASH.fullmatch(block.get('hash','')) and
                op01.HASH.fullmatch(block.get('stateRootHash','')) and block.get('nonce')==0,
                'probe genesis block fields differ: '+label)
        blocks[label]=block
        by_hash=read(label+'-BY-HASH',role,
                     f"/block/by-hash/{block['hash']}?withTxs=true",field='block')['block']
        require(type(by_hash) is dict and by_hash.get('hash')==block['hash'],
                'probe block-by-hash field differs: '+label)
        for fmt in ('raw','json'):
            kind='metablock' if label=='META' else 'shardblock'
            data=read(label+'-'+fmt.upper(),role,
                      f"/internal/{fmt}/{kind}/by-hash/{block['hash']}",field='block')
            require(type(data['block']) in (str,dict), 'probe internal block field differs: '+label+'/'+fmt)
    absent_hash='00'*32
    for label,role,route in (
        ('ABSENT-PROCESS-STATUS','gateway',f'/transaction/{absent_hash}/process-status'),
        ('ABSENT-RECEIPT','gateway',f'/transaction/{absent_hash}?withResults=true'),
        ('ABSENT-OBSERVER-RECEIPT','observer0',f'/transaction/{absent_hash}?withResults=true')):
        data=read(label,role,route,absent=True)
        if data is not None:
            require((type(data.get('status')) is str if label=='ABSENT-PROCESS-STATUS' else
                     data.get('transaction') is None), 'probe absent-hash field differs: '+label)
    for label,address,role in (('ISSUER',public['issuer']['address'],'observer0'),
                               ('DONOR',donor,'observer2')):
        account=read(label+'-ACCOUNT',role,f'/address/{address}?onFinalBlock=true',field='account')
        info=account.get('blockInfo');row=account['account']
        require(type(row) is dict and row.get('address')==address and
                type(row.get('nonce')) is int and type(row.get('balance')) is str and
                type(info) is dict and op01.HASH.fullmatch(info.get('hash','')) and
                op01.HASH.fullmatch(info.get('rootHash','')),
                'probe payer account fields differ: '+label)
        balance=read(label+'-BALANCE',role,
                     f'/address/{address}/balance?onFinalBlock=true',field='balance')
        require(type(balance['balance']) is str and balance['balance']==row['balance'] and
                balance.get('blockInfo')==info, 'probe payer balance/coordinate differs: '+label)
        proof=read(label+'-PROOF',role,
                   f"/proof/root-hash/{info['rootHash']}/address/{address}",field='proof')
        require(type(proof['proof']) is list and proof['proof'] and type(proof.get('value')) is str,
                'probe account proof fields differ: '+label)
        verified=read(label+'-VERIFY',role,'/proof/verify','POST',
                      {'roothash':info['rootHash'],'address':address,'proof':proof['proof']},field='ok')
        require(verified['ok'] is True, 'probe account proof verification differs: '+label)
        if label=='ISSUER':
            shard_hash=info['hash']
    issuer=public['issuer']['address']
    tokens=read('TOKEN-INVENTORY','observer0',
                f'/address/{issuer}/esdt?blockHash={shard_hash}',field='esdts')
    require(type(tokens['esdts']) is dict, 'probe ordinary token inventory field differs')
    roles=read('ROLE-INVENTORY','observer3',
               f'/address/{issuer}/esdts/roles?onFinalBlock=true',field='roles')
    require(type(roles['roles']) is dict and type(roles.get('blockInfo')) is dict,
            'probe metachain role inventory fields differ')
    guardian=read('GUARDIAN','observer0',
                  f'/address/{issuer}/guardian-data?blockHash={shard_hash}',field='guardianData')
    require(type(guardian['guardianData']) is dict, 'probe guardian field differs')
    absent_token='ABSENT-abcdef'
    for label,route in (
        ('ABSENT-ESDT',f'/address/{issuer}/esdt/{absent_token}?blockHash={shard_hash}'),
        ('ABSENT-NFT',f'/address/{issuer}/nft/{absent_token}/nonce/1?blockHash={shard_hash}')):
        data=read(label,'observer0',route,absent=True)
        if data is not None:
            require(type(data.get('tokenData')) is dict, 'probe absent token field differs: '+label)
    system=op01.ESDT_SYSTEM_CONTRACT
    key=hashlib.sha256(b'SP2-18-U-absent-key').hexdigest()
    system_key=read('SYSTEM-KEY','observer3',
                    f'/address/{system}/key/{key}?onFinalBlock=true',absent=True)
    if system_key is not None:
        require(type(system_key.get('value')) is str and type(system_key.get('blockInfo')) is dict,
                'probe system key fields differ')
    system_proof=read('SYSTEM-KEY-PROOF','observer3',
                      f"/proof/root-hash/{blocks['META']['stateRootHash']}/address/{system}/key/{key}",absent=True)
    if system_proof is not None:
        require(type(system_proof.get('proofs')) is dict and
                type(system_proof.get('value')) is str and
                type(system_proof.get('dataTrieRootHash')) is str,
                'probe system key proof fields differ')
    vm=read('VM-QUERY','observer3',
            f"/vm-values/query?blockHash={blocks['META']['hash']}",'POST',
            {'scAddress':system,'funcName':'getTokenProperties','args':[absent_token.encode().hex()]},
            field='data')
    require(type(vm['data']) is dict and type(vm['data'].get('returnCode')) is str,
            'probe VM query fields differ')
    for label,route in (('DIRECT-STAKED','/network/direct-staked-info'),
                        ('DELEGATED','/network/delegated-info')):
        data=read(label,'observer3',route,field='list')
        require(type(data['list']) is list, 'probe stake field differs: '+label)
    proxy=read('PROXY-ACCOUNT','gateway',f'/address/{issuer}',field='account')
    require(type(proxy['account']) is dict and proxy['account'].get('address')==issuer and
            type(proxy['account'].get('nonce')) is int, 'probe proxy account fields differ')
    result={'status':'READ-ROUTES-PROBED; NO SIGNING OR SUBMISSION','responses':len(results),
            'excluded_write_routes':['POST /transaction/send'],
            'labels':[row['label'] for row in results],
            'raw_records_sha256':hashlib.sha256(''.join(r['raw_sha256'] for r in results).encode()).hexdigest()}
    with (root/'RESULT.json').open('x') as output:
        json.dump(result,output,sort_keys=True,indent=2);output.write('\n')
    return result
