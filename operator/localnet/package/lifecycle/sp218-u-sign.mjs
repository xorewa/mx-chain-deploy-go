// The U issuer seed arrives only on a private pipe. No key enters the package or evidence.
import {Account,Address,KeyPair,Transaction} from '@multiversx/sdk-core';
import {readFileSync,readlinkSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {join,dirname,resolve,isAbsolute} from 'node:path';
const need=(ok)=>{if(!ok)throw Error('selected U original or signer differs');};
const sha=raw=>createHash('sha256').update(raw).digest('hex');
try{
  need(readlinkSync('/proc/self/fd/0').startsWith('pipe:[')&&readlinkSync('/proc/self/fd/1').startsWith('pipe:['));
  const pkg=process.env.RWA_DRWA_LOCALNET_PACKAGE;
  const manifestFile=process.env.RWA_DRWA_LOCALNET_MANIFEST;
  const raw=readFileSync(manifestFile);
  const manifest=JSON.parse(raw);
  need(pkg===(manifest.package_root==="package" ? resolve(dirname(manifestFile),"package") : (isAbsolute(manifest.package_root) ? manifest.package_root : null))&&sha(raw)===process.env.RWA_SP218_MANIFEST_SHA256);
  const input=JSON.parse(readFileSync(0,'utf8'));
  need(Object.keys(input).sort().join(',')==='index,issuer_private_hex,tx'&&
       [0,1].includes(input.index)&&typeof input.issuer_private_hex==='string'&&
       /^[0-9a-f]{64}$/.test(input.issuer_private_hex));
  const choice=JSON.parse(readFileSync(join(pkg,'node/config/drwa-sp218-issuer.json')));
  need(choice.schema==='sp218-synthetic-issuer-v1');
  let account;
  if(input.index===0){
    account=await Account.newFromPem(join(pkg,'node/config/walletKey.pem'),0);
  }else{
    const issuerRaw=Buffer.from(input.issuer_private_hex,'hex');
    account=Account.newFromKeypair(KeyPair.newFromBytes(issuerRaw));
    issuerRaw.fill(0);
    need(account.address.toBech32()===choice.issuer);
  }
  input.issuer_private_hex='';
  const plain=input.tx;
  need(plain.sender===account.address.toBech32()&&plain.receiver===
    'erd1qqqqqqqqqqqqqqqpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzllls8a5w6u'&&
    plain.chainID==='local-testnet'&&plain.version===1&&
    Number.isSafeInteger(plain.nonce)&&plain.nonce>=0&&
    Number.isSafeInteger(plain.gasPrice)&&plain.gasPrice===1000000000&&
    Number.isSafeInteger(plain.gasLimit)&&plain.gasLimit>0&&plain.gasLimit<=600000000&&
    typeof plain.value==='string'&&/^(0|[1-9][0-9]*)$/.test(plain.value)&&
    typeof plain.data==='string'&&/^[A-Za-z0-9+/]*={0,2}$/.test(plain.data));
  const tx=new Transaction({sender:account.address,receiver:Address.newFromBech32(plain.receiver),
    nonce:plain.nonce,value:BigInt(plain.value),gasPrice:plain.gasPrice,gasLimit:plain.gasLimit,
    data:Buffer.from(plain.data,'base64'),chainID:plain.chainID,version:plain.version});
  tx.signature=await account.signTransaction(tx);
  // SDK v15's object carries undefined optional keys; JSON is the exact
  // proxy original that X74's hash helper and receipt collector consume.
  const sent=JSON.parse(JSON.stringify(tx.toSendable()));
  need(Object.keys(sent).sort().join(',')===Object.keys(plain).concat('signature').sort().join(',')&&
       Object.keys(plain).every(k=>String(sent[k])===String(plain[k]))&&
       /^[0-9a-f]{128}$/.test(sent.signature));
  process.stdout.write(JSON.stringify(sent)+'\n');
}catch{process.exit(1);}
