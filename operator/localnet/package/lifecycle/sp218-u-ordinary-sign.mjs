// One reviewed ordinary setup original. Private seed stays on the paired pipe.
import {Account,KeyPair,Transaction} from '@multiversx/sdk-core';
import {readFileSync,readlinkSync} from 'node:fs';
const need=ok=>{if(!ok)throw Error('selected ordinary setup original differs');};
try {
  need(readlinkSync('/proc/self/fd/0').startsWith('pipe:[')&&
       readlinkSync('/proc/self/fd/1').startsWith('pipe:['));
  const {signer,issuer_private_hex,issuer_address,tx}=JSON.parse(readFileSync(0,'utf8'));
  need(['donor','issuer'].includes(signer)&&/^[0-9a-f]{64}$/.test(issuer_private_hex)&&
       /^erd1[0-9a-z]{58}$/.test(issuer_address));
  const issuer=Account.newFromKeypair(KeyPair.newFromBytes(Buffer.from(issuer_private_hex,'hex')));
  need(issuer.address.toBech32()===issuer_address);
  const pkg=process.env.RWA_DRWA_LOCALNET_PACKAGE;
  const account=signer==='issuer'?issuer:await Account.newFromPem(pkg+'/node/config/walletKey.pem',0);
  need(tx.sender===account.address.toBech32()&&tx.receiver===issuer_address&&
       tx.chainID==='local-testnet'&&tx.version===1&&!Object.hasOwn(tx,'data')&&
       Number.isSafeInteger(tx.nonce)&&tx.nonce>=0&&tx.gasPrice===1000000000&&
       tx.gasLimit===50000&&/^(0|[1-9][0-9]*)$/.test(tx.value)&&
       (signer==='donor'||tx.value==='0'));
  const built=new Transaction({sender:account.address,receiver:issuer.address,
    nonce:tx.nonce,value:BigInt(tx.value),gasPrice:tx.gasPrice,gasLimit:tx.gasLimit,
    chainID:tx.chainID,version:tx.version});
  built.signature=await account.signTransaction(built);
  const sent=JSON.parse(JSON.stringify(built.toSendable()));
  need(Object.keys(sent).sort().join(',')===Object.keys(tx).concat('signature').sort().join(',')&&
       Object.keys(tx).every(k=>String(sent[k])===String(tx[k]))&&
       /^[0-9a-f]{128}$/.test(sent.signature));
  process.stdout.write(JSON.stringify(sent)+'\n');
} catch {process.exit(1);}
