import {test} from 'node:test';
import assert from 'node:assert/strict';
import {Account,KeyPair} from '@multiversx/sdk-core';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,mkdirSync,writeFileSync,readFileSync,symlinkSync,copyFileSync,rmSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
const here=dirname(fileURLToPath(import.meta.url));
const sha=b=>createHash('sha256').update(b).digest('hex');
test('U signer emits only the selected exact proxy original',()=>{
  const root=mkdtempSync(join(tmpdir(),'sp218-u-sign-'));
  try{
    mkdirSync(join(root,'node/config'),{recursive:true});
    symlinkSync(join(here,'node_modules'),join(root,'node_modules'),'dir');
    copyFileSync(join(here,'sp218-u-sign.mjs'),join(root,'sp218-u-sign.mjs'));
    const seed='01'.repeat(32);
    const sender=Account.newFromKeypair(KeyPair.newFromBytes(Buffer.from(seed,'hex'))).address.toBech32();
    writeFileSync(join(root,'node/config/drwa-sp218-issuer.json'),JSON.stringify({schema:'sp218-synthetic-issuer-v1',issuer:sender}));
    const manifest=Buffer.from(JSON.stringify({package_root:root}));
    writeFileSync(join(root,'manifest.json'),manifest);
    const tx={sender,receiver:'erd1qqqqqqqqqqqqqqqpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzllls8a5w6u',
      nonce:0,value:'0',gasPrice:1000000000,gasLimit:600000000,data:Buffer.from('DRWAAdmitIssuer@aa').toString('base64'),
      chainID:'local-testnet',version:1};
    const env={...process.env,RWA_DRWA_LOCALNET_PACKAGE:root,
      RWA_DRWA_LOCALNET_MANIFEST:join(root,'manifest.json'),RWA_SP218_MANIFEST_SHA256:sha(manifest)};
    // Python's subprocess uses the same private pipes as the production U
    // adapter. Node's own spawnSync uses socket pairs on this host.
    const pipe='import subprocess,sys; r=subprocess.run(sys.argv[2:],input=open(sys.argv[1]).read(),text=True,capture_output=True);sys.stdout.write(r.stdout);sys.stderr.write(r.stderr);sys.exit(r.returncode)';
    const run=(privateHex)=>{
      const fixture=join(root,'test-only-input.json');
      writeFileSync(fixture,JSON.stringify({index:1,issuer_private_hex:privateHex,tx}),{mode:0o600});
      return spawnSync('/usr/bin/python3',['-c',pipe,fixture,process.execPath,join(root,'sp218-u-sign.mjs')],{
        encoding:'utf8',env,timeout:10000});
    };
    const ok=run(seed);
    assert.equal(ok.status,0);
    assert.equal(ok.stderr,'');
    const signed=JSON.parse(ok.stdout);
    assert.deepEqual(Object.keys(signed).sort(),[...Object.keys(tx),'signature'].sort());
    for(const key of Object.keys(tx))assert.equal(signed[key],tx[key]);
    assert.match(signed.signature,/^[0-9a-f]{128}$/);
    const hashInput=join(root,'test-only-signed.json');
    writeFileSync(hashInput,JSON.stringify(signed),{mode:0o600});
    const hashed=spawnSync('/usr/bin/python3',['-c',pipe,hashInput,process.execPath,
      join(here,'p7-hash-original.mjs')],{encoding:'utf8',env,timeout:10000});
    assert.equal(hashed.status,0);
    assert.match(hashed.stdout.trim(),/^[0-9a-f]{64}$/);
    const wrong=run('02'.repeat(32));
    assert.equal(wrong.status,1);
    assert.equal(wrong.stdout,'');
  }finally{rmSync(root,{recursive:true,force:true});}
});
test('ordinary reference setup signer binds self transfer to selected issuer',()=>{
  const root=mkdtempSync(join(tmpdir(),'sp218-u-ordinary-'));
  try{
    mkdirSync(join(root,'node/config'),{recursive:true});
    symlinkSync(join(here,'node_modules'),join(root,'node_modules'),'dir');
    copyFileSync(join(here,'sp218-u-ordinary-sign.mjs'),join(root,'sp218-u-ordinary-sign.mjs'));
    const seed='01'.repeat(32);
    const issuer=Account.newFromKeypair(KeyPair.newFromBytes(Buffer.from(seed,'hex'))).address.toBech32();
    const tx={sender:issuer,receiver:issuer,nonce:2,value:'0',gasPrice:1000000000,
      gasLimit:50000,chainID:'local-testnet',version:1};
    const fixture=join(root,'input.json');
    const pipe='import subprocess,sys; r=subprocess.run(sys.argv[2:],input=open(sys.argv[1]).read(),text=True,capture_output=True);sys.stdout.write(r.stdout);sys.stderr.write(r.stderr);sys.exit(r.returncode)';
    const run=value=>{
      writeFileSync(fixture,JSON.stringify(value),{mode:0o600});
      return spawnSync('/usr/bin/python3',['-c',pipe,fixture,process.execPath,
        join(root,'sp218-u-ordinary-sign.mjs')],{encoding:'utf8',
        env:{...process.env,RWA_DRWA_LOCALNET_PACKAGE:root},timeout:10000});
    };
    const ok=run({signer:'issuer',issuer_private_hex:seed,issuer_address:issuer,tx});
    assert.equal(ok.status,0);
    assert.equal(JSON.parse(ok.stdout).sender,issuer);
    assert.match(JSON.parse(ok.stdout).signature,/^[0-9a-f]{128}$/);
    const signedPath=join(root,'signed.json');
    writeFileSync(signedPath,ok.stdout,{mode:0o600});
    const hashed=spawnSync('/usr/bin/python3',['-c',pipe,signedPath,process.execPath,
      join(here,'p7-hash-original.mjs')],{encoding:'utf8',timeout:10000});
    assert.equal(hashed.status,0);
    assert.match(hashed.stdout.trim(),/^[0-9a-f]{64}$/);
    assert.equal(run({signer:'issuer',issuer_private_hex:seed,issuer_address:issuer,
      tx:{...tx,receiver:'erd1qqqqqqqqqqqqqqqpqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqzllls8a5w6u'}}).status,1);
  }finally{rmSync(root,{recursive:true,force:true});}
});
