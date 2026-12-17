// Invoked only by the admitted pair supervisor. stdout is its private pipe,
// never an evidence stream. The exact selected keys are a separate restricted
// input; only their SHA-256 and public addresses enter the reviewed packet.
import {readFileSync,readlinkSync,lstatSync} from "node:fs";
import {createHash} from "node:crypto";
import {Account, AddressComputer, KeyPair} from "@multiversx/sdk-core";
if(!readlinkSync("/proc/self/fd/1").startsWith("pipe:["))process.exit(1);
const shards={issuer:0,same:0,remote1:1,remote2:2};
const computer=new AddressComputer(3);
const sha=b=>createHash("sha256").update(b).digest("hex");
try {
  const secretPath=process.env.RWA_SP218_SIGNERS_INPUT;
  const publicPath=process.env.RWA_SP218_SIGNERS_PUBLIC_INPUT;
  const secretPin=process.env.RWA_SP218_SIGNERS_SHA256;
  const publicPin=process.env.RWA_SP218_SIGNERS_PUBLIC_SHA256;
  if(!secretPath||!publicPath||!secretPin||!publicPin||
     !lstatSync(secretPath).isFile()||!lstatSync(publicPath).isFile())throw Error();
  const secretRaw=readFileSync(secretPath),publicRaw=readFileSync(publicPath);
  if(sha(secretRaw)!==secretPin||sha(publicRaw)!==publicPin)throw Error();
  const all=JSON.parse(secretRaw),published=JSON.parse(publicRaw);
  if(Object.keys(all).sort().join(",")!==Object.keys(shards).sort().join(",")||
     published.selected_private_sha256!==secretPin||
     Object.keys(published.addresses).sort().join(",")!==Object.keys(shards).sort().join(","))throw Error();
  for(const [name,shard] of Object.entries(shards)){
    const hex=all[name];
    if(typeof hex!=="string"||!/^[0-9a-f]{64}$/.test(hex))throw Error();
    const address=Account.newFromKeypair(KeyPair.newFromBytes(Buffer.from(hex,"hex"))).address;
    if(computer.getShardOfAddress(address)!==shard||
       published.addresses[name]?.address!==address.toBech32()||
       published.addresses[name]?.shard!==shard)throw Error();
  }
  const keys={};
  for(const name of process.argv.slice(2)){
    if(!Object.hasOwn(shards,name)||Object.hasOwn(keys,name))throw Error();
    keys[name]=all[name];
  }
  if(Object.keys(keys).length===0)throw Error();
  process.stdout.write(JSON.stringify(keys)+"\n");
} catch {process.exit(1);}
