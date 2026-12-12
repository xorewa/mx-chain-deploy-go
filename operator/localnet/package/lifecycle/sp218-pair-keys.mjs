// Invoked only by the admitted pair supervisor. stdout is its private pipe,
// never an evidence stream. Generate once, sign in both independent worlds.
import {readlinkSync} from "node:fs";
import {Account, AddressComputer, KeyPair} from "@multiversx/sdk-core";
if(!readlinkSync("/proc/self/fd/1").startsWith("pipe:["))process.exit(1);
const shards={issuer:0,same:0,remote1:1,remote2:2};
const computer=new AddressComputer(3);
const keys={};
for(const name of process.argv.slice(2)){
  if(!Object.hasOwn(shards,name)||Object.hasOwn(keys,name))process.exit(1);
  for(let i=0;i<128;i++){
    const pair=KeyPair.generate();
    if(computer.getShardOfAddress(Account.newFromKeypair(pair).address)===shards[name]){
      keys[name]=pair.getSecretKey().hex();
      break;
    }
  }
  if(!keys[name])process.exit(1);
}
process.stdout.write(JSON.stringify(keys)+"\n");
