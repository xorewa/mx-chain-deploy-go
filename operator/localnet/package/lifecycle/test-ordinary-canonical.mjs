import assert from "node:assert/strict";
import test from "node:test";
import { createOrdinaryObserverReader, observeOrdinaryCanonical } from "./ordinary-canonical.mjs";

const META=4294967295;
const H=n=>n.repeat(64);

// Synthetic public DTOs matching the pinned native response schema only.
// No transactions, services, real chain state or proof/authority fixtures.
function fixture(destinationShard=1) {
  const identity={hash:H("a"),terminalBlockHash:H("d"),nonce:3,sourceShard:0,destinationShard};
  const logs={address:"synthetic",events:[{address:"synthetic",identifier:"ordinary",topics:[],data:""}]};
  const common={hash:identity.hash,nonce:3,type:"normal",sourceShard:0,destinationShard,miniblockHash:H("b"),sender:"synthetic-source",receiver:"synthetic-destination",value:"0",logs};
  const miniblock=status=>({hash:H("b"),sourceShard:0,destinationShard,transactions:[{...common,status}]});
  const source={...common,status:"success",blockHash:H("c"),blockNonce:10,
    NotarizedAtSourceInMetaHash:H("e"),notarizedAtSourceInMetaNonce:12};
  const target={...common,status:"success",blockHash:H("d"),blockNonce:15,
    notarizedAtDestinationInMetaHash:H("f"),notarizedAtDestinationInMetaNonce:16};
  const block=(shard,hash,nonce)=>({shard,hash,nonce,status:"on-chain",miniBlocks:[miniblock(shard===0?"pending":"success")]});
  const blocks=new Map([
    ["0/10",block(0,H("c"),10)],
    [`${destinationShard}/15`,block(destinationShard,H("d"),15)],
    [`${META}/12`,{...block(META,H("e"),12),notarizedBlocks:[{shard:0,hash:H("c"),nonce:10}]}],
    [`${META}/16`,{...block(META,H("f"),16),notarizedBlocks:[{shard:destinationShard,hash:H("d"),nonce:15}]}],
  ]);
  const requests=[];
  const read=async (shard,kind,key)=>{
    requests.push([shard,kind,key]);
    if(kind==="transaction"&&key===identity.hash) return shard===0?source:target;
    if(kind==="block") return blocks.get(`${shard}/${key}`);
    if(kind==="status") return {erd_highest_final_nonce:20};
  };
  return {identity,source,target,blocks,read,requests};
}
test("binds ordinary terminal block to independently final source and destination observations", async ()=>{
  const f=fixture();
  const r=await observeOrdinaryCanonical(f.read,f.identity,async()=>{});
  assert.equal(r.terminalBlockHash,H("d"));
  assert.deepEqual([r.source.observer,r.destination.observer],["observer0","observer1"]);
  assert.deepEqual([r.source.metaHash,r.destination.metaHash],[H("e"),H("f")]);
  assert.equal(r.source.miniblockHash,r.destination.miniblockHash);
  assert.deepEqual([r.source.execution.blockStatus,r.destination.execution.blockStatus],["pending","success"]);
  assert.deepEqual(r.destination.execution.logs,f.target.logs);
  assert(f.requests.some(x=>x[0]===META&&x[1]==="block"));
});
test("metachain destination is independently observed without a fabricated shard notarization", async ()=>{
  const f=fixture(META);
  const r=await observeOrdinaryCanonical(f.read,f.identity,async()=>{});
  assert.equal(r.destination.observer,"observer3");
  assert.equal(r.destination.metaHash,r.destination.blockHash);
});
test("waits read-only for final nonce without another submission", async ()=>{
  const f=fixture(); let first=true, pauses=0;
  const read=async(shard,kind,key)=>{
    if(shard===0&&kind==="status"&&first){first=false;return {erd_highest_final_nonce:9};}
    return f.read(shard,kind,key);
  };
  assert.equal((await observeOrdinaryCanonical(read,f.identity,async()=>{pauses++})).source.highestFinalNonce,20);
  assert.equal(pauses,1);
});
test("rejects inconsistent synthetic terminal and notarization evidence", async ()=>{
  const f=fixture();
  await assert.rejects(observeOrdinaryCanonical(f.read,{...f.identity,terminalBlockHash:H("9")},async()=>{}),
    /terminal result block/);
  const g=fixture();
  g.blocks.get(`${META}/16`).notarizedBlocks=[];
  await assert.rejects(observeOrdinaryCanonical(g.read,g.identity,async()=>{}),/notarization does not bind/);
});
test("selects all four fixed sealed observation roles and reads typed DTOs through a synthetic transport",async()=>{
  const roles=[0,1,2,3].map(i=>({id:`observer${i}`,argv:["-destination-shard-as-observer",
    i===3?"metachain":String(i),"-rest-api-interface",`127.0.0.1:${10000+i}`]}));
  const calls=[];
  const read=createOrdinaryObserverReader({roles},async(url,options)=>{
    calls.push([url,options.method,options.redirect]);
    return {ok:true,json:async()=>({code:"successful",data:
      {transaction:{hash:H("a")},block:{nonce:4},metrics:{erd_highest_final_nonce:8}}})};
  });
  assert.deepEqual(await read(0,"transaction",H("a")),{hash:H("a")});
  assert.deepEqual(await read(1,"block",4),{nonce:4});
  assert.deepEqual(await read(META,"status"),{erd_highest_final_nonce:8});
  assert.deepEqual(calls,[
    [`http://127.0.0.1:10000/transaction/${H("a")}?withResults=true`,"GET","error"],
    ["http://127.0.0.1:10001/block/by-nonce/4?withTxs=true&withLogs=true","GET","error"],
    ["http://127.0.0.1:10003/node/status","GET","error"]]);
  const unavailable=createOrdinaryObserverReader({roles},async()=>{throw Error("synthetic transport unavailable")});
  assert.equal(await unavailable(2,"status"),undefined);
});

test("refuses mismatched synthetic native execution and canonical log status", async ()=>{
  const f=fixture();
  f.blocks.get("0/10").miniBlocks[0].transactions[0].status="not-executable-in-block";
  await assert.rejects(observeOrdinaryCanonical(f.read,f.identity,async()=>{}),/canonical block execution status differs/);
  const g=fixture();
  g.target.status="fail";
  await assert.rejects(observeOrdinaryCanonical(g.read,g.identity,async()=>{}),/native historical execution status differs/);
  const h=fixture();
  h.blocks.get("1/15").miniBlocks[0].transactions[0].logs={address:"synthetic",events:[]};
  await assert.rejects(observeOrdinaryCanonical(h.read,h.identity,async()=>{}),/canonical block logs differ/);
  const i=fixture();
  const failure={address:"synthetic",events:[{identifier:"signalError"}]};
  i.target.logs=failure;
  i.blocks.get("1/15").miniBlocks[0].transactions[0].logs=failure;
  await assert.rejects(observeOrdinaryCanonical(i.read,i.identity,async()=>{}),/canonical log reports execution failure/);
});
test("observed historical result and logs bind to their own canonical destination block",async()=>{
  const f=fixture();
  const result={hash:H("3"),originalTxHash:H("a"),prevTxHash:H("a"),nonce:4,
    sender:"synthetic-source",receiver:"synthetic-destination",logs:{address:"synthetic",events:[]}};
  f.target.smartContractResults=[result];
  const common={hash:result.hash,type:"unsigned",nonce:result.nonce,status:"success",sourceShard:1,destinationShard:0,
    miniblockHash:H("4"),originalTransactionHash:H("a"),previousTransactionHash:H("a"),
    sender:result.sender,receiver:result.receiver,logs:result.logs};
  const native={...common,blockHash:H("5"),blockNonce:17,
    notarizedAtDestinationInMetaHash:H("6"),notarizedAtDestinationInMetaNonce:18};
  f.blocks.set("0/17",{hash:H("5"),nonce:17,shard:0,status:"on-chain",miniBlocks:[
    {hash:H("4"),sourceShard:1,destinationShard:0,transactions:[{...common}]}]});
  f.blocks.set(`${META}/18`,{hash:H("6"),nonce:18,shard:META,status:"on-chain",notarizedBlocks:[
    {shard:0,hash:H("5"),nonce:17}]});
  const read=async(shard,kind,key)=>kind==="transaction"&&key===result.hash?(shard===0?native:undefined):f.read(shard,kind,key);
  const proof=await observeOrdinaryCanonical(read,f.identity,async()=>{});
  assert.deepEqual(proof.destination.execution.resultHashes,[result.hash]);
  assert.equal(proof.results[0].blockHash,H("5"));
  assert.deepEqual(proof.results[0].execution.logs,result.logs);
  // Synthetic missing-metadata branch, not a replay of unretained native SCR.
  delete native.notarizedAtDestinationInMetaHash;
  const observed=[]; let pauses=0;
  await assert.rejects(observeOrdinaryCanonical(read,f.identity,async()=>{pauses++},2,
    row=>observed.push(row)),/notarization hash unavailable/);
  assert.equal(pauses,1);
  const pending=observed.filter(row=>row.status==="PENDING");
  assert.equal(pending.length,2);
  assert.deepEqual(pending[0],{
    transactionHash:result.hash,leg:"destination",observer:"observer0",
    observerBlock:{shard:0,hash:H("5"),nonce:17,miniblockHash:H("4"),highestFinalNonce:20},
    history:{sourceShard:1,destinationShard:0,originalTransactionHash:H("a"),
      previousTransactionHash:H("a"),sourceMetaHash:null,sourceMetaNonce:null,
      destinationMetaHash:null,destinationMetaNonce:18},
    metadata:{hashField:"notarizedAtDestinationInMetaHash",nonceField:"notarizedAtDestinationInMetaNonce",
      hash:null,nonce:18},status:"PENDING",metachainBlock:null,matchCount:null});
  assert.deepEqual(pending[1],pending[0]);
  native.notarizedAtDestinationInMetaHash=H("6");
  native.status="not-executable-in-block";
  await assert.rejects(observeOrdinaryCanonical(read,f.identity,async()=>{}),/native historical execution status differs/);
  native.status="success";
  f.blocks.get("0/17").miniBlocks[0].transactions[0].previousTransactionHash=H("8");
  await assert.rejects(observeOrdinaryCanonical(read,f.identity,async()=>{}),/canonical result predecessor differs/);
});

test("native receipt membership is retained without classifying a refund",async()=>{
  const f=fixture();
  const receipt={txHash:f.identity.hash,sender:"synthetic",data:"ordinary-receipt",value:7};
  f.source.receipt=receipt;
  f.blocks.get("0/10").miniBlocks.push({receipts:[{...receipt}]});
  const proof=await observeOrdinaryCanonical(f.read,f.identity,async()=>{});
  assert.deepEqual(proof.source.execution.receipt,receipt);
  assert.equal("refund" in proof.source.execution,false);
  assert.deepEqual(proof.results,[]);
});

test("pending historical phase remains a read-only observation until success",async()=>{
  const f=fixture();let first=true,pauses=0;
  const read=async(shard,kind,key)=>{
    if(first&&shard===0&&kind==="transaction"){first=false;return {...f.source,status:"pending"};}
    return f.read(shard,kind,key);
  };
  const proof=await observeOrdinaryCanonical(read,f.identity,async()=>{pauses++});
  assert.equal(pauses,1);
  assert.equal(proof.source.execution.historyStatus,"success");
});

test("retains exact synthetic zero-match operands and preserves refusal",async()=>{
  const f=fixture();
  const meta=f.blocks.get(`${META}/12`);
  meta.notarizedBlocks=[{shard:2,nonce:10,hash:H("9")}];
  const observed=[];
  await assert.rejects(observeOrdinaryCanonical(f.read,f.identity,async()=>{},25,
    row=>observed.push(row)),/metachain notarization does not bind the observer block/);
  assert.deepEqual(observed,[{
    transactionHash:H("a"),leg:"source",observer:"observer0",
    observerBlock:{shard:0,hash:H("c"),nonce:10,miniblockHash:H("b"),highestFinalNonce:20},
    metadata:{hashField:"NotarizedAtSourceInMetaHash",nonceField:"notarizedAtSourceInMetaNonce",
      hash:H("e"),nonce:12},
    metachainBlock:{shard:META,hash:H("e"),nonce:12,highestFinalNonce:20,
      field:"notarizedBlocks",notarizedBlocks:[{shard:2,nonce:10,hash:H("9")}]},
    matchCount:0
  }]);
});

test("native receipt-backed intra-shard SCR requires independently finalized containing block",async()=>{
  const f=fixture(), shard=1, root=f.identity.hash;
  const result={hash:H("3"),originalTxHash:root,prevTxHash:root,nonce:4,
    sender:"synthetic-local-source",receiver:"synthetic-local-receiver"};
  f.target.smartContractResults=[result];
  const common={hash:result.hash,type:"unsigned",nonce:result.nonce,status:"success",sourceShard:shard,destinationShard:shard,
    miniblockHash:H("4"),originalTransactionHash:root,previousTransactionHash:root,
    sender:result.sender,receiver:result.receiver};
  const native={...common,blockHash:H("5"),blockNonce:17};
  const mb={hash:H("4"),type:"SmartContractResultBlock",sourceShard:shard,destinationShard:shard,
    isFromReceiptsStorage:true,transactions:[{...common}]};
  f.blocks.set("1/17",{hash:H("5"),nonce:17,shard,status:"on-chain",miniBlocks:[mb]});
  // Actual native history representation has no notarization fields for this
  // result class. Only the independently read exact containing header qualifies.
  for(let n=1;n<=20;n++) if(!f.blocks.has(`${META}/${n}`)) {
    f.blocks.set(`${META}/${n}`,{nonce:n,hash:H("7"),shard:META,status:"on-chain",notarizedBlocks:[]});
  }
  f.blocks.get(`${META}/19`).notarizedBlocks=[{shard,hash:H("5"),nonce:17}];
  const read=async(s,kind,key)=>kind==="transaction"&&key===result.hash?(s===shard?native:undefined):f.read(s,kind,key);
  const observations=[];
  const proof=await observeOrdinaryCanonical(read,f.identity,async()=>{},2,row=>observations.push(row));
  assert.equal(proof.results[0].blockHash,H("5"));
  assert.equal(proof.results[0].metaNonce,19);
  assert.equal(proof.results[0].execution.isFromReceiptsStorage,true);
  const receipt=observations.find(row=>row.receiptBacked);
  assert.equal(receipt.matchCount,1);
  assert.equal(receipt.metachainBlock.nonce,19);
  assert.deepEqual(receipt.metadata,{hashField:"notarizedAtDestinationInMetaHash",nonceField:"notarizedAtDestinationInMetaNonce",hash:null,nonce:null});
  // A merely final shard block, or an unrelated metachain reference, never qualifies.
  f.blocks.get(`${META}/19`).notarizedBlocks=[{shard,hash:H("8"),nonce:17}];
  const failed=[];
  await assert.rejects(observeOrdinaryCanonical(read,f.identity,async()=>{},2,row=>failed.push(row)),/receipt block unavailable/);
  const pending=failed.find(row=>row.status==="PENDING");
  assert.equal(pending.receiptMetaSearch.scanned.length,20);
  assert.deepEqual(pending.receiptMetaSearch.scanned.find(row=>row.nonce===19).shardHeaders,[{nonce:17,hash:H("8")}]);
  f.blocks.get(`${META}/19`).notarizedBlocks=[{shard,hash:H("5"),nonce:17}];
  // Native route class and missing fields must both agree; no fallback for a regular SCR.
  mb.isFromReceiptsStorage=false;
  await assert.rejects(observeOrdinaryCanonical(read,f.identity,async()=>{},1),/notarization hash unavailable/);
  mb.isFromReceiptsStorage=true;
  native.notarizedAtDestinationInMetaNonce=19;
  await assert.rejects(observeOrdinaryCanonical(read,f.identity,async()=>{},1),/notarization hash unavailable/);
});

test("attempt-11 receipt SCR coordinates use native parent result and canonical execution, not historical status",async()=>{
  // Exact public attempt-11 coordinates and historical status, from health.stdout.
  // The original run stopped before it recorded the content DTOs: the addresses,
  // nonce of the SCR, data, logs and canonical row status below are synthetic.
  const root="62d7af4fb783251920b09e8741d30303007dce9c1b005cef2a3f8edc8e02890a";
  const scr="05545136f62dbe6ba99bcc3c6c9e1d321c7d701ccc629b418f4db0810103cda4";
  const srcHash="48e7816109f49ac2819ae204f2dc7cc5a01be8923d6348a4a66cd7cb2ccda4b3";
  const dstHash="2c5de8bbd8b50ceb1de86d2a4dece42d52f343f253bcf2493e07dcb5e721c4c8";
  const srcMeta="3981352a73bdaaa819f5bb065dc63299c4b6924e7810da9f8b53ec3e229527f2";
  const dstMeta="4540bfb40a5dd82e4e4e1994b0b18e709902dadd4e4cf8fb8f0bbbf4cce92a6e";
  const rootMini="46cf80e7df0cc83525581f758f2d5093f9f403adbdcf376cb9ed40d003525198";
  const scrMini="b9a34c4425c687c54ca874357b76a50ba878d270c1ec780c5bfea471c5f968df";
  function scenario(){
    const logs={address:"inert",events:[{identifier:"ordinary",data:""}]};
    const result={hash:scr,originalTxHash:root,prevTxHash:root,nonce:4,sender:"inert",receiver:"other",data:"ordinary",logs};
    const parent={hash:root,nonce:3,type:"normal",sourceShard:1,destinationShard:2,miniblockHash:rootMini,
      sender:"inert",receiver:"other",status:"success"};
    const source={...parent,blockHash:srcHash,blockNonce:39,NotarizedAtSourceInMetaHash:srcMeta,
      notarizedAtSourceInMetaNonce:41,smartContractResults:[result]};
    const destination={...parent,blockHash:dstHash,blockNonce:42,notarizedAtDestinationInMetaHash:dstMeta,
      notarizedAtDestinationInMetaNonce:43};
    const row={hash:scr,nonce:4,type:"unsigned",status:"success",sourceShard:1,destinationShard:1,miniblockHash:scrMini,
      sender:result.sender,receiver:result.receiver,data:Buffer.from(result.data).toString("base64"),
      originalTransactionHash:root,previousTransactionHash:root,logs:structuredClone(logs)};
    const {logs:omitted,...withoutLogs}=row;
    const history={...withoutLogs,status:"not-executable-in-block",blockHash:srcHash,blockNonce:39};
    const receipt={hash:scrMini,type:"SmartContractResultBlock",sourceShard:1,destinationShard:1,
      isFromReceiptsStorage:true,transactions:[row]};
    const mb=status=>({hash:rootMini,sourceShard:1,destinationShard:2,transactions:[{...parent,status}]});
    const src={shard:1,nonce:39,hash:srcHash,status:"on-chain",miniBlocks:[mb("pending"),receipt]};
    const dst={shard:2,nonce:42,hash:dstHash,status:"on-chain",miniBlocks:[mb("success")]};
    const meta=(nonce,hash,shard,blockHash,blockNonce)=>({shard:META,nonce,hash,status:"on-chain",
      notarizedBlocks:[{shard,hash:blockHash,nonce:blockNonce}]});
    const m41=meta(41,srcMeta,1,srcHash,39),m43=meta(43,dstMeta,2,dstHash,42);
    const blocks=new Map([["1/39",src],["2/42",dst],[`${META}/41`,m41],[`${META}/43`,m43]]);
    const final={1:43,2:43,[META]:44};
    const read=async(s,k,key)=>{
      if(k==="status")return {erd_highest_final_nonce:final[s]};
      if(k==="block")return blocks.get(`${s}/${key}`);
      if(key===root)return s===1?source:s===2?destination:undefined;
      if(key===scr&&s===1)return history;
    };
    return {run:()=>observeOrdinaryCanonical(read,{hash:root,nonce:3,sourceShard:1,destinationShard:2,
      terminalBlockHash:dstHash},async()=>{},1),source,destination,row,history,result,receipt,m41,final,src};
  }
  const f=scenario();
  const proof=await f.run();
  assert.equal(proof.results[0].execution.historyStatus,"not-executable-in-block");
  assert.equal(proof.results[0].execution.blockStatus,"success");
  assert.equal(proof.results[0].execution.inheritedCondition.retainedExample,scr);
  assert.equal(proof.results[0].execution.inheritedCondition.parentHash,root);
  assert.equal(proof.results[0].blockHash,srcHash);
  assert.equal(proof.results[0].metaHash,srcMeta);
  assert.deepEqual(proof.results[0].execution.logs,f.result.logs);
  for(const [change,message] of [
    [x=>x.receipt.isFromReceiptsStorage=false,/notarization hash unavailable/],
    [x=>x.receipt.transactions=[],/exact observed transaction\/miniblock binding missing/],
    [x=>x.final[1]=38,/block not yet final/],
    [x=>x.m41.notarizedBlocks=[],/metachain notarization does not bind/],
    [x=>x.source.status="fail",/native historical execution status differs/],
    [x=>x.source.smartContractResults.push(x.result),/receipt parent result membership differs/],
    [x=>delete x.source.smartContractResults,/canonical parent receipt missing from historical result list/],
    [x=>x.row.status="not-executable-in-block",/canonical block execution status differs/],
    [x=>delete x.result.logs,/receipt parent result logs differ/],
    [x=>delete x.row.logs,/receipt parent result logs differ/],
    [x=>delete x.result.data,/receipt parent result data differs/],
    [x=>x.history.logs={address:"other",events:[]},/canonical block logs differ/],
    [x=>x.history.status="fail",/native historical execution status differs/],
  ]){
    const g=scenario();change(g);await assert.rejects(g.run(),message);
  }
});
