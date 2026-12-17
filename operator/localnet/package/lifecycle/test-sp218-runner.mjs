import test from "node:test";
import assert from "node:assert/strict";
import {checkFresh,checkFunding,selectedSetupPrestate,checkFeatureActivation,checkDisabledSetupWindow,featureFinalNonce,checkCheckpoint,runSteps,approveFinalizedV3Start,corruptGuardianSignature,observeNativeReassignment,selectedFundingSources} from "./sp218-runner-core.mjs";
test("disabled U refuses a setup window at every finalized shard before ordinary submission",()=>{
  const h="a".repeat(64),config={arm:"candidate",epoch:2,round:40,enforcement:1000000};
  const points=[0,1,2,4294967295].map(shard=>({shard,
    status:{erd_shard_id:shard,erd_highest_final_nonce:10},
    block:{shard,nonce:10,epoch:2,round:40,status:"on-chain",hash:h,stateRootHash:h}}));
  assert.doesNotThrow(()=>checkDisabledSetupWindow(config,points));
  for(const shard of [0,1,2,4294967295]){
    const crossed=points.map(point=>point.shard===shard?{...point,block:{...point.block,epoch:1000000}}:point);
    assert.throws(()=>checkDisabledSetupWindow(config,crossed),/disabled/);
  }
  assert.throws(()=>checkDisabledSetupWindow({...config,enforcement:2},points));
  assert.throws(()=>checkDisabledSetupWindow(config,points.slice(1)));
});
test("feature activation waits for the first final block and refuses malformed status",()=>{
  assert.equal(featureFinalNonce({erd_shard_id:0,erd_highest_final_nonce:0},0),null);
  assert.equal(featureFinalNonce({erd_shard_id:0,erd_highest_final_nonce:5},0),5);
  for(const bad of [null,{erd_shard_id:1,erd_highest_final_nonce:5},
    {erd_shard_id:0,erd_highest_final_nonce:-1},{erd_shard_id:0,erd_highest_final_nonce:"5"}])
    assert.throws(()=>featureFinalNonce(bad,0));
});
test("U feature activation requires every final shard coordinate after native epoch and round",()=>{
  const config={arm:"candidate",epoch:2,round:40,enforcement:2};
  const shards=[0,1,2,4294967295],h="a".repeat(64);
  const points=shards.map(shard=>({shard,status:{erd_shard_id:shard,erd_highest_final_nonce:10},
    block:{shard,nonce:10,round:40,epoch:2,status:"on-chain",hash:h,stateRootHash:h}}));
  assert.equal(checkFeatureActivation("enabled",config,points),true);
  assert.equal(checkFeatureActivation("enabled",config,points.map((p,i)=>i===2?{...p,block:{...p.block,round:39}}:p)),false);
  assert.equal(checkFeatureActivation("disabled",{...config,enforcement:1000000},points),true);
  assert.throws(()=>checkFeatureActivation("disabled",{...config,enforcement:1000000},
    points.map(p=>({...p,block:{...p.block,epoch:1000000}}))),/disabled/);
  for(const bad of [points.slice(1),points.map((p,i)=>i===0?{...p,status:{...p.status,erd_highest_final_nonce:9}}:p),
    points.map((p,i)=>i===1?{...p,block:{...p.block,status:"pending"}}:p),
    points.map((p,i)=>i===3?{...p,block:{...p.block,stateRootHash:"bad"}}:p)])
    assert.throws(()=>checkFeatureActivation("enabled",config,bad));
  assert.throws(()=>checkFeatureActivation("enabled",{...config,enforcement:1000000},points));
});
test("selected donors cover every wallet reserve and their own funding fees",()=>{
  const source=[{address:"a",balance:"1000"},{address:"b",balance:"300"},{address:"c",balance:"150"}];
  const shardOf=x=>({a:0,b:1,c:2})[x];
  const wallets=[{shard:0},{shard:0},{shard:1},{shard:2}];
  assert.deepEqual(selectedFundingSources(source,shardOf,wallets,100n,10n),{0:"a",1:"b",2:"c"});
  assert.throws(()=>selectedFundingSources(source.map((x,i)=>i===2?{...x,balance:"100"}:x),shardOf,wallets,100n,10n),/cannot pay/);
  assert.throws(()=>selectedFundingSources(source.map((x,i)=>i===0?{...x,balance:"219"}:x),shardOf,wallets,100n,10n),/cannot pay/);
  assert.throws(()=>selectedFundingSources(source,()=>0,wallets,100n,10n),/shard/);
});
const genesis=[{address:"owner",stakingvalue:"10"}],nodes={initialNodes:[{address:"reward",pubkey:"public"}]},
  direct=[{address:"owner",total:"10"}],delegated=[{delegatorAddress:"delegator",total:"5"}],rewards=[{pubkey:"public",address:"actual-reward"}];
test("fresh wallet eligibility requires all actual staking/owner sources",()=>{
  assert.doesNotThrow(()=>checkFresh(["new"],genesis,nodes,direct,delegated,rewards));
  for(const selected of [["owner"],["reward"],["actual-reward"],["delegator"],["new","new"],[]])
    assert.throws(()=>checkFresh(selected,genesis,nodes,direct,delegated,rewards));
  for(const d of [undefined,[],[{address:"owner",total:"0"}],[{}]])
    assert.throws(()=>checkFresh(["new"],genesis,nodes,d,delegated,rewards));
  assert.throws(()=>checkFresh(["new"],genesis,{initialNodes:[]},direct,delegated,rewards));
  assert.throws(()=>checkFresh(["new"],genesis,nodes,direct,null,rewards));
  assert.throws(()=>checkFresh(["new"],genesis,nodes,direct,delegated,[]));
});
test("funding requires canonical same-shard transfer and final exact fresh balance",()=>{
  const row={history:{status:"success",sender:"owner",receiver:"new",sourceShard:0,destinationShard:0,value:"10",hash:"h",blockHash:"b",blockNonce:2},
    process_status:{status:"success"},canonical_legs:[{history:{hash:"h"},block:{hash:"b"}}]};
  const before={observed:{block:{nonce:1}},projection:{balance:"0",nonce:0}},after={observed:{block:{nonce:2}},projection:{balance:"10",nonce:0}};
  const check=(r=row,b=before,a=after)=>checkFunding(r,b,a,10n,0,"owner","new");
  assert.doesNotThrow(()=>check());
  for(const [k,v] of [["sender","other"],["receiver","other"],["value","11"],["destinationShard",1],["status","fail"]])
    assert.throws(()=>check({...row,history:{...row.history,[k]:v}}));
  assert.throws(()=>check({...row,canonical_legs:[]}));
  assert.throws(()=>check(row,{...before,projection:{balance:"1",nonce:0}}));
  assert.throws(()=>check(row,before,{...after,projection:{balance:"9",nonce:0}}));
  assert.throws(()=>check(row,before,{...after,observed:{block:{nonce:1}}}));
});
test("setup receipt binds the issuer's post-registration nonce and balance before funding",()=>{
  const row={history:{status:"success",sender:"owner",receiver:"issuer",sourceShard:0,destinationShard:0,
      value:"10",hash:"h",blockHash:"b",blockNonce:9},process_status:{status:"success"},
    canonical_legs:[{history:{hash:"h"},block:{hash:"b"}}]};
  const before={observed:{block:{nonce:8}},projection:{nonce:3,balance:"7"}};
  const after={observed:{block:{nonce:9}},projection:{nonce:3,balance:"17"}};
  const receipt={nonce:3,balance:"7"};
  assert.doesNotThrow(()=>checkFunding(row,before,after,10n,0,"owner","issuer",receipt));
  assert.throws(()=>checkFunding(row,before,after,10n,0,"owner","issuer",{...receipt,nonce:2}),/prestate/);
  assert.throws(()=>checkFunding(row,before,after,10n,0,"owner","issuer",{...receipt,balance:"8"}),/prestate/);
  assert.throws(()=>checkFunding(row,before,after,10n,0,"owner","issuer"),/prestate/);
  assert.throws(()=>checkFunding(row,before,{...after,projection:{nonce:4,balance:"17"}},10n,0,"owner","issuer",receipt));
});
test("marked setup receipt binds B, B3/CAS holder, source manifest and every ordinary account",()=>{
  const hash="a".repeat(64),other="b".repeat(64),segment={name:"guardian-transfer",wallets:["issuer","same"]};
  const receipt={schema:"sp218-native-setup-receipt-v1",manifest_sha256:hash,segment:segment.name,
    holder:"same",b_registration_hash:other,holder_decision_hash:other,
    issuer_nonce_before:0,setup_steps:[
      {id:"01B",signer:"issuer",nonce:0,hash:other},
      {id:"01C",signer:"issuer",nonce:1,hash:other},
      {id:"01D",signer:"issuer",nonce:2,hash:other}],
    native_profile:{holder:"same",marked:true,control_epoch:0,root_hash:other},
    ordinary_token_state_sha256:other,
    ordinary_accounts:{issuer:{nonce:3,balance:"7"},same:{nonce:0,balance:"0"}}};
  assert.deepEqual(selectedSetupPrestate({sp218_account_mode:"marked"},segment,hash,receipt),receipt.ordinary_accounts);
  const afterOrdinaryA={...receipt,issuer_nonce_before:4,
    setup_steps:receipt.setup_steps.map((step,i)=>({...step,nonce:4+i})),
    ordinary_accounts:{...receipt.ordinary_accounts,issuer:{nonce:7,balance:"7"}}};
  assert.deepEqual(selectedSetupPrestate({sp218_account_mode:"marked"},segment,hash,afterOrdinaryA),afterOrdinaryA.ordinary_accounts);
  for(const bad of [null,{...receipt,manifest_sha256:other},{...receipt,holder:"issuer"},
      {...receipt,native_profile:{...receipt.native_profile,marked:false}},
      {...receipt,ordinary_accounts:{issuer:{nonce:3,balance:"7"}}},
      {...receipt,ordinary_accounts:{...receipt.ordinary_accounts,issuer:{nonce:2,balance:"7"}}},
      {...receipt,setup_steps:receipt.setup_steps.slice(0,2)},
      {...receipt,setup_steps:receipt.setup_steps.map((s,i)=>i===2?{...s,nonce:0}:s)},
      {...receipt,setup_steps:receipt.setup_steps.map((s,i)=>i===2?{...s,hash:hash}:s),b_registration_hash:other}])
    assert.throws(()=>selectedSetupPrestate({sp218_account_mode:"marked"},segment,hash,bad));
  assert.deepEqual(selectedSetupPrestate({sp218_account_mode:"unmarked"},segment,hash,null),{});
  assert.throws(()=>selectedSetupPrestate({sp218_account_mode:"unmarked"},segment,hash,receipt));
  const issuerOnly={name:"ac-supply",wallets:["issuer"]};
  assert.deepEqual(selectedSetupPrestate({sp218_account_mode:"marked"},issuerOnly,hash,
    {...receipt,segment:issuerOnly.name,holder:"issuer",native_profile:{...receipt.native_profile,holder:"issuer"},
      ordinary_accounts:{issuer:{nonce:3,balance:"7"}}}),{issuer:{nonce:3,balance:"7"}});
});
test("selected unmarked U setup binds native B registration and issuer nonce without a holder decision",()=>{
  const hash="a".repeat(64),b="b".repeat(64),c="c".repeat(64);
  const segment={name:"ac-supply",wallets:["issuer","remote1"]};
  const manifest={schema:"f3-sealed-localnet-manifest-v1",sp218_account_mode:"unmarked",sp218_feature_mode:"enabled"};
  const receipt={schema:"sp218-native-unmarked-setup-receipt-v1",manifest_sha256:hash,
    segment:segment.name,b_registration_hash:b,ordinary_token_state_sha256:c,
    issuer_nonce_before:2,setup_steps:[
      {id:"01B",signer:"issuer",nonce:2,hash:c},
      {id:"01C",signer:"issuer",nonce:3,hash:c},
      {id:"01D",signer:"issuer",nonce:4,hash:b}],
    ordinary_accounts:{issuer:{nonce:5,balance:"7"},remote1:{nonce:0,balance:"0"}}};
  assert.deepEqual(selectedSetupPrestate(manifest,segment,hash,receipt),receipt.ordinary_accounts);
  for(const bad of [null,{...receipt,manifest_sha256:b},{...receipt,segment:"other"},
      {...receipt,b_registration_hash:c},{...receipt,ordinary_token_state_sha256:null},
      {...receipt,ordinary_accounts:{issuer:{nonce:5,balance:"7"}}},
      {...receipt,ordinary_accounts:{...receipt.ordinary_accounts,issuer:{nonce:4,balance:"7"}}},
      {...receipt,setup_steps:receipt.setup_steps.slice(1)},
      {...receipt,setup_steps:receipt.setup_steps.map((s,i)=>i===2?{...s,nonce:6}:s)},
      {...receipt,holder_decision_hash:c},{...receipt,native_profile:{marked:true}}])
    assert.throws(()=>selectedSetupPrestate(manifest,segment,hash,bad));
  assert.throws(()=>selectedSetupPrestate({...manifest,sp218_feature_mode:"disabled"},segment,hash,receipt));
  assert.deepEqual(selectedSetupPrestate({sp218_account_mode:"unmarked"},segment,hash,null),{});
});
test("unmarked upstream arm binds ordinary-only nonce setup without native B credit",()=>{
  const hash="a".repeat(64),tx="b".repeat(64),state="c".repeat(64);
  const segment={name:"ac-supply",wallets:["issuer"]};
  const manifest={schema:"sp218-upstream-reference-v1",sp218_account_mode:"unmarked",sp218_feature_mode:"enabled"};
  const receipt={schema:"sp218-reference-ordinary-prestate-receipt-v1",manifest_sha256:hash,
    segment:segment.name,ordinary_token_state_sha256:state,issuer_nonce_before:0,
    setup_steps:[{id:"ordinary-1",signer:"issuer",nonce:0,hash:tx},
      {id:"ordinary-2",signer:"issuer",nonce:1,hash:tx},
      {id:"ordinary-3",signer:"issuer",nonce:2,hash:tx}],
    ordinary_accounts:{issuer:{nonce:3,balance:"7"}}};
  assert.deepEqual(selectedSetupPrestate(manifest,segment,hash,receipt),receipt.ordinary_accounts);
  for(const bad of [null,{...receipt,b_registration_hash:tx},
      {...receipt,ordinary_accounts:{issuer:{nonce:2,balance:"7"}}},
      {...receipt,setup_steps:[{...receipt.setup_steps[0],nonce:2},receipt.setup_steps[1]]},
      {...receipt,ordinary_token_state_sha256:null}])
    assert.throws(()=>selectedSetupPrestate(manifest,segment,hash,bad));
  assert.throws(()=>selectedSetupPrestate({...manifest,schema:"f3-sealed-localnet-manifest-v1"},segment,hash,receipt));
});
test("disabled U candidate uses fresh ordinary genesis and refuses all setup credit",()=>{
  const hash="a".repeat(64), stepHash="b".repeat(64);
  const segment={name:"ac-supply",wallets:["issuer","same"]};
  const manifest={schema:"f3-sealed-localnet-manifest-v1",sp218_account_mode:"unmarked",sp218_feature_mode:"disabled"};
  const receipt={schema:"sp218-disabled-ordinary-prestate-receipt-v1",manifest_sha256:hash,
    segment:segment.name,ordinary_token_state_sha256:stepHash,
    issuer_nonce_before:0,setup_steps:[1,2,3].map((n,i)=>({id:`ordinary-${n}`,signer:"issuer",nonce:i,hash:stepHash})),
    ordinary_accounts:{issuer:{nonce:3,balance:"7"},same:{nonce:0,balance:"0"}}};
  assert.deepEqual(selectedSetupPrestate(manifest,segment,hash,null),{});
  for(const bad of [receipt,{...receipt,b_registration_hash:stepHash},
    {...receipt,schema:"sp218-native-unmarked-setup-receipt-v1"},
    {...receipt,setup_steps:receipt.setup_steps.map((s,i)=>i===2?{...s,id:"01D"}:s)}])
    assert.throws(()=>selectedSetupPrestate(manifest,segment,hash,bad));
  assert.throws(()=>selectedSetupPrestate({...manifest,sp218_feature_mode:"enabled"},segment,hash,null));
});
test("restart stays inside one segment and retains every earlier transaction",async()=>{
  const seen=[],steps=[{id:"a",kind:"transaction"},{id:"before_restart",kind:"checkpoint",reads:[]},
    {id:"restart",kind:"restart"},{id:"after_restart",kind:"checkpoint",reads:[]},{id:"b",kind:"transaction"}];
  const adapter={rowBudget(){},transaction:async s=>({tx:s.id}),read:async()=>({value:["state"]}),
    restart:async()=>({status:"PASS"}),retained:async r=>{seen.push(r.tx);return r;},emit:r=>seen.push(r.id)};
  await runSteps({steps},adapter);
  assert.deepEqual(seen,["a","before_restart","restart","a","after_restart","b"]);
  await assert.rejects(runSteps({steps:[steps[2]]},adapter),/checkpoint/);
  await assert.rejects(runSteps({steps:[steps[3]]},adapter),/checkpoint/);
  await assert.rejects(runSteps({steps}, {...adapter,rowBudget(){throw Error("cap");}}),/cap/);
  let read=0;
  await assert.rejects(runSteps({steps},{...adapter,read:async()=>({value:[++read]})}),/differs/);
  await assert.rejects(runSteps({steps},{...adapter,restart:async()=>{throw Error("restart refused");}}),/restart refused/);
  await assert.rejects(runSteps({steps},{...adapter,retained:async()=>{throw Error("history missing");}}),/history missing/);
  assert.throws(()=>checkCheckpoint(["a"],["b"]));
});
test("mode and reassignment steps preserve the paired checkpoint and retained history",async()=>{
  const seen=[];
  const steps=[{id:"selected-config",kind:"role-mode"},{id:"A",kind:"transaction"},
    {id:"before_reassignment",kind:"checkpoint",reads:[]},
    {id:"reassignment",kind:"reassignment"},
    {id:"after_reassignment",kind:"checkpoint",reads:[]}];
  const adapter={rowBudget(){},roleMode:async s=>({role:s.id}),transaction:async()=>({tx:"A"}),
    read:async()=>({value:["retained"]}),reassignment:async()=>({status:"OBSERVED"}),
    retained:async r=>{seen.push("retained:"+r.tx);return r;},emit:r=>seen.push(r.id)};
  await runSteps({steps},adapter);
  assert.deepEqual(seen,["selected-config","A","before_reassignment","reassignment",
    "retained:A","after_reassignment"]);
  await assert.rejects(runSteps({steps:[steps[3]]},adapter),/checkpoint/);
  await assert.rejects(runSteps({steps},{...adapter,reassignment:async()=>{throw Error("unobserved");}}),/unobserved/);
});
test("prepool refusal is observed without invented history or retained replay",async()=>{
  const seen=[];
  const steps=[{id:"gas-refusal",kind:"submission-refusal"},
    {id:"before_constraints",kind:"checkpoint",reads:[]},
    {id:"rollback",kind:"checkpoint",reads:[]}];
  const adapter={rowBudget(){},submissionRefusal:async()=>({submission_error:{message:"low gas"}}),
    read:async()=>({value:["unchanged"]}),retained:async()=>{throw Error("invented history");},
    emit:r=>seen.push(r.id)};
  await runSteps({steps},adapter);
  assert.deepEqual(seen,["gas-refusal","before_constraints","rollback"]);
  await assert.rejects(runSteps({steps},{...adapter,submissionRefusal:async()=>{throw Error("hash accepted");}}),/hash accepted/);
});
test("paired release stops before a second signed original",async()=>{
  const submitted=[],released=[];
  const steps=[{id:"A",kind:"transaction"},{id:"C",kind:"transaction"}];
  const adapter={rowBudget(){},transaction:async step=>{submitted.push(step.id);return {id:step.id};},
    emit:row=>row.id,afterStep:async(step,digest)=>{
      released.push([step.id,digest]);
      if(step.id==="A")throw Error("paired step differs");
    }};
  await assert.rejects(runSteps({steps},adapter),/paired step differs/);
  assert.deepEqual(submitted,["A"]);
  assert.deepEqual(released,[["A","A"]]);
});
test("guardian signature mutation changes one byte and refuses absent signatures",()=>{
  const valid=Buffer.alloc(64,7), invalid=corruptGuardianSignature(valid);
  assert.equal(invalid.length,valid.length);
  assert.equal(invalid[0],valid[0]^1);
  assert.deepEqual(invalid.subarray(1),valid.subarray(1));
  assert.equal(valid[0],7);
  assert.throws(()=>corruptGuardianSignature(Buffer.alloc(0)),/guardian signature/);
});
test("reassignment observer needs changed identity placement and later final agreement",async()=>{
  const key="ab".repeat(96),hash="a".repeat(64),root="b".repeat(64);
  const metric=(shard,epoch,nonce)=>({erd_node_type:"validator",erd_is_syncing:0,
    erd_public_key_block_sign:key,erd_epoch_number:epoch,erd_shard_id:shard,
    erd_current_round:nonce+2,erd_nonce:nonce,erd_highest_final_nonce:nonce-1});
  let round=0;
  const status=async()=>{round++;return {validator2:round===1?metric(0,3,10):metric(1,4,round>2?14:12),
    observer1:{erd_shard_id:1,erd_is_syncing:0,erd_highest_final_nonce:13}};};
  const block=async()=>({shard:1,nonce:13,round:15,hash,stateRootHash:root});
  const found=await observeNativeReassignment(status,block,async()=>{},()=>10000,2,["validator2"]);
  assert.equal(found.reconciled[0].role,"validator2");
  assert.deepEqual(found.reconciled[0].validator_block,found.reconciled[0].observer_block);
  await assert.rejects(observeNativeReassignment(async()=>({validator2:metric(0,3,10)}),block,
    async()=>{},()=>0,2,["validator2"]),/reassignment/);
});
import {collectOrdinaryRaw} from "./sp218-canonical.mjs";
test("same-shard raw observer retains canonical receipt and refuses missing commitments",async()=>{
  const H=c=>c.repeat(64),M=4294967295;
  const identity={hash:H("a"),terminalBlockHash:H("b"),nonce:3,sourceShard:0,destinationShard:0};
  const history={hash:identity.hash,nonce:3,type:"normal",sourceShard:0,destinationShard:0,
    miniblockHash:H("c"),sender:"ordinary",receiver:"ordinary2",value:"0",status:"success",
    blockHash:H("b"),blockNonce:10,notarizedAtDestinationInMetaHash:H("d"),notarizedAtDestinationInMetaNonce:11};
  const block={hash:H("b"),nonce:10,shard:0,status:"on-chain",receiptsHash:H("e"),
    miniBlocks:[{hash:H("c"),sourceShard:0,destinationShard:0,transactions:[history]}]};
  const meta={hash:H("d"),nonce:11,shard:M,status:"on-chain",notarizedBlocks:[{shard:0,hash:H("b"),nonce:10}]};
  let execution=null, nativeHeader=null;
  const read=async(s,kind,key)=>kind==="status"?{erd_highest_final_nonce:12,erd_shard_id:s}:
    kind==="transaction"?history:kind==="native-header"?nativeHeader:s===M?meta:key===10?block:execution;
  let result=await collectOrdinaryRaw(read,identity,async()=>{},1);
  assert.equal(result.canonical_legs.length,1);
  assert.equal(result.canonical_legs[0].block.receiptsHash,H("e"));
  delete block.receiptsHash;
  execution={hash:H("f"),nonce:11,shard:0,status:"on-chain",executionResults:[{headerHash:H("b"),headerNonce:10,receiptsHash:H("e")}]};
  result=await collectOrdinaryRaw(read,identity,async()=>{},1);
  assert.equal(result.canonical_legs[0].execution_block,execution);
  const B=c=>Buffer.from(H(c),"hex").toString("base64");
  Object.assign(block,{round:10,epoch:2});
  Object.assign(execution,{round:11,epoch:2,prevBlockHash:block.hash});
  execution.executionResults=[{headerHash:block.hash,headerNonce:10,headerRound:10,headerEpoch:2,rootHash:H("a")}];
  nativeHeader={nonce:11,round:11,epoch:2,shardID:0,prevHash:B("b"),executionResults:[
    {baseExecutionResult:{headerHash:B("b"),headerNonce:10,headerRound:10,headerEpoch:2,rootHash:B("a")},receiptsHash:B("e")}]};
  result=await collectOrdinaryRaw(read,identity,async()=>{},1);
  assert.equal(result.canonical_legs[0].execution_native_header,nativeHeader);
  execution.executionResults=[];
  await assert.rejects(collectOrdinaryRaw(read,identity,async()=>{},1),/execution receipt commitment/);
  meta.notarizedBlocks=[];
  const diagnostics=[];
  await assert.rejects(collectOrdinaryRaw(read,identity,async()=>{},1,"success","success",o=>diagnostics.push(o)),/notarization does not bind/);
  assert.equal(diagnostics.length,1);
  assert.deepEqual(diagnostics[0].observerBlock,{shard:0,hash:block.hash,nonce:10,miniblockHash:history.miniblockHash,highestFinalNonce:12});
  assert.deepEqual(diagnostics[0].metachainBlock,{shard:M,hash:meta.hash,nonce:11,highestFinalNonce:12,field:"notarizedBlocks",notarizedBlockCount:0,notarizedBlocks:[]});
  assert.equal(diagnostics[0].matchCount,0);
});

import {observeSelectedOutcome} from "./sp218-runner-core.mjs";
test("selected failure matches terminal transaction identity and refuses unexpected success",async()=>{
  const hash="a".repeat(64), address={equals:a=>a===address};
  const tx={sender:address,receiver:address,nonce:2n,data:Buffer.from("ordinary")};
  let status="fail", historical="success", completed=true;
  const transport={
    getTransactionProcessStatus:async()=>({status,isCompleted:()=>completed}),
    getTransactionResult:async()=>({...tx,hash,status:{status:historical}}),
  };
  const observe=()=>observeSelectedOutcome(transport,tx,hash,async()=>{},"fail","success",1);
  assert.equal((await observe()).hash,hash);
  status="success";
  await assert.rejects(observe(),/terminal outcome differs/);
  status="fail";historical="fail";
  await assert.rejects(observe(),/terminal outcome differs/);
  historical="success";completed=false;
  await assert.rejects(observe(),/not terminal/);
});

test("raw observer checks an explicitly selected canonical failure without changing default success",async()=>{
  const H=c=>c.repeat(64),M=4294967295;
  const identity={hash:H("a"),terminalBlockHash:H("b"),nonce:2,sourceShard:0,destinationShard:0};
  const history={...identity,type:"normal",sender:"ordinary",receiver:"ordinary",value:"0",
    miniblockHash:H("c"),status:"fail",blockHash:H("b"),blockNonce:10,
    notarizedAtDestinationInMetaHash:H("d"),notarizedAtDestinationInMetaNonce:11,
    logs:{events:[{identifier:"signalError"}]}};
  const block={hash:H("b"),nonce:10,shard:0,status:"on-chain",receiptsHash:H("e"),
    miniBlocks:[{hash:H("c"),sourceShard:0,destinationShard:0,transactions:[structuredClone(history)]}]};
  const meta={hash:H("d"),nonce:11,shard:M,status:"on-chain",notarizedBlocks:[{shard:0,hash:H("b"),nonce:10}]};
  const read=async(s,kind)=>kind==="status"?{erd_highest_final_nonce:12,erd_shard_id:s}:
    kind==="transaction"?history:s===M?meta:block;
  assert.equal((await collectOrdinaryRaw(read,identity,async()=>{},1,"fail","fail")).canonical_legs[0].history.status,"fail");
  await assert.rejects(collectOrdinaryRaw(read,identity,async()=>{},1),/historical execution status differs/);
  history.status="success";block.miniBlocks[0].transactions[0].status="success";
  await assert.rejects(collectOrdinaryRaw(read,identity,async()=>{},1,"fail","fail"),/historical execution status differs/);
});

import {readRetainedAt} from "./sp218-runner-core.mjs";
test("restart readback fetches original canonical coordinate and refuses unavailable or changed read",async()=>{
  const spec={kind:"account",wallet:"ordinary"}, H=c=>c.repeat(64), B=c=>Buffer.from(H(c),"hex").toString("base64");
  const original={shard:0,hash:H("a"),nonce:10,stateRootHash:H("b"),status:"on-chain",epoch:2,round:10,prevBlockHash:H("d")};
  const successor={...original,hash:H("c"),nonce:11,round:11,prevBlockHash:original.hash};
  const native=b=>({shardID:b.shard,nonce:b.nonce,epoch:b.epoch,round:b.round,prevHash:Buffer.from(b.prevBlockHash,"hex").toString("base64"),rootHash:B("b")});
  const previous={block:original,response:{old:true},rootProof:{status:{erd_shard_id:0,erd_highest_final_nonce:11}}};
  let block={...previous.block}, observed={fresh:true};
  const calls=[];
  const read=async(shard,kind,key)=>{
    calls.push([shard,kind,key]);
    if(kind==="status")return {erd_shard_id:0,erd_highest_final_nonce:100};
    if(kind==="block")return key===10?block:successor;
    return native(key===original.hash?block:successor);
  };
  const again=()=>readRetainedAt(spec,previous,0,read,(s,h)=>[s.kind,h],
    async request=>{calls.push(request);return observed;},(s,r)=>{
      assert.equal(r.response.fresh,true);
      assert.deepEqual(r.rootProof.headers,[{block:original,native:native(original)},{block:successor,native:native(successor)}]);
      assert.equal(r.rootProof.status.erd_highest_final_nonce,11);
    });
  const fresh=await again();
  assert.deepEqual(fresh.response,{fresh:true});
  assert.deepEqual(calls,[[0,"status",undefined],[0,"block",10],["account",original.hash],
    [0,"status",undefined],[0,"block",10],[0,"native-header",original.hash],[0,"block",11],[0,"native-header",successor.hash]]);
  block={...block,stateRootHash:H("e")};
  await assert.rejects(again(),/coordinate differs/);
  block=undefined;
  await assert.rejects(again(),/coordinate differs/);
  block={...previous.block};observed={fresh:false};
  await assert.rejects(again(),/false !== true/);
});


import {observeGuardianActivation} from "./sp218-runner-core.mjs";
test("guardian activation reads the first eligible finalized epoch only", async()=>{
  const coords=[{block:{epoch:7}},{block:{epoch:8}},{block:{epoch:9}}];
  let consumed=0, reads=0, sleeps=0;
  const readBlock=async()=>coords[consumed++];
  const readAt=async c=>{reads++;return c.block.epoch;};
  const pause=async()=>{sleeps++;};
  assert.equal(await observeGuardianActivation(8,readBlock,readAt,pause),8);
  assert.equal(consumed,2);
  assert.equal(reads,1);
  assert.equal(sleeps,1);
  await assert.rejects(observeGuardianActivation(8,async()=>coords[2],readAt,pause),/epoch missed/);
  assert.equal(reads,1);
  consumed=0;
  await assert.rejects(observeGuardianActivation(8,readBlock,async()=>{
    throw Error("guardian still pending at its activation epoch");
  },pause),/still pending/);
  assert.equal(consumed,2,"no polling for a later matching active state");
});
test("projection coordinates refuse incomplete observer reads before activation polling",async()=>{
  const {readProjectionBlock}=await import("./sp218-runner-core.mjs");
  const hash="a".repeat(64), status={erd_shard_id:0,erd_highest_final_nonce:8};
  const block={hash,nonce:8,shard:0,status:"on-chain",epoch:4};
  for(const [metrics,header] of [[undefined,block],[status,undefined],[status,{...block,nonce:7}],
    [status,{...block,shard:1}],[status,{...block,status:"reverted"}]]){
    await assert.rejects(readProjectionBlock(async(_,kind)=>kind==="status"?metrics:header,0,0),/native read block unavailable|read before finalized effect/);
  }
  await assert.rejects(readProjectionBlock(async(_,kind)=>kind==="status"?status:block,0,9),/read before finalized effect/);
  assert.deepEqual(await readProjectionBlock(async(_,kind)=>kind==="status"?status:block,0,8),{block,status});
});
test("runner stdout stays the JSON line protocol: every SDK provider has a clientName",async()=>{
  // sdk-core 15.4.1 console.logs a plain-text notice to stdout for a provider
  // without clientName; sp218-session.py then refuses the first transcript row.
  const {readFile}=await import("node:fs/promises");
  const source=await readFile(new URL("./sp218-runner.mjs",import.meta.url),"utf8");
  const calls=[...source.matchAll(/new (?:Proxy|Api)NetworkProvider\(([^)]*)\)/g)].map(m=>m[1]);
  assert.ok(calls.length>=1,"runner provider construction not found");
  for(const call of calls)assert.match(call,/clientName:"[a-z0-9-]+"/);
  assert.doesNotMatch(source,/console\.(log|info)\(/,"runner must not print non-protocol stdout");
  // A refusal stays a FAIL row and names its failing check, bounded.
  assert.match(source,/main\(\)\.catch\(e=>\{emit\(\{kind:"sp218-segment",status:"FAIL",[^}]*detail:String\(e\?\.message\?\?e\)\.slice\(0,300\)\}\);process\.exitCode=1;\}\);/);
});

import {requireNativeAPIResponse} from "./sp218-runner-core.mjs";
test("staking API refusal retains fixed endpoint and status without exposing response data",async()=>{
  const response=(status,body)=>({ok:status===200,status,json:async()=>body});
  const successful={code:"successful",error:"",data:{list:[]}};
  assert.equal(await requireNativeAPIResponse(response(200,successful),"direct-staked-info"),successful);
  await assert.rejects(requireNativeAPIResponse(response(500,{error:"node is not ready yet to process VM Queries"}),"delegated-info"),/delegated-info status=500 \(vm query not ready\)/);
  await assert.rejects(requireNativeAPIResponse(response(400,{error:"executeQuery: missing hash for header nonce"}),"reward-address"),/reward-address status=400 \(missing hash for header nonce\)/);
  await assert.rejects(requireNativeAPIResponse(response(400,{error:"private example field"}),"reward-address"),err=>{
    assert.match(err.message,/reward-address status=400 \(unclassified native refusal\)/);
    assert.doesNotMatch(err.message,/private example field/);
    return true;
  });
  await assert.rejects(requireNativeAPIResponse(response(200,{code:"successful",error:"unexpected"}),"reward-address"),/native API refused: reward-address/);
});

test("native HTTP not-found refusals prefer the specific block category",async()=>{
  const response=error=>({ok:false,status:404,json:async()=>({error})});
  await assert.rejects(requireNativeAPIResponse(response("requested block not found"),"reward-address"),
    /reward-address status=404 \(block not found\)$/);
  await assert.rejects(requireNativeAPIResponse(response("requested resource not found"),"reward-address"),
    /reward-address status=404 \(native resource not found\)$/);
});

import {readCanonicalVMQueryBlock} from "./sp218-runner-core.mjs";
test("historical staking VM query waits for a canonical successor without changing its root",async()=>{
  const shard=4294967295, original={nonce:20,shard,status:"on-chain",hash:"a".repeat(64),stateRootHash:"b".repeat(64)};
  const next={nonce:21,shard,status:"on-chain",hash:"c".repeat(64),prevBlockHash:original.hash};
  const scenario=async({successor=next,retained=original,highest=[20,20,21],timeout=false}={})=>{
    let pauses=0,reads=0;
    const result=await readCanonicalVMQueryBlock(async(s,kind,n)=>{
      assert.equal(s,shard);
      if(kind==="status")return {erd_shard_id:shard,erd_highest_final_nonce:highest.shift()};
      if(n===20)return reads++===0?original:retained;
      assert.equal(n,21);
      return successor;
    },shard,async(ms)=>{
      assert.equal(ms,1000);
      pauses++;
      if(timeout)throw new Error("sealed procedure budget exhausted");
    });
    return {result,pauses,reads};
  };
  const accepted=await scenario();
  assert.deepEqual(accepted,{result:{block:original,status:{erd_shard_id:shard,erd_highest_final_nonce:21}},pauses:1,reads:2});
  await assert.rejects(scenario({successor:{...next,prevBlockHash:"d".repeat(64)}}),/coordinate changed/);
  await assert.rejects(scenario({retained:{...original,stateRootHash:"d".repeat(64)}}),/coordinate changed/);
  await assert.rejects(scenario({successor:null}),/block coordinate differs/);
  await assert.rejects(scenario({highest:[20,19]}),/final nonce regressed/);
  await assert.rejects(scenario({highest:[20,20],timeout:true}),/budget exhausted/);
});

import {nativeReceiptCommitment,createOrdinaryObserverReader} from "./sp218-canonical.mjs";
test("V3 native full header receipt must match the canonical execution identity",async()=>{
  const hex=c=>c.repeat(64), b64=c=>Buffer.from(hex(c),"hex").toString("base64"), M=4294967295;
  for(const shard of [0,M]){
    const block={hash:hex("a"),nonce:10,round:12,epoch:2,shard};
    const projection={headerHash:block.hash,headerNonce:10,headerRound:12,headerEpoch:2,rootHash:hex("b")};
    const execution={hash:hex("c"),nonce:11,round:13,epoch:2,shard,prevBlockHash:hex("a"),executionResults:[projection]};
    const base={headerHash:b64("a"),headerNonce:10,headerRound:12,headerEpoch:2,rootHash:b64("b")};
    const result=shard===M?{executionResult:{baseExecutionResult:base},receiptsHash:b64("d")}:
      {baseExecutionResult:base,receiptsHash:b64("d")};
    const header={nonce:11,round:13,epoch:2,shardID:shard,prevHash:b64("a"),executionResults:[result]};
    const roles=[0,1,2,M].map((s,i)=>({id:"observer"+i,argv:["-destination-shard-as-observer",s===M?"metachain":String(s),"-rest-api-interface","127.0.0.1:"+(10000+i)]}));
    const read=createOrdinaryObserverReader({roles},async(url,opts)=>{
      assert.equal(url,"http://127.0.0.1:"+(shard===M?10003:10000)+"/internal/json/"+(shard===M?"metablock":"shardblock")+"/by-hash/"+execution.hash);
      assert.equal(opts.method,"GET");return {ok:true,json:async()=>({code:"successful",data:{block:header}})};
    });
    assert.equal(nativeReceiptCommitment(block,execution,await read(shard,"native-header",execution.hash)),hex("d"));
    for(const change of [{headerHash:b64("e")},{headerNonce:9}]){
      const broken=structuredClone(header);
      Object.assign(shard===M?broken.executionResults[0].executionResult.baseExecutionResult:broken.executionResults[0].baseExecutionResult,change);
      assert.throws(()=>nativeReceiptCommitment(block,execution,broken),/execution receipt commitment unavailable/);
    }
    for(const value of [undefined,"not valid",Buffer.alloc(31).toString("base64")]){
      const broken=structuredClone(header);broken.executionResults[0].receiptsHash=value;
      assert.throws(()=>nativeReceiptCommitment(block,execution,broken),/execution receipt commitment unavailable/);
    }
  }
});

import {appendRewardDiagnostic,requireRewardReadback,rewardRootReadback,rewardQueryCoordinate,guardianProjectDiagnostic,projectionRootReadback} from "./sp218-runner-core.mjs";
import {mkdtempSync,readFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
const RH=c=>c.repeat(64), RB=c=>Buffer.from(RH(c),"hex").toString("base64"), RM=4294967295;
function rewardFixture(version="v3"){
  const block={hash:RH("a"),nonce:20,epoch:2,round:40,shard:RM,status:"on-chain",stateRootHash:RH("b"),prevBlockHash:RH("d")};
  const next={hash:RH("c"),nonce:21,epoch:2,round:41,shard:RM,status:"on-chain",prevBlockHash:block.hash,stateRootHash:RH("e")};
  const base=(b,prev)=>({nonce:b.nonce,epoch:b.epoch,round:b.round,prevHash:RB(prev)});
  const a=base(block,"d"), c=base(next,"a");
  if(version==="v3"){
    Object.assign(a,{epochChangeProposed:false,lastExecutionResult:{executionResult:{baseExecutionResult:
      {headerHash:RB("d"),headerNonce:19,rootHash:RB("b")}}}});
    Object.assign(c,{epochChangeProposed:false,executionResults:[{executionResult:{baseExecutionResult:
      {headerHash:RB("a"),headerNonce:20,rootHash:RB("e")}}}]});
  }else{
    Object.assign(a,{rootHash:RB("b")});
    Object.assign(c,{rootHash:RB("e")});
    if(version==="pre-v3-scheduled")c.additionalData={scheduledRootHash:RB("f")};
  }
  const roots={status:{erd_highest_final_nonce:21,erd_shard_id:RM},headers:[{block,native:a},{block:next,native:c}]};
  const response={blockInfo:{hash:version==="pre-v3-scheduled"?next.hash:block.hash,
    nonce:version==="pre-v3-scheduled"?next.nonce:block.nonce,
    rootHash:RH(version==="v3"?"e":version==="pre-v3-scheduled"?"f":"b")},
    data:{returnCode:"ok",returnMessage:"",returnData:["not-recorded"]}};
  return {block,next,roots,response};
}
const rewardRefusal={message:"native reward readback not final"};
test("measurement records each reward operand before the exact unchanged refusal",()=>{
  const {block,roots,response}=rewardFixture();
  // The former root predicate would refuse this native result.
  assert.notEqual(response.blockInfo.rootHash,block.stateRootHash);
  const dir=mkdtempSync(join(tmpdir(),"sp218-reward-"));
  try {
    const file=join(dir,"MEASUREMENT-ONLY-reward-operands.jsonl");
    const record=operands=>appendRewardDiagnostic(file,{kind:"reward-operands",phase:"after-funding",...operands});
    requireRewardReadback(response,block,roots,record);
    const differences=[
      ["blockInfo","hash",RH("c")],["blockInfo","nonce",19],["blockInfo","rootHash",RH("d")],
      ["data","returnCode","user error"],["data","returnMessage","native refusal"],["data","returnData",[]],
    ];
    for(const [section,key,value] of differences){
      const changed=structuredClone(response);changed[section][key]=value;
      assert.throws(()=>requireRewardReadback(changed,block,roots,record),rewardRefusal);
      const row=JSON.parse(readFileSync(file,"utf8").trimEnd().split("\n").at(-1));
      assert.equal(row.marker,"MEASUREMENT-ONLY");
      assert.deepEqual(row.expected,{hash:block.hash,nonce:block.nonce,stateRootHash:block.stateRootHash});
      assert.equal(row.queryCoordinate.rootHash,response.blockInfo.rootHash);
      assert.deepEqual(row.actual,{hash:changed.blockInfo.hash,nonce:changed.blockInfo.nonce,rootHash:changed.blockInfo.rootHash,
        returnCode:changed.data.returnCode,returnMessage:{empty:changed.data.returnMessage==="",length:changed.data.returnMessage.length},returnDataLength:changed.data.returnData.length});
      assert.equal(Object.hasOwn(row.actual,"returnData"),false);
    }
    assert.equal(readFileSync(file,"utf8").trimEnd().split("\n").length,7);
    for(const mutate of [
      r=>r.headers.pop(),r=>r.headers[1].native.executionResults=[],
      r=>r.headers[1].native.executionResults.push({executionResult:{baseExecutionResult:{headerHash:RB("a"),headerNonce:20,rootHash:RB("d")}}}),
      r=>r.headers[1].native.executionResults.push(structuredClone(r.headers[1].native.executionResults[0])),
      r=>r.status.erd_highest_final_nonce=20,r=>r.headers[1].block.status="reverted",
      r=>r.headers[1].block.nonce=20,r=>r.headers[1].native.executionResults[0].executionResult.baseExecutionResult.headerHash=RB("f"),
      r=>r.headers[1].native.executionResults[0].executionResult.baseExecutionResult.headerNonce=19
    ]){
      const bad=structuredClone(roots);mutate(bad);
      assert.throws(()=>requireRewardReadback(response,block,bad,null),rewardRefusal);
    }
    for(const bad of [undefined,{unavailable:true}])
      assert.throws(()=>requireRewardReadback(response,block,bad,null),rewardRefusal);
    assert.throws(()=>requireRewardReadback({...response,blockInfo:{...response.blockInfo,nonce:19}},block,roots,null),rewardRefusal);
  } finally {rmSync(dir,{recursive:true,force:true});}
});

test("reward readback binds native execution root to the selected meta nonce",async()=>{
  const {block,next,roots,response}=rewardFixture(), seen=[];
  const reader=async(shard,kind,key)=>kind==="status"?roots.status:
    kind==="block"?key===20?block:next:roots.headers.find(x=>x.block.hash===key)?.native;
  const result=await rewardRootReadback(async(shard,kind,key)=>{
    assert.equal(shard,RM);seen.push([kind,key]);return reader(shard,kind,key);
  },block);
  assert.deepEqual(result,roots);
  assert.deepEqual(rewardQueryCoordinate(block,result),{version:"v3",hash:block.hash,nonce:20,rootHash:RH("e"),carrierHash:next.hash,carrierNonce:21});
  assert.deepEqual(seen,[["status",undefined],["block",20],["native-header",block.hash],["block",21],["native-header",next.hash]]);
  requireRewardReadback(response,block,result);
  for(const scenario of [
    async(s,k,n)=>k==="status"?{erd_highest_final_nonce:20,erd_shard_id:RM}:reader(s,k,n),
    async(s,k,n)=>k==="block"&&n===21?{...next,status:"reverted"}:reader(s,k,n),
    async(s,k,n)=>k==="native-header"&&n===next.hash?undefined:reader(s,k,n),
    async(s,k,n)=>k==="native-header"&&n===next.hash?{...roots.headers[1].native,executionResults:[]}:reader(s,k,n),
    async(s,k,n)=>k==="native-header"&&n===next.hash?{...roots.headers[1].native,executionResults:[...roots.headers[1].native.executionResults,
      {executionResult:{baseExecutionResult:{headerHash:RB("a"),headerNonce:20,rootHash:RB("f")}}}]}:reader(s,k,n),
  ]){
    const refused=await rewardRootReadback(scenario,block);
    assert.throws(()=>requireRewardReadback(response,block,refused),rewardRefusal);
  }
});

test("pre-V3 reward read requires a final native successor and uses the native requested root",async()=>{
  const {block,next,roots,response}=rewardFixture("pre-v3");
  const proof=await rewardRootReadback(async(s,k,n)=>k==="status"?roots.status:
    k==="block"?n===20?block:next:roots.headers.find(x=>x.block.hash===n)?.native,block);
  assert.deepEqual(rewardQueryCoordinate(block,proof),{version:"pre-v3",...response.blockInfo});
  requireRewardReadback(response,block,proof);
  // Public projection is not the root authority, even in this branch.
  const wrong=structuredClone(response);wrong.blockInfo.rootHash=RH("c");
  assert.throws(()=>requireRewardReadback(wrong,block,proof),rewardRefusal);
  for(const mutate of [r=>r.headers.pop(),r=>r.status.erd_highest_final_nonce=20,
      r=>delete r.headers[0].native.rootHash,r=>r.headers[0].native.epochChangeProposed="unknown",
      r=>r.headers[0].native.epochChangeProposed=false,r=>delete r.headers[1].native.rootHash,
      r=>r.headers[1].native.prevHash=RB("f")]){
    const bad=structuredClone(proof);mutate(bad);
    assert.throws(()=>requireRewardReadback(response,block,bad),rewardRefusal);
  }
});

test("pre-V3 scheduled-root proof binds the successor hash, nonce and root without fallback",()=>{
  const {block,roots,response}=rewardFixture("pre-v3-scheduled");
  assert.deepEqual(rewardQueryCoordinate(block,roots),{version:"pre-v3-scheduled",...response.blockInfo});
  requireRewardReadback(response,block,roots);
  for(const [key,value] of [["hash",block.hash],["nonce",block.nonce],["rootHash",block.stateRootHash]]){
    const bad=structuredClone(response);bad.blockInfo[key]=value;
    assert.throws(()=>requireRewardReadback(bad,block,roots),rewardRefusal);
  }
  const bad=structuredClone(roots);delete bad.headers[1].native.additionalData.scheduledRootHash;
  assert.throws(()=>requireRewardReadback(response,block,bad),rewardRefusal);
  // A malformed scheduled-root declaration must never fall back to the old root.
  assert.throws(()=>requireRewardReadback(rewardFixture("pre-v3").response,block,bad),rewardRefusal);
});

test("projection proof waits for the same selected shard header's finalized successor",async()=>{
  const block={hash:RH("a"),nonce:233,round:235,epoch:4,shard:0,status:"on-chain",prevBlockHash:RH("d"),stateRootHash:RH("b")};
  const next={...block,hash:RH("c"),nonce:234,round:236,prevBlockHash:block.hash};
  const native=b=>({shardID:0,nonce:b.nonce,round:b.round,epoch:b.epoch,prevHash:Buffer.from(b.prevBlockHash,"hex").toString("base64"),
    timestampMs:1,executionResults:b.nonce===234?[{baseExecutionResult:{headerHash:RB("a"),headerNonce:233,rootHash:RB("e")}}]:[]});
  let highest=233, pauses=0; const calls=[];
  const read=async(s,k,n)=>{
    calls.push([s,k,n]); assert.equal(s,0);
    if(k==="status")return {erd_shard_id:0,erd_highest_final_nonce:highest};
    if(k==="block")return n===233?block:next;
    return native(n===block.hash?block:next);
  };
  const proof=await projectionRootReadback(read,block,async()=>{pauses++;highest=234;});
  assert.equal(pauses,1);
  assert.deepEqual(proof.headers,[{block,native:native(block)},{block:next,native:native(next)}]);
  assert.equal(proof.status.erd_highest_final_nonce,234);
  assert.deepEqual(calls.filter(([,k])=>k==="block"),[[0,"block",233],[0,"block",234]]);
  highest=232;
  await assert.rejects(projectionRootReadback(read,block,async()=>{}),/final nonce regressed/);
});

test("guardian project failure diagnostic preserves exact operands and omits traceback",()=>{
  const block={hash:"a".repeat(64),stateRootHash:"b".repeat(64),nonce:42,epoch:3,status:"on-chain",shard:0};
  const row=guardianProjectDiagnostic({wallet:"same",expected:{guarded:false,activated:true,active:"issuer"}},
    {block,status:{erd_shard_id:0,erd_highest_final_nonce:42},response:{code:"successful",error:"",data:{
      blockInfo:{hash:block.hash,nonce:42,rootHash:block.stateRootHash},guardianData:{
        guarded:false,pendingGuardian:{address:"synthetic",activationEpoch:3,serviceUID:"not recorded"}}}}},
    {"$wallet:issuer":"synthetic","$shard:same":0},
    {status:1,stderr:"traceback not recorded\nObservationFailure: guardian still pending at its activation epoch\n"});
  assert.equal(row.reason,"guardian still pending at its activation epoch");
  assert.deepEqual(row.actual.pending,{matchesExpectedActive:true,matchesExpectedPending:false,activationEpoch:3});
  assert.equal(row.expected.active,"issuer");
  assert.equal(JSON.stringify(row).includes("synthetic"),false);
  assert.equal(row.coordinate.blockEpoch,3);
  assert.equal(JSON.stringify(row).includes("not recorded"),false);
});

import {toMetaNotification} from "./sp218-canonical.mjs";
const toMetaFixture=()=>{
  const H=c=>c.repeat(64), B=c=>Buffer.from(H(c),"hex").toString("base64"), M=4294967295;
  const identity={hash:H("a"),nonce:1,terminalBlockHash:H("d"),sourceShard:0,destinationShard:M};
  const history={...identity,blockHash:H("b"),blockNonce:10,miniblockHash:H("c"),
    NotarizedAtSourceInMetaHash:H("e"),notarizedAtSourceInMetaNonce:3};
  const source={hash:H("b"),nonce:10,round:10,epoch:2,shard:0,status:"on-chain",
    miniBlocks:[{hash:H("c"),sourceShard:0,destinationShard:M,transactions:[history]}]};
  const meta=(hash,prev,nonce)=>({hash:H(hash),prevBlockHash:H(prev),nonce,round:nonce,epoch:2,shard:M,status:"on-chain",notarizedBlocks:[]});
  const first=meta("1","0",1), earlier=meta("d","1",2), carrier=meta("e","d",3);
  earlier.notarizedBlocks=[{shard:0,hash:H("b"),nonce:10}];
  earlier.miniBlocks=source.miniBlocks;
  carrier.notarizedBlocks=[{shard:0,hash:H("f"),nonce:11}];
  const mb={hash:B("c"),senderShardID:0,receiverShardID:M};
  const native=b=>({nonce:b.nonce,round:b.round,epoch:b.epoch,prevHash:Buffer.from(b.prevBlockHash,"hex").toString("base64")});
  const earlierNative={...native(earlier),shardInfo:[{headerHash:B("b"),nonce:10,round:10,shardID:0,shardMiniBlockHeaders:[mb]}]};
  const carrierNative={...native(carrier),epochChangeProposed:false,executionResults:[{
    executionResult:{baseExecutionResult:{headerHash:B("d"),headerNonce:2,headerRound:2,headerEpoch:2}},miniBlockHeaders:[mb]}]};
  const proof={highest:3,headers:[{block:first},{block:earlier,native:earlierNative},{block:carrier,native:carrierNative}]};
  return {identity,history,source,proof};
};
test("to-meta history notification requires both exact final native identities",()=>{
  const f=toMetaFixture();
  assert.equal(f.proof.headers.at(-1).block.notarizedBlocks.filter(b=>b.hash===f.source.hash).length,0);
  assert.equal(toMetaNotification(f.proof,f.source,f.history),f.proof.headers[1].block);
  // Pre-V3 directly records the metachain miniblock rather than an
  // execution result. Still require the earlier exact ShardInfo proof.
  const pre=toMetaFixture(), last=pre.proof.headers.at(-1);
  last.block.miniBlocks=pre.source.miniBlocks;
  last.native.miniBlockHeaders=last.native.executionResults[0].miniBlockHeaders;
  last.native.rootHash=Buffer.alloc(32,3).toString("base64");
  delete last.native.executionResults; delete last.native.epochChangeProposed;
  assert.equal(toMetaNotification(pre.proof,pre.source,pre.history),pre.proof.headers[1].block);
  last.native.miniBlockHeaders=[];
  assert.equal(toMetaNotification(pre.proof,pre.source,pre.history),null);
  const mutations=[
    x=>x.proof.highest=2,
    x=>x.proof.headers.shift(),
    x=>x.proof.headers[1].block.notarizedBlocks=[],
    x=>x.proof.headers[1].native.shardInfo[0].shardMiniBlockHeaders=[],
    x=>x.proof.headers[2].native.executionResults[0].miniBlockHeaders=[],
    x=>x.proof.headers[2].native.executionResults[0].executionResult.baseExecutionResult.headerNonce=1,
    x=>x.proof.headers[1].block.miniBlocks=[],
    x=>x.proof.headers[2].native.executionResults.push(x.proof.headers[2].native.executionResults[0]),
    x=>x.proof.headers[2].block.prevBlockHash="f".repeat(64),
    x=>x.history.NotarizedAtSourceInMetaHash="f".repeat(64),
    x=>x.proof.headers[2].native.epochChangeProposed="unknown",
  ];
  for(const mutate of mutations){const x=toMetaFixture();mutate(x);assert.equal(toMetaNotification(x.proof,x.source,x.history),null);}
});
test("to-meta notarization refusal retains native metadata and exact earlier coordinates without accepting invalid proof", async()=>{
  const {identity,history,source,proof}=toMetaFixture();
  proof.headers.at(-1).native.executionResults[0].miniBlockHeaders=[];
  const M=4294967295, reads=[], read=async(shard,kind,key)=>{
    reads.push([shard,kind,key]);
    return kind==="transaction"?history:kind==="status"?{erd_highest_final_nonce:shard===M?3:10}:
      kind==="native-header"?proof.headers.find(p=>p.block.hash===key)?.native:
      shard===0?source:proof.headers.find(p=>p.block.nonce===key)?.block;
  };
  await assert.rejects(collectOrdinaryRaw(read,identity,async()=>{},1),/notarization does not bind/);
  assert.equal(reads.some(x=>x[1]==="native-header"),true);
  const operands=[], coordinates=[], emit=o=>operands.push(o);
  emit.coordinateDiagnostic=o=>coordinates.push(o);
  await assert.rejects(collectOrdinaryRaw(read,identity,async()=>{},1,"success","success",emit),/notarization does not bind/);
  assert.equal(operands[0].matchCount,0);
  assert.equal(coordinates.length,1);
  assert.equal(coordinates[0].proof.highest,proof.highest);
  assert.equal(coordinates[0].proof.headerCount,proof.headers.length);
  assert.equal(coordinates[0].proof.headers[1].block.sourceReferenceCount,1);
  assert.equal(coordinates[0].proof.headers[1].native.shardInfo[0].hash,source.hash);
  assert.equal(coordinates[0].proof.headers[1].native.shardInfo[0].miniblockMatches,1);
  assert.equal(coordinates[0].proof.headers[2].native.executionResults[0].miniblockMatches,0);
  assert.equal(coordinates[0].sourceBlock.miniblockHash,history.miniblockHash);
});

test("raw collector retains the verified source coordinate and metadata proof alongside the real destination leg",async()=>{
  const {identity,history,source,proof}=toMetaFixture(), M=4294967295;
  Object.assign(history,{sender:"ordinary",receiver:"system",type:"normal",data:"",value:"0",status:"success"});
  source.receiptsHash="f".repeat(64);
  const dest=proof.headers[1].block;
  const destination={...history,blockHash:dest.hash,blockNonce:dest.nonce};
  dest.receiptsHash="e".repeat(64);
  dest.miniBlocks=[{...source.miniBlocks[0],transactions:[destination]}];
  const read=async(shard,kind,key)=>{
    if(kind==="transaction")return shard===M?destination:history;
    if(kind==="status")return {erd_shard_id:shard,erd_highest_final_nonce:shard===M?3:10};
    if(kind==="native-header")return proof.headers.find(p=>p.block.hash===key)?.native;
    return shard===0?source:proof.headers.find(p=>p.block.nonce===key)?.block;
  };
  const result=await collectOrdinaryRaw(read,identity,async()=>{},1);
  assert.equal(result.canonical_legs.length,2);
  assert.equal(result.canonical_legs[0].metachain_block.hash,dest.hash);
  assert.deepEqual(result.canonical_legs[0].to_meta_notification,proof);
  assert.equal(result.canonical_legs[1].block.hash,dest.hash);
});

import {stepRefusalDiagnostic} from "./sp218-runner-core.mjs";
test("ordinary step refusal diagnostic retains the bounded predicate and actual coordinates, not a traceback or request",()=>{
  const row={history:{hash:"a".repeat(64),status:"success",fee:"5",gasUsed:10},request:{signature:"not retained"},
    canonical_legs:[{history:{hash:"a".repeat(64)},block:{shard:0,nonce:39},metachain_block:{nonce:44},to_meta_notification:{}}],
    result_legs:[],before:[{block:{nonce:38,shard:0},response:{data:{account:{balance:"100",nonce:1}}}}]};
  const r=stepRefusalDiagnostic({id:"A"},row,{status:1,stderr:"a traceback not retained\nObservationFailure: ordinary EGLD/fee delta differs\n"});
  assert.equal(r.reason,"ordinary EGLD/fee delta differs");
  assert.equal(r.legs[0].toMetaNotification,true);
  assert.equal(r.reads[0].balance,"100");
  assert.equal(JSON.stringify(r).includes("not retained"),false);
  row.history.blockHash="b".repeat(64);
  row.history.smartContractResults=[{hash:"c".repeat(64)}];
  row.canonical_legs[0].block.hash=row.history.blockHash;
  row.canonical_legs[0].history={...row.history,smartContractResults:[]};
  const diff=stepRefusalDiagnostic({id:"A"},row,{status:1,stderr:"ObservationFailure: native terminal history differs from canonical observation"});
  assert.deepEqual(diff.terminalComparison.differs,["smartContractResults"]);
  assert.equal(diff.terminalComparison.proxy.smartContractResults[0].hash,"c".repeat(64));
  assert.deepEqual(diff.terminalComparison.observer.smartContractResults,[]);
  assert.equal(stepRefusalDiagnostic({id:"A"},row,{status:1,stderr:"ObservationFailure: /private/path"}).reason,"unclassified step refusal");
});

test("raw result legs follow the pinned proxy hash order while observer order is retained",async()=>{
  const H=c=>c.repeat(64),M=4294967295;
  const identity={hash:H("1"),nonce:1,terminalBlockHash:H("2"),sourceShard:0,destinationShard:0};
  const base={sender:"ordinary",receiver:"system",data:"",value:"0",status:"success",sourceShard:0,destinationShard:0,
    notarizedAtDestinationInMetaHash:H("3"),notarizedAtDestinationInMetaNonce:2};
  const results=["f","a"].map(c=>({hash:H(c),originalTxHash:identity.hash,prevTxHash:identity.hash,nonce:1,sender:base.sender,
    receiver:base.receiver,data:"",returnMessage:""}));
  const root={...base,hash:identity.hash,nonce:1,type:"normal",blockHash:H("2"),blockNonce:1,miniblockHash:H("4"),smartContractResults:results};
  const histories=results.map(r=>({...base,hash:r.hash,nonce:r.nonce,type:"unsigned",blockHash:H("5"),blockNonce:2,miniblockHash:H("6"),
    originalTransactionHash:r.originalTxHash,previousTransactionHash:r.prevTxHash,returnMessage:""}));
  const block=(hash,nonce,mini,txs)=>({hash:H(hash),nonce,shard:0,status:"on-chain",receiptsHash:H("e"),
    miniBlocks:[{hash:H(mini),sourceShard:0,destinationShard:0,transactions:txs}]});
  const blocks=[block("2",1,"4",[root]),block("5",2,"6",histories)];
  const meta={hash:H("3"),nonce:2,shard:M,status:"on-chain",notarizedBlocks:blocks.map(b=>({shard:0,hash:b.hash,nonce:b.nonce}))};
  const read=async(shard,kind,key)=>kind==="status"?{erd_highest_final_nonce:2,erd_shard_id:shard}:
    kind==="transaction"?[root,...histories].find(t=>t.hash===key):shard===M?meta:blocks.find(b=>b.nonce===key);
  const observed=await collectOrdinaryRaw(read,identity,async()=>{},1);
  assert.deepEqual(observed.canonical_legs[0].history.smartContractResults,results);
  assert.deepEqual(observed.result_legs.map(l=>l.history.hash),[H("a"),H("f")]);
  root.smartContractResults=[results[0],results[0],results[1]];
  await assert.rejects(collectOrdinaryRaw(read,identity,async()=>{},1),/duplicate canonical result leg/);
});

import {ordinaryReadRefusalDiagnostic} from "./sp218-runner-core.mjs";
test("ordinary read diagnostic retains the exact role predicate and operands without changing refusal",()=>{
  const spec={kind:"roles",wallet:"issuer",token:"$token:A",expected:{present:["ESDTRoleLocalMint"],absent:[]}};
  const observed={block:{hash:"a".repeat(64),nonce:5,shard:0,epoch:2},
    response:{code:"successful",data:{value:Buffer.concat([Buffer.from([10,17]),Buffer.from("ESDTRoleLocalBurn")]).toString("hex"),roles:{"TEST-aabbcc":["obsolete"]}}}};
  const r=ordinaryReadRefusalDiagnostic(spec,observed,{status:1,stderr:"traceback not retained\nObservationFailure: native role distribution differs\n"});
  assert.equal(r.reason,"native role distribution differs");
  assert.deepEqual(r.spec.expected,spec.expected);
  assert.equal(r.actual.value,observed.response.data.value);
  assert.equal(r.actual.valueLength,observed.response.data.value.length);
  assert.equal(Object.hasOwn(r.actual,"roles"),false);
  assert.equal(JSON.stringify(r).includes("obsolete"),false);
  for(const value of ["",Buffer.from("UNRECORDED","ascii").toString("hex"),"0aff",observed.response.data.value.repeat(1000)]){
    const changed=structuredClone(observed);changed.response.data.value=value;
    const row=ordinaryReadRefusalDiagnostic(spec,changed,{status:1,stderr:"ObservationFailure: malformed native local role record"});
    assert.equal(row.actual.value,value===""?"":null);
    assert.equal(row.actual.valueLength,value.length);
  }
  assert.equal(JSON.stringify(r).includes("not retained"),false);
});

import {ordinaryReadStageReason} from "./sp218-runner-core.mjs";
test("native read stage diagnostic preserves the already bounded HTTP refusal category",()=>{
  const message="ordinary native API HTTP refusal: ordinary read status=500 (root hash error)";
  assert.equal(ordinaryReadStageReason(Error(message)),message);
  assert.equal(ordinaryReadStageReason(Error("ordinary native API HTTP refusal: ordinary read status=500 (/private/path)")),"unclassified read stage refusal");
  assert.equal(ordinaryReadStageReason(Error("ordinary native API HTTP refusal: ordinary read status=500 (UNRECORDED)")),"unclassified read stage refusal");
});

import {DIAGNOSTIC_BYTES,DIAGNOSTIC_ITEMS,rewardRootDiagnostic} from "./sp218-runner-core.mjs";
test("oversized native read operands keep only bounded typed diagnostics, never response bodies",()=>{
  const secret="UNRECORDED-RESPONSE-BODY".repeat(1024), spec={kind:"roles",wallet:"issuer",token:"$token:A",
    expected:{present:["ESDTRoleLocalMint"],absent:[]}};
  const observed={block:{hash:"a".repeat(64),nonce:3,shard:0,epoch:1},
    response:{code:secret,data:{blockInfo:{hash:secret,nonce:[],rootHash:"b".repeat(64),query:secret},
      value:secret,roles:{secret},tokenData:{balance:secret,attributes:secret,properties:secret},
      account:{nonce:1,balance:"2",address:secret},data:{returnCode:secret,returnMessage:secret,returnData:Array(1000).fill(secret)}}}};
  const r=ordinaryReadRefusalDiagnostic(spec,observed,{status:1,stderr:"ObservationFailure: "+secret});
  assert.equal(r.reason,"unclassified project refusal");
  assert.equal(r.actual.code,null);
  assert.equal(r.actual.blockInfo.hash,null);
  assert.equal(r.actual.blockInfo.rootHash,"b".repeat(64));
  assert.equal(r.actual.value,null);
  assert.equal(r.actual.valueLength,secret.length);
  assert.deepEqual(r.actual.returnMessage,{empty:false,length:secret.length});
  assert.equal(r.actual.returnDataLength,1000);
  assert.equal(Object.hasOwn(r.actual,"returnData"),false);
  assert.equal(r.actual.tokenData.balance,null);
  assert.deepEqual(r.actual.account,{nonce:1,balance:"2"});
  assert.equal(JSON.stringify(r).includes("UNRECORDED"),false);
  assert.ok(Buffer.byteLength(JSON.stringify(r))<DIAGNOSTIC_BYTES);
  const reward=rewardFixture(), records=[];
  reward.response.data.returnMessage=secret;
  reward.response.data.returnData=Array(1000).fill(secret);
  assert.throws(()=>requireRewardReadback(reward.response,reward.block,reward.roots,r=>records.push(r)),rewardRefusal);
  assert.equal(records.length,1);
  assert.deepEqual(records[0].actual.returnMessage,{empty:false,length:secret.length});
  assert.equal(records[0].actual.returnDataLength,1000);
  assert.equal(JSON.stringify(records).includes("UNRECORDED"),false);
});
test("oversized terminal and proof inputs retain counts and bounded coordinate samples, not payloads",async()=>{
  const secret="UNRECORDED-RESPONSE-BODY".repeat(1024);
  const roots={status:{erd_highest_final_nonce:50},headers:Array(100).fill({block:{hash:secret,nonce:3},native:{rootHash:secret}})};
  const rootDiag=rewardRootDiagnostic({hash:secret,nonce:2},roots,null);
  assert.equal(rootDiag.headers.length,DIAGNOSTIC_ITEMS);
  assert.equal(rootDiag.headerCount,100);
  assert.equal(rootDiag.headers[0].preV3Root,null);
  const {identity,history,source,proof}=toMetaFixture();
  proof.headers.at(-1).native.executionResults[0].miniBlockHeaders=[];
  proof.headers.at(-1).native.signature=secret;
  proof.headers.at(-1).block.notarizedBlocks=Array(100).fill({shard:0,hash:"f".repeat(64),nonce:11,extra:secret});
  proof.headers.at(-1).block.miniBlocks=Array(100).fill({transactions:[{data:secret}]});
  const M=4294967295, read=async(shard,kind,key)=>kind==="transaction"?history:kind==="status"?{erd_shard_id:shard,erd_highest_final_nonce:shard===M?3:10}:
    kind==="native-header"?proof.headers.find(p=>p.block.hash===key)?.native:
    shard===0?source:proof.headers.find(p=>p.block.nonce===key)?.block;
  let coord,notarization;const emit=o=>notarization=o;emit.coordinateDiagnostic=o=>coord=o;
  await assert.rejects(collectOrdinaryRaw(read,identity,async()=>{},1,"success","success",emit),/notarization does not bind/);
  assert.equal(notarization.metachainBlock.notarizedBlockCount,100);
  assert.equal(notarization.metachainBlock.notarizedBlocks.length,DIAGNOSTIC_ITEMS);
  assert.equal(JSON.stringify(notarization).includes("UNRECORDED"),false);
  assert.equal(coord.proof.headers.at(-1).block.miniblockCount,100);
  assert.equal(coord.proof.headers.at(-1).native.executionResults[0].miniblockMatches,0);
  assert.equal(JSON.stringify(coord).includes("UNRECORDED"),false);
  const tx={hash:"a".repeat(64),blockHash:"b".repeat(64),status:"success",fee:"5",returnMessage:secret,
    logs:{events:Array(100).fill({data:secret})},smartContractResults:Array(100).fill({hash:"c".repeat(64),logs:{events:[secret]}})};
  const leg={history:tx,block:{hash:tx.blockHash,shard:0,nonce:1}};
  const observed={history:tx,canonical_legs:[leg],result_legs:Array(100).fill(leg),
    before:Array(100).fill({block:{nonce:1},response:{data:{account:{address:secret,balance:"1",nonce:1}}}})};
  const r=stepRefusalDiagnostic({id:"A"},observed,{status:1,stderr:"ObservationFailure: native terminal history differs from canonical observation"});
  assert.equal(r.legCount,101);assert.equal(r.legs.length,DIAGNOSTIC_ITEMS);
  assert.equal(r.readCount,100);assert.equal(r.reads.length,DIAGNOSTIC_ITEMS);
  assert.equal(r.terminalComparison.proxy.smartContractResultCount,100);
  assert.equal(r.terminalComparison.proxy.smartContractResults.length,DIAGNOSTIC_ITEMS);
  assert.equal(r.terminalComparison.proxy.logEventCount,100);
  assert.equal(JSON.stringify(r).includes("UNRECORDED"),false);
  assert.ok(Buffer.byteLength(JSON.stringify(r))<DIAGNOSTIC_BYTES);
  const dir=mkdtempSync(join(tmpdir(),"sp218-bounded-"));
  try{
    const file=join(dir,"measurement.jsonl");
    appendRewardDiagnostic(file,r);
    appendRewardDiagnostic(file,{kind:"ordinary-step-refusal",oversize:secret});
    const lines=readFileSync(file,"utf8").trimEnd().split("\n");
    assert.equal(lines.length,2);
    assert.ok(lines.every(line=>Buffer.byteLength(line+"\n")<=DIAGNOSTIC_BYTES));
    assert.equal(JSON.parse(lines[0]).marker,"MEASUREMENT-ONLY");
    assert.equal(JSON.parse(lines[1]).kind,"diagnostic-size-limit");
    assert.equal(lines.join("").includes("UNRECORDED"),false);
  }finally{rmSync(dir,{recursive:true,force:true});}
});

test("finalized V3 collection must leave the full funding and operation reserve",async()=>{
  const receipt={floor:{0:{nonce:30}}};
  let remaining=240000;
  const collect=async()=>{remaining=220000;return receipt;};
  assert.equal(await approveFinalizedV3Start(collect,()=>remaining,220),receipt);
  remaining=240000;
  const late=async()=>{remaining=219999;return receipt;};
  await assert.rejects(approveFinalizedV3Start(late,()=>remaining,220),
    {message:"ordinary procedure budget insufficient before funding"});
  await assert.rejects(approveFinalizedV3Start(async()=>{throw Error("missing native finality");},
    ()=>240000,220),{message:"missing native finality"});
});

test("guardian proof uses only the bound ordinary shard observer and exact root",async()=>{
  const roles=[0,1,2,RM].map((s,i)=>({id:"observer"+i,argv:["-destination-shard-as-observer",
    s===RM?"metachain":String(s),"-rest-api-interface","127.0.0.1:"+(10000+i)]}));
  const query={rootHash:RH("d"),address:"erd1"+"q".repeat(58)};
  const proof={proofs:{mainProof:["aa"],dataTrieProof:["bb"]},value:"ff",dataTrieRootHash:RH("e")};
  let body=proof, requests=0;
  const read=createOrdinaryObserverReader({roles},async(url,opts)=>{
    requests++;
    assert.equal(url,"http://127.0.0.1:10000/proof/root-hash/"+query.rootHash+"/address/"+query.address+
      "/key/454c524f4e44677561726469616e73");
    assert.equal(opts.method,"GET");
    assert.equal(opts.redirect,"error");
    return {ok:true,json:async()=>({code:"successful",data:body})};
  });
  assert.deepEqual(await read(0,"guardian-proof",query),proof);
  await assert.rejects(read(RM,"guardian-proof",query),/native guardian proof request differs/);
  await assert.rejects(read(0,"guardian-proof",{...query,rootHash:"stale"}),/native guardian proof request differs/);
  assert.equal(requests,1);
  body={...proof,proofs:{...proof.proofs,mainProof:["bad"]}};
  assert.equal(await read(0,"guardian-proof",query),undefined);
  body={...proof,proofs:{...proof.proofs,dataTrieProof:Array(67).fill("aa")}};
  assert.equal(await read(0,"guardian-proof",query),undefined);
});

test("guardian carrier retains native bytes only from its selected shard and canonical hash",async()=>{
  const roles=[0,1,2,RM].map((s,i)=>({id:"observer"+i,argv:["-destination-shard-as-observer",
    s===RM?"metachain":String(s),"-rest-api-interface","127.0.0.1:"+(10000+i)]}));
  const hash=RH("c"), encoded=Buffer.from([0,1,2,3]).toString("base64");
  let raw=encoded, requests=0;
  const read=createOrdinaryObserverReader({roles},async(url,opts)=>{
    requests++;
    assert.equal(url,"http://127.0.0.1:10002/internal/raw/shardblock/by-hash/"+hash);
    assert.equal(opts.method,"GET");
    assert.equal(opts.redirect,"error");
    return {ok:true,json:async()=>({code:"successful",data:{block:raw}})};
  });
  assert.equal(await read(2,"guardian-carrier",hash),encoded);
  await assert.rejects(read(RM,"guardian-carrier",hash),/native guardian carrier request differs/);
  await assert.rejects(read(2,"guardian-carrier","stale"),/native guardian carrier request differs/);
  assert.equal(requests,1);
  for (const invalid of [undefined,"%%%?","AAAA".repeat(16385)]) {
    raw=invalid;
    assert.equal(await read(2,"guardian-carrier",hash),undefined);
  }
});
