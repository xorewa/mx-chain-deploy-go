// Sealed synthetic ordinary runner. No private key leaves this process.
import {Account, Address, AddressComputer, KeyPair, ProxyNetworkProvider, Transaction} from "@multiversx/sdk-core";
import {createChainTransport} from "./dist/chain-transport.js";
import {createOrdinaryObserverReader, collectOrdinaryRaw} from "./sp218-canonical.mjs";
import {observeOrdinary} from "./ordinary-observation.mjs";
import {createHash} from "node:crypto";
import {readFile,lstat} from "node:fs/promises";
import {spawnSync} from "node:child_process";
import {createInterface} from "node:readline";
import {fileURLToPath} from "node:url";
import {join,dirname,resolve,isAbsolute} from "node:path";
import {requireOrdinary, checkFresh, checkFunding, selectedSetupPrestate, checkFeatureActivation, checkDisabledSetupWindow, featureFinalNonce, runSteps, observeSelectedOutcome, readRetainedAt, observeGuardianActivation, requireNativeAPIResponse, readCanonicalVMQueryBlock, appendRewardDiagnostic, requireRewardReadback, rewardRootReadback, rewardQueryCoordinate, guardianProjectDiagnostic, ordinaryReadStageReason, ordinaryReadRefusalDiagnostic, stepRefusalDiagnostic, projectionRootReadback, readProjectionBlock, rewardRootDiagnostic, diagnosticSpec, diagnosticPoint, approveFinalizedV3Start, corruptGuardianSignature, observeNativeReassignment, selectedFundingSources} from "./sp218-runner-core.mjs";

const META=4294967295, shards=[0,1,2,META], base="http://127.0.0.1:7950";
const json=v=>JSON.stringify(v,(_,x)=>typeof x==="bigint"?x.toString():x);
const emit=v=>{const line=json(v)+"\n";process.stdout.write(line);return sha(Buffer.from(line));};
const sha=b=>createHash("sha256").update(b).digest("hex");
const pkg=process.env.RWA_DRWA_LOCALNET_PACKAGE, manifestFile=process.env.RWA_DRWA_LOCALNET_MANIFEST;
const bindings={}, wallets={};
const bridge=fileURLToPath(new URL("./sp218_observations.py",import.meta.url));
function rpc(command, rest={}, refused) {
  const r=spawnSync("/usr/bin/python3",["-I","-B",bridge,"rpc"],
    {input:json({command,bindings,...rest}),encoding:"utf8",timeout:5000,maxBuffer:32*1024*1024});
  if(r.status!==0&&refused)refused(r);
  requireOrdinary(r.status===0,"ordinary predicate refused: "+command);
  return JSON.parse(r.stdout);
}
const deadline=Number(process.env.RWA_SP218_DEADLINE_MS);
const left=()=>{requireOrdinary(Number.isSafeInteger(deadline)&&Date.now()<deadline,"sealed procedure budget exhausted");return deadline-Date.now();};
const sleep=async ms=>{requireOrdinary(left()>ms,"sealed procedure budget exhausted");await new Promise(r=>setTimeout(r,ms));};
async function get(url,method="GET",body=null,operation="ordinary read") {
  requireOrdinary(/^http:\/\/127\.0\.0\.1:(7950|1000[0-3]|950[0-7])\//.test(url),"nonlocal read refused");
  const response=await fetch(url,{method,body:body===null?undefined:json(body),headers:body===null?undefined:{"Content-Type":"application/json"},
    redirect:"error",signal:AbortSignal.timeout(Math.min(5000,left()))});
  return requireNativeAPIResponse(response,operation);
}
async function poll(fn) {
  for(;;) {
    left();
    try {return await fn();} catch {await sleep(1000);}
  }
}
async function main() {
  requireOrdinary(process.env.RWA_CHAIN_PROVIDER_URL===base&&process.env.RWA_CHAIN_EXPECTED_ID==="local-testnet","ordinary namespace/provider selection differs");
  const rawManifest=await readFile(manifestFile), manifest=JSON.parse(rawManifest);
  requireOrdinary(pkg===(manifest.package_root==="package" ? resolve(dirname(manifestFile),"package") : (isAbsolute(manifest.package_root) ? manifest.package_root : null))&&sha(rawManifest)===process.env.RWA_SP218_MANIFEST_SHA256,"manifest differs");
  const segment=rpc("segment",{name:manifest.sp218_observation_segment});
  const setupPath=process.env.RWA_SP218_SETUP_RECEIPT;
  const setupPin=process.env.RWA_SP218_SETUP_RECEIPT_SHA256;
  let setupReceipt=null;
  let setupRaw=null;
  if(manifest.sp218_account_mode==="marked"||
     (manifest.sp218_account_mode==="unmarked"&&manifest.sp218_feature_mode==="enabled")){
    requireOrdinary(setupPath&&/^[0-9a-f]{64}$/.test(setupPin??""),"reviewed native setup receipt absent");
    const info=await lstat(setupPath);
    requireOrdinary(info.isFile()&&!info.isSymbolicLink(),"native setup receipt file differs");
    const raw=await readFile(setupPath);
    requireOrdinary(sha(raw)===setupPin,"native setup receipt hash differs");
    setupRaw=raw;
    setupReceipt=JSON.parse(raw);
  }else requireOrdinary(!setupPath&&!setupPin,"unexpected native setup receipt");
  const setupAccounts=selectedSetupPrestate(manifest,segment,sha(rawManifest),setupReceipt);
  const read=createOrdinaryObserverReader(manifest);
  const computer=new AddressComputer(3);
  // stdout is the JSON line protocol read by sp218-session.py. Without a
  // clientName, sdk-core 15.4.1 networkProviders/userAgent.js console.logs a
  // plain-text notice to stdout, which the session refuses as a transcript row.
  const provider=new ProxyNetworkProvider(base,{maxRedirects:0,proxy:false,clientName:"sp218-ordinary-runner"});
  const transport=createChainTransport({gatewayUrl:base,expectedChainId:"local-testnet"},()=>provider);
  const net=await provider.getNetworkConfig();
  requireOrdinary(net.chainID==="local-testnet","ordinary chain differs");
  const network={...net.raw};
  const rawRoleStatus=async()=>{
    const expected=[...Array.from({length:4},(_,i)=>["observer"+i,10000+i]),
      ...Array.from({length:8},(_,i)=>["validator"+i,9500+i])];
    requireOrdinary(manifest.roles.length===expected.length,"sealed role roster differs");
    const rows=await Promise.all(expected.map(async ([id,port])=>{
      const role=manifest.roles.find(r=>r.id===id);
      const index=role?.argv.indexOf("-rest-api-interface");
      requireOrdinary(index>=0&&role.argv.lastIndexOf("-rest-api-interface")===index&&role.argv[index+1]==="127.0.0.1:"+port,
        "sealed role endpoint differs");
      const metrics=(await get("http://127.0.0.1:"+port+"/node/status")).data.metrics;
      requireOrdinary(metrics.erd_chain_id==="local-testnet","runtime role chain differs");
      return [id,metrics];
    }));
    return Object.fromEntries(rows);
  };
  const roleStatus=async()=>{const rows=await rawRoleStatus();
    requireOrdinary(Object.values(rows).every(m=>m.erd_is_syncing===0),"runtime role not ready");return rows;};
  const rolesBefore=await poll(roleStatus);

  async function member(path) {
    const data=await readFile(join(pkg,path));
    requireOrdinary(sha(data)===manifest.members[path]?.sha256,"sealed member differs");
    return data;
  }
  let featureActivation=null;
  if(manifest.sp218_feature_mode!==undefined){
    const candidate=manifest.schema==="f3-sealed-localnet-manifest-v1";
    requireOrdinary(candidate||manifest.schema==="sp218-upstream-reference-v1",
      "selected native feature arm differs");
    const names=["enableEpochs.toml","enableRounds.toml",...(candidate?["drwa.toml"]:[])];
    const config=Object.fromEntries(await Promise.all(names.map(async name=>
      [name,(await member("node/config/"+name)).toString()])));
    const selected=rpc("feature-config",{config,candidate,mode:manifest.sp218_feature_mode});
    for(;;){
      left();
      const points=await Promise.all(shards.map(async shard=>{
        const status=await read(shard,"status"),nonce=featureFinalNonce(status,shard);
        return nonce===null?null:{shard,status,block:await read(shard,"block",nonce)};
      }));
      if(points.some(point=>point===null)){
        await sleep(1000);continue;
      }
      if(checkFeatureActivation(manifest.sp218_feature_mode,selected,points)){
        featureActivation={config:selected,points};break;
      }
      await sleep(1000);
    }
  }
  const genesis=JSON.parse(await member("node/config/genesis.json"));
  const nodes=JSON.parse(await member("node/config/nodesSetup.json"));
  await member("node/config/walletKey.pem");
  const donors=[];
  for(let i=0;i<genesis.length;i++){
    const a=await Account.newFromPem(join(pkg,"node/config/walletKey.pem"),i);
    if(genesis.some(x=>x.address===a.address.toBech32()&&BigInt(x.balance)>0n))donors.push(a);
  }
  const guardian_proof=segment.steps.some(step=>step.id==="guardian.replace");
  for(const role of ["observer","validator"]){
    const config=(await member("node/config/config_"+role+".toml")).toString();
    network.selectedGuardianDelay=rpc("guardian-config",{config,guardian_proof});
  }
  let v3Activation, v3Floor;
  if(segment.finalized_v3){
    requireOrdinary(process.env.RWA_SP218_PAIRED_INPUT==="1","finalized V3 requires paired input");
    const candidate=manifest.schema==="f3-sealed-localnet-manifest-v1";
    requireOrdinary(candidate||manifest.schema==="sp218-upstream-reference-v1","finalized V3 arm differs");
    const names=["enableEpochs.toml","enableRounds.toml",...(candidate?["drwa.toml"]:[])];
    const config=Object.fromEntries(await Promise.all(names.map(async name=>[name,(await member("node/config/"+name)).toString()])));
    v3Activation=rpc("v3-config",{config,candidate});
  }
  const verifyV3Read=(block,status,rootProof)=>{
    if(v3Activation)rpc("v3-read",{read:{block,status,rootProof},config:v3Activation,floor:v3Floor});
  };
  const cost=(await member("node/config/systemSmartContractsConfig.toml")).toString().match(/^\s*BaseIssuingCost\s*=\s*"([0-9]+)"/m);
  requireOrdinary(cost,"ordinary issuing cost unavailable");
  // Large values travel as decimal strings, not JS Number.
  bindings.$issue_cost=cost[1];
  bindings.$metadata_hash=sha(Buffer.from("ordinary metadata"));
  const system=new Address(Uint8Array.from([...Array(9).fill(0),1,...Array(19).fill(0),2,255,255]));
  bindings["$wallet:esdt-system"]=system.toBech32();bindings["$shard:esdt-system"]=META;
  const deployAddress=new Address(new Uint8Array(32));
  bindings["$wallet:deploy"]=deployAddress.toBech32();
  bindings["$shard:deploy"]=0;
  for(const [kind,digest] of Object.entries({
    first:"f2feb288a74cbbecea3ff0e569d3e72f0b875997262d0d04a44b5ad93e20857a",
    second:"a060fd7b0e376dba4e3c28aadd097043461a83425d280a1c8237fdcfa0bce45b"})){
    if(segment.name.startsWith("ac-contract-")){
      const wasm=await readFile(new URL("./"+kind+"-contract.wasm",import.meta.url));
      requireOrdinary(sha(wasm)===digest,"sealed ordinary WASM differs");
      bindings["$wasm:"+kind]=wasm.toString("hex");
    }
  }
  const shardFor={issuer:0,same:0,remote1:1,remote2:2};
  const input=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
  async function pairedRelease(id,emitted){
    if(process.env.RWA_SP218_PAIRED_INPUT!=="1")return;
    const next=await input.next();
    requireOrdinary(!next.done,"paired step release absent");
    const answer=JSON.parse(next.value);
    requireOrdinary(answer?.pair_release===id&&answer?.sha256===emitted,
      "paired step release differs");
  }
  let shared=null;
  if(process.env.RWA_SP218_PAIRED_INPUT==="1"){
    const line=await input.next();
    requireOrdinary(!line.done,"paired input absent");
    shared=JSON.parse(line.value);
    requireOrdinary(Object.keys(shared).sort().join(",")===segment.wallets.slice().sort().join(",")&&
      Object.values(shared).every(x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x)),"paired input shape differs");
  }
  for(const name of segment.wallets){
    let fresh;
    for(let i=0;i<(shared?1:128);i++){
      fresh=Account.newFromKeypair(shared?KeyPair.newFromBytes(Buffer.from(shared[name],"hex")):KeyPair.generate());
      if(computer.getShardOfAddress(fresh.address)===shardFor[name])break;
      fresh=null;
    }
    requireOrdinary(fresh,"fresh runtime wallet unavailable");
    wallets[name]=fresh;bindings["$wallet:"+name]=fresh.address.toBech32();
    bindings["$address:"+name]=fresh.address.toHex();bindings["$shard:"+name]=shardFor[name];
  }
  shared=null;
  const selected=segment.wallets.map(x=>bindings["$wallet:"+x]);
  const rewardDiagnostic=manifest.schema==="MEASUREMENT-ONLY-sp218-runtime-v1"?
    process.env.RWA_SP218_REWARD_DIAGNOSTICS_FILE:null;
  async function stakeEvidence(phase){
    const direct=(await get("http://127.0.0.1:10003/network/direct-staked-info","GET",null,"direct-staked-info")).data.list;
    const delegated=(await get("http://127.0.0.1:10003/network/delegated-info","GET",null,"delegated-info")).data.list;
    // Pinned upstream staking.go getRewardAddress returns the hexadecimal
    // native reward address for each BLS key. Read at one final meta root.
    const {block,status}=await readCanonicalVMQueryBlock(read,META,sleep);
    const staking=new Address(Uint8Array.from([...Array(9).fill(0),1,...Array(20).fill(0),255,255])).toBech32();
    let rewards, roots;
    try {roots=await rewardRootReadback(read,block);} catch {roots={unavailable:true};}
    verifyV3Read(block,status,roots);
    try {
    rewards=await Promise.all(nodes.initialNodes.map(async (n,index)=>{
      const body={scAddress:staking,funcName:"getRewardAddress",args:[n.pubkey],value:"0",shouldBeSynced:true,sameScState:true};
      const response=await get("http://127.0.0.1:10003/vm-values/query?blockHash="+block.hash,"POST",body,"reward-address");
      const data=response.data, out=data.data;
      requireRewardReadback(data,block,roots,rewardDiagnostic?operands=>appendRewardDiagnostic(rewardDiagnostic,
        {kind:"reward-operands",phase,index,...operands}):null);
      const hex=Buffer.from(out.returnData[0],"base64").toString("ascii");
      requireOrdinary(/^[0-9a-f]{64}$/.test(hex),"native reward address format differs");
      return {pubkey:n.pubkey,address:Address.newFromHex(hex).toBech32(),body,response};
    }));
    } finally {
      if(rewardDiagnostic){
        appendRewardDiagnostic(rewardDiagnostic,{kind:"reward-roots",phase,...rewardRootDiagnostic(block,roots,rewardQueryCoordinate(block,roots))});
      }
    }
    checkFresh(selected,genesis,nodes,direct,delegated,rewards);
    return {direct,delegated,rewards,block,status,selected,rootProof:roots};
  }
  if(v3Activation){
    const receipt=await approveFinalizedV3Start(()=>poll(async()=>{
      const rows=await Promise.all(shards.map(async shard=>{
        const {block,status}=await readProjectionBlock(read,shard,0);
        const rootProof=await projectionRootReadback(read,block,sleep);
        return {block,status,rootProof};
      }));
      return {rows,floor:rpc("v3-floor",{rows,config:v3Activation})};
    }),left,segment.planning_seconds);
    v3Floor=receipt.floor;
    emit({kind:"sp218-v3-floor",manifest_sha256:sha(rawManifest),rows:receipt.rows});
  }
  const stakeBefore=await stakeEvidence("before-funding");
  let pending={};
  const measuredReadRefusals=new Set();
  const retainReadRefusal=(spec,record)=>{
    if(!rewardDiagnostic)return;
    const key=json([spec.kind,spec.wallet,spec.token,record.reason,record.stage]);
    if(measuredReadRefusals.has(key))return;
    measuredReadRefusals.add(key);
    appendRewardDiagnostic(rewardDiagnostic,record);
  };
  async function observeRead(spec,minimum={}){
    const shard=spec.kind==="properties"||spec.kind==="meta_roles"?META:bindings["$shard:"+spec.wallet];
    const readBlock=()=>readProjectionBlock(read,shard,minimum[shard]??0);
    const readAt=async({block,status})=>{
      let stage="root-proof";
      try {
        const rootProof=await projectionRootReadback(read,block,sleep);
        verifyV3Read(block,status,rootProof);
        stage="read-request";
        const request=rpc("read",{spec,block_hash:block.hash});
        stage="native-read";
        const response=await get(request[1],request[0],request[2]);
        const observed={request,response,block,status,rootProof};
        stage="project";
        const projection=rpc("project",{spec,observation:observed},
          rewardDiagnostic?r=>{
            if(spec.kind==="guardian")appendRewardDiagnostic(rewardDiagnostic,guardianProjectDiagnostic(spec,observed,bindings,r));
            else retainReadRefusal(spec,ordinaryReadRefusalDiagnostic(spec,observed,r));
          }:undefined);
        return {observed,projection};
      } catch(error) {
        if(stage!=="project")retainReadRefusal(spec,{kind:"ordinary-read-stage-refusal",stage,
          reason:ordinaryReadStageReason(error),
          spec:diagnosticSpec(spec),block:diagnosticPoint(block)});
        throw error;
      }
    };
    if(spec.kind==="guardian"&&spec.expected.activated){
      const prior=pending[spec.wallet];
      requireOrdinary(prior,"guardian activation has no preceding pending observation");
      return observeGuardianActivation(prior.activationEpoch,()=>poll(readBlock),readAt,sleep);
    }
    return poll(async()=>readAt(await readBlock()));
  }
  const reads=async (specs,minimum={})=>Promise.all(specs.map(s=>observeRead(s,minimum)));
  async function requireDisabledBeforeOriginal(){
    if(manifest.sp218_feature_mode!=="disabled"||manifest.schema!=="f3-sealed-localnet-manifest-v1")return;
    requireOrdinary(featureActivation,"disabled native activation proof absent");
    const points=await Promise.all(shards.map(async shard=>{
      const {block,status}=await readProjectionBlock(read,shard,0);
      return {shard,block,status};
    }));
    checkDisabledSetupWindow(featureActivation.config,points);
  }
  function minimum(row){const out={};for(const l of [...row.canonical_legs,...row.result_legs]){
    const b=l.execution_block??l.block;out[b.shard]=Math.max(out[b.shard]??0,b.nonce);
  }return out;}

  async function execute(tx, signer, guardian, relayer, expectedStatus="success", expectedHistory="success", signatureMode="valid"){
    left();
    await requireDisabledBeforeOriginal();
    tx.signature=await signer.signTransaction(tx);
    if(guardian)tx.guardianSignature=await guardian.signTransaction(tx);
    if(signatureMode==="invalid-guardian"){
      requireOrdinary(guardian&&expectedStatus!=="success","hostile guardian selection differs");
      tx.guardianSignature=corruptGuardianSignature(tx.guardianSignature);
    }else requireOrdinary(signatureMode==="valid","unknown ordinary signature selection");
    if(relayer)tx.relayerSignature=await relayer.signTransaction(tx);
    const request=tx.toSendable();
    const hash=await transport.sendTransaction(tx); // Exactly one submission.
    requireOrdinary(/^[0-9a-f]{64}$/.test(hash),"ordinary submission hash differs");
    emit({kind:"sp218-submitted",hash});
    const terminal=expectedStatus==="success" ? await observeOrdinary(transport,tx,hash,sleep,25) :
      await observeSelectedOutcome(transport,tx,hash,sleep,expectedStatus,expectedHistory);
    const process_status=(await get(base+"/transaction/"+hash+"/process-status")).data;
    const history=(await get(base+"/transaction/"+hash+"?withResults=true")).data.transaction;
    const identity={hash,terminalBlockHash:terminal.blockHash,nonce:Number(tx.nonce),
      sourceShard:history.sourceShard,destinationShard:history.destinationShard};
    const legs=await collectOrdinaryRaw(read,identity,sleep,25,expectedHistory,expectedStatus,notarizationDiagnostics);
    const ordered_results=history.smartContractResults??[];
    const ordered_logs=[history.logs??null,...ordered_results.map(x=>x.logs??null)];
    const receipt_commitments=[...legs.canonical_legs,...legs.result_legs].map(x=>rpc("receipt",{block:x.block,execution_block:x.execution_block??x.block,execution_native_header:x.execution_native_header}));
    return {request,history,process_status,...legs,ordered_results,ordered_logs,receipt_commitments};
  }
  const notarizationDiagnostics=o=>appendRewardDiagnostic(rewardDiagnostic,{kind:"canonical-notarization",...o});
  if(rewardDiagnostic) notarizationDiagnostics.coordinateDiagnostic=o=>
    appendRewardDiagnostic(rewardDiagnostic,{kind:"canonical-notarization-native-coordinate",...o});
  const funding=[];
  if(manifest.sp218_account_mode==="unmarked"&&manifest.sp218_feature_mode!==undefined){
    const nativeReads=[];
    const tokenReads=[];
    for(const name of segment.wallets){
      let accountObserved;
      for(const kind of ["account","guardian"]){
        const spec={kind,wallet:name,token:null,nonce:null,expected:kind==="account"?{}:{guarded:false}};
        const result=await observeRead(spec);
        if(kind==="account"){
          accountObserved=result.observed;
          const expected=setupAccounts[name]??{nonce:0,balance:"0"};
          requireOrdinary(result.projection.nonce===expected.nonce&&
            result.projection.balance===expected.balance,
            "paired issuer or wallet native prestate differs from setup");
        }
        nativeReads.push({spec,observed:result.observed,projection:result.projection});
      }
      const shard=bindings["$shard:"+name],port=10000+shards.indexOf(shard);
      requireOrdinary(port>=10000&&port<=10003,"selected token observer differs");
      const coordinate=accountObserved?.response?.data?.blockInfo;
      requireOrdinary(/^[0-9a-f]{64}$/.test(coordinate?.hash??""),"selected account root unavailable");
      const response=await get(`http://127.0.0.1:${port}/address/${bindings["$wallet:"+name]}/esdt?blockHash=${coordinate.hash}`);
      requireOrdinary(response.data?.blockInfo?.hash===coordinate.hash&&
        response.data?.blockInfo?.rootHash===coordinate.rootHash&&
        response.data?.blockInfo?.nonce===coordinate.nonce&&
        Object.keys(response.data?.esdts??{unexpected:1}).length===0,
        "paired native ordinary token prestate differs");
      // The role registry lives in the ESDT system account on the metachain.
      // A shard account block hash is not a valid metachain query coordinate.
      const roles=await get(`http://127.0.0.1:10003/address/${bindings["$wallet:"+name]}/esdts/roles?onFinalBlock=true`,
        "GET",null,"ordinary role prestate");
      const roleInfo=roles.data?.blockInfo;
      // api.BlockInfo.Nonce has `omitempty`: genesis nonce zero is absent.
      const roleNonce=roleInfo?.nonce??0;
      requireOrdinary(roles.data?.roles&&Object.keys(roles.data.roles).length===0,
        "paired native ordinary role inventory differs");
      requireOrdinary(Number.isSafeInteger(roleNonce)&&roleNonce>=0,
        "paired native ordinary role metachain nonce unavailable");
      requireOrdinary(/^[0-9a-f]{64}$/.test(roleInfo?.hash??""),
        "paired native ordinary role metachain hash unavailable");
      requireOrdinary(/^[0-9a-f]{64}$/.test(roleInfo?.rootHash??""),
        "paired native ordinary role metachain root unavailable");
      const roleStatus=(await get("http://127.0.0.1:10003/network/status","GET",null,
        "ordinary role finality")).data.status;
      requireOrdinary(Number.isSafeInteger(roleStatus?.erd_highest_final_nonce)&&
        roleStatus.erd_highest_final_nonce>=roleNonce,
        "paired native ordinary role metachain finality unavailable");
      tokenReads.push({wallet:name,response,roles,role_status:roleStatus});
    }
    const emptyTokenState=sha(Buffer.from(JSON.stringify(Object.fromEntries([...segment.wallets].sort().map(name=>[name,{}])))));
    requireOrdinary(!setupReceipt||setupReceipt.ordinary_token_state_sha256===emptyTokenState,
      "selected ordinary token state receipt differs from native reads");
    await pairedRelease("prestate",emit({kind:"sp218-prestate",id:"prestate",
      manifest_sha256:sha(rawManifest),segment:segment.name,bindings,reads:nativeReads,
      token_reads:tokenReads,setup_token_state_sha256:emptyTokenState}));
  }
  const reserve=(BigInt(cost[1])+BigInt(network.erd_max_gas_per_transaction)*BigInt(network.erd_min_gas_price))*BigInt(segment.steps.length+1);
  const fundingFee=BigInt(net.minGasLimit)*BigInt(net.minGasPrice);
  const fundingSources=selectedFundingSources(genesis,address=>computer.getShardOfAddress(Address.newFromBech32(address)),
    segment.wallets.map(name=>({name,shard:shardFor[name]})),reserve,fundingFee);
  if(manifest.sp218_donor_public){
    requireOrdinary(fundingSources[2]===manifest.sp218_donor_public.record.address&&
      BigInt(manifest.sp218_donor_public.record.allocation_wei)>=reserve+fundingFee,
      "selected shard-2 donor record differs");
  }
  for(const name of segment.wallets) {
    const a=wallets[name], donor=donors.find(d=>d.address.toBech32()===fundingSources[shardFor[name]]);
    requireOrdinary(donor,"sealed same-shard funding donor missing");
    const spec={kind:"account",wallet:name,token:null,nonce:null,expected:{}};
    const before=await observeRead(spec);
    const expectedPrestate=setupAccounts[name];
    requireOrdinary(before.projection.nonce===(expectedPrestate?.nonce??0)&&
      before.projection.balance===(expectedPrestate?.balance??"0"),
      "issuer or holder prestate differs from setup receipt");
    // Derived upper reserve: all segment issue costs plus worst permitted gas
    // for each segment transaction, no programme value.
    const tx=new Transaction({sender:donor.address,receiver:a.address,nonce:await transport.getAccountNonce(donor.address.toBech32()),
      value:reserve,gasLimit:net.minGasLimit,gasPrice:net.minGasPrice,chainID:net.chainID,version:Number(network.erd_min_transaction_version)});
    const row=await execute(tx,donor);
    const after=await observeRead(spec,minimum(row));
    checkFunding(row,before,after,reserve,shardFor[name],donor.address.toBech32(),a.address.toBech32(),expectedPrestate);
    funding.push({name,row,before,after});
  }
  const stakeAfter=await stakeEvidence("after-funding");
  const fundingRow={kind:"sp218-funding",manifest_sha256:sha(rawManifest),segment:segment.name,bindings,funding,stakeBefore,stakeAfter,network,rolesBefore,binary_sha256:manifest.members["node/node"].sha256,native_identity:manifest.native_package_identity.sha256,node_commit:manifest.node.commit};
  if(setupRaw){fundingRow.setupReceiptRawBase64=setupRaw.toString("base64");fundingRow.setupReceiptSHA256=setupPin;}
  if(featureActivation)fundingRow.featureActivation=featureActivation;
  await pairedRelease("funding",emit(fundingRow));
  async function collectGuardianReplacement(step,row) {
    if(step.id!=="guardian.replace")return;
    const coordinate=rpc("guardian-coordinate",{row});
    const {proof,carrierBytes}=await poll(async()=>{
      const [proof,carrierBytes]=await Promise.all([
        read(coordinate.shard,"guardian-proof",{rootHash:coordinate.rootHash,address:bindings["$wallet:same"]}),
        read(coordinate.shard,"guardian-carrier",coordinate.carrier.hash),
      ]);
      requireOrdinary(proof&&carrierBytes,"native immediate guardian proof or carrier unavailable");
      return {proof,carrierBytes};
    });
    row.guardianReplacement={coordinate,proof,carrierBytes};
  }
  const retainedBindings=new Map();
  const adapter={
    async transaction(step){
      const before=(await reads(step.before)).map(x=>x.observed);
      if(step.creates==="contract"){
        requireOrdinary(step.sender==="issuer"&&step.receiver==="deploy"&&
          step.id.match(/^[AC]\.deploy\.(first|second)$/),"ordinary deployment selection differs");
        const label=step.id.replace(".deploy.",".");
        const nonce=await transport.getAccountNonce(wallets.issuer.address.toBech32());
        const address=computer.computeContractAddress(wallets.issuer.address,BigInt(nonce));
        requireOrdinary(computer.getShardOfAddress(address)===shardFor.issuer,
          "ordinary contract shard differs");
        bindings["$wallet:"+label]=address.toBech32();
        bindings["$address:"+label]=address.toHex();
        bindings["$shard:"+label]=shardFor.issuer;
      }
      const beforeBindings={...bindings};
      const wire=rpc("materialize",{step,network});
      wire.nonce=Number(await transport.getAccountNonce(wire.sender));
      const tx=Transaction.newFromPlainObject(wire);
      const row=await execute(tx,wallets[step.sender],wallets[step.guardian],wallets[step.relayer],step.expected_status,step.expected_history_status,step.signature_mode);
      Object.assign(bindings,rpc("created",{step,row}));
      row.before=before;
      row.after=(await reads(step.after,minimum(row))).map(x=>x.observed);
      await collectGuardianReplacement(step,row);
      const verified=rpc("step",{step,row,network,wallets:segment.wallets,bindings:beforeBindings},
        rewardDiagnostic?r=>appendRewardDiagnostic(rewardDiagnostic,stepRefusalDiagnostic(step,row,r)):undefined);
      retainedBindings.set(row.history.hash,beforeBindings);
      if(step.function==="SetGuardian" && !step.guardian && step.expected_status==="success") {
        for(let i=0;i<step.after.length;i++) if(step.after[i].kind==="guardian")
          pending[step.after[i].wallet]=verified.after[i].pendingGuardian;
      }
      return row;
    },
    async submissionRefusal(step){
      await requireDisabledBeforeOriginal();
      const before=(await reads(step.before)).map(x=>x.observed);
      const beforeBindings={...bindings};
      const wire=rpc("materialize",{step,network});
      wire.nonce=Number(await transport.getAccountNonce(wire.sender));
      const tx=Transaction.newFromPlainObject(wire);
      tx.signature=await wallets[step.sender].signTransaction(tx);
      if(step.guardian)tx.guardianSignature=await wallets[step.guardian].signTransaction(tx);
      if(step.signature_mode==="invalid-guardian"){
        requireOrdinary(step.guardian,"hostile guardian selection differs");
        tx.guardianSignature=corruptGuardianSignature(tx.guardianSignature);
      }else requireOrdinary(step.signature_mode==="valid","unknown ordinary signature selection");
      if(step.relayer)tx.relayerSignature=await wallets[step.relayer].signTransaction(tx);
      const request=tx.toSendable();
      let accepted,rejection;
      try {accepted=await transport.sendTransaction(tx);}
      catch(error){
        const status=error?.status??error?.statusCode??error?.response?.status??0;
        rejection={name:String(error?.name??"Error").slice(0,80),
          message:String(error?.message??error).slice(0,512),
          status:Number.isSafeInteger(status)?status:0};
      }
      requireOrdinary(!accepted && rejection,"expected ordinary submission refusal accepted or unobserved");
      const row={request,submission_error:rejection,before,
        after:(await reads(step.after)).map(x=>x.observed),
        ordered_results:[],ordered_logs:[],receipt_commitments:[]};
      rpc("submission-refusal",{step,row,network,wallets:segment.wallets,bindings:beforeBindings});
      return row;
    },
    async read(specs){const result=await reads(specs);const value=result.map(x=>x.projection);
      if(specs.some(s=>s.kind==="guardian"&&s.expected.activated))
        pending=rpc("activation",{step:{reads:specs},values:value,pending});
      return {observations:result.map(x=>x.observed),value};},
    async restart(step){
      emit({kind:"sp218-restart-request",part:segment.op05_part});
      const answer=await input.next();requireOrdinary(!answer.done,"restart response absent");
      const record=JSON.parse(answer.value);
      rpc("restart",{part:segment.op05_part,record});
      return record;
    },
    async roleMode(step){
      const binary_sha256=manifest.members["node/node"].sha256;
      if(step.role==="selected-config")return {role:step.role,binary_sha256,
        config_sha256:Object.fromEntries(["observer","validator"].map(kind=>
          [kind,manifest.members["node/config/config_"+kind+".toml"].sha256])),
        network:Object.fromEntries(["erd_chain_id","erd_min_gas_price","erd_max_gas_per_transaction",
          "erd_min_transaction_version","selectedGuardianDelay"].map(k=>[k,network[k]]))};
      const kind=step.role.startsWith("observer")?"observer":"validator";
      return {role:step.role,binary_sha256,
        config_sha256:manifest.members["node/config/config_"+kind+".toml"].sha256,
        metrics:(await roleStatus())[step.role]};
    },
    async reassignment(step){
      const blockAt=async(role,nonce)=>{
        const port=role.startsWith("validator")?9500+Number(role.slice(9)):10000+Number(role.slice(8));
        return (await get("http://127.0.0.1:"+port+"/block/by-nonce/"+nonce)).data.block;
      };
      return observeNativeReassignment(rawRoleStatus,blockAt,sleep,left,step.max_epochs,step.roles.filter(r=>r.startsWith("validator")));
    },
    async retained(row,step){
      const h=row.history;
      const actual=(await get(base+"/transaction/"+h.hash+"?withResults=true")).data.transaction;
      const process_status=(await get(base+"/transaction/"+h.hash+"/process-status")).data;
      const legs=await collectOrdinaryRaw(read,{hash:h.hash,terminalBlockHash:actual.blockHash,nonce:h.nonce,
        sourceShard:h.sourceShard,destinationShard:h.destinationShard},sleep,25,step.expected_history_status,step.expected_status,
        notarizationDiagnostics);
      const results=actual.smartContractResults??[];
      const reread=(spec,previous)=>readRetainedAt(spec,previous,
        spec.kind==="properties"||spec.kind==="meta_roles"?META:bindings["$shard:"+spec.wallet],
        read,(spec,block_hash)=>rpc("read",{spec,block_hash}),
        request=>get(request[1],request[0],request[2]),
        (spec,observation)=>rpc("project",{spec,observation}));
      const before=await Promise.all(step.before.map((spec,i)=>reread(spec,row.before[i])));
      const after=await Promise.all(step.after.map((spec,i)=>reread(spec,row.after[i])));
      const current={request:row.request,history:actual,process_status,...legs,before,after,
        ordered_results:results,ordered_logs:[actual.logs??null,...results.map(x=>x.logs??null)],
        receipt_commitments:[...legs.canonical_legs,...legs.result_legs].map(x=>rpc("receipt",{block:x.block,execution_block:x.execution_block??x.block,execution_native_header:x.execution_native_header}))};
      await collectGuardianReplacement(step,current);
      requireOrdinary(retainedBindings.has(h.hash),"retained original bindings absent");
      rpc("retained",{step,previous:row,actual:current,network,wallets:segment.wallets,bindings:retainedBindings.get(h.hash)});
      return current;
    },
    emit,afterStep:(step,emitted)=>pairedRelease(step.id,emitted),rowBudget:left,
  };
  await runSteps(segment,adapter);
  const stakeFinal=await stakeEvidence("final"),rolesAfter=await poll(roleStatus);
  process.stdin.destroy();
  emit({kind:"sp218-segment",name:segment.name,status:"PASS",manifest_sha256:sha(rawManifest),stakeFinal,rolesAfter});
}
// The failing check is retained (bounded, no key material is ever in a
// message); a FAIL row never passes the session or transcript verifier.
main().catch(e=>{emit({kind:"sp218-segment",status:"FAIL",reason:"ordinary observation refused or unavailable",
  detail:String(e?.message??e).slice(0,300)});process.exitCode=1;});
