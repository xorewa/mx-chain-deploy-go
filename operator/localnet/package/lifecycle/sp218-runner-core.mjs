// Independent deterministic checks for the ordinary sealed runner.
import {isDeepStrictEqual} from "node:util";
import {appendFileSync} from "node:fs";
export function requireOrdinary(ok, message){if(!ok)throw new Error(message);}
// Only fixed operation names and recognized native error categories are
// recorded. Never put the response body, query arguments or account data in
// a refusal transcript. This does not accept any unsuccessful envelope.
const nativeErrorCategories=[
      ["node is not ready yet to process VM Queries","vm query not ready"],
      ["trie operations timeout","trie operations timeout"],
      ["not synced","node not synced"],
      ["not synchronized","node not synchronized"],
      ["missing hash for header nonce","missing hash for header nonce"],
      ["state changed while executing vm query","state changed while executing vm query"],
      ["invalid json request","invalid json request"],
      ["is not a valid address","invalid query address"],
      ["is not a valid hex string","invalid query argument"],
      ["non numeric call value","invalid query call value"],
      ["key not found","key not found"],
      ["block not found","block not found"],
      ["not found","native resource not found"],
      ["does not exist","native resource does not exist"],
      ["root hash","root hash error"],
      ["too many requests","request throttled"],
    ];
export async function requireNativeAPIResponse(response, operation="ordinary read"){
  const label=["direct-staked-info","delegated-info","reward-address"].includes(operation)?operation:"ordinary read";
  if(!response.ok){
    let error="";
    try{error=(await response.json()).error??"";}catch{}
    const reason=nativeErrorCategories.find(([text])=>typeof error==="string"&&error.toLowerCase().includes(text.toLowerCase()))?.[1]??"unclassified native refusal";
    throw new Error("ordinary native API HTTP refusal: "+label+" status="+response.status+" ("+reason+")");
  }
  const envelope=await response.json();
  requireOrdinary(envelope.code==="successful"&&envelope.error==="","ordinary native API refused: "+label);
  return envelope;
}
// Native pre-V3 historical VM queries resolve the requested root through
// the following header (scQueryService.go:377-395). Keep the original
// independently finalized coordinate and wait for its canonical successor;
// never replace the selected block with a newer or older query coordinate.
export async function readCanonicalVMQueryBlock(read, shard, pause){
  const validNonce=n=>Number.isSafeInteger(n)&&n>=0;
  const validHash=h=>typeof h==="string"&&/^[0-9a-f]{64}$/i.test(h);
  const point=(block,nonce)=>requireOrdinary(block?.nonce===nonce&&block.shard===shard&&
    block.status==="on-chain"&&validHash(block.hash),"native query block coordinate differs");
  const initial=await read(shard,"status"), nonce=initial?.erd_highest_final_nonce;
  requireOrdinary(initial?.erd_shard_id===shard&&validNonce(nonce)&&nonce<Number.MAX_SAFE_INTEGER,
    "native query final nonce unavailable");
  const block=await read(shard,"block",nonce);
  point(block,nonce);
  requireOrdinary(validHash(block.stateRootHash),"native query state root unavailable");
  for(;;){
    const status=await read(shard,"status");
    const highest=status?.erd_highest_final_nonce;
    requireOrdinary(status?.erd_shard_id===shard&&validNonce(highest)&&highest>=nonce,
      "native query final nonce regressed");
    if(highest>nonce){
      const successor=await read(shard,"block",nonce+1);
      point(successor,nonce+1);
      const retained=await read(shard,"block",nonce);
      point(retained,nonce);
      requireOrdinary(successor.prevBlockHash===block.hash&&retained.hash===block.hash&&
        retained.stateRootHash===block.stateRootHash,"native query coordinate changed");
      return {block:retained,status};
    }
    await pause(1000);
  }
}
// Diagnostic bounds only. These are not protocol limits or acceptance inputs.
export const DIAGNOSTIC_ITEMS=16, DIAGNOSTIC_BYTES=16384;
export const diagnosticHash=x=>typeof x==="string"&&/^[0-9a-f]{64}$/i.test(x)?x:null;
export const diagnosticNumber=x=>Number.isSafeInteger(x)&&x>=0?x:null;
const diagnosticBool=x=>typeof x==="boolean"?x:null;
const oneOf=(x,values)=>values.includes(x)?x:null;
const diagnosticAmount=x=>typeof x==="string"&&x.length<=80&&/^(0|[1-9][0-9]*)$/.test(x)?x:null;
export const diagnosticCount=x=>Array.isArray(x)?x.length:null;
export const diagnosticList=(x,project)=>Array.isArray(x)?x.slice(0,DIAGNOSTIC_ITEMS).map(project):[];
const textLength=x=>typeof x==="string"?x.length:null;
const statusValue=x=>oneOf(x,["successful","success","fail","invalid","pending","on-chain","reverted"]);
const messageSummary=x=>({empty:x==="",length:textLength(x)});
const vmCode=x=>oneOf(x,["ok","user error","execution failed","out of gas","function not found","wrong signature","contract not found"]);
export const diagnosticPoint=x=>({hash:diagnosticHash(x?.hash),nonce:diagnosticNumber(x?.nonce),
  shard:diagnosticNumber(x?.shard),epoch:diagnosticNumber(x?.epoch)});
const blockInfoSummary=x=>({hash:diagnosticHash(x?.hash),nonce:diagnosticNumber(x?.nonce),rootHash:diagnosticHash(x?.rootHash)});
const expectedCoordinate=x=>x?{version:oneOf(x.version,["v3","pre-v3","pre-v3-scheduled"]),
  ...blockInfoSummary(x),...(x.carrierHash!==undefined?{carrierHash:diagnosticHash(x.carrierHash),carrierNonce:diagnosticNumber(x.carrierNonce)}:{})}:null;
const roleNames=["ESDTRoleLocalMint","ESDTRoleLocalBurn","ESDTRoleNFTCreate","ESDTRoleNFTBurn","ESDTRoleNFTAddQuantity"];
function localRoleValue(value){
  // Only the known ordinary role names encoded as repeated protobuf bytes.
  // A malformed or unexpected record is described by size, never copied.
  if(typeof value!=="string"||value.length>2048||!/^(?:[0-9a-f]{2})*$/.test(value))return null;
  const raw=Buffer.from(value,"hex");
  for(let pos=0;pos<raw.length;){
    if(raw[pos++]!==10||pos===raw.length)return null;
    const size=raw[pos++];
    if(!size||size>raw.length-pos||!roleNames.some(name=>raw.subarray(pos,pos+size).equals(Buffer.from(name))))return null;
    pos+=size;
  }
  return value;
}
const roleList=x=>diagnosticList(x,v=>oneOf(v,roleNames));
export function diagnosticSpec(spec){
  const e=spec?.expected??{};
  // Symbolic plan labels, not addresses, argument bytes or request bodies.
  const token=typeof spec?.token==="string"&&spec.token.length<=64&&/^\$token:[A-Za-z0-9_.-]+$/.test(spec.token)?spec.token:null;
  const expected={};
  for(const k of ["present","absent"])if(Object.hasOwn(e,k))expected[k]=roleList(e[k]);
  for(const k of ["frozen","paused","guarded","activated"])if(Object.hasOwn(e,k))expected[k]=diagnosticBool(e[k]);
  if(Object.hasOwn(e,"balance"))expected.balance=diagnosticAmount(e.balance);
  if(Object.hasOwn(e,"nonce"))expected.nonce=diagnosticNumber(e.nonce);
  return {kind:oneOf(spec?.kind,["roles","meta_roles","properties","balance","metadata","account","guardian"]),
    wallet:oneOf(spec?.wallet,["issuer","same","remote1","remote2"]),token,expected};
}
// Diagnostic receipt only; never changes the reward predicate or accepts a
// refused result. No BLS key, wallet, query arguments or returnData are logged.
// All callers use typed summaries; a final byte cap also bounds nested records.
export function appendRewardDiagnostic(file, record){
  if(!file)return;
  const line=JSON.stringify({...record,marker:"MEASUREMENT-ONLY"})+"\n";
  const bounded=Buffer.byteLength(line)<=DIAGNOSTIC_BYTES?line:
    JSON.stringify({marker:"MEASUREMENT-ONLY",kind:"diagnostic-size-limit",omittedBytes:Buffer.byteLength(line)})+"\n";
  appendFileSync(file,bounded,{mode:0o600});
}
export function rewardRootDiagnostic(block,roots,expected){
  return {selected:{hash:diagnosticHash(block?.hash),nonce:diagnosticNumber(block?.nonce)},
    highest:diagnosticNumber(roots?.status?.erd_highest_final_nonce),expected:expectedCoordinate(expected),
    headerCount:diagnosticCount(roots?.headers),headers:diagnosticList(roots?.headers,({block,native}={})=>({
      ...diagnosticPoint(block),preV3Root:typeof native?.rootHash==="string"&&native.rootHash.length===44?nativeHash(native.rootHash):null,epochChangeProposed:diagnosticBool(native?.epochChangeProposed)}))};
}
export function requireRewardReadback(data,block,roots,record){
  const out=data.data, expected=rewardQueryCoordinate(block,roots);
  if(record)record({expected:{hash:diagnosticHash(block.hash),nonce:diagnosticNumber(block.nonce),stateRootHash:diagnosticHash(block.stateRootHash)},
    queryCoordinate:expectedCoordinate(expected),actual:{...blockInfoSummary(data.blockInfo),
      returnCode:vmCode(out?.returnCode),returnMessage:messageSummary(out?.returnMessage),returnDataLength:diagnosticCount(out?.returnData)}});
  requireOrdinary(expected!==null&&data.blockInfo?.hash===expected.hash&&data.blockInfo?.nonce===expected.nonce&&
    data.blockInfo.rootHash===expected.rootHash&&out?.returnCode==="ok"&&out.returnMessage===""&&out.returnData?.length===1,
    "native reward readback not final");
}

// Native MetaBlockV3 has the mandatory JSON epochChangeProposed boolean,
// unlike MetaBlock, which carries its own rootHash (mx-chain-core-go v1.5.1,
// data/block/metaBlock{,V3}.pb.go). Never infer the version from the public
// block projection or fall back from one native version to the other.
const hash64=h=>typeof h==="string"&&/^[0-9a-f]{64}$/.test(h);
const nativeHash=v=>{
  if(typeof v!=="string")return null;
  const b=Buffer.from(v,"base64");
  return b.length===32&&b.toString("base64")===v?b.toString("hex"):null;
};
function nativeMetaVersion(h){
  if(!h||typeof h!=="object")return null;
  if(Object.hasOwn(h,"epochChangeProposed"))
    return typeof h.epochChangeProposed==="boolean"&&!Object.hasOwn(h,"rootHash")?"v3":null;
  if(Object.hasOwn(h,"lastExecutionResult")||Object.hasOwn(h,"executionResults")||Object.hasOwn(h,"timestampMs")||
     Object.hasOwn(h,"shardInfoProposal"))return null;
  return nativeHash(h.rootHash)?"pre-v3":null;
}
// Shard HeaderV2 is a native wrapper around Header, with scheduledRootHash
// as a separate field. HeaderV3 has no own rootHash; its execution-result
// fields or timestampMs distinguish it from the original Header.
function nativeHeaderVersion(h,shard){
  if(shard===META)return nativeMetaVersion(h);
  if(!h||typeof h!=="object")return null;
  if(Object.hasOwn(h,"header"))
    return h.header?.shardID===shard&&nativeHash(h.header.rootHash)&&
      !["rootHash","lastExecutionResult","executionResults","timestampMs"].some(k=>Object.hasOwn(h,k))?"pre-v3":null;
  if(h.shardID!==shard)return null;
  if(["lastExecutionResult","executionResults","timestampMs"].some(k=>Object.hasOwn(h,k)))
    return !Object.hasOwn(h,"rootHash")&&
      (!Object.hasOwn(h,"timestampMs")||validNonce(h.timestampMs))&&
      (!Object.hasOwn(h,"lastExecutionResult")||(h.lastExecutionResult&&typeof h.lastExecutionResult==="object"&&!Array.isArray(h.lastExecutionResult)))&&
      (!Object.hasOwn(h,"executionResults")||Array.isArray(h.executionResults))?"v3":null;
  return nativeHash(h.rootHash)?"pre-v3":null;
}
const META=4294967295;
const validNonce=n=>Number.isSafeInteger(n)&&n>=0;

// Reconstruct the exact query coordinate from retained native operands.
// Both the live predicate and the offline verifier independently derive it,
// never from a computed expected root supplied in the transcript.
export function rewardQueryCoordinate(block,proof){
  const status=proof?.status, highest=status?.erd_highest_final_nonce, headers=proof?.headers;
  if(!validNonce(block?.nonce)||status?.erd_shard_id!==META||!validNonce(highest)||highest<=block.nonce||
     !Array.isArray(headers)||headers.length<2||headers.length>17)return null;
  let previous, version;
  for(let i=0;i<headers.length;i++){
    const current=headers[i]?.block, native=headers[i]?.native;
    if(!current||!native||current.nonce!==block.nonce+i||current.nonce>highest||
       current.shard!==META||current.status!=="on-chain"||!hash64(current.hash)||
       !validNonce(current.round)||!validNonce(current.epoch)||!hash64(current.prevBlockHash)||
       native.nonce!==current.nonce||native.round!==current.round||native.epoch!==current.epoch||
       nativeHash(native.prevHash)!==current.prevBlockHash||!nativeMetaVersion(native))return null;
    if(i===0){
      if(current.hash!==block.hash||current.stateRootHash!==block.stateRootHash||
         current.round!==block.round||current.epoch!==block.epoch||
         current.prevBlockHash!==block.prevBlockHash||block.shard!==META||block.status!=="on-chain")return null;
      version=nativeMetaVersion(native);
    }else if(current.prevBlockHash!==previous.hash)return null;
    previous=current;
  }
  const requested=headers[0], successor=headers[1];
  if(version==="pre-v3"){
    // scQueryService.go:385-395: a successor with additional data supplies
    // BOTH the scheduled root and the successor's own hash/nonce.
    if(headers.length!==2)return null;
    const additional=successor.native.additionalData;
    if(additional!=null){
      const rootHash=nativeHash(additional.scheduledRootHash);
      return rootHash?{version:"pre-v3-scheduled",hash:successor.block.hash,nonce:successor.block.nonce,rootHash}:null;
    }
    return {version,hash:requested.block.hash,nonce:requested.block.nonce,rootHash:nativeHash(requested.native.rootHash)};
  }
  // V3: retain the whole bounded finalized search, no partial success or
  // previous-result fallback. Exactly one result must name this header.
  if(highest>block.nonce+16||headers.length!==highest-block.nonce+1)return null;
  const matches=[];
  for(const {block:carrier,native} of headers.slice(1)){
    if(nativeMetaVersion(native)!=="v3")return null;
    if(native.executionResults!=null&&!Array.isArray(native.executionResults))return null;
    for(const r of native.executionResults??[]){
      const b=r?.executionResult?.baseExecutionResult;
      if(!b||!nativeHash(b.headerHash)||!validNonce(b.headerNonce))return null;
      if(nativeHash(b.headerHash)===block.hash&&b.headerNonce===block.nonce)
        matches.push({version,hash:block.hash,nonce:block.nonce,rootHash:nativeHash(b.rootHash),
          carrierHash:carrier.hash,carrierNonce:carrier.nonce});
    }
  }
  return matches.length===1&&hash64(matches[0].rootHash)?matches[0]:null;
}

export async function rewardRootReadback(read,block,through){
  const shard=block.shard, status=await read(shard,"status"), observedHighest=status?.erd_highest_final_nonce;
  const highest=through??observedHighest;
  const proof={status:{erd_shard_id:status?.erd_shard_id,erd_highest_final_nonce:highest},headers:[]};
  if(status?.erd_shard_id!==shard||!validNonce(observedHighest)||!validNonce(highest)||highest>observedHighest||highest<=block.nonce)return proof;
  let end=block.nonce+1;
  for(let nonce=block.nonce;nonce<=end;nonce++){
    const current=await read(shard,"block",nonce);
    if(!current||current.nonce!==nonce||current.shard!==shard||current.status!=="on-chain"||!hash64(current.hash))return proof;
    const native=await read(shard,"native-header",current.hash);
    if(!native)return proof;
    const {hash,round,epoch,status:chainStatus,prevBlockHash,stateRootHash}=current;
    proof.headers.push({block:{hash,nonce,round,epoch,shard,status:chainStatus,prevBlockHash,stateRootHash},native});
    if(nonce===block.nonce){
      const version=nativeHeaderVersion(native,shard);
      if(!version)return proof;
      if(version==="v3"){
        if(highest>nonce+16)return proof;
        end=highest;
      }
    }
  }
  return proof;
}

// The observer reader returns undefined while a finalized block's HTTP
// projection is unavailable. Refuse that incomplete coordinate inside the
// existing budgeted read poll, before activation polling dereferences it.
export async function readProjectionBlock(read,shard,minimum){
  const status=await read(shard,"status");
  requireOrdinary(status?.erd_shard_id===shard&&validNonce(status.erd_highest_final_nonce)&&
    status.erd_highest_final_nonce>=minimum,"read before finalized effect");
  const block=await read(shard,"block",status.erd_highest_final_nonce);
  requireOrdinary(block?.nonce===status.erd_highest_final_nonce&&block.shard===shard&&
    block.status==="on-chain"&&hash64(block.hash),"native read block unavailable");
  return {block,status};
}

// Wait only for finality of the selected coordinate's successor; never
// select a different block to make an activation or root predicate pass.
export async function projectionRootReadback(read,block,pause){
  for(;;){
    const status=await read(block.shard,"status");
    const highest=status?.erd_highest_final_nonce;
    requireOrdinary(status?.erd_shard_id===block.shard&&validNonce(highest)&&highest>=block.nonce,
      "native query final nonce regressed");
    if(highest>block.nonce)return rewardRootReadback(read,block);
    await pause(1000);
  }
}

export async function approveFinalizedV3Start(collect,remaining,planningSeconds){
  const receipt=await collect();
  // The inherited deadline is at most first node start + 540s. Preserve
  // the complete planned operation window after the format transition.
  requireOrdinary(remaining()>=planningSeconds*1000,"ordinary procedure budget insufficient before funding");
  return receipt;
}

// Only predicate operands and a recognized Python refusal are retained; not
// the Python traceback, request body, keys, or the rest of the API response.
export function guardianProjectDiagnostic(spec,observed,bindings,rpcResult){
  const {block,status,response}=observed, info=response?.data?.blockInfo, g=response?.data?.guardianData;
  const expect=spec.expected, resolve=w=>bindings["$wallet:"+w]??null;
  const row=x=>x?{matchesExpectedActive:typeof x.address==="string"&&x.address===resolve(expect.active),
    matchesExpectedPending:typeof x.address==="string"&&x.address===resolve(expect.pending),
    activationEpoch:diagnosticNumber(x.activationEpoch)}:null;
  const allowed=["native read failed","canonical block coordinates missing","native observer not final",
    "read not anchored to final state","guarded status differs","guardian still pending at its activation epoch",
    "guardian record unavailable","guardian address differs","guardian not pending in the last epoch before activation",
    "guardian activation not observed at its exact epoch"];
  const reason=allowed.find(x=>rpcResult.stderr?.trimEnd().endsWith("ObservationFailure: "+x))??"unclassified project refusal";
  return {kind:"guardian-project-refusal",reason,exit:diagnosticNumber(rpcResult.status),
    expected:{shard:diagnosticNumber(bindings["$shard:"+spec.wallet]),hash:diagnosticHash(block.hash),
      nonce:diagnosticNumber(block.nonce),stateRootHash:diagnosticHash(block.stateRootHash),
      guarded:diagnosticBool(expect.guarded),activated:diagnosticBool(expect.activated??false),
      active:oneOf(expect.active,["issuer","same","remote1","remote2"]),
      pending:oneOf(expect.pending,["issuer","same","remote1","remote2"])},
    actual:{...blockInfoSummary(info),code:statusValue(response?.code),error:messageSummary(response?.error),guarded:diagnosticBool(g?.guarded),
      active:row(g?.activeGuardian),pending:row(g?.pendingGuardian)},
    coordinate:{blockEpoch:diagnosticNumber(block.epoch),blockStatus:statusValue(block.status),blockShard:diagnosticNumber(block.shard),
      statusShard:diagnosticNumber(status.erd_shard_id),highestFinalNonce:diagnosticNumber(status.erd_highest_final_nonce)}};
}

// Only retain an ObservationFailure's bounded predicate label, not a traceback,
// request body, signature, or private path. It is diagnostic, never acceptance.
export function ordinaryReadStageReason(error){
  const message=error?.message;
  // The HTTP reason is already reduced to a bounded fixed category by
  // requireNativeAPIResponse; retain the status/category rather than the
  // response body. No unclassified server text is written.
  const matched=typeof message==="string"?/^ordinary native API HTTP refusal: ordinary read status=[0-9]{3} \(([A-Za-z0-9 -]{1,80})\)$/.exec(message):null;
  return (matched&&(matched[1]==="unclassified native refusal"||nativeErrorCategories.some(([,category])=>category===matched[1])))||
    ["ordinary native API refused: ordinary read","sealed procedure budget exhausted"].includes(message)
    ?message:"unclassified read stage refusal";
}
const projectReasons=new Set([
  "native read failed","canonical block coordinates missing","native observer not final","read not anchored to final state",
  "native role list differs","native role distribution differs","malformed native local role record","account address differs",
  "token balance differs","nonce differs","metachain query failed","duplicate meta role row","native user frozen bit differs",
  "metachain property owner or width differs","guarded status differs","unknown readback","token name differs",
  "native token family differs","pause state differs","nonnegative native integer required","native decimal amount required",
  "native base64 required","invalid native base64",
  ...["balance","nonce","name","attributes","creator","royalties","uris","hash","properties","tokenIdentifier"].map(k=>"ordinary metadata differs: "+k),
]);
const stepReasons=new Set([
  "native signed transaction identity differs","native terminal state missing","actual ordinary gas/fee unavailable",
  "native relay status differs","unexpected transaction shard","ordinary canonical leg roster differs","terminal block not independently observed",
  "canonical original transaction differs","native terminal history differs from canonical observation","native SCR list differs",
  "native result leg list differs","native output logs differ","native receipt commitments differ","native guardian signature absent",
  "native relayer signature absent","native SCR origin differs","canonical result lineage differs","native result leg payload differs",
  "native failure event","native result leg logs differ","failure process status lacks canonical failure evidence",
  "ordinary EGLD/fee delta differs","ordinary nonce delta differs","native execution receipt commitment unavailable",
  "native read failed","readback request does not match the exact native route","ordinary readback roster differs",
  "prestate read is not before execution","poststate read precedes execution",
  ...projectReasons,
  ...["sender","receiver","nonce","value","data","gasLimit","gasPrice","chainID","version","options","guardian","relayer"].map(k=>"native submitted request differs: "+k),
  ...["hash","nonce","sender","receiver","data","value","status","type","sourceShard","destinationShard","originalTransactionHash","previousTransactionHash","returnMessage","miniblockHash","gasUsed","fee","logs"].map(k=>"native block/history mismatch: "+k),
]);
function predicateReason(stderr,allowed,fallback){
  if(typeof stderr!=="string")return fallback;
  const label=stderr.trimEnd().split("\n").at(-1)??"";
  if(!label.startsWith("ObservationFailure: "))return fallback;
  const reason=label.slice("ObservationFailure: ".length);
  return allowed.has(reason)?reason:fallback;
}
export function ordinaryReadRefusalDiagnostic(spec,observed,rpcResult){
  const data=observed.response?.data;
  return {kind:"ordinary-read-refusal",reason:predicateReason(rpcResult.stderr,projectReasons,"unclassified project refusal"),exit:diagnosticNumber(rpcResult.status),
    spec:diagnosticSpec(spec),block:diagnosticPoint(observed.block),
    actual:{code:statusValue(observed.response?.code),blockInfo:blockInfoSummary(data?.blockInfo),
      ...(spec.kind==="roles"?{value:localRoleValue(data?.value),valueLength:textLength(data?.value)}:{}),
      returnCode:vmCode(data?.data?.returnCode),returnMessage:messageSummary(data?.data?.returnMessage),
      returnDataLength:diagnosticCount(data?.data?.returnData),
      tokenData:data?.tokenData?{nonce:diagnosticNumber(data.tokenData.nonce),balance:diagnosticAmount(data.tokenData.balance),
        propertiesLength:textLength(data.tokenData.properties)}:null,
      account:data?.account?{nonce:diagnosticNumber(data.account.nonce),balance:diagnosticAmount(data.account.balance)}:null}};

}

export function stepRefusalDiagnostic(step,row,rpcResult){
  const reason=predicateReason(rpcResult.stderr,stepReasons,"unclassified step refusal");
  const terminal=(row.canonical_legs??[]).find(l=>l.block?.hash===row.history?.blockHash)?.history;
  const fields=["status","gasUsed","fee","returnMessage","logs","smartContractResults"];
  const summarize=h=>h?{status:statusValue(h.status),gasUsed:diagnosticNumber(h.gasUsed),fee:diagnosticAmount(h.fee),
    returnMessage:messageSummary(h.returnMessage),logEventCount:diagnosticCount(h.logs?.events),
    smartContractResultCount:diagnosticCount(h.smartContractResults),smartContractResults:diagnosticList(h.smartContractResults,r=>({
      hash:diagnosticHash(r?.hash),prevTxHash:diagnosticHash(r?.prevTxHash),originalTxHash:diagnosticHash(r?.originalTxHash),
      logEventCount:diagnosticCount(r?.logs?.events)}))}:null;
  const legs=[...(row.canonical_legs??[]),...(row.result_legs??[])], reads=[...(row.before??[]),...(row.after??[])];
  return {kind:"ordinary-step-refusal",step:typeof step.id==="string"&&step.id.length<=64&&/^[A-Za-z0-9_.-]+$/.test(step.id)?step.id:null,reason,
    terminalComparison:{proxyBlockHash:diagnosticHash(row.history?.blockHash),
      differs:fields.filter(k=>!isDeepStrictEqual(row.history?.[k]??null,terminal?.[k]??null)),
      proxy:summarize(row.history),observer:summarize(terminal)},
    exit:diagnosticNumber(rpcResult.status),history:{hash:diagnosticHash(row.history?.hash),status:statusValue(row.history?.status),
      nonce:diagnosticNumber(row.history?.nonce),fee:diagnosticAmount(row.history?.fee),gasUsed:diagnosticNumber(row.history?.gasUsed),
      sourceShard:diagnosticNumber(row.history?.sourceShard),destinationShard:diagnosticNumber(row.history?.destinationShard)},
    legCount:legs.length,legs:diagnosticList(legs,l=>({hash:diagnosticHash(l.history?.hash),shard:diagnosticNumber(l.block?.shard),
      nonce:diagnosticNumber(l.block?.nonce),blockHash:diagnosticHash(l.block?.hash),metaNonce:diagnosticNumber(l.metachain_block?.nonce),
      metaHash:diagnosticHash(l.metachain_block?.hash),toMetaNotification:!!l.to_meta_notification})),
    readCount:reads.length,reads:diagnosticList(reads,r=>({...diagnosticPoint(r.block),
      balance:diagnosticAmount(r.response?.data?.account?.balance),accountNonce:diagnosticNumber(r.response?.data?.account?.nonce)}))};

}

export function checkFresh(selected,genesis,nodes,direct,delegated,rewards){
  requireOrdinary(Array.isArray(selected)&&selected.length>0&&new Set(selected).size===selected.length,"fresh wallet roster differs");
  requireOrdinary(Array.isArray(genesis)&&genesis.length>0&&Array.isArray(nodes.initialNodes)&&nodes.initialNodes.length>0&&
    Array.isArray(direct)&&Array.isArray(delegated),"staking/owner sources unavailable");
  requireOrdinary(genesis.every(x=>typeof x.address==="string")&&nodes.initialNodes.every(x=>typeof x.address==="string"&&typeof x.pubkey==="string")&&
    direct.every(x=>typeof x.address==="string")&&delegated.every(x=>typeof x.delegatorAddress==="string"),"staking/owner row malformed");
  const staked=genesis.filter(x=>typeof x.stakingvalue==="string"&&BigInt(x.stakingvalue)>0n);
  requireOrdinary(staked.length>0&&staked.every(x=>direct.some(d=>d.address===x.address&&BigInt(d.total)>0n)||
    delegated.some(d=>d.delegatorAddress===x.address&&BigInt(d.total)>0n)),"live staking roster does not cover sealed genesis stake");
  requireOrdinary(Array.isArray(rewards)&&rewards.length===nodes.initialNodes.length&&
    new Set(rewards.map(x=>x.pubkey)).size===rewards.length&&nodes.initialNodes.every(n=>rewards.some(r=>r.pubkey===n.pubkey&&typeof r.address==="string")),
    "native reward-address roster missing");
  const taken=new Set([...genesis.map(x=>x.address),...nodes.initialNodes.map(x=>x.address),...direct.map(x=>x.address),
    ...delegated.map(x=>x.delegatorAddress),...rewards.map(x=>x.address)]);
  requireOrdinary(selected.every(a=>typeof a==="string"&&!taken.has(a)),"fresh wallet owns stake or reward key");
}
export function checkFunding(row,before,after,reserve,shard,donor,wallet,setupPrestate){
  const expected=setupPrestate??{nonce:0,balance:"0"};
  requireOrdinary(Number.isSafeInteger(expected.nonce)&&expected.nonce>=0&&
    typeof expected.balance==="string"&&/^(0|[1-9][0-9]*)$/.test(expected.balance)&&
    before.projection.nonce===expected.nonce&&before.projection.balance===expected.balance,
    "ordinary funding prestate differs from setup receipt");
  const h=row.history;
  requireOrdinary(h.status==="success"&&row.process_status.status==="success"&&h.sender===donor&&h.receiver===wallet&&
    h.sourceShard===shard&&h.destinationShard===shard&&BigInt(h.value)===reserve&&row.canonical_legs.length===1&&
    row.canonical_legs[0].history.hash===h.hash&&row.canonical_legs[0].block.hash===h.blockHash&&
    before.observed.block.nonce<h.blockNonce&&after.observed.block.nonce>=h.blockNonce&&
    after.projection.nonce===expected.nonce&&
    BigInt(after.projection.balance)===BigInt(expected.balance)+reserve,"ordinary funding not final or wrong delta");
}
export function selectedSetupPrestate(manifest,segment,manifestHash,receipt){
  const hex=value=>typeof value==="string"&&/^[0-9a-f]{64}$/.test(value);
  if(manifest.sp218_account_mode==="unmarked"&&manifest.sp218_feature_mode==="disabled"){
    requireOrdinary(manifest.schema==="f3-sealed-localnet-manifest-v1"||
      manifest.schema==="sp218-upstream-reference-v1","selected disabled arm differs");
    requireOrdinary(receipt===null,"disabled ordinary pair cannot claim native setup");
    return {};
  }
  if(manifest.sp218_account_mode==="unmarked"&&manifest.sp218_feature_mode!==undefined){
    const reference=manifest.schema==="sp218-upstream-reference-v1";
    const nativeB=!reference;
    requireOrdinary(reference||manifest.schema==="f3-sealed-localnet-manifest-v1",
      "selected unmarked setup arm differs");
    requireOrdinary(["enabled","disabled"].includes(manifest.sp218_feature_mode)&&
      receipt?.schema===(reference?"sp218-reference-ordinary-prestate-receipt-v1":
        "sp218-native-unmarked-setup-receipt-v1")&&
      receipt.manifest_sha256===manifestHash&&receipt.segment===segment.name&&
      (nativeB?hex(receipt.b_registration_hash):!Object.hasOwn(receipt,"b_registration_hash"))&&
      hex(receipt.ordinary_token_state_sha256)&&
      !Object.hasOwn(receipt,"holder_decision_hash")&&!Object.hasOwn(receipt,"native_profile")&&
      receipt.ordinary_accounts&&
      Object.keys(receipt.ordinary_accounts).sort().join(",")===segment.wallets.slice().sort().join(","),
      "selected unmarked native setup receipt differs");
    for(const name of segment.wallets){
      const account=receipt.ordinary_accounts[name];
      requireOrdinary(Number.isSafeInteger(account?.nonce)&&account.nonce>=0&&
        typeof account.balance==="string"&&/^(0|[1-9][0-9]*)$/.test(account.balance),
        "selected unmarked native setup account differs");
    }
    const before=receipt.issuer_nonce_before,steps=receipt.setup_steps;
    requireOrdinary(Number.isSafeInteger(before)&&before>=0&&before<=Number.MAX_SAFE_INTEGER-3&&
      Array.isArray(steps)&&steps.length===3&&
      steps.every((step,i)=>step?.id===(nativeB?["01B","01C","01D"][i]:`ordinary-${i+1}`)&&
        step?.signer==="issuer"&&
        steps[i]?.nonce===before+i&&hex(steps[i]?.hash))&&
      (!nativeB||steps[2].hash===receipt.b_registration_hash)&&
      receipt.ordinary_accounts.issuer.nonce===before+steps.length,
      "unmarked setup issuer nonce not derived from committed originals");
    return receipt.ordinary_accounts;
  }
  if(manifest.sp218_account_mode!=="marked"){
    requireOrdinary(manifest.sp218_account_mode===undefined||manifest.sp218_account_mode==="unmarked",
      "unknown holder mode");
    requireOrdinary(receipt===null,"unexpected native setup receipt");
    return {};
  }
  const holder=segment.wallets.includes("same")?"same":"issuer";
  requireOrdinary(receipt?.schema==="sp218-native-setup-receipt-v1"&&
    receipt.manifest_sha256===manifestHash&&receipt.segment===segment.name&&
    receipt.holder===holder&&hex(receipt.b_registration_hash)&&hex(receipt.holder_decision_hash)&&
    receipt.native_profile?.holder===holder&&receipt.native_profile?.marked===true&&
    receipt.native_profile?.control_epoch===0&&hex(receipt.native_profile?.root_hash)&&
    hex(receipt.ordinary_token_state_sha256)&&receipt.ordinary_accounts&&
    Object.keys(receipt.ordinary_accounts).sort().join(",")===segment.wallets.slice().sort().join(","),
    "selected native setup receipt differs");
  for(const name of segment.wallets){
    const account=receipt.ordinary_accounts[name];
    requireOrdinary(Number.isSafeInteger(account?.nonce)&&account.nonce>=0&&
      typeof account.balance==="string"&&/^(0|[1-9][0-9]*)$/.test(account.balance),
      "selected native setup account differs");
  }
  requireOrdinary(receipt.ordinary_accounts.issuer.nonce>=3,
    "native B setup issuer nonce absent");
  // The issuer's expected nonce is derived from the committed setup originals,
  // never selected by a standalone account projection in the receipt.
  const before=receipt.issuer_nonce_before, steps=receipt.setup_steps;
  requireOrdinary(Number.isSafeInteger(before)&&before>=0&&before<=Number.MAX_SAFE_INTEGER-3&&
    Array.isArray(steps)&&steps.length===3&&
    ["01B","01C","01D"].every((id,i)=>steps[i]?.id===id&&steps[i]?.signer==="issuer"&&
      steps[i]?.nonce===before+i&&hex(steps[i]?.hash))&&
    steps[2].hash===receipt.b_registration_hash&&
    receipt.ordinary_accounts.issuer.nonce===before+3,
    "native B setup issuer nonce not derived from committed originals");
  return receipt.ordinary_accounts;
}
export function checkFeatureActivation(mode,config,points){
  const shards=[0,1,2,4294967295],hex=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
  requireOrdinary((mode==="enabled"||mode==="disabled")&&config?.epoch===2&&config.round===40&&
    ((config.arm==="candidate"&&config.enforcement===(mode==="enabled"?2:1000000))||
      (config.arm==="reference"&&config.enforcement===null))&&
    Array.isArray(points)&&points.length===4&&points.every((point,i)=>point?.shard===shards[i]),
    "selected native feature activation inputs differ");
  for(const point of points){
    const {shard,status,block}=point;
    requireOrdinary(status?.erd_shard_id===shard&&Number.isSafeInteger(status.erd_highest_final_nonce)&&
      status.erd_highest_final_nonce>0&&block?.shard===shard&&
      block.nonce===status.erd_highest_final_nonce&&block.status==="on-chain"&&
      hex(block.hash)&&hex(block.stateRootHash)&&Number.isSafeInteger(block.epoch)&&block.epoch>=0&&
      Number.isSafeInteger(block.round)&&block.round>=0,
      "selected final feature activation coordinate differs");
    requireOrdinary(mode!=="disabled"||config.enforcement===null||block.epoch<config.enforcement,
      "disabled native feature became active");
  }
  return points.every(({block})=>block.epoch>=config.epoch&&block.round>=config.round);
}
// The disabled cohort never sends a native setup original. Recheck the
// installed enforcement bound at each finalized coordinate before every
// ordinary original, because a long pair can cross an epoch after preflight.
export function checkDisabledSetupWindow(config,points){
  requireOrdinary(config?.arm==="candidate"&&
    checkFeatureActivation("disabled",config,points),
    "disabled native setup refusal no longer holds");
}
export function featureFinalNonce(status,shard){
  const nonce=status?.erd_highest_final_nonce;
  requireOrdinary(status?.erd_shard_id===shard&&Number.isSafeInteger(nonce)&&nonce>=0,
    "selected final feature nonce unavailable");
  return nonce===0?null:nonce;
}
// Once the first eligible finalized epoch is reached, read that state
// exactly once. A later epoch or a read that still shows pending is a
// refusal, not an invitation to poll for a matching later state.
export async function observeGuardianActivation(epoch, readBlock, readAt, pause){
  requireOrdinary(Number.isSafeInteger(epoch)&&epoch>0,"guardian activation epoch unavailable");
  for(;;){
    const coordinate=await readBlock();
    const observed=coordinate.block.epoch;
    requireOrdinary(Number.isSafeInteger(observed)&&observed>=0,"guardian block epoch unavailable");
    requireOrdinary(observed<=epoch,"guardian activation epoch missed");
    if(observed===epoch)return await readAt(coordinate);
    await pause(1000);
  }
}
export function checkCheckpoint(before,after){requireOrdinary(isDeepStrictEqual(before,after),"ordinary retained observation differs");}
export function corruptGuardianSignature(signature){
  requireOrdinary(signature?.length===64,"guardian signature unavailable for hostile case");
  const changed=Buffer.from(signature);
  changed[0]^=1;
  return changed;
}
export async function observeNativeReassignment(roleStatus,blockAt,pause,remaining,maxEpochs,validatorRoles){
  requireOrdinary(maxEpochs===2 && Array.isArray(validatorRoles) && validatorRoles.length>0 &&
    new Set(validatorRoles).size===validatorRoles.length &&
    validatorRoles.every(r=>/^validator[0-7]$/.test(r)),"reassignment role selection differs");
  const placement=m=>m && m.erd_node_type==="validator" && m.erd_is_syncing===0 &&
    /^[0-9a-fA-F]{192}$/.test(m.erd_public_key_block_sign??"") &&
    ["erd_epoch_number","erd_shard_id","erd_current_round","erd_nonce","erd_highest_final_nonce"]
      .every(k=>Number.isSafeInteger(m[k])&&m[k]>=0) &&
    [0,1,2,4294967295].includes(m.erd_shard_id) &&
    m.erd_highest_final_nonce>0 && m.erd_highest_final_nonce<=m.erd_nonce;
  let previous=await roleStatus();
  requireOrdinary(validatorRoles.every(r=>placement(previous[r])),"reassignment starting placement unavailable");
  const startEpoch=Math.min(...validatorRoles.map(r=>previous[r].erd_epoch_number));
  while(remaining()>1000){
    const current=await roleStatus();
    if(validatorRoles.every(r=>placement(current[r]))){
      const adjacent=validatorRoles.every(r=>current[r].erd_epoch_number===previous[r].erd_epoch_number+1 &&
        current[r].erd_current_round>previous[r].erd_current_round &&
        current[r].erd_public_key_block_sign===previous[r].erd_public_key_block_sign);
      if(adjacent){
        const changed=validatorRoles.filter(r=>current[r].erd_shard_id!==previous[r].erd_shard_id);
        requireOrdinary(Math.max(...validatorRoles.map(r=>current[r].erd_epoch_number))<=startEpoch+maxEpochs,
          "reassignment exceeded selected epoch bound");
        if(changed.length){
          const reconciled=[];
          for(const role of changed){
            const after=current[role],shard=after.erd_shard_id;
            const observer={0:"observer0",1:"observer1",2:"observer2",4294967295:"observer3"}[shard];
            let accepted;
            for(let attempts=0;attempts<30 && remaining()>1000;attempts++){
              const now=await roleStatus(),v=now[role],o=now[observer];
              if(placement(v)&&v.erd_public_key_block_sign===after.erd_public_key_block_sign &&
                 v.erd_shard_id===shard && v.erd_epoch_number>=after.erd_epoch_number &&
                 o?.erd_shard_id===shard && o.erd_is_syncing===0 &&
                 Number.isSafeInteger(o.erd_highest_final_nonce)){
                const common=Math.min(v.erd_highest_final_nonce,o.erd_highest_final_nonce);
                if(common>after.erd_highest_final_nonce){
                  const vb=await blockAt(role,common),ob=await blockAt(observer,common);
                  if(vb && ob && isDeepStrictEqual(vb,ob)){
                    accepted={role,shard,validator:v,observer:o,validator_block:vb,observer_block:ob};break;
                  }
                }
              }
              await pause(1000);
            }
            requireOrdinary(accepted,"reassigned validator/observer continuation unavailable");
            reconciled.push(accepted);
          }
          return {before:Object.fromEntries(validatorRoles.map(r=>[r,previous[r]])),
            after:Object.fromEntries(validatorRoles.map(r=>[r,current[r]])),reconciled};
        }
        previous=current;
      }
      requireOrdinary(Math.max(...validatorRoles.map(r=>current[r].erd_epoch_number))<=startEpoch+maxEpochs,
        "reassignment exceeded selected epoch bound");
    }
    await pause(1000);
  }
  throw new Error("native reassignment unavailable inside selected bound");
}
export function selectedFundingSources(genesis, shardOf, wallets, reserve, fundingFee){
  requireOrdinary(Array.isArray(genesis)&&genesis.length>=3&&Array.isArray(wallets)&&
    typeof reserve==="bigint"&&reserve>0n&&typeof fundingFee==="bigint"&&fundingFee>0n,
    "selected funding geometry differs");
  const chosen={0:genesis[0],1:genesis[1],2:genesis.at(-1)};
  requireOrdinary(new Set(Object.values(chosen).map(x=>x?.address)).size===3,
    "selected funding donor identities overlap");
  for(const shard of [0,1,2]){
    const item=chosen[shard];
    requireOrdinary(item&&shardOf(item.address)===shard&&/^(0|[1-9][0-9]*)$/.test(item.balance),
      "selected funding donor shard or balance differs");
    const count=wallets.filter(x=>x.shard===shard).length;
    requireOrdinary(BigInt(item.balance)>=(reserve+fundingFee)*BigInt(count),
      "selected funding donor cannot pay reserve and own fees");
  }
  return Object.fromEntries([0,1,2].map(shard=>[shard,chosen[shard].address]));
}

export async function runSteps(segment,adapter){
  let checkpoint,history=[];
  for(const step of segment.steps){
    adapter.rowBudget();
    let row;
    if(step.kind==="transaction"){row=await adapter.transaction(step);history.push({row,step});}
    else if(step.kind==="submission-refusal")row=await adapter.submissionRefusal(step);
    else if(step.kind==="wait")row=await adapter.read(step.reads);
    else if(step.kind==="checkpoint"){
      row=await adapter.read(step.reads);
      if(["before_restart","before_reassignment","before_constraints"].includes(step.id))checkpoint=row.value;
      else {
        requireOrdinary(checkpoint!==undefined,"restart checkpoint missing");
        checkCheckpoint(checkpoint,row.value);
        row.retained=await Promise.all(history.map(({row,step})=>adapter.retained(row,step)));
      }
    }else if(step.kind==="restart"){
      requireOrdinary(checkpoint!==undefined,"restart before checkpoint");
      row=await adapter.restart(step);
    }else if(step.kind==="reassignment"){
      requireOrdinary(checkpoint!==undefined,"reassignment before checkpoint");
      row=await adapter.reassignment(step);
    }else if(step.kind==="role-mode"){
      row=await adapter.roleMode(step);
    }else throw new Error("unknown ordinary segment step");
    const emitted=adapter.emit({kind:"sp218-observation",id:step.id,row});
    if(adapter.afterStep)await adapter.afterStep(step,emitted);
  }
}


// Unlike the shared success-only SP2-13 observer, SP2-18 can compare a
// specifically selected terminal failure. No pending/unavailable result
// qualifies, and the signed identity must still match.
export async function observeSelectedOutcome(transport, tx, hash, pause, expectedStatus, expectedHistory, attempts=25){
  requireOrdinary(/^[0-9a-f]{64}$/i.test(hash),"submitted hash format differs");
  requireOrdinary(["success","fail","invalid"].includes(expectedStatus) &&
    ["success","fail","invalid"].includes(expectedHistory),"unsupported expected ordinary outcome");
  for(let attempt=0;attempt<attempts;attempt++){
    const status=await transport.getTransactionProcessStatus(hash).catch(()=>undefined);
    if(status?.isCompleted()){
      const result=await transport.getTransactionResult(hash);
      requireOrdinary(result.hash.toLowerCase()===hash.toLowerCase() &&
        result.sender.equals(tx.sender) && result.receiver.equals(tx.receiver) &&
        result.nonce===tx.nonce && Buffer.from(result.data).equals(Buffer.from(tx.data)),
        "native terminal transaction identity differs");
      requireOrdinary(status.status===expectedStatus && result.status.status===expectedHistory,
        "native selected terminal outcome differs");
      return result;
    }
    await pause(2000);
  }
  throw new Error("ordinary transaction process status not terminal within polling bound; no resend");
}


// Re-read at the original canonical coordinate rather than copying the
// prior response into the restart transcript. The independently fetched
// block must still identify that historical state; unavailable is failure.
export async function readRetainedAt(spec, previous, shard, read, requestFor, fetchResponse, project){
  requireOrdinary(previous.block.shard===shard,"retained readback shard differs");
  const status=await read(shard,"status");
  const block=await read(shard,"block",previous.block.nonce);
  requireOrdinary(block?.hash===previous.block.hash && block.nonce===previous.block.nonce &&
    block.stateRootHash===previous.block.stateRootHash,"retained readback coordinate differs");
  const request=requestFor(spec,block.hash);
  const response=await fetchResponse(request);
  const through=previous.rootProof?.status?.erd_highest_final_nonce;
  requireOrdinary(validNonce(through)&&through>block.nonce,"retained native root proof missing");
  const rootProof=await rewardRootReadback(read,block,through);
  const observed={request,response,block,status,rootProof};
  project(spec,observed);
  return observed;
}
