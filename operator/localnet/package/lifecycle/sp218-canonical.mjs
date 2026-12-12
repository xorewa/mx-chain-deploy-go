import assert from "./ordinary-assert.mjs";
import {diagnosticHash,diagnosticNumber,diagnosticCount,diagnosticList,diagnosticPoint} from "./sp218-runner-core.mjs";

const META = 4294967295;
const SHARDS = [0, 1, 2, META];
// Bounded read-only search on this short sealed ordinary localnet.
const RECEIPT_META_SCAN_LIMIT = 256;
const hash64 = value => typeof value === "string" && /^[0-9a-f]{64}$/i.test(value);
const coordinate = value => Number.isSafeInteger(value) && value >= 0;

class PendingObservation extends Error {}
const missing=value=>value === undefined || value === null || value === "";
function available(value, label) {
  if (missing(value)) throw new PendingObservation(label);
  return value;
}
function blockCoordinate(block, hash, nonce, shard) {
  assert.equal(block.hash, hash);
  assert.equal(block.nonce, nonce);
  assert.equal(block.shard, shard);
  assert.equal(block.status, "on-chain");
}

// Only the four exact sealed ordinary observer REST endpoints may be used.
export function createOrdinaryObserverReader(manifest, request=fetch) {
  const endpoints = new Map();
  for (let i = 0; i < SHARDS.length; ++i) {
    const role = manifest.roles.find(r => r.id === `observer${i}`);
    assert(role, "sealed observer missing", {observer:i,present:Boolean(role)}, {observer:i,present:true});
    const getArg = flag => {
      const index = role.argv.indexOf(flag);
      assert(index >= 0 && role.argv.lastIndexOf(flag) === index, "unique observer flag required", {flag,first:index,last:role.argv.lastIndexOf(flag)}, {present:true,unique:true});
      return role.argv[index+1];
    };
    assert.equal(getArg("-destination-shard-as-observer"), i === 3 ? "metachain" : String(i));
    assert.equal(getArg("-rest-api-interface") === `127.0.0.1:${10000+i}`, true, "sealed observer endpoint differs");
    endpoints.set(SHARDS[i], `http://127.0.0.1:${10000+i}`);
  }
  return async (shard, kind, key) => {
    assert(endpoints.has(shard), "observer shard not selected", shard, SHARDS);
    let route, field;
    if (kind === "transaction") {
      assert(hash64(key), "observer transaction hash format differs", key, "64 hexadecimal characters");
      route = `/transaction/${key}?withResults=true`; field = "transaction";
    } else if (kind === "block") {
      assert(coordinate(key), "observer block nonce format differs", key, "nonnegative safe integer");
      route = `/block/by-nonce/${key}?withTxs=true&withLogs=true`; field = "block";
    } else if (kind === "native-header") {
      assert(hash64(key), "observer native header hash format differs");
      route = `/internal/json/${shard===META?"metablock":"shardblock"}/by-hash/${key}`; field = "block";
    } else if (kind === "guardian-carrier") {
      assert(shard !== META && hash64(key), "native guardian carrier request differs");
      route = `/internal/raw/shardblock/by-hash/${key}`; field = "block";
    } else if (kind === "guardian-proof") {
      assert(shard !== META && hash64(key?.rootHash) &&
        typeof key.address === "string" && /^erd1[023456789acdefghjklmnpqrstuvwxyz]{58}$/.test(key.address),
        "native guardian proof request differs");
      const guardianKey = Buffer.from("ELRONDguardians").toString("hex");
      route = `/proof/root-hash/${key.rootHash}/address/${key.address}/key/${guardianKey}`;
    } else if (kind === "status") {
      route = "/node/status"; field = "metrics";
    } else {
      throw new Error("ordinary observer read kind differs");
    }
    let response;
    try {
      response = await request(endpoints.get(shard)+route, {
        method:"GET", redirect:"error", signal:AbortSignal.timeout(5000),
      });
    } catch {
      return undefined;
    }
    if (!response.ok) return undefined;
    const envelope=await response.json();
    if (envelope.code !== "successful") return undefined;
    if (kind === "guardian-carrier") {
      const raw = envelope.data?.[field];
      if (typeof raw !== "string" || raw.length === 0 || raw.length > 65536 || raw.length % 4 !== 0 ||
          !/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) return undefined;
      return raw;
    }
    if (kind === "guardian-proof") {
      const data = envelope.data;
      const path = value => Array.isArray(value) && value.length > 0 && value.length <= 66 &&
        value.every(node => typeof node === "string" && node.length > 0 && node.length <= 65536 &&
          node.length % 2 === 0 && /^[0-9a-f]+$/.test(node));
      if (!hash64(data?.dataTrieRootHash) || typeof data.value !== "string" ||
          data.value.length > 65536 || !path(data.proofs?.mainProof) || !path(data.proofs?.dataTrieProof)) return undefined;
      const {mainProof,dataTrieProof} = data.proofs;
      if ([...mainProof,...dataTrieProof].reduce((size,node)=>size+node.length, data.value.length)>400*1024) return undefined;
      return {proofs:{mainProof,dataTrieProof},value:data.value,dataTrieRootHash:data.dataTrieRootHash};
    }
    return envelope.data?.[field];
  };
}

async function finalized(read, shard, hash, nonce) {
  const block = available(await read(shard, "block", nonce), "canonical block unavailable");
  blockCoordinate(block, hash, nonce, shard);
  const metrics = available(await read(shard, "status"), "final nonce unavailable");
  const highest = available(metrics.erd_highest_final_nonce, "final nonce unavailable");
  assert(coordinate(highest), "observer highest final nonce format differs", highest, "nonnegative safe integer");
  if (highest < nonce) throw new PendingObservation("block not yet final at observer");
  return {block, highest};
}

// A receipt-backed intra-shard SCR is excluded from the native miniblock
// headers. Its containing shard header, not its omitted miniblock metadata,
// must still appear in an independently final metachain ShardInfo entry.
async function findReceiptNotarization(read, shard, hash, nonce, anchors) {
  const metrics=available(await read(META,"status"),"metachain final nonce unavailable");
  const highest=available(metrics.erd_highest_final_nonce,"metachain final nonce unavailable");
  assert(coordinate(highest),"metachain final nonce format differs",highest,"nonnegative safe integer");
  const low=Math.max(1,highest-RECEIPT_META_SCAN_LIMIT+1);
  const candidates=new Map(anchors.filter(a=>coordinate(a.nonce)&&a.nonce>=1&&a.nonce<=highest)
    .map(a=>[a.nonce,a.hash]));
  for(let n=highest;n>=low;n--) if(!candidates.has(n)) candidates.set(n,undefined);
  const scanned=[];let scannedCount=0;
  // Keep the count of all visited coordinates, only a bounded sample of the
  // diagnostic rows. The search itself is unchanged.
  const note=row=>{scannedCount++;if(scanned.length<32)scanned.push(row);};
  const pending=message=>Object.assign(new PendingObservation(message),{
    receiptMetaSearch:{low,high:highest,anchorCount:diagnosticCount(anchors),
      anchors:diagnosticList(anchors,a=>({nonce:diagnosticNumber(a?.nonce),hash:diagnosticHash(a?.hash)})),scannedCount,scanned}});
  for(const [n,knownHash] of candidates) {
    const block=await read(META,"block",n);
    if (missing(block)) {
      note({nonce:n,unavailable:true});
      throw pending("final metachain block unavailable");
    }
    assert(hash64(block.hash),"metachain block hash format differs",block.hash,"64 hexadecimal characters");
    blockCoordinate(block,knownHash??block.hash,n,META);
    const refs=block.notarizedBlocks ?? [];
    const shardHeaders=refs.filter(b=>b.shard===shard);
    const count=shardHeaders.filter(b=>b.hash===hash&&b.nonce===nonce).length;
    note({nonce:n,hash:diagnosticHash(block.hash),shardHeaderCount:diagnosticCount(shardHeaders),
      shardHeaders:diagnosticList(shardHeaders,b=>({nonce:diagnosticNumber(b.nonce),hash:diagnosticHash(b.hash)})),matchCount:count});
    if(count===0) continue;
    assert.equal(count,1,"metachain notarization does not uniquely bind the receipt block");
    return {block,highest,count,low,high:highest};
  }
  throw pending("metachain notarization of receipt block unavailable within read bound");
}

function executionEvidence(history, row, phase, receiptParent, expectedStatus="success", expectedProcess="success") {
  // Native historical status has execution-result and destination-notarization
  // information. Block rows on a cross-shard source may retain "pending"
  // (txStatusComputer.ComputeStatusWhenInStorageKnowingMiniblock); proposed
  // but unexecuted rows are explicitly "not-executable-in-block" in baseBlock.
  if (history.status==="pending") throw new PendingObservation("native historical terminal status pending");
  const inherited=receiptParent!==undefined && history.status==="not-executable-in-block";
  if (!inherited) assert.equal(history.status, expectedStatus, "native historical execution status differs");
  if (inherited) {
    const {parent,result}=receiptParent;
    assert(["success","fail","invalid"].includes(parent.history.status) &&
      (expectedProcess!=="success" || parent.history.status==="success"),"receipt parent historical execution differs");
    assert.equal(parent.history.status,parent.evidence.execution.historyStatus,"receipt parent canonical execution differs");
    assert.equal(parent.history.hash,history.originalTransactionHash,"receipt parent hash differs");
    assert.equal(parent.history.smartContractResults.filter(r=>r.hash===history.hash).length,1,
      "receipt parent result membership differs");
    // Parent result data is a native string; a block or history row encodes
    // the same bytes as base64. Require agreement instead of inferring it.
    assert.equal(Buffer.from(row.data??"","base64").toString("utf8"),result.data??"",
      "receipt parent result data differs");
    assert.deepEqual(row.logs??null,result.logs??null,"receipt parent result logs differ");
    if (history.logs!=null) assert.deepEqual(row.logs??null,history.logs,"canonical block logs differ");
  }
  const allowed = phase === "source" ? ["pending", expectedStatus] : [expectedStatus];
  assert(allowed.includes(row.status), "canonical block execution status differs", row.status, allowed);
  assert.equal(row.hash, history.hash);
  assert.equal(row.nonce, history.nonce);
  assert.equal(row.type, history.type);
  assert(typeof history.sender==="string" && typeof history.receiver==="string", "history address types differ", {sender:typeof history.sender,receiver:typeof history.receiver}, {sender:"string",receiver:"string"});
  assert.equal(row.sender,history.sender);
  assert.equal(row.receiver,history.receiver);
  assert.equal(row.data,history.data);
  assert.equal(row.value,history.value);
  assert.equal(row.returnMessage,history.returnMessage);
  assert.equal(row.sourceShard,history.sourceShard);
  assert.equal(row.destinationShard,history.destinationShard);
  assert.equal(row.miniblockHash,history.miniblockHash);
  if (!inherited) assert.deepEqual(row.logs ?? null,history.logs ?? null,"canonical block logs differ");
  // Explicit native failure-log indicators also contradict a successful
  // process result; use the pinned Proxy checkIfFailed event identifiers.
  const events=row.logs?.events ?? [];
  assert(expectedProcess !== "success" || !events.some(e=>["internalVMErrors","signalError"].includes(e.identifier)),
    "canonical log reports execution failure", events.map(e=>e.identifier), {excluded:["internalVMErrors","signalError"]});
  return {historyStatus:history.status,blockStatus:row.status,logs:row.logs ?? null,
    ...(inherited?{inheritedCondition:{
      upstream:"v2.1.9 (5123176d1f)",
      source:["node/external/transactionAPI/apiTransactionProcessor.go:785-798,852-854",
        "process/block/baseProcess.go:2161-2168,4423-4431",
        "node/external/blockAPI/baseBlock.go:217-246,289-330",
        "process/txstatus/txStatusComputer.go:45-64"],
      retainedExample:"05545136f62dbe6ba99bcc3c6c9e1d321c7d701ccc629b418f4db0810103cda4",
      parentHash:receiptParent.parent.history.hash,parentStatus:receiptParent.parent.history.status,
      receiptResultHash:history.hash}}:{})};
}

function notarizationSummary(block,highest){
  const references=block.notarizedBlocks??[];
  return {shard:diagnosticNumber(block.shard),hash:diagnosticHash(block.hash),nonce:diagnosticNumber(block.nonce),
    highestFinalNonce:diagnosticNumber(highest),field:"notarizedBlocks",notarizedBlockCount:diagnosticCount(references),
    notarizedBlocks:diagnosticList(references,b=>({shard:diagnosticNumber(b?.shard),hash:diagnosticHash(b?.hash),nonce:diagnosticNumber(b?.nonce)}))};
}
async function leg(read, identity, shard, phase, observed, supplied, anchors=[], receiptParent, expectedStatus="success", expectedProcess="success") {
  const tx = supplied ?? available(await read(shard, "transaction", identity.hash), "observer transaction unavailable");
  assert.equal(tx.hash, identity.hash);
  assert.equal(tx.nonce, identity.nonce);
  assert.equal(tx.sourceShard, identity.sourceShard);
  assert.equal(tx.destinationShard, identity.destinationShard);
  const nonce = available(tx.blockNonce, "transaction block nonce unavailable");
  const hash = available(tx.blockHash, "transaction block hash unavailable");
  const miniHash = available(tx.miniblockHash, "transaction miniblock unavailable");
  assert(coordinate(nonce) && hash64(hash) && hash64(miniHash), "observer block coordinates differ", {nonce,hash,miniHash}, {nonce:"nonnegative safe integer",hash:"64 hexadecimal characters",miniHash:"64 hexadecimal characters"});
  const {block, highest} = await finalized(read, shard, hash, nonce);
  const matches = (block.miniBlocks ?? []).filter(m =>
    m.hash === miniHash && m.sourceShard === identity.sourceShard &&
    m.destinationShard === identity.destinationShard).flatMap(m=>
    (m.transactions ?? []).filter(t=>t.hash===identity.hash).map(row=>({miniblock:m,row})));
  assert.equal(matches.length, 1, "exact observed transaction/miniblock binding missing");
  const {miniblock,row}=matches[0];
  let metaHash = hash, metaNonce = nonce, metaFinal = highest, receiptNotarized=false;
  let toMetaProof;
  if (shard !== META) {
    // The pinned core DTO intentionally has an uppercase Source hash field.
    const hashField=phase === "source" ? "NotarizedAtSourceInMetaHash" : "notarizedAtDestinationInMetaHash";
    const nonceField=phase === "source" ? "notarizedAtSourceInMetaNonce" : "notarizedAtDestinationInMetaNonce";
    const receiptBacked=phase==="destination" && identity.sourceShard===shard &&
      identity.destinationShard===shard && tx.type==="unsigned" &&
      miniblock.type==="SmartContractResultBlock" && miniblock.isFromReceiptsStorage===true;
    const noMetadata=[tx.NotarizedAtSourceInMetaHash,tx.notarizedAtSourceInMetaNonce,
      tx.notarizedAtDestinationInMetaHash,tx.notarizedAtDestinationInMetaNonce].every(missing);
    if (receiptBacked && noMetadata) {
      // Native receipt miniblocks have no individual shard-data header entry.
      // Do not treat local finality or a receipt flag alone as notarization.
      let selected;
      try {
        selected=await findReceiptNotarization(read,shard,hash,nonce,anchors);
      } catch (error) {
        if (error instanceof PendingObservation) observed({
          transactionHash:diagnosticHash(identity.hash),leg:phase,observer:`observer${SHARDS.indexOf(shard)}`,
          observerBlock:{shard:diagnosticNumber(shard),hash:diagnosticHash(hash),nonce:diagnosticNumber(nonce),miniblockHash:diagnosticHash(miniHash),highestFinalNonce:diagnosticNumber(highest)},
          metadata:{hashField,nonceField,hash:null,nonce:null},receiptBacked:true,
          status:"PENDING",reason:error.message,receiptMetaSearch:error.receiptMetaSearch??null,
          metachainBlock:null,matchCount:null});
        throw error;
      }
      const {block:meta,highest:final,count,low,high}=selected;
      metaHash=meta.hash; metaNonce=meta.nonce; metaFinal=final; receiptNotarized=true;
      observed({transactionHash:diagnosticHash(identity.hash),leg:phase,observer:`observer${SHARDS.indexOf(shard)}`,
        observerBlock:{shard:diagnosticNumber(shard),hash:diagnosticHash(hash),nonce:diagnosticNumber(nonce),miniblockHash:diagnosticHash(miniHash),highestFinalNonce:diagnosticNumber(highest)},
        metadata:{hashField,nonceField,hash:null,nonce:null},receiptBacked:true,
        receiptMetaSearch:{low:diagnosticNumber(low),high:diagnosticNumber(high),anchorCount:diagnosticCount(anchors),anchors:diagnosticList(anchors,a=>({nonce:diagnosticNumber(a?.nonce),hash:diagnosticHash(a?.hash)}))},
        metachainBlock:notarizationSummary(meta,final),
        matchCount:count});
    } else {
      if (missing(tx[hashField]) || missing(tx[nonceField])) {
        // Native history legitimately omits zero-value fields. Preserve the
        // unavailable operand and other public history coordinates before waiting.
        observed({transactionHash:diagnosticHash(identity.hash),leg:phase,observer:`observer${SHARDS.indexOf(shard)}`,
          observerBlock:{shard:diagnosticNumber(shard),hash:diagnosticHash(hash),nonce:diagnosticNumber(nonce),miniblockHash:diagnosticHash(miniHash),highestFinalNonce:diagnosticNumber(highest)},
          history:{sourceShard:diagnosticNumber(identity.sourceShard),destinationShard:diagnosticNumber(identity.destinationShard),
            originalTransactionHash:diagnosticHash(tx.originalTransactionHash),
            previousTransactionHash:diagnosticHash(tx.previousTransactionHash),
            sourceMetaHash:diagnosticHash(tx.NotarizedAtSourceInMetaHash),
            sourceMetaNonce:diagnosticNumber(tx.notarizedAtSourceInMetaNonce),
            destinationMetaHash:diagnosticHash(tx.notarizedAtDestinationInMetaHash),
            destinationMetaNonce:diagnosticNumber(tx.notarizedAtDestinationInMetaNonce)},
          metadata:{hashField,nonceField,hash:diagnosticHash(tx[hashField]),nonce:diagnosticNumber(tx[nonceField])},
          status:"PENDING",metachainBlock:null,matchCount:null});
      }
      metaHash = available(tx[hashField], "notarization hash unavailable");
      metaNonce = available(tx[nonceField], "notarization nonce unavailable");
      assert(hash64(metaHash) && coordinate(metaNonce), "metachain coordinates differ", {metaHash,metaNonce}, {metaHash:"64 hexadecimal characters",metaNonce:"nonnegative safe integer"});
      const meta = await finalized(read, META, metaHash, metaNonce);
      metaFinal = meta.highest;
      const references=meta.block.notarizedBlocks ?? [];
      const count=references.filter(b=>b.shard===shard && b.hash===hash && b.nonce===nonce).length;
      // Retain the exact public comparison operands even when the assertion fails.
      observed({transactionHash:diagnosticHash(identity.hash),leg:phase,observer:`observer${SHARDS.indexOf(shard)}`,
        observerBlock:{shard:diagnosticNumber(shard),hash:diagnosticHash(hash),nonce:diagnosticNumber(nonce),miniblockHash:diagnosticHash(miniHash),highestFinalNonce:diagnosticNumber(highest)},
        metadata:{hashField,nonceField,hash:diagnosticHash(metaHash),nonce:diagnosticNumber(metaNonce)},
        metachainBlock:notarizationSummary(meta.block,metaFinal),
        matchCount:count});
      if (count===0 && phase==="source" && identity.destinationShard===META) {
        // History's shard→meta notification may be overwritten by the
        // metachain execution-result notification. Require both independently
        // final exact bindings, not an adjacent-header offset.
        toMetaProof=await readToMetaNotification(read,meta.block,metaFinal,block,tx);
        const bound=toMetaNotification(toMetaProof,block,tx);
        if(!bound && observed.coordinateDiagnostic) observed.coordinateDiagnostic({
          transactionHash:diagnosticHash(identity.hash),sourceBlock:{shard:diagnosticNumber(shard),hash:diagnosticHash(hash),
            nonce:diagnosticNumber(nonce),miniblockHash:diagnosticHash(miniHash)},
          highestFinalNonce:diagnosticNumber(metaFinal),proof:notificationDiagnostic(toMetaProof,block,tx)});
        assert(bound,"metachain notarization does not bind the observer block",count,1);
        metaHash=bound.hash; metaNonce=bound.nonce;
      } else assert.equal(count, 1,"metachain notarization does not bind the observer block");
    }
  }
  const execution=executionEvidence(tx,row,phase,receiptNotarized?receiptParent:undefined,expectedStatus,expectedProcess);
  if (miniblock.isFromReceiptsStorage===true) execution.isFromReceiptsStorage=true;
  if (tx.receipt) {
    const receipt=(block.miniBlocks ?? []).flatMap(m=>m.receipts ?? [])
      .filter(r=>r.txHash===tx.receipt.txHash);
    assert.equal(receipt.length,1,"canonical transaction receipt unavailable");
    assert.equal(tx.receipt.txHash,identity.hash);
    assert.deepEqual(receipt[0],tx.receipt,"canonical transaction receipt differs");
    execution.receipt=receipt[0];
  }
  return {evidence:{observer:`observer${SHARDS.indexOf(shard)}`,shard,blockHash:hash,blockNonce:nonce,
    miniblockHash:miniHash,highestFinalNonce:highest,metaHash,metaNonce,metaFinal,execution},
    history:tx,blockRow:row,rawBlock:block,toMetaProof,rootReceiptResults:(block.miniBlocks??[])
      .filter(m=>m.isFromReceiptsStorage===true && m.type==="SmartContractResultBlock" &&
        m.sourceShard===shard && m.destinationShard===shard)
      .flatMap(m=>(m.transactions??[]).filter(r=>r.originalTransactionHash===identity.hash &&
        r.type==="unsigned").map(r=>r.hash))};
}

// SCRs in the native history DTO are bound to their own destination block.
// We don't classify an amount, economic refund or protected ACK from a result.
async function resultEvidence(read, parent, result, emitObservation, anchors, raw=false, expectedProcess="success") {
  const rootHash=parent.history.hash;
  assert(hash64(result.hash) && hash64(result.prevTxHash), "result hash format differs", {hash:result.hash,prevTxHash:result.prevTxHash}, "64 hexadecimal characters each");
  assert.equal(result.originalTxHash,rootHash,"native result original transaction differs");
  for (const shard of SHARDS) {
    const tx=await read(shard,"transaction",result.hash);
    if (!tx) continue;
    assert.equal(tx.hash,result.hash);
    assert.equal(tx.originalTransactionHash,rootHash,"native result original transaction differs");
    assert.equal(tx.previousTransactionHash,result.prevTxHash,"native result predecessor differs");
    assert.equal(tx.nonce,result.nonce);
    assert.equal(tx.sender,result.sender);
    assert.equal(tx.receiver,result.receiver);
    assert.equal(tx.returnMessage ?? "",result.returnMessage ?? "");
    if (tx.destinationShard!==shard) continue;
    if (tx.sourceShard!==shard && result.logs!=null)
      assert.deepEqual(tx.logs,result.logs,"native result logs differ");
    const observed=await leg(read,{hash:tx.hash,nonce:tx.nonce,
      sourceShard:tx.sourceShard,destinationShard:tx.destinationShard},shard,"destination",emitObservation,tx,anchors,{parent,result},"success",expectedProcess);
    if (tx.sourceShard===shard && result.logs!=null &&
        (!observed.evidence.execution.inheritedCondition || tx.logs!=null))
      assert.deepEqual(tx.logs,result.logs,"native result logs differ");
    assert.equal(observed.blockRow.originalTransactionHash,rootHash,"canonical result origin differs");
    assert.equal(observed.blockRow.previousTransactionHash,result.prevTxHash,"canonical result predecessor differs");
    if(raw) return observed;
    return {hash:result.hash,originalTransactionHash:rootHash,previousTransactionHash:result.prevTxHash,
      ...observed.evidence};
  }
  throw new PendingObservation("native result destination observation unavailable");
}
// Independent public source and destination reads, plus finalized metachain
// notarization. This is ordinary localnet evidence, not a P13 proof or DRWA ACK.
export async function observeOrdinaryCanonical(read, identity, pause, attempts=25, emitObservation=()=>{}) {
  assert(hash64(identity.hash) && hash64(identity.terminalBlockHash) && coordinate(identity.nonce), "transaction coordinates differ", {hash:identity.hash,terminalBlockHash:identity.terminalBlockHash,nonce:identity.nonce}, "two 64-hex hashes and nonnegative safe integer nonce");
  assert(SHARDS.includes(identity.sourceShard) && SHARDS.includes(identity.destinationShard), "transaction shards differ", {source:identity.sourceShard,destination:identity.destinationShard}, SHARDS);
  assert.notEqual(identity.sourceShard, identity.destinationShard);
  for (let attempt=0; attempt<attempts; ++attempt) {
    try {
      const sourceObservation=await leg(read,identity,identity.sourceShard,"source",emitObservation);
      const destinationObservation=await leg(read,identity,identity.destinationShard,"destination",emitObservation);
      const source=sourceObservation.evidence, destination=destinationObservation.evidence;
      assert.equal(source.miniblockHash,destination.miniblockHash,"cross-shard miniblock differs");
      assert([source.blockHash,destination.blockHash].includes(identity.terminalBlockHash),
        "terminal result block does not match an independently observed canonical leg", identity.terminalBlockHash, [source.blockHash,destination.blockHash]);
      const results=[];
      for (const observation of [sourceObservation,destinationObservation]) {
        const observed=[];
        for (const result of observation.history.smartContractResults ?? []) {
          const native=await resultEvidence(read,observation,result,emitObservation,
            [source,destination].map(leg=>({nonce:leg.metaNonce,hash:leg.metaHash})));
          observed.push(native.hash);
          if (!results.some(r=>r.hash===native.hash)) results.push(native);
        }
        observation.evidence.execution.resultHashes=observed;
      }
      // A root leg can independently expose a receipt SCR for this parent.
      // Do not silently omit it if the historical parent result list is missing.
      const receiptHashes=new Set([...sourceObservation.rootReceiptResults,...destinationObservation.rootReceiptResults]);
      for (const hash of receiptHashes) assert(results.some(r=>r.hash===hash),
        "canonical parent receipt missing from historical result list",results.map(r=>r.hash),hash);
      return {terminalBlockHash:identity.terminalBlockHash,source,destination,results};
    } catch (error) {
      if (!(error instanceof PendingObservation)) throw error;
      if (attempt+1===attempts) throw error;
      await pause(2000);
    }
  }
  throw new Error("ordinary canonical observations unavailable");
}

// The V3 public execution-result projection omits ReceiptsHash on both
// pinned nodes. Read the actual full native header by its canonical hash,
// not a substitute root or a synthesized receipt.
function nativeHash(value){
  if(typeof value!=="string")return undefined;
  const data=Buffer.from(value,"base64");
  return data.length===32&&data.toString("base64")===value?data.toString("hex"):undefined;
}
// The history repository indexes notifications by miniblock, not by the
// shard-header hash (dblookupext/historyRepository.go:414–442,449–452,
// 470–474,518–522). A later notification from the metachain itself can
// replace both coordinates. Validate its own native execution membership
// and an earlier exact native ShardInfo membership independently.
export function toMetaNotification(proof,source,history){
  const mini=history.miniblockHash, sh=source.shard, tx=history.hash;
  const pairs=proof?.headers, highest=proof?.highest;
  if(!hash64(mini)||!hash64(tx)||history.sourceShard!==sh||history.destinationShard!==META||
     history.blockHash!==source.hash||history.blockNonce!==source.nonce||
     !Array.isArray(pairs)||pairs.length<2||pairs.length>17||!coordinate(highest))return null;
  const carrier=pairs.at(-1)?.block;
  if(!carrier||carrier.hash!==history.NotarizedAtSourceInMetaHash||
     carrier.nonce!==history.notarizedAtSourceInMetaNonce||carrier.nonce>highest||
     pairs.length!==Math.min(17,carrier.nonce))return null;
  const nativeMatches=ms=>Array.isArray(ms)?ms.filter(m=>nativeHash(m.hash)===mini&&
    m.senderShardID===sh&&m.receiverShardID===META).length:0;
  const txMatches=b=>(b.miniBlocks??[]).filter(m=>m.hash===mini&&m.sourceShard===sh&&m.destinationShard===META)
    .flatMap(m=>(m.transactions??[]).filter(t=>t.hash===tx)).length;
  let prev; const exact=[];
  for(const {block:b,native:n} of pairs){
    if(!b||b.shard!==META||b.status!=="on-chain"||!hash64(b.hash)||!coordinate(b.nonce)||b.nonce>highest||
      !coordinate(b.round)||!coordinate(b.epoch)||!hash64(b.prevBlockHash)||
      (prev&&(b.nonce!==prev.nonce+1||b.prevBlockHash!==prev.hash)))return null;
    prev=b;
    const refs=(b.notarizedBlocks??[]).filter(x=>x.shard===sh&&x.hash===source.hash&&x.nonce===source.nonce);
    if(refs.length){
      if(refs.length!==1||!nativeCoordinate(b,n))return null;
      const matches=(n.shardInfo??[]).filter(sd=>sd.shardID===sh&&nativeHash(sd.headerHash)===source.hash&&
        sd.nonce===source.nonce&&sd.round===source.round);
      if(matches.length!==1||nativeMatches(matches[0].shardMiniBlockHeaders)!==1)return null;
      exact.push(b);
    }
  }
  if(exact.length!==1||exact[0].nonce>=carrier.nonce)return null;
  const n=pairs.at(-1).native;
  if(!nativeCoordinate(carrier,n))return null;
  const v3=Object.hasOwn(n,"epochChangeProposed");
  if(v3){
    if(typeof n.epochChangeProposed!=="boolean"||Object.hasOwn(n,"rootHash")||!Array.isArray(n.executionResults))return null;
    const matches=n.executionResults.filter(x=>nativeMatches(x.miniBlockHeaders)>0);
    if(matches.length!==1||nativeMatches(matches[0].miniBlockHeaders)!==1)return null;
    const base=matches[0].executionResult?.baseExecutionResult;
    if(!base||!nativeHash(base.headerHash))return null;
    const destinations=pairs.slice(0,-1).map(p=>p.block).filter(b=>b.hash===nativeHash(base.headerHash)&&
      b.nonce===base.headerNonce&&b.round===base.headerRound&&b.epoch===base.headerEpoch&&txMatches(b)===1);
    if(destinations.length!==1)return null;
  } else {
    if(!nativeHash(n.rootHash)||["executionResults","lastExecutionResult","shardInfoProposal","timestampMs"].some(k=>Object.hasOwn(n,k))||
      nativeMatches(n.miniBlockHeaders)!==1||txMatches(carrier)!==1)return null;
  }
  return exact[0];
}
function nativeCoordinate(b,n){
  return n&&n.nonce===b.nonce&&n.round===b.round&&n.epoch===b.epoch&&nativeHash(n.prevHash)===b.prevBlockHash;
}
// Separate diagnostic summary: the complete proof still belongs only to the
// acceptance predicate and ordinary qualification evidence.
function notificationDiagnostic(proof,source,history){
  const h=x=>typeof x==="string"&&x.length===44?nativeHash(x):null;
  const miniMatch=x=>h(x?.hash)===history.miniblockHash&&x?.senderShardID===source.shard&&x?.receiverShardID===META;
  const miniCount=x=>Array.isArray(x)?x.filter(miniMatch).length:null;
  return {highest:diagnosticNumber(proof.highest),headerCount:diagnosticCount(proof.headers),
    headers:diagnosticList(proof.headers,({block,native})=>({block:{...diagnosticPoint(block),
      round:diagnosticNumber(block?.round),prevBlockHash:diagnosticHash(block?.prevBlockHash),
      notarizedBlockCount:diagnosticCount(block?.notarizedBlocks),sourceReferenceCount:Array.isArray(block?.notarizedBlocks)?
        block.notarizedBlocks.filter(b=>b.shard===source.shard&&b.hash===source.hash&&b.nonce===source.nonce).length:null,
      miniblockCount:diagnosticCount(block?.miniBlocks)},
      native:native?{nonce:diagnosticNumber(native.nonce),round:diagnosticNumber(native.round),epoch:diagnosticNumber(native.epoch),
        prevHash:h(native.prevHash),epochChangeProposed:typeof native.epochChangeProposed==="boolean"?native.epochChangeProposed:null,
        shardInfoCount:diagnosticCount(native.shardInfo),shardInfo:diagnosticList(native.shardInfo,b=>({
          shard:diagnosticNumber(b.shardID),hash:h(b.headerHash),nonce:diagnosticNumber(b.nonce),round:diagnosticNumber(b.round),
          miniblockMatches:miniCount(b.shardMiniBlockHeaders)})),
        miniblockMatches:miniCount(native.miniBlockHeaders),
        executionResultCount:diagnosticCount(native.executionResults),executionResults:diagnosticList(native.executionResults,r=>{
          const b=r?.executionResult?.baseExecutionResult;
          return {hash:h(b?.headerHash),nonce:diagnosticNumber(b?.headerNonce),round:diagnosticNumber(b?.headerRound),
            epoch:diagnosticNumber(b?.headerEpoch),miniblockMatches:miniCount(r?.miniBlockHeaders)};
        })}:null}))};
}
async function readToMetaNotification(read,carrier,highest,source,history){
  const headers=[];
  for(let nonce=Math.max(1,carrier.nonce-16);nonce<=carrier.nonce;nonce++){
    const b=nonce===carrier.nonce?carrier:await read(META,"block",nonce);
    if(!b||b.nonce!==nonce)return {highest,headers};
    const exact=(b.notarizedBlocks??[]).some(x=>x.shard===source.shard&&x.hash===source.hash&&x.nonce===source.nonce);
    const native=(exact||nonce===carrier.nonce)?await read(META,"native-header",b.hash):undefined;
    headers.push({block:b,...(native?{native}:{})});
  }
  return {highest,headers};
}
export function nativeReceiptCommitment(block, execution, header){
  const refuse=ok=>assert(ok,"execution receipt commitment unavailable");
  refuse(header&&header.nonce===execution.nonce&&header.round===execution.round&&
    header.epoch===execution.epoch&&(execution.shard===META||header.shardID===execution.shard)&&
    nativeHash(header.prevHash)===execution.prevBlockHash);
  const matches=(header.executionResults??[]).filter(x=>{
    const base=execution.shard===META?x.executionResult?.baseExecutionResult:x.baseExecutionResult;
    return nativeHash(base?.headerHash)===block.hash&&base?.headerNonce===block.nonce;
  });
  refuse(matches.length===1);
  const match=matches[0], base=execution.shard===META?match.executionResult.baseExecutionResult:match.baseExecutionResult;
  const publicMatches=(execution.executionResults??[]).filter(x=>x.headerHash===block.hash&&x.headerNonce===block.nonce);
  refuse(publicMatches.length===1&&base.headerRound===block.round&&base.headerEpoch===block.epoch&&
    publicMatches[0].headerRound===base.headerRound&&publicMatches[0].headerEpoch===base.headerEpoch&&
    hash64(publicMatches[0].rootHash)&&nativeHash(base.rootHash)===publicMatches[0].rootHash);
  const receipt=nativeHash(match.receiptsHash);
  refuse(hash64(receipt)&&(!publicMatches[0].receiptsHash||publicMatches[0].receiptsHash===receipt));
  return receipt;
}

// SP2-18 uses the same independent observer predicates, and retains raw
// inputs needed by its offline verifier rather than only a PASS summary.
export async function collectOrdinaryRaw(read, identity, pause, attempts=25, expectedStatus="success", expectedProcess="success", emitObservation=()=>{}) {
  assert(["success","fail","invalid"].includes(expectedStatus) && ["success","fail","invalid"].includes(expectedProcess) &&
    (expectedProcess!=="success" || expectedStatus==="success"),"unsupported expected ordinary outcome");

  const sink=emitObservation;
  async function rawLeg(o) {
    const {shard,metaNonce}=o.evidence;
    const status=available(await read(shard,"status"),"raw final status unavailable");
    const raw={history:o.history,block:o.rawBlock,status};
    if(shard!==META) {
      raw.metachain_block=available(await read(META,"block",metaNonce),"raw metachain block unavailable");
      raw.metachain_status=available(await read(META,"status"),"raw metachain status unavailable");
      if(o.toMetaProof) raw.to_meta_notification=o.toMetaProof;
    }
    if(!hash64(o.rawBlock.receiptsHash)) {
      for(let n=o.rawBlock.nonce;n<=Math.min(status.erd_highest_final_nonce,o.rawBlock.nonce+16);n++) {
        const b=available(await read(shard,"block",n),"execution header unavailable");
        if([...(b.executionResults??[]),b.lastExecutionResult].some(x=>x?.headerHash===o.rawBlock.hash && x.headerNonce===o.rawBlock.nonce && hash64(x.receiptsHash))) {
          blockCoordinate(b,b.hash,n,shard);
          assert(hash64(b.hash),"execution header hash format differs");
          raw.execution_block=b; raw.execution_status=status; break;
        }
        if((b.executionResults??[]).some(x=>x.headerHash===o.rawBlock.hash&&x.headerNonce===o.rawBlock.nonce)){
          blockCoordinate(b,b.hash,n,shard);
          assert(hash64(b.hash),"execution header hash format differs");
          const header=available(await read(shard,"native-header",b.hash),"native execution header unavailable");
          nativeReceiptCommitment(o.rawBlock,b,header);
          raw.execution_block=b; raw.execution_status=status; raw.execution_native_header=header; break;
        }
      }
      if(!raw.execution_block) throw new PendingObservation("execution receipt commitment unavailable");
    }
    return raw;
  }
  for(let i=0;i<attempts;i++) {
    try {
      const source=identity.sourceShard, dest=identity.destinationShard;
      const roots=source===dest ? [await leg(read,identity,dest,"destination",sink,undefined,[],undefined,expectedStatus,expectedProcess)] :
        [await leg(read,identity,source,"source",sink,undefined,[],undefined,"success",expectedProcess), await leg(read,identity,dest,"destination",sink,undefined,[],undefined,expectedStatus,expectedProcess)];
      assert(roots.some(r=>r.evidence.blockHash===identity.terminalBlockHash),"terminal block missing");
      if(roots.length===2) assert.equal(roots[0].evidence.miniblockHash,roots[1].evidence.miniblockHash);
      const parent=roots.find(r=>r.evidence.blockHash===identity.terminalBlockHash);
      const results=parent.history.smartContractResults??[];
      for(const root of roots) for(const result of root.history.smartContractResults??[])
        assert(results.some(r=>r.hash===result.hash&&r.originalTxHash===result.originalTxHash&&r.prevTxHash===result.prevTxHash),
          "terminal native result list omits a root result");
      const anchors=roots.map(r=>({nonce:r.evidence.metaNonce,hash:r.evidence.metaHash}));
      const legs=[];
      for(const r of results) legs.push(await resultEvidence(read,parent,r,sink,anchors,true,expectedProcess));
      for(const root of roots) for(const h of root.rootReceiptResults)
        assert(results.some(r=>r.hash===h),"native result omitted");
      // Proxy applySortOnScrs orders the transaction's result array by
      // hash. Preserve native histories verbatim and expose result legs
      // in that exact order; the independent verifier checks every row.
      const resultLegs=await Promise.all(legs.map(rawLeg));
      assert.equal(new Set(resultLegs.map(l=>l.history.hash)).size,resultLegs.length,"duplicate canonical result leg");
      resultLegs.sort((a,b)=>a.history.hash<b.history.hash?-1:a.history.hash>b.history.hash?1:0);
      return {canonical_legs:await Promise.all(roots.map(rawLeg)),result_legs:resultLegs};
    } catch(e) {
      if(!(e instanceof PendingObservation)||i+1===attempts) throw e;
      await pause(1000);
    }
  }
  throw new Error("ordinary raw observation unavailable");
}
