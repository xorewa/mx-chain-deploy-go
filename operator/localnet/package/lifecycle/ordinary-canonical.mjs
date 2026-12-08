import assert from "./ordinary-assert.mjs";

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
  const scanned=[];
  const pending=message=>Object.assign(new PendingObservation(message),{
    receiptMetaSearch:{low,high:highest,anchors,scanned}});
  for(const [n,knownHash] of candidates) {
    const block=await read(META,"block",n);
    if (missing(block)) {
      scanned.push({nonce:n,unavailable:true});
      throw pending("final metachain block unavailable");
    }
    assert(hash64(block.hash),"metachain block hash format differs",block.hash,"64 hexadecimal characters");
    blockCoordinate(block,knownHash??block.hash,n,META);
    const refs=block.notarizedBlocks ?? [];
    const shardHeaders=refs.filter(b=>b.shard===shard);
    const count=shardHeaders.filter(b=>b.hash===hash&&b.nonce===nonce).length;
    scanned.push({nonce:n,hash:block.hash,shardHeaders:shardHeaders.map(b=>({nonce:b.nonce,hash:b.hash})),matchCount:count});
    if(count===0) continue;
    assert.equal(count,1,"metachain notarization does not uniquely bind the receipt block");
    return {block,highest,count,low,high:highest};
  }
  throw pending("metachain notarization of receipt block unavailable within read bound");
}

function executionEvidence(history, row, phase, receiptParent) {
  // Native historical status has execution-result and destination-notarization
  // information. Block rows on a cross-shard source may retain "pending"
  // (txStatusComputer.ComputeStatusWhenInStorageKnowingMiniblock); proposed
  // but unexecuted rows are explicitly "not-executable-in-block" in baseBlock.
  if (history.status==="pending") throw new PendingObservation("native historical terminal status pending");
  const inherited=receiptParent!==undefined && history.status==="not-executable-in-block";
  if (!inherited) assert.equal(history.status, "success", "native historical execution status differs");
  if (inherited) {
    const {parent,result}=receiptParent;
    assert.equal(parent.history.status,"success","receipt parent historical execution differs");
    assert.equal(parent.evidence.execution.historyStatus,"success","receipt parent canonical execution differs");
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
  const allowed = phase === "source" ? ["pending", "success"] : ["success"];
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
  assert(!events.some(e=>["internalVMErrors","signalError"].includes(e.identifier)),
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

async function leg(read, identity, shard, phase, observed, supplied, anchors=[], receiptParent) {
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
          transactionHash:identity.hash,leg:phase,observer:`observer${SHARDS.indexOf(shard)}`,
          observerBlock:{shard,hash,nonce,miniblockHash:miniHash,highestFinalNonce:highest},
          metadata:{hashField,nonceField,hash:null,nonce:null},receiptBacked:true,
          status:"PENDING",reason:error.message,receiptMetaSearch:error.receiptMetaSearch??null,
          metachainBlock:null,matchCount:null});
        throw error;
      }
      const {block:meta,highest:final,count,low,high}=selected;
      metaHash=meta.hash; metaNonce=meta.nonce; metaFinal=final; receiptNotarized=true;
      observed({transactionHash:identity.hash,leg:phase,observer:`observer${SHARDS.indexOf(shard)}`,
        observerBlock:{shard,hash,nonce,miniblockHash:miniHash,highestFinalNonce:highest},
        metadata:{hashField,nonceField,hash:null,nonce:null},receiptBacked:true,
        receiptMetaSearch:{low,high,anchors},
        metachainBlock:{shard:meta.shard,hash:meta.hash,nonce:meta.nonce,highestFinalNonce:final,
          field:"notarizedBlocks",notarizedBlocks:(meta.notarizedBlocks??[]).map(b=>({shard:b.shard,hash:b.hash,nonce:b.nonce}))},
        matchCount:count});
    } else {
      if (missing(tx[hashField]) || missing(tx[nonceField])) {
        // Native history legitimately omits zero-value fields. Preserve the
        // unavailable operand and other public history coordinates before waiting.
        observed({transactionHash:identity.hash,leg:phase,observer:`observer${SHARDS.indexOf(shard)}`,
          observerBlock:{shard,hash,nonce,miniblockHash:miniHash,highestFinalNonce:highest},
          history:{sourceShard:identity.sourceShard,destinationShard:identity.destinationShard,
            originalTransactionHash:tx.originalTransactionHash ?? null,
            previousTransactionHash:tx.previousTransactionHash ?? null,
            sourceMetaHash:tx.NotarizedAtSourceInMetaHash ?? null,
            sourceMetaNonce:tx.notarizedAtSourceInMetaNonce ?? null,
            destinationMetaHash:tx.notarizedAtDestinationInMetaHash ?? null,
            destinationMetaNonce:tx.notarizedAtDestinationInMetaNonce ?? null},
          metadata:{hashField,nonceField,hash:tx[hashField] ?? null,nonce:tx[nonceField] ?? null},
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
      observed({transactionHash:identity.hash,leg:phase,observer:`observer${SHARDS.indexOf(shard)}`,
        observerBlock:{shard,hash,nonce,miniblockHash:miniHash,highestFinalNonce:highest},
        metadata:{hashField,nonceField,hash:metaHash,nonce:metaNonce},
        metachainBlock:{shard:meta.block.shard,hash:meta.block.hash,nonce:meta.block.nonce,
          highestFinalNonce:metaFinal,field:"notarizedBlocks",
          notarizedBlocks:references.map(b=>({shard:b.shard,hash:b.hash,nonce:b.nonce}))},
        matchCount:count});
      assert.equal(count, 1,"metachain notarization does not bind the observer block");
    }
  }
  const execution=executionEvidence(tx,row,phase,receiptNotarized?receiptParent:undefined);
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
    history:tx,blockRow:row,rootReceiptResults:(block.miniBlocks??[])
      .filter(m=>m.isFromReceiptsStorage===true && m.type==="SmartContractResultBlock" &&
        m.sourceShard===shard && m.destinationShard===shard)
      .flatMap(m=>(m.transactions??[]).filter(r=>r.originalTransactionHash===identity.hash &&
        r.type==="unsigned").map(r=>r.hash))};
}

// SCRs in the native history DTO are bound to their own destination block.
// We don't classify an amount, economic refund or protected ACK from a result.
async function resultEvidence(read, parent, result, emitObservation, anchors) {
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
      sourceShard:tx.sourceShard,destinationShard:tx.destinationShard},shard,"destination",emitObservation,tx,anchors,{parent,result});
    if (tx.sourceShard===shard && result.logs!=null &&
        (!observed.evidence.execution.inheritedCondition || tx.logs!=null))
      assert.deepEqual(tx.logs,result.logs,"native result logs differ");
    assert.equal(observed.blockRow.originalTransactionHash,rootHash,"canonical result origin differs");
    assert.equal(observed.blockRow.previousTransactionHash,result.prevTxHash,"canonical result predecessor differs");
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
