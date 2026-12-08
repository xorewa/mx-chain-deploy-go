// Pure parts of the SP2-13 composed-fault entry (no SDK, no network), tested offline.
import assert from "./ordinary-assert.mjs";

export const COMPOSED_STEP = "composed-fault-transfer";
// Synthetic amount in atomic units; the same magnitude the ordinary ESDT comparator moves (7).
export const COMPOSED_VALUE = 7n;
// Synthetic funding of the fresh sender in atomic units (1 EGLD, chosen): covers COMPOSED_VALUE and the fee of one
// native transfer at the network's minimum gas limit and price many times over; a genesis account holds about
// 2.5 million EGLD.
export const COMPOSED_FUND = 1000000000000000000n;
// Fresh keypairs drawn per shard before refusing (each draw lands in a given one of 3 shards with probability 1/3).
export const FRESH_DRAWS = 256;
const BECH32 = /^erd1[02-9ac-hj-np-z]{58}$/;

// Every address with a genesis, staking, delegation or reward role in the sealed package: each genesis.json account
// (with its delegation address) and every erd1 address named in nodesSetup.json (node owner/reward addresses),
// economics.toml, systemSmartContractsConfig.toml or genesisSmartContracts.json. The same rule as composed_fault.py
// reserved_addresses.
export function reservedAddresses(genesis, namingTexts) {
  const reserved = new Set(namingTexts.flatMap((text)=>text.match(/erd1[02-9ac-hj-np-z]{58}/g) ?? []));
  for (const x of genesis) {
    reserved.add(x.address);
    if (x.delegation?.address) reserved.add(x.delegation.address);
  }
  return reserved;
}

// The composed fault's shards: the funder's execution shard sends, the next execution shard receives.
export function composedShards(funderShard, shardCount) {
  assert(Number.isInteger(shardCount) && shardCount >= 2, "two execution shards required", shardCount, {minimum:2});
  assert(Number.isInteger(funderShard) && funderShard >= 0 && funderShard < shardCount,
    "funder shard is no execution shard", funderShard, {below:shardCount});
  return {sourceShard:funderShard, destinationShard:(funderShard + 1) % shardCount};
}

// A fresh run-time account in `shard`: drawn by `generate` (the pinned SDK's UserSecretKey.generate) until its
// address is in the shard and has no reserved role; refused after FRESH_DRAWS draws.
export function freshAccount(generate, addressOf, shardOf, shard, reserved, draws=FRESH_DRAWS) {
  for (let i = 0; i < draws; ++i) {
    const account = generate();
    const address = addressOf(account);
    if (shardOf(account) === shard && !reserved.has(address)) return account;
  }
  throw new Error("no fresh account in shard " + shard + " within " + draws + " draws");
}

// The session's command order: "fund" once, then "submit <sender> <receiver>" once, for the planned pair only.
export function sessionCommand(line, state, planned) {
  const words = line.trim().split(" ");
  if (words[0] === "fund" && words.length === 1) {
    assert.equal(state.funded, false, "funding resend refused");
    return {command:"fund"};
  }
  if (words[0] === "submit" && words.length === 3) {
    assert.equal(state.funded, true, "submission before the funding refused");
    assert.equal(state.submitted, false, "composed fault resend refused");
    requireSamePair(planned, words[1], words[2]);
    return {command:"submit"};
  }
  throw new Error("composed session command differs: " + JSON.stringify(line));
}

// The caller's pair must be the pair this runner planned; nothing is chosen at submit time.
export function requireSamePair(selected, sender, receiver) {
  assert(BECH32.test(sender ?? "") && BECH32.test(receiver ?? ""), "pair operand format differs",
    {sender, receiver}, "two erd1 bech32 addresses");
  assert.equal(selected.sender, sender, "selected sender differs");
  assert.equal(selected.receiver, receiver, "selected receiver differs");
}

// A signed transfer must carry exactly the planned amount before it is sent (the plan row announces it).
export function requirePlannedValue(tx, planned, what) {
  assert(typeof planned === "bigint" && planned > 0n, what + " planned value malformed", planned, "positive bigint");
  assert.equal(tx?.value, planned, what + " value differs from the plan");
  return tx;
}

// Exactly one broadcast per function; a second call is refused before reaching the transport.
export function singleSubmission(send) {
  let used = false;
  return async (tx) => {
    if (used) throw new Error("composed fault resend refused");
    used = true;
    return send(tx);
  };
}

export function reconcileOperands(args) {
  const [hash, nonce, sender, receiver] = args;
  assert(/^[0-9a-f]{64}$/.test(hash ?? ""), "reconcile hash format differs", hash, "64 lowercase hexadecimal characters");
  assert(/^(0|[1-9][0-9]*)$/.test(nonce ?? ""), "reconcile nonce format differs", nonce, "nonnegative integer");
  assert(BECH32.test(sender ?? "") && BECH32.test(receiver ?? ""), "reconcile pair format differs",
    {sender, receiver}, "two erd1 bech32 addresses");
  return {hash, nonce:BigInt(nonce), sender, receiver};
}
