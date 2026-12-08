import assert from "node:assert/strict";
import test from "node:test";
import {
  COMPOSED_FUND, COMPOSED_VALUE, FRESH_DRAWS, composedShards, freshAccount, reconcileOperands, requirePlannedValue,
  requireSamePair, reservedAddresses, sessionCommand, singleSubmission,
} from "./ordinary-composed-core.mjs";

// Synthetic addresses and shard labels only; no SDK, signer, network or chain state.
const A = "erd1" + "q".repeat(58), B = "erd1" + "p".repeat(58);
const C = "erd1" + "c".repeat(58), D = "erd1" + "d".repeat(58), E = "erd1" + "e".repeat(58);

test("reserved addresses: every genesis account, its delegation and every address named in the configs", () => {
  const none = {address:"", value:"0"};
  const genesis = [{address:A, balance:"5", stakingvalue:"2500", delegation:none},
                   {address:B, balance:"5", stakingvalue:"0", delegation:{address:C, value:"1"}}];
  assert.deepEqual([...reservedAddresses(genesis, [`{"initialNodes":[{"address":"${D}"}]}`, "x"])].sort(),
    [A, B, C, D].sort());
  assert.equal(reservedAddresses([], ["no address"]).size, 0);
  assert.equal(COMPOSED_VALUE, 7n);
  assert.equal(COMPOSED_FUND > COMPOSED_VALUE, true);
});

test("the funder's shard sends and the next execution shard receives", () => {
  assert.deepEqual(composedShards(0, 3), {sourceShard:0, destinationShard:1});
  assert.deepEqual(composedShards(2, 3), {sourceShard:2, destinationShard:0});
  assert.throws(()=>composedShards(3, 3), /no execution shard/);
  assert.throws(()=>composedShards(-1, 3), /no execution shard/);
  assert.throws(()=>composedShards(0, 1), /two execution shards/);
});

test("a fresh account is drawn until it is in the shard and has no reserved role", () => {
  const draws = [{a:A, s:1}, {a:B, s:0}, {a:C, s:1}, {a:D, s:1}];
  let i = 0;
  const pick = freshAccount(()=>draws[i++], (x)=>x.a, (x)=>x.s, 1, new Set([C]));
  assert.equal(pick.a, A);
  i = 1;
  assert.equal(freshAccount(()=>draws[i++], (x)=>x.a, (x)=>x.s, 1, new Set([C])).a, D);   // skips B (shard) and C (reserved)
  let n = 0;
  assert.throws(()=>freshAccount(()=>(++n, {a:E, s:0}), (x)=>x.a, (x)=>x.s, 1, new Set()), /no fresh account/);
  assert.equal(n, FRESH_DRAWS);
  n = 0;
  assert.throws(()=>freshAccount(()=>(++n, {a:E, s:1}), (x)=>x.a, (x)=>x.s, 1, new Set([E]), 3), /within 3 draws/);
  assert.equal(n, 3);
});

test("session commands: fund once, then submit once for the planned pair only", () => {
  const planned = {sender:A, receiver:B};
  const fresh = {funded:false, submitted:false};
  assert.deepEqual(sessionCommand("fund", fresh, planned), {command:"fund"});
  assert.throws(()=>sessionCommand("fund", {funded:true, submitted:false}, planned), /funding resend refused/);
  assert.throws(()=>sessionCommand(`submit ${A} ${B}`, fresh, planned), /before the funding/);
  assert.deepEqual(sessionCommand(`submit ${A} ${B}`, {funded:true, submitted:false}, planned), {command:"submit"});
  assert.throws(()=>sessionCommand(`submit ${A} ${B}`, {funded:true, submitted:true}, planned), /resend refused/);
  assert.throws(()=>sessionCommand(`submit ${B} ${A}`, {funded:true, submitted:false}, planned), /selected sender differs/);
  assert.throws(()=>sessionCommand(`submit ${A} ${C}`, {funded:true, submitted:false}, planned), /selected receiver differs/);
  for (const line of ["", "fund now", "submit", `submit ${A}`, "select", "FUND"])
    assert.throws(()=>sessionCommand(line, fresh, planned), /command differs/, line);
});

test("refuses a pair other than the selected one", () => {
  requireSamePair({sender:A,receiver:B}, A, B);
  assert.throws(()=>requireSamePair({sender:A,receiver:B}, B, A), /selected sender differs/);
  assert.throws(()=>requireSamePair({sender:A,receiver:B}, A, "erd1short"), /pair operand format differs/);
});

test("broadcasts once and refuses a resend before the transport", async () => {
  const sent = [];
  const send = singleSubmission(async (tx)=>{ sent.push(tx); return "a".repeat(64); });
  assert.equal(await send("tx"), "a".repeat(64));
  await assert.rejects(send("tx"), /resend refused/);
  assert.deepEqual(sent, ["tx"]);
});

test("reconcile operands are exact", () => {
  assert.deepEqual(reconcileOperands(["b".repeat(64), "12", A, B]), {hash:"b".repeat(64), nonce:12n, sender:A, receiver:B});
  assert.throws(()=>reconcileOperands(["B".repeat(64), "12", A, B]), /hash format/);
  assert.throws(()=>reconcileOperands(["b".repeat(64), "012", A, B]), /nonce format/);
});

test("a signed transfer carries exactly the planned value", () => {
  const tx = {value:COMPOSED_VALUE};
  assert.equal(requirePlannedValue(tx, COMPOSED_VALUE, "composed transfer"), tx);
  assert.throws(()=>requirePlannedValue({value:COMPOSED_VALUE + 1n}, COMPOSED_VALUE, "composed transfer"),
    /composed transfer value differs from the plan/);
  assert.throws(()=>requirePlannedValue({value:7}, COMPOSED_VALUE, "composed transfer"), /value differs from the plan/);
  assert.throws(()=>requirePlannedValue({}, COMPOSED_FUND, "funding"), /funding value differs from the plan/);
  assert.throws(()=>requirePlannedValue(undefined, COMPOSED_FUND, "funding"), /funding value differs from the plan/);
  assert.throws(()=>requirePlannedValue(tx, 7, "funding"), /planned value malformed/);
  assert.throws(()=>requirePlannedValue({value:0n}, 0n, "funding"), /planned value malformed/);
});
