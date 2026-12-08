import test from "node:test";
import assert from "node:assert/strict";
import { observeOrdinary } from "./ordinary-observation.mjs";

test("ordinary process receipt follows pending observation without another submission", async () => {
  const hash="a".repeat(64);
  const address=(value)=>({value,equals(other){return other.value===value;}});
  const tx={sender:address("ordinary-source"),receiver:address("ordinary-destination"),nonce:2n,data:Buffer.from("ordinary")};
  const completed={isCompleted:()=>true,isSuccessful:()=>true};
  const receipt={...tx,hash,blockHash:"b".repeat(64),status:completed};
  const observed=[], provisional=[];
  const transport={
    async getTransactionProcessStatus(h){
      observed.push(["status",h]);
      return observed.length===1?{status:"pending",isCompleted:()=>false}:completed;
    },
    async getTransactionResult(h){observed.push(["result",h]);return receipt;}
  };
  assert.equal(await observeOrdinary(transport,tx,hash,async (ms)=>observed.push(["wait",ms]),25,
    status=>provisional.push(status.status)),receipt);
  assert.deepEqual(provisional,["pending"]);
  assert.deepEqual(observed,[["status",hash],["wait",2000],["status",hash],["result",hash]]);
});

test("unavailable observation cannot cause a second submission", async () => {
  const hash="a".repeat(64);
  let queries=0, pauses=0, provisional=0;
  const transport={async getTransactionProcessStatus(){queries++;throw Error("synthetic read unavailable");}};
  await assert.rejects(observeOrdinary(transport,{},hash,async()=>{pauses++},2,
    ()=>{provisional++}),/not terminal.*no resend/);
  assert.deepEqual([queries,pauses,provisional],[2,2,0]);
});

test("failed ordinary comparison retains its public actual and expected values", async (t) => {
  const hash="a".repeat(64);
  const address={equals:()=>true,toString:()=>"ordinary-public-address"};
  const tx={sender:address,receiver:address,nonce:2n,data:Buffer.from("ordinary")};
  const completed={status:"success",isCompleted:()=>true,isSuccessful:()=>true};
  const rows=[];
  t.mock.method(console,"log",row=>rows.push(JSON.parse(row)));
  const transport={
    async getTransactionProcessStatus(){return completed;},
    async getTransactionResult(){return {...tx,nonce:3n,hash,status:completed};},
  };
  await assert.rejects(observeOrdinary(transport,tx,hash,async()=>{}),/3n !== 2n/);
  assert.equal(rows.length,1);
  assert.match(rows[0].check,/ordinary-observation\.mjs:\d+:\d+/);
  assert.deepEqual({...rows[0],check:undefined},{kind:"ordinary-assertion-failure",
    check:undefined,operator:"equal",actual:"3",expected:"2"});
});
