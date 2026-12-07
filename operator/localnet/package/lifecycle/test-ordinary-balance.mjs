import test from "node:test";
import assert from "node:assert/strict";
import { ordinaryBalance } from "./ordinary-balance.mjs";
test("reads exact SDK token amount DTO and ignores other token/nonzero nonce", () => {
  const identifier="FTHREE-123456";
  const entry={token:{identifier,nonce:0n},amount:1000n};
  assert.equal(ordinaryBalance([entry,{token:{identifier,nonce:1n},amount:7n}],identifier),1000n);
  assert.equal(ordinaryBalance([entry],"OTHER-123456"),0n);
  assert.throws(()=>ordinaryBalance([entry,entry],identifier),/duplicate/);
});
