import assert from "./ordinary-assert.mjs";

// Observe an already submitted ordinary transaction. This is the gateway's
// process result, not independent proof of canonical finality or an ACK.
export async function observeOrdinary(transport, tx, hash, pause, attempts=25, observed=()=>{}) {
  assert(/^[0-9a-f]{64}$/i.test(hash), "submitted hash format differs", hash, "64 hexadecimal characters");
  for (let attempt=0; attempt<attempts; ++attempt) {
    const status=await transport.getTransactionProcessStatus(hash).catch(()=>undefined);
    if (status && !status.isCompleted()) observed(status);
    if (status?.isCompleted()) {
      const result=await transport.getTransactionResult(hash);
      assert.equal(result.hash.toLowerCase(),hash.toLowerCase());
      assert(result.sender.equals(tx.sender) && result.receiver.equals(tx.receiver), "transaction addresses differ", {sender:result.sender.toString(),receiver:result.receiver.toString()}, {sender:tx.sender.toString(),receiver:tx.receiver.toString()});
      assert.equal(result.nonce,tx.nonce);
      assert(Buffer.from(result.data).equals(Buffer.from(tx.data)), "transaction data differs", Buffer.from(result.data).toString("hex"), Buffer.from(tx.data).toString("hex"));
      assert(status.isSuccessful() && result.status.isSuccessful(),
        "ordinary terminal transaction failed: "+status.status, {process:status.status,result:result.status.status}, {process:"success",result:"success"});
      return result;
    }
    await pause(2000);
  }
  throw new Error("ordinary transaction process status not terminal within polling bound; no resend");
}
