// Verify the exact signed original hash with the existing MultiversX SDK codec.
// The input is one already-signed proxy transaction JSON object on stdin.
import { readFileSync } from "node:fs";
import { Transaction, TransactionComputer } from "@multiversx/sdk-core";

const plain = JSON.parse(readFileSync(0, "utf8"));
const tx = Transaction.newFromPlainObject(plain);
if (tx.signature.length !== 64 || tx.chainID !== "local-testnet") {
  throw new Error("signed local original unavailable");
}
process.stdout.write(new TransactionComputer().computeTransactionHash(tx) + "\n");
