// Serialize the exact unsigned native original with the pinned SDK codec.
import { readFileSync } from "node:fs";
import { Transaction, TransactionComputer } from "@multiversx/sdk-core";

const plain = JSON.parse(readFileSync(0, "utf8"));
if (Object.hasOwn(plain, "signature") || plain.chainID !== "local-testnet" || plain.version !== 1) {
  throw new Error("unsigned direct loopback original required");
}
const tx = Transaction.newFromPlainObject({ ...plain, signature: "" });
process.stdout.write(Buffer.from(new TransactionComputer().computeBytesForSigning(tx)).toString("hex") + "\n");
