// SP2-13 composed fault (Runbook OP-10, Plan UQ-07): the ordinary runner's sealed runtime, set-up and
// read-only evidence (ordinary-esdt.mjs lines 17-58, observeOrdinary, observeOrdinaryCanonical), with exactly ONE
// ordinary cross-shard value transfer between two fresh run-time accounts, the sender funded once by one ordinary
// same-shard transfer from a genesis account. Modes, run by composed_fault.py:
//   session                         one process holds the fresh sender's key in memory only (never written, printed
//                                   or passed on argv); it prints the plan (addresses only, no transaction) and then
//                                   reads stdin: "fund" (the one funding transfer, observed to its process result),
//                                   then "submit <sender> <receiver>" (the one composed transfer, never observed or
//                                   resent here). End of input ends the session with nothing more sent.
//   reconcile <hash> <nonce> <sender> <receiver>
//                                   read-only: process-terminal and canonical evidence of that hash
import assert from "./ordinary-assert.mjs";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join, dirname, resolve, isAbsolute } from "node:path";
import { createInterface } from "node:readline";
import {
  Account, Address, AddressComputer, ProxyNetworkProvider, TransactionsFactoryConfig, TransferTransactionsFactory,
  UserSecretKey,
} from "@multiversx/sdk-core";
import { createChainTransport } from "./dist/chain-transport.js";
import { observeOrdinary } from "./ordinary-observation.mjs";
import { createOrdinaryObserverReader, observeOrdinaryCanonical } from "./ordinary-canonical.mjs";
import {
  COMPOSED_FUND, COMPOSED_STEP, COMPOSED_VALUE, composedShards, freshAccount, reconcileOperands, requirePlannedValue,
  reservedAddresses, sessionCommand, singleSubmission,
} from "./ordinary-composed-core.mjs";

const emit = (row) => console.log(JSON.stringify(row, (_, v) => typeof v === "bigint" ? v.toString() : v));
const base = process.env.RWA_CHAIN_PROVIDER_URL;
const pkg = process.env.RWA_DRWA_LOCALNET_PACKAGE;
const manifestFile = process.env.RWA_DRWA_LOCALNET_MANIFEST;
assert.equal(base === "http://127.0.0.1:7950", true, "selected loopback provider differs");
assert.equal(process.env.RWA_CHAIN_EXPECTED_ID, "local-testnet");
assert(pkg && manifestFile, "sealed package paths unavailable", {packagePresent:Boolean(pkg),manifestPresent:Boolean(manifestFile)}, {packagePresent:true,manifestPresent:true});
const manifest = JSON.parse(await readFile(manifestFile, "utf8"));
assert.equal(pkg === (manifest.package_root==="package" ? resolve(dirname(manifestFile),"package") : (isAbsolute(manifest.package_root) ? manifest.package_root : null)), true, "sealed package root differs");
async function member(name) {
  const data = await readFile(join(pkg, name));
  assert.equal(createHash("sha256").update(data).digest("hex"), manifest.members[name]?.sha256);
  return data;
}
const SHARD_COUNT = 3;                 // the sealed localnet's execution shards (AddressComputer, ordinary-esdt.mjs)
const computer = new AddressComputer(SHARD_COUNT);
const shardOf = (account) => computer.getShardOfAddress(account.address);
const provider = new ProxyNetworkProvider(base, { maxRedirects: 0, proxy: false });
const transport = createChainTransport({ gatewayUrl: base, expectedChainId: "local-testnet" }, () => provider);
const sleep = (ms)=>new Promise((r)=>setTimeout(r,ms));
const [mode, ...args] = process.argv.slice(2);
const step = COMPOSED_STEP;

// One signed native transfer without data at the network minimum gas price, its nonce read from the chain.
async function nativeTransfer(from, to, amount) {
  const network = await provider.getNetworkConfig();
  assert.equal(network.chainID, "local-testnet");
  const config = new TransactionsFactoryConfig({chainID:network.chainID});
  config.minGasLimit = network.minGasLimit;
  config.gasLimitPerByte = network.gasPerDataByte;
  const maxGas = BigInt(network.raw.erd_max_gas_per_transaction);
  const tx = await new TransferTransactionsFactory({config}).createTransactionForNativeTokenTransfer(from.address,
    {receiver:to,nativeAmount:amount});
  assert.equal(Buffer.from(tx.data).length, 0, "native transfer carries no data");
  assert(tx.gasLimit <= maxGas, "ordinary gas limit exceeds maximum", tx.gasLimit, {maximum:maxGas});
  tx.version = Number(network.raw.erd_min_transaction_version);
  tx.gasPrice = network.minGasPrice;
  tx.nonce = await transport.getAccountNonce(from.address.toBech32());
  tx.signature = await from.signTransaction(tx);
  return tx;
}

let hash;
try {
  if (mode === "session") {
    assert.equal(args.length, 0, "session takes no operands");
    const genesis = JSON.parse(await member("node/config/genesis.json"));
    await member("node/config/walletKey.pem");
    const naming = [];
    for (const name of ["nodesSetup.json","economics.toml","systemSmartContractsConfig.toml","genesisSmartContracts.json"])
      naming.push((await member("node/config/"+name)).toString("utf8"));
    const reserved = reservedAddresses(genesis, naming);
    // The funder: the first genesis wallet of the sealed walletKey.pem.
    const funder = await Account.newFromPem(join(pkg, "node/config/walletKey.pem"), 0);
    assert(genesis.some((x)=>x.address === funder.address.toBech32()), "funder is no genesis account",
      funder.address.toBech32(), "a genesis.json address");
    const shards = composedShards(shardOf(funder), SHARD_COUNT);
    const fresh = (shard)=>freshAccount(()=>new Account(UserSecretKey.generate()), (x)=>x.address.toBech32(), shardOf,
      shard, reserved);
    const sender = fresh(shards.sourceShard);
    const receiver = fresh(shards.destinationShard).address;   // only the address is kept; its key is dropped here
    const planned = {sender:sender.address.toBech32(), receiver:receiver.toBech32()};
    // The amounts announced in the plan are the amounts sent: each signed transfer is checked against them.
    const amounts = {fundValue:COMPOSED_FUND, value:COMPOSED_VALUE};
    emit({kind:"composed-plan",step,funder:funder.address.toBech32(),...planned,...shards,...amounts});
    const state = {funded:false, submitted:false};
    const fundOnce = singleSubmission((signed)=>transport.sendTransaction(signed));
    const submitOnce = singleSubmission((signed)=>transport.sendTransaction(signed));
    for await (const line of createInterface({input:process.stdin, crlfDelay:Infinity})) {
      const {command} = sessionCommand(line, state, planned);
      if (command === "fund") {
        state.funded = true;           // refused a second time whatever this attempt's outcome
        const tx = requirePlannedValue(await nativeTransfer(funder, sender.address, amounts.fundValue),
          amounts.fundValue, "funding");
        hash = await fundOnce(tx);
        assert(/^[0-9a-f]{64}$/i.test(hash), "funding hash format differs", hash, "64 hexadecimal characters");
        emit({kind:"composed-funding-submitted",step,hash,nonce:tx.nonce,value:tx.value,gasLimit:tx.gasLimit,
          gasPrice:tx.gasPrice,funder:funder.address.toBech32(),sender:planned.sender,shard:shards.sourceShard});
        const result = await observeOrdinary(transport,tx,hash,sleep,25);
        emit({kind:"composed-funded",step,hash,status:"PASS",blockHash:result.blockHash});
        hash = undefined;
      } else {
        state.submitted = true;
        const tx = requirePlannedValue(await nativeTransfer(sender, receiver, amounts.value), amounts.value,
          "composed transfer");
        // Exactly one submission; never retry or resend after an ambiguous response.
        hash = await submitOnce(tx);
        assert(/^[0-9a-f]{64}$/i.test(hash), "submission hash format differs", hash, "64 hexadecimal characters");
        emit({kind:"ordinary-submitted",step,hash,nonce:tx.nonce,value:tx.value,gasLimit:tx.gasLimit,gasPrice:tx.gasPrice,
          ...planned,...shards});
        break;
      }
    }
    emit({kind:"composed-closed",step,...state});
  } else if (mode === "reconcile") {
    assert.equal(args.length, 4, "reconcile takes hash, nonce, sender and receiver");
    const operands = reconcileOperands(args);
    hash = operands.hash;
    const tx = {sender:Address.newFromBech32(operands.sender),receiver:Address.newFromBech32(operands.receiver),
      nonce:operands.nonce,data:new Uint8Array()};
    const sourceShard = computer.getShardOfAddress(tx.sender), destinationShard = computer.getShardOfAddress(tx.receiver);
    let provisional=false;
    const result = await observeOrdinary(transport,tx,hash,sleep,25,status=>{
      provisional=true;
      emit({kind:"ordinary-phase",step,hash,phase:"provisional",status:status.status});
    });
    if (!provisional) emit({kind:"ordinary-phase",step,hash,phase:"provisional",status:"NOT_OBSERVED"});
    emit({kind:"ordinary-phase",step,hash,phase:"process-terminal",status:"PASS",blockHash:result.blockHash});
    const canonical = await observeOrdinaryCanonical(createOrdinaryObserverReader(manifest),
      {hash,terminalBlockHash:result.blockHash,nonce:Number(operands.nonce),sourceShard,destinationShard},sleep,25,
      observation=>emit({kind:"ordinary-notarization-observation",step,hash,...observation}));
    emit({kind:"ordinary-phase",step,hash,phase:"canonical-final",status:"PASS",...canonical});
  } else {
    throw new Error("composed mode differs: "+mode);
  }
} catch (e) {
  emit({kind:"ordinary-step",step,status:"FAIL",...(hash?{hash}:{}),reason:e instanceof Error?e.message:String(e)});
  process.exitCode=1;
} finally {
  if (mode === "session") process.stdin.destroy();   // the process (and the key in its memory) ends here
}
