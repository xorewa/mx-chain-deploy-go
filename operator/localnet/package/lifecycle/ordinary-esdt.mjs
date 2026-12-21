// Read-only evidence plus one ordinary native fungible issue and one ordinary
// ESDT transfer, using the pinned upstream SDK on the sealed synthetic localnet.
import assert from "./ordinary-assert.mjs";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join, dirname, resolve, isAbsolute } from "node:path";
import {
  Account, AddressComputer, ProxyNetworkProvider, Token,
  TokenManagementTransactionsFactory, TokenManagementTransactionsOutcomeParser,
  TokenTransfer, TransactionsFactoryConfig, TransferTransactionsFactory,
} from "@multiversx/sdk-core";
import { createChainTransport } from "./dist/chain-transport.js";
import { ordinaryBalance } from "./ordinary-balance.mjs";
import { observeOrdinary } from "./ordinary-observation.mjs";
import { createOrdinaryObserverReader, observeOrdinaryCanonical } from "./ordinary-canonical.mjs";

const emit = (row) => console.log(JSON.stringify(row, (_, v) => typeof v === "bigint" ? v.toString() : v));
const base = process.env.RWA_CHAIN_PROVIDER_URL;
const pkg = process.env.RWA_DRWA_LOCALNET_PACKAGE;
const manifestFile = process.env.RWA_DRWA_LOCALNET_MANIFEST;
assert.equal(base === "http://127.0.0.1:7950", true, "selected loopback provider differs");
assert.equal(process.env.RWA_CHAIN_EXPECTED_ID, "local-testnet");
assert(pkg && manifestFile, "sealed package paths unavailable", {packagePresent:Boolean(pkg),manifestPresent:Boolean(manifestFile)}, {packagePresent:true,manifestPresent:true});
const manifest = JSON.parse(await readFile(manifestFile, "utf8"));
assert.equal(pkg === (manifest.package_root==="package" ? resolve(dirname(manifestFile),"package") : (isAbsolute(manifest.package_root) ? manifest.package_root : null)), true, "sealed package root differs");
const readObserver=createOrdinaryObserverReader(manifest);
async function member(name) {
  const data = await readFile(join(pkg, name));
  assert.equal(createHash("sha256").update(data).digest("hex"), manifest.members[name]?.sha256);
  return data;
}
const genesis = JSON.parse(await member("node/config/genesis.json"));
await member("node/config/walletKey.pem");
const funded = new Set(genesis.filter((x)=>BigInt(x.balance)>0n).map((x)=>x.address));
const accounts = [];
for (let i=0; i<genesis.length; ++i) {
  const account = await Account.newFromPem(join(pkg, "node/config/walletKey.pem"), i);
  if (funded.has(account.address.toBech32())) accounts.push(account);
}
assert(accounts.length >= 2, "funded wallet count insufficient", accounts.length, {minimum:2});
const computer = new AddressComputer(3);
const sender = accounts[0];
const receiver = accounts.find((x) => computer.getShardOfAddress(x.address) !== computer.getShardOfAddress(sender.address));
assert(receiver, "two funded wallets on distinct shards required", accounts.map(x=>computer.getShardOfAddress(x.address)), {minimumDistinct:2});
const provider = new ProxyNetworkProvider(base, { maxRedirects: 0, proxy: false });
const transport = createChainTransport({ gatewayUrl: base, expectedChainId: "local-testnet" }, () => provider);
const network = await provider.getNetworkConfig();
assert.equal(network.chainID, "local-testnet");
const config = new TransactionsFactoryConfig({chainID:network.chainID});
config.minGasLimit = network.minGasLimit;
config.gasLimitPerByte = network.gasPerDataByte;
const sc = (await member("node/config/systemSmartContractsConfig.toml")).toString("utf8");
const cost = sc.match(/^\s*BaseIssuingCost\s*=\s*"([0-9]+)"/m);
assert(cost, "ordinary issuance cost missing", Boolean(cost), true);
config.issueCost = BigInt(cost[1]);
const maxGas = BigInt(network.raw.erd_max_gas_per_transaction);
const version = Number(network.raw.erd_min_transaction_version);
const sleep = (ms)=>new Promise((r)=>setTimeout(r,ms));
let step="ordinary-issue", hash;
async function execute(tx) {
  assert.equal(tx.chainID, "local-testnet");
  assert(tx.gasLimit <= maxGas, "ordinary gas limit exceeds maximum", tx.gasLimit, {maximum:maxGas});
  tx.version = version;
  tx.gasPrice=network.minGasPrice;
  tx.nonce = await transport.getAccountNonce(sender.address.toBech32());
  tx.signature=await sender.signTransaction(tx);
  // Exactly one submission; never retry or resend after an ambiguous response.
  hash=await transport.sendTransaction(tx);
  assert(/^[0-9a-f]{64}$/i.test(hash), "submission hash format differs", hash, "64 hexadecimal characters");
  emit({kind:"ordinary-submitted",step,hash,nonce:tx.nonce});
  let provisional=false;
  const result=await observeOrdinary(transport,tx,hash,sleep,25,status=>{
    provisional=true;
    emit({kind:"ordinary-phase",step,hash,phase:"provisional",status:status.status});
  });
  if (!provisional) emit({kind:"ordinary-phase",step,hash,phase:"provisional",status:"NOT_OBSERVED"});
  emit({kind:"ordinary-phase",step,hash,phase:"process-terminal",status:"PASS",blockHash:result.blockHash});
  const identity={hash,terminalBlockHash:result.blockHash,nonce:Number(tx.nonce),sourceShard:computer.getShardOfAddress(tx.sender),
    destinationShard:computer.getShardOfAddress(tx.receiver)};
  const canonical=await observeOrdinaryCanonical(readObserver,identity,sleep,25,
    observation=>emit({kind:"ordinary-notarization-observation",step,hash,...observation}));
  emit({kind:"ordinary-phase",step,hash,phase:"canonical-final",status:"PASS",...canonical});
  return result;
}
async function balance(address, identifier) {
  const tokens=await provider.getFungibleTokensOfAccount(address);
  return ordinaryBalance(tokens,identifier);
}
try {
  const issueFactory = new TokenManagementTransactionsFactory({config});
  const issue = await issueFactory.createTransactionForIssuingFungible(sender.address, {
    tokenName:"F3OrdinaryLocalnet",tokenTicker:"FTHREE",initialSupply:1000n,numDecimals:0n,
    canFreeze:false,canWipe:false,canPause:false,canChangeOwner:false,canUpgrade:false,canAddSpecialRoles:false,
  });
  assert(Buffer.from(issue.data).toString().startsWith("issue@"), "issue function differs", Buffer.from(issue.data).toString().split("@")[0], "issue");
  const result = await execute(issue);
  const identifiers = new TokenManagementTransactionsOutcomeParser().parseIssueFungible(result);
  assert.equal(identifiers.length,1,"unique ordinary issue token expected");
  const identifier=identifiers[0].tokenIdentifier;
  assert(/^FTHREE-[0-9a-f]{6}$/.test(identifier), "ordinary token identifier format differs", identifier, "FTHREE- plus six lowercase hexadecimal characters");
  emit({kind:"ordinary-token-issued",step,hash,tokenIdentifier:identifier});
  let beforeSender=0n;
  for (let i=0;i<20;i++) {
    beforeSender=await balance(sender.address,identifier);
    if (beforeSender===1000n) break;
    await sleep(1000);
  }
  assert.equal(beforeSender,1000n,"ordinary issued balance not observed");
  const beforeReceiver=await balance(receiver.address,identifier);
  assert.equal(beforeReceiver,0n);
  emit({kind:"ordinary-step",step,status:"PASS",hash,tokenIdentifier:identifier,
    sourceShard:computer.getShardOfAddress(result.sender),destinationShard:computer.getShardOfAddress(result.receiver),blockHash:result.blockHash,
    senderBalance:beforeSender,receiverBalance:beforeReceiver});
  emit({kind:"ordinary-phase",step,hash,phase:"settlement",status:"PASS",senderBalance:beforeSender,receiverBalance:beforeReceiver});
  emit({kind:"ordinary-phase",step,hash,phase:"completion",status:"PASS",scope:"ordinary-issue-observed"});
  step="ordinary-esdt-transfer"; hash=undefined;
  const transferFactory=new TransferTransactionsFactory({config});
  const transfer=await transferFactory.createTransactionForESDTTokenTransfer(sender.address,{
    receiver:receiver.address,tokenTransfers:[new TokenTransfer({token:new Token({identifier,nonce:0n}),amount:7n})],
  });
  assert(Buffer.from(transfer.data).toString().startsWith("ESDTTransfer@"), "transfer function differs", Buffer.from(transfer.data).toString().split("@")[0], "ESDTTransfer");
  const transferred=await execute(transfer);
  let afterSender,afterReceiver;
  for (let i=0;i<20;i++) {
    afterSender=await balance(sender.address,identifier); afterReceiver=await balance(receiver.address,identifier);
    if (afterSender===993n && afterReceiver===7n) break;
    await sleep(1000);
  }
  assert.equal(afterSender,993n); assert.equal(afterReceiver,7n);
  emit({kind:"ordinary-step",step,status:"PASS",hash,tokenIdentifier:identifier,
    sourceShard:computer.getShardOfAddress(transferred.sender),destinationShard:computer.getShardOfAddress(transferred.receiver),blockHash:transferred.blockHash,
    beforeSender,beforeReceiver,afterSender,afterReceiver});
  emit({kind:"ordinary-phase",step,hash,phase:"settlement",status:"PASS",beforeSender,beforeReceiver,afterSender,afterReceiver});
  emit({kind:"ordinary-phase",step,hash,phase:"completion",status:"PASS",scope:"ordinary-transfer-observed"});
} catch (e) {
  emit({kind:"ordinary-step",step,status:"FAIL",...(hash?{hash}:{}),reason:e instanceof Error?e.message:String(e)});
  process.exitCode=1;
}
