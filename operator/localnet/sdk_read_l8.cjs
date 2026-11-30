// Lane T, SP2-81C item 1 check L8: read-only SDK call against the localnet proxy on loopback.
// Usage: node sdk_read_l8.cjs <sdk-js-core checkout> <base URL, exactly http://127.0.0.1:<port>>
// Calls only ProxyNetworkProvider(base).getNetworkConfig(). No signer, wallet, key or transaction exists here.
// Every outgoing request is checked before it leaves: only GET to 127.0.0.1 is allowed; anything else throws.
"use strict";
const http = require("http");
const https = require("https");

const [, , checkout, base] = process.argv;
if (!checkout || !/^http:\/\/127\.0\.0\.1:[0-9]{1,5}$/.test(base || "")) {
  console.error("refused: base URL must be exactly http://127.0.0.1:<port>");
  process.exit(2);
}

function guard(original) {
  return function (...args) {
    let options = {};
    for (const a of args) {
      if (typeof a === "string" || a instanceof URL) {
        const u = new URL(a);
        options = { ...options, hostname: u.hostname, method: options.method };
      } else if (a && typeof a === "object") {
        options = { ...options, ...a };
      }
    }
    const host = options.hostname || options.host;
    const method = (options.method || "GET").toUpperCase();
    if (host !== "127.0.0.1" || method !== "GET") {
      throw new Error("refused request: " + method + " " + host);
    }
    return original.apply(this, args);
  };
}
http.request = guard(http.request);
http.get = guard(http.get);
https.request = () => { throw new Error("refused: https is not used"); };
https.get = https.request;

const { ProxyNetworkProvider } = require(checkout + "/out/networkProviders");
(async () => {
  const provider = new ProxyNetworkProvider(base, { timeout: 8000, clientName: "lane-t-localnet-read" });
  const config = await provider.getNetworkConfig();
  console.log(JSON.stringify({ chainID: config.chainID, numShards: config.numShards }));
})().catch((e) => {
  console.error(String((e && e.message) || e));
  process.exit(1);
});
