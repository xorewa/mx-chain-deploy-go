// SDK 15.4.x ProxyNetworkProvider.getFungibleTokensOfAccount returns
// TokenAmountOnNetwork[] (token.identifier, token.nonce, amount), not
// FungibleTokenOfAccountOnNetwork[].
export function ordinaryBalance(tokens, identifier) {
  const matches = tokens.filter((x) => x.token.identifier === identifier && x.token.nonce === 0n);
  if (matches.length > 1) throw new Error("duplicate ordinary token balance");
  return matches.length === 1 ? matches[0].amount : 0n;
}
