# Y01 soak mutants for an independent Claude lane

These are mutation specifications, not executed results. Apply each to a sealed synthetic positive fixture and require the stated fail-closed outcome. Restore the fixture between mutants; never run an actual localnet or submit a transaction for this list.

| Mutant | Required failure |
|---|---|
| Remove all `protected_after_expiry` records while leaving quiet/pruning and epoch-11 logs valid. | Finished-run checker refuses a quiet-only run. |
| Remove one chain/path pair (`initial` or `selected_meta`) or duplicate another pair. | Checker requires both paths on all four chains. |
| Move a protected operation to the expiry boundary (executing header minus retained entry = 596000 ms), or before quiet ends. | Checker refuses post-expiry claim. |
| Change a protected operation's `status` to refused or remove its canonical transaction hash. | Checker refuses applied-operation identity. |
| Flip `checkpoint_extension_used` false, swap splice/selected-meta extension kind, or skip a checkpoint nonce. | Checker refuses path use or block-by-block extension. |
| Delete operation execution time, store size before/after, or falsify the size delta. | Checker refuses incomplete performance evidence. |
| Add one retry line or one pending line to a protected-operation record. | Checker refuses retry storm/pending evidence. |
| Set one commit gap to 60001 ms or omit it. | Checker refuses the >60 s gap. |
| Remove the raw artifact, empty it, change its digest, or point it outside the run root. | Checker refuses unbound positive evidence. |
| Move v2 outside its 596000 ms inside window, move v3 inside it, break predecessor header binding, or remove a shard's v1. | Holder chronology checker refuses. |
| Refuse or move the J2 final block twice for v1/v2/v3, omit v2's post-pruning reread, or place that reread after v3. | Qualified current-final checker refuses. |
| Change one operation's candidate hash, manifest digest, signer index, nonce, value, gas price or gas limit after sealing. | Soak plan/runner refuses before signing. **Runner mutation pending implementation.** |
| Leave a durable pre-send journal entry, make submission ambiguous, or offer a second send for the same operation. | Runner stops and never rebroadcasts. **Runner mutation pending implementation.** |
| Remove shard-0 or shard-2 funded synthetic payer, bootstrap readiness proof, activation certificate, or an operation receipt/fee/refund. | Preflight or runner refuses; no successful soak verdict. **Runner mutation pending implementation.** |
| Force a deliberate validator restart or hold-down not listed in the owner-approved request. | Runtime refuses the action. **Runner mutation pending implementation.** |
