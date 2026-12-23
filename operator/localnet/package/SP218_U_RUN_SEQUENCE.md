# Package U selected run sequence (offline preparation)

Case roster: `SP218_U_CASE_MATRIX.tsv`.
Selected pairs: 80.
Enabled pairs: 40.
Disabled pairs: 40.

Every case row is one fresh upstream/candidate pair with its own genesis and
independent export paths. The selected roster includes
`disabled.unmarked.plain-esdt-transfer` and
`enabled.unmarked.plain-esdt-transfer`. The latter segment issues a plain
ordinary FT, then sends an unguarded `ESDTTransfer` to a same-shard wallet and
another to a cross-shard wallet. It is checked as one ordinary segment in each
pair, with no DRWA token registration for that FT.

1. Select one row from the committed case matrix. Build both arms from the
   exact selected source, synthetic prestate, signer and clock inputs. Compare
   the two exports and their sealed manifest/member rosters. A mismatch stops
   the case; preserve the first attempt and do not rebuild or retry it.
2. Stage the candidate export in its sealed native window and obtain fresh
   admission records for both exact manifests and native package identities.
   Require the matching pair-start instant inside both operator windows.
3. Run the two arm route probes before funding or an original. Each probe
   records raw request and response evidence for every selected read route.
   Neither arm continues until the shared probe release verifies both rosters.
4. For each enabled pair, run the selected 01A–01D setup and reference-side
   ordinary nonce/balance alignment. For each disabled pair, run no DRWA setup
   and verify enforcement is inactive before each ordinary original. Compare
   finalized issuer and wallet balances, nonces, guardian state, token state
   and roles before the segment's first ordinary original.
5. All 80 pairs execute their selected ordinary segment. At every step,
   compare finalized balances, nonces, token state, return/error, gas, state,
   transfer and SCR legs, receipt commitments, and ordered logs. The paired
   step barrier stops both arms on the first missing or unequal result, before
   either arm can release the next original; never rebroadcast.
6. Retain both attempts, exact manifests, admission and probe records, clock
   and pair-start records, native prestate, per-arm transcripts, collector
   proof, and stop or PASS receipt under each case's custody root. Hash each
   case and the batch. Live token identities and receipts are run outputs.

The execution rules are the Package U pair procedure in
`upstream-reference.py`, the selected segment and checker in
`lifecycle/sp218_observations.py`, and the enabled timing template
`SP218_U_TIMING.json`. This document prepares the 80-pair roster; it grants no
localnet admission, transaction signing or submission.
