# OP01 four-step loopback runner

`p7-op01-runner.py` is the OP01-only transport. It imports without I/O and
cannot submit without a freshly sealed assembly manifest, a four-step packet,
the F5 material seal, and later exact-manifest custody, owner and independent
review records. No service or transaction is started by package preparation.

The selected packet `p7/op01-four-step.json` uses schema
`p7-op01-four-step-v1`, scope `SYNTHETIC-LOOPBACK-ONLY`, and names the exact
node commit, F5 public and seal digests, genesis appointment digest, target
token, selected `DRWASyntheticLifecycle` costs, X70 C04 digest, system contract,
chain ID, and four ordered step rows. A row selects the exact native call,
fixed F5 signer index and sender, nonce, value, gas price/limit, hex arguments,
source-shard and metachain observers, native protected key, receipt bound,
readbacks, record decoder and expected oracles. A later argument may reference
only a captured, oracle-passing earlier step by JSON pointer. The wire forms
are X68 `OP01_SEQUENCE.tsv` 01A–01D. The F5 transaction key is opened only by
`op01-f5-signer` in its original sealed material directory; the signed SDK
preimage is supplied on stdin and private bytes are never output or copied.

Each step now also seals `record_context` and `related_record_keys`. The
decoder receives every related key at the same finalized native root and
checks the exact native Batch bytes, derived digest/key and step relationship.
01A needs `version`; 01B needs `head`, `version`, `standing`; 01C needs no
related key; 01D needs `intent`, `activation`. The context supplies the exact
hex domain, owner, programme, issuer and admission role, plus the selected
sender addresses. 01D also supplies the selected token ID.

The B_reg collector requires `breg_selection` with the selected shard,
genesis shard/meta hashes, native domain as `domain_hex`, and bounded polling
parameters. `DRWA/selected-meta-context/1` is a node-local owner-store cache
(`factory/processing/drwaSelectedMetaContext.go:15-17,53-81`), not a consensus
state item. It cannot be authenticated by an external runner. The collector
instead proves the metachain readiness effect IDs and immutable execution
shard `DRWA@adminApplied@` envelope from the system account data tries at
finalized public roots. It locally verifies both Patricia proof paths and
their leaf values, rehashes the raw committed shard/metachain headers, and
replays the selected fully processed metachain prefix from the pinned genesis.
The first applied LEG observed after the pre-submit finalized height is
reported as B_reg. It is not a substitute for the node's retained native
first-application selection or an externally authenticated local cache.
The collector locates candidate blocks from public `DRWAApplyTokenAdmin`
smart-contract-result data, then proves the matching immutable applied key.
The native proof API has no missing-key proof, so it never requests one for
unrelated earlier blocks. Missing or pruned proof/history refuses. No node
API was added.

Preparation opts in with `DRWA_P7_OP01_FOUR_STEP=1`,
`DRWA_P7_F5_BUILDER_REPO`, `DRWA_P7_F5_MATERIAL_DIR`,
`DRWA_P7_F5_R1_SELECTION_INPUT`, and `DRWA_P7_GO_BIN` (the pinned Go binary SHA-256
`95499375c24b610cdc9e3684cec920174ec4c4f3f66d35b4332107f0f7d3d27d`).
The material directory remains in its original exclusive 0700 location. Its
exact public manifest and seal receipt are pinned; the signed F5 native
verifier checks the public/private seal there with no verifier output retained.
The SHA-pinned R1 selection binds account 0, rosters 1/10 and proof member
indices 0/2/4. The selector copies only the public manifest, R1 selection and
admitted G6 into the package. It neither calls generic `prepare` nor copies
private F5 material or creates a new key or roster.
When selected, `DRWA_P7_OP01_FOUR_STEP_INPUT/SHA256`,
`DRWA_P7_OP01_BASE_INPUT/SHA256`, `DRWA_SELECTED_PROFILE_INPUT/SHA256`,
`DRWA_P7_OP01_GENESIS_APPOINTMENT/SHA256`, and
`DRWA_P7_OP01_C04_INPUT/SHA256` copy exact members into the fresh
package. The F5 verifier is rebuilt from signed `edf55adc78e4` source and the
SDK signable-byte helper is included in `p7-runtime.sha256`. Ordinary packages
with the new selector off take the prior preparation path.

The C04 input uses `p7-op01-c04-v1` and four ordered rows with exact
`pre-balance`, `pre-nonce`, `payer-balance`, `fee`, `refund`, and
`fee-accumulator` oracle entries. The runner compares these entries byte for
byte with the sealed four-step plan before signing. X70 must measure and
review their actual numbers on the exact selected candidate; the fixture
numbers in tests are not a selection.

Execution requires an external `p7-op01-execution-authority-v1` JSON record
and the actual custody appointment, owner decision and X42/X47 review files.
The record names all four steps and their SHA-256 digests; every source must
contain the exact assembly manifest SHA-256. X68 and the owner supply these
after the immutable package is reviewed. The command form is:

```
python3 p7/op01-runner.py execute ASSEMBLY MANIFEST_SHA F5_MATERIAL AUTHORITY_JSON CUSTODY OWNER REVIEW NEW_OUTPUT
```

For each step, the runner reads the payer's final balance and nonce, signs
the selected direct original, writes `ATTEMPT.json` before its single POST,
waits for terminal success, checks the transaction and final header on the
selected loopback observer, collects root-bound payer and metachain system
account proofs, calls the sealed native record decoder, and applies the
selected C04 and native oracles. Step 01D also invokes the sealed B_reg
collector and checks the first LEG and selected-meta context. It writes one
`CAPTURE.json` and `ORACLE.json` per successful step under X68's `STEP-01`
subdirectories. An exception writes `ABORT.json`; an existing output root
refuses a second attempt. An assembly-wide attempt marker also refuses a
new output root after any attempted original. A POST error is ambiguous and
is never retried.

The in-process fixture tests use a synthetic transport, no F5 key, no
listener, and no transaction. They prove four ordered calls, dynamic 01A/01B/01C
dependencies, the fixed signer indices, a forced 01B fee mismatch that aborts
before 01C, and no second run in the same output root.

The Round 47 static assembly `build/x74p7r47i` (manifest SHA-256
`d365aca995247f2ec3e28487d78ad149dc1db6e48cfe044e1cf2f15d2e4f51d9`)
pins node `88dcbe365e42e2750b36285aea2024328127c1f0`, twelve loopback roles and
nonzero measured `ProgrammeEnrolmentGas` and `IssuerAdmissionGas`. It does not
contain an admitted F5 genesis appointment or the four-step packet and must
not be executed as OP01. The fresh runnable seal still needs X68/X53's
genesis appointment, native record decoders and B_reg collector, the selected
roster proof members and exact four originals, X70's per-step C04 numbers, and
the later exact-package custody and owner records. Those inputs are not
constructed by this runner.
