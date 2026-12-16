# Round 47 P7 campaign input contract

## OP01 only

The current route is OP01 alone. With `DRWA_P7_NATIVE_RUNNER=1`, select
one-row `p7/operations.tsv`, `p7/op01-plan.json`,
`p7/op01-selection.json`, and `p7/selected-originals.json` using their
respective `DRWA_P7_OPERATIONS_*`, `DRWA_P7_OP01_PLAN_*`,
`DRWA_P7_OP01_SELECTION_*`, and `DRWA_P7_ORIGINALS_*` path/SHA-256 pairs.
The original packet has exactly one `op01-registration` row of kind
`registration`. `preflight-op01` verifies the installed C01 pointer,
intent/body/frame, matching direct issuer, proved signing custody, selected
funded payer and numeric oracle before submission. The plan has exactly
one `01` operation; it requires a prestate read, the signed original, the
sealed `p7/procedures/op01-breg.py` reader, and retained poststate reads.
The B_reg reader supplies a normalized `p7-op01-breg-v1` record from the
native X53/X71 source. The runner checks the first
`REGISTRATION_APPLIED` LEG, complete selected-meta-context/1 fields and the
final B_reg header through the sealed shard observer. The plan's assertions
compare exact selected account, fee, root and readback values. No B_reg
reader or positive result is inferred from a gateway receipt.

`preflight-op01 ASSEMBLY MANIFEST_SHA256` is offline. `run-op01 ASSEMBLY
MANIFEST_SHA256 01 NEW_RUN_DIR AUTHORITY_FILE AUTHORITY_SHA256` requires the
separate exact owner authority and submits once. The current X68 C01/C02
packet is partial, so OP01 cannot pass preflight on the present static
assembly. X53 supplies the installed pointer/record interface; X71 supplies
the matching signer possession and custody proof. The tuple must be resealed
on the accepted node commit.

## Later operations

`p7-campaign-runner.py` is code for the X68 OP01–OP20 campaign. It does not
select an original, a fault, an expected balance, or operation authority.
All operation-specific selections are made before a fresh package seal.

The builder accepts these exact files with independent SHA-256 pins:

| Environment path | SHA-256 variable | Sealed member |
|---|---|---|
| `DRWA_P7_ORIGINALS_INPUT` | `DRWA_P7_ORIGINALS_SHA256` | `p7/selected-originals.json` |
| `DRWA_P7_OPERATIONS_INPUT` | `DRWA_P7_OPERATIONS_SHA256` | `p7/operations.tsv` |
| `DRWA_P7_PLAN_INPUT` | `DRWA_P7_PLAN_SHA256` | `p7/campaign-plan.json` |
| `DRWA_P7_PROCEDURES_TAR` | `DRWA_P7_PROCEDURES_SHA256` | regular `p7/procedures/*.py` members |

The first three are required together for a runnable campaign. Each selected
original supplies positive `receipt_poll_attempts` and
`receipt_poll_interval_seconds`; each procedure step supplies a positive
`timeout_seconds`. They are selected operational bounds, not runner defaults.
The selected
operations file must enumerate X68's OP01 through OP20 in order. The plan
uses `schema=p7-round47-campaign-plan-v1`,
`scope=SYNTHETIC-LOOPBACK-ONLY`, its exact `operations_sha256`, and exactly
20 `operations` records. Each record has `id`, an owner authority reference,
nonempty `steps`, and nonempty source-bound `assertions`. A step can submit
one sealed signed original, read an allowlisted proxy or sealed loopback
observer native route, or execute one
sealed procedure. A procedure must write `RESULT.json` and is never retried.
An assertion compares two captured fields, checks an exact integer value, or
checks an exact integer delta. A later operation can compare its fields with
an earlier passed operation through `/OP01/step/...` style pointers;
an absent field or mismatch stops the operation. Selected originals may use
`selected-call` with an exact `expected_call` when the guarded registration,
holder, paid transfer and OPEN shapes do not fit. It still needs an exact
signed transaction and SDK-computed hash.

`preflight ASSEMBLY MANIFEST_SHA256` verifies the complete sealed package,
loopback topology, all 20 records, procedures and signed originals offline.
`run ASSEMBLY MANIFEST_SHA256 OP_ID NEW_RUN_DIR AUTHORITY_FILE AUTHORITY_SHA256`
requires a separately selected authority packet bound to the exact manifest
and plan. The packet uses `schema=p7-round47-authority-v1`,
`manifest_sha256`, `plan_sha256`, and `grants` containing the selected
operation's authority reference. This packet is only a machine binding to
the owner's actual recorded decisions; its contents require independent
review. The runner checks the predecessor `OPxx/RESULT.json`, marks a
one-shot assembly attempt before execution, and writes an `ORACLES-PASS`
result only after every step and assertion succeeds. A local test assertion
is not package acceptance.

X68's current draft has no sealed selected originals, plan, fault procedures,
or complete native owners on Round 47. Accordingly the current X74 static
assembly cannot pass campaign preflight or run an end-to-end registration.
