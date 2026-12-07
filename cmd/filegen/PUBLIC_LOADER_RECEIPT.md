# Supplemental public loader receipt

The offline package builder runs the **exact package-bound filegen executable**
after the immutable manifest is assembled and before reporting static seal
completion. For an independently authorized supplemental readback, the same
command is:

```
<package>/filegen/filegen public-loader-receipt <absolute-manifest.json> <manifest-sha256>
```

Retain stdout as a separate receipt, with the command identity, completion time
and exit status. Do not edit the immutable manifest to insert the result. A
nonzero exit or no receipt is not a passing check.

The command is an additive, read-only operation. It verifies the exact
manifest digest, recorded identities, canonical package path, filegen
membership and the size/digest of each selected public input before and after
invoking the ordinary owning loaders. It invokes the actual common readers selected by the node config-loading path
for both role configurations, API, economics, epoch, round, external, P2P
(including full-archive), preferences, ratings and system-SC configuration,
plus the seednode P2P reader and every manifest gas-schedule member, including
the recorded active schedule. These thirteen non-gas members are mandatory. It outputs
only public member identities, loader names and receipt provenance, not
configuration values or private paths. It does not invoke a key loader, run
generation, touch state, start processes or perform network operations.

This supplemental receipt neither replaces existing package preflight,
independent eligibility review or other owner-required checks, nor grants
startup authority. The native deployment-identity and startup-record reader
receipts remain separate obligations.

For the generated sealed localnet schema, this same production reader also
requires the manifest-bound DRWA overlay and both generated role main
configurations. The E05 section records the native configuration candidate's
complete epoch/round coordinate inventory, actual native predicates for the
E05 catalogue and its source-declared aliases, and before/at/after boundary
observations. It binds the role IDs, typed ordinary inputs and selected
processor predicate without serializing crawler addresses or startup argv.
These are generated/loaded public configuration observations only; they
are not installed runtime decisions or startup/admission evidence.
