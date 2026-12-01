# Supplemental public loader receipt

For a future recorded synthetic localnet package, use the **exact package-bound
filegen executable**, after the immutable manifest is assembled but before
requesting startup eligibility:

```
<package>/filegen/filegen public-loader-receipt <absolute-manifest.json> <manifest-sha256>
```

Retain stdout as a separate receipt, with the command identity, completion time
and exit status. Do not edit the immutable manifest to insert the result. A
nonzero exit or no receipt is not a passing check.

The command is an additive, read-only operation. It verifies the exact
manifest digest, recorded identities, canonical package path, filegen
membership and the size/digest of each selected public input before and after
invoking the ordinary owning loaders. It invokes the native P2P loader on
fullArchiveP2P.toml and the native gas-schedule loader for each gas-schedule
member in the manifest, including the recorded active schedule. It outputs
only public member identities, loader names and receipt provenance, not
configuration values or private paths. It does not invoke a key loader, run
generation, touch state, start processes or perform network operations.

This supplemental receipt neither replaces existing package preflight,
independent eligibility review or other owner-required checks, nor grants
startup authority. The native deployment-identity and startup-record reader
receipts remain separate obligations.
