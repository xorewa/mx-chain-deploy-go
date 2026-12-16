# DRWA sealed localnet operator

This directory is the maintained operator source. Each admitted recorded localnet package must freeze the exact supervisor and SDK helper from its selected, signed deploy candidate beside its admitted manifest. Package assembly records the frozen hashes and includes the reviewed, package-relative inputs:

- inputs/node-runtime/bin/node — the selected Node runtime.
- inputs/sdk/ — the selected compiled SDK and its runtime dependencies.
- inputs/platform/ — the selected Platform read-only driver and its runtime dependencies.

The manifest and applicable owner grant select the package, commands and allowed operations. Do not substitute a package, input, digest, or operation. The supervisor is not an alternative admission mechanism.

For a selected tagged D16 session, the supervisor requires kernel-credentialed
receipts from the actual node processes after their file-logger calls. It
refuses the entire native aggregate if any selected role, accepted grant,
writer or observation phase cannot be authenticated. The static seal binds
this contract but does not supply runtime receipts or launch authority.

## Operator procedure (Operations Runbook OP-01 and OP-03)

1. Confirm the recorded immutable package, admitted manifest, source and tool identities, component hashes, required visibility and exact current authority. Freeze and verify the operator files with the package; do not run directly from an unadmitted source checkout.
2. Use the frozen supervisor's manifest-bound preflight with a fresh work directory. Stop on a mismatch and retain the failure evidence; do not modify or bypass an admission check.
3. Only under a package-specific startup grant, use the authorized mode of the frozen supervisor with the recorded package identity. Keep all listeners on loopback and retain its process, startup, monitoring and read-only observations. A startup grant does not authorize transactions or fault injection.
4. Retain the actual step results, package and tool identity, operator shutdown evidence, and any mismatch. An incomplete or contradictory observation is not successful qualification; follow the runbook and grant for any further operation.
