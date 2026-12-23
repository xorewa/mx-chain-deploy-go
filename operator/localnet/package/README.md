# Synthetic DRWA localnet package builder

This is a local, synthetic-only package builder, not a production configuration, deployment mechanism, or transaction runner. The owner selected the Q1–Q6 values for the test profile in entry 154 on 1 December 2026. It preserves the frozen operator and its native startup admission, genesis check, gascheck and 600-second localnet limit. There is no network fetch or signing-key input. Do not run lifecycle transactions with this package.

## Prerequisites and pin

- Linux/amd64, Bash, GNU readelf, Python 3.11+ (TOML), Go 1.26.11, C toolchain, Git, GNU coreutils, iproute2, tmux, curl, bubblewrap, and unprivileged user/network namespaces. Provide pre-populated local Go module and build caches through the absolute `DRWA_MODULE_CACHE` and `DRWA_BUILD_CACHE` environment variables. Go is obtained from PATH; the scripts disable download, VCS, telemetry and toolchain auto-selection.
- A clean clone of this deploy branch, and local Git objects for the node, proxy and public synthetic-material helper. The selected signed Node source and tree are recorded in `node-pin.json` with its exact module lock. Matching deploy dependency locks bind both native owner modules to the selected source commits. Publication and selection must be confirmed separately. The current configured recipe uses proxy 77e21eb598b1d87f507ab5edc108c06d30339fd5. The clean-clone tested helper was the signed local xorewa/RWAplatform commit 9a30824361d7f7099c3ad27d97b5c998c726a977; its remote availability was not checked. Supply the precise coordinated material-source commit containing `scripts/drwa-live-material/main.go` from its local repository; the helper is compiled, not substituted with hand-written programme data. All repositories must be provided as arguments, never downloaded. The synthetic-inputs lifecycle scope field retains the existing helper wire label for compatibility; the overlay, profile and release record owner entry 154 and remain synthetic-only.
- Assembly destination must be new, absolute after normalization, on a filesystem that preserves Unix modes, and reside outside /tmp (the frozen launcher deliberately masks /tmp; sibling scripts must remain visible). Do not move a sealed assembly: startup record paths are bound to its location. Keys are generated in the package, mode 0700 for the enclosing assembly and 0600 for private authority data. No key is committed or transmitted.

To update to a later coordinator-selected node commit, from a clean checkout run:
```sh
bash operator/localnet/package/repin_node.sh "$NODE_REPO" "$NODE_BRANCH" "$NODE_COMMIT" "$NEW_MODULE_PROXY"
```
This verifies descendant ancestry, produces the exact local public module zip, updates the deploy lock and CI lock checks, records the new commit and tree, and refuses if any old SHA pin remains. Review/test the resulting diff before committing. The local module proxy is an output outside the checkout.

## Prepare, preflight, launch, stop

From the **clean clone** (all variable values below are operator inputs):
```sh
builder=operator/localnet/package
# The only admitted NativeHistory selection (X65 R2, owner entry 254, synthetic localnet only); sealing refuses
# any other or none. Sealing also runs the pinned node's start-time checks (start-record-check.sh).
export DRWA_NATIVE_HISTORY_BYTES=8388608 DRWA_NATIVE_HISTORY_ENTRIES=32768
bash "$builder/assemble.sh" "$NEW_ASSEMBLY" "$NODE_REPO" "$PROXY_REPO" \
    "$PROXY_COMMIT" "$MATERIAL_REPO" "$MATERIAL_COMMIT"
# Inspect manifest and owner203-seal-only.json; this is not admission.
# Only after the actual recorded window opens (and on the identical seal):
python3 "$builder/staged-window.py" complete "$NEW_ASSEMBLY"
bash "$builder/run.sh" preflight "$NEW_ASSEMBLY" "$NEW_PREFLIGHT_WORK"
bash "$builder/run.sh" session "$NEW_ASSEMBLY" "$NEW_SESSION_WORK" "$OWNER_SEALED_SHA256"
```
Assembly builds before generating a fresh clock, then derives and seals in a new network namespace. The final manifest-bound filegen invokes the ordinary node, seed main/P2P and proxy main owning config readers on all selected public TOMLs and gas schedules. It retains the readback beside the immutable package as public-loader-receipt.json. The same package-bound filegen also runs its existing validate-only native topology and genesis-account readers against both generated public output directories under both role configurations, using the original generator geometry from the generated override. The manifest-bound public-output-owners.txt records all four results beside the package. Staged seal rechecks the unchanged members, requires both exact public receipts, verifies their manifest/native/source/filegen identities (the output receipt binds these through the manifest), checks the complete public reader roster, declared E05 role observation shape and all four public output results, and records hashes of both receipt bytes. E05 correctness and independent acceptance remain separate. Completion and preflight require the same receipt bytes through the existing exact stage comparison, not a new execution of the readers. The stage also records the configured shard-1 observer, TermUI target/argv, selected package binary digest and separate session names using the monitor’s same static selection function. These are static selections only, not observed sessions, process images or status. Any failed loader rejects this assembly. These offline readers neither load private keys nor run startup preflight. Other owning loaders and startup admission remain distinct obligations. Owner203 permits a fresh 900-second genesis delay and a seal-only static review before the window opens. The static receipt explicitly grants no admission or execution. Completion separately rechecks the exact manifest, native inventory, frozen operator and monitor and refuses unless the actual wall clock is within the unchanged inclusive [genesis−240, genesis−15] interval. Preflight and session require that completion and revalidate the identical seal; neither a missed window nor an old seal is reusable. The frozen start guard is unchanged. Preflight runs the frozen launcher without starting a service. Set `DRWA_PROGRAMME_ROOT` to the local programme process-scope directory so that active programme processes in other namespaces also refuse launch. The session checks the ports twice and runs the frozen launcher's session mode with the separately supplied owner-sealed package digest. The operator uses its isolated loopback view, tests gas consistency, starts localnet, checks every observer and validator, and stops through native stop.sh, using the assembly's private tmux socket. The health monitor observes at least 20 additional rounds **and** 20 additional nonces on every execution shard and metachain, checks loopback listeners and TermUI, and uses GET only. No global process kill or shared tmux socket is used. A missed window, occupied port, or namespace denial is a refusal, not permission to fall back. Only run once without other localnet sessions.

The operator work directory contains command and result receipts. Inspect the frozen supervisor's shutdown result and the final ports-clear check before considering the run stopped. Do not try to stop other sessions; if containment refuses, no localnet should start.

## D16 qualification-only node build (Decisions 220/221)

For separately authorized preparation only, the existing assembly command accepts
the final argument `--d16-qualification`. It changes only the native node build
to use the fixed `drwa_d16_qualification` Go tag. Without that argument the
ordinary command and manifest remain unchanged. D16 preparation must not be
combined with the separate lifecycle proof selector. The selection does not replace
or override the committed node pin, the matching deploy module lock, or normal
publication/repin rules. It requires the exact approved signed node commit
and an actual tagged native owner in the node's dependency graph. If the
pinned source has no such owner, no qualification build can be selected.

The build reads the executable's own Go build metadata (not runtime output),
records the exact command, tag, node commit/tree, signer fingerprint, and
binary SHA-256/size in `pinned/node-build-selection.json`, and binds that
selection to the copied executable, native release preimage and sealed
`node/node` member in the manifest's `node_build_selection` entry.
Staged static review rechecks that binding. This is preparation evidence,
not native state or role-local observation, admission, or launch authority.
All existing window, identity, and separately authorized execution conditions
remain unchanged.

For a separately admitted qualification session only, the maintained host
operator's existing terminal summary can additionally project
`d16_role_grant_issuance`: an exact selected package/source/binary/configuration
and published grant roster (role and grant digest only, no raw grant or process
subject). It is derived from the host publisher's own in-memory publication
record after shutdown, not from files supplied by a role. This is grant
issuance evidence only: it proves neither native acceptance nor origin of
native aggregate stdout. No role observation should be attributed or qualified
from this projection. The ordinary session summary stays unchanged. The
historical diagnostic pane capture is not a qualification transport.

The existing role `-log-save` selection and default working-directory
`logs` writer leaf also identify the selected role-local native file logger.
For the selected tagged D16 build, the native original process sends a
receipt after its configured file-logger call over a Unix stream socket in the
read-only original release mount. The receipt contains the digest of the
canonical grant it accepted and the exact public observation message. The
host collector reads Linux `SO_PEERCRED`, checks the sender against its own
bubblewrap child and published grant, verifies that process holds the selected
log writer file descriptor, and matches the message bytes in that file. It
seals one aggregate only if all five phases from all 12 roles pass. Missing,
duplicated, misordered, wrong-grant or wrong-writer receipts refuse the whole
aggregate and make the session fail. A static D16 package seal also requires
the selected tagged native receipt source and exact manifest contract. This
socket remains within the loopback-only local operation; it opens no port.

The grant-issuance projection below remains issuance-only; it is not upgraded
by the new authenticated aggregate. Consumers must use the separate native
aggregate receipt after a complete selected session.
The grant-issuance projection records this static selection without opening
a file. The maintained pure `d16_role_log_handoff` function accepts only
already-public owner receipt bytes, the exact public native Observation JSON
bytes narrowed by the role-log owner, and its separately bound native
receipt bytes. It associates their hashes with that selected role, public
role-log digest membership, published grant and selected package/source.
It neither reads or exports raw logs nor certifies that the running role
supplied the aggregate bytes. The authenticated native receipt collector is
the distinct source for that claim after its complete runtime seal; it does
not change the ordinary summary or logger behavior. Separate admission
remains with the owner.

The maintained offline callable (not a launch command or a collector) is:
```sh
python3 operator/localnet/d16_public_role_log_handoff.py \
    --role "$ROLE" --role-log-sha256 "$ROLE_LOG_DIGEST" \
    --grant-summary "$PUBLIC_GRANT_SUMMARY" --grant-summary-sha256 "$GRANT_SHA256" \
    --public-role-log-receipt "$PUBLIC_LOG_RECEIPT" --public-role-log-receipt-sha256 "$LOG_RECEIPT_SHA256" \
    --logger-message "$NARROWED_PUBLIC_MESSAGE" --logger-message-sha256 "$MESSAGE_SHA256" \
    --native-bound-observation "$NATIVE_BOUND_JSON" --native-bound-observation-sha256 "$BOUND_SHA256"
```
All four input files and their independent digests must be supplied by the
entitled public evidence owners; this command takes no role-log path. The
native message is the existing `DRWA_D16_QUALIFICATION_V1 ` prefix and
exact native Observation JSON (an already narrowed message, optionally
retaining PlainFormatter's single separator and LF), not a full formatter
record or file. The native-bound JSON is the existing native binder output,
not regenerated by the operator. Standard output is exactly one W01 F1
handoff JSON object. Preserve its byte digest alongside the independently
supplied native and role-log receipt digests for W01. This is acquisition
preparation only; it establishes neither actual role origin nor admission.

For the existing native `fresh_ceb_disposition`,
`fresh_restriction_disposition`, and `fresh_inventory_disposition` operations,
the same offline callable can prepare the native command's single stdin JSON
request. Use `fresh-ceb-request`, `fresh-restriction-request`, or
`fresh-inventory-request` respectively; the request schema and input options
are identical except for the native operation.
Supply the
independently selected exact public manifest bytes/digest and native identity,
the existing public grant summary and role-log receipt with their digests, and
one explicit `--observation ROLE LOG_SHA256 PUBLIC_MESSAGE MESSAGE_SHA256
BOUND_JSON BOUND_SHA256` for **each** sealed role's original-store and
pre-genesis-account phase. The bound files are the actual separately run
native single-observation binder outputs. The request mode reuses the same
single-role handoff for every item; it requires the full selected role/phase
set once each and keeps the exact original manifest and narrowed observation
bytes. The public request is not a native result or origin/admission proof.

```sh
python3 operator/localnet/d16_public_role_log_handoff.py fresh-ceb-request \
    --manifest "$PUBLIC_MANIFEST" --manifest-sha256 "$MANIFEST_SHA256" \
    --expected-native-identity "$NATIVE_IDENTITY" \
    --grant-summary "$PUBLIC_GRANT_SUMMARY" --grant-summary-sha256 "$GRANT_SHA256" \
    --public-role-log-receipt "$PUBLIC_LOG_RECEIPT" --public-role-log-receipt-sha256 "$LOG_RECEIPT_SHA256" \
    "${PUBLIC_OBSERVATION_ARGS[@]}"
```

Here the shell array `PUBLIC_OBSERVATION_ARGS` contains the complete repeated
six-value `--observation` argument groups described above, not paths to raw
role logs. Pass the successful request bytes unchanged to the independently selected
native qualification-only tool's stdin (no command arguments). Native alone
calculates each independent count-only disposition (restriction processing
does not depend on CEB completion). The ten-class inventory result has native
schema `drwa-d16-fresh-inventory-disposition-v1`; unavailable classes remain
unknown and are not interpreted or filled by the operator. A prepared request
is no evidence that
its source observations are authentic, accepted or real. Keep the separately
admitted source association, owner receipts, manifest and tool identity with
the result. This command neither selects the fresh path nor extracts logs,
reads native state, changes package bytes or starts a role.

## Source inventory and output provenance

| Source script/template | Reads | Writes / package result |
|---|---|---|
| assemble.sh, env.sh | arguments, namespace, Go/cache environment | isolated execution; no package data directly |
| pin-node.sh, native_vm_artifacts.py | local node Git object and verified effective VM module graph | verified node, seednode, termui, keygenerator, native derivation binaries and native VM member inventory under assembly/pinned |
| lock-deploy.sh, repin.sh, tools/modulezip/main.go, go.mod, go.sum | node Git commit/tree and selected dependency locks | canonical module zip/hash/info, deploy dependency and pin files; no package data directly |
| verify-archive.py | Git archive stream & extracted tree | refusal on mismatch; no package file |
| node-pin.json | selected exact node identity | source selection, bound in release/manifest |
| prepare.sh | exact node, deploy, proxy, and material Git archives; templates | invokes native config, copies binaries and native-vm inventory, runs derivation and seal; assembly logs outside package |
| templates/local-overrides.sh, write-overrides.py | template, assembly path | package/local-overrides.sh (consumed by native scripts through LOCAL_OVERRIDES) |
| native scripts/testnet/config.sh + filegen/keygenerator | overridden settings and node deploy/proxy source | all native initial configuration, account/validator PEMs, node_working_dirs, genesis contracts, seednode/proxy config and filegen support; see native scripts' inventory; not manually entered |
| native node/seednode/termui/proxy/filegen build | exact selected source and Go module locks | package/node/node, node/termui, seednode/seednode, proxy/proxy, filegen/filegen |
| configure.py + templates/lifecycle.toml + carrier-original.toml + carrier-priced.toml | native schedule/chain configuration, owner entry 154 selected synthetic values, measured original/activation carrier prices | modifies config_{validator,observer}.toml, enableRounds.toml, gasSchedules/gasScheduleV9.toml; writes drwa.toml |
| make-synthetic-inputs.py | drwa.toml, native enableEpochs/enableRounds, active measured gas schedule | drwa-synthetic-inputs.json (input to profile and synthetic helper, no direct node flag) |
| make-ceb-inputs.py | explicit synthetic CEB selections in drwa-synthetic-inputs.json, if present | bound drwa-ceb-inputs.json; no inferred values for missing selections |
| published scripts/drwa-live-material/main.go | synthetic input selection and native test builders | initial-programme.bin, package-private synthetic authority material |
| source-identities.py | exact local Git commits and trees | assembly/sources.json -> release.json |
| make-profile.py | public generated config, sources, programme, selected limits/classes, binaries and verified native-vm inventory | profile.json, release.json |
| derivation/main.go | profile, release, programme, native configuration/key inputs | deployment-identity.bin via native canonical metachain genesis factories; private temporary scratch inside package is removed |
| seal-package.py | generated members and frozen launcher source | appends native identity/initial programme references to both role configs; writes drwa-startup-record.json, assembly manifest and exact frozen operator copies; hashes every package member |
| templates/monitor.sh, templates/monitor.py | native health and loopback node/proxy status plus private tmux | monitor output in operator receipts; no package file |
| ports-clear.py, run.sh | existing listener/process state and manifest | refuses occupied ports; frozen operator receipts and scoped shutdown; no package data directly |

For a separately reviewed selected synthetic programme, set `DRWA_SELECTED_PROFILE_INPUT` to the regular typed JSON input file and `DRWA_SELECTED_PROFILE_SHA256` to its exact lowercase SHA-256 before `assemble.sh`. The input must contain `initial_programme_id`, `initial_programme_limits`, `action_classes`, `lifecycle`, and a complete `profile_source` (`scope`, `max_ever_regulated_tokens`, `registry_proof_bytes`, `genesis_plane`, `release_scope`). The selected route copies and hashes that input into the package, gives the same pin to the material tool and profile builder, and refuses a missing, changed, incomplete, duplicate or aliased input. It requires the selected material-tool commit with this interface. The old invocation with both variables absent follows the unchanged entry-154 input generator and profile preimage. This interface supplies no R1/R2 selection, package admission, transaction or launch authority.

Legacy local source mapping: prepare-fresh.sh/prepare-f2.sh -> assemble.sh + prepare.sh + configure.py; launch-fresh.sh/launch-configured.sh -> run.sh; derive-genesis-v2.go/derive-genesis-configured.go -> derivation/main.go; make-profile.py and configured variant -> make-profile.py; seal-package.py and configured variant -> seal-package.py. The previous platform transaction-producing monitor extension is intentionally excluded from this read-only proof.

The Linux/amd64 native VM inventory contains the selected current Wasmer2 and three legacy Wasmer module versions, their locked Go checksums, exact library and ABI header names, SHA-256 and byte lengths. It inspects the linked node and TermUI build metadata and ELF dependency names without invoking a loader. Legacy libraries sharing one name must have identical bytes on this selected graph. Copies live under `package/native-vm/<module>@<version>/...`; this is a provenance inventory, not a new library search location. Its manifest and all eight named members are bound by release.json before native genesis derivation and rechecked during sealing. The native package hash covers them individually. No runtime loader/search configuration is changed and this static proof is not evidence of actual loaded bytes.

## Node inputs

| File | Consumer |
|---|---|
| node/config/drwa-startup-record.json (native TOML despite the historic suffix) | `--drwa-startup-record SHA256:BYTES:PATH`; binds nodes, overlay, profile, release, limits, initial programmes, deployment identity and roles |
| node/config/drwa.toml | `--drwa-config`, selected synthetic lifecycle only |
| node/config/nodesSetup.json | `--nodes-setup-file` |
| node/config/config_{validator,observer}.toml | `-config`; contains DRWADeploymentIdentity and DRWAInitialProgrammeInputs references |
| node/config/deployment-identity.bin | startup record and config DRWADeploymentIdentity |
| node/config/initial-programme.bin | startup record and config DRWAInitialProgrammeInputs |
| node/config/profile.json, release.json | startup record; their SHA256 digests are native genesis inputs |
| node/config/gasSchedules/gasScheduleV9.toml | active epoch-zero schedule via enableEpochs.toml and default `--gas-costs-config`; verified for every role |
| node/config/enableEpochs.toml, enableRounds.toml | default epoch/round config flags |
| node/config/genesis.json, genesisSmartContracts.json, genesisContracts/ and other native configuration files | pinned node's native default config paths and native genesis loader |
| validatorKey.pem | native default or `-validator-key-pem-file` plus `-sk-index`; fresh synthetic secret |
| node_working_dirs/{validator,observer}* | `-working-directory`, with per-role writable views created by frozen operator |

Preparation repeats profile/release generation and native genesis derivation before sealing, verifies byte-identical hashes, and refuses any replay mismatch. Identity reproducibility means the **same generated input material**, including the same public keys, programme, binaries, paths and genesis timestamp. Fresh independent packages intentionally generate new validator/authority key pairs and consequently differ. Even with identical public material the time-dependent inputs are nodesSetup.json `startTime`, profile.configuration.genesis_unix_seconds and its nodesSetup digest, release profile/public-member digests, canonical metachain header timestamp/hash/network domain and deployment-identity digest, startup-record anchor and sealed package/manifest digest (the manifest also records genesis_start and operator_window). This does not represent an exception to the native identity checks. Private input material is not reused between separate localnet sessions.

## Tests

Python: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s operator/localnet/package -v`. The native derivation Go tests are run from the selected node's module context (not deploy's different package graph): `go test /absolute/builder/derivation/main.go /absolute/builder/derivation/main_test.go`. CI uses the pinned Go module source and executes the tests offline. The fixture tests do not constitute a real native launch or qualification receipt.


## Explicit synthetic admin-ack-only proof mode

For an authorized synthetic admin-ack-only run only, set `DRWA_LIFECYCLE_PROOF=1`
when running `assemble.sh` and supply the exact signed RWAplatform
`b39097a34d143b7c7d4c53b322882c58916a2569` as the material repository commit (the unchanged prior native material helper plus the separately signed fixed-boundary authenticated native witness runner). Assembly is restricted to coordinator screening pending the distinct exact launch approval.
Node and pnpm must be available locally; the runner is built from its verified
Git archive with offline frozen-lockfile installation, before the genesis clock.
The default package remains read-only monitoring. In proof mode the native
health and 20-round monitor still run, then the fixed catalogue-prefix CLI runs
inside the same frozen loopback namespace. Its last permitted step is the complete
admin-ack group after the original registration and native-ready prerequisites;
there are no regulated successor material lookups or submissions. The ACK-only
supervisor never invokes the separate ordinary upstream-SDK issue/transfer comparator;
that comparator requires a separate execution scope. The explicit proof
mode installs no public-network path; all runtime inputs are sealed and the
runner inventory is checked before execution. It records per-step terminal
rows, actual transaction and block coordinates, and native metachain health
samples. It never invents missing canonical material or resends an ambiguous
transaction. The lifecycle health operation has a 500-second bound inside
the unchanged native 600-second containment.

For canonical applied-item evidence, this explicit synthetic loopback package
alone enables the existing system-account data-trie proof GET route
(`/root-hash/:roothash/address/:address/key/:key` in generated proxy
`apiConfig/v1_0.toml` and `v_next.toml`). The localnet overlay template
`templates/proxy-proof-route.toml` requires the pinned closed route, changes only
its Open flag, and verifies all other config values and bytes are unchanged.
Proxy source and shipped defaults are never modified; the default package
does not apply this overlay. Acquired proofs are inputs only: the existing
canonical metachain-predecessor witness guard still governs acknowledgement.
