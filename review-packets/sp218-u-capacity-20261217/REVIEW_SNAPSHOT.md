# SP2-18 U capacity correction review snapshot

This directory is the signed Deploy-tree copy of the corrected prelaunch checker and its changed packet evidence. The canonical, runnable packet remains `evidence/f_lanes/x56-sp218-U-20261216/` under the active programme root; its complete 272-file `SHA256SUMS` has SHA-256 `30efe639ed653a6da2800428ace8fdb9953fc80070d48850bcaeb774677ebed7`. `CANONICAL_PACKET_SHA256SUMS` reproduces that manifest. Files copied here retain their canonical bytes. This snapshot intentionally omits unchanged historical build logs and export artifacts, so run packet checks from the canonical evidence folder.

The signed runtime Deploy source remains parent `180d399e2050fa554949093d84bf3e0e16d4d338`, which `SOURCE_LOCK.json` identifies. This evidence-only child does not change the assembled operator package, execution recipe, or selected runtime source. Re-pinning the source lock to a commit that contains itself would create a self-reference; the canonical packet instead binds the unchanged runtime source and the exact corrected checker hash.

The Node test-only proof is `f26d22a21539b152e3dcc6f365b9279b8984203f` on pushed Round 52. `CAPACITY_CORRECTION.md` gives the red/green, normal/race, blast radius, X65 review and live-output limits. No push, launch or network transaction is part of this commit.
