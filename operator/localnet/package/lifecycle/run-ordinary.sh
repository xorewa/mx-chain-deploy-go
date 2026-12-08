#!/bin/bash
# Standalone ordinary transaction comparator, never the private lifecycle client.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
export RWA_CHAIN_PROVIDER_URL=http://127.0.0.1:7950
export RWA_CHAIN_EXPECTED_ID=local-testnet
export RWA_DRWA_LOCALNET_PACKAGE="$here/package"
export RWA_DRWA_LOCALNET_MANIFEST="$here/manifest.json"
exec "$(<ordinary-runner-node.txt)" "$here/ordinary-runner-source/packages/multiversx-execution-driver/ordinary-esdt.mjs"
