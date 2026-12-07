# Source after setting DRWA_BUILD_CACHE / DRWA_MODULE_CACHE to local caches.
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOPROXY=off GOSUMDB=off GOVCS='*:off' GONOPROXY=none GOFLAGS='-mod=readonly -buildvcs=false -trimpath' GOTELEMETRY=off
export GOCACHE="${DRWA_BUILD_CACHE:?absolute local Go build cache required}"
export GOMODCACHE="${DRWA_MODULE_CACHE:?absolute local Go module cache required}"
