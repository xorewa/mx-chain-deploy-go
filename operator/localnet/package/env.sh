# Source after setting DRWA_BUILD_CACHE / DRWA_MODULE_CACHE to local caches.
case "${DRWA_AUX_MODULE_PROXY:-off}" in off|file:///*) ;; *) echo 'auxiliary module proxy must be local' >&2; return 2;; esac
export GOTOOLCHAIN=local GOENV=off GOWORK=off GOPROXY="${DRWA_AUX_MODULE_PROXY:-off}" GOSUMDB=off GOVCS='*:off' GONOPROXY=none GOFLAGS='-mod=readonly -buildvcs=false -trimpath' GOTELEMETRY=off
export GOCACHE="${DRWA_BUILD_CACHE:?absolute local Go build cache required}"
export GOMODCACHE="${DRWA_MODULE_CACHE:?absolute local Go module cache required}"
