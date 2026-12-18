package generate

import (
	"os"
	"testing"

	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/mcl"
)

// TestMain draws one BLS key pair on a single thread before the package's existing parallel tests run.
//
// The pinned herumi bls-go-binary v1.37.0 static library builds mcl::fp::RandGen::getDefaultRandGen()'s
// function-local static cybozu::RandomGenerator without thread-safe initialization: its guard is a plain byte
// test with no __cxa_guard_acquire. Two first concurrent CSPRNG draws (t.Parallel key generation) can both
// fopen /dev/urandom and both register the destructor with __cxa_atexit for the same object, so exit fcloses one
// FILE twice and glibc aborts with "free(): double free detected in tcache 2" after PASS. One draw here
// initializes that static once; the upstream tests, their parallelism and the race detector are unchanged.
func TestMain(m *testing.M) {
	_, _ = signing.NewKeyGenerator(mcl.NewSuiteBLS12()).GeneratePair()
	os.Exit(m.Run())
}
