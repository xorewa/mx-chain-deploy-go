package core

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Positive decimal config values must retain their numeric precision.
func TestQualSP213OrdinaryConfigDecimalPrecision(t *testing.T) {
	for _, tc := range []struct {
		name, input, canonical string
		bitLen                 int
	}{
		{name: "beyond uint64", input: "18446744073709551616", canonical: "18446744073709551616", bitLen: 65},
		{name: "decimal leading zeros", input: "000123", canonical: "123", bitLen: 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			value, err := ConvertToPositiveBigInt(tc.input)
			require.NoError(t, err)
			require.NotNil(t, value)
			require.Equal(t, tc.canonical, value.String())
			require.Equal(t, tc.bitLen, value.BitLen())
		})
	}
}
