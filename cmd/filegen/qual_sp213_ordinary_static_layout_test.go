package main

import (
	"bytes"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// This tests ordinary public configuration and output consumption only. Both
// geometry choices are detached fixture values, not a selected localnet profile.
// We supply public identities and public genesis data ourselves; the filegen
// validate-only path must not create keys, replace output, or start anything.
func TestQualSP213OrdinaryStaticLayoutAndGenesisReadback(t *testing.T) {
	for _, tc := range []struct {
		name, shardMinimum, metaMinimum, hysteresis string
		wantValidators                              int
	}{
		{"asymmetric-native-layout", "2", "3", "0.25", 13},
		{"minimal-asymmetric-layout", "1", "2", "0.25", 9},
	} {
		t.Run(tc.name, func(t *testing.T) {
			main := strings.NewReplacer(
				"ShardMinNumNodes = 1", "ShardMinNumNodes = "+tc.shardMinimum,
				"MetachainMinNumNodes = 1", "MetachainMinNumNodes = "+tc.metaMinimum,
				"Hysteresis = 0.0", "Hysteresis = "+tc.hysteresis,
			).Replace(qualLocalnetMainConfig)
			ctx := qualLocalnetContext(t, main, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n")
			for name, value := range map[string]string{
				numOfNodesPerShard.Name:  tc.shardMinimum,
				numOfMetachainNodes.Name: tc.metaMinimum,
				hysteresis.Name:          tc.hysteresis,
				validateOnlyFlag.Name:    "true",
			} {
				if err := ctx.Set(name, value); err != nil {
					t.Fatal(err)
				}
			}
			loaded, err := loadLocalnetConfiguration(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.shards != 3 || loaded.validatorCount != tc.wantValidators {
				t.Fatalf("ordinary layout: %d shards, %d validators; want 3 and %d", loaded.shards, loaded.validatorCount, tc.wantValidators)
			}

			publicAddressBytes := bytes.Repeat([]byte{7}, 32)
			second, err := loaded.address.Encode(publicAddressBytes)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := loaded.address.Decode(second)
			if err != nil || !bytes.Equal(decoded, publicAddressBytes) || second == qualLocalnetGenesisAddress {
				t.Fatal("ordinary public address conversion differs", err)
			}

			directory := ctx.GlobalString(outputDirectoryFlag.Name)
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
			publicLabels := make([]string, tc.wantValidators)
			for index := range publicLabels {
				publicLabels[index] = fmt.Sprintf("%02x", index+1)
			}
			qualWriteLocalnetNodes(t, directory, publicLabels...)
			total, ok := new(big.Int).SetString(ctx.GlobalString(totalSupply.Name), 10)
			if !ok {
				t.Fatal("ordinary fixture total is not a decimal integer")
			}
			secondAmount := big.NewInt(17)
			firstAmount := new(big.Int).Sub(total, secondAmount)
			account := func(address string, value *big.Int) string {
				return fmt.Sprintf(`{"address":%q,"supply":%q,"balance":%q,"stakingvalue":"0","delegation":{"value":"0"}}`, address, value.String(), value.String())
			}
			genesis := []byte("[" + account(qualLocalnetGenesisAddress, firstAmount) + "," + account(second, secondAmount) + "]")
			if err := os.WriteFile(filepath.Join(directory, "genesis.json"), genesis, 0600); err != nil {
				t.Fatal(err)
			}

			paths := []string{"genesis.json", "nodesSetup.json"}
			before := make(map[string][]byte)
			for _, name := range paths {
				before[name], err = os.ReadFile(filepath.Join(directory, name))
				if err != nil {
					t.Fatal(err)
				}
			}
			if err := generate(ctx); err != nil {
				t.Fatal("ordinary supplied static layout and genesis did not reach the native readers", err)
			}
			for _, name := range paths {
				after, err := os.ReadFile(filepath.Join(directory, name))
				if err != nil || !bytes.Equal(before[name], after) {
					t.Fatalf("native readback changed %s: %v", name, err)
				}
			}
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != len(paths) {
				t.Fatal("validate-only produced additional output", err)
			}
			for i, entry := range entries {
				if entry.Name() != paths[i] || !entry.Type().IsRegular() {
					t.Fatal("validate-only output inventory differs")
				}
			}
		})
	}
}
