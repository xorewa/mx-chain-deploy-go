package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/urfave/cli"
)

// Experimental loopback topology inputs only; no production profile or
// baseline acceptance. The owning node loaders, not nodesSetup's obsolete
// geometry fields, must control the generated three-shard topology.
const qualLocalnetMainConfig = `
[GeneralSettings]
GenesisMaxNumberOfShards = 3
ChainParametersByEpoch = [
 { EnableEpoch = 0, RoundDuration = 6000, RoundsPerEpoch = 200, MinRoundsBetweenEpochs = 20, ShardConsensusGroupSize = 1, ShardMinNumNodes = 1, MetachainConsensusGroupSize = 1, MetachainMinNumNodes = 1, Hysteresis = 0.0, Adaptivity = false, Offset = 0 }
]
[AddressPubkeyConverter]
Length = 32
Type = "bech32"
Hrp = "erd"
[ValidatorPubkeyConverter]
Length = 96
Type = "hex"
[Hasher]
Type = "blake2b"
[Marshalizer]
Type = "gogo protobuf"
`

const qualLocalnetGenesisAddress = "erd1z48u9l275l2uy4augfytpp2355wvdnc4gwc9ms9gdhdqru3fz9eq5wqe3e"

func qualLocalnetContext(t *testing.T, mainConfig, epochConfig string, omit ...string) *cli.Context {
	t.Helper()
	directory := t.TempDir()
	mainPath, epochPath := filepath.Join(directory, "config.toml"), filepath.Join(directory, "enableEpochs.toml")
	if err := os.WriteFile(mainPath, []byte(mainConfig), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(epochPath, []byte(epochConfig), 0600); err != nil {
		t.Fatal(err)
	}
	economicsPath := filepath.Join(directory, "economics.toml")
	economicConfig := fmt.Sprintf("[GlobalSettings]\nGenesisTotalSupply = %q\nGenesisMintingSenderAddress = %q\n", totalSupply.Value, qualLocalnetGenesisAddress)
	if err := os.WriteFile(economicsPath, []byte(economicConfig), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("experimental-localnet", flag.ContinueOnError)
	for _, option := range []cli.Flag{outputDirectoryFlag, totalSupply, nodePrice, numOfShards, numOfNodesPerShard,
		consensusGroupSize, numOfObserversPerShard, numOfMetachainNodes, metachainConsensusGroupSize,
		numOfMetachainObservers, numAdditionalAccountsInGenesis, initialRating, hysteresis, adaptivity, txgenFile,
		stakeType, delegationOwnerPublicKey, numDelegators, richestAccount, numDelegatedNodes,
		maxNumValidatorsPerOwner, roundDuration} {
		option.Apply(set)
	}
	set.String("node-config", "", "")
	set.String("epoch-config", "", "")
	set.String("economics-config", "", "")
	set.Uint("output-rollback-epoch", 0, "")
	set.Bool("validate-only", false, "")
	set.Bool("loopback-only", false, "")
	set.String("node-p2p-config", "", "")
	set.String("seednode-p2p-config", "", "")
	set.String("node-preferences", "", "")
	omitted := make(map[string]bool)
	for _, name := range omit {
		omitted[name] = true
	}
	for name, value := range map[string]string{
		"output-directory": filepath.Join(directory, "generated"), "num-of-shards": "3",
		"num-of-nodes-in-each-shard": "1", "consensus-group-size": "1",
		"num-of-metachain-nodes": "1", "metachain-consensus-group-size": "1", "hysteresis": "0",
		"node-config": mainPath, "epoch-config": epochPath, "economics-config": economicsPath, "output-rollback-epoch": "2",
	} {
		if omitted[name] {
			continue
		}
		if err := set.Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	return cli.NewContext(cli.NewApp(), set, nil)
}

func TestQualLocalnetPreflightUsesNativeGenesisParser(t *testing.T) {
	for _, name := range []string{"valid", "missing economics", "missing genesis", "wrong entire supply"} {
		t.Run(name, func(t *testing.T) {
			var omit []string
			if name == "missing economics" {
				omit = []string{"economics-config"}
			}
			ctx := qualLocalnetContext(t, qualLocalnetMainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n", omit...)
			directory := ctx.GlobalString(outputDirectoryFlag.Name)
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
			expectedSupply := ctx.GlobalString(totalSupply.Name)
			if err := ctx.Set("validate-only", "true"); err != nil {
				t.Fatal(err)
			}
			qualWriteLocalnetNodes(t, directory, "01", "02", "03", "04")
			var want error
			if name == "missing genesis" {
				want = os.ErrNotExist
			} else {
				supply := expectedSupply
				if name == "wrong entire supply" {
					supply = "1"
					want = genesis.ErrEntireSupplyMismatch
				}
				accounts := fmt.Sprintf(`[{"address":%q,"supply":%q,"balance":%q,"stakingvalue":"0","delegation":{"value":"0"}}]`, qualLocalnetGenesisAddress, supply, supply)
				if err := os.WriteFile(filepath.Join(directory, "genesis.json"), []byte(accounts), 0600); err != nil {
					t.Fatal(err)
				}
			}
			err := generate(ctx)
			if name == "missing economics" {
				if err == nil || !strings.Contains(err.Error(), "explicit node economics configuration") {
					t.Fatalf("missing economics binding: %v", err)
				}
			} else if !errors.Is(err, want) {
				t.Fatalf("generated genesis preflight: got %v, want %v", err, want)
			}
		})
	}
}

func TestQualLocalnetPreflightChecksGenesisAccountsWithMatchingTotal(t *testing.T) {
	total, ok := new(big.Int).SetString(totalSupply.Value, 10)
	if !ok {
		t.Fatalf("invalid existing filegen fixture supply %q", totalSupply.Value)
	}
	first := new(big.Int).Quo(total, big.NewInt(2))
	second := new(big.Int).Sub(total, first)
	account := func(supply, balance string) string {
		return fmt.Sprintf(`{"address":%q,"supply":%q,"balance":%q,"stakingvalue":"0","delegation":{"value":"0"}}`,
			qualLocalnetGenesisAddress, supply, balance)
	}
	for _, tc := range []struct {
		name     string
		accounts []string
		want     error
	}{
		{name: "valid", accounts: []string{account(total.String(), total.String())}},
		{name: "inconsistent account balance", accounts: []string{account(total.String(), "0")}, want: genesis.ErrSupplyMismatch},
		{name: "duplicate address", accounts: []string{account(first.String(), first.String()), account(second.String(), second.String())}, want: genesis.ErrDuplicateAddress},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := qualLocalnetContext(t, qualLocalnetMainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n")
			if err := ctx.Set("validate-only", "true"); err != nil {
				t.Fatal(err)
			}
			directory := ctx.GlobalString(outputDirectoryFlag.Name)
			if err := os.Mkdir(directory, 0700); err != nil {
				t.Fatal(err)
			}
			qualWriteLocalnetNodes(t, directory, "01", "02", "03", "04")
			path := filepath.Join(directory, "genesis.json")
			before := []byte("[" + strings.Join(tc.accounts, ",") + "]")
			if err := os.WriteFile(path, before, 0600); err != nil {
				t.Fatal(err)
			}
			if err := generate(ctx); !errors.Is(err, tc.want) {
				t.Fatalf("native genesis account validation: got %v, want %v", err, tc.want)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("validate-only changed the genesis input", err)
			}
			entries, err := os.ReadDir(directory)
			if err != nil || len(entries) != 2 {
				t.Fatalf("validate-only changed package members: %v, %v", entries, err)
			}
		})
	}
}

func TestQualLocalnetRejectsUnexpectedValidatorRoster(t *testing.T) {
	for _, tc := range []struct {
		name string
		keys []string
		want string
	}{
		{"exact", []string{"01", "02", "03", "04"}, ""},
		{"surplus", []string{"01", "02", "03", "04", "05"}, "initial validators"},
		{"duplicate", []string{"FF", "02", "03", "ff"}, "duplicate validator public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := qualLocalnetContext(t, qualLocalnetMainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n")
			native, err := loadLocalnetConfiguration(ctx)
			if err != nil {
				t.Fatal(err)
			}
			directory := t.TempDir()
			qualWriteLocalnetNodes(t, directory, tc.keys...)
			err = native.validateGenerated(directory)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("native validator roster: got %v, want %q", err, tc.want)
			}
		})
	}
}

func qualWriteLocalnetNodes(t *testing.T, directory string, keys ...string) {
	t.Helper()
	// The native topology parser decodes public identities. This fixture does
	// not contain private keys or exercise validator signing.
	nodes := config.NodesConfig{}
	for _, prefix := range keys {
		nodes.InitialNodes = append(nodes.InitialNodes, &config.InitialNodeConfig{
			PubKey: strings.Repeat(prefix, 96), Address: qualLocalnetGenesisAddress,
		})
	}
	raw, err := json.Marshal(nodes)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(directory, "nodesSetup.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestQualLocalnetConfigurationDenials(t *testing.T) {
	for _, fault := range []string{"no bindings", "missing main", "missing epochs", "missing expectation", "bad shard count", "shard overflow", "epoch overflow", "missing main file", "main syntax", "missing epoch file", "epoch syntax", "geometry", "address converter", "validator converter", "native shard cap"} {
		t.Run(fault, func(t *testing.T) {
			mainConfig, epochConfig := qualLocalnetMainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n"
			var omitted []string
			switch fault {
			case "no bindings":
				omitted = []string{"node-config", "epoch-config", "output-rollback-epoch"}
			case "missing main":
				omitted = []string{"node-config"}
			case "missing epochs":
				omitted = []string{"epoch-config"}
			case "missing expectation":
				omitted = []string{"output-rollback-epoch"}
			case "main syntax":
				mainConfig = "[not closed"
			case "epoch syntax":
				epochConfig = "[not closed"
			case "geometry":
				mainConfig = strings.ReplaceAll(mainConfig, "RoundDuration = 6000", "RoundDuration = 7000")
			case "address converter":
				mainConfig = strings.ReplaceAll(mainConfig, "Type = \"bech32\"", "Type = \"invalid\"")
			case "validator converter":
				mainConfig = strings.ReplaceAll(mainConfig, "Type = \"hex\"", "Type = \"invalid\"")
			case "native shard cap":
				mainConfig = strings.ReplaceAll(mainConfig, "GenesisMaxNumberOfShards = 3", "GenesisMaxNumberOfShards = 2")
			}
			ctx := qualLocalnetContext(t, mainConfig, epochConfig, omitted...)
			name, value := "", ""
			switch fault {
			case "bad shard count":
				name, value = "num-of-shards", "0"
			case "shard overflow":
				name, value = "num-of-shards", "4294967296"
			case "epoch overflow":
				name, value = "output-rollback-epoch", "4294967296"
			case "missing main file":
				name, value = "node-config", filepath.Join(t.TempDir(), "absent.toml")
			case "missing epoch file":
				name, value = "epoch-config", filepath.Join(t.TempDir(), "absent.toml")
			}
			if name != "" {
				if err := ctx.Set(name, value); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "no bindings" {
				loaded, err := loadLocalnetConfiguration(ctx)
				if err != nil || loaded != nil {
					t.Fatal("unbound legacy mode changed", err)
				}
				if err = ctx.Set("validate-only", "true"); err != nil {
					t.Fatal(err)
				}
			}
			if err := generate(ctx); err == nil {
				t.Fatal("invalid native localnet input was accepted")
			}
		})
	}
}

func TestQualLocalnetPreflightRequiresGeneratedFile(t *testing.T) {
	ctx := qualLocalnetContext(t, qualLocalnetMainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n")
	if err := ctx.Set("validate-only", "true"); err != nil {
		t.Fatal(err)
	}
	if err := generate(ctx); err == nil || !strings.Contains(err.Error(), "nodesSetup.json") {
		t.Fatalf("preflight did not reach the generated-file loader: %v", err)
	}
}

func TestQualLocalnetCLIEntrypoint(t *testing.T) {
	ctx := qualLocalnetContext(t, qualLocalnetMainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n")
	beforeArgs, beforeHelp := os.Args, cli.AppHelpTemplate
	t.Cleanup(func() { os.Args, cli.AppHelpTemplate = beforeArgs, beforeHelp })
	os.Args = []string{"filegen", "--node-config", ctx.GlobalString("node-config"),
		"--epoch-config", ctx.GlobalString("epoch-config"), "--output-rollback-epoch", "2",
		"--output-directory", ctx.GlobalString(outputDirectoryFlag.Name), "--num-of-shards", "3",
		"--num-of-nodes-in-each-shard", "1", "--consensus-group-size", "1",
		"--num-of-metachain-nodes", "1", "--metachain-consensus-group-size", "1", "--hysteresis", "0"}
	main()
	if _, err := os.Stat(filepath.Join(ctx.GlobalString(outputDirectoryFlag.Name), "nodesSetup.json")); err != nil {
		t.Fatal(err)
	}
}

func TestQualLocalnetGenerationBindsNativeGeometry(t *testing.T) {
	for _, metaNodes := range []string{"1", "2"} {
		t.Run(metaNodes, func(t *testing.T) {
			mainConfig := strings.ReplaceAll(qualLocalnetMainConfig, "MetachainMinNumNodes = 1", "MetachainMinNumNodes = "+metaNodes)
			ctx := qualLocalnetContext(t, mainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n")
			if err := ctx.Set("num-of-metachain-nodes", metaNodes); err != nil {
				t.Fatal(err)
			}
			if err := generate(ctx); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(ctx.GlobalString(outputDirectoryFlag.Name), "nodesSetup.json")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var nodes config.NodesConfig
			if err = json.Unmarshal(before, &nodes); err != nil {
				t.Fatal(err)
			}
			wantNodes := 4
			if metaNodes == "2" {
				wantNodes = 5
			}
			if len(nodes.InitialNodes) != wantNodes {
				t.Fatalf("generated %d initial validators, expected %d", len(nodes.InitialNodes), wantNodes)
			}
			if err = ctx.Set("validate-only", "true"); err != nil {
				t.Fatal(err)
			}
			if err = generate(ctx); err != nil {
				t.Fatal(err)
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("preflight changed generated nodes", err)
			}
			// A still-valid JSON file is not proof of the intended native geometry.
			nodes.InitialNodes = nodes.InitialNodes[:1]
			corrupted, err := json.Marshal(nodes)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, corrupted, 0600); err != nil {
				t.Fatal(err)
			}
			if err = generate(ctx); err == nil {
				t.Fatal("native preflight accepted insufficient initial nodes")
			}
		})
	}
}

func TestQualLocalnetGenerationPreservesLegacyMetachainCount(t *testing.T) {
	ctx := qualLocalnetContext(t, qualLocalnetMainConfig, "[EnableEpochs]\n",
		"node-config", "epoch-config", "output-rollback-epoch")
	if err := ctx.Set("num-of-metachain-nodes", "2"); err != nil {
		t.Fatal(err)
	}
	if err := generate(ctx); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(ctx.GlobalString(outputDirectoryFlag.Name), "nodesSetup.json"))
	if err != nil {
		t.Fatal(err)
	}
	var nodes config.NodesConfig
	if err = json.Unmarshal(raw, &nodes); err != nil {
		t.Fatal(err)
	}
	// The untouched generator uses the metachain consensus size, not its node
	// count: three shard validators plus one metachain validator at hysteresis 0.
	// Only explicit localnet bindings opt into the native-loader count rule.
	if len(nodes.InitialNodes) != 4 {
		t.Fatalf("unbound legacy generation produced %d validators, expected 4", len(nodes.InitialNodes))
	}
}

func TestQualLocalnetRollbackEpochZeroRequiresExplicitBinding(t *testing.T) {
	for _, field := range []string{"OutputRollbackOnDestContextEnableEpoch", "UnboundOutputRollbackEpoch"} {
		t.Run(field, func(t *testing.T) {
			ctx := qualLocalnetContext(t, qualLocalnetMainConfig, "[EnableEpochs]\n"+field+" = 0\n")
			if err := ctx.Set("output-rollback-epoch", "0"); err != nil {
				t.Fatal(err)
			}
			err := generate(ctx)
			if (err == nil) != (field == "OutputRollbackOnDestContextEnableEpoch") {
				t.Fatalf("explicit zero binding result: %v", err)
			}
		})
	}
}

func TestQualLocalnetGenerationRejectsUnboundLoaderInputs(t *testing.T) {
	for _, fault := range []string{"chain parameters", "rollback epoch"} {
		t.Run(fault, func(t *testing.T) {
			mainConfig := qualLocalnetMainConfig
			epochConfig := "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n"
			if fault == "chain parameters" {
				mainConfig = strings.ReplaceAll(mainConfig, "ChainParametersByEpoch", "UnboundChainParameters")
			} else {
				epochConfig = strings.ReplaceAll(epochConfig, "OutputRollbackOnDestContextEnableEpoch", "UnboundOutputRollbackEpoch")
			}
			if err := generate(qualLocalnetContext(t, mainConfig, epochConfig)); err == nil {
				t.Fatal("generation accepted configuration ignored by the owning node loader")
			}
		})
	}
}
