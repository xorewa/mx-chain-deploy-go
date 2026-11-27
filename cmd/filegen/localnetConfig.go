package main

import (
	"errors"
	"fmt"
	"math"
	"math/big"
	"path/filepath"

	"github.com/multiversx/mx-chain-core-go/core"
	hasherFactory "github.com/multiversx/mx-chain-core-go/hashing/factory"
	marshalizerFactory "github.com/multiversx/mx-chain-core-go/marshal/factory"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/chainparametersnotifier"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/epochStart/notifier"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/multiversx/mx-chain-go/genesis/parsing"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/urfave/cli"
)

var (
	nodeConfigFlag          = cli.StringFlag{Name: "node-config", Usage: "actual node config.toml used by the generated localnet"}
	epochConfigFlag         = cli.StringFlag{Name: "epoch-config", Usage: "actual node enableEpochs.toml used by the generated localnet"}
	outputRollbackEpochFlag = cli.UintFlag{Name: "output-rollback-epoch", Usage: "explicit expected native OutputRollbackOnDestContext activation epoch"}
	validateOnlyFlag        = cli.BoolFlag{Name: "validate-only", Usage: "validate generated topology and genesis through native loaders without opening key files"}
	economicsConfigFlag     = cli.StringFlag{Name: "economics-config", Usage: "node economics.toml used to validate the generated genesis accounts"}
	loopbackOnlyFlag        = cli.BoolFlag{Name: "loopback-only", Usage: "validate the TCP-only, single-seed loopback configuration before local launch"}
	nodeP2PConfigFlag       = cli.StringFlag{Name: "node-p2p-config", Usage: "node p2p.toml for loopback preflight"}
	seednodeP2PConfigFlag   = cli.StringFlag{Name: "seednode-p2p-config", Usage: "seednode p2p.toml for loopback preflight"}
	nodePreferencesFlag     = cli.StringFlag{Name: "node-preferences", Usage: "node prefs.toml for loopback preflight"}
)

type localnetConfiguration struct {
	main           *config.Config
	parameters     sharding.ChainParametersHandler
	address        core.PubkeyConverter
	validator      core.PubkeyConverter
	shards         uint32
	validatorCount int
}

// This opt-in binds generator inputs to the actual node consumers. It neither
// selects a release profile nor treats the obsolete nodesSetup geometry fields
// as effective configuration. Existing unbound filegen use remains unchanged.
func loadLocalnetConfiguration(ctx *cli.Context) (*localnetConfiguration, error) {
	mainPath, epochPath := ctx.GlobalString(nodeConfigFlag.Name), ctx.GlobalString(epochConfigFlag.Name)
	if mainPath == "" && epochPath == "" && !ctx.IsSet(outputRollbackEpochFlag.Name) {
		if ctx.GlobalBool(loopbackOnlyFlag.Name) {
			return nil, errors.New("loopback-only requires explicit native node and epoch bindings")
		}
		return nil, nil
	}
	if mainPath == "" || epochPath == "" || !ctx.IsSet(outputRollbackEpochFlag.Name) {
		return nil, errors.New("localnet generation requires node-config, epoch-config and an explicit output-rollback-epoch")
	}
	if ctx.GlobalInt(numOfShards.Name) < 1 || uint64(ctx.GlobalInt(numOfShards.Name)) > math.MaxUint32 ||
		uint64(ctx.GlobalUint(outputRollbackEpochFlag.Name)) > math.MaxUint32 {
		return nil, errors.New("localnet shard count or rollback epoch outside native range")
	}
	main, err := common.LoadMainConfig(mainPath)
	if err != nil {
		return nil, err
	}
	if ctx.GlobalBool(loopbackOnlyFlag.Name) {
		if err = validateLocalnetNetwork(ctx, main); err != nil {
			return nil, err
		}
	}
	parameters, err := sharding.NewChainParametersHolder(sharding.ArgsChainParametersHolder{
		ChainParameters:         main.GeneralSettings.ChainParametersByEpoch,
		EpochStartEventNotifier: notifier.NewEpochStartSubscriptionHandler(),
		ChainParametersNotifier: chainparametersnotifier.NewChainParametersNotifier(),
	})
	if err != nil {
		return nil, err
	}
	genesis := parameters.CurrentChainParameters()
	if int(genesis.ShardMinNumNodes) != ctx.GlobalInt(numOfNodesPerShard.Name) ||
		int(genesis.ShardConsensusGroupSize) != ctx.GlobalInt(consensusGroupSize.Name) ||
		int(genesis.MetachainMinNumNodes) != ctx.GlobalInt(numOfMetachainNodes.Name) ||
		int(genesis.MetachainConsensusGroupSize) != ctx.GlobalInt(metachainConsensusGroupSize.Name) ||
		genesis.RoundDuration != uint64(ctx.GlobalUint(roundDuration.Name)) ||
		genesis.Hysteresis != float32(ctx.GlobalFloat64(hysteresis.Name)) || genesis.Adaptivity != ctx.GlobalBool(adaptivity.Name) {
		return nil, errors.New("generator geometry differs from native ChainParametersByEpoch at genesis")
	}
	epochs, err := common.LoadEpochConfig(epochPath)
	if err != nil {
		return nil, err
	}
	handler, err := enablers.NewEnableEpochsHandler(epochs.EnableEpochs, forking.NewGenericEpochNotifier())
	if err != nil {
		return nil, err
	}
	wantEpoch := uint32(ctx.GlobalUint(outputRollbackEpochFlag.Name))
	if handler.GetActivationEpoch(common.OutputRollbackOnDestContextFlag) != wantEpoch ||
		!handler.IsFlagEnabledInEpoch(common.OutputRollbackOnDestContextFlag, wantEpoch) ||
		wantEpoch > 0 && handler.IsFlagEnabledInEpoch(common.OutputRollbackOnDestContextFlag, wantEpoch-1) {
		return nil, errors.New("native OutputRollbackOnDestContext activation differs from explicit expectation")
	}
	// Zero is a valid explicit epoch, so the typed loader's zero default alone
	// cannot prove that a field reached its owner. Reuse the native TOML reader
	// to distinguish an explicit binding from an ignored/missing spelling.
	raw, err := core.LoadTomlFileToMap(epochPath)
	if err != nil {
		return nil, err
	}
	fields, _ := raw["EnableEpochs"].(map[string]interface{})
	if _, exists := fields["OutputRollbackOnDestContextEnableEpoch"]; !exists {
		return nil, errors.New("OutputRollbackOnDestContextEnableEpoch is not explicitly bound in EnableEpochs")
	}
	address, err := factory.NewPubkeyConverter(main.AddressPubkeyConverter)
	if err != nil {
		return nil, err
	}
	validator, err := factory.NewPubkeyConverter(main.ValidatorPubkeyConverter)
	if err != nil {
		return nil, err
	}
	shards := ctx.GlobalInt(numOfShards.Name)
	hysteresis := ctx.GlobalFloat64(hysteresis.Name)
	perShard := int(math.Ceil(float64(genesis.ShardMinNumNodes) * (1 + hysteresis)))
	meta := int(math.Ceil(float64(genesis.MetachainMinNumNodes) * (1 + hysteresis)))
	return &localnetConfiguration{
		main: main, parameters: parameters, address: address, validator: validator,
		shards: uint32(shards), validatorCount: shards*perShard + meta,
	}, nil
}

func (c *localnetConfiguration) validateGenerated(directory string) error {
	var nodes config.NodesConfig
	if err := core.LoadJsonFile(&nodes, filepath.Join(directory, "nodesSetup.json")); err != nil {
		return err
	}
	loaded, err := sharding.NewNodesSetup(nodes, c.parameters, c.address, c.validator, c.main.GeneralSettings.GenesisMaxNumberOfShards)
	if err != nil {
		return err
	}
	if loaded.NumberOfShards() != c.shards {
		return fmt.Errorf("native nodes loader selected %d shards, expected %d", loaded.NumberOfShards(), c.shards)
	}
	// The native shard limit can clamp an overfilled roster to the right
	// shard count. Check the decoded roster as well as the shard geometry.
	roster := loaded.AllInitialNodes()
	if len(roster) != c.validatorCount {
		return fmt.Errorf("native nodes loader selected %d initial validators, expected %d", len(roster), c.validatorCount)
	}
	seen := make(map[string]struct{}, len(roster))
	for _, validator := range roster {
		key := string(validator.PubKeyBytes())
		if _, exists := seen[key]; exists {
			return errors.New("duplicate validator public key in native initial roster")
		}
		seen[key] = struct{}{}
	}
	return nil
}

func (c *localnetConfiguration) validateGenesis(directory, economicsPath string) error {
	if economicsPath == "" {
		return errors.New("validate-only requires explicit node economics configuration")
	}
	economics, err := common.LoadEconomicsConfig(economicsPath)
	if err != nil {
		return err
	}
	supply, ok := new(big.Int).SetString(economics.GlobalSettings.GenesisTotalSupply, 10)
	if !ok {
		return fmt.Errorf("invalid GenesisTotalSupply in %s", economicsPath)
	}
	hasher, err := hasherFactory.NewHasher(c.main.Hasher.Type)
	if err != nil {
		return err
	}
	marshalizer, err := marshalizerFactory.NewMarshalizer(c.main.Marshalizer.Type)
	if err != nil {
		return err
	}
	_, err = parsing.NewAccountsParser(genesis.AccountsParserArgs{
		GenesisFilePath: filepath.Join(directory, "genesis.json"),
		EntireSupply:    supply,
		MinterAddress:   economics.GlobalSettings.GenesisMintingSenderAddress,
		PubkeyConverter: c.address,
		KeyGenerator:    signing.NewKeyGenerator(ed25519.NewEd25519()),
		Hasher:          hasher,
		Marshalizer:     marshalizer,
	})
	return err
}
