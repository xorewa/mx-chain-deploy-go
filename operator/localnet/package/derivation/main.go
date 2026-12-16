// Offline genesis construction using the pinned native factories. No network
// component, node runner, API, transaction, or deployment is started.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/multiversx/mx-chain-core-go/core"
	chainData "github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/batch"
	"github.com/multiversx/mx-chain-core-go/data/endProcess"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/common/ordering"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/dataRetriever"
	hist "github.com/multiversx/mx-chain-go/dblookupext/factory"
	bf "github.com/multiversx/mx-chain-go/factory/bootstrap"
	cf "github.com/multiversx/mx-chain-go/factory/core"
	cr "github.com/multiversx/mx-chain-go/factory/crypto"
	df "github.com/multiversx/mx-chain-go/factory/data"
	sf "github.com/multiversx/mx-chain-go/factory/state"
	sc "github.com/multiversx/mx-chain-go/factory/statusCore"
	"github.com/multiversx/mx-chain-go/genesis"
	"github.com/multiversx/mx-chain-go/genesis/parsing"
	gp "github.com/multiversx/mx-chain-go/genesis/process"
	"github.com/multiversx/mx-chain-go/process/drwa"
	"github.com/multiversx/mx-chain-go/process/peer"
	tl "github.com/multiversx/mx-chain-go/process/transactionLog"
	"github.com/multiversx/mx-chain-go/sharding"
	"github.com/multiversx/mx-chain-go/sharding/nodesCoordinator"
	"math/big"
	"os"
	"path/filepath"
)

func must[T any](x T, e error) T {
	if e != nil {
		panic(e)
	}
	return x
}
func check(e error) {
	if e != nil {
		panic(e)
	}
}

type genesisBootstrap struct{ epoch, shard, count uint32 }

func (b *genesisBootstrap) Epoch() uint32                                                 { return b.epoch }
func (b *genesisBootstrap) SelfShardID() uint32                                           { return b.shard }
func (b *genesisBootstrap) NumOfShards() uint32                                           { return b.count }
func (b *genesisBootstrap) NodesConfig() nodesCoordinator.NodesCoordinatorRegistryHandler { return nil }
func (b *genesisBootstrap) IsInterfaceNil() bool                                          { return b == nil }

type selectedProfile struct {
	Limits                 drwa.InitialProgrammeLimits `json:"initial_programme_limits"`
	ActionClasses          []config.DRWAActionClass    `json:"action_classes"`
	InitialProgrammeSHA256 string                      `json:"initial_programme_g6_sha256"`
	digest                 [sha256.Size]byte
}

func readProfile(path string, programmeDigest [sha256.Size]byte) (selectedProfile, error) {
	var selected selectedProfile
	raw, err := os.ReadFile(path)
	if err != nil {
		return selected, err
	}
	if err = json.Unmarshal(raw, &selected); err != nil {
		return selected, err
	}
	if err = selected.Limits.Validate(); err != nil {
		return selected, err
	}
	if len(selected.ActionClasses) != 1 || selected.ActionClasses[0] != (config.DRWAActionClass{Name: "RETIRE_PROGRAM", SubjectKind: 1, TokenAffecting: true}) {
		return selected, fmt.Errorf("synthetic Q6 class missing or differs")
	}
	if selected.InitialProgrammeSHA256 != hex.EncodeToString(programmeDigest[:]) {
		return selectedProfile{}, fmt.Errorf("profile G6 digest differs")
	}
	selected.digest = sha256.Sum256(raw)
	return selected, nil
}

func main() {
	if len(os.Args) != 3 {
		panic("usage: derive-genesis CONFIG_DIR PRIVATE_WORK_DIR")
	}
	cfgdir, work := os.Args[1], os.Args[2]
	p := func(s string) string { return filepath.Join(cfgdir, s) }
	prog := must(os.ReadFile(p("initial-programme.bin")))
	pin := sha256.Sum256(prog)
	selected := must(readProfile(p("profile.json"), pin))
	c := must(common.LoadMainConfig(p("config_validator.toml")))
	e := must(common.LoadEpochConfig(p("enableEpochs.toml")))
	r := must(common.LoadRoundConfig(p("enableRounds.toml")))
	ratings := must(common.LoadRatingsConfig(p("ratings.toml")))
	econ := must(common.LoadEconomicsConfig(p("economics.toml")))
	sys := must(common.LoadSystemSmartContractsConfig(p("systemSmartContractsConfig.toml")))
	prefs := must(common.LoadPreferencesConfig(p("prefs.toml")))
	if len(prefs.Preferences.OverridableConfigTomlValues) != 0 {
		panic("unexpected native preference override")
	}
	var nodes config.NodesConfig
	check(json.Unmarshal(must(os.ReadFile(p("nodesSetup.json"))), &nodes))
	paths := config.ConfigurationPathsHolder{Nodes: p("nodesSetup.json"), GasScheduleDirectoryName: p("gasSchedules")}
	coref := must(cf.NewCoreComponentsFactory(cf.CoreComponentsFactoryArgs{Config: *c, ConfigPathsHolder: paths, EpochConfig: *e, RoundConfig: *r, RatingsConfig: *ratings, EconomicsConfig: *econ, NodesConfig: nodes, WorkingDirectory: work, ChanStopNodeProcess: make(chan endProcess.ArgEndProcess, 1)}))
	co := must(cf.NewManagedCoreComponents(coref))
	check(co.Create())
	defer co.Close()
	statusf := must(sc.NewStatusCoreComponentsFactory(sc.StatusCoreComponentsFactoryArgs{Config: *c, EpochConfig: *e, RoundConfig: *r, RatingsConfig: *ratings, EconomicsConfig: *econ, SystemSmartContractsConfig: *sys, CoreComp: co}))
	status := must(sc.NewManagedStatusCoreComponents(statusf))
	check(status.Create())
	defer status.Close()
	cryptf := must(cr.NewCryptoComponentsFactory(cr.CryptoComponentsFactoryArgs{ValidatorKeyPemFileName: p("validatorKey.pem"), AllValidatorKeysPemFileName: p("allValidatorKeys.pem"), Config: *c, EnableEpochs: e.EnableEpochs, PrefsConfig: *prefs, CoreComponentsHolder: co, KeyLoader: core.NewKeyLoader(), ActivateBLSPubKeyMessageVerification: sys.StakingSystemSCConfig.ActivateBLSPubKeyMessageVerification, P2pKeyPemFileName: filepath.Join(work, "p2pKey.pem")}))
	crypto := must(cr.NewManagedCryptoComponents(cryptf))
	check(crypto.Create())
	defer crypto.Close()
	coord := must(sharding.NewMultiShardCoordinator(co.GenesisNodesSetup().NumberOfShards(), core.MetachainShardId))
	dataf := must(df.NewDataComponentsFactory(df.DataComponentsFactoryArgs{Config: *c, PrefsConfig: prefs.Preferences, ShardCoordinator: coord, Core: co, StatusCore: status, Crypto: crypto, CurrentEpoch: c.EpochStartConfig.GenesisEpoch, NodeProcessingMode: common.Normal}))
	data := must(df.NewManagedDataComponents(dataf))
	check(data.Create())
	defer data.Close()
	statef := must(sf.NewStateComponentsFactory(sf.StateComponentsFactoryArgs{Config: *c, Core: co, StatusCore: status, StorageService: data.StorageService(), ProcessingMode: common.Normal, ChainHandler: data.Blockchain()}))
	state := must(sf.NewManagedStateComponents(statef))
	check(state.Create())
	defer state.Close()
	shuffle := must(bf.CreateNodesShuffleOut(co.GenesisNodesSetup(), c.EpochStartConfig, co.ChanStopNodeProcess(), co.ChainParametersHandler()))
	registry := must(nodesCoordinator.NewNodesCoordinatorRegistryFactory(co.InternalMarshalizer(), co.EnableEpochsHandler().GetActivationEpoch(common.StakingV4Step2Flag)))
	nc := must(bf.CreateNodesCoordinator(shuffle, co.GenesisNodesSetup(), prefs.Preferences, co.EpochStartNotifierWithConfirm(), crypto.PublicKey(), co.InternalMarshalizer(), co.Hasher(), co.Rater(), must(data.StorageService().GetStorer(dataRetriever.BootstrapUnit)), co.NodesShuffler(), coord.SelfId(), &genesisBootstrap{c.EpochStartConfig.GenesisEpoch, coord.SelfId(), coord.NumberOfShards()}, c.EpochStartConfig.GenesisEpoch, co.ChanStopNodeProcess(), co.NodeTypeProvider(), co.EnableEpochsHandler(), data.Datapool().CurrentEpochValidatorInfo(), registry, co.ChainParametersHandler()))
	supply, ok := new(big.Int).SetString(econ.GlobalSettings.GenesisTotalSupply, 10)
	if !ok {
		panic("supply")
	}
	accounts := must(parsing.NewAccountsParser(genesis.AccountsParserArgs{GenesisFilePath: p("genesis.json"), EntireSupply: supply, MinterAddress: econ.GlobalSettings.GenesisMintingSenderAddress, PubkeyConverter: co.AddressPubKeyConverter(), KeyGenerator: crypto.TxSignKeyGen(), Hasher: co.Hasher(), Marshalizer: co.InternalMarshalizer()}))
	contracts := must(parsing.NewSmartContractsParser(p("genesisSmartContracts.json"), co.AddressPubKeyConverter(), crypto.TxSignKeyGen()))
	gas := must(forking.NewGasScheduleNotifier(forking.ArgsNewGasScheduleNotifier{GasScheduleConfig: e.GasSchedule, ConfigDir: p("gasSchedules"), EpochNotifier: co.EpochNotifier(), WasmVMChangeLocker: co.WasmVMChangeLocker()}))
	historyf := must(hist.NewHistoryRepositoryFactory(&hist.ArgsHistoryRepositoryFactory{SelfShardID: coord.SelfId(), Config: c.DbLookupExtensions, Hasher: co.Hasher(), Marshalizer: co.InternalMarshalizer(), Store: data.StorageService(), Uint64ByteSliceConverter: co.Uint64ByteSliceConverter(), DataPool: data.Datapool()}))
	history := must(historyf.Create())
	logs := must(tl.NewTxLogProcessor(tl.ArgTxLogProcessor{Storer: must(data.StorageService().GetStorer(dataRetriever.TxLogsUnit)), Marshalizer: co.InternalMarshalizer(), SaveInStorageEnabled: c.LogsAndEvents.SaveInStorageEnabled || c.DbLookupExtensions.Enabled}))
	limits := &selected.Limits

	evidence := must(drwa.DecodeInitialProgrammeEvidence(prog, p("initial-programme.bin"), hex.EncodeToString(pin[:]), limits, co.InternalMarshalizer(), co.Hasher()))
	release := sha256.Sum256(must(os.ReadFile(p("release.json"))))
	minimum := &config.DRWAMinimumGenesis{ProfileDigest: selected.digest, ReleaseDigest: release, MaxEverTokens: 64, RegistryProofBytes: 1048576, ActionClasses: selected.ActionClasses}
	arg := gp.ArgsGenesisBlockCreator{DRWAInitialProgrammes: []drwa.InitialProgrammeEvidence{evidence}, DRWAInitialProgrammeLimits: limits, DRWAMinimumGenesis: minimum, GenesisTime: uint64(co.GenesisNodesSetup().GetStartTime()), StartEpochNum: c.EpochStartConfig.GenesisEpoch, GenesisEpoch: c.EpochStartConfig.GenesisEpoch, Data: data, Core: co, Accounts: state.AccountsAdapter(), AccountsProposal: state.AccountsAdapterProposal(), ValidatorAccounts: state.PeerAccounts(), InitialNodesSetup: co.GenesisNodesSetup(), Economics: co.EconomicsData(), ShardCoordinator: coord, AccountsParser: accounts, SmartContractParser: contracts, GasSchedule: gas, TxLogsProcessor: logs, VirtualMachineConfig: c.VirtualMachine.Execution, HardForkConfig: c.Hardfork, TrieStorageManagers: state.TrieStorageManagers(), SystemSCConfig: *sys, RoundConfig: *r, EpochConfig: *e, FeeSettings: econ.FeeSettings, HeaderVersionConfigs: c.Versions, TxCacheSelectionConfig: c.TxCacheSelection, BlockSignKeyGen: crypto.BlockSignKeyGen(), HistoryRepository: history, TxExecutionOrderHandler: ordering.NewOrderedCollection(), GenesisString: c.GeneralSettings.GenesisString}
	creator := must(gp.NewGenesisBlockCreator(arg))
	headers := must(creator.CreateGenesisBlocks())
	// Same finalization as factory/processing/processComponents.go:984-1018.
	check(data.Blockchain().SetGenesisHeader(headers[coord.SelfId()]))
	stats := must(peer.NewValidatorStatisticsProcessor(peer.ArgValidatorStatisticsProcessor{PeerAdapter: state.PeerAccounts(), PubkeyConv: co.ValidatorPubKeyConverter(), NodesCoordinator: nc, ShardCoordinator: coord, DataPool: data.Datapool(), StorageService: data.StorageService(), Marshalizer: co.InternalMarshalizer(), Rater: co.Rater(), MaxComputableRounds: c.GeneralSettings.MaxComputableRounds, RewardsHandler: co.EconomicsData(), NodesSetup: co.GenesisNodesSetup(), RatingEnableEpoch: 0, GenesisNonce: headers[coord.SelfId()].GetNonce(), EnableEpochsHandler: co.EnableEpochsHandler(), ProcessConfigsHandler: co.ProcessConfigsHandler()}))
	meta := headers[core.MetachainShardId].(chainData.MetaHeaderHandler)
	rootHash := must(stats.RootHash())
	check(meta.SetValidatorStatsRootHash(rootHash))
	fmt.Printf("Validator statistics root: %x\n", rootHash)
	header := must(co.InternalMarshalizer().Marshal(meta))
	hash := co.Hasher().Compute(string(header))
	domain := must(common.ComputeDRWANetworkDomain([]byte(co.ChainID()), hash, co.Hasher()))
	epoch := make([]byte, 4)
	binary.BigEndian.PutUint32(epoch, c.EpochStartConfig.GenesisEpoch)
	raw := must(co.InternalMarshalizer().Marshal(&batch.Batch{Data: [][]byte{[]byte("DRWA/DEPLOYMENT-IDENTITY/v1"), []byte(co.ChainID()), epoch, header, hash, domain}}))
	dig := sha256.Sum256(raw)
	must(drwa.DecodeDeploymentIdentity(raw, dig[:], []byte(co.ChainID()), c.EpochStartConfig.GenesisEpoch, drwa.DeploymentIdentityBounds{Bytes: 2097152, ChainIDBytes: 13, HeaderBytes: 1048576}, co.InternalMarshalizer(), co.Hasher()))
	check(os.WriteFile(p("deployment-identity.bin"), raw, 0600))
	// Public header hashes from this same native fresh-genesis construction.
	// The caller retains them only for a selected OP01 assembly; ordinary
	// packages discard the temporary work directory as before.
	hashes := struct {
		MetaHash   string            `json:"genesis_meta_hash"`
		ShardHash  map[string]string `json:"genesis_shard_hashes"`
		Domain     string            `json:"domain_hex"`
		ChainID    string            `json:"chain_id"`
	}{hex.EncodeToString(hash), make(map[string]string), hex.EncodeToString(domain), co.ChainID()}
	for shard := uint32(0); shard < coord.NumberOfShards(); shard++ {
		rawShard := must(co.InternalMarshalizer().Marshal(headers[shard]))
		hashes.ShardHash[fmt.Sprintf("%d", shard)] = hex.EncodeToString(co.Hasher().Compute(string(rawShard)))
	}
	selectedRaw := must(json.Marshal(hashes))
	check(os.WriteFile(filepath.Join(work, "op01-genesis-hashes.json"), selectedRaw, 0600))
	fmt.Printf("Derived native canonical metachain genesis SHA-256: %x\n", dig)
}
