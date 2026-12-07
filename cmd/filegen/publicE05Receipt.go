package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"sort"

	native "github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/common/enablers"
	"github.com/multiversx/mx-chain-go/common/forking"
	"github.com/multiversx/mx-chain-go/config"
	core "github.com/multiversx/mx-chain-go/factory/core"
)

const publicE05Overlay = "node/config/drwa.toml"

type e05Point struct {
	Epoch              uint32
	Round              uint64
	EpochFlags         map[string]bool
	RoundFlags         map[string]bool
	AsyncJoint         bool
	DrainWindow        bool
	EnforcementEnabled bool
	ProcessorV2        bool
}

type publicE05Role struct {
	MainMember           string
	EnforcementEpoch     uint32
	EpochActivations     map[string]uint32
	FlagActivations      map[string]uint32
	FlagFields           map[string]string
	RoundActivations     map[string]uint64
	Points               []e05Point
	AddressConverter     config.PubkeyConfig
	GuardianDelay        uint32
	CrawlerCount         int
	CrawlerOrderedSHA256 string
	StartInEpoch         bool
	ChainID              string
	ChainParameters      []config.ChainParametersByEpochConfig
	GasSchedules         []config.GasScheduleByEpochs
	RoleIDs              []string
	RawRounds            map[string]config.ActivationRoundByName
	EpochStart           config.EpochStartConfig
	Hasher               config.TypeConfig
	Marshalizer          config.MarshalizerConfig
	FeeSource            struct {
		GasPerDataByte         string
		MinGasPrice            string
		GasPriceModifier       float64
		MaxGasPriceSetGuardian string
	}
}

// This is the E05 source-binding catalogue, not an activation evaluator.
// Native GetAllEnableEpochs uses field names and collapses alias flags.
var e05FlagFields = map[native.EnableEpochFlag]string{
	common.SupernovaFlag:                             "SupernovaEnableEpoch",
	common.DynamicESDTFlag:                           "DynamicESDTEnableEpoch",
	common.ESDTFlag:                                  "ESDTEnableEpoch",
	common.MetaESDTSetFlag:                           "MetaESDTSetEnableEpoch",
	common.GlobalMintBurnFlag:                        "GlobalMintBurnDisableEpoch",
	common.NFTStopCreateFlag:                         "NFTStopCreateEnableEpoch",
	common.SetGuardianFlag:                           "SetGuardianEnableEpoch",
	common.EGLDInESDTMultiTransferFlag:               "EGLDInMultiTransferEnableEpoch",
	common.ESDTMetadataContinuousCleanupFlag:         "ESDTMetadataContinuousCleanupEnableEpoch",
	common.FixAsyncCallbackCheckFlag:                 "ESDTMetadataContinuousCleanupEnableEpoch",
	common.SendAlwaysFlag:                            "ESDTMetadataContinuousCleanupEnableEpoch",
	common.ChangeDelegationOwnerFlag:                 "ESDTMetadataContinuousCleanupEnableEpoch",
	common.SCProcessorV2Flag:                         "SCProcessorV2EnableEpoch",
	common.RelayedTransactionsV3Flag:                 "RelayedTransactionsV3EnableEpoch",
	common.RelayedTransactionsV3FixESDTTransferFlag:  "RelayedTransactionsV3FixESDTTransferEnableEpoch",
	common.FixRelayedBaseCostFlag:                    "FixRelayedBaseCostEnableEpoch",
	common.FixRelayedMoveBalanceToNonPayableSCFlag:   "FixRelayedMoveBalanceToNonPayableSCEnableEpoch",
	common.ManagedCryptoAPIsFlag:                     "ManagedCryptoAPIsEnableEpoch",
	common.ESDTMultiTransferFlag:                     "ESDTMultiTransferEnableEpoch",
	common.ESDTNFTImprovementV1Flag:                  "ESDTMultiTransferEnableEpoch",
	common.BuiltInFunctionsFlag:                      "BuiltInFunctionsEnableEpoch",
	common.FixDataTrieLeafValidationFlag:             "FixDataTrieLeafValidationEnableEpoch",
	common.FixCorrectSmallIntAndGasLimitsFlag:        "FixCorrectSmallIntAndGasLimitsEnableEpoch",
	common.OutputRollbackOnDestContextFlag:           "OutputRollbackOnDestContextEnableEpoch",
	common.KeepReturnDataOnAsyncTransferCallbackFlag: "KeepReturnDataOnAsyncTransferCallbackEnableEpoch",
	common.AndromedaFlag:                             "AndromedaEnableEpoch",
	common.KeepExecOrderOnCreatedSCRsFlag:            "KeepExecOrderOnCreatedSCRsEnableEpoch",
	common.SaveToSystemAccountFlag:                   "OptimizeNFTStoreEnableEpoch",
}

func e05Boundaries[T ~uint32 | ~uint64](values map[string]T) []T {
	selected := map[T]bool{0: true}
	for _, value := range values {
		selected[value] = true
		if value > 0 {
			selected[value-1] = true
		}
		if uint64(value) < uint64(^T(0)) {
			selected[value+1] = true
		}
	}
	result := make([]T, 0, len(selected))
	for point := range selected {
		result = append(result, point)
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}

// Bind each generated role descriptor to its existing exact public main
// member. Do not serialize the role argv (it may contain unrelated inputs).
func e05RoleIDs(manifest publicLoaderManifest, mainMembers []string) (map[string][]string, error) {
	bindings := make(map[string][]string)
	seen := make(map[string]bool)
	for _, role := range manifest.Roles {
		if role.ID == "" || seen[role.ID] {
			return nil, fmt.Errorf("E05 role identity missing or repeated")
		}
		seen[role.ID] = true
		selected := ""
		overlayBound := false
		for i, arg := range role.Argv {
			if arg == "--drwa-config" {
				if overlayBound || i+1 >= len(role.Argv) || role.Argv[i+1] != filepath.Join(manifest.PackageRoot, publicE05Overlay) {
					return nil, fmt.Errorf("E05 role overlay member not bound")
				}
				overlayBound = true
			}
			if arg != "-config" {
				continue
			}
			if selected != "" || i+1 >= len(role.Argv) {
				return nil, fmt.Errorf("E05 role public main binding ambiguous")
			}
			for _, member := range mainMembers {
				if role.Argv[i+1] == filepath.Join(manifest.PackageRoot, member) {
					selected = member
				}
			}
			if selected == "" {
				return nil, fmt.Errorf("E05 role main member not bound")
			}
		}
		if selected == "" || !overlayBound {
			return nil, fmt.Errorf("E05 role main or overlay member missing")
		}
		bindings[selected] = append(bindings[selected], role.ID)
	}
	for _, member := range mainMembers {
		if len(bindings[member]) == 0 {
			return nil, fmt.Errorf("E05 public role member unrepresented")
		}
		sort.Strings(bindings[member])
	}
	return bindings, nil
}

// buildPublicE05 uses the existing native admission owner and its inventory,
// plus the same pinned native handlers for their actual predicates. Reporting
// a point is not an assertion that a node actually installed it or ran there.
func buildPublicE05(manifest publicLoaderManifest) ([]publicE05Role, error) {
	root := manifest.PackageRoot
	required := []string{publicE05Overlay, "node/config/config_validator.toml", "node/config/config_observer.toml",
		"node/config/enableEpochs.toml", "node/config/enableRounds.toml", "node/config/economics.toml", "node/config/ratings.toml"}
	for _, member := range required {
		binding, ok := manifest.Members[member]
		if !ok || !publicVerifyMember(filepath.Join(root, member), binding) {
			return nil, fmt.Errorf("E05 public member missing or differs: %s", member)
		}
	}
	overlay := manifest.Members[publicE05Overlay]
	pinBytes, err := hex.DecodeString(overlay.SHA256)
	if err != nil || len(pinBytes) != sha256.Size || manifest.OverlaySHA256 != overlay.SHA256 || overlay.Bytes <= 0 || overlay.Bytes == math.MaxInt64 {
		return nil, fmt.Errorf("E05 overlay identity differs")
	}
	var pin [sha256.Size]byte
	copy(pin[:], pinBytes)
	cfg := filepath.Join(root, "node/config")
	epoch, err := core.LoadDRWAEpochConfig(filepath.Join(cfg, "enableEpochs.toml"))
	if err != nil {
		return nil, fmt.Errorf("E05 native epoch configuration invalid")
	}
	round, err := common.LoadRoundConfig(filepath.Join(cfg, "enableRounds.toml"))
	if err != nil {
		return nil, fmt.Errorf("E05 native round configuration invalid")
	}
	economics, err := common.LoadEconomicsConfig(filepath.Join(cfg, "economics.toml"))
	if err != nil {
		return nil, fmt.Errorf("E05 native economics configuration invalid")
	}
	ratings, err := common.LoadRatingsConfig(filepath.Join(cfg, "ratings.toml"))
	if err != nil {
		return nil, fmt.Errorf("E05 native ratings configuration invalid")
	}
	epochs, err := enablers.NewEnableEpochsHandler(epoch.EnableEpochs, forking.NewGenericEpochNotifier())
	if err != nil {
		return nil, fmt.Errorf("E05 native epoch handler rejected input")
	}
	rounds, err := enablers.NewEnableRoundsHandler(*round, forking.NewGenericRoundNotifier())
	if err != nil {
		return nil, fmt.Errorf("E05 native round handler rejected input")
	}
	bindings, err := e05RoleIDs(manifest, required[1:3])
	if err != nil {
		return nil, err
	}
	var result []publicE05Role
	for _, member := range required[1:3] {
		main, err := common.LoadMainConfig(filepath.Join(root, member))
		if err != nil {
			return nil, fmt.Errorf("E05 native role configuration invalid: %s", member)
		}
		// Match the current native node/processing factory's selected support;
		// this is validation of the generated candidate only, not route approval.
		candidate, err := core.NewDRWAConfigurationCandidateFromPinnedOverlay(&config.Configs{
			GeneralConfig: main, EpochConfig: epoch, RoundConfig: round, EconomicsConfig: economics, RatingsConfig: ratings,
		}, filepath.Join(root, publicE05Overlay), pin, overlay.Bytes,
			core.DRWAConfigurationSupport{ProcessorV1: false, RelayedV3: true})
		if err != nil {
			return nil, fmt.Errorf("E05 native candidate validation failed: %s", member)
		}
		epochValues, roundValues := candidate.ActivationInventory()
		// Bind the complete native inventory and catalogue aliases; no field/name polarity rule.
		crawlerJSON, err := json.Marshal(main.BuiltInFunctions.AutomaticCrawlerAddresses)
		if err != nil {
			return nil, err
		}
		receipt := publicE05Role{MainMember: member, EnforcementEpoch: candidate.EnforcementEpoch(),
			EpochActivations: epochValues, RoundActivations: roundValues, AddressConverter: main.AddressPubkeyConverter,
			GuardianDelay: main.GeneralSettings.SetGuardianEpochsDelay, CrawlerCount: len(main.BuiltInFunctions.AutomaticCrawlerAddresses),
			CrawlerOrderedSHA256: fmt.Sprintf("%x", sha256.Sum256(crawlerJSON)), StartInEpoch: main.GeneralSettings.StartInEpochEnabled,
			ChainID: main.GeneralSettings.ChainID, ChainParameters: main.GeneralSettings.ChainParametersByEpoch,
			GasSchedules: epoch.GasSchedule.GasScheduleByEpochs}
		receipt.FlagActivations = make(map[string]uint32, len(e05FlagFields))
		receipt.FlagFields = make(map[string]string, len(e05FlagFields))
		for flag, field := range e05FlagFields {
			value, ok := epochValues[field]
			if !ok || !epochs.IsFlagDefined(flag) || epochs.GetActivationEpoch(flag) != value {
				return nil, fmt.Errorf("E05 native flag field binding differs: %s", flag)
			}
			receipt.FlagActivations[string(flag)] = value
			receipt.FlagFields[string(flag)] = field
		}
		receipt.RoleIDs = bindings[member]
		receipt.RawRounds = round.RoundActivations
		receipt.EpochStart = main.EpochStartConfig
		receipt.Hasher, receipt.Marshalizer = main.Hasher, main.Marshalizer
		receipt.FeeSource.GasPerDataByte = economics.FeeSettings.GasPerDataByte
		receipt.FeeSource.MinGasPrice = economics.FeeSettings.MinGasPrice
		receipt.FeeSource.GasPriceModifier = economics.FeeSettings.GasPriceModifier
		receipt.FeeSource.MaxGasPriceSetGuardian = economics.FeeSettings.MaxGasPriceSetGuardian
		// The enforcement coordinate is not a native flag but must also be
		// represented in the boundary set. Keep the native inventory unmodified.
		coords := epochs.GetAllEnableEpochs()
		coords["DRWAEnforcementEnableEpoch"] = candidate.EnforcementEpoch()
		for _, e := range e05Boundaries(coords) {
			for _, r := range e05Boundaries(roundValues) {
				point := e05Point{Epoch: e, Round: r, EpochFlags: make(map[string]bool, len(e05FlagFields)), RoundFlags: make(map[string]bool, len(roundValues)),
					AsyncJoint:         common.IsAsyncExecutionEnabledForEpochAndRound(epochs, rounds, e, r),
					DrainWindow:        common.IsInSupernovaDrainWindowForEpochAndRound(epochs, rounds, e, r),
					EnforcementEnabled: candidate.Enabled(e, r)}
				for flag := range e05FlagFields {
					point.EpochFlags[string(flag)] = epochs.IsFlagEnabledInEpoch(flag, e)
				}
				for flag := range roundValues {
					point.RoundFlags[flag] = rounds.IsFlagEnabledInRound(common.EnableRoundFlag(flag), r)
				}
				point.ProcessorV2 = point.EpochFlags[string(common.SCProcessorV2Flag)]
				receipt.Points = append(receipt.Points, point)
			}
		}
		result = append(result, receipt)
	}
	for _, member := range required {
		if !publicVerifyMember(filepath.Join(root, member), manifest.Members[member]) {
			return nil, fmt.Errorf("E05 public member changed: %s", member)
		}
	}
	return result, nil
}
