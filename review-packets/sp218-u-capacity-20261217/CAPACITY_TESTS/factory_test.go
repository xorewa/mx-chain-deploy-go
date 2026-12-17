package processing

import (
	"bytes"
	"os"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	coreBlock "github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	blockProcess "github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

// The same in-process 01D original is put through Round 52's incoming block
// selector with epoch-2 gas settings and the installed native factory route.
// This test fixture selects DRWA activation at epoch 2; ordinary fixtures
// retain their original epoch-12 setting.
func TestQualX56SP218Epoch2ExactRegistrationSelectionAndSettlement(t *testing.T) {
	raw, err := os.ReadFile("../../cmd/node/config/economics.toml")
	require.NoError(t, err)
	var cfg struct {
		FeeSettings struct {
			GasLimitSettings []struct {
				EnableEpoch                 uint32
				MaxGasLimitPerBlock         string
				MaxGasLimitPerMetaBlock     string
				MaxGasLimitPerMetaMiniBlock string
				MaxGasLimitPerTx            string
			}
		}
	}
	require.NoError(t, toml.Unmarshal(raw, &cfg))
	var selected []struct {
		EnableEpoch                 uint32
		MaxGasLimitPerBlock         string
		MaxGasLimitPerMetaBlock     string
		MaxGasLimitPerMetaMiniBlock string
		MaxGasLimitPerTx            string
	}
	for _, row := range cfg.FeeSettings.GasLimitSettings {
		if row.EnableEpoch == 2 {
			selected = append(selected, row)
		}
	}
	require.Len(t, selected, 1)
	parse := func(v string) uint64 { n, e := strconv.ParseUint(v, 10, 64); require.NoError(t, e); return n }
	perTx := parse(selected[0].MaxGasLimitPerTx)
	metaMini := parse(selected[0].MaxGasLimitPerMetaMiniBlock)
	metaBlock := parse(selected[0].MaxGasLimitPerMetaBlock)
	shardBlock := parse(selected[0].MaxGasLimitPerBlock)
	require.Equal(t, uint64(600_000_000), perTx)
	require.Equal(t, uint64(250_000_000), metaMini)

	observed := false
	x70A1RunMirrorSelectedWithRegistrationHook(t, true, 4, true, true, true, func(original *transaction.Transaction) {
		observed = true
		require.Equal(t, perTx, original.GasLimit)
		require.Len(t, original.Data, 6218)
		require.True(t, bytes.HasPrefix(original.Data, []byte("DRWARegisterToken@")))
		args := blockProcess.ArgsGasConsumption{
			EconomicsFee: &economicsmocks.EconomicsHandlerMock{
				MaxGasLimitPerBlockCalled:                      func(uint32) uint64 { return metaBlock },
				MaxGasLimitPerMiniBlockCalled:                  func(uint32) uint64 { return metaMini },
				MaxGasLimitPerTxCalled:                         func() uint64 { return perTx },
				MaxGasLimitPerBlockForSafeCrossShardCalled:     func() uint64 { return shardBlock },
				MaxGasLimitPerMiniBlockForSafeCrossShardCalled: func() uint64 { return metaMini },
			},
			ShardCoordinator: &mock.ShardCoordinatorStub{SelfIdCalled: func() uint32 { return core.MetachainShardId }},
			GasHandler: &mock.GasHandlerMock{ComputeGasProvidedByTxCalled: func(sender, receiver uint32, tx data.TransactionHandler) (uint64, uint64, error) {
				require.Equal(t, uint32(0), sender)
				require.Equal(t, core.MetachainShardId, receiver)
				return tx.GetGasLimit(), tx.GetGasLimit(), nil
			}},
			BlockCapacityOverestimationFactor: 200,
			PercentDecreaseLimitsStep:         10,
			BlockSizeComputation:              &testscommon.BlockSizeComputationStub{},
			BlockTracker:                      &mock.BlockTrackerMock{},
		}
		one := &coreBlock.MiniBlockHeader{Hash: []byte("exact-01D"), TxCount: 1, SenderShardID: 0,
			ReceiverShardID: core.MetachainShardId, Type: coreBlock.TxBlock}
		gc, e := blockProcess.NewGasConsumption(args)
		require.NoError(t, e)
		idx, pending, e := gc.AddIncomingMiniBlocks([]data.MiniBlockHeaderHandler{one}, map[string][]data.TransactionHandler{string(one.Hash): {original}})
		require.NoError(t, e)
		require.Equal(t, 0, idx)
		require.Zero(t, pending)
		require.Equal(t, perTx, gc.TotalGasConsumedInSelfShard())
		two := *one
		two.Hash = []byte("two-exact-01D")
		two.TxCount = 2
		gc, e = blockProcess.NewGasConsumption(args)
		require.NoError(t, e)
		_, _, e = gc.AddIncomingMiniBlocks([]data.MiniBlockHeaderHandler{&two}, map[string][]data.TransactionHandler{string(two.Hash): {original, original}})
		require.ErrorIs(t, e, process.ErrMaxGasLimitPerMiniBlockIsReached)
	})
	require.True(t, observed)
}
