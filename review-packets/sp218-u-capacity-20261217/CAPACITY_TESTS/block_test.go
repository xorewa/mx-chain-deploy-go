package block_test

import (
	"os"
	"strconv"
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	coreBlock "github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/block"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/pelletier/go-toml"
	"github.com/stretchr/testify/require"
)

// Exercises Round 52's incoming block selection at the selected epoch-2
// geometry.  The 6218-byte data is the measured U 01D original shape; native
// execution of those bytes is covered separately by the factory mirror.
func TestQualX56SP218Epoch2HeavyIncomingMiniBlock(t *testing.T) {
	raw, err := os.ReadFile("../../cmd/node/config/economics.toml")
	require.NoError(t, err)
	var cfg struct {
		FeeSettings struct {
			GasLimitSettings []struct {
				EnableEpoch                 uint32
				MaxGasLimitPerBlock         string
				MaxGasLimitPerMiniBlock     string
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
		MaxGasLimitPerMiniBlock     string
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

	args := getMockArgsGasConsumption()
	args.ShardCoordinator = &mock.ShardCoordinatorStub{SelfIdCalled: func() uint32 { return core.MetachainShardId }}
	args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{
		MaxGasLimitPerBlockCalled:                      func(shardID uint32) uint64 { return metaBlock },
		MaxGasLimitPerMiniBlockCalled:                  func(shardID uint32) uint64 { return metaMini },
		MaxGasLimitPerTxCalled:                         func() uint64 { return perTx },
		MaxGasLimitPerBlockForSafeCrossShardCalled:     func() uint64 { return shardBlock },
		MaxGasLimitPerMiniBlockForSafeCrossShardCalled: func() uint64 { return metaMini },
	}
	one := &transaction.Transaction{GasLimit: perTx, Data: make([]byte, 6218)}
	mb := &coreBlock.MiniBlockHeader{Hash: []byte("01D-one"), TxCount: 1, SenderShardID: 0, ReceiverShardID: core.MetachainShardId, Type: coreBlock.TxBlock}
	gc, err := block.NewGasConsumption(args)
	require.NoError(t, err)
	idx, pending, err := gc.AddIncomingMiniBlocks([]data.MiniBlockHeaderHandler{mb}, map[string][]data.TransactionHandler{string(mb.Hash): {one}})
	require.NoError(t, err)
	require.Equal(t, 0, idx)
	require.Zero(t, pending)
	require.Equal(t, perTx, gc.TotalGasConsumedInSelfShard())

	twoMB := &coreBlock.MiniBlockHeader{Hash: []byte("01D-two"), TxCount: 2, SenderShardID: 0, ReceiverShardID: core.MetachainShardId, Type: coreBlock.TxBlock}
	gc, err = block.NewGasConsumption(args)
	require.NoError(t, err)
	idx, pending, err = gc.AddIncomingMiniBlocks([]data.MiniBlockHeaderHandler{twoMB}, map[string][]data.TransactionHandler{string(twoMB.Hash): {one, one}})
	require.ErrorIs(t, err, process.ErrMaxGasLimitPerMiniBlockIsReached)
	require.Equal(t, -1, idx)
	require.Zero(t, pending)

	tooHigh := &transaction.Transaction{GasLimit: perTx + 1, Data: make([]byte, 6218)}
	gc, err = block.NewGasConsumption(args)
	require.NoError(t, err)
	_, _, err = gc.AddIncomingMiniBlocks([]data.MiniBlockHeaderHandler{mb}, map[string][]data.TransactionHandler{string(mb.Hash): {tooHigh}})
	require.ErrorIs(t, err, process.ErrMaxGasLimitPerTransactionIsReached)
}
