package preprocess

import (
	"testing"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/transaction"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/process/mock"
	"github.com/multiversx/mx-chain-go/testscommon/economicsmocks"
	"github.com/multiversx/mx-chain-go/testscommon/enableEpochsHandlerMock"
	"github.com/stretchr/testify/require"
)

// The Round 52 cross-shard builder must separate two 600M-limit U 01D
// originals; the epoch-2 safe cross-shard miniblock limit is 250M.
func TestQualX56SP218Epoch2HeavySplit(t *testing.T) {
	args := createDefaultTransactionsProcessorArgs()
	enable := enableEpochsHandlerMock.NewEnableEpochsHandlerStub()
	enable.AddActiveFlags(common.OptimizeGasUsedInCrossMiniBlocksFlag)
	args.EnableEpochsHandler = enable
	args.EconomicsFee = &economicsmocks.EconomicsHandlerMock{
		MaxGasLimitPerMiniBlockForSafeCrossShardCalled: func() uint64 { return 250_000_000 },
		MaxGasLimitPerTxCalled:                         func() uint64 { return 600_000_000 },
	}
	args.GasHandler = &mock.GasHandlerMock{
		ComputeGasProvidedByTxCalled: func(sender, receiver uint32, tx data.TransactionHandler) (uint64, uint64, error) {
			require.Equal(t, uint32(0), sender)
			require.Equal(t, core.MetachainShardId, receiver)
			return tx.GetGasLimit(), tx.GetGasLimit(), nil
		},
	}
	preprocessor, err := NewTransactionPreprocessor(args)
	require.NoError(t, err)
	tx0 := &transaction.Transaction{Nonce: 0, GasLimit: 600_000_000, Data: make([]byte, 6218)}
	tx1 := &transaction.Transaction{Nonce: 1, GasLimit: 600_000_000, Data: make([]byte, 6218)}
	current := preprocessor.txsForCurrBlock.(*txsForBlock)
	current.txHashAndInfo["01D-0"] = &process.TxInfo{Tx: tx0}
	current.txHashAndInfo["01D-1"] = &process.TxInfo{Tx: tx1}
	original := &block.MiniBlock{SenderShardID: 0, ReceiverShardID: core.MetachainShardId,
		Type: block.TxBlock, TxHashes: [][]byte{[]byte("01D-0"), []byte("01D-1")}}
	split := preprocessor.splitMiniBlocksBasedOnMaxGasLimitIfNeeded([]*block.MiniBlock{original})
	require.Len(t, split, 2)
	require.Equal(t, [][]byte{[]byte("01D-0")}, split[0].TxHashes)
	require.Equal(t, [][]byte{[]byte("01D-1")}, split[1].TxHashes)
	for _, mb := range split {
		require.Equal(t, uint32(0), mb.SenderShardID)
		require.Equal(t, core.MetachainShardId, mb.ReceiverShardID)
	}
}
