package main

import (
	"bytes"
	"errors"

	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/process"
)

type blockCoordinate struct {
	Hash  string `json:"hash"`
	Nonce uint64 `json:"nonce"`
	Round uint64 `json:"round"`
	Epoch uint32 `json:"epoch"`
}

// The offline receipt already identifies the final same-shard carrier. Bind
// its stored bytes to that hash before using a root from its execution result.
func verifyCarrier(c claim, root []byte) error {
	carrierHash, err := hashBytes(c.Carrier.Hash)
	if err != nil || !bytes.Equal(carrierHash, blake2b.NewBlake2b().Compute(string(c.CarrierBytes))) {
		return errors.New("native carrier bytes do not match the canonical hash")
	}
	decoded, err := process.UnmarshalShardHeaderV3(&marshal.GogoProtoMarshalizer{}, c.CarrierBytes)
	if err != nil {
		return err
	}
	carrier, ok := decoded.(*block.HeaderV3)
	if !ok || carrier.GetShardID() != c.Shard || carrier.GetNonce() != c.Carrier.Nonce ||
		carrier.GetRound() != c.Carrier.Round || carrier.GetEpoch() != c.Carrier.Epoch ||
		c.Carrier.Nonce <= c.Executed.Nonce || c.Carrier.Round <= c.Executed.Round {
		return errors.New("native carrier coordinate differs")
	}
	executedHash, err := hashBytes(c.Executed.Hash)
	if err != nil {
		return err
	}
	matches := 0
	for _, result := range carrier.GetExecutionResults() {
		if result == nil {
			return errors.New("native carrier has an empty execution result")
		}
		base := result.GetBaseExecutionResult()
		if base == nil {
			return errors.New("native carrier has an empty base execution result")
		}
		if !bytes.Equal(base.GetHeaderHash(), executedHash) || base.GetHeaderNonce() != c.Executed.Nonce {
			continue
		}
		matches++
		if base.GetHeaderRound() != c.Executed.Round || base.GetHeaderEpoch() != c.Executed.Epoch ||
			!bytes.Equal(base.GetRootHash(), root) {
			return errors.New("native carrier execution root or epoch differs")
		}
	}
	if matches != 1 {
		return errors.New("native carrier must bind exactly one execution result")
	}
	return nil
}
