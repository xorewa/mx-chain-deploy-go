// guardianproof checks retained ordinary SetGuardian state without a node or network.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/guardians"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/dataTrieValue"
	"github.com/multiversx/mx-chain-go/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

const (
	// A 32-byte native path has 64 nibbles plus the terminal nibble.
	maxPathNodes  = 66
	maxInputBytes = 512 * 1024
	leafNodeTag   = 1 // trie/patriciaMerkleTrie.go:28–32
)

var guardianKey = []byte(core.ProtectedKeyPrefix + core.GuardiansKeyIdentifier)

type nativeProof struct {
	Proofs struct {
		MainProof     []string `json:"mainProof"`
		DataTrieProof []string `json:"dataTrieProof"`
	} `json:"proofs"`
	Value            string `json:"value"`
	DataTrieRootHash string `json:"dataTrieRootHash"`
}

type claim struct {
	RootHash     string          `json:"rootHash"`
	Account      string          `json:"account"`
	Guardian     string          `json:"guardian"`
	Shard        uint32          `json:"shard"`
	Executed     blockCoordinate `json:"executed"`
	Carrier      blockCoordinate `json:"carrier"`
	CarrierBytes []byte          `json:"carrierBytes"`
	Service      string          `json:"service"`
	Proof        nativeProof     `json:"proof"`
}

type verifier interface {
	VerifyProof(rootHash, key []byte, proof [][]byte) (bool, error)
}

func hashBytes(value string) ([]byte, error) {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return nil, errors.New("invalid native hash or address")
	}
	return decoded, nil
}

func verifiedLeaf(v verifier, root, key []byte, encoded []string) (*trie.CollapsedLn, error) {
	if len(encoded) == 0 || len(encoded) > maxPathNodes {
		return nil, errors.New("native proof path size differs")
	}
	path := make([][]byte, len(encoded))
	for i, node := range encoded {
		decoded, err := hex.DecodeString(node)
		if err != nil || len(decoded) == 0 {
			return nil, errors.New("invalid native proof node")
		}
		if i < len(encoded)-1 && decoded[len(decoded)-1] == leafNodeTag {
			return nil, errors.New("native proof contains an early leaf")
		}
		path[i] = decoded
	}
	last := path[len(path)-1]
	if last[len(last)-1] != leafNodeTag {
		return nil, errors.New("native proof has no terminal leaf")
	}
	ok, err := v.VerifyProof(root, key, path)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("native proof does not match root and key")
	}
	leaf := new(trie.CollapsedLn)
	if err := leaf.Unmarshal(last[:len(last)-1]); err != nil {
		return nil, err
	}
	return leaf, nil
}

func guardianValue(leaf *trie.CollapsedLn, account []byte) ([]byte, error) {
	switch leaf.Version {
	case uint32(core.NotSpecified):
		suffix := append(bytes.Clone(guardianKey), account...)
		value, ok := bytes.CutSuffix(leaf.Value, suffix)
		if !ok {
			return nil, errors.New("legacy guardian leaf binding differs")
		}
		return value, nil
	case uint32(core.AutoBalanceEnabled):
		metadata := new(dataTrieValue.TrieLeafData)
		if err := metadata.Unmarshal(leaf.Value); err != nil {
			return nil, err
		}
		if !bytes.Equal(metadata.Key, guardianKey) || !bytes.Equal(metadata.Address, account) {
			return nil, errors.New("guardian leaf binding differs")
		}
		return metadata.Value, nil
	default:
		return nil, errors.New("unknown guardian leaf version")
	}
}

func verify(c claim) error {
	root, err := hashBytes(c.RootHash)
	if err != nil {
		return err
	}
	if err := verifyCarrier(c, root); err != nil {
		return err
	}
	address, err := hashBytes(c.Account)
	if err != nil {
		return err
	}
	guardian, err := hashBytes(c.Guardian)
	if err != nil {
		return err
	}
	v, err := trie.NewMerkleProofVerifier(&marshal.GogoProtoMarshalizer{}, blake2b.NewBlake2b())
	if err != nil {
		return err
	}
	mainLeaf, err := verifiedLeaf(v, root, address, c.Proof.Proofs.MainProof)
	if err != nil {
		return fmt.Errorf("account proof: %w", err)
	}
	account := new(accounts.UserAccountData)
	if err := account.Unmarshal(mainLeaf.Value); err != nil {
		return err
	}
	accountBytes, err := account.Marshal()
	if err != nil {
		return err
	}
	if !bytes.Equal(accountBytes, mainLeaf.Value) ||
		!bytes.Equal(account.Address, address) || len(account.RootHash) != 32 ||
		hex.EncodeToString(account.RootHash) != c.Proof.DataTrieRootHash ||
		!vmcommon.CodeMetadataFromBytes(account.CodeMetadata).Guarded {
		return errors.New("proved guarded account or data root differs")
	}
	dataLeaf, err := verifiedLeaf(v, account.RootHash, guardianKey, c.Proof.Proofs.DataTrieProof)
	if err != nil {
		return fmt.Errorf("guardian data proof: %w", err)
	}
	value, err := guardianValue(dataLeaf, address)
	if err != nil {
		return err
	}
	if hex.EncodeToString(value) != c.Proof.Value {
		return errors.New("guardian readback value differs from proved value")
	}
	roster := new(guardians.Guardians)
	if err := roster.Unmarshal(value); err != nil {
		return err
	}
	canonical, err := roster.Marshal()
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, value) || len(roster.Slice) != 1 || roster.Slice[0] == nil {
		return errors.New("proved guardian roster must contain one canonical entry")
	}
	entry := roster.Slice[0]
	if !bytes.Equal(entry.Address, guardian) || entry.ActivationEpoch != c.Executed.Epoch ||
		c.Service == "" || !bytes.Equal(entry.ServiceUID, []byte(c.Service)) {
		return errors.New("proved guardian identity, service or activation epoch differs")
	}
	return nil
}

func check(in io.Reader) error {
	raw, err := io.ReadAll(io.LimitReader(in, maxInputBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxInputBytes {
		return errors.New("guardian proof exceeds input limit")
	}
	var c claim
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}
	return verify(c)
}

func main() {
	if err := check(os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
