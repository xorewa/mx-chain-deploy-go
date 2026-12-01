package plugins

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"

	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-core-go/marshal"
	"github.com/multiversx/mx-chain-crypto-go/signing"
	"github.com/multiversx/mx-chain-crypto-go/signing/ed25519"
	deployCore "github.com/multiversx/mx-chain-deploy-go/core"
	"github.com/multiversx/mx-chain-go/common/factory"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/multiversx/mx-chain-go/genesis"
	mxData "github.com/multiversx/mx-chain-go/genesis/data"
	"github.com/multiversx/mx-chain-go/genesis/parsing"
)

// Test the actual public DTO output writer and consuming native parser without
// starting generation, producing keys, opening state or launching a node.
func TestQualSP213PublicGenesisProducerRoundTrip(t *testing.T) {
	conv, err := factory.NewPubkeyConverter(config.PubkeyConfig{Length: 32, Type: "bech32", Hrp: "erd"})
	if err != nil {
		t.Fatal(err)
	}
	// Public deterministic address bytes, not generated or loaded key material.
	addresses := make([]string, 2)
	for i := range addresses {
		addresses[i], err = conv.Encode(bytes.Repeat([]byte{byte(i + 1)}, 32))
		if err != nil {
			t.Fatal(err)
		}
	}
	large, ok := new(big.Int).SetString("9007199254740993", 10)
	if !ok {
		t.Fatal("decimal fixture")
	}
	accounts := []mxData.InitialAccount{
		{Address: addresses[0], Supply: new(big.Int).Set(large), Balance: new(big.Int).Set(large), StakingValue: big.NewInt(0), Delegation: &mxData.DelegationData{Value: big.NewInt(0)}},
		{Address: addresses[1], Supply: big.NewInt(17), Balance: big.NewInt(16), StakingValue: big.NewInt(1), Delegation: &mxData.DelegationData{Value: big.NewInt(0)}},
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "genesis.json")
	h, err := deployCore.NewFileHandler(directory, "genesis.json")
	if err != nil {
		t.Fatal(err)
	}
	oh := &outputHandler{genesisHandler: h}
	err = oh.writeGenesisFile(accounts)
	h.Close()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var wire []struct {
		Address, Supply, Balance, StakingValue string
		Delegation                             struct{ Value string }
	}
	if err = json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if len(wire) != 2 || wire[0].Address != addresses[0] || wire[0].Supply != "9007199254740993" || wire[0].Balance != "9007199254740993" || wire[0].StakingValue != "0" || wire[0].Delegation.Value != "0" || wire[1].Address != addresses[1] || wire[1].Supply != "17" || wire[1].Balance != "16" || wire[1].StakingValue != "1" || wire[1].Delegation.Value != "0" {
		t.Fatal("public wire values or ordering differ")
	}
	total := new(big.Int).Add(large, big.NewInt(17))
	parser, err := parsing.NewAccountsParser(genesis.AccountsParserArgs{GenesisFilePath: path, EntireSupply: total, MinterAddress: addresses[0], PubkeyConverter: conv, KeyGenerator: signing.NewKeyGenerator(ed25519.NewEd25519()), Hasher: blake2b.NewBlake2b(), Marshalizer: &marshal.GogoProtoMarshalizer{}})
	if err != nil {
		t.Fatal(err)
	}
	actual := parser.InitialAccounts()
	if len(actual) != len(accounts) {
		t.Fatal("native account count differs")
	}
	for i, got := range actual {
		want := accounts[i]
		if got.GetAddress() != want.Address || got.GetSupply().Cmp(want.Supply) != 0 || got.GetBalanceValue().Cmp(want.Balance) != 0 || got.GetStakingValue().Cmp(want.StakingValue) != 0 || got.GetDelegationHandler().GetValue().Sign() != 0 {
			t.Fatal("native public account values differ")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(raw, after) {
		t.Fatal("native public parser changed producer file")
	}
}
