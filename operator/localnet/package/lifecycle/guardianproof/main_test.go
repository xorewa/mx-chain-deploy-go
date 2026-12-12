package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/multiversx/mx-chain-core-go/core"
	"github.com/multiversx/mx-chain-core-go/data/block"
	"github.com/multiversx/mx-chain-core-go/data/guardians"
	"github.com/multiversx/mx-chain-core-go/hashing/blake2b"
	"github.com/multiversx/mx-chain-go/process"
	"github.com/multiversx/mx-chain-go/state/accounts"
	"github.com/multiversx/mx-chain-go/state/dataTrieValue"
	"github.com/multiversx/mx-chain-go/trie"
	vmcommon "github.com/multiversx/mx-chain-vm-common-go"
)

func TestRootedGuardianReplacement(t *testing.T) {
	for _, version := range []core.TrieNodeVersion{core.NotSpecified, core.AutoBalanceEnabled} {
		t.Run(version.String(), func(t *testing.T) {
			request := proofFixture(t, version, true, false, 0)
			checkRequest(t, request, "")
			cases := []struct {
				name   string
				change func(*claim)
				want   string
			}{
				{"wrong execution root", func(c *claim) { c.RootHash = strings.Repeat("11", 32) }, "native carrier execution root or epoch differs"},
				{"invalid root encoding", func(c *claim) { c.RootHash = "no hash" }, "invalid native hash or address"},
				{"wrong carrier hash", func(c *claim) { c.Carrier.Hash = strings.Repeat("11", 32) }, "native carrier bytes do not match the canonical hash"},
				{"missing carrier", func(c *claim) { c.CarrierBytes = nil }, "native carrier bytes do not match the canonical hash"},
				{"wrong carrier shard", func(c *claim) { c.Shard++ }, "native carrier coordinate differs"},
				{"wrong execution nonce", func(c *claim) { c.Executed.Nonce-- }, "native carrier must bind exactly one execution result"},
				{"invalid execution hash", func(c *claim) { c.Executed.Hash = "no hash" }, "invalid native hash or address"},
				{"duplicate result", func(c *claim) { attachCarrier(t, c, true) }, "native carrier must bind exactly one execution result"},
				{"wrong account", func(c *claim) { c.Account = strings.Repeat("22", 32) }, "account proof: native proof does not match root and key"},
				{"invalid account encoding", func(c *claim) { c.Account = "no address" }, "invalid native hash or address"},
				{"wrong declared epoch", func(c *claim) { c.Executed.Epoch++ }, "native carrier execution root or epoch differs"},
				{"wrong activation epoch", func(c *claim) { *c = proofFixture(t, version, true, false, 1) }, "proved guardian identity, service or activation epoch differs"},
				{"wrong guardian", func(c *claim) { c.Guardian = strings.Repeat("22", 32) }, "proved guardian identity, service or activation epoch differs"},
				{"invalid guardian encoding", func(c *claim) { c.Guardian = "no address" }, "invalid native hash or address"},
				{"wrong service", func(c *claim) { c.Service += "-other" }, "proved guardian identity, service or activation epoch differs"},
				{"malformed key proof", func(c *claim) { c.Proof.Proofs.DataTrieProof = []string{"xyz"} }, "guardian data proof: invalid native proof node"},
				{"empty key proof", func(c *claim) { c.Proof.Proofs.DataTrieProof = nil }, "guardian data proof: native proof path size differs"},
				{"unclosed key proof", func(c *claim) { c.Proof.Proofs.DataTrieProof = []string{"02"} }, "guardian data proof: native proof has no terminal leaf"},
				{"trailing node", func(c *claim) { c.Proof.Proofs.DataTrieProof = append(c.Proof.Proofs.DataTrieProof, "01") }, "guardian data proof: native proof contains an early leaf"},
				{"another data root", func(c *claim) { c.Proof.DataTrieRootHash = strings.Repeat("33", 32) }, "proved guarded account or data root differs"},
				{"unproved readback bytes", func(c *claim) { c.Proof.Value += "00" }, "guardian readback value differs from proved value"},
				{"unguarded", func(c *claim) { *c = proofFixture(t, version, false, false, 0) }, "proved guarded account or data root differs"},
				{"pending second entry", func(c *claim) { *c = proofFixture(t, version, true, true, 0) }, "proved guardian roster must contain one canonical entry"},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					fresh := request
					tc.change(&fresh)
					checkRequest(t, fresh, tc.want)
				})
			}
		})
	}
}

func TestNativeHeaderVersionAndReceiptSizeRefusals(t *testing.T) {
	request := proofFixture(t, core.NotSpecified, true, false, 0)
	checkRequest(t, request, "")
	withoutV3Marker, err := (&block.HeaderV3{Nonce: request.Carrier.Nonce, Round: request.Carrier.Round,
		Epoch: request.Carrier.Epoch, ShardID: request.Shard}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	request.CarrierBytes = withoutV3Marker
	request.Carrier.Hash = hex.EncodeToString(blake2b.NewBlake2b().Compute(string(withoutV3Marker)))
	if err := verify(request); !errors.Is(err, process.ErrInvalidHeader) {
		t.Fatalf("got %v, want native invalid header", err)
	}
	if err := check(strings.NewReader(strings.Repeat(" ", maxInputBytes+1))); err == nil || err.Error() != "guardian proof exceeds input limit" {
		t.Fatalf("got %v, want receipt size refusal", err)
	}
	if err := check(strings.NewReader(`{"carrier":`)); err == nil || err.Error() != "unexpected end of JSON input" {
		t.Fatalf("got %v, want truncated receipt refusal", err)
	}
	readError := errors.New("receipt read unavailable")
	if err := check(iotest.ErrReader(readError)); !errors.Is(err, readError) {
		t.Fatalf("got %v, want %v", err, readError)
	}
}

func TestNativeGuardianProofRefusesRootedMalformedValues(t *testing.T) {
	request := proofFixture(t, core.NotSpecified, true, false, 0)
	checkRequest(t, request, "")
	address := bytes.Repeat([]byte{0xc1}, 32)
	wrongMetadata, err := (&dataTrieValue.TrieLeafData{Key: []byte("another key"), Address: address}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	const invalidProto = "unexpected EOF"
	for _, tc := range []struct {
		name    string
		version core.TrieNodeVersion
		value   []byte
		want    string
	}{
		{"legacy address and key", core.NotSpecified, []byte("missing native key and account"), "legacy guardian leaf binding differs"},
		{"balanced metadata encoding", core.AutoBalanceEnabled, []byte{0x80}, invalidProto},
		{"balanced metadata binding", core.AutoBalanceEnabled, wrongMetadata, "guardian leaf binding differs"},
		{"guardian roster encoding", core.NotSpecified, append(append([]byte{0x80}, guardianKey...), address...), invalidProto},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := request
			key := guardianKey
			if tc.version == core.AutoBalanceEnabled {
				key = blake2b.NewBlake2b().Compute(string(guardianKey))
			}
			leaf, dataRoot := rootedLeaf(t, key, tc.value, tc.version)
			mutated.Proof.Proofs.DataTrieProof = []string{leaf}
			mutated.Proof.DataTrieRootHash = hex.EncodeToString(dataRoot)
			mutated.Proof.Value = "80"
			attachAccount(t, &mutated, address, dataRoot, true)
			checkRequest(t, mutated, tc.want)
		})
	}
}

func checkRequest(t *testing.T, request claim, want string) {
	t.Helper()
	raw, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	err = check(bytes.NewReader(raw))
	if want == "" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func proofFixture(t *testing.T, version core.TrieNodeVersion, guarded, pending bool, activationOffset uint32) claim {
	t.Helper()
	address := bytes.Repeat([]byte{0xc1}, 32)
	replacement := bytes.Repeat([]byte{0xc2}, 32)
	const epoch = 5
	const service = "ordinary-replacement"
	roster := &guardians.Guardians{Slice: []*guardians.Guardian{{
		Address: replacement, ActivationEpoch: epoch + activationOffset, ServiceUID: []byte(service),
	}}}
	if pending {
		roster.Slice = append(roster.Slice, &guardians.Guardian{Address: address, ActivationEpoch: epoch + 1})
	}
	value, err := roster.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	dataKey := guardianKey
	dataValue := append(append(bytes.Clone(value), guardianKey...), address...)
	if version == core.AutoBalanceEnabled {
		dataKey = blake2b.NewBlake2b().Compute(string(guardianKey))
		dataValue, err = (&dataTrieValue.TrieLeafData{Value: value, Key: guardianKey, Address: address}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
	}
	keyProof, dataRoot := rootedLeaf(t, dataKey, dataValue, version)
	request := claim{Account: hex.EncodeToString(address),
		Guardian: hex.EncodeToString(replacement), Service: service,
		Executed: blockCoordinate{Hash: strings.Repeat("44", 32), Nonce: 50, Round: 80, Epoch: epoch},
		Carrier:  blockCoordinate{Nonce: 51, Round: 81, Epoch: epoch}}
	attachAccount(t, &request, address, dataRoot, guarded)
	request.Proof.Proofs.DataTrieProof = []string{keyProof}
	request.Proof.DataTrieRootHash = hex.EncodeToString(dataRoot)
	request.Proof.Value = hex.EncodeToString(value)
	return request
}

func attachAccount(t *testing.T, request *claim, address, dataRoot []byte, guarded bool) {
	t.Helper()
	account, err := (&accounts.UserAccountData{
		Address: address, RootHash: dataRoot, CodeMetadata: (&vmcommon.CodeMetadata{Guarded: guarded}).ToBytes(),
		Balance: big.NewInt(1), DeveloperReward: new(big.Int),
	}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	accountProof, root := rootedLeaf(t, address, account, core.NotSpecified)
	request.RootHash = hex.EncodeToString(root)
	request.Proof.Proofs.MainProof = []string{accountProof}
	attachCarrier(t, request, false)
}

func attachCarrier(t *testing.T, request *claim, duplicate bool) {
	t.Helper()
	executed, err := hex.DecodeString(request.Executed.Hash)
	if err != nil {
		t.Fatal(err)
	}
	root, err := hex.DecodeString(request.RootHash)
	if err != nil {
		t.Fatal(err)
	}
	result := &block.BaseExecutionResult{
		HeaderHash: executed, RootHash: root, HeaderNonce: request.Executed.Nonce,
		HeaderRound: request.Executed.Round, HeaderEpoch: request.Executed.Epoch,
	}
	execution := &block.ExecutionResult{BaseExecutionResult: result}
	carrier := &block.HeaderV3{
		Nonce: request.Carrier.Nonce, Round: request.Carrier.Round, Epoch: request.Carrier.Epoch,
		ShardID: request.Shard, LastExecutionResult: &block.ExecutionResultInfo{ExecutionResult: result},
		ExecutionResults: []*block.ExecutionResult{execution},
	}
	if duplicate {
		carrier.ExecutionResults = append(carrier.ExecutionResults, execution)
	}
	raw, err := carrier.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	request.Carrier.Hash = hex.EncodeToString(blake2b.NewBlake2b().Compute(string(raw)))
	request.CarrierBytes = raw
}

func rootedLeaf(t *testing.T, key, value []byte, version core.TrieNodeVersion) (string, []byte) {
	t.Helper()
	path := make([]byte, 0, 2*len(key)+1)
	for i := len(key) - 1; i >= 0; i-- {
		path = append(path, key[i]&15, key[i]>>4)
	}
	path = append(path, 16)
	encoded, err := (&trie.CollapsedLn{Key: path, Value: value, Version: uint32(version)}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	encoded = append(encoded, leafNodeTag)
	return hex.EncodeToString(encoded), blake2b.NewBlake2b().Compute(string(encoded))
}
