// Synthetic OP01 transaction signing, only in the sealed F5 material directory.
// The caller passes SDK signable bytes as hex on stdin; no private bytes leave.
package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
)

var selected = [2]string{
	"12eff44d4da30629b00b85d8cc5f3617412ba3cdfd520402dd25d8ed4e400575",
	"aecd002b95ecd650653321fd24ccfc638f1d7f0e3681b2752d4fbe4a87aee273",
}

func fail() { os.Exit(1) }

func main() {
	if len(os.Args) != 3 {
		fail()
	}
	index, err := strconv.Atoi(os.Args[1])
	if err != nil || index < 0 || index > 1 || os.Args[2] != selected[index] {
		fail()
	}
	input, err := io.ReadAll(io.LimitReader(os.Stdin, 32769))
	if err != nil || len(input) == 0 || len(input) > 32768 {
		fail()
	}
	preimage, err := hex.DecodeString(strings.TrimSpace(string(input)))
	if err != nil || len(preimage) == 0 || len(preimage) > 16384 {
		fail()
	}
	publicBytes, err := os.ReadFile("programme2-public-manifest.json")
	if err != nil {
		fail()
	}
	var public struct {
		Accounts []struct {
			PublicKey string `json:"public_key_hex"`
		} `json:"accounts"`
	}
	if json.Unmarshal(publicBytes, &public) != nil || len(public.Accounts) != 4 || public.Accounts[index].PublicKey != selected[index] {
		fail()
	}
	secretBytes, err := os.ReadFile("programme2-private-material.json")
	if err != nil {
		fail()
	}
	defer clear(secretBytes)
	var secret struct {
		Accounts []ed25519.PrivateKey `json:"Accounts"`
	}
	if json.Unmarshal(secretBytes, &secret) != nil || len(secret.Accounts) != 4 || len(secret.Accounts[index]) != ed25519.PrivateKeySize {
		fail()
	}
	defer clear(secret.Accounts[index])
	pub := secret.Accounts[index].Public().(ed25519.PublicKey)
	if hex.EncodeToString(pub) != selected[index] {
		fail()
	}
	signature := ed25519.Sign(secret.Accounts[index], preimage)
	if !ed25519.Verify(pub, preimage, signature) {
		fail()
	}
	fmt.Println(hex.EncodeToString(signature))
}
