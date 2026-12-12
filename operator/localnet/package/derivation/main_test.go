package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestReadProfile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "profile.json")
	var emptyDigest [sha256.Size]byte
	if _, err := readProfile(p, emptyDigest); err == nil {
		t.Fatal("missing profile accepted")
	}
	for _, body := range []string{"{", "{}",
		`{"initial_programme_limits":{"Files":2,"FileBytes":4096,"AggregateBytes":8192,"RecordBytes":4096,"FieldBytes":2048,"RoleBytes":64,"Members":5,"Records":128,"RetainedBytes":131072,"NewRecordsPerEpoch":128,"AdmissionRole":"cmVmZGVtby1hZG1pc3Npb24=","IndependentRole":"cmVmZGVtby1pbmRlcGVuZGVudA=="},"action_classes":[]}`} {
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readProfile(p, emptyDigest); err == nil {
			t.Fatal("malformed or incomplete profile accepted")
		}
	}
	programme := writeProgrammeProfile(t, dir, true)
	pin := sha256.Sum256(programme)
	a, err := readProfile(p, pin)
	if err != nil {
		t.Fatal(err)
	}
	b, err := readProfile(p, pin)
	if err != nil {
		t.Fatal(err)
	}
	if a.Limits.Members != 5 || a.ActionClasses[0] != b.ActionClasses[0] {
		t.Fatal("profile selection differs")
	}
}

const validProfile = `{"initial_programme_limits":{"Files":2,"FileBytes":4096,"AggregateBytes":8192,"RecordBytes":4096,"FieldBytes":2048,"RoleBytes":64,"Members":5,"Records":128,"RetainedBytes":131072,"NewRecordsPerEpoch":128,"AdmissionRole":[114,101,102,100,101,109,111,45,97,100,109,105,115,115,105,111,110],"IndependentRole":[114,101,102,100,101,109,111,45,105,110,100,101,112,101,110,100,101,110,116]},"action_classes":[{"Name":"RETIRE_PROGRAM","SubjectKind":1,"TokenAffecting":true}]}`

// Public labelled fixture from the pinned native loader qualification.
const publicG6 = "0a2d445257412f494e495449414c5f50524f4752414d4d455f4150504f494e544d454e542f63616e646964617465310a2001010101010101010101010101010101010101010101010101010101010101010a0770726f6772616d0add020a25445257412f415554484f524954595f5345545f56455253494f4e2f63616e646964617465310a2041414141414141414141414141414141414141414141414141414141414141410a0800000000000000000a0e454432353531395f4d5f4f465f4e0a0800000000000000030aaa010a208a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c0a208139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b3940a20ed4928c628d1c2c6eae90338905995612959273a5c63f93636c14614ac8737d10a20ca93ac1705187071d67b83c7ff0efe8108e8ec4530575d7726879333dbdabe7c0a206e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf10a3d0a1061646d697373696f6e006f70617175650a2001010101010101010101010101010101010101010101010101010101010101010a0770726f6772616d0a000a000ada020a25445257412f415554484f524954595f5345545f56455253494f4e2f63616e646964617465310a2042424242424242424242424242424242424242424242424242424242424242420a0800000000000000010a0e454432353531395f4d5f4f465f4e0a0800000000000000030aaa010a20d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c97787370a20204040e364c10f2bec9c1fe500a1cd4c247c89d650a01ed7e82caba867877c210a2066cd608b928b88e50e0efeaa33faf1c43cefe07294b0b87e9fe0aba6a3cf76330a2020828bf5c5bdcacb684863336c202fb5599da48be5596615742170705beca9f70a20d54207da194977dcf46adbfec2bc2e75b52d5a8a42184fedfdc00024f0e3e8da0a3a0a0d696e646570656e64656e74c3a90a2001010101010101010101010101010101010101010101010101010101010101010a0770726f6772616d0a000a000a20abababababababababababababababababababababababababababababababab"

func writeProgrammeProfile(t *testing.T, dir string, declare bool) []byte {
	t.Helper()
	programme, err := hex.DecodeString(publicG6)
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err = json.Unmarshal([]byte(validProfile), &profile); err != nil {
		t.Fatal(err)
	}
	if declare {
		profile["initial_programme_g6_sha256"] = fmt.Sprintf("%x", sha256.Sum256(programme))
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "profile.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	return programme
}

func TestMainRefusesG6MismatchBeforeNativeConfig(t *testing.T) {
	dir := t.TempDir()
	programme := writeProgrammeProfile(t, dir, true)
	if err := os.WriteFile(filepath.Join(dir, "initial-programme.bin"), append(programme, 0), 0600); err != nil {
		t.Fatal(err)
	}
	args := os.Args
	os.Args = []string{"derive-genesis", dir, filepath.Join(dir, "state")}
	defer func() { os.Args = args }()
	defer func() {
		if got := fmt.Sprint(recover()); got != "profile G6 digest differs" {
			t.Errorf("derivation refusal = %q, want profile G6 digest differs", got)
		}
	}()
	main()
}

func TestReadProfileBindsG6(t *testing.T) {
	dir := t.TempDir()
	programme := writeProgrammeProfile(t, dir, true)
	path := filepath.Join(dir, "profile.json")
	selected, err := readProfile(path, sha256.Sum256(programme))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if selected.digest != sha256.Sum256(raw) {
		t.Fatal("selected profile digest differs")
	}
	if _, err = readProfile(path, sha256.Sum256(append(programme, 0))); fmt.Sprint(err) != "profile G6 digest differs" {
		t.Fatalf("changed G6 refusal = %v", err)
	}
	writeProgrammeProfile(t, dir, false)
	if _, err = readProfile(path, sha256.Sum256(programme)); fmt.Sprint(err) != "profile G6 digest differs" {
		t.Fatalf("missing G6 digest refusal = %v", err)
	}
}
