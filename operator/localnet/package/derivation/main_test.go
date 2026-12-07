package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadProfile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "profile.json")
	if _, err := readProfile(p); err == nil {
		t.Fatal("missing profile accepted")
	}
	for _, body := range []string{"{", "{}",
		`{"initial_programme_limits":{"Files":2,"FileBytes":4096,"AggregateBytes":8192,"RecordBytes":4096,"FieldBytes":2048,"RoleBytes":64,"Members":5,"Records":128,"RetainedBytes":131072,"NewRecordsPerEpoch":128,"AdmissionRole":"cmVmZGVtby1hZG1pc3Npb24=","IndependentRole":"cmVmZGVtby1pbmRlcGVuZGVudA=="},"action_classes":[]}`} {
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readProfile(p); err == nil {
			t.Fatal("malformed or incomplete profile accepted")
		}
	}
	body := `{"initial_programme_limits":{"Files":2,"FileBytes":4096,"AggregateBytes":8192,"RecordBytes":4096,"FieldBytes":2048,"RoleBytes":64,"Members":5,"Records":128,"RetainedBytes":131072,"NewRecordsPerEpoch":128,"AdmissionRole":[114,101,102,100,101,109,111,45,97,100,109,105,115,115,105,111,110],"IndependentRole":[114,101,102,100,101,109,111,45,105,110,100,101,112,101,110,100,101,110,116]},"action_classes":[{"Name":"RETIRE_PROGRAM","SubjectKind":1,"TokenAffecting":true}]}`
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := readProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err := readProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	if a.Limits.Members != 5 || a.ActionClasses[0] != b.ActionClasses[0] {
		t.Fatal("profile selection differs")
	}
}
