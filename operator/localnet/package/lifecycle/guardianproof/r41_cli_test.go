package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/multiversx/mx-chain-core-go/core"
)

func TestGuardianProofExecutable(t *testing.T) {
	executable := filepath.Join(t.TempDir(), "sp218-guardian-proof")
	// Build the same command package installed by build-ordinary-runner.sh.
	build := exec.CommandContext(t.Context(), "go", "build", "-p=1", "-o", executable, ".")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guardian proof command: %v\n%s", err, output)
	}

	request := proofFixture(t, core.NotSpecified, true, false, 0)
	valid, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	request.RootHash = strings.Repeat("11", 32)
	wrongRoot, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}

	const inputLimit = 512 * 1024
	// The valid JSON stays intact at both sizes, so truncation cannot pass
	// the oversized case or masquerade as a JSON syntax refusal.
	atLimit := string(valid) + strings.Repeat(" ", inputLimit-len(valid))
	for _, tc := range []struct {
		name     string
		input    string
		exitCode int
		stderr   string
	}{
		{"valid rooted claim", string(valid), 0, ""},
		{"valid at input limit", atLimit, 0, ""},
		{"wrong execution root", string(wrongRoot), 1, "native carrier execution root or epoch differs\n"},
		{"malformed JSON", `{"carrier":`, 1, "unexpected end of JSON input\n"},
		{"one byte over input limit", atLimit + " ", 1, "guardian proof exceeds input limit\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Match the timeout and stdin-only invocation of the package reader.
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, executable)
			command.Stdin = strings.NewReader(tc.input)
			var stderr bytes.Buffer
			command.Stderr = &stderr
			stdout, err := command.Output()
			if command.ProcessState == nil || ctx.Err() != nil {
				t.Fatalf("guardian proof command did not complete: %v", err)
			}
			if actual := command.ProcessState.ExitCode(); actual != tc.exitCode || (tc.exitCode == 0) != (err == nil) {
				t.Errorf("exit = %d (%v), want %d", actual, err, tc.exitCode)
			}
			if len(stdout) != 0 || stderr.String() != tc.stderr {
				t.Errorf("stdout = %q, stderr = %q, want empty stdout and stderr %q", stdout, stderr.String(), tc.stderr)
			}
		})
	}
}
