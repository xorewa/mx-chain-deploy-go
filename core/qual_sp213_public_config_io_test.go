package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualSP213OrdinaryConfigJSONRoundTrip(t *testing.T) {
	type displayConfig struct {
		Title  string   `json:"title"`
		Labels []string `json:"labels"`
		Count  int      `json:"count"`
	}

	want := displayConfig{Title: "ordinary fixture", Labels: []string{"alpha", "beta"}, Count: 2}
	wantJSON := "{\n  \"title\": \"ordinary fixture\",\n  \"labels\": [\n    \"alpha\",\n    \"beta\"\n  ],\n  \"count\": 2\n}"

	for _, tc := range []struct {
		name  string
		prior string
	}{
		{name: "new"},
		{name: "replace", prior: strings.Repeat("old fixture data", 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			const filename = "display.json"
			path := filepath.Join(dir, filename)
			if tc.prior != "" {
				require.NoError(t, os.WriteFile(path, []byte(tc.prior), 0600))
			}

			handler, err := NewFileHandler(dir, filename)
			require.NoError(t, err)
			err = handler.WriteObjectInFile(want)
			handler.Close()
			require.NoError(t, err)

			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, wantJSON, string(got))
			var decoded displayConfig
			require.NoError(t, json.Unmarshal(got, &decoded))
			require.Equal(t, want, decoded)
		})
	}
}
