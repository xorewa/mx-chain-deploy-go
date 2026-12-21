package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const fixtureGas1 = "node/config/gasSchedules/gasScheduleV1.toml"
const fixtureGas2 = "node/config/gasSchedules/gasScheduleV2.toml"

// Fixed ordinary member/reader expectation from cmd/node readConfigs and
// cmd/seednode and cmd/proxy. Do not derive this oracle from the reader table under test.
func publicReceiptOrdinaryExpected() map[string]string {
	return map[string]string{
		"node/config/api.toml":                        "common.LoadApiConfig",
		"node/config/config_observer.toml":            "common.LoadMainConfig",
		"node/config/config_validator.toml":           "common.LoadMainConfig",
		"node/config/economics.toml":                  "common.LoadEconomicsConfig",
		"node/config/enableEpochs.toml":               "common.LoadEpochConfig",
		"node/config/enableRounds.toml":               "common.LoadRoundConfig",
		"node/config/external.toml":                   "common.LoadExternalConfig",
		"node/config/fullArchiveP2P.toml":             "common.LoadP2PConfig",
		"node/config/p2p.toml":                        "common.LoadP2PConfig",
		"node/config/prefs.toml":                      "common.LoadPreferencesConfig",
		"node/config/ratings.toml":                    "common.LoadRatingsConfig",
		"node/config/systemSmartContractsConfig.toml": "common.LoadSystemSmartContractsConfig",
		"seednode/config/config.toml":                 "seednode/configreader.LoadMainConfig",
		"proxy/config/config.toml":                    "proxy/config.LoadMainConfig",
		"seednode/config/p2p.toml":                    "common.LoadP2PConfig",
	}
}

func publicReceiptFixture(t *testing.T) (string, string, *publicLoaderManifest) {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "package")
	manifestFile := filepath.Join(base, "manifest.json")
	m := &publicLoaderManifest{PackageRoot: root, Members: map[string]publicLoaderMember{}}
	// Synthetic source/digest placeholders identify only this unit fixture, never a candidate.
	m.NativeIdentity.SHA256 = strings.Repeat("1", 64)
	m.Node.Commit = strings.Repeat("2", 40)
	m.Node.Tree = strings.Repeat("3", 40)
	m.FrozenOperator.DeployCommit = strings.Repeat("4", 40)
	m.GasSchedule.ActiveFile = filepath.Join(root, filepath.FromSlash(fixtureGas2))
	fixtures := map[string]string{
		publicFilegenMember:           "unit-test stand-in, not an executable",
		publicP2PMember:               "[Node]\nPort = \"12345\"\n",
		fixtureGas1:                   "[BaseOperationCost]\nStorePerByte = 1\n",
		fixtureGas2:                   "[BaseOperationCost]\nStorePerByte = 2\n",
		"seednode/config/config.toml": "[Marshalizer]\nType = \"gogo protobuf\"\n[Logs]\nLogFileLifeSpanInSec = 86400\nLogFileLifeSpanInMB = 1024\n",
		"proxy/config/config.toml":    "[GeneralSettings]\nServerPort = 7950\nRequestTimeoutSec = 80\n[[Observers]]\nShardId = 0\nAddress = \"http://127.0.0.1:10000\"\n",
	}
	for name := range publicReceiptOrdinaryExpected() {
		if _, supplied := fixtures[name]; !supplied {
			fixtures[name] = "# minimal ordinary TOML fixture\n"
		}
	}
	for name, contents := range fixtures {
		publicReceiptWriteMember(t, m, name, contents)
	}
	return manifestFile, filepath.Join(root, publicFilegenMember), m
}

func publicReceiptWriteMember(t *testing.T, m *publicLoaderManifest, name, content string) {
	t.Helper()
	p := filepath.Join(m.PackageRoot, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	raw := []byte(content)
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	m.Members[name] = publicLoaderMember{SHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), Bytes: int64(len(raw))}
}

func publicReceiptWriteManifest(t *testing.T, path string, m *publicLoaderManifest) string {
	t.Helper()
	m.MemberCount = len(m.Members)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture uses absolute paths for its local writes. The public
	// manifest is the package-relative projection that production seals.
	raw = []byte(strings.ReplaceAll(string(raw), m.PackageRoot, "package"))
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", sha256.Sum256(raw))
}

func TestPublicLoaderReceiptRejectsAbsolutePublicRoot(t *testing.T) {
	manifest, executable, m := publicReceiptFixture(t)
	m.MemberCount = len(m.Members)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(manifest, raw, 0600); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(raw))
	if _, err = buildPublicLoaderReceipt(manifest, digest, executable); err == nil ||
		!strings.Contains(err.Error(), "package-relative") {
		t.Fatal("absolute public package root accepted", err)
	}
}

func TestPublicLoaderReceiptUsesActualConfigLoaders(t *testing.T) {
	manifest, executable, m := publicReceiptFixture(t)
	digest := publicReceiptWriteManifest(t, manifest, m)
	result, err := buildPublicLoaderReceipt(manifest, digest, executable)
	if err != nil {
		t.Fatal(err)
	}
	if result.ManifestSHA256 != digest || result.NativePackageIdentity != m.NativeIdentity.SHA256 ||
		result.FilegenSHA256 != m.Members[publicFilegenMember].SHA256 || result.NodeCommit != m.Node.Commit ||
		result.NodeTree != m.Node.Tree || result.DeployCommit != m.FrozenOperator.DeployCommit ||
		len(result.Checks) != len(publicReceiptOrdinaryExpected())+2 || result.CompletedUnix <= 0 {
		t.Fatal("receipt identity or count differs")
	}
	want := publicReceiptOrdinaryExpected()
	want[fixtureGas1], want[fixtureGas2] = "common.LoadGasScheduleConfig", "common.LoadGasScheduleConfig"
	for _, c := range result.Checks {
		if c.Loader != want[c.Member] || c.SHA256 != m.Members[c.Member].SHA256 || c.Bytes != m.Members[c.Member].Bytes {
			t.Fatal("wrong public member or loader")
		}
		delete(want, c.Member)
	}
	if len(want) != 0 {
		t.Fatal("missing public loader receipt")
	}
	raw, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), m.PackageRoot) || strings.Contains(string(raw), "StorePerByte") {
		t.Fatal("receipt contains private path or configuration data")
	}
}

func TestPublicLoaderReceiptRejectsIncompleteOrDifferentOrdinaryInputs(t *testing.T) {
	cases := []struct {
		name     string
		change   func(*testing.T, *publicLoaderManifest, *string)
		expected string
	}{
		{"missing full archive", func(_ *testing.T, m *publicLoaderManifest, _ *string) { delete(m.Members, publicP2PMember) }, "lacks full archive"},
		{"missing ordinary ratings", func(_ *testing.T, m *publicLoaderManifest, _ *string) { delete(m.Members, "node/config/ratings.toml") }, "lacks ordinary config member: node/config/ratings.toml"},
		{"missing active gas", func(_ *testing.T, m *publicLoaderManifest, _ *string) { delete(m.Members, fixtureGas2) }, "lacks the manifest active gas"},
		{"different expected executable", func(_ *testing.T, _ *publicLoaderManifest, p *string) { *p = (*p) + ".other" }, "manifest-bound filegen"},
		{"different public member digest", func(_ *testing.T, m *publicLoaderManifest, _ *string) {
			x := m.Members[fixtureGas1]
			x.SHA256 = strings.Repeat("9", 64)
			m.Members[fixtureGas1] = x
		}, "member digest mismatch"},
		{"malformed ordinary P2P TOML", func(t *testing.T, m *publicLoaderManifest, _ *string) {
			publicReceiptWriteMember(t, m, publicP2PMember, "[Node\n")
		}, "owning public loader failed"},
		{"malformed ordinary gas TOML", func(t *testing.T, m *publicLoaderManifest, _ *string) {
			publicReceiptWriteMember(t, m, fixtureGas2, "[BaseOperationCost\n")
		}, "owning public loader failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			manifest, executable, m := publicReceiptFixture(t)
			tc.change(t, m, &executable)
			digest := publicReceiptWriteManifest(t, manifest, m)
			_, err := buildPublicLoaderReceipt(manifest, digest, executable)
			if err == nil || !strings.Contains(err.Error(), tc.expected) {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestPublicLoaderReceiptRequiresExactManifestDigest(t *testing.T) {
	manifest, executable, m := publicReceiptFixture(t)
	_ = publicReceiptWriteManifest(t, manifest, m)
	if _, err := buildPublicLoaderReceipt(manifest, strings.Repeat("0", 64), executable); err == nil || !strings.Contains(err.Error(), "manifest digest mismatch") {
		t.Fatal("different manifest digest accepted")
	}
}

func TestPublicLoaderReceiptOrdinaryPathAndIdentityBoundaries(t *testing.T) {
	manifest, executable, m := publicReceiptFixture(t)
	valid := strings.Repeat("a", 64)
	for _, bad := range []string{"short", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if publicHexIdentity(bad, 64) {
			t.Fatal("noncanonical digest accepted")
		}
	}
	if !publicHexIdentity(valid, 64) {
		t.Fatal("canonical digest refused")
	}
	if publicRegularCanonical("relative.toml") || publicRegularCanonical(m.PackageRoot) ||
		publicRegularCanonical(filepath.Join(m.PackageRoot, "missing.toml")) ||
		publicRegularCanonical(filepath.Dir(executable)+"//filegen") {
		t.Fatal("invalid ordinary file path accepted")
	}
	if !publicRegularCanonical(executable) {
		t.Fatal("existing ordinary file refused")
	}
	alias := filepath.Join(filepath.Dir(m.PackageRoot), "alternate public fixture name")
	if err := os.Symlink(m.PackageRoot, alias); err != nil {
		t.Fatal(err)
	}
	if publicRegularCanonical(filepath.Join(alias, publicFilegenMember)) {
		t.Fatal("noncanonical fixture alias accepted")
	}
	member := m.Members[publicFilegenMember]
	if !publicVerifyMember(executable, member) {
		t.Fatal("correct public member refused")
	}
	badMember := member
	badMember.Bytes = -1
	if publicVerifyMember(executable, badMember) {
		t.Fatal("negative byte record accepted")
	}
	badMember = member
	badMember.Bytes++
	if publicVerifyMember(executable, badMember) {
		t.Fatal("different byte count accepted")
	}
	badMember = member
	badMember.SHA256 = "not-a-digest"
	if publicVerifyMember(executable, badMember) {
		t.Fatal("invalid digest record accepted")
	}
	if publicVerifyMember(filepath.Join(m.PackageRoot, "missing.toml"), member) {
		t.Fatal("absent member accepted")
	}
	digest := publicReceiptWriteManifest(t, manifest, m)
	if _, err := buildPublicLoaderReceipt(manifest, "short", executable); err == nil {
		t.Fatal("invalid manifest digest format accepted")
	}
	if _, err := buildPublicLoaderReceipt(manifest+".missing", digest, executable); err == nil {
		t.Fatal("absent manifest accepted")
	}
}

func TestPublicLoaderReceiptOrdinaryManifestInputErrors(t *testing.T) {
	t.Run("malformed JSON", func(t *testing.T) {
		manifest, executable, _ := publicReceiptFixture(t)
		raw := []byte("{")
		if err := os.WriteFile(manifest, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := buildPublicLoaderReceipt(manifest, fmt.Sprintf("%x", sha256.Sum256(raw)), executable); err == nil || !strings.Contains(err.Error(), "not valid JSON") {
			t.Fatal("malformed manifest accepted")
		}
	})
	t.Run("incomplete identity", func(t *testing.T) {
		manifest, executable, m := publicReceiptFixture(t)
		m.Node.Tree = ""
		digest := publicReceiptWriteManifest(t, manifest, m)
		if _, err := buildPublicLoaderReceipt(manifest, digest, executable); err == nil || !strings.Contains(err.Error(), "identity fields") {
			t.Fatal("incomplete manifest accepted")
		}
	})
	t.Run("missing root", func(t *testing.T) {
		manifest, executable, m := publicReceiptFixture(t)
		digest := publicReceiptWriteManifest(t, manifest, m)
		if err := os.Rename(filepath.Join(filepath.Dir(manifest), "package"), filepath.Join(filepath.Dir(manifest), "absent")); err != nil {
			t.Fatal(err)
		}
		if _, err := buildPublicLoaderReceipt(manifest, digest, executable); err == nil || !strings.Contains(err.Error(), "canonical directory") {
			t.Fatal("missing package root accepted")
		}
	})
	t.Run("unknown schedule name", func(t *testing.T) {
		manifest, executable, m := publicReceiptFixture(t)
		publicReceiptWriteMember(t, m, "node/config/gasSchedules/schedule.toml", "[BaseOperationCost]\nStorePerByte = 1\n")
		digest := publicReceiptWriteManifest(t, manifest, m)
		if _, err := buildPublicLoaderReceipt(manifest, digest, executable); err == nil || !strings.Contains(err.Error(), "unsupported gas member") {
			t.Fatal("unrecognized schedule name silently omitted")
		}
	})
}

func TestPublicLoaderReceiptOrdinaryPositiveScheduleVariation(t *testing.T) {
	manifest, executable, m := publicReceiptFixture(t)
	const third = "node/config/gasSchedules/gasScheduleV10.toml"
	publicReceiptWriteMember(t, m, third, "[BaseOperationCost]\nStorePerByte = 10\n")
	publicReceiptWriteMember(t, m, publicP2PMember, "[Node]\nPort = \"12346\"\n")
	m.GasSchedule.ActiveFile = filepath.Join(m.PackageRoot, filepath.FromSlash(third))
	digest := publicReceiptWriteManifest(t, manifest, m)
	receipt, err := buildPublicLoaderReceipt(manifest, digest, executable)
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{fixtureGas1, third, fixtureGas2}
	for member := range publicReceiptOrdinaryExpected() {
		expected = append(expected, member)
	}
	sort.Strings(expected)
	if len(receipt.Checks) != len(expected) {
		t.Fatal("public schedule roster incomplete")
	}
	for i, c := range receipt.Checks {
		if c.Member != expected[i] || c.SHA256 != m.Members[c.Member].SHA256 {
			t.Fatal("receipt roster or digest wrong")
		}
	}
}

func TestPublicLoaderReceiptOrdinaryUnreadableMember(t *testing.T) {
	_, executable, manifest := publicReceiptFixture(t)
	member := manifest.Members[publicFilegenMember]
	if !publicVerifyMember(executable, member) {
		t.Fatal("readable member refused")
	}
	if err := os.Chmod(executable, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(executable, 0600); err != nil {
			t.Error(err)
		}
	})
	if !publicRegularCanonical(executable) {
		t.Fatal("unreadable regular member lost canonical path identity")
	}
	file, err := os.Open(executable)
	if err == nil {
		file.Close()
		t.Skip("execution identity can read mode-zero files; requires ordinary file permission enforcement")
	}
	if !os.IsPermission(err) {
		t.Fatalf("expected ordinary read permission denial: %v", err)
	}
	if publicVerifyMember(executable, member) {
		t.Fatal("unreadable member accepted")
	}
}
