package main

import (
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestPublicE05Boundaries(t *testing.T) {
	if got := e05Boundaries(map[string]uint32{"zero": 0, "two": 2, "last": math.MaxUint32}); !reflect.DeepEqual(got, []uint32{0, 1, 2, 3, math.MaxUint32 - 1, math.MaxUint32}) {
		t.Fatal(got)
	}
	if got := e05Boundaries(map[string]uint64{"forty": 40, "last": math.MaxUint64}); !reflect.DeepEqual(got, []uint64{0, 39, 40, 41, math.MaxUint64 - 1, math.MaxUint64}) {
		t.Fatal(got)
	}
}

func TestPublicE05GeneratedRoleBinding(t *testing.T) {
	m := publicLoaderManifest{PackageRoot: "package"}
	roles := []string{"node/config/config_validator.toml", "node/config/config_observer.toml"}
	role := func(id, name string) publicLoaderRole {
		return publicLoaderRole{ID: id, Argv: []string{"-config", filepath.Join(m.PackageRoot, name), "--drwa-config", filepath.Join(m.PackageRoot, publicE05Overlay)}}
	}
	m.Roles = []publicLoaderRole{role("validator1", roles[0]), role("validator0", roles[0]), role("observer0", roles[1])}
	got, err := e05RoleIDs(m, roles)
	if err != nil || !reflect.DeepEqual(got, map[string][]string{roles[0]: {"validator0", "validator1"}, roles[1]: {"observer0"}}) {
		t.Fatal(got, err)
	}
	for _, r := range [][]publicLoaderRole{nil, {role("validator0", roles[0])}, {role("validator0", roles[0]), role("validator0", roles[1])},
		{role("", roles[0])}, {{ID: "missing"}}, {{ID: "incomplete", Argv: []string{"-config"}}}, {role("unknown", "node/config/other.toml")}} {
		m.Roles = r
		if _, err := e05RoleIDs(m, roles); err == nil {
			t.Fatal("incomplete generated role descriptor accepted")
		}
	}
}

func TestPublicE05GeneratedManifestRequiresE05Member(t *testing.T) {
	path, executable, m := publicReceiptFixture(t)
	m.Schema = "f3-sealed-localnet-manifest-v1"
	digest := publicReceiptWriteManifest(t, path, m)
	got, err := buildPublicLoaderReceipt(path, digest, executable)
	if err == nil || len(got.E05) != 0 {
		t.Fatal("sealed generated manifest omitted E05 input")
	}
}

// A stock pinned-native fixture verifies the same production manifest path.
// It is deliberately independent of the f4n7 expected-output comparison.
func TestPublicE05PinnedNativeReceipt(t *testing.T) {
	node := os.Getenv("DRWA_DERIVATION_NODE_DIR")
	if node == "" {
		cmd := exec.Command("go", "list", "-mod=readonly", "-m", "-f", "{{.Replace.Dir}}", "github.com/multiversx/mx-chain-go")
		cmd.Env = append(os.Environ(), "GOPROXY=off", "GOSUMDB=off")
		raw, err := cmd.Output()
		if err != nil {
			t.Fatal("pinned native module unavailable")
		}
		node = strings.TrimSpace(string(raw))
	}
	path, exe, m := publicReceiptFixture(t)
	m.Schema = "f3-sealed-localnet-manifest-v1"
	nativeFiles := map[string]string{"config_validator.toml": "config.toml", "config_observer.toml": "config.toml",
		"enableEpochs.toml": "enableEpochs.toml", "enableRounds.toml": "enableRounds.toml", "economics.toml": "economics.toml", "ratings.toml": "ratings.toml"}
	for target, source := range nativeFiles {
		raw, err := os.ReadFile(filepath.Join(node, "cmd/node/config", source))
		if err != nil {
			t.Fatal(err)
		}
		publicReceiptWriteMember(t, m, "node/config/"+target, string(raw))
	}
	publicReceiptWriteMember(t, m, publicE05Overlay, "DRWAEnforcementEnableEpoch = 3\n")
	m.OverlaySHA256 = m.Members[publicE05Overlay].SHA256
	for _, role := range []string{"validator", "observer"} {
		m.Roles = append(m.Roles, publicLoaderRole{ID: role, Argv: []string{"-config", filepath.Join(m.PackageRoot, "node/config/config_"+role+".toml"), "--drwa-config", filepath.Join(m.PackageRoot, publicE05Overlay)}})
	}
	digest := publicReceiptWriteManifest(t, path, m)
	receipt, err := buildPublicLoaderReceipt(path, digest, exe)
	if err != nil {
		t.Fatal(err)
	}
	if len(receipt.E05) != 2 {
		t.Fatal("missing role observations")
	}
	for _, role := range receipt.E05 {
		if role.EnforcementEpoch != 3 || role.FlagActivations["GlobalMintBurnFlag"] != 1 || role.FlagActivations["OutputRollbackOnDestContextFlag"] != 2 || role.RoundActivations["SupernovaEnableRound"] != 440 {
			t.Fatal("pinned source coordinates differ")
		}
		got := map[[2]uint64]e05Point{}
		for _, point := range role.Points {
			got[[2]uint64{uint64(point.Epoch), point.Round}] = point
		}
		for xy, want := range map[[2]uint64]bool{{1, 439}: false, {1, 440}: false, {2, 439}: false, {2, 440}: false, {3, 440}: true} {
			p, ok := got[xy]
			if !ok || p.EnforcementEnabled != want || p.EpochFlags["GlobalMintBurnFlag"] || len(p.EpochFlags) != 28 {
				t.Fatal("native observation differs", xy)
			}
		}
	}
	// Exercise ordinary native configuration error propagation using isolated
	// fixture files, not an admitted deployment or original store.
	for _, name := range []string{"enableEpochs.toml", "enableRounds.toml", "economics.toml", "ratings.toml", "config_validator.toml"} {
		relative := "node/config/" + name
		prior, err := os.ReadFile(filepath.Join(m.PackageRoot, relative))
		if err != nil {
			t.Fatal(err)
		}
		publicReceiptWriteMember(t, m, relative, "[ordinary invalid table\n")
		if _, err := buildPublicE05(*m, m.PackageRoot); err == nil {
			t.Fatal("native reader accepted incomplete ordinary input", name)
		}
		publicReceiptWriteMember(t, m, relative, string(prior))
	}
	publicReceiptWriteMember(t, m, publicE05Overlay, "DRWAEnforcementEnableEpoch = 0\n")
	m.OverlaySHA256 = m.Members[publicE05Overlay].SHA256
	if _, err := buildPublicE05(*m, m.PackageRoot); err == nil {
		t.Fatal("native candidate accepted inconsistent ordinary activation")
	}

}
