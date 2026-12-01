package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/multiversx/mx-chain-go/common"
)

const publicP2PMember = "node/config/fullArchiveP2P.toml"
const publicGasPrefix = "node/config/gasSchedules/"
const publicFilegenMember = "filegen/filegen"

var publicGasMember = regexp.MustCompile(`^node/config/gasSchedules/gasScheduleV[1-9][0-9]*\.toml$`)

type publicLoaderMember struct {
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}
type publicLoaderManifest struct {
	PackageRoot    string                        `json:"package_root"`
	MemberCount    int                           `json:"member_count"`
	Members        map[string]publicLoaderMember `json:"members"`
	NativeIdentity struct {
		SHA256 string `json:"sha256"`
	} `json:"native_package_identity"`
	Node struct {
		Commit string `json:"commit"`
		Tree   string `json:"tree"`
	} `json:"node"`
	FrozenOperator struct {
		DeployCommit string `json:"canonical_deploy_commit"`
	} `json:"frozen_operator"`
	GasSchedule struct {
		ActiveFile string `json:"active_file"`
	} `json:"gas_schedule"`
}
type publicLoaderCheck struct {
	Member string `json:"member"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
	Loader string `json:"loader"`
}
type publicLoaderReceipt struct {
	Schema                string              `json:"schema"`
	ManifestSHA256        string              `json:"manifest_sha256"`
	NativePackageIdentity string              `json:"native_package_identity"`
	NodeCommit            string              `json:"node_commit"`
	NodeTree              string              `json:"node_tree"`
	DeployCommit          string              `json:"deploy_commit"`
	FilegenSHA256         string              `json:"filegen_sha256"`
	CompletedUnix         int64               `json:"completed_unix"`
	Checks                []publicLoaderCheck `json:"checks"`
	Scope                 string              `json:"scope"`
}

func publicHexIdentity(s string, chars int) bool {
	if len(s) != chars || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func publicRegularCanonical(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err == nil && resolved == path
}

func publicVerifyMember(path string, member publicLoaderMember) bool {
	if !publicHexIdentity(member.SHA256, 64) || member.Bytes < 0 || !publicRegularCanonical(path) {
		return false
	}
	file, err := os.Open(path)
	if err != nil {
		return false
	}
	defer file.Close()
	h := sha256.New()
	n, err := io.Copy(h, file)
	return err == nil && n == member.Bytes && hex.EncodeToString(h.Sum(nil)) == member.SHA256
}

func buildPublicLoaderReceipt(manifestPath, manifestDigest, executable string) (publicLoaderReceipt, error) {
	var receipt publicLoaderReceipt
	if !publicHexIdentity(manifestDigest, 64) || !publicRegularCanonical(manifestPath) {
		return receipt, errors.New("public loader receipt requires an exact manifest file and SHA-256")
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != manifestDigest {
		return receipt, errors.New("public loader receipt manifest digest mismatch")
	}
	var manifest publicLoaderManifest
	if err = json.Unmarshal(raw, &manifest); err != nil {
		return receipt, errors.New("public loader receipt manifest is not valid JSON")
	}
	root := manifest.PackageRoot
	resolved, err := filepath.EvalSymlinks(root)
	info, statErr := os.Stat(root)
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || err != nil || resolved != root || statErr != nil || !info.IsDir() {
		return receipt, errors.New("public loader receipt package root is not a canonical directory")
	}
	if manifest.MemberCount != len(manifest.Members) ||
		!publicHexIdentity(manifest.NativeIdentity.SHA256, 64) ||
		!publicHexIdentity(manifest.Node.Commit, 40) || !publicHexIdentity(manifest.Node.Tree, 40) ||
		!publicHexIdentity(manifest.FrozenOperator.DeployCommit, 40) {
		return receipt, errors.New("public loader receipt manifest identity fields are incomplete")
	}
	filegen, ok := manifest.Members[publicFilegenMember]
	filegenPath := filepath.Join(root, filepath.FromSlash(publicFilegenMember))
	if !ok || executable != filegenPath || !publicVerifyMember(filegenPath, filegen) {
		return receipt, errors.New("public loader receipt must use the manifest-bound filegen executable")
	}
	if _, ok = manifest.Members[publicP2PMember]; !ok {
		return receipt, errors.New("public loader receipt manifest lacks full archive P2P member")
	}
	members := []string{publicP2PMember}
	activeFound := false
	for rel := range manifest.Members {
		if !strings.HasPrefix(rel, publicGasPrefix) {
			continue
		}
		if !publicGasMember.MatchString(rel) {
			return receipt, errors.New("public loader receipt contains an unsupported gas member name")
		}
		members = append(members, rel)
		if filepath.Join(root, filepath.FromSlash(rel)) == manifest.GasSchedule.ActiveFile {
			activeFound = true
		}
	}
	if !activeFound {
		return receipt, errors.New("public loader receipt lacks the manifest active gas member")
	}
	sort.Strings(members)
	for _, rel := range members {
		member := manifest.Members[rel]
		path := filepath.Join(root, filepath.FromSlash(rel))
		if !publicVerifyMember(path, member) {
			return receipt, fmt.Errorf("public loader receipt member digest mismatch: %s", rel)
		}
		loader := "common.LoadGasScheduleConfig"
		if rel == publicP2PMember {
			loader = "common.LoadP2PConfig"
			_, err = common.LoadP2PConfig(path)
		} else {
			_, err = common.LoadGasScheduleConfig(path)
		}
		if err != nil {
			return receipt, fmt.Errorf("owning public loader failed: %s", rel)
		}
		if !publicVerifyMember(path, member) {
			return receipt, fmt.Errorf("public loader receipt member changed while loading: %s", rel)
		}
		receipt.Checks = append(receipt.Checks, publicLoaderCheck{rel, member.SHA256, member.Bytes, loader})
	}
	raw, err = os.ReadFile(manifestPath)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != manifestDigest || !publicVerifyMember(filegenPath, filegen) {
		return publicLoaderReceipt{}, errors.New("public loader receipt manifest or executable changed during validation")
	}
	receipt.Schema = "drwa-public-loader-receipt-v1"
	receipt.ManifestSHA256 = manifestDigest
	receipt.NativePackageIdentity = manifest.NativeIdentity.SHA256
	receipt.NodeCommit = manifest.Node.Commit
	receipt.NodeTree = manifest.Node.Tree
	receipt.DeployCommit = manifest.FrozenOperator.DeployCommit
	receipt.FilegenSHA256 = filegen.SHA256
	receipt.CompletedUnix = time.Now().Unix()
	receipt.Scope = "supplemental offline public owning-loader evidence only; does not admit or start a package"
	return receipt, nil
}

func runPublicLoaderReceipt(args []string, output io.Writer) error {
	if len(args) != 2 {
		return errors.New("usage: filegen public-loader-receipt <absolute-manifest.json> <manifest-sha256>")
	}
	executable, err := os.Executable()
	if err != nil {
		return errors.New("public loader receipt cannot locate its executable")
	}
	receipt, err := buildPublicLoaderReceipt(args[0], args[1], executable)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(output)
	enc.SetIndent("", "  ")
	return enc.Encode(receipt)
}
