package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/multiversx/mx-chain-go/common"
	"github.com/urfave/cli"
)

const qualLocalnetSeedPeer = "/ip4/127.0.0.1/tcp/9999/p2p/16Uiu2HAkw5SNNtSvH1zJiQ6Gc3WoGNSxiyNueRKe6fuAuh57G3Bk"

func TestQualLocalnetNetworkPreflight(t *testing.T) {
	for _, fault := range []string{"none", "node wildcard", "seed wildcard", "quic", "websocket", "webtransport", "ntp", "clock period", "release poller", "gateway metrics", "override", "cutoff", "public peer", "malformed peer", "seed peers", "missing node", "missing seed", "missing preferences", "node syntax", "seed syntax", "preferences syntax", "seed port range", "seed zero port", "peer port"} {
		t.Run(fault, func(t *testing.T) {
			mainConfig := qualLocalnetMainConfig + "\n[NTPConfig]\nHosts = []\nSyncPeriodSeconds = 3600\n"
			if fault == "release poller" {
				mainConfig += "\n[SoftwareVersionConfig]\nStableTagLocation = \"https://example.invalid/releases\"\n"
			}
			if fault == "gateway metrics" {
				mainConfig += "\n[GatewayMetricsConfig]\nURL = \"https://example.invalid/metrics\"\n"
			}
			if fault == "ntp" {
				mainConfig = strings.ReplaceAll(mainConfig, "Hosts = []", "Hosts = [\"time.google.com\"]")
			}
			if fault == "clock period" {
				mainConfig = strings.ReplaceAll(mainConfig, "SyncPeriodSeconds = 3600", "SyncPeriodSeconds = 0")
			}
			ctx := qualLocalnetContext(t, mainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n")
			directory := t.TempDir()
			node := "[Node.Transports]\nQUICAddress = \"\"\nWebSocketAddress = \"\"\nWebTransportAddress = \"\"\n[Node.Transports.TCP]\nListenAddress = \"/ip4/127.0.0.1/tcp/%d\"\n[KadDhtPeerDiscovery]\nInitialPeerList = [\"" + qualLocalnetSeedPeer + "\"]\n"
			seed := "[Node]\nPort = \"9999\"\n" + strings.ReplaceAll(node, "[\""+qualLocalnetSeedPeer+"\"]", "[]")
			preferences := "[Preferences]\n"
			switch fault {
			case "node wildcard":
				node = strings.ReplaceAll(node, "127.0.0.1/tcp/%d", "0.0.0.0/tcp/%d")
			case "seed wildcard":
				seed = strings.ReplaceAll(seed, "127.0.0.1/tcp/%d", "0.0.0.0/tcp/%d")
			case "quic":
				node = strings.ReplaceAll(node, "QUICAddress = \"\"", "QUICAddress = \"/ip4/127.0.0.1/udp/%d/quic-v1\"")
			case "websocket":
				seed = strings.ReplaceAll(seed, "WebSocketAddress = \"\"", "WebSocketAddress = \"/ip4/127.0.0.1/tcp/%d/ws\"")
			case "webtransport":
				seed = strings.ReplaceAll(seed, "WebTransportAddress = \"\"", "WebTransportAddress = \"/ip4/127.0.0.1/udp/%d/quic-v1/webtransport\"")
			case "override":
				preferences = "[[Preferences.OverridableConfigTomlValues]]\nFile = \"p2p.toml\"\nPath = \"Node.Transports.TCP.ListenAddress\"\nValue = \"/ip4/0.0.0.0/tcp/%d\"\n"
			case "cutoff":
				preferences += "[BlockProcessingCutoff]\nEnabled = true\n"
			case "public peer":
				node = strings.ReplaceAll(node, qualLocalnetSeedPeer, strings.ReplaceAll(qualLocalnetSeedPeer, "127.0.0.1", "192.0.2.1"))
			case "malformed peer":
				node = strings.ReplaceAll(node, qualLocalnetSeedPeer, "/ip4/127.0.0.1/tcp/9999/p2p/not-a-peer")
			case "seed peers":
				seed = strings.ReplaceAll(seed, "InitialPeerList = []", "InitialPeerList = [\""+qualLocalnetSeedPeer+"\"]")
			case "node syntax":
				node = "[not closed"
			case "seed syntax":
				seed = "[not closed"
			case "preferences syntax":
				preferences = "[not closed"
			case "seed port range":
				seed = strings.ReplaceAll(seed, "Port = \"9999\"", "Port = \"9999-10000\"")
			case "seed zero port":
				seed = strings.ReplaceAll(seed, "Port = \"9999\"", "Port = \"0\"")
			case "peer port":
				node = strings.ReplaceAll(node, "/tcp/9999/p2p/", "/tcp/9998/p2p/")
			}
			for name, raw := range map[string]string{"node-p2p.toml": node, "seed-p2p.toml": seed, "prefs.toml": preferences} {
				if err := os.WriteFile(filepath.Join(directory, name), []byte(raw), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if fault == "override" || fault == "cutoff" {
				loaded, err := common.LoadPreferencesConfig(filepath.Join(directory, "prefs.toml"))
				if err != nil {
					t.Fatal("guard fixture did not reach the native preference field", err)
				}
				if fault == "override" && len(loaded.Preferences.OverridableConfigTomlValues) != 1 || fault == "cutoff" && !loaded.BlockProcessingCutoff.Enabled {
					t.Fatal("native preference guard precondition was not established")
				}
			}
			bindings := map[string]string{"loopback-only": "true", "node-p2p-config": filepath.Join(directory, "node-p2p.toml"), "seednode-p2p-config": filepath.Join(directory, "seed-p2p.toml"), "node-preferences": filepath.Join(directory, "prefs.toml")}
			if fault == "missing node" {
				bindings["node-p2p-config"] = ""
			}
			if fault == "missing seed" {
				bindings["seednode-p2p-config"] = ""
			}
			if fault == "missing preferences" {
				bindings["node-preferences"] = ""
			}
			for name, value := range bindings {
				if err := ctx.Set(name, value); err != nil {
					t.Fatal(err)
				}
			}
			_, err := loadLocalnetConfiguration(ctx)
			if (err == nil) != (fault == "none") {
				t.Fatalf("loopback preflight %s: %v", fault, err)
			}
			if fault == "none" {
				beforeArgs, beforeHelp := os.Args, cli.AppHelpTemplate
				defer func() { os.Args, cli.AppHelpTemplate = beforeArgs, beforeHelp }()
				os.Args = []string{"filegen", "--node-config", ctx.GlobalString("node-config"), "--epoch-config", ctx.GlobalString("epoch-config"), "--output-rollback-epoch", "2",
					"--output-directory", ctx.GlobalString(outputDirectoryFlag.Name), "--num-of-shards", "3", "--num-of-nodes-in-each-shard", "1", "--consensus-group-size", "1", "--num-of-metachain-nodes", "1", "--metachain-consensus-group-size", "1", "--hysteresis", "0",
					"--loopback-only", "--node-p2p-config", bindings["node-p2p-config"], "--seednode-p2p-config", bindings["seednode-p2p-config"], "--node-preferences", bindings["node-preferences"]}
				main()
			}
		})
	}
}

func TestQualLocalnetLoopbackRequiresNativeBindings(t *testing.T) {
	ctx := qualLocalnetContext(t, qualLocalnetMainConfig, "[EnableEpochs]\nOutputRollbackOnDestContextEnableEpoch = 2\n", "node-config", "epoch-config", "output-rollback-epoch")
	if err := ctx.Set("loopback-only", "true"); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadLocalnetConfiguration(ctx)
	if err == nil || loaded != nil {
		t.Fatal("loopback preflight admitted an unbound legacy context", err)
	}
}
