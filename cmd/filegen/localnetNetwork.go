package main

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/multiversx/mx-chain-communication-go/p2p/libp2p"
	"github.com/multiversx/mx-chain-go/common"
	"github.com/multiversx/mx-chain-go/config"
	"github.com/urfave/cli"
)

func validateLocalnetNetwork(ctx *cli.Context, main *config.Config) error {
	nodePath, seedPath, prefsPath := ctx.GlobalString(nodeP2PConfigFlag.Name), ctx.GlobalString(seednodeP2PConfigFlag.Name), ctx.GlobalString(nodePreferencesFlag.Name)
	if nodePath == "" || seedPath == "" || prefsPath == "" {
		return errors.New("loopback preflight requires node/seed P2P and preferences bindings")
	}
	if len(main.NTPConfig.Hosts) != 0 || main.NTPConfig.SyncPeriodSeconds <= 0 {
		return errors.New("loopback preflight requires a bounded local clock without NTP queries")
	}
	if main.SoftwareVersionConfig.StableTagLocation != "" || main.GatewayMetricsConfig.URL != "" {
		return errors.New("loopback preflight requires release and gateway polling targets to be unset")
	}
	prefs, err := common.LoadPreferencesConfig(prefsPath)
	if err != nil {
		return err
	}
	if len(prefs.Preferences.OverridableConfigTomlValues) != 0 || prefs.BlockProcessingCutoff.Enabled {
		return errors.New("loopback preflight forbids post-validation overrides and processing cutoff")
	}
	node, err := common.LoadP2PConfig(nodePath)
	if err != nil {
		return err
	}
	seed, err := common.LoadP2PConfig(seedPath)
	if err != nil {
		return err
	}
	for _, transports := range []struct{ tcp, quic, websocket, webtransport string }{
		{node.Node.Transports.TCP.ListenAddress, node.Node.Transports.QUICAddress, node.Node.Transports.WebSocketAddress, node.Node.Transports.WebTransportAddress},
		{seed.Node.Transports.TCP.ListenAddress, seed.Node.Transports.QUICAddress, seed.Node.Transports.WebSocketAddress, seed.Node.Transports.WebTransportAddress},
	} {
		if transports.tcp != "/ip4/127.0.0.1/tcp/%d" || transports.quic != "" || transports.websocket != "" || transports.webtransport != "" {
			return errors.New("localnet profile requires loopback TCP with optional transports disabled")
		}
	}
	port, err := strconv.ParseUint(seed.Node.Port, 10, 16)
	if err != nil || port == 0 {
		return errors.New("localnet profile requires an explicit nonzero seed TCP port")
	}
	if len(seed.KadDhtPeerDiscovery.InitialPeerList) != 0 || len(node.KadDhtPeerDiscovery.InitialPeerList) != 1 {
		return errors.New("localnet profile requires one self-contained seed")
	}
	// Reuse native peer-address parsing without constructing a network host.
	peerInfo, err := libp2p.NewConnectableHost(nil).AddressToPeerInfo(node.KadDhtPeerDiscovery.InitialPeerList[0])
	if err != nil {
		return err
	}
	wantAddress := fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", port)
	if len(peerInfo.Addrs) != 1 || peerInfo.Addrs[0].String() != wantAddress {
		return errors.New("node seed address differs from the bound loopback seed listener")
	}
	return nil
}
