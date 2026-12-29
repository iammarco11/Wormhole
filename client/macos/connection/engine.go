package connection

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/pairing"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type runningTunnel struct {
	close func() error
	lost  <-chan error
}

type requestHandler func(context.Context, request) (runningTunnel, error)

func startEngine(ctx context.Context, network tun.Device, req request) (func(), error) {
	private, err := pairing.ParseKey(req.PrivateKey)
	if err != nil {
		network.Close()
		return nil, errors.New("invalid client identity")
	}
	peer, err := pairing.ParseKey(req.PeerKey)
	if err != nil || peer == private.PublicKey() {
		network.Close()
		return nil, errors.New("invalid host identity")
	}
	endpoint, err := ParseEndpoint(req.Endpoint)
	if err != nil {
		network.Close()
		return nil, err
	}

	// The official engine owns the tunnel device and sockets after NewDevice.
	engine := device.NewDevice(network, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	config := fmt.Sprintf("private_key=%s\nreplace_peers=true\npublic_key=%s\nendpoint=%s\nreplace_allowed_ips=true\nallowed_ip=%s\npersistent_keepalive_interval=5\n",
		hex.EncodeToString(private[:]), hex.EncodeToString(peer[:]), endpoint, "0.0.0.0/0")
	if err := engine.IpcSet(config); err != nil {
		engine.Close()
		return nil, errors.New("could not configure the WireGuard peer")
	}
	if err := engine.Up(); err != nil {
		engine.Close()
		return nil, errors.New("could not start WireGuard")
	}
	if err := waitForHandshake(ctx, engine); err != nil {
		engine.Close()
		return nil, err
	}
	return engine.Close, nil
}

func waitForHandshake(ctx context.Context, engine *device.Device) error {
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		// The status includes private fields. Only the handshake indicator leaves this function.
		status, err := engine.IpcGet()
		if err != nil {
			return errors.New("could not read the WireGuard handshake")
		}
		for line := range strings.SplitSeq(status, "\n") {
			if value, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && value != "0" && value != "" {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return retryableError{errors.New("no WireGuard handshake from the host. Check host approval, the endpoint, and the router UDP forward")}
		case <-ticker.C:
		}
	}
}

func ParseEndpoint(value string) (netip.AddrPort, error) {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 ||
		endpoint.Addr().IsUnspecified() || endpoint.Addr().IsMulticast() ||
		endpoint.Addr() == netip.MustParseAddr(tunnel.HostAddress) || endpoint.Addr() == netip.MustParseAddr(tunnel.ClientAddress) {
		return netip.AddrPort{}, errors.New("enter a reachable IPv4 host endpoint and port in the local profile")
	}
	return endpoint, nil
}
