//go:build !windows

package connection

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestHelperHandshakeAndTraffic(t *testing.T) {
	const payload = "through WireGuard"
	const outsideSubnet = "192.0.2.10:8080"
	clientKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	hostDevice, hostNet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(tunnel.HostAddress), netip.MustParseAddrPort(outsideSubnet).Addr()}, nil, tunnel.MTU)
	if err != nil {
		t.Fatal(err)
	}
	host := device.NewDevice(hostDevice, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer host.Close()
	if err := host.IpcSet(fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nallowed_ip=%s\n",
		hostKey[:], sliceKey(clientKey.PublicKey()), tunnel.ClientPrefix)); err != nil {
		t.Fatal(err)
	}
	if err := host.Up(); err != nil {
		t.Fatal(err)
	}
	status, err := host.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var port string
	for line := range strings.SplitSeq(status, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = value
		}
	}
	endpoint, err := netip.ParseAddrPort("127.0.0.1:" + port)
	if err != nil {
		t.Fatal("WireGuard did not bind an ephemeral UDP port")
	}

	httpListener, err := hostNet.ListenTCPAddrPort(netip.MustParseAddrPort(outsideSubnet))
	if err != nil {
		t.Fatal(err)
	}
	httpServer := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, payload)
	}), ReadHeaderTimeout: time.Second}
	defer httpServer.Close()
	go httpServer.Serve(httpListener)

	root, err := os.MkdirTemp("/tmp", "wormhole-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	socketPath := filepath.Join(root, "helper.sock")
	listener, err := listen(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	clientDevice, clientNet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(tunnel.ClientAddress)}, nil, tunnel.MTU)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	closedTunnel := make(chan struct{})
	go func() {
		stopped <- serve(ctx, listener, func(ctx context.Context, req request) (runningTunnel, error) {
			closeEngine, err := startEngine(ctx, clientDevice, req)
			if err != nil {
				return runningTunnel{}, err
			}
			return runningTunnel{close: func() error {
				closeEngine()
				close(closedTunnel)
				return nil
			}}, nil
		}, nil)
	}()
	defer func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()
	active, err := dial(ctx, socketPath, tunnel.Keys{Private: clientKey, Peer: hostKey.PublicKey()}, endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()

	transport := &http.Transport{DialContext: clientNet.DialContext}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	reply, err := client.Get("http://" + outsideSubnet)
	if err != nil {
		t.Fatal(err)
	}
	defer reply.Body.Close()
	body, err := io.ReadAll(reply.Body)
	if err != nil || string(body) != payload {
		t.Fatalf("tunnel reply = %q, %v", body, err)
	}
	if err := active.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closedTunnel:
	default:
		t.Fatal("desktop disconnect returned before the helper closed the tunnel")
	}
}

func sliceKey(key wgtypes.Key) []byte {
	return key[:]
}
