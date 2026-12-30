package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestGatewayForwardsTCPAndUDPAndStopsOnRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	clientKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	hostKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	tcpServer, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpServer.Close()
	upstreamClosed := make(chan error, 1)
	go func() {
		peer, err := tcpServer.Accept()
		if err != nil {
			upstreamClosed <- err
			return
		}
		defer peer.Close()
		_ = peer.SetDeadline(time.Now().Add(15 * time.Second))
		msg := make([]byte, 5)
		if _, err := io.ReadFull(peer, msg); err == nil {
			if _, err := peer.Write(msg); err != nil {
				upstreamClosed <- err
				return
			}
			_, err = peer.Read(msg)
			upstreamClosed <- err
		} else {
			upstreamClosed <- err
		}
	}()
	udpServer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpServer.Close()
	go func() {
		buf := make([]byte, 64)
		if n, addr, err := udpServer.ReadFrom(buf); err == nil {
			_, _ = udpServer.WriteTo(buf[:n], addr)
		}
	}()

	tcpTarget := netip.MustParseAddrPort("8.8.8.8:443")
	udpTarget := netip.MustParseAddrPort("9.9.9.9:53")
	host, err := Start(ctx, tunnel.Keys{Private: hostKey, Peer: clientKey.PublicKey()}, 0,
		func(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
			var dialer net.Dialer
			switch {
			case network == "tcp4" && dst == tcpTarget:
				return dialer.DialContext(ctx, network, tcpServer.Addr().String())
			case network == "udp4" && dst == udpTarget:
				return dialer.DialContext(ctx, network, udpServer.LocalAddr().String())
			default:
				return nil, errors.New("unexpected gateway destination")
			}
		})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	status, err := host.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var endpoint netip.AddrPort
	for line := range strings.SplitSeq(status, "\n") {
		if port, ok := strings.CutPrefix(line, "listen_port="); ok {
			endpoint, err = netip.ParseAddrPort("127.0.0.1:" + port)
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	if endpoint.Port() == 0 {
		t.Fatal("host did not bind a UDP port")
	}

	tun, network, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(tunnel.ClientAddress)}, nil, tunnel.MTU)
	if err != nil {
		t.Fatal(err)
	}
	client := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer client.Close()
	public := hostKey.PublicKey()
	if err := client.IpcSet(fmt.Sprintf("private_key=%x\npublic_key=%x\nendpoint=%s\nallowed_ip=0.0.0.0/0\n",
		clientKey[:], public[:], endpoint)); err != nil {
		t.Fatal(err)
	}
	if err := client.Up(); err != nil {
		t.Fatal(err)
	}

	tcpConn, err := network.DialContextTCPAddrPort(ctx, tcpTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer tcpConn.Close()
	checkEcho(t, tcpConn)

	udpConn, err := network.DialUDPAddrPort(netip.AddrPort{}, udpTarget)
	if err != nil {
		t.Fatal(err)
	}
	defer udpConn.Close()
	checkEcho(t, udpConn)

	host.Close()
	select {
	case err := <-upstreamClosed:
		if !errors.Is(err, io.EOF) {
			t.Fatalf("expected upstream TCP connection to close, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("gateway left an upstream TCP connection open")
	}
}

func checkEcho(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 5)
	if _, err := io.ReadFull(c, reply); err != nil || string(reply) != "hello" {
		t.Fatalf("forwarded reply = %q, %v", reply, err)
	}
}

func TestGatewayBlocksLocalAndRouterDestinations(t *testing.T) {
	egress := Egress{
		Local: netip.MustParseAddr("8.8.8.8"), Router: netip.MustParseAddr("9.9.9.9"),
		Public: netip.MustParseAddr("4.2.2.2"), Mapped: netip.MustParseAddr("4.2.2.3"),
	}
	for _, ip := range []string{"127.0.0.1", "10.203.217.1", "192.168.1.1", "100.64.0.1", "169.254.10.1", "8.8.8.8", "9.9.9.9", "4.2.2.2", "4.2.2.3"} {
		if egress.allows(netip.MustParseAddr(ip)) {
			t.Errorf("allowed %s", ip)
		}
	}
	if !egress.allows(netip.MustParseAddr("1.1.1.1")) {
		t.Error("blocked an Internet destination")
	}
}
