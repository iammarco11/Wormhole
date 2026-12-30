package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const maxFlows = 256

type dialOut func(context.Context, string, netip.AddrPort) (net.Conn, error)

// Start runs a single approved peer, with no Windows adapter or system NAT.
func Start(ctx context.Context, keys tunnel.Keys, port uint16, dial dialOut) (*device.Device, error) {
	if keys.Private == [32]byte{} || keys.Peer == [32]byte{} || keys.Peer == keys.Private.PublicKey() {
		return nil, errors.New("invalid gateway keys")
	}
	d, err := newGatewayDevice(ctx)
	if err != nil {
		return nil, err
	}
	d.forward(dial)
	engine := device.NewDevice(d, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	config := fmt.Sprintf("private_key=%x\nlisten_port=%d\npublic_key=%x\nallowed_ip=%s\n",
		keys.Private[:], port, keys.Peer[:], tunnel.ClientPrefix)
	if err := engine.IpcSet(config); err != nil {
		engine.Close()
		return nil, errors.New("could not configure the WireGuard host")
	}
	if err := engine.Up(); err != nil {
		engine.Close()
		return nil, fmt.Errorf("listen for WireGuard on UDP %d: %w", port, err)
	}
	return engine, nil
}

func (d *gatewayDevice) forward(dial dialOut) {
	slots := make(chan struct{}, maxFlows)
	tcpForwarder := tcp.NewForwarder(d.stack, 0, maxFlows, func(req *tcp.ForwarderRequest) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			req.Complete(true)
			return
		}

		upstream, err := dial(d.ctx, "tcp4", destination(req.ID()))
		if err != nil {
			req.Complete(true)
			return
		}
		defer upstream.Close()
		stop := context.AfterFunc(d.ctx, func() { upstream.Close() })
		defer stop()
		var queue waiter.Queue
		ep, tcpErr := req.CreateEndpoint(&queue)
		req.Complete(tcpErr != nil)
		if tcpErr == nil {
			relayTCP(gonet.NewTCPConn(&queue, ep), upstream)
		}
	})
	d.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)

	udpForwarder := udp.NewForwarder(d.stack, func(req *udp.ForwarderRequest) {
		var queue waiter.Queue
		ep, err := req.CreateEndpoint(&queue)
		if err != nil {
			<-slots
			return
		}
		go func() {
			defer func() { <-slots }()
			client := gonet.NewUDPConn(&queue, ep)
			defer client.Close()
			upstream, err := dial(d.ctx, "udp4", destination(req.ID()))
			if err != nil {
				return
			}
			defer upstream.Close()
			relayUDP(d.ctx, client, upstream)
		}()
	})
	d.stack.SetTransportProtocolHandler(udp.ProtocolNumber, func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
		select {
		case slots <- struct{}{}:
			return udpForwarder.HandlePacket(id, pkt)
		default:
			return true
		}
	})
}

func destination(id stack.TransportEndpointID) netip.AddrPort {
	return netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
}

func relayTCP(client, upstream net.Conn) {
	defer client.Close()
	done := make(chan struct{})
	copyHalf := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, src); err == nil {
			if half, ok := dst.(interface{ CloseWrite() error }); ok {
				_ = half.CloseWrite()
				return
			}
		}
		_ = dst.Close()
		_ = src.Close()
	}
	go func() {
		defer close(done)
		copyHalf(upstream, client)
	}()
	copyHalf(client, upstream)
	<-done
}

func relayUDP(ctx context.Context, client, upstream net.Conn) {
	stop := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stop()
	done := make(chan struct{})
	copyPackets := func(dst, src net.Conn) {
		defer dst.Close()
		packet := make([]byte, 65535)
		for {
			_ = src.SetReadDeadline(time.Now().Add(time.Minute))
			n, err := src.Read(packet)
			if err != nil {
				return
			}
			_ = dst.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := dst.Write(packet[:n]); err != nil {
				return
			}
		}
	}
	go func() {
		defer close(done)
		copyPackets(upstream, client)
	}()
	copyPackets(client, upstream)
	<-done
}
