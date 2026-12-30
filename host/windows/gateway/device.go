package gateway

import (
	"context"
	"fmt"
	"os"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// gatewayDevice hands decrypted IPv4 packets directly to the userspace stack.
type gatewayDevice struct {
	stack  *stack.Stack
	link   *channel.Endpoint
	events chan tun.Event
	ctx    context.Context
	cancel context.CancelFunc
}

func newGatewayDevice(ctx context.Context) (*gatewayDevice, error) {
	ctx, cancel := context.WithCancel(ctx)
	d := &gatewayDevice{
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
		}),
		link:   channel.New(256, tunnel.MTU, ""),
		events: make(chan tun.Event),
		ctx:    ctx,
		cancel: cancel,
	}
	for _, err := range []tcpip.Error{
		d.stack.CreateNIC(1, d.link),
		d.stack.SetPromiscuousMode(1, true),
		d.stack.SetSpoofing(1, true),
	} {
		if err != nil {
			d.Close()
			return nil, fmt.Errorf("initialize userspace gateway: %s", err)
		}
	}
	d.stack.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	return d, nil
}

func (d *gatewayDevice) File() *os.File           { return nil }
func (d *gatewayDevice) Name() (string, error)    { return "wormhole-gateway", nil }
func (d *gatewayDevice) MTU() (int, error)        { return tunnel.MTU, nil }
func (d *gatewayDevice) BatchSize() int           { return 1 }
func (d *gatewayDevice) Events() <-chan tun.Event { return d.events }

func (d *gatewayDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	packet := d.link.ReadContext(d.ctx)
	if packet == nil {
		return 0, os.ErrClosed
	}
	defer packet.DecRef()
	view := packet.ToView()
	defer view.Release()
	sizes[0] = copy(bufs[0][offset:], view.AsSlice())
	return 1, nil
}

func (d *gatewayDevice) Write(bufs [][]byte, offset int) (int, error) {
	for _, buf := range bufs {
		if packet := buf[offset:]; len(packet) != 0 && packet[0]>>4 == 4 {
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
			d.link.InjectInbound(ipv4.ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}
	return len(bufs), nil
}

func (d *gatewayDevice) Close() error {
	d.cancel()
	d.stack.Close()
	d.link.Close()
	close(d.events)
	return nil
}
