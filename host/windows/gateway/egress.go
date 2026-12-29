package gateway

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
)

type Egress struct {
	Local, Router, Public, Mapped netip.Addr
}

func (e *Egress) Dial(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	if e == nil || !e.Local.IsValid() {
		return nil, errors.New("no Windows Internet uplink")
	}
	if !e.allows(dst.Addr()) {
		return nil, errors.New("Wormhole only forwards Internet destinations")
	}
	dialer := net.Dialer{Timeout: 5 * time.Second}
	switch network {
	case "tcp4":
		dialer.LocalAddr = &net.TCPAddr{IP: e.Local.AsSlice()}
	case "udp4":
		dialer.LocalAddr = &net.UDPAddr{IP: e.Local.AsSlice()}
	default:
		return nil, errors.New("unsupported gateway protocol")
	}
	return dialer.DialContext(ctx, network, dst.String())
}

func (e *Egress) allows(dst netip.Addr) bool {
	if !tunnel.IsInternetIPv4(dst) || dst == e.Local || dst == e.Router || dst == e.Public || dst == e.Mapped {
		return false
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		if prefix, err := netip.ParsePrefix(address.String()); err == nil && prefix.Contains(dst) {
			return false
		}
	}
	return true
}
