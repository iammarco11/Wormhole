package portmapping

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
)

func exchange(ctx context.Context, local, gateway netip.Addr, request []byte) ([]byte, error) {
	dialer := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.IP(local.AsSlice())}}
	ctx, cancel := context.WithTimeout(ctx, 900*time.Millisecond)
	defer cancel()
	conn, err := dialer.DialContext(ctx, "udp4", netip.AddrPortFrom(gateway, 5351).String())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if _, err := conn.Write(request); err != nil {
		return nil, err
	}
	var reply [1100]byte
	size, err := conn.Read(reply[:])
	return reply[:size], err
}

func openPCP(ctx context.Context, local, gateway netip.Addr, port uint16) (*Lease, error) {
	var nonce [12]byte
	_, _ = rand.Read(nonce[:])
	var assignedIP netip.Addr
	update := func(ctx context.Context, external uint16, lifetime uint32) (netip.AddrPort, time.Duration, error) {
		request := make([]byte, 60)
		request[0], request[1], request[36] = 2, 1, 17
		binary.BigEndian.PutUint32(request[4:8], lifetime)
		address := local.As16()
		copy(request[8:24], address[:])
		copy(request[24:36], nonce[:])
		binary.BigEndian.PutUint16(request[40:42], port)
		binary.BigEndian.PutUint16(request[42:44], external)
		if assignedIP.IsValid() {
			address = assignedIP.As16()
			copy(request[44:60], address[:])
		}
		reply, err := exchange(ctx, local, gateway, request)
		if err != nil {
			return netip.AddrPort{}, 0, err
		}
		endpoint, duration, err := parsePCP(reply, nonce, port, lifetime)
		if err == nil && endpoint.IsValid() {
			assignedIP = endpoint.Addr()
		}
		return endpoint, duration, err
	}
	endpoint, duration, err := update(ctx, port, requestedLifetime)
	if err != nil {
		return nil, err
	}
	return &Lease{Protocol: "PCP", External: endpoint, Lifetime: duration, update: update}, nil
}

func parsePCP(reply []byte, nonce [12]byte, port uint16, requested uint32) (netip.AddrPort, time.Duration, error) {
	if len(reply) < 60 || reply[0] != 2 || reply[1] != 0x81 || reply[3] != 0 ||
		!bytes.Equal(reply[24:36], nonce[:]) || reply[36] != 17 || binary.BigEndian.Uint16(reply[40:42]) != port {
		return netip.AddrPort{}, 0, errors.New("the router did not confirm the PCP UDP mapping")
	}
	var raw [16]byte
	copy(raw[:], reply[44:60])
	address := netip.AddrFrom16(raw).Unmap()
	outPort := binary.BigEndian.Uint16(reply[42:44])
	duration := binary.BigEndian.Uint32(reply[4:8])
	if requested == 0 {
		if duration != 0 {
			return netip.AddrPort{}, 0, errors.New("the router did not remove the PCP lease")
		}
		return netip.AddrPort{}, 0, nil
	}
	if !address.Is4() || address.IsUnspecified() || outPort == 0 || duration == 0 {
		return netip.AddrPort{}, 0, errors.New("the PCP mapping did not include a usable IPv4 endpoint")
	}
	return netip.AddrPortFrom(address, outPort), time.Duration(duration) * time.Second, nil
}

func openPMP(ctx context.Context, local, gateway netip.Addr, port uint16) (*Lease, error) {
	externalAddr := func(ctx context.Context) (netip.Addr, error) {
		res, err := exchange(ctx, local, gateway, []byte{0, 0})
		if err != nil {
			return netip.Addr{}, err
		}
		if len(res) != 12 || res[0] != 0 || res[1] != 128 || binary.BigEndian.Uint16(res[2:4]) != 0 {
			return netip.Addr{}, errors.New("the router did not report a NAT-PMP WAN address")
		}
		return netip.AddrFrom4([4]byte(res[8:12])), nil
	}

	update := func(ctx context.Context, external uint16, lifetime uint32) (netip.AddrPort, time.Duration, error) {
		var address netip.Addr
		if lifetime != 0 {
			var err error
			address, err = externalAddr(ctx)
			if err != nil || address.IsUnspecified() {
				return netip.AddrPort{}, 0, errors.New("the router did not provide an IPv4 NAT-PMP address")
			}
		}
		request := make([]byte, 12)
		request[1] = 1
		binary.BigEndian.PutUint16(request[4:6], port)
		if lifetime != 0 {
			binary.BigEndian.PutUint16(request[6:8], external)
		}
		binary.BigEndian.PutUint32(request[8:12], lifetime)
		reply, err := exchange(ctx, local, gateway, request)
		if err != nil {
			return netip.AddrPort{}, 0, err
		}
		if len(reply) != 16 || reply[0] != 0 || reply[1] != 129 || binary.BigEndian.Uint16(reply[2:4]) != 0 ||
			binary.BigEndian.Uint16(reply[8:10]) != port {
			return netip.AddrPort{}, 0, errors.New("the router did not confirm the NAT-PMP UDP mapping")
		}
		duration := binary.BigEndian.Uint32(reply[12:16])
		port := binary.BigEndian.Uint16(reply[10:12])
		if lifetime == 0 {
			if duration == 0 {
				return netip.AddrPort{}, 0, nil
			}
			return netip.AddrPort{}, 0, errors.New("the router did not remove the NAT-PMP lease")
		}
		if port == 0 || duration == 0 {
			return netip.AddrPort{}, 0, errors.New("the NAT-PMP mapping has no usable lease")
		}
		return netip.AddrPortFrom(address, port), time.Duration(duration) * time.Second, nil
	}
	endpoint, duration, err := update(ctx, port, requestedLifetime)
	if err != nil {
		return nil, err
	}
	return &Lease{Protocol: "NAT-PMP", External: endpoint, Lifetime: duration, update: update}, nil
}
