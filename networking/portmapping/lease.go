package portmapping

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

const requestedLifetime = 300

type Lease struct {
	Protocol string
	External netip.AddrPort
	Lifetime time.Duration
	update   func(context.Context, uint16, uint32) (netip.AddrPort, time.Duration, error)
}

func (lease *Lease) Renew(ctx context.Context) error {
	endpoint, lifetime, err := lease.update(ctx, lease.External.Port(), requestedLifetime)
	if err == nil {
		lease.External, lease.Lifetime = endpoint, lifetime
	}
	return err
}

func (lease *Lease) Close(ctx context.Context) error {
	_, _, err := lease.update(ctx, lease.External.Port(), 0)
	return err
}

// Open requests a short UDP lease from the default gateway using one supported protocol.
func Open(ctx context.Context, local, router netip.Addr, port uint16) (*Lease, error) {
	if !local.Is4() || !router.Is4() || router.IsUnspecified() || port == 0 {
		return nil, errors.New("no usable IPv4 router or UDP port")
	}
	if lease, err := openPCP(ctx, local, router, port); err == nil {
		return lease, nil
	}
	if lease, err := openPMP(ctx, local, router, port); err == nil {
		return lease, nil
	}
	return openUPnP(ctx, local, router, port)
}
