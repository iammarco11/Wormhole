package discovery

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
)

func PublicIPv4(ctx context.Context, local netip.Addr) (netip.Addr, error) {
	dialer := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IP(local.AsSlice())}}
	client := http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.ipify.org", nil)
	if err != nil {
		return netip.Addr{}, err
	}
	reply, err := client.Do(req)
	if err != nil {
		return netip.Addr{}, err
	}
	defer reply.Body.Close()
	if reply.StatusCode != http.StatusOK {
		return netip.Addr{}, errors.New("the public IP lookup did not respond successfully")
	}
	body, err := io.ReadAll(io.LimitReader(reply.Body, 64))
	if err != nil {
		return netip.Addr{}, err
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !tunnel.IsInternetIPv4(addr) {
		return netip.Addr{}, errors.New("the public IP lookup did not return a public IPv4 address")
	}
	return addr, nil
}
