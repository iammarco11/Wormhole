package diagnostics

import (
	"net/netip"
	"strings"
	"testing"
)

func TestRemoteEndpoint(t *testing.T) {
	local := netip.MustParseAddr("192.168.10.3")
	router := netip.MustParseAddr("192.168.10.1")
	public := netip.MustParseAddr("198.20.1.2")

	mapped := Endpoint(local, router, public, "PCP", netip.MustParseAddrPort("198.20.1.2:45000"))
	if mapped.PublicEndpoint != "198.20.1.2:45000" || !strings.Contains(mapped.Detail, "handshake") {
		t.Fatalf("the router mapping should report its chosen port and require a handshake: %+v", mapped)
	}
	upstream := Endpoint(local, router, public, "UPnP", netip.MustParseAddrPort("100.64.12.1:51820"))
	if upstream.PublicEndpoint != "" || !strings.Contains(upstream.Detail, "Carrier-grade NAT") {
		t.Fatalf("the CGNAT mapping should not be presented as a public endpoint: %+v", upstream)
	}
	doubleNAT := Endpoint(local, router, public, "NAT-PMP", netip.MustParseAddrPort("198.20.1.4:51820"))
	if doubleNAT.PublicEndpoint != "" || !strings.Contains(doubleNAT.Detail, "upstream") {
		t.Fatalf("a mismatched WAN address should report upstream NAT: %+v", doubleNAT)
	}
	manual := Endpoint(local, router, public, "", netip.AddrPort{})
	if manual.PublicEndpoint != "198.20.1.2:51820" || !strings.Contains(manual.Detail, "192.168.10.3:51820") {
		t.Fatalf("manual configuration should show the public candidate and LAN target: %+v", manual)
	}
}
