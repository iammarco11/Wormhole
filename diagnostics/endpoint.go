package diagnostics

import (
	"fmt"
	"net/netip"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/core/types"
)

func Endpoint(local, router, public netip.Addr, mapping string, external netip.AddrPort) types.HostNetwork {
	report := types.HostNetwork{Mapping: mapping}
	if !local.Is4() {
		report.Detail = "No IPv4 Internet uplink was found. Check the Windows host's network connection."
		return report
	}
	report.LANEndpoint = netip.AddrPortFrom(local, tunnel.ListenPort).String()
	if router.IsValid() && !router.IsUnspecified() {
		report.RouterIP = router.String()
	}
	if external.IsValid() {
		wan := external.Addr()
		report.WANIP = wan.String()
		if !tunnel.IsInternetIPv4(wan) || (public.IsValid() && public != wan) {
			report.Detail = "The router mapping ends behind another NAT. Check the upstream router or ask the ISP about public IPv4. Carrier-grade NAT can prevent direct connections."
			return report
		}
		report.PublicEndpoint = external.String()
		report.Detail = "The router granted a UDP mapping. Test from another network by connecting with the paired client. A WireGuard handshake confirms reachability."
		return report
	}
	if public.IsValid() {
		report.PublicEndpoint = netip.AddrPortFrom(public, tunnel.ListenPort).String()
	}
	if public.IsValid() && public == local {
		report.Detail = "The host has a public IPv4 address. Try this endpoint from another network and confirm a WireGuard handshake."
		return report
	}
	locator := "your router"
	if report.RouterIP != "" {
		locator = "the router at " + report.RouterIP
	}
	report.Detail = fmt.Sprintf("No automatic UDP mapping. In %s, forward external UDP %d to %s, or use an existing forward. If you choose another external port, enter it in the client endpoint override. If the router WAN address is private or differs from the public IPv4, check for upstream NAT or CGNAT.", locator, tunnel.ListenPort, report.LANEndpoint)
	if !public.IsValid() {
		report.Detail += " Enter the public IPv4 manually if the automatic lookup is unavailable."
	}
	return report
}
