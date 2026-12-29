// Package tunnel contains the addresses and settings shared by the two WireGuard peers.
package tunnel

import "golang.zx2c4.com/wireguard/wgctrl/wgtypes"

const (
	ListenPort     = 51820
	WindowsAdapter = "WormholeV1"
	MTU            = 1420
	HostAddress    = "10.203.217.1"
	ClientAddress  = "10.203.217.2"
	HostPrefix     = HostAddress + "/32"
	ClientPrefix   = ClientAddress + "/32"
)

type Keys struct {
	Private wgtypes.Key
	Peer    wgtypes.Key
}
