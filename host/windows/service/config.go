package service

import (
	"fmt"

	"github.com/iammarco11/Wormhole/core/tunnel"
)

func tunnelConfig(keys tunnel.Keys) []byte {
	return fmt.Appendf(nil, "[Interface]\nPrivateKey = %s\nAddress = %s\nListenPort = %d\nMTU = %d\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n",
		keys.Private, tunnel.HostAddress+"/30", tunnel.ListenPort, tunnel.MTU, keys.Peer, tunnel.ClientPrefix)
}
