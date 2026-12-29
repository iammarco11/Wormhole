package gateway

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

var isolationLayer = wf.SublayerID(windows.GUID{
	Data1: 0x6005838e, Data2: 0x0e37, Data3: 0x4e3e,
	Data4: [8]byte{0xa1, 0x9c, 0xed, 0x8a, 0x9c, 0x0f, 0x79, 0x17},
})

func InstallIsolation() error {
	prefixes, err := destinationBlocks()
	if err != nil {
		return err
	}
	session, err := wf.New(&wf.Options{Name: "Wormhole VPN isolation"})
	if err != nil {
		return err
	}
	defer session.Close()
	err = session.AddSublayer(&wf.Sublayer{
		ID: isolationLayer, Name: "Wormhole VPN isolation", Weight: 0xfff0, Persistent: true,
	})
	if err != nil && !errors.Is(err, syscall.Errno(windows.FWP_E_ALREADY_EXISTS)) {
		return err
	}

	remote := &wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: netip.MustParsePrefix(tunnel.ClientPrefix)}
	if err := addBlock(session, "Host services", wf.LayerALEAuthRecvAcceptV4, remote); err != nil {
		return err
	}
	for _, prefix := range prefixes {
		local := &wf.Match{Field: wf.FieldIPLocalAddress, Op: wf.MatchTypeEqual, Value: prefix}
		if err := addBlock(session, "Destination "+prefix.String(), wf.LayerInboundIPPacketV4, remote, local); err != nil {
			return err
		}
	}
	return nil
}

func destinationBlocks() ([]netip.Prefix, error) {
	prefixes := tunnel.NonInternetIPv4()
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, nic := range interfaces {
		addresses, err := nic.Addrs()
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			prefix, err := netip.ParsePrefix(address.String())
			if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 {
				continue
			}
			prefix = prefix.Masked()
			if nic.Name != tunnel.WindowsAdapter && prefix.Overlaps(netip.MustParsePrefix(tunnel.GatewayPrefix)) {
				return nil, fmt.Errorf("the Wormhole tunnel subnet overlaps Windows interface %s", nic.Name)
			}
			prefixes = append(prefixes, prefix)

		}
	}
	return prefixes, nil
}

func addBlock(session *wf.Session, name string, layer wf.LayerID, conditions ...*wf.Match) error {
	value := sha256.Sum256([]byte("Wormhole gateway v1:" + name))
	id := wf.RuleID(windows.GUID{
		Data1: uint32(value[0])<<24 | uint32(value[1])<<16 | uint32(value[2])<<8 | uint32(value[3]),
		Data2: uint16(value[4])<<8 | uint16(value[5]), Data3: uint16(value[6])<<8 | uint16(value[7]),
		Data4: [8]byte(value[8:16]),
	})
	err := session.AddRule(&wf.Rule{
		ID: id, Name: "Wormhole block " + name, Layer: layer, Sublayer: isolationLayer,
		Weight: 100, Conditions: conditions, Action: wf.ActionBlock, Persistent: true, HardAction: true,
	})
	if errors.Is(err, syscall.Errno(windows.FWP_E_ALREADY_EXISTS)) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("install Wormhole traffic isolation: %w", err)
	}
	return nil
}

func RemoveIsolation() error {
	session, err := wf.New(&wf.Options{Name: "Wormhole VPN isolation"})
	if err != nil {
		return err
	}
	defer session.Close()
	rules, err := session.Rules()
	if err != nil {
		return err
	}
	for _, rule := range rules {
		if rule.Sublayer == isolationLayer {
			if err := session.DeleteRule(rule.ID); err != nil {
				return err
			}
		}
	}
	err = session.DeleteSublayer(isolationLayer)
	if errors.Is(err, syscall.Errno(windows.FWP_E_SUBLAYER_NOT_FOUND)) {
		return nil
	}
	return err
}
