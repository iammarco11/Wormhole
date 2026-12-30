package gateway

import (
	"errors"
	"syscall"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

var isolationLayer = wf.SublayerID(windows.GUID{
	Data1: 0x6005838e, Data2: 0x0e37, Data3: 0x4e3e,
	Data4: [8]byte{0xa1, 0x9c, 0xed, 0x8a, 0x9c, 0x0f, 0x79, 0x17},
})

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
