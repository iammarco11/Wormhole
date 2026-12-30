package desktop

import (
	"errors"

	"github.com/iammarco11/Wormhole/client/macos"
)

func (s *Shell) VPNSetupStatus() (string, error) {
	if s.client == nil {
		return "", errors.New("VPN setup is only available on the macOS client")
	}
	return macos.VPNSetup(false)
}

func (s *Shell) EnableVPN() (string, error) {
	if s.client == nil {
		return "", errors.New("VPN setup is only available on the macOS client")
	}
	return macos.VPNSetup(true)
}
