package main

import (
	"github.com/iammarco11/Wormhole/desktop"
	"github.com/iammarco11/Wormhole/host/windows/service"
)

func newPlatformShell(configDir, pairingRoot string) (*desktop.Shell, error) {
	return desktop.NewShell("windows", configDir, pairingRoot, service.Tunnel{}, nil)
}
