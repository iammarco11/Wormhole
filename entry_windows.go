package main

import (
	"github.com/iammarco11/Wormhole/desktop"
	"github.com/iammarco11/Wormhole/host/windows/service"
	"os"
)

func newPlatformShell(configDir, pairingRoot string) (*desktop.Shell, error) {
	return desktop.NewShell("windows", configDir, pairingRoot, service.Tunnel{}, nil)
}

func runPlatformService() (bool, error) {
	if len(os.Args) == 2 && os.Args[1] == service.GatewayFlag {
		return true, service.RunGatewayService()
	}
	return false, nil
}
