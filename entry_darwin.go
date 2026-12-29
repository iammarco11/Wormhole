package main

import (
	"github.com/iammarco11/Wormhole/client/macos/connection"
	"github.com/iammarco11/Wormhole/desktop"
)

func newPlatformShell(configDir, pairingRoot string) (*desktop.Shell, error) {
	return desktop.NewShell("darwin", configDir, pairingRoot, nil, connection.DialHelper)
}

func runPlatformService() (bool, error) {
	return false, nil
}
