//go:build !windows && !darwin

package main

import (
	"runtime"

	"github.com/iammarco11/Wormhole/desktop"
)

func newPlatformShell(configDir, pairingRoot string) (*desktop.Shell, error) {
	return desktop.NewShell(runtime.GOOS, configDir, pairingRoot, nil, nil)
}

func runPlatformService() (bool, error) {
	return false, nil
}
