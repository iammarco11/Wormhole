//go:build !darwin || !cgo

package macos

import "errors"

func VPNSetup(bool) (string, error) {
	return "", errors.New("VPN helper setup requires the packaged macOS app")
}
