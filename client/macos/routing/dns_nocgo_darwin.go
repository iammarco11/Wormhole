//go:build !cgo

package routing

import "errors"

func installDNS() (func(), error) {
	return nil, errors.New("build the macOS helper with CGO_ENABLED=1 for SystemConfiguration DNS")
}
