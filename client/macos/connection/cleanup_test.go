//go:build !windows

package connection

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/iammarco11/Wormhole/core/tunnel"
)

func TestDisconnectReportsHelperCleanupError(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "wormhole-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "helper.sock")
	listener, err := listen(path)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	cleanupErr := errors.New("could not release the packet filter")
	go func() {
		stopped <- serve(ctx, listener, func(context.Context, request) (runningTunnel, error) {
			return runningTunnel{close: func() error { return cleanupErr }}, nil
		})
	}()
	defer func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()

	active, err := dial(path, tunnel.Keys{}, netip.MustParseAddrPort("192.0.2.1:51820"))
	if err != nil {
		t.Fatal(err)
	}
	if err := active.Close(); err == nil || err.Error() != cleanupErr.Error() {
		t.Fatalf("disconnect error = %v, want %v", err, cleanupErr)
	}
}
