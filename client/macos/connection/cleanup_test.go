//go:build !windows

package connection

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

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
		}, nil)
	}()
	defer func() {
		cancel()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()

	active, err := dial(ctx, path, tunnel.Keys{}, netip.MustParseAddrPort("192.0.2.1:51820"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := active.Close(); err == nil || err.Error() != cleanupErr.Error() {
		t.Fatalf("disconnect error = %v, want %v", err, cleanupErr)
	}
}

func TestStartupCancellationWaitsForConfirmedCleanup(t *testing.T) {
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

	helperCtx, stop := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	started, cleaned := make(chan struct{}), make(chan struct{})
	go func() {
		stopped <- serve(helperCtx, listener, func(ctx context.Context, _ request) (runningTunnel, error) {
			close(started)
			<-ctx.Done()
			close(cleaned)
			return runningTunnel{}, ctx.Err()
		}, nil)
	}()
	defer func() {
		stop()
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := dial(ctx, path, tunnel.Keys{}, netip.MustParseAddrPort("192.0.2.1:51820"), nil)
		result <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("the helper did not start its connection")
	}
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel returned %v before a confirmed cleanup", err)
	}
	select {
	case <-cleaned:
	default:
		t.Fatal("the client returned before the helper cleaned up")
	}
}

func listen(path string) (*net.UnixListener, error) {
	return net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
}
