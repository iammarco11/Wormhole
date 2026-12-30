//go:build !windows

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
)

func TestHelperChecksAccessBeforeReadingTunnelRequest(t *testing.T) {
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan error, 1)
	opened := make(chan struct{}, 1)
	go func() {
		done <- serve(ctx, listener, func(ctx context.Context, req request) (runningTunnel, error) {
			opened <- struct{}{}
			return runningTunnel{}, errors.New("unexpected tunnel startup")
		}, func(*net.UnixConn) bool { return false })
	}()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	var dialer net.Dialer
	socket, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = socket.SetDeadline(time.Now().Add(3 * time.Second))
	var reply response
	if err := json.NewDecoder(socket).Decode(&reply); err != nil || !strings.Contains(reply.Error, "active macOS user") {
		t.Fatalf("expected helper to reject the caller before reading a request, got %q, %v", reply.Error, err)
	}
	if len(opened) != 0 {
		t.Fatal("unauthorized caller reached tunnel startup")
	}

	_, err = dial(ctx, path, tunnel.Keys{}, netip.MustParseAddrPort("192.0.2.1:51820"), func(*net.UnixConn) bool { return false })
	if err == nil || !strings.Contains(err.Error(), "could not verify") {
		t.Fatalf("client accepted an untrusted helper: %v", err)
	}
}
