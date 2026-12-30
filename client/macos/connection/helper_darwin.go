package connection

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/iammarco11/Wormhole/client/macos/routing"
	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

const helperSocket = "/var/run/com.iammarco11.wormhole.tunnel.sock"

func DialHelper(ctx context.Context, keys tunnel.Keys, endpoint netip.AddrPort) (Session, error) {
	return dial(ctx, helperSocket, keys, endpoint, func(socket *net.UnixConn) bool {
		uid, err := peerUID(socket)
		return err == nil && uid == 0
	})
}

func peerUID(socket *net.UnixConn) (uint32, error) {
	raw, err := socket.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var credentialErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credentialErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credentialErr != nil {
		return 0, credentialErr
	}
	return cred.Uid, nil
}

func startNative(ctx context.Context, req request) (runningTunnel, error) {
	endpoint, err := ParseEndpoint(req.Endpoint)
	if err != nil {
		return runningTunnel{}, err
	}
	network, err := tun.CreateTUN("utun", tunnel.MTU)
	if err != nil {
		return runningTunnel{}, fmt.Errorf("create the macOS tunnel interface: %w", err)
	}
	name, err := network.Name()
	if err != nil {
		network.Close()
		return runningTunnel{}, err
	}
	if err := configureInterface(ctx, name); err != nil {
		network.Close()
		return runningTunnel{}, err
	}

	closeEngine, err := startEngine(ctx, network, req)
	if err != nil {
		return runningTunnel{}, err
	}
	policy, err := routing.Install(ctx, name, endpoint)
	if err != nil {
		closeEngine()
		var cleanup routing.CleanupError
		if errors.As(err, &cleanup) {
			err = cleanupError{err}
		}
		return runningTunnel{}, err
	}
	if err := routing.CheckInternet(ctx); err != nil {
		closeEngine()
		if cleanup := policy.Close(); cleanup != nil {
			return runningTunnel{}, cleanupError{errors.Join(err, cleanup)}
		}
		return runningTunnel{}, retryableError{err}
	}

	health, stop := context.WithCancel(ctx)
	lost := make(chan error, 1)
	go monitorInternet(health, lost)
	return runningTunnel{lost: lost, close: func() error {
		stop()
		closeEngine()
		return policy.Close()
	}}, nil
}

func monitorInternet(ctx context.Context, lost chan<- error) {
	ticker := time.NewTicker(12 * time.Second)
	defer ticker.Stop()
	var failures int
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := routing.CheckInternet(ctx); err == nil {
				failures = 0
			} else if ctx.Err() == nil {
				failures++
				if failures == 2 {
					lost <- retryableError{errors.New("the Windows gateway stopped forwarding traffic")}
					return
				}
			}
		}
	}
}

func configureInterface(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	// The point-to-point address creates a host route owned by this interface.
	// macOS removes it when the tunnel device closes.
	command := exec.CommandContext(ctx, "/sbin/ifconfig", name, "inet", tunnel.ClientAddress, tunnel.HostAddress, "netmask", "255.255.255.255", "up")
	if err := command.Run(); err != nil {
		return fmt.Errorf("configure the macOS tunnel interface: %w", err)
	}
	output, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "-inet", tunnel.HostAddress).Output()
	if err != nil {
		return fmt.Errorf("check the macOS tunnel route: %w", err)
	}
	for line := range strings.SplitSeq(string(output), "\n") {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "interface:"); ok && strings.TrimSpace(value) == name {
			return nil
		}
	}
	return errors.New("the host tunnel address conflicts with an existing route")
}
