package connection

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

func RunHelper(ctx context.Context, uid int) error {
	if os.Geteuid() != 0 || uid <= 0 {
		return errors.New("run the helper with sudo as the macOS user who will connect")
	}

	// The helper does not accept runtime paths from the desktop or from its environment.
	os.Unsetenv("WG_TUN_NAME_FILE")
	unix.Umask(0o077)
	path := socketPath(uid)
	lockFD, err := unix.Open(path+".lock", unix.O_CREAT|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Close(lockFD)
	if err := unix.Flock(lockFD, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("a Wormhole tunnel helper is already running for this user")
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("the Wormhole helper socket path is occupied")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := listen(path)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	if err := os.Chown(path, uid, -1); err != nil {
		return err
	}
	return serve(ctx, listener, startNative)
}

func startNative(ctx context.Context, req request) (func(), error) {
	if _, err := ParseEndpoint(req.Endpoint); err != nil {
		return nil, err
	}
	network, err := tun.CreateTUN("utun", tunnel.MTU)
	if err != nil {
		return nil, fmt.Errorf("create the macOS tunnel interface: %w", err)
	}
	if err := configureInterface(ctx, network); err != nil {
		network.Close()
		return nil, err
	}
	return startEngine(ctx, network, req)
}

func configureInterface(ctx context.Context, network tun.Device) error {
	name, err := network.Name()
	if err != nil {
		return err
	}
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
