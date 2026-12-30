//go:build cgo

package connection

/*
#cgo LDFLAGS: -framework CoreFoundation -framework SystemConfiguration
#include <errno.h>
#include <launch.h>
#include <stdlib.h>
#include <unistd.h>
#include <SystemConfiguration/SystemConfiguration.h>

static int activate_listener(int *fd) {
	int *fds = NULL;
	size_t count = 0;
	int err = launch_activate_socket("Tunnel", &fds, &count);
	if (err != 0) return err;
	if (count != 1) {
		for (size_t i = 0; i < count; i++) close(fds[i]);
		free(fds);
		return EINVAL;
	}
	*fd = fds[0];
	free(fds);
	return 0;
}

static uid_t console_uid(void) {
	uid_t uid = 0;
	CFStringRef user = SCDynamicStoreCopyConsoleUser(NULL, &uid, NULL);
	if (user == NULL) return 0;
	CFRelease(user);
	return uid;
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func RunHelper(ctx context.Context) error {
	if os.Geteuid() != 0 {
		return errors.New("the VPN helper must run as a macOS system service")
	}
	os.Unsetenv("WG_TUN_NAME_FILE")
	unix.Umask(0o077)
	lock, err := unix.Open("/var/run/wormhole-full-tunnel.lock", unix.O_CREAT|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	defer unix.Close(lock)
	if err := unix.Flock(lock, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return errors.New("a Wormhole tunnel helper is already running on this Mac")
	}

	var fd C.int
	if code := C.activate_listener(&fd); code != 0 {
		return fmt.Errorf("activate the Wormhole VPN service socket: %w", syscall.Errno(code))
	}
	unix.CloseOnExec(int(fd))
	file := os.NewFile(uintptr(fd), "Wormhole VPN service socket")
	listener, err := net.FileListener(file)
	file.Close()
	if err != nil {
		return err
	}
	socket, ok := listener.(*net.UnixListener)
	if !ok {
		listener.Close()
		return errors.New("launchd did not supply a Unix listener")
	}
	socket.SetUnlinkOnClose(false)
	// The launchd socket is reachable by local users. Only the console user may start a tunnel.
	return serve(ctx, socket, startNative, func(peer *net.UnixConn) bool {
		uid, err := peerUID(peer)
		return err == nil && uid != 0 && uid == uint32(C.console_uid())
	})
}
