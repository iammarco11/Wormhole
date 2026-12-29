package routing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const anchor = "com.apple/000.wormhole"
const dnsPrimary = "9.9.9.9"
const dnsSecondary = "149.112.112.112"

type CleanupError struct{ error }

type Policy struct {
	cleanup *exec.Cmd
	pipe    io.WriteCloser
	dns     func()
}

type path struct {
	name    string
	gateway string
	host    bool
}

func Install(ctx context.Context, name string, endpoint netip.AddrPort) (_ *Policy, err error) {
	original, err := routeTo(ctx, endpoint.Addr().String())
	if err != nil || original.name == name || original.name == "" {
		return nil, errors.New("could not identify the local network route to the WireGuard endpoint")
	}
	output, err := command(ctx, "/sbin/pfctl", "", "-sr")
	if err != nil || !hasUsableAnchor(output) {
		return nil, errors.New("the macOS packet filter must have its standard com.apple anchor before a full tunnel can start")
	}
	if output, err := command(ctx, "/sbin/pfctl", "", "-a", anchor, "-sr"); err != nil || strings.Contains(output, "block ") {
		return nil, errors.New("another Wormhole packet filter policy is active")
	}
	rules := firewallRules(name, endpoint)
	if _, err := command(ctx, "/sbin/pfctl", rules, "-n", "-a", anchor, "-f", "-"); err != nil {
		return nil, fmt.Errorf("validate the macOS tunnel packet filter: %w", err)
	}

	policy, err := startCleanup(endpoint, original)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, policy.Close())
		}
	}()

	if !original.host {
		args := []string{"-n", "add", "-inet", "-host", endpoint.Addr().String()}
		args = append(args, original.routeArgs()...)
		if _, err := command(ctx, "/sbin/route", "", args...); err != nil {
			return nil, fmt.Errorf("keep the WireGuard endpoint outside the tunnel: %w", err)
		}
		if _, err := io.WriteString(policy.pipe, "route\n"); err != nil {
			_, cleanupErr := command(context.Background(), "/sbin/route", "", append([]string{"-n", "delete", "-inet", "-host", endpoint.Addr().String()}, original.routeArgs()...)...)
			if cleanupErr != nil {
				return nil, CleanupError{errors.Join(err, cleanupErr)}
			}
			return nil, err
		}
	}

	output, err = command(ctx, "/sbin/pfctl", "", "-E")
	token, ok := enableToken(output)
	if !ok {
		return nil, errors.New("could not enable the macOS packet filter with a cleanup reference")
	}
	if _, notifyErr := fmt.Fprintln(policy.pipe, token); notifyErr != nil {
		_, cleanupErr := command(context.Background(), "/sbin/pfctl", "", "-X", token)
		if cleanupErr != nil {
			return nil, CleanupError{errors.Join(notifyErr, cleanupErr)}
		}
		return nil, notifyErr
	}
	if err != nil {
		return nil, fmt.Errorf("enable the macOS packet filter: %w", err)
	}
	if _, err := command(ctx, "/sbin/pfctl", rules, "-a", anchor, "-f", "-"); err != nil {
		return nil, fmt.Errorf("start the macOS tunnel packet filter: %w", err)
	}
	// Existing IPv6 states would otherwise bypass the newly loaded rules.
	if _, err := command(ctx, "/sbin/pfctl", "", "-k", "::/0"); err != nil {
		return nil, fmt.Errorf("clear existing IPv6 packet filter states: %w", err)
	}

	// Split default routes leave the original default in place. The kernel
	// owns these entries for utun and removes them when its socket closes.
	for _, network := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if _, err := command(ctx, "/sbin/route", "", "-n", "add", "-inet", network, "-interface", name); err != nil {
			return nil, fmt.Errorf("route Internet traffic through WireGuard: %w", err)
		}
	}
	for _, addr := range []string{dnsPrimary, dnsSecondary} {
		current, err := routeTo(ctx, addr)
		if err != nil || current.name != name {
			return nil, errors.New("an existing macOS route prevents DNS from using the tunnel")
		}
	}
	current, err := routeTo(ctx, endpoint.Addr().String())
	if err != nil || current.name != original.name {
		return nil, errors.New("the WireGuard endpoint route was captured by the tunnel")
	}
	policy.dns, err = installDNS()
	if err != nil {
		return nil, err
	}
	if err := waitForSystemDNS(ctx); err != nil {
		return nil, err
	}
	return policy, nil
}

func (policy *Policy) Close() error {
	if policy.dns != nil {
		policy.dns()
	}
	if err := errors.Join(policy.pipe.Close(), policy.cleanup.Wait()); err != nil {
		return CleanupError{fmt.Errorf("could not finish macOS route and packet filter cleanup: %w", err)}
	}
	return nil
}

func waitForSystemDNS(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		output, err := command(ctx, "/usr/sbin/scutil", "", "--dns")
		if err == nil && strings.Contains(output, ": "+dnsPrimary) && strings.Contains(output, ": "+dnsSecondary) {
			return nil
		}
		select {
		case <-ctx.Done():
			return errors.New("macOS did not activate the tunnel DNS configuration")
		case <-ticker.C:
		}
	}
}

func CheckInternet(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	results := make(chan error, 2)
	for _, address := range []string{dnsPrimary, dnsSecondary} {
		go func() {
			dialer := net.Dialer{}
			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return dialer.DialContext(ctx, network, net.JoinHostPort(address, "53"))
				},
			}
			_, err := resolver.LookupIP(ctx, "ip4", "example.com.")
			results <- err
		}()
	}
	for range 2 {
		if err := <-results; err == nil {
			return nil
		}
	}
	return errors.New("WireGuard is reachable, but DNS through the Windows gateway did not respond")
}

func routeTo(ctx context.Context, address string) (path, error) {
	output, err := command(ctx, "/sbin/route", "", "-n", "get", "-inet", address)
	if err != nil {
		return path{}, err
	}
	var route path
	for line := range strings.SplitSeq(output, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "interface":
			route.name = value
		case "gateway":
			if addr, err := netip.ParseAddr(value); err == nil && addr.Is4() {
				route.gateway = addr.String()
			}
		case "flags":
			for flag := range strings.SplitSeq(strings.Trim(value, "<>"), ",") {
				route.host = route.host || flag == "HOST"
			}
		}
	}
	return route, nil
}

func (route path) routeArgs() []string {
	if route.gateway != "" {
		return []string{route.gateway}
	}
	return []string{"-interface", route.name}
}

func hasUsableAnchor(output string) bool {
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimSpace(line)
		if line == `anchor "com.apple/*" all` {
			return true
		}
		if strings.HasPrefix(line, "pass ") && strings.Contains(" "+line+" ", " quick ") {
			return false
		}
	}
	return false
}

func firewallRules(name string, endpoint netip.AddrPort) string {
	return fmt.Sprintf(`table <wormhole_direct> const { 127.0.0.0/8, 255.255.255.255/32, %s/32 }
block drop quick on ! lo0 inet6 all
block drop out quick on ! %s inet from any to ! <wormhole_direct>
block drop out quick on ! %s inet proto tcp from any to %s
block drop out quick on ! %s inet proto udp from any to %s port != %d
`, endpoint.Addr(), name, name, endpoint.Addr(), name, endpoint.Addr(), endpoint.Port())
}

func enableToken(output string) (string, bool) {
	for line := range strings.SplitSeq(output, "\n") {
		key, value, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(key) == "Token" {
			token := strings.TrimSpace(value)
			if _, err := strconv.ParseUint(token, 10, 64); err == nil {
				return token, true
			}
		}
	}
	return "", false
}

func startCleanup(endpoint netip.AddrPort, original path) (*Policy, error) {
	// The child receives EOF on normal close or if the helper is killed.
	// Only the named anchor, its PF reference, and the pinned route are released.
	const script = `
trap "" HUP INT TERM
token=
pinned=
while IFS= read -r value; do
    if [ "$value" = route ]; then pinned=1; else token=$value; fi
done
anchor=$1
peer=$2
shift 2
failed=0
if [ -n "$pinned" ]; then
    if ! output=$(/sbin/route -q -n delete -inet -host "$peer" "$@" 2>&1); then
        case "$output" in
            *"not in table"*|*"No such process"*) ;;
            *) failed=1 ;;
        esac
    fi
fi
if [ -n "$token" ]; then
    /sbin/pfctl -a "$anchor" -F rules || failed=1
    /sbin/pfctl -a "$anchor" -F Tables || failed=1
    /sbin/pfctl -X "$token" || failed=1
fi
exit "$failed"
`
	args := []string{"-c", script, "wormhole-cleanup", anchor, endpoint.Addr().String()}
	args = append(args, original.routeArgs()...)
	child := exec.Command("/bin/sh", args...)
	child.Env = []string{"LC_ALL=C"}
	child.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	pipe, err := child.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := child.Start(); err != nil {
		pipe.Close()
		return nil, err
	}
	return &Policy{cleanup: child, pipe: pipe}, nil
}

func command(ctx context.Context, executable string, input string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(input)
	result, err := cmd.CombinedOutput()
	if err != nil && len(result) != 0 {
		return string(result), fmt.Errorf("%w: %s", err, strings.TrimSpace(string(result)))
	}
	return string(result), err
}
