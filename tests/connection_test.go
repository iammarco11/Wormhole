package tests

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/iammarco11/Wormhole/client/macos/connection"
	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/desktop"
)

func TestClientTunnelUsesEndpointOverrideWithoutRePairing(t *testing.T) {
	client, invitation := importTestHost(t, "203.0.113.10:51820", testDialer)
	imported, err := client.State()
	if err != nil {
		t.Fatal(err)
	}
	connected, err := client.Connect()
	if err != nil {
		t.Fatal(err)
	}
	if connected.Connection != types.ConnectionConnected || connected.Tunnel.Endpoint != "203.0.113.10:51820" {
		t.Fatalf("expected a tunnel connection to the invitation endpoint: %+v", connected)
	}
	if _, err := client.ImportPairingInvitation(invitation); err == nil {
		t.Fatal("a connected client accepted a replacement invitation")
	}

	override := types.DeviceProfile{Name: "Travel Mac", Endpoint: "198.51.100.12:51900"}
	if _, err := client.SaveProfile(override); err != nil {
		t.Fatal(err)
	}
	active, err := client.State()
	if err != nil {
		t.Fatal(err)
	}
	if active.Workflow.Tunnel != connected.Tunnel || active.Workflow.Client != imported.Workflow.Client {
		t.Fatalf("saving the endpoint changed the active session: %+v", active.Workflow)
	}

	disconnected, err := client.Disconnect()
	if err != nil {
		t.Fatal(err)
	}
	if disconnected.Connection != types.ConnectionDisconnected || disconnected.Tunnel != (types.ClientTunnel{}) ||
		disconnected.Client != imported.Workflow.Client {
		t.Fatalf("disconnect lost the pairing or retained the connection: %+v", disconnected)
	}
	next, err := client.Connect()
	if err != nil {
		t.Fatal(err)
	}
	if next.Connection != types.ConnectionConnected || next.Tunnel.Endpoint != override.Endpoint ||
		next.Client != imported.Workflow.Client {
		t.Fatalf("reconnect did not use the override with the same host: %+v", next)
	}

	if _, err := client.Disconnect(); err != nil {
		t.Fatal(err)
	}
	override.Endpoint = ""
	if _, err := client.SaveProfile(override); err != nil {
		t.Fatal(err)
	}
	fallback, err := client.Connect()
	if err != nil {
		t.Fatal(err)
	}
	if fallback.Tunnel.Endpoint != connected.Tunnel.Endpoint {
		t.Fatalf("cleared override did not restore the invitation endpoint: %+v", fallback.Tunnel)
	}
}

func TestClientTunnelFailureAndRetry(t *testing.T) {
	shouldFail := true
	client, _ := importTestHost(t, "203.0.113.10:51820", func(keys tunnel.Keys, endpoint netip.AddrPort) (connection.Session, error) {
		if shouldFail {
			return nil, errors.New("host did not respond")
		}
		return testDialer(keys, endpoint)
	})
	failed, err := client.Connect()
	if err != nil {
		t.Fatal(err)
	}
	if failed.Connection != types.ConnectionFailed || !strings.Contains(failed.Tunnel.Failure, "host did not respond") {
		t.Fatalf("expected a connection failure: %+v", failed)
	}
	shouldFail = false
	retry, err := client.Connect()
	if err != nil {
		t.Fatal(err)
	}
	if retry.Connection != types.ConnectionConnected || retry.Tunnel.Failure != "" || retry.Client != failed.Client {
		t.Fatalf("retry did not clear the failure and preserve pairing: %+v", retry)
	}
}

func TestClientTunnelRequiresClientInvitationAndEndpoint(t *testing.T) {
	host := newPairingShell(t, "windows")
	if _, err := host.Connect(); err == nil {
		t.Fatal("host accepted a client connection action")
	}
	unpaired := newTestClient(t, t.TempDir(), testDialer)
	if _, err := unpaired.Connect(); err == nil {
		t.Fatal("client connected without an imported host")
	}
	client, _ := importTestHost(t, "", testDialer)
	state, err := client.Connect()
	if err != nil {
		t.Fatal(err)
	}
	if state.Connection != types.ConnectionFailed || !strings.Contains(state.Tunnel.Failure, "enter a reachable IPv4") {
		t.Fatalf("expected a missing endpoint failure: %+v", state)
	}
}

func importTestHost(t *testing.T, endpoint string, dialer connection.Dialer) (*desktop.Shell, string) {
	t.Helper()
	host := newPairingShell(t, "windows")
	client := newTestClient(t, t.TempDir(), dialer)
	if _, err := host.SaveProfile(types.DeviceProfile{Name: "Home PC", Endpoint: endpoint}); err != nil {
		t.Fatal(err)
	}
	if _, err := host.SetPairingOpen(true); err != nil {
		t.Fatal(err)
	}
	invitation, err := host.CreatePairingInvitation()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ImportPairingInvitation(invitation); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReviewHostKey(true); err != nil {
		t.Fatal(err)
	}
	return client, invitation
}

func TestClientTunnelReportsHelperExit(t *testing.T) {
	active := &localSession{done: make(chan struct{})}
	client, _ := importTestHost(t, "203.0.113.10:51820", func(tunnel.Keys, netip.AddrPort) (connection.Session, error) {
		return active, nil
	})
	if _, err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	active.Close()
	state := shellState(t, client).Workflow
	if state.Connection != types.ConnectionFailed || state.Tunnel.Failure != "the tunnel helper disconnected" ||
		state.Client.HostName == "" {
		t.Fatalf("unexpected state after helper exit: %+v", state)
	}
}

func TestClientTunnelReportsFailedCleanup(t *testing.T) {
	cleanupErr := errors.New("could not release the packet filter")
	active := &localSession{done: make(chan struct{}), closeErr: cleanupErr}
	client, _ := importTestHost(t, "203.0.113.10:51820", func(tunnel.Keys, netip.AddrPort) (connection.Session, error) {
		return active, nil
	})
	if _, err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	state, err := client.Disconnect()
	if err != nil || state.Connection != types.ConnectionFailed || state.Tunnel.Failure != cleanupErr.Error() {
		t.Fatalf("disconnect did not report the cleanup failure: %+v, %v", state, err)
	}
}

type localSession struct {
	done     chan struct{}
	closeErr error
}

func (local *localSession) Done() <-chan struct{} {
	return local.done
}

func (local *localSession) Close() error {
	close(local.done)
	return local.closeErr
}

func testDialer(tunnel.Keys, netip.AddrPort) (connection.Session, error) {
	return &localSession{done: make(chan struct{})}, nil
}

func newTestClient(t *testing.T, dir string, dialer connection.Dialer) *desktop.Shell {
	t.Helper()
	client, err := desktop.NewShell("darwin", dir, dir, nil, dialer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = desktop.CloseShell(client) })
	return client
}
