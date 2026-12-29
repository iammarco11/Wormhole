package tests

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"testing/synctest"
	"time"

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
	connected, err := connectClient(t, client)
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
	next, err := connectClient(t, client)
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
	fallback, err := connectClient(t, client)
	if err != nil {
		t.Fatal(err)
	}
	if fallback.Tunnel.Endpoint != connected.Tunnel.Endpoint {
		t.Fatalf("cleared override did not restore the invitation endpoint: %+v", fallback.Tunnel)
	}
}

func TestClientTunnelFailureAndRetry(t *testing.T) {
	shouldFail := true
	client, _ := importTestHost(t, "203.0.113.10:51820", func(ctx context.Context, keys tunnel.Keys, endpoint netip.AddrPort) (connection.Session, error) {
		if shouldFail {
			return nil, errors.New("host did not respond")
		}
		return testDialer(ctx, keys, endpoint)
	})
	failed, err := connectClient(t, client)
	if err != nil {
		t.Fatal(err)
	}
	if failed.Connection != types.ConnectionFailed || !strings.Contains(failed.Tunnel.Failure, "host did not respond") {
		t.Fatalf("expected a connection failure: %+v", failed)
	}
	shouldFail = false
	retry, err := connectClient(t, client)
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
	state, err := connectClient(t, client)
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
	client, _ := importTestHost(t, "203.0.113.10:51820", func(context.Context, tunnel.Keys, netip.AddrPort) (connection.Session, error) {
		return active, nil
	})
	if _, err := connectClient(t, client); err != nil {
		t.Fatal(err)
	}
	active.Close()
	state := waitForConnection(t, client, types.ConnectionFailed)
	if state.Tunnel.Failure != "the tunnel helper disconnected" ||
		state.Client.HostName == "" {
		t.Fatalf("unexpected state after helper exit: %+v", state)
	}
}

func TestClientTunnelReportsFailedCleanup(t *testing.T) {
	cleanupErr := errors.New("could not release the packet filter")
	active := &localSession{done: make(chan struct{}), closeErr: cleanupErr}
	client, _ := importTestHost(t, "203.0.113.10:51820", func(context.Context, tunnel.Keys, netip.AddrPort) (connection.Session, error) {
		return active, nil
	})
	if _, err := connectClient(t, client); err != nil {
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
	lossErr  error
}

func (local *localSession) Done() <-chan struct{} {
	return local.done
}

func (local *localSession) Err() error {
	return local.lossErr
}

func (local *localSession) Close() error {
	close(local.done)
	return local.closeErr
}

func testDialer(context.Context, tunnel.Keys, netip.AddrPort) (connection.Session, error) {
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

func connectClient(t *testing.T, client *desktop.Shell) (types.WorkflowState, error) {
	t.Helper()
	state, err := client.Connect()
	if err != nil || state.Connection != types.ConnectionConnecting {
		return state, err
	}
	deadline := time.After(2 * time.Second)
	for state.Connection == types.ConnectionConnecting {
		select {
		case <-deadline:
			t.Fatal("the initial connection did not settle")
		case <-time.After(time.Millisecond):
			state = shellState(t, client).Workflow
		}
	}
	return state, nil
}

func waitForConnection(t *testing.T, client *desktop.Shell, expected string) types.WorkflowState {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		state := shellState(t, client).Workflow
		if state.Connection == expected {
			return state
		}
		select {
		case <-deadline:
			t.Fatalf("connection = %q, want %q", state.Connection, expected)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestClientConnectionStopsAfterEightRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts []time.Time
		client, _ := importTestHost(t, "203.0.113.10:51820", func(ctx context.Context, _ tunnel.Keys, _ netip.AddrPort) (connection.Session, error) {
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) != connection.AttemptTimeout {
				t.Errorf("attempt deadline = %v, want %v from start", deadline, connection.AttemptTimeout)
			}
			attempts = append(attempts, time.Now())
			return nil, context.DeadlineExceeded
		})
		if _, err := client.Connect(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		delays := []int{1, 2, 4, 8, 16, 30, 30, 30}
		for i, seconds := range delays {
			state := shellState(t, client).Workflow
			wait := time.Duration(seconds) * time.Second
			if state.Connection != types.ConnectionReconnecting || state.Tunnel.RetryAttempt != i+1 ||
				state.Tunnel.RetryAt != time.Now().Add(wait).UnixMilli() {
				t.Fatalf("retry %d was not scheduled correctly: %+v", i+1, state)
			}
			time.Sleep(wait)
			synctest.Wait()
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		state := shellState(t, client).Workflow
		if len(attempts) != 9 || state.Connection != types.ConnectionFailed || !strings.Contains(state.Tunnel.Failure, "8 retries") {
			t.Fatalf("bounded reconnect made %d attempts and ended in %+v", len(attempts), state)
		}
	})
}

func TestClientCanCancelAnAttemptAndReconnectManually(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		client, _ := importTestHost(t, "203.0.113.10:51820", func(ctx context.Context, _ tunnel.Keys, _ netip.AddrPort) (connection.Session, error) {
			attempts++
			if attempts == 1 {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return &localSession{done: make(chan struct{})}, nil
		})
		if _, err := client.Connect(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		state, err := client.Disconnect()
		if err != nil || state.Connection != types.ConnectionDisconnected {
			t.Fatalf("cancel did not return to disconnected: %+v, %v", state, err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts != 1 {
			t.Fatalf("cancel left %d attempts running", attempts)
		}
		if _, err := client.Connect(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if state := shellState(t, client).Workflow; state.Connection != types.ConnectionConnected || attempts != 2 {
			t.Fatalf("manual restart did not connect: %+v", state)
		}
	})
}

func TestRecoveryReconnectsAndCanBeCanceledAfterAnotherDrop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		first := &localSession{done: make(chan struct{}), lossErr: context.DeadlineExceeded}
		recovered := &localSession{done: make(chan struct{}), lossErr: context.DeadlineExceeded}
		client, _ := importTestHost(t, "203.0.113.10:51820", func(context.Context, tunnel.Keys, netip.AddrPort) (connection.Session, error) {
			attempts++
			if attempts == 1 {
				return first, nil
			}
			return recovered, nil
		})
		if _, err := client.Connect(); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if state := shellState(t, client).Workflow; state.Connection != types.ConnectionConnected {
			t.Fatalf("initial connection failed: %+v", state)
		}
		close(first.done)
		synctest.Wait()
		if state := shellState(t, client).Workflow; state.Connection != types.ConnectionReconnecting || state.Tunnel.RetryAttempt != 1 {
			t.Fatalf("client did not start recovery after the tunnel dropped: %+v", state)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if state := shellState(t, client).Workflow; state.Connection != types.ConnectionConnected || attempts != 2 {
			t.Fatalf("client did not reconnect: %+v", state)
		}
		close(recovered.done)
		synctest.Wait()
		if state := shellState(t, client).Workflow; state.Connection != types.ConnectionReconnecting || state.Tunnel.RetryAttempt != 1 {
			t.Fatalf("successful reconnect did not reset the budget: %+v", state)
		}
		if _, err := client.Disconnect(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if attempts != 2 || shellState(t, client).Workflow.Connection != types.ConnectionDisconnected {
			t.Fatal("cancelled recovery started another connection")
		}
	})
}
