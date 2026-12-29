package tests

import (
	"strings"
	"testing"

	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/desktop"
)

func TestDemoConnectionUsesEndpointOverrideWithoutRePairing(t *testing.T) {
	client, invitation := importTestHost(t, "203.0.113.10:51820")
	imported, err := client.State()
	if err != nil {
		t.Fatal(err)
	}
	connected, err := client.ConnectDemo(false)
	if err != nil {
		t.Fatal(err)
	}
	if connected.Connection != types.ConnectionConnected || connected.Demo.Endpoint != "203.0.113.10:51820" {
		t.Fatalf("expected a simulated connection to the invitation endpoint: %+v", connected)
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
	if active.Workflow.Demo != connected.Demo || active.Workflow.Client != imported.Workflow.Client {
		t.Fatalf("saving the endpoint changed the active session: %+v", active.Workflow)
	}

	disconnected, err := client.DisconnectDemo()
	if err != nil {
		t.Fatal(err)
	}
	if disconnected.Connection != types.ConnectionDisconnected || disconnected.Demo != (types.DemoConnection{}) ||
		disconnected.Client != imported.Workflow.Client {
		t.Fatalf("disconnect lost the pairing or retained the connection: %+v", disconnected)
	}
	next, err := client.ConnectDemo(false)
	if err != nil {
		t.Fatal(err)
	}
	if next.Connection != types.ConnectionConnected || next.Demo.Endpoint != override.Endpoint ||
		next.Client != imported.Workflow.Client {
		t.Fatalf("reconnect did not use the override with the same host: %+v", next)
	}

	if _, err := client.DisconnectDemo(); err != nil {
		t.Fatal(err)
	}
	override.Endpoint = ""
	if _, err := client.SaveProfile(override); err != nil {
		t.Fatal(err)
	}
	fallback, err := client.ConnectDemo(false)
	if err != nil {
		t.Fatal(err)
	}
	if fallback.Demo.Endpoint != connected.Demo.Endpoint {
		t.Fatalf("cleared override did not restore the invitation endpoint: %+v", fallback.Demo)
	}
}

func TestDemoConnectionFailureAndRetry(t *testing.T) {
	client, _ := importTestHost(t, "203.0.113.10:51820")
	failed, err := client.ConnectDemo(true)
	if err != nil {
		t.Fatal(err)
	}
	if failed.Connection != types.ConnectionFailed || !strings.Contains(failed.Demo.Failure, "simulated host") {
		t.Fatalf("expected a simulated failure: %+v", failed)
	}
	retry, err := client.ConnectDemo(false)
	if err != nil {
		t.Fatal(err)
	}
	if retry.Connection != types.ConnectionConnected || retry.Demo.Failure != "" || retry.Client != failed.Client {
		t.Fatalf("retry did not clear the failure and preserve pairing: %+v", retry)
	}
}

func TestDemoConnectionRequiresClientInvitationAndEndpoint(t *testing.T) {
	host := newPairingShell(t, "windows")
	if _, err := host.ConnectDemo(false); err == nil {
		t.Fatal("host accepted a client connection action")
	}
	unpaired := newPairingShell(t, "darwin")
	if _, err := unpaired.ConnectDemo(false); err == nil {
		t.Fatal("client connected without an imported host")
	}
	client, _ := importTestHost(t, "")
	state, err := client.ConnectDemo(false)
	if err != nil {
		t.Fatal(err)
	}
	if state.Connection != types.ConnectionFailed || !strings.Contains(state.Demo.Failure, "add an endpoint") {
		t.Fatalf("expected a missing endpoint failure: %+v", state)
	}
}

func importTestHost(t *testing.T, endpoint string) (*desktop.Shell, string) {
	t.Helper()
	host := newPairingShell(t, "windows")
	client := newPairingShell(t, "darwin")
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
