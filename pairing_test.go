package main

import (
	"strings"
	"testing"
)

func TestDemoPairingRoundTrip(t *testing.T) {
	host := newPairingShell(t, "windows")
	client := newPairingShell(t, "darwin")
	if _, err := host.CreateDemoInvitation(); err == nil {
		t.Fatal("stopped host issued an invitation")
	}
	if _, err := host.SetDemoHosting(true); err != nil {
		t.Fatal(err)
	}
	if _, err := host.SaveProfile(DeviceProfile{Name: "Home PC", Endpoint: "203.0.113.10:51820"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SaveProfile(DeviceProfile{Name: "Travel Mac"}); err != nil {
		t.Fatal(err)
	}

	invitation, err := host.CreateDemoInvitation()
	if err != nil {
		t.Fatal(err)
	}
	imported, err := client.ImportDemoInvitation(" " + invitation + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if imported.Client.HostName != "Home PC" || imported.Client.Endpoint != "203.0.113.10:51820" ||
		imported.PeerApproval != peerPending || !strings.HasPrefix(imported.Client.Response, demoCodePrefix+"response:") {
		t.Fatalf("unexpected imported invitation: %+v", imported)
	}

	pending, err := host.ImportDemoResponse(imported.Client.Response)
	if err != nil {
		t.Fatal(err)
	}
	if pending.PeerApproval != peerPending || pending.Host.PeerName != "Travel Mac" {
		t.Fatalf("unexpected pairing request: %+v", pending)
	}
	if _, err := host.ImportDemoResponse(imported.Client.Response); err == nil {
		t.Fatal("response replaced an existing pending request")
	}
	approved, err := host.ReviewDemoRequest(true)
	if err != nil {
		t.Fatal(err)
	}
	if approved.PeerApproval != peerApproved || approved.Host.PeerName != "Travel Mac" {
		t.Fatalf("unexpected approved peer: %+v", approved)
	}
}

func TestDemoPairingRejectsStaleResponse(t *testing.T) {
	host := newPairingShell(t, "windows")
	client := newPairingShell(t, "darwin")
	if _, err := host.SetDemoHosting(true); err != nil {
		t.Fatal(err)
	}
	invitation, err := host.CreateDemoInvitation()
	if err != nil {
		t.Fatal(err)
	}
	imported, err := client.ImportDemoInvitation(invitation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.SetDemoHosting(false); err != nil {
		t.Fatal(err)
	}
	if _, err := host.SetDemoHosting(true); err != nil {
		t.Fatal(err)
	}
	if _, err := host.ImportDemoResponse(imported.Client.Response); err == nil || !strings.Contains(err.Error(), "different hosting session") {
		t.Fatalf("stale response returned %v", err)
	}
	state, err := host.State()
	if err != nil {
		t.Fatal(err)
	}
	if state.Workflow.PeerApproval != peerUnpaired {
		t.Fatalf("stale response changed approval: %+v", state.Workflow)
	}
}

func TestDemoInvitationValidation(t *testing.T) {
	client := newPairingShell(t, "darwin")
	invalidHost, err := encodeDemoCode("invite", demoInvitation{ID: "demo-id", HostName: "Home PC", Endpoint: "no-port"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		code string
		want string
	}{
		{"wormhole-demo-v2:invite:e30", "v1 invite"},
		{demoCodePrefix + "response:e30", "v1 invite"},
		{demoCodePrefix + "invite:?", "malformed"},
		{demoCodePrefix + "invite:e30", "missing a hosting session"},
		{invalidHost, "invalid host profile"},
		{strings.Repeat("x", maxDemoCodeLength+1), "too long"},
	} {
		if _, err := client.ImportDemoInvitation(tc.code); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("invalid invitation returned %v, want %q", err, tc.want)
		}
	}
	state, err := client.State()
	if err != nil {
		t.Fatal(err)
	}
	if state.Workflow.Client != (ClientPairing{}) {
		t.Fatalf("invalid invitations changed the client pairing: %+v", state.Workflow.Client)
	}
}

func newPairingShell(t *testing.T, goos string) *Shell {
	t.Helper()
	shell, err := newShell(goos, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return shell
}
