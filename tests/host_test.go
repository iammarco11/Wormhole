package tests

import (
	"strings"
	"testing"

	"github.com/iammarco11/Wormhole/core/types"
)

func TestPairingSessionClosesWithoutApproving(t *testing.T) {
	host := newPairingShell(t, "windows")
	client := newPairingShell(t, "darwin")
	if _, err := host.CreatePairingInvitation(); err == nil {
		t.Fatal("closed session issued an invitation")
	}

	if _, err := host.SetPairingOpen(true); err != nil {
		t.Fatal(err)
	}
	invite, err := host.CreatePairingInvitation()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.SetPairingOpen(true); err != nil {
		t.Fatal(err)
	}
	if again, err := host.CreatePairingInvitation(); err != nil || again != invite {
		t.Fatal("opening an active session must keep its invitation")
	}

	_, clientState := pairClientForTest(t, host, client)
	if _, err := host.ImportPairingResponse(clientState.Client.Response); err != nil {
		t.Fatal(err)
	}
	stopped, err := host.SetPairingOpen(false)
	if err != nil {
		t.Fatal(err)
	}
	if stopped.Hosting != types.HostingStopped || stopped.PeerApproval != types.PeerUnpaired ||
		stopped.Host.PeerName != "" {
		t.Fatalf("closed session retained pairing state: %+v", stopped)
	}
	if _, err := host.ReviewPairingRequest(true); err == nil {
		t.Fatal("closed pending request was still approvable")
	}
}

func TestPairingDeclineAllowsAnotherResponse(t *testing.T) {
	host := newPairingShell(t, "windows")
	client := newPairingShell(t, "darwin")
	_, clientState := pairClientForTest(t, host, client)
	if _, err := host.ImportPairingResponse(clientState.Client.Response); err != nil {
		t.Fatal(err)
	}
	declined, err := host.ReviewPairingRequest(false)
	if err != nil {
		t.Fatal(err)
	}
	if declined.PeerApproval != types.PeerUnpaired || declined.Host.PeerName != "" {
		t.Fatalf("declined client is still listed: %+v", declined)
	}
	if _, err := host.ImportPairingResponse(clientState.Client.Response); err != nil {
		t.Fatal(err)
	}
}

func TestClientRejectsHostPairingActions(t *testing.T) {
	client := newPairingShell(t, "darwin")
	for _, action := range []func() (types.WorkflowState, error){
		func() (types.WorkflowState, error) { return client.SetPairingOpen(true) },
		func() (types.WorkflowState, error) { return client.ImportPairingResponse("") },
		func() (types.WorkflowState, error) { return client.ReviewPairingRequest(true) },
		client.RevokePeer,
	} {
		_, err := action()
		if err == nil || !strings.Contains(err.Error(), "available on the host") {
			t.Fatalf("expected a host-only error, got %v", err)
		}
	}
}
