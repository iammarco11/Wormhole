package main

import (
	"strings"
	"testing"
)

func TestPairingSessionClosesWithoutApproving(t *testing.T) {
	host := newPairingShell(t, "windows")
	client := newPairingShell(t, "darwin")
	if _, err := host.CreatePairingInvitation(); err == nil {
		t.Fatal("closed session issued an invitation")
	}

	started, err := host.SetPairingOpen(true)
	if err != nil {
		t.Fatal(err)
	}
	again, err := host.SetPairingOpen(true)
	if err != nil || again.Host.invitationID != started.Host.invitationID {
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
	if stopped.Hosting != hostingStopped || stopped.PeerApproval != peerUnpaired ||
		stopped.Host.PeerName != "" || stopped.Host.invitationID != "" {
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
	if declined.PeerApproval != peerUnpaired || declined.Host.PeerName != "" {
		t.Fatalf("declined client is still listed: %+v", declined)
	}
	if _, err := host.ImportPairingResponse(clientState.Client.Response); err != nil {
		t.Fatal(err)
	}
}

func TestClientRejectsHostPairingActions(t *testing.T) {
	client := newPairingShell(t, "darwin")
	for _, action := range []func() (WorkflowState, error){
		func() (WorkflowState, error) { return client.SetPairingOpen(true) },
		func() (WorkflowState, error) { return client.ImportPairingResponse("") },
		func() (WorkflowState, error) { return client.ReviewPairingRequest(true) },
		client.RevokePeer,
	} {
		_, err := action()
		if err == nil || !strings.Contains(err.Error(), "available on the host") {
			t.Fatalf("expected a host-only error, got %v", err)
		}
	}
}
