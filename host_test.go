package main

import (
	"strings"
	"testing"
)

func TestDemoHostLifecycle(t *testing.T) {
	host, err := newShell("windows", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	check := func(state WorkflowState, err error) WorkflowState {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return state
	}

	if _, err := host.RequestDemoPairing(); err == nil {
		t.Fatal("stopped host accepted a request")
	}
	started := check(host.SetDemoHosting(true))
	if started.Hosting != hostingActive || !strings.HasPrefix(started.Host.Invitation, "wormhole-demo-v1:") {
		t.Fatalf("start did not issue an invitation: %+v", started)
	}
	if again := check(host.SetDemoHosting(true)); again.Host.Invitation != started.Host.Invitation {
		t.Fatal("starting an active session replaced its invitation")
	}

	pending := check(host.RequestDemoPairing())
	if pending.PeerApproval != peerPending || pending.Host.PeerName != "Demo Mac" {
		t.Fatalf("request did not create a pending peer: %+v", pending)
	}
	if _, err := host.RequestDemoPairing(); err == nil {
		t.Fatal("a second request replaced the pending request")
	}
	approved := check(host.ReviewDemoRequest(true))
	if approved.PeerApproval != peerApproved || approved.Host.PeerName != pending.Host.PeerName {
		t.Fatalf("review did not approve the pending peer: %+v", approved)
	}
	if _, err := host.RequestDemoPairing(); err == nil {
		t.Fatal("an approved client did not prevent a second request")
	}

	stopped := check(host.SetDemoHosting(false))
	if stopped.Hosting != hostingStopped || stopped.Host.Invitation != "" || stopped.PeerApproval != peerApproved {
		t.Fatalf("stopping did not clear the invitation or preserve the approval: %+v", stopped)
	}
	revoked := check(host.RevokeDemoPeer())
	if revoked.PeerApproval != peerUnpaired || revoked.Host.PeerName != "" {
		t.Fatalf("revoking did not clear the approval: %+v", revoked)
	}
	restarted := check(host.SetDemoHosting(true))
	if restarted.Host.Invitation == "" || restarted.Host.Invitation == started.Host.Invitation {
		t.Fatal("a new hosting session did not get a new invitation")
	}

	visible, err := host.State()
	if err != nil {
		t.Fatal(err)
	}
	if visible.Workflow != restarted {
		t.Fatalf("State() = %+v, want %+v", visible.Workflow, restarted)
	}
}

func TestDemoRequestCanBeDeclinedOrClearedByStopping(t *testing.T) {
	for _, action := range []struct {
		name string
		run  func(*Shell) (WorkflowState, error)
	}{
		{"decline", func(host *Shell) (WorkflowState, error) { return host.ReviewDemoRequest(false) }},
		{"stop hosting", func(host *Shell) (WorkflowState, error) { return host.SetDemoHosting(false) }},
	} {
		t.Run(action.name, func(t *testing.T) {
			host, err := newShell("windows", t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := host.SetDemoHosting(true); err != nil {
				t.Fatal(err)
			}
			if _, err := host.RequestDemoPairing(); err != nil {
				t.Fatal(err)
			}

			state, err := action.run(host)
			if err != nil {
				t.Fatal(err)
			}
			if state.PeerApproval != peerUnpaired || state.Host.PeerName != "" {
				t.Fatalf("pending request was not cleared: %+v", state)
			}
			if _, err := host.ReviewDemoRequest(true); err == nil {
				t.Fatal("a cleared request was still eligible for approval")
			}
		})
	}
}

func TestClientRejectsDemoHostActions(t *testing.T) {
	client, err := newShell("darwin", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, action := range []func() (WorkflowState, error){
		func() (WorkflowState, error) { return client.SetDemoHosting(true) },
		client.RequestDemoPairing,
		func() (WorkflowState, error) { return client.ReviewDemoRequest(true) },
		client.RevokeDemoPeer,
	} {
		_, err := action()
		if err == nil || !strings.Contains(err.Error(), "available on the host") {
			t.Fatalf("expected a host-only error, got %v", err)
		}
	}
}
