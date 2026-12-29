package tests

import (
	"errors"
	"testing"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/desktop"
	"github.com/iammarco11/Wormhole/pairing"
)

type hostTunnel struct {
	keys    tunnel.Keys
	running bool
	stopErr error
}

func (host *hostTunnel) Start(keys tunnel.Keys) error {
	host.keys = keys
	host.running = true
	return nil
}

func (host *hostTunnel) Stop() error {
	if host.stopErr != nil {
		return host.stopErr
	}
	host.running = false
	return nil
}

func (host *hostTunnel) Status() (string, error) {
	if host.running {
		return "running", nil
	}
	return "stopped", nil
}

func TestHostTunnelUsesApprovedKeysAndStopsOnRevocation(t *testing.T) {
	service := &hostTunnel{}
	dir := t.TempDir()
	host, err := desktop.NewShell("windows", dir, dir, service, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.StartHosting(); err == nil {
		t.Fatal("started hosting without an approved peer")
	}
	client := newPairingShell(t, "darwin")
	_, clientState := pairClientForTest(t, host, client)
	if _, err := host.ImportPairingResponse(clientState.Client.Response); err != nil {
		t.Fatal(err)
	}
	if _, err := host.StartHosting(); err == nil {
		t.Fatal("started hosting with only a pending peer")
	}
	if _, err := host.ReviewPairingRequest(true); err != nil {
		t.Fatal(err)
	}
	if status, err := host.StartHosting(); err != nil || status != "running" {
		t.Fatalf("host tunnel status = %q, %v", status, err)
	}
	response, err := pairing.DecodeResponse(clientState.Client.Response)
	if err != nil {
		t.Fatal(err)
	}
	identity := savedIdentity(t, dir, "host")
	if service.keys.Private.PublicKey() != identity.PublicKey() || service.keys.Peer.String() != response.ClientPublicKey {
		t.Fatal("service did not receive the host identity and the approved client key")
	}

	service.stopErr = errors.New("could not stop")
	if _, err := host.RevokePeer(); err == nil || shellState(t, host).Workflow.PeerApproval != types.PeerApproved {
		t.Fatal("revoked the client while the service was still running")
	}
	service.stopErr = nil
	if state, err := host.RevokePeer(); err != nil || service.running || state.PeerApproval != types.PeerUnpaired {
		t.Fatalf("revoking the client did not stop hosting: %v", err)
	}
	if _, err := host.StartHosting(); err == nil {
		t.Fatal("restarted a tunnel with a revoked peer")
	}
}
