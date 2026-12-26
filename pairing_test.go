package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestWireGuardPairingRoundTripPersistsTrustAndRevocation(t *testing.T) {
	hostDir, clientDir := t.TempDir(), t.TempDir()
	host := openPairingShell(t, "windows", hostDir)
	client := openPairingShell(t, "darwin", clientDir)
	if _, err := host.SaveProfile(DeviceProfile{Name: "Home PC", Endpoint: "203.0.113.10:51820"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SaveProfile(DeviceProfile{Name: "Travel Mac"}); err != nil {
		t.Fatal(err)
	}

	invitation, clientState := pairClientForTest(t, host, client)
	checkPublicCode(t, invitation, "invite", host.pairing.PrivateKey, host.publicKey.String())
	checkPublicCode(t, clientState.Client.Response, "response", client.pairing.PrivateKey, client.publicKey.String())
	if clientState.Client.HostName != "Home PC" || clientState.Client.Endpoint != "203.0.113.10:51820" ||
		clientState.Client.HostFingerprint != keyFingerprint(host.publicKey) || clientState.PeerApproval != peerTrusted {
		t.Fatalf("unexpected client pairing: %+v", clientState)
	}

	pending, err := host.ImportPairingResponse(clientState.Client.Response)
	if err != nil {
		t.Fatal(err)
	}
	if pending.PeerApproval != peerPending || pending.Host.PeerName != "Travel Mac" ||
		pending.Host.PeerFingerprint != keyFingerprint(client.publicKey) || host.pairing.Peer != nil {
		t.Fatal("response did not create a reviewable, unapproved peer")
	}
	if _, err := host.ImportPairingResponse(clientState.Client.Response); err == nil {
		t.Fatal("response replaced an existing pending request")
	}
	if _, err := host.ReviewPairingRequest(true); err != nil {
		t.Fatal(err)
	}
	if _, err := host.ImportPairingResponse(clientState.Client.Response); err == nil {
		t.Fatal("response replaced an approved peer")
	}

	reopenedHost := openPairingShell(t, "windows", hostDir)
	reopenedClient := openPairingShell(t, "darwin", clientDir)
	if reopenedHost.publicKey != host.publicKey || reopenedClient.publicKey != client.publicKey {
		t.Fatal("WireGuard identities changed after restart")
	}
	if reopenedHost.workflow.Hosting != hostingStopped || reopenedHost.workflow.PeerApproval != peerApproved ||
		reopenedHost.pairing.Peer.PublicKey != client.publicKey.String() {
		t.Fatal("host did not restore the approved key independently of the old session")
	}
	if reopenedClient.workflow.Client.HostName != "Home PC" || reopenedClient.workflow.Client.Response != "" ||
		reopenedClient.pairing.Peer.PublicKey != host.publicKey.String() {
		t.Fatal("client did not restore its trusted key independently of the old response")
	}

	if _, err := reopenedClient.SaveProfile(DeviceProfile{Name: "Travel Mac", Endpoint: "198.51.100.19:51900"}); err != nil {
		t.Fatal(err)
	}
	afterOverride := openPairingShell(t, "darwin", clientDir)
	if afterOverride.pairing.Peer.PublicKey != host.publicKey.String() {
		t.Fatal("endpoint change lost the trusted WireGuard key")
	}
	if _, err := reopenedHost.RevokePeer(); err != nil {
		t.Fatal(err)
	}
	if revoked := openPairingShell(t, "windows", hostDir); revoked.pairing.Peer != nil || revoked.workflow.PeerApproval != peerUnpaired {
		t.Fatal("revocation did not persist")
	}
	if _, err := afterOverride.ForgetHost(); err != nil {
		t.Fatal(err)
	}
	if forgotten := openPairingShell(t, "darwin", clientDir); forgotten.pairing.Peer != nil || forgotten.workflow.Client.HostName != "" {
		t.Fatal("forgetting the host did not persist")
	}
}

func TestPairingRejectsResponsesForOtherHostsAndSessions(t *testing.T) {
	host := newPairingShell(t, "windows")
	client := newPairingShell(t, "darwin")
	_, clientState := pairClientForTest(t, host, client)

	raw := strings.TrimPrefix(clientState.Client.Response, pairingCodePrefix+"response:")
	payload, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	var response pairingResponse
	if err := json.Unmarshal(payload, &response); err != nil {
		t.Fatal(err)
	}
	response.HostPublicKey = client.publicKey.String()
	wrongHost, err := encodePairingCode("response", response)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := host.ImportPairingResponse(wrongHost); err == nil || !strings.Contains(err.Error(), "different host or pairing session") {
		t.Fatalf("response addressed to a different key returned %v", err)
	}

	if _, err := host.SetPairingOpen(false); err != nil {
		t.Fatal(err)
	}
	if _, err := host.SetPairingOpen(true); err != nil {
		t.Fatal(err)
	}
	if _, err := host.ImportPairingResponse(clientState.Client.Response); err == nil || !strings.Contains(err.Error(), "different host or pairing session") {
		t.Fatalf("stale response returned %v", err)
	}
	if host.workflow.PeerApproval != peerUnpaired || host.pairing.Peer != nil {
		t.Fatal("invalid responses changed the host approval")
	}
}

func TestPairingValidatesCodesAndRequiresExplicitTrust(t *testing.T) {
	client := newPairingShell(t, "darwin")
	host := newPairingShell(t, "windows")
	invalid, err := encodePairingCode("invite", pairingInvitation{ID: "test", HostName: "Host", HostPublicKey: "invalid"})
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{
		"wormhole-demo-v1:invite:e30",
		"wormhole-wg-v2:invite:e30",
		pairingCodePrefix + "response:e30",
		pairingCodePrefix + "invite:?",
		pairingCodePrefix + "invite:e30",
		invalid,
		strings.Repeat("x", maxPairingCodeLength+1),
	} {
		if _, err := client.ImportPairingInvitation(code); err == nil {
			t.Errorf("accepted an invalid invitation")
		}
	}
	if client.workflow.Client != (ClientPairing{}) || client.pairing.Peer != nil {
		t.Fatal("invalid invitations changed the client pairing")
	}
	if _, err := host.SetPairingOpen(true); err != nil {
		t.Fatal(err)
	}
	invitation, err := host.CreatePairingInvitation()
	if err != nil {
		t.Fatal(err)
	}
	review, err := client.ImportPairingInvitation(invitation)
	if err != nil || review.Client.Review.Fingerprint != keyFingerprint(host.publicKey) {
		t.Fatalf("invitation did not expose its key for review: %v", err)
	}
	if _, err := client.ReviewHostKey(false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReviewHostKey(true); err == nil || client.pairing.Peer != nil {
		t.Fatal("a canceled review left a trusted peer")
	}

	pairClientForTest(t, host, client)
	secondHost := newPairingShell(t, "windows")
	if _, err := secondHost.SetPairingOpen(true); err != nil {
		t.Fatal(err)
	}
	different, err := secondHost.CreatePairingInvitation()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.ImportPairingInvitation(different); err == nil || !strings.Contains(err.Error(), "forget the saved host") {
		t.Fatalf("attempt to replace the trusted key returned %v", err)
	}
}

func pairClientForTest(t *testing.T, host, client *Shell) (string, WorkflowState) {
	t.Helper()
	if _, err := host.SetPairingOpen(true); err != nil {
		t.Fatal(err)
	}
	invitation, err := host.CreatePairingInvitation()
	if err != nil {
		t.Fatal(err)
	}
	review, err := client.ImportPairingInvitation(" " + invitation + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if review.Client.Response != "" || review.Client.Review.Fingerprint != keyFingerprint(host.publicKey) {
		t.Fatal("client provided a response before key review")
	}
	trusted, err := client.ReviewHostKey(true)
	if err != nil {
		t.Fatal(err)
	}
	return invitation, trusted
}

func checkPublicCode(t *testing.T, code, kind, privateKey, publicKey string) {
	t.Helper()
	encoded, ok := strings.CutPrefix(code, pairingCodePrefix+kind+":")
	if !ok {
		t.Fatalf("unexpected %s code version or kind", kind)
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "privateKey") || strings.Contains(string(data), privateKey) ||
		!strings.Contains(string(data), publicKey) {
		t.Fatalf("%s code did not exclusively exchange public key material", kind)
	}
}

func newPairingShell(t *testing.T, goos string) *Shell {
	t.Helper()
	return openPairingShell(t, goos, t.TempDir())
}

func openPairingShell(t *testing.T, goos, dir string) *Shell {
	t.Helper()
	shell, err := newShell(goos, dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	return shell
}
