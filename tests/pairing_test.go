package tests

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/desktop"
	"github.com/iammarco11/Wormhole/pairing"
)

func TestWireGuardPairingRoundTripPersistsTrustAndRevocation(t *testing.T) {
	hostDir, clientDir := t.TempDir(), t.TempDir()
	host := openPairingShell(t, "windows", hostDir)
	client := openPairingShell(t, "darwin", clientDir)
	if _, err := host.SaveProfile(types.DeviceProfile{Name: "Home PC", Endpoint: "203.0.113.10:51820"}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SaveProfile(types.DeviceProfile{Name: "Travel Mac"}); err != nil {
		t.Fatal(err)
	}

	invitation, clientState := pairClientForTest(t, host, client)
	hostKey := checkPublicCode(t, invitation, "invite", "hostPublicKey", "id", "hostName", "endpoint", "hostPublicKey")
	clientKey := checkPublicCode(t, clientState.Client.Response, "response", "clientPublicKey",
		"invitationId", "hostPublicKey", "clientName", "clientPublicKey")
	if hostKey != savedIdentity(t, hostDir, "host").PublicKey().String() ||
		clientKey != savedIdentity(t, clientDir, "client").PublicKey().String() {
		t.Fatal("pairing codes did not contain the saved identities' public keys")
	}
	hostFingerprint, clientFingerprint := shellState(t, host).Fingerprint, shellState(t, client).Fingerprint
	if clientState.Client.HostName != "Home PC" || clientState.Client.Endpoint != "203.0.113.10:51820" ||
		clientState.Client.HostFingerprint != hostFingerprint || clientState.PeerApproval != types.PeerTrusted {
		t.Fatalf("unexpected client pairing: %+v", clientState)
	}

	pending, err := host.ImportPairingResponse(clientState.Client.Response)
	if err != nil {
		t.Fatal(err)
	}
	if pending.PeerApproval != types.PeerPending || pending.Host.PeerName != "Travel Mac" ||
		pending.Host.PeerFingerprint != clientFingerprint || savedIdentity(t, hostDir, "host").Peer() != nil {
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
	hostState, reopenedClientState := shellState(t, reopenedHost), shellState(t, reopenedClient)
	if hostState.Fingerprint != hostFingerprint || reopenedClientState.Fingerprint != clientFingerprint {
		t.Fatal("WireGuard identities changed after restart")
	}
	if hostState.Workflow.Hosting != types.HostingStopped || hostState.Workflow.PeerApproval != types.PeerApproved {
		t.Fatal("host did not restore the approval independently of the old session")
	}
	if peer := savedIdentity(t, hostDir, "host").Peer(); peer == nil || peer.PublicKey != clientKey {
		t.Fatal("host did not restore the approved key")
	}
	if reopenedClientState.Workflow.Client.HostName != "Home PC" || reopenedClientState.Workflow.Client.Response != "" {
		t.Fatal("client did not restore its trusted host independently of the old response")
	}

	if _, err := reopenedClient.SaveProfile(types.DeviceProfile{Name: "Travel Mac", Endpoint: "198.51.100.19:51900"}); err != nil {
		t.Fatal(err)
	}
	afterOverride := openPairingShell(t, "darwin", clientDir)
	if peer := savedIdentity(t, clientDir, "client").Peer(); peer == nil || peer.PublicKey != hostKey {
		t.Fatal("endpoint change lost the trusted WireGuard key")
	}
	if _, err := reopenedHost.RevokePeer(); err != nil {
		t.Fatal(err)
	}
	revoked := openPairingShell(t, "windows", hostDir)
	if savedIdentity(t, hostDir, "host").Peer() != nil || shellState(t, revoked).Workflow.PeerApproval != types.PeerUnpaired {
		t.Fatal("revocation did not persist")
	}
	if _, err := afterOverride.ForgetHost(); err != nil {
		t.Fatal(err)
	}
	forgotten := openPairingShell(t, "darwin", clientDir)
	if savedIdentity(t, clientDir, "client").Peer() != nil || shellState(t, forgotten).Workflow.Client.HostName != "" {
		t.Fatal("forgetting the host did not persist")
	}
}

func TestPairingRejectsResponsesForOtherHostsAndSessions(t *testing.T) {
	host := newPairingShell(t, "windows")
	client := newPairingShell(t, "darwin")
	_, clientState := pairClientForTest(t, host, client)

	response, err := pairing.DecodeResponse(clientState.Client.Response)
	if err != nil {
		t.Fatal(err)
	}
	response.HostPublicKey = response.ClientPublicKey
	wrongHost, err := response.Code()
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
	if shellState(t, host).Workflow.PeerApproval != types.PeerUnpaired {
		t.Fatal("invalid responses changed the host approval")
	}
}

func TestPairingValidatesCodesAndRequiresExplicitTrust(t *testing.T) {
	clientDir := t.TempDir()
	client := openPairingShell(t, "darwin", clientDir)
	host := newPairingShell(t, "windows")
	invalid, err := (pairing.Invitation{ID: "test", HostName: "Host", HostPublicKey: "invalid"}).Code()
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{
		"wormhole-demo-v1:invite:e30",
		"wormhole-wg-v2:invite:e30",
		"wormhole-wg-v1:response:e30",
		"wormhole-wg-v1:invite:?",
		"wormhole-wg-v1:invite:e30",
		invalid,
		strings.Repeat("x", 4097),
	} {
		if _, err := client.ImportPairingInvitation(code); err == nil {
			t.Errorf("accepted an invalid invitation")
		}
	}
	if shellState(t, client).Workflow.Client != (types.ClientPairing{}) || savedIdentity(t, clientDir, "client").Peer() != nil {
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
	if err != nil || review.Client.Review.Fingerprint != shellState(t, host).Fingerprint {
		t.Fatalf("invitation did not expose its key for review: %v", err)
	}
	if _, err := client.ReviewHostKey(false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.ReviewHostKey(true); err == nil || savedIdentity(t, clientDir, "client").Peer() != nil {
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

func pairClientForTest(t *testing.T, host, client *desktop.Shell) (string, types.WorkflowState) {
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
	if review.Client.Response != "" || review.Client.Review.Fingerprint != shellState(t, host).Fingerprint {
		t.Fatal("client provided a response before key review")
	}
	trusted, err := client.ReviewHostKey(true)
	if err != nil {
		t.Fatal(err)
	}
	return invitation, trusted
}

func checkPublicCode(t *testing.T, code, kind, keyField string, fields ...string) string {
	t.Helper()
	encoded, ok := strings.CutPrefix(code, "wormhole-wg-v1:"+kind+":")
	if !ok {
		t.Fatalf("unexpected %s code version or kind", kind)
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]string
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload) != len(fields) {
		t.Fatalf("%s had %d fields, want %d public fields", kind, len(payload), len(fields))
	}
	for _, field := range fields {
		if payload[field] == "" {
			t.Fatalf("%s code is missing the public field %s", kind, field)
		}
	}
	return payload[keyField]
}

func newPairingShell(t *testing.T, goos string) *desktop.Shell {
	t.Helper()
	return openPairingShell(t, goos, t.TempDir())
}

func openPairingShell(t *testing.T, goos, dir string) *desktop.Shell {
	t.Helper()
	shell, err := desktop.NewShell(goos, dir, dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return shell
}

func shellState(t *testing.T, shell *desktop.Shell) desktop.ShellState {
	t.Helper()
	state, err := shell.State()
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func savedIdentity(t *testing.T, dir, role string) *pairing.Identity {
	t.Helper()
	identity, err := pairing.Open(filepath.Join(dir, "Wormhole", "pairing", role+".state"))
	if err != nil {
		t.Fatal(err)
	}
	return identity
}
