package tests

import (
	"testing"

	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/desktop"
)

func TestProfilesPersistByRole(t *testing.T) {
	dir := t.TempDir()
	host, err := desktop.NewShell("windows", dir, dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	client, err := desktop.NewShell("darwin", dir, dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	firstLaunch, err := client.State()
	if err != nil {
		t.Fatal(err)
	}
	if want := (types.DeviceProfile{Name: "macOS client"}); firstLaunch.Profile != want {
		t.Fatalf("first launch profile = %+v, want %+v", firstLaunch.Profile, want)
	}

	hostProfile := types.DeviceProfile{Name: "Home PC", Endpoint: "203.0.113.10:51820"}
	if _, err := host.SaveProfile(hostProfile); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SaveProfile(types.DeviceProfile{Name: "Laptop"}); err != nil {
		t.Fatal(err)
	}
	clientProfile, err := client.SaveProfile(types.DeviceProfile{
		Name: "  Travel Mac  ", Endpoint: "  203.0.113.10:51820 ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := (types.DeviceProfile{Name: "Travel Mac", Endpoint: "203.0.113.10:51820"}); clientProfile != want {
		t.Fatalf("saved client profile = %+v, want %+v", clientProfile, want)
	}

	for _, tc := range []struct {
		goos string
		want types.DeviceProfile
	}{
		{goos: "windows", want: hostProfile},
		{goos: "darwin", want: clientProfile},
	} {
		reopened, err := desktop.NewShell(tc.goos, dir, dir, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		state, err := reopened.State()
		if err != nil {
			t.Fatal(err)
		}
		if state.Profile != tc.want {
			t.Errorf("reopened %s profile = %+v, want %+v", tc.goos, state.Profile, tc.want)
		}
	}
}

func TestWorkflowStateStartsFresh(t *testing.T) {
	dir := t.TempDir()
	client := newTestClient(t, dir, testDialer)
	host := newPairingShell(t, "windows")
	if _, err := host.SaveProfile(types.DeviceProfile{Name: "Home PC", Endpoint: "203.0.113.10:51820"}); err != nil {
		t.Fatal(err)
	}
	pairClientForTest(t, host, client)
	if _, err := connectClient(t, client); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SaveProfile(types.DeviceProfile{Name: "Laptop"}); err != nil {
		t.Fatal(err)
	}
	if current := shellState(t, client); current.Workflow.Connection != types.ConnectionConnected {
		t.Fatalf("saved profile changed the current session: %+v", current.Workflow)
	}

	reopened := openPairingShell(t, "darwin", dir)
	state := shellState(t, reopened)
	if state.Workflow.Connection != types.ConnectionDisconnected || state.Workflow.Tunnel != (types.ClientTunnel{}) ||
		state.Workflow.Hosting != types.HostingStopped || state.Workflow.PeerApproval != types.PeerTrusted {
		t.Errorf("reopened workflow = %+v", state.Workflow)
	}
}
