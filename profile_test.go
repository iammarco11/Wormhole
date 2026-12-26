package main

import (
	"os"
	"testing"
)

func TestProfilesPersistByRole(t *testing.T) {
	dir := t.TempDir()
	host, err := newShell("windows", dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newShell("darwin", dir, dir)
	if err != nil {
		t.Fatal(err)
	}

	firstLaunch, err := client.State()
	if err != nil {
		t.Fatal(err)
	}
	if want := (DeviceProfile{Name: "macOS client"}); firstLaunch.Profile != want {
		t.Fatalf("first launch profile = %+v, want %+v", firstLaunch.Profile, want)
	}

	hostProfile := DeviceProfile{Name: "Home PC", Endpoint: "203.0.113.10:51820"}
	if _, err := host.SaveProfile(hostProfile); err != nil {
		t.Fatal(err)
	}
	if _, err := client.SaveProfile(DeviceProfile{Name: "Laptop"}); err != nil {
		t.Fatal(err)
	}
	clientProfile, err := client.SaveProfile(DeviceProfile{
		Name: "  Travel Mac  ", Endpoint: "  203.0.113.10:51820 ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := (DeviceProfile{Name: "Travel Mac", Endpoint: "203.0.113.10:51820"}); clientProfile != want {
		t.Fatalf("saved client profile = %+v, want %+v", clientProfile, want)
	}

	for _, tc := range []struct {
		goos string
		want DeviceProfile
	}{
		{goos: "windows", want: hostProfile},
		{goos: "darwin", want: clientProfile},
	} {
		reopened, err := newShell(tc.goos, dir, dir)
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
	client, err := newShell("darwin", dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	client.workflow.Connection = "connected"
	if _, err := client.SaveProfile(DeviceProfile{Name: "Laptop"}); err != nil {
		t.Fatal(err)
	}
	current, err := client.State()
	if err != nil {
		t.Fatal(err)
	}
	if current.Workflow.Connection != "connected" {
		t.Fatalf("saved profile changed the current session: %+v", current.Workflow)
	}

	reopened, err := newShell("darwin", dir, dir)
	if err != nil {
		t.Fatal(err)
	}
	state, err := reopened.State()
	if err != nil {
		t.Fatal(err)
	}
	want := WorkflowState{Hosting: "stopped", PeerApproval: "unpaired", Connection: "disconnected"}
	if state.Workflow != want {
		t.Errorf("reopened workflow = %+v, want %+v", state.Workflow, want)
	}
}

func TestInvalidProfileLeavesSavedSettingsIntact(t *testing.T) {
	client, err := newShell("darwin", t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	original := DeviceProfile{Name: "Laptop", Endpoint: "203.0.113.10:51820"}
	if _, err := client.SaveProfile(original); err != nil {
		t.Fatal(err)
	}

	for _, profile := range []DeviceProfile{
		{Name: "  "},
		{Name: "Laptop", Endpoint: "203.0.113.10"},
		{Name: "Laptop", Endpoint: "203.0.113.10:0"},
		{Name: "Laptop", Endpoint: "203.0.113.10:65536"},
		{Name: "Laptop", Endpoint: "[2001:db8::1]:51820"},
	} {
		if _, err := client.SaveProfile(profile); err == nil {
			t.Errorf("accepted invalid profile %+v", profile)
		}
	}
	state, err := client.State()
	if err != nil {
		t.Fatal(err)
	}
	if state.Profile != original {
		t.Errorf("profile after invalid writes = %+v, want %+v", state.Profile, original)
	}
}

func TestCorruptProfileIsReported(t *testing.T) {
	client, err := newShell("darwin", t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.SaveProfile(DeviceProfile{Name: "Laptop"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(client.profilePath, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.State(); err == nil {
		t.Fatal("expected a load error for the corrupt profile")
	}
}
