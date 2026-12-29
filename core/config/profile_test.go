package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/iammarco11/Wormhole/core/types"
)

func TestInvalidProfileLeavesSavedSettingsIntact(t *testing.T) {
	store := ProfileStore{Path: filepath.Join(t.TempDir(), "client.json")}
	original := types.DeviceProfile{Name: "Laptop", Endpoint: "203.0.113.10:51820"}
	if _, err := store.Save(original); err != nil {
		t.Fatal(err)
	}

	for _, profile := range []types.DeviceProfile{
		{Name: "  "},
		{Name: "Laptop", Endpoint: "203.0.113.10"},
		{Name: "Laptop", Endpoint: "203.0.113.10:0"},
		{Name: "Laptop", Endpoint: "203.0.113.10:65536"},
		{Name: "Laptop", Endpoint: "[2001:db8::1]:51820"},
	} {
		if _, err := store.Save(profile); err == nil {
			t.Errorf("accepted invalid profile %+v", profile)
		}
	}
	saved, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if saved != original {
		t.Errorf("profile after invalid writes = %+v, want %+v", saved, original)
	}
}

func TestCorruptProfileIsReported(t *testing.T) {
	store := ProfileStore{Path: filepath.Join(t.TempDir(), "client.json")}
	if _, err := store.Save(types.DeviceProfile{Name: "Laptop"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.Path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); err == nil {
		t.Fatal("expected a load error for the corrupt profile")
	}
}
