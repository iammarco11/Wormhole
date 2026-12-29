package service

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFailedCleanupStaysPendingUntilRetried(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "tunnel.conf.dpapi")
	statusPath := filepath.Join(dir, "network-status.json")
	if err := os.WriteFile(configPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statusPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	cleanupErr := errors.New("could not remove NAT")
	if err := finishGatewayCleanup(configPath, statusPath, cleanupErr); !errors.Is(err, cleanupErr) {
		t.Fatalf("expected cleanup error, got %v", err)
	}
	if status, err := stoppedStatus(configPath); err != nil || status != cleanupPending {
		t.Fatalf("partially cleaned gateway status = %q, %v", status, err)
	}

	if err := finishGatewayCleanup(configPath, statusPath, nil); err != nil {
		t.Fatal(err)
	}
	if status, err := stoppedStatus(configPath); err != nil || status != "stopped" {
		t.Fatalf("cleaned gateway status = %q, %v", status, err)
	}
}
