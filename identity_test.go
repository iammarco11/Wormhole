package main

import (
	"bytes"
	"crypto/ecdh"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestConcurrentLaunchesUseTheSameWireGuardIdentity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pairing", "host.state")
	type result struct {
		record pairingRecord
		public wgtypes.Key
		err    error
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			record, public, err := loadOrCreateIdentity(path)
			results <- result{record, public, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil {
		t.Fatalf("concurrent identity opens failed: %v, %v", first.err, second.err)
	}
	if first.public != second.public || first.record.PrivateKey != second.record.PrivateKey {
		t.Fatal("the concurrent launches did not share a stable identity")
	}
	private, err := wgtypes.ParseKey(first.record.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	x25519, err := ecdh.X25519().NewPrivateKey(private[:])
	if err != nil || !bytes.Equal(x25519.PublicKey().Bytes(), first.public[:]) {
		t.Fatal("WireGuard public key does not match the standard X25519 key")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("identity file mode = %o, want 600", info.Mode().Perm())
		}
	}
}

func TestLocalIdentityNeverEntersShellState(t *testing.T) {
	shell := newPairingShell(t, "darwin")
	state, err := shell.State()
	if err != nil {
		t.Fatal(err)
	}
	if state.Fingerprint != keyFingerprint(shell.publicKey) {
		t.Fatal("the state is missing the public key fingerprint")
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(shell.pairing.PrivateKey)) || bytes.Contains(data, []byte("privateKey")) {
		t.Fatal("the private key entered the Wails state")
	}
}

func TestInvalidIdentityFileIsNotReplaced(t *testing.T) {
	shell := newPairingShell(t, "darwin")
	invalid := []byte("damaged identity")
	if err := os.WriteFile(shell.pairingPath, invalid, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := loadOrCreateIdentity(shell.pairingPath); err == nil {
		t.Fatal("invalid identity was silently regenerated")
	}
	after, err := os.ReadFile(shell.pairingPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, invalid) {
		t.Fatal("failed load replaced the original identity")
	}
}
