package pairing

import (
	"bytes"
	"crypto/ecdh"
	"fmt"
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

func TestInvalidIdentityFileIsNotReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "client.state")
	if _, err := Open(path); err != nil {
		t.Fatal(err)
	}
	invalid := []byte("damaged identity")
	if err := os.WriteFile(path, invalid, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(path); err == nil {
		t.Fatal("invalid identity was silently regenerated")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, invalid) {
		t.Fatal("failed load replaced the original identity")
	}
}

func TestOpenLoadsExistingIdentityAndPeer(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "host.state")
	legacy := fmt.Appendf(nil, `{"privateKey":"%s","peer":{"name":"Travel Mac","publicKey":"%s"}}`, key, peerKey.PublicKey())
	protected, err := protectPairingData(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, protected, 0o600); err != nil {
		t.Fatal(err)
	}

	identity, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	peer := identity.Peer()
	if identity.PublicKey() != key.PublicKey() || peer == nil || peer.Name != "Travel Mac" ||
		peer.PublicKey != peerKey.PublicKey().String() {
		t.Fatal("saved identity or approved peer changed when loading the existing file")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, protected) {
		t.Fatal("opening an existing identity rewrote the saved file")
	}
}
