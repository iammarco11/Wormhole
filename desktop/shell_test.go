package desktop

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iammarco11/Wormhole/pairing"
)

func TestShellInfo(t *testing.T) {
	for _, tc := range []struct {
		goos string
		want ShellInfo
	}{
		{goos: "windows", want: ShellInfo{Role: "Host", Platform: "Windows"}},
		{goos: "darwin", want: ShellInfo{Role: "Client", Platform: "macOS"}},
	} {
		t.Run(tc.goos, func(t *testing.T) {
			shell, err := NewShell(tc.goos, t.TempDir(), t.TempDir(), nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := shell.Info(); got != tc.want {
				t.Errorf("Info() = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestUnsupportedPlatform(t *testing.T) {
	if _, err := NewShell("linux", t.TempDir(), t.TempDir(), nil, nil); err == nil {
		t.Fatal("expected an error for an unsupported platform")
	}
}

func TestLocalIdentityNeverEntersShellState(t *testing.T) {
	dir := t.TempDir()
	identityPath := filepath.Join(dir, "Wormhole", "pairing", "client.state")
	identity, err := pairing.Open(identityPath)
	if err != nil {
		t.Fatal(err)
	}
	shell, err := NewShell("darwin", dir, dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	state, err := shell.State()
	if err != nil {
		t.Fatal(err)
	}
	if state.Fingerprint != pairing.KeyFingerprint(identity.PublicKey()) {
		t.Fatal("the state is missing the public key fingerprint")
	}
	data, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("privateKey")) || bytes.Contains(data, []byte(identity.PublicKey().String())) {
		t.Fatal("key material entered the Wails state")
	}
	if runtime.GOOS != "windows" {
		saved, err := os.ReadFile(identityPath)
		if err != nil {
			t.Fatal(err)
		}
		var local struct {
			PrivateKey string `json:"privateKey"`
		}
		if err := json.Unmarshal(saved, &local); err != nil {
			t.Fatal(err)
		}
		if local.PrivateKey == "" || bytes.Contains(data, []byte(local.PrivateKey)) {
			t.Fatal("the private key entered the Wails state")
		}
	}
}
