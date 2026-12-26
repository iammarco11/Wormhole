package main

import (
	"fmt"
	"path/filepath"
	"sync"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type ShellInfo struct {
	Role     string `json:"role"`
	Platform string `json:"platform"`
}

type WorkflowState struct {
	Hosting      string         `json:"hosting"`
	PeerApproval string         `json:"peerApproval"`
	Connection   string         `json:"connection"`
	Host         HostSession    `json:"host"`
	Client       ClientPairing  `json:"client"`
	Demo         DemoConnection `json:"demo"`
}

type ShellState struct {
	Info        ShellInfo     `json:"info"`
	Profile     DeviceProfile `json:"profile"`
	Workflow    WorkflowState `json:"workflow"`
	Fingerprint string        `json:"fingerprint"`
}

type Shell struct {
	info              ShellInfo
	workflow          WorkflowState
	profilePath       string
	pairingPath       string
	pairing           pairingRecord
	publicKey         wgtypes.Key
	pendingInvitation pairingInvitation
	mu                sync.Mutex
}

func newShell(goos, configDir, pairingRoot string) (*Shell, error) {
	var info ShellInfo
	var role string
	switch goos {
	case "windows":
		info = ShellInfo{Role: "Host", Platform: "Windows"}
		role = "host"
	case "darwin":
		info = ShellInfo{Role: "Client", Platform: "macOS"}
		role = "client"
	default:
		return nil, fmt.Errorf("unsupported platform %q: Wormhole runs on Windows and macOS", goos)
	}

	pairingPath := filepath.Join(pairingRoot, "Wormhole", "pairing", role+".state")
	pairing, publicKey, err := loadOrCreateIdentity(pairingPath)
	if err != nil {
		return nil, fmt.Errorf("open local WireGuard identity: %w", err)
	}
	shell := &Shell{
		info:        info,
		profilePath: filepath.Join(configDir, "Wormhole", role+".json"),
		pairingPath: pairingPath,
		pairing:     pairing,
		publicKey:   publicKey,
		workflow: WorkflowState{
			Hosting:      hostingStopped,
			PeerApproval: peerUnpaired,
			Connection:   connectionDisconnected,
		},
	}
	if peer := pairing.Peer; peer != nil {
		if role == "host" {
			shell.workflow.PeerApproval = peerApproved
			shell.workflow.Host.PeerName = peer.Name
			shell.workflow.Host.PeerFingerprint = peer.fingerprint()
		} else {
			shell.workflow.PeerApproval = peerTrusted
			shell.workflow.Client = clientPairing(*peer, "")
		}
	}
	return shell, nil
}

func (s *Shell) Info() ShellInfo {
	return s.info
}

func (s *Shell) State() (ShellState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	profile, err := s.loadProfile()
	if err != nil {
		return ShellState{}, fmt.Errorf("load local profile: %w", err)
	}
	return ShellState{Info: s.info, Profile: profile, Workflow: s.workflow, Fingerprint: keyFingerprint(s.publicKey)}, nil
}
