package main

import (
	"fmt"
	"path/filepath"
	"sync"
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
	Info     ShellInfo     `json:"info"`
	Profile  DeviceProfile `json:"profile"`
	Workflow WorkflowState `json:"workflow"`
}

type Shell struct {
	info        ShellInfo
	workflow    WorkflowState
	profilePath string
	mu          sync.Mutex
}

func newShell(goos, configDir string) (*Shell, error) {
	var info ShellInfo
	var profileFile string
	switch goos {
	case "windows":
		info = ShellInfo{Role: "Host", Platform: "Windows"}
		profileFile = "host.json"
	case "darwin":
		info = ShellInfo{Role: "Client", Platform: "macOS"}
		profileFile = "client.json"
	default:
		return nil, fmt.Errorf("unsupported platform %q: Wormhole runs on Windows and macOS", goos)
	}

	return &Shell{
		info:        info,
		profilePath: filepath.Join(configDir, "Wormhole", profileFile),
		workflow: WorkflowState{
			Hosting:      hostingStopped,
			PeerApproval: peerUnpaired,
			Connection:   connectionDisconnected,
		},
	}, nil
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
	return ShellState{Info: s.info, Profile: profile, Workflow: s.workflow}, nil
}
