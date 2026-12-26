package desktop

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"github.com/iammarco11/Wormhole/client/macos"
	"github.com/iammarco11/Wormhole/client/macos/connection"
	"github.com/iammarco11/Wormhole/core/config"
	"github.com/iammarco11/Wormhole/core/types"
	"github.com/iammarco11/Wormhole/host/windows"
	"github.com/iammarco11/Wormhole/pairing"
)

type ShellInfo struct {
	Role     string `json:"role"`
	Platform string `json:"platform"`
}

type ShellState struct {
	Info        ShellInfo           `json:"info"`
	Profile     types.DeviceProfile `json:"profile"`
	Workflow    types.WorkflowState `json:"workflow"`
	Fingerprint string              `json:"fingerprint"`
}

// Shell exposes the desktop workflow to Wails and serializes actions for the local role.
type Shell struct {
	info        ShellInfo
	profiles    config.ProfileStore
	fingerprint string
	identity    *pairing.Identity
	hostService HostService
	host        *windows.Pairing
	client      *macos.Pairing
	workflow    types.WorkflowState
	mu          sync.Mutex
}

func NewShell(goos, configDir, pairingRoot string, hostService HostService) (*Shell, error) {
	var info ShellInfo
	switch goos {
	case "windows":
		info = ShellInfo{Role: "Host", Platform: "Windows"}
	case "darwin":
		info = ShellInfo{Role: "Client", Platform: "macOS"}
	default:
		return nil, fmt.Errorf("unsupported platform %q: Wormhole runs on Windows and macOS", goos)
	}

	role := strings.ToLower(info.Role)
	identity, err := pairing.Open(filepath.Join(pairingRoot, "Wormhole", "pairing", role+".state"))
	if err != nil {
		return nil, fmt.Errorf("open local WireGuard identity: %w", err)
	}
	shell := &Shell{
		info:        info,
		identity:    identity,
		hostService: hostService,
		fingerprint: pairing.KeyFingerprint(identity.PublicKey()),
		profiles: config.ProfileStore{
			Path:        filepath.Join(configDir, "Wormhole", role+".json"),
			DefaultName: info.Platform + " " + role,
		},
		workflow: types.WorkflowState{
			Hosting:      types.HostingStopped,
			PeerApproval: types.PeerUnpaired,
			Connection:   types.ConnectionDisconnected,
		},
	}
	if goos == "windows" {
		shell.host = windows.NewPairing(identity, &shell.workflow)
	} else {
		shell.client = macos.NewPairing(identity, &shell.workflow)
	}
	return shell, nil
}

func (s *Shell) Info() ShellInfo {
	return s.info
}

func (s *Shell) State() (ShellState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	profile, err := s.profiles.Load()
	if err != nil {
		return ShellState{}, fmt.Errorf("load local profile: %w", err)
	}
	return ShellState{Info: s.info, Profile: profile, Workflow: s.workflow, Fingerprint: s.fingerprint}, nil
}

func (s *Shell) SaveProfile(profile types.DeviceProfile) (types.DeviceProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.profiles.Save(profile)
}

func (s *Shell) SetPairingOpen(enabled bool) (types.WorkflowState, error) {
	return s.changeHost(func(state *types.WorkflowState) error {
		s.host.SetOpen(state, enabled)
		return nil
	})
}

func (s *Shell) CreatePairingInvitation() (string, error) {
	if s.host == nil {
		return "", errors.New("open pairing on the host before copying an invitation")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.host.CreateInvitation(s.workflow, s.profiles)
}

func (s *Shell) ImportPairingResponse(code string) (types.WorkflowState, error) {
	return s.changeHost(func(state *types.WorkflowState) error {
		return s.host.ImportResponse(state, code)
	})
}

func (s *Shell) ReviewPairingRequest(approve bool) (types.WorkflowState, error) {
	return s.changeHost(func(state *types.WorkflowState) error {
		return s.host.ReviewRequest(state, approve)
	})
}

func (s *Shell) RevokePeer() (types.WorkflowState, error) {
	return s.changeHost(func(state *types.WorkflowState) error {
		if state.PeerApproval == types.PeerApproved && s.hostService != nil {
			if err := s.hostService.Stop(); err != nil {
				return fmt.Errorf("stop the tunnel before revoking the client: %w", err)
			}
		}
		return s.host.RevokePeer(state)
	})
}

func (s *Shell) ImportPairingInvitation(code string) (types.WorkflowState, error) {
	return s.changeClient("import the invitation on the client", func(state *types.WorkflowState) error {
		return s.client.ImportInvitation(state, code)
	})
}

func (s *Shell) ReviewHostKey(trust bool) (types.WorkflowState, error) {
	return s.changeClient("review the host key on the client", func(state *types.WorkflowState) error {
		return s.client.ReviewHostKey(state, s.profiles, trust)
	})
}

func (s *Shell) ForgetHost() (types.WorkflowState, error) {
	return s.changeClient("forget the saved host on the client", s.client.ForgetHost)
}

func (s *Shell) ConnectDemo(fail bool) (types.WorkflowState, error) {
	return s.changeClient("demo connection controls are available on the client", func(state *types.WorkflowState) error {
		return connection.ConnectDemo(state, s.profiles, fail)
	})
}

func (s *Shell) DisconnectDemo() (types.WorkflowState, error) {
	return s.changeClient("demo connection controls are available on the client", func(state *types.WorkflowState) error {
		connection.DisconnectDemo(state)
		return nil
	})
}

func (s *Shell) changeHost(change func(*types.WorkflowState) error) (types.WorkflowState, error) {
	if s.host == nil {
		return types.WorkflowState{}, errors.New("host pairing controls are available on the host")
	}
	return s.changeWorkflow(change)
}

func (s *Shell) changeClient(message string, change func(*types.WorkflowState) error) (types.WorkflowState, error) {
	if s.client == nil {
		return types.WorkflowState{}, errors.New(message)
	}
	return s.changeWorkflow(change)
}

func (s *Shell) changeWorkflow(change func(*types.WorkflowState) error) (types.WorkflowState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.workflow
	if err := change(&next); err != nil {
		return types.WorkflowState{}, err
	}
	s.workflow = next
	return next, nil
}
