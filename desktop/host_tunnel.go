package desktop

import (
	"errors"

	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/core/types"
)

type HostService interface {
	Start(tunnel.Keys) error
	Stop() error
	Status() (string, error)
}

func (s *Shell) HostTunnelStatus() (string, error) {
	if s.host == nil || s.hostService == nil {
		return "", errors.New("the Windows tunnel service is unavailable")
	}
	return s.hostService.Status()
}

func (s *Shell) StartHosting() (string, error) {
	if s.host == nil || s.hostService == nil {
		return "", errors.New("the Windows tunnel service is unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	keys, err := s.identity.TunnelKeys()
	if err != nil {
		return "", err
	}
	if err := s.hostService.Start(keys); err != nil {
		return "", err
	}
	return s.hostService.Status()
}

func (s *Shell) StopHosting() (string, error) {
	if s.host == nil || s.hostService == nil {
		return "", errors.New("the Windows tunnel service is unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.hostService.Stop(); err != nil {
		return "", err
	}
	return s.hostService.Status()
}

type hostNetworkReader interface {
	NetworkStatus() (types.HostNetwork, error)
}

func (s *Shell) HostNetworkStatus() (types.HostNetwork, error) {
	reader, ok := s.hostService.(hostNetworkReader)
	if s.host == nil || !ok {
		return types.HostNetwork{}, errors.New("Windows gateway diagnostics are unavailable")
	}
	return reader.NetworkStatus()
}
