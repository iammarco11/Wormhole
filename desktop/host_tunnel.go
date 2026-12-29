package desktop

import (
	"errors"

	"github.com/iammarco11/Wormhole/core/tunnel"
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
