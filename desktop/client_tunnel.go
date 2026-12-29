package desktop

import (
	"errors"
	"fmt"

	"github.com/iammarco11/Wormhole/client/macos/connection"
	"github.com/iammarco11/Wormhole/core/types"
)

func (s *Shell) Connect() (types.WorkflowState, error) {
	return s.changeClient("the tunnel connection is available on the macOS client", func(state *types.WorkflowState) error {
		if s.clientDial == nil {
			return errors.New("the macOS tunnel is unavailable")
		}
		if s.session != nil {
			return errors.New("disconnect the current tunnel first")
		}
		keys, err := s.identity.TunnelKeys()
		if err != nil {
			return err
		}
		profile, err := s.profiles.Load()
		if err != nil {
			return fmt.Errorf("load local profile: %w", err)
		}
		endpoint := profile.Endpoint
		if endpoint == "" {
			endpoint = state.Client.Endpoint
		}

		state.Tunnel = types.ClientTunnel{Endpoint: endpoint}
		address, err := connection.ParseEndpoint(endpoint)
		if err == nil {
			s.session, err = s.clientDial(keys, address)
		}
		if err != nil {
			state.Connection = types.ConnectionFailed
			state.Tunnel.Failure = err.Error()
			return nil
		}
		state.Connection = types.ConnectionConnected
		return nil
	})
}

func (s *Shell) Disconnect() (types.WorkflowState, error) {
	return s.changeClient("the tunnel connection is available on the macOS client", func(state *types.WorkflowState) error {
		if s.session != nil {
			err := s.session.Close()
			s.session = nil
			if err != nil {
				state.Connection = types.ConnectionFailed
				state.Tunnel.Failure = err.Error()
				return nil
			}
		}
		state.Connection = types.ConnectionDisconnected
		state.Tunnel = types.ClientTunnel{}
		return nil
	})
}

// CloseShell releases the tunnel when Wails shuts down.
func CloseShell(s *Shell) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session != nil {
		err := s.session.Close()
		s.session = nil
		return err
	}
	return nil
}

func (s *Shell) syncClientTunnel() {
	if s.session == nil {
		return
	}
	select {
	case <-s.session.Done():
		s.workflow.Connection = types.ConnectionFailed
		s.workflow.Tunnel.Failure = connection.Failure(s.session)
		s.session = nil
	default:
	}
}
