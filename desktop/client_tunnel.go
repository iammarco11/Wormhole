package desktop

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/iammarco11/Wormhole/client/macos/connection"
	"github.com/iammarco11/Wormhole/core/tunnel"
	"github.com/iammarco11/Wormhole/core/types"
)

var reconnectDelays = [...]time.Duration{
	time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
	16 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second,
}

type clientRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func (s *Shell) Connect() (types.WorkflowState, error) {
	return s.changeClient("the tunnel connection is available on the macOS client", func(state *types.WorkflowState) error {
		if s.clientDial == nil {
			return errors.New("the macOS tunnel is unavailable")
		}
		if s.clientRun != nil {
			return errors.New("disconnect or cancel the current connection first")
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
		if err != nil {
			state.Connection = types.ConnectionFailed
			state.Tunnel.Failure = err.Error()
			return nil
		}

		ctx, cancel := context.WithCancel(context.Background())
		run := &clientRun{cancel: cancel, done: make(chan struct{})}
		s.clientRun = run
		state.Connection = types.ConnectionConnecting
		go s.runClient(ctx, run, keys, address)
		return nil
	})
}

func (s *Shell) Disconnect() (types.WorkflowState, error) {
	if s.client == nil {
		return types.WorkflowState{}, errors.New("the tunnel connection is available on the macOS client")
	}
	s.stopClient()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.workflow, nil
}

// CloseShell releases the tunnel or cancels a retry when Wails shuts down.
func CloseShell(s *Shell) error {
	return s.stopClient()
}

func (s *Shell) stopClient() error {
	s.mu.Lock()
	run := s.clientRun
	if run != nil {
		s.workflow.Connection = types.ConnectionDisconnecting
		run.cancel()
	}
	s.mu.Unlock()
	if run != nil {
		<-run.done
		return run.err
	}
	return nil
}

func (s *Shell) runClient(ctx context.Context, run *clientRun, keys tunnel.Keys, endpoint netip.AddrPort) {
	err := s.connectWithRetries(ctx, keys, endpoint)
	run.cancel()

	s.mu.Lock()
	s.clientRun = nil
	if err != nil {
		s.workflow.Connection = types.ConnectionFailed
		s.workflow.Tunnel = types.ClientTunnel{Endpoint: endpoint.String(), Failure: err.Error()}
	} else {
		s.workflow.Connection = types.ConnectionDisconnected
		s.workflow.Tunnel = types.ClientTunnel{}
	}
	run.err = err
	close(run.done)
	s.mu.Unlock()
}

func (s *Shell) connectWithRetries(ctx context.Context, keys tunnel.Keys, endpoint netip.AddrPort) error {
	display := types.ClientTunnel{Endpoint: endpoint.String()}
	retries := 0
	var issue error
	for ctx.Err() == nil {
		if issue != nil {
			if !connection.CanRetry(issue) {
				return issue
			}
			if retries == len(reconnectDelays) {
				return fmt.Errorf("could not connect after %d retries: %w", retries, issue)
			}
			delay := reconnectDelays[retries]
			retries++
			display.RetryAttempt = retries
			display.RetryLimit = len(reconnectDelays)
			display.RetryAt = time.Now().Add(delay).UnixMilli()
			display.Failure = issue.Error()
			s.setClientStatus(types.ConnectionReconnecting, display)
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			display.RetryAt = 0
			s.setClientStatus(types.ConnectionReconnecting, display)
		}

		attempt, cancel := context.WithTimeout(ctx, connection.AttemptTimeout)
		active, err := s.clientDial(attempt, keys, endpoint)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				if connection.CleanupFailed(err) {
					return err
				}
				return nil
			}
			issue = err
			continue
		}

		if ctx.Err() != nil {
			return disconnectSession(active)
		}
		display = types.ClientTunnel{Endpoint: endpoint.String()}
		s.setClientStatus(types.ConnectionConnected, display)
		select {
		case <-ctx.Done():
			return disconnectSession(active)
		case <-active.Done():
			if ctx.Err() != nil {
				return disconnectSession(active)
			}
			issue = active.Err()
			if issue == nil {
				return errors.New("the tunnel helper disconnected")
			}
			retries = 0
		}
	}
	return nil
}

func disconnectSession(active connection.Session) error {
	if err := active.Close(); !connection.CanRetry(err) {
		return err
	}
	return nil
}

func (s *Shell) setClientStatus(status string, display types.ClientTunnel) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.workflow.Connection != types.ConnectionDisconnecting {
		s.workflow.Connection = status
		s.workflow.Tunnel = display
	}
}
