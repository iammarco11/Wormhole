package main

import (
	"errors"
	"fmt"
)

const (
	connectionDisconnected = "disconnected"
	connectionConnected    = "connected"
	connectionFailed       = "failed"
)

type DemoConnection struct {
	Endpoint string `json:"endpoint"`
	Failure  string `json:"failure"`
}

func (s *Shell) ConnectDemo(fail bool) (WorkflowState, error) {
	if s.info.Role != "Client" {
		return WorkflowState{}, errors.New("demo connection controls are available on the client")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.workflow.Client.HostName == "" {
		return WorkflowState{}, errors.New("import a host invitation before connecting")
	}
	if s.workflow.Connection == connectionConnected {
		return WorkflowState{}, errors.New("disconnect the current demo connection first")
	}

	profile, err := s.loadProfile()
	if err != nil {
		return WorkflowState{}, fmt.Errorf("load local profile: %w", err)
	}
	endpoint := profile.Endpoint
	if endpoint == "" {
		endpoint = s.workflow.Client.Endpoint
	}

	s.workflow.Demo = DemoConnection{Endpoint: endpoint}
	s.workflow.Connection = connectionConnected
	if err := simulateDemoDial(endpoint, fail); err != nil {
		s.workflow.Demo.Failure = err.Error()
		s.workflow.Connection = connectionFailed
	}
	return s.workflow, nil
}

func (s *Shell) DisconnectDemo() (WorkflowState, error) {
	if s.info.Role != "Client" {
		return WorkflowState{}, errors.New("demo connection controls are available on the client")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.workflow.Connection = connectionDisconnected
	s.workflow.Demo = DemoConnection{}
	return s.workflow, nil
}

func simulateDemoDial(endpoint string, fail bool) error {
	switch {
	case endpoint == "":
		return errors.New("add an endpoint in the local profile")
	case fail:
		return errors.New("the simulated host did not respond")
	default:
		return nil
	}
}
