package main

import (
	"crypto/rand"
	"errors"
)

const (
	hostingStopped = "stopped"
	hostingActive  = "hosting"
	peerUnpaired   = "unpaired"
	peerPending    = "pending"
	peerApproved   = "approved"
)

type HostSession struct {
	PeerName     string `json:"peerName"`
	invitationID string
}

func (s *Shell) SetDemoHosting(enabled bool) (WorkflowState, error) {
	return s.changeHost(func(state *WorkflowState) error {
		if enabled {
			if state.Hosting == hostingStopped {
				state.Hosting = hostingActive
				state.Host.invitationID = rand.Text()
			}
			return nil
		}

		state.Hosting = hostingStopped
		state.Host.invitationID = ""
		if state.PeerApproval == peerPending {
			state.PeerApproval = peerUnpaired
			state.Host.PeerName = ""
		}
		return nil
	})
}

func (s *Shell) RequestDemoPairing() (WorkflowState, error) {
	return s.changeHost(func(state *WorkflowState) error {
		return queuePairingRequest(state, "Demo Mac")
	})
}

func queuePairingRequest(state *WorkflowState, clientName string) error {
	if state.Hosting != hostingActive {
		return errors.New("start demo hosting before accepting a pairing request")
	}
	if state.PeerApproval != peerUnpaired {
		return errors.New("resolve the existing request or revoke the approved client first")
	}

	state.PeerApproval = peerPending
	state.Host.PeerName = clientName
	return nil
}

func (s *Shell) ReviewDemoRequest(approve bool) (WorkflowState, error) {
	return s.changeHost(func(state *WorkflowState) error {
		if state.PeerApproval != peerPending {
			return errors.New("there is no pending pairing request")
		}

		if approve {
			state.PeerApproval = peerApproved
		} else {
			state.PeerApproval = peerUnpaired
			state.Host.PeerName = ""
		}
		return nil
	})
}

func (s *Shell) RevokeDemoPeer() (WorkflowState, error) {
	return s.changeHost(func(state *WorkflowState) error {
		if state.PeerApproval != peerApproved {
			return errors.New("there is no approved client")
		}

		state.PeerApproval = peerUnpaired
		state.Host.PeerName = ""
		return nil
	})
}

func (s *Shell) changeHost(change func(*WorkflowState) error) (WorkflowState, error) {
	if s.info.Role != "Host" {
		return WorkflowState{}, errors.New("demo hosting controls are available on the host")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	next := s.workflow
	if err := change(&next); err != nil {
		return WorkflowState{}, err
	}
	s.workflow = next
	return next, nil
}
