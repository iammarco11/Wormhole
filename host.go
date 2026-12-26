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
	peerTrusted    = "trusted"
)

type HostSession struct {
	PeerName        string `json:"peerName"`
	PeerFingerprint string `json:"peerFingerprint"`
	invitationID    string
	pendingPeer     pairedPeer
}

func (s *Shell) SetPairingOpen(enabled bool) (WorkflowState, error) {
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
			state.Host = HostSession{}
		}
		return nil
	})
}

func (s *Shell) ReviewPairingRequest(approve bool) (WorkflowState, error) {
	return s.changeHost(func(state *WorkflowState) error {
		if state.PeerApproval != peerPending {
			return errors.New("there is no pending pairing request")
		}

		if approve {
			peer := state.Host.pendingPeer
			if err := s.savePeer(&peer); err != nil {
				return err
			}
			state.PeerApproval = peerApproved
			state.Host.pendingPeer = pairedPeer{}
		} else {
			state.PeerApproval = peerUnpaired
			state.Host = HostSession{invitationID: state.Host.invitationID}
		}
		return nil
	})
}

func (s *Shell) RevokePeer() (WorkflowState, error) {
	return s.changeHost(func(state *WorkflowState) error {
		if state.PeerApproval != peerApproved {
			return errors.New("there is no approved client")
		}

		if err := s.savePeer(nil); err != nil {
			return err
		}
		state.PeerApproval = peerUnpaired
		state.Host = HostSession{}
		if state.Hosting == hostingActive {
			state.Host.invitationID = rand.Text()
		}
		return nil
	})
}

func (s *Shell) changeHost(change func(*WorkflowState) error) (WorkflowState, error) {
	if s.info.Role != "Host" {
		return WorkflowState{}, errors.New("host pairing controls are available on the host")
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
