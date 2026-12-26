package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

const pairingCodePrefix = "wormhole-wg-v1:"
const maxPairingCodeLength = 4096

type pairingInvitation struct {
	ID            string `json:"id"`
	HostName      string `json:"hostName"`
	Endpoint      string `json:"endpoint,omitempty"`
	HostPublicKey string `json:"hostPublicKey"`
}

type pairingResponse struct {
	InvitationID    string `json:"invitationId"`
	HostPublicKey   string `json:"hostPublicKey"`
	ClientName      string `json:"clientName"`
	ClientPublicKey string `json:"clientPublicKey"`
}

type HostKeyReview struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

type ClientPairing struct {
	HostName        string        `json:"hostName"`
	Endpoint        string        `json:"endpoint"`
	HostFingerprint string        `json:"hostFingerprint"`
	Response        string        `json:"response"`
	Review          HostKeyReview `json:"review"`
}

func clientPairing(peer pairedPeer, response string) ClientPairing {
	return ClientPairing{
		HostName: peer.Name, Endpoint: peer.Endpoint,
		HostFingerprint: peer.fingerprint(), Response: response,
	}
}

func (s *Shell) CreatePairingInvitation() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.info.Role != "Host" || s.workflow.Hosting != hostingActive {
		return "", errors.New("open pairing on the host before copying an invitation")
	}
	profile, err := s.loadProfile()
	if err != nil {
		return "", fmt.Errorf("load local profile: %w", err)
	}
	return encodePairingCode("invite", pairingInvitation{
		ID: s.workflow.Host.invitationID, HostName: profile.Name,
		Endpoint: profile.Endpoint, HostPublicKey: s.publicKey.String(),
	})
}

func (s *Shell) ImportPairingInvitation(code string) (WorkflowState, error) {
	if s.info.Role != "Client" {
		return WorkflowState{}, errors.New("import the invitation on the client")
	}
	var invitation pairingInvitation
	if err := decodePairingCode("invite", code, &invitation); err != nil {
		return WorkflowState{}, err
	}
	if strings.TrimSpace(invitation.ID) == "" {
		return WorkflowState{}, errors.New("the invitation is missing a pairing session")
	}
	key, err := parseWireGuardKey(invitation.HostPublicKey)
	if err != nil || key == s.publicKey {
		return WorkflowState{}, errors.New("the invitation has an invalid host public key")
	}
	host, err := normalizeProfile(DeviceProfile{Name: invitation.HostName, Endpoint: invitation.Endpoint})
	if err != nil {
		return WorkflowState{}, fmt.Errorf("invalid host profile in the invitation: %w", err)
	}
	invitation.HostName = host.Name
	invitation.Endpoint = host.Endpoint

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.workflow.Connection == connectionConnected {
		return WorkflowState{}, errors.New("disconnect before importing another invitation")
	}
	if peer := s.pairing.Peer; peer != nil && peer.PublicKey != invitation.HostPublicKey {
		return WorkflowState{}, errors.New("forget the saved host before trusting a different key")
	}
	s.pendingInvitation = invitation
	s.workflow.Client.Review = HostKeyReview{Name: host.Name, Fingerprint: keyFingerprint(key)}
	return s.workflow, nil
}

func (s *Shell) ReviewHostKey(trust bool) (WorkflowState, error) {
	if s.info.Role != "Client" {
		return WorkflowState{}, errors.New("review the host key on the client")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	invitation := s.pendingInvitation
	if invitation.ID == "" {
		return WorkflowState{}, errors.New("there is no host key to review")
	}
	if !trust {
		s.pendingInvitation = pairingInvitation{}
		s.workflow.Client.Review = HostKeyReview{}
		return s.workflow, nil
	}
	if s.workflow.Connection == connectionConnected {
		return WorkflowState{}, errors.New("disconnect before trusting a host invitation")
	}
	profile, err := s.loadProfile()
	if err != nil {
		return WorkflowState{}, fmt.Errorf("load local profile: %w", err)
	}
	response, err := encodePairingCode("response", pairingResponse{
		InvitationID: invitation.ID, HostPublicKey: invitation.HostPublicKey,
		ClientName: profile.Name, ClientPublicKey: s.publicKey.String(),
	})
	if err != nil {
		return WorkflowState{}, err
	}
	peer := pairedPeer{Name: invitation.HostName, PublicKey: invitation.HostPublicKey, Endpoint: invitation.Endpoint}
	if err := s.savePeer(&peer); err != nil {
		return WorkflowState{}, err
	}
	s.pendingInvitation = pairingInvitation{}
	s.workflow.PeerApproval = peerTrusted
	s.workflow.Client = clientPairing(peer, response)
	s.workflow.Connection = connectionDisconnected
	s.workflow.Demo = DemoConnection{}
	return s.workflow, nil
}

func (s *Shell) ForgetHost() (WorkflowState, error) {
	if s.info.Role != "Client" {
		return WorkflowState{}, errors.New("forget the saved host on the client")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.workflow.Connection == connectionConnected {
		return WorkflowState{}, errors.New("disconnect before forgetting the host")
	}
	if err := s.savePeer(nil); err != nil {
		return WorkflowState{}, err
	}
	s.pendingInvitation = pairingInvitation{}
	s.workflow.PeerApproval = peerUnpaired
	s.workflow.Client = ClientPairing{}
	s.workflow.Connection = connectionDisconnected
	s.workflow.Demo = DemoConnection{}
	return s.workflow, nil
}

func (s *Shell) ImportPairingResponse(code string) (WorkflowState, error) {
	return s.changeHost(func(state *WorkflowState) error {
		if state.Hosting != hostingActive {
			return errors.New("open pairing before importing a client response")
		}
		var response pairingResponse
		if err := decodePairingCode("response", code, &response); err != nil {
			return err
		}
		if response.InvitationID != state.Host.invitationID || response.HostPublicKey != s.publicKey.String() {
			return errors.New("this response belongs to a different host or pairing session. Copy a fresh invitation")
		}
		if state.PeerApproval != peerUnpaired {
			return errors.New("resolve the pending request or revoke the approved client first")
		}
		key, err := parseWireGuardKey(response.ClientPublicKey)
		if err != nil || key == s.publicKey {
			return errors.New("the response has an invalid client public key")
		}
		name := strings.TrimSpace(response.ClientName)
		if name == "" {
			return errors.New("the response is missing a client name")
		}
		state.Host.pendingPeer = pairedPeer{Name: name, PublicKey: key.String()}
		state.Host.PeerName = name
		state.Host.PeerFingerprint = keyFingerprint(key)
		state.PeerApproval = peerPending
		return nil
	})
}

func encodePairingCode(kind string, payload any) (string, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	code := pairingCodePrefix + kind + ":" + base64.RawURLEncoding.EncodeToString(data)
	if len(code) > maxPairingCodeLength {
		return "", errors.New("the pairing code is too long. Shorten the device name")
	}
	return code, nil
}

func decodePairingCode(kind, code string, payload any) error {
	code = strings.TrimSpace(code)
	if len(code) > maxPairingCodeLength {
		return errors.New("the pairing code is too long")
	}
	encoded, ok := strings.CutPrefix(code, pairingCodePrefix+kind+":")
	if !ok {
		return fmt.Errorf("paste a Wormhole WireGuard v1 %s code", kind)
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("the %s code is malformed", kind)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(payload) != nil || decoder.Decode(new(any)) != io.EOF {
		return fmt.Errorf("the %s code is malformed", kind)
	}
	return nil
}
